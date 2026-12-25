//! SSH terminal session over [russh](https://docs.rs/russh) 0.61.
//!
//! Architecture: a **tokio** current-thread runtime on a
//! dedicated OS thread drives russh (connect → host-key verify → auth → PTY +
//! shell → channel IO). Channel bytes are forwarded over an `mpsc` to the
//! same `!Send` engine-owner thread** the local terminal uses ([`run_engine_owner`]);
//! encoded input + engine responses flow back through a tokio channel to the
//! driver, which writes them to the SSH channel. Only bytes + owned
//! `GridSnapshot`s cross threads — the VT engine never moves.
//!
//! Host-key policy (resolved by the user 2026-06-27): TOFU + accept-prompt, a
//! conscious override on mismatch (warn, never hard-refuse), and a **read-only**
//! consult of the user's OpenSSH `~/.ssh/known_hosts`. See [`KnownHosts`].

use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use cm_core::Secret;
use cm_core::latest::latest_channel;
use cm_core::terminal::{GridSnapshot, TerminalSize};
use cm_core::{SessionCancelHandle, StreamStagingBudget, TerminalOptions};
#[cfg(test)]
use russh::keys::known_hosts::learn_known_hosts_path;
use russh::keys::known_hosts::{check_known_hosts_path, known_host_keys_path};
use russh::keys::ssh_key::{HashAlg, PublicKey};
use russh::keys::{PrivateKeyWithHashAlg, decode_secret_key, load_secret_key};
use tokio::net::TcpStream;
use tokio::sync::mpsc::{Receiver as TokioReceiver, Sender as TokioSender};
use tokio::sync::watch;

use crate::admission::{self, AdmissionProducer};
use crate::engine_owner::{AdmissionControlSource, Msg, Transport, run_engine_owner};
use crate::libghostty::EngineError;
use crate::output::{OUTPUT_QUEUE_ITEMS, OutputChunk, OutputCredits};
use crate::remote::{self, REMOTE_CHUNK_BYTES, RemoteSender};
use crate::session::{ExitStatus, Session, SessionStatus, Surface, TerminalSession};
use crate::wake::OwnerWake;
use cm_core::{SessionNetworkTarget, SshSettings};
// the auth-input and host-key-verifier *contract* types moved to
// `cm_core::ssh` (needed by the `SessionProvider` port, which must be
// nameable from `cm-core` without a cm-core -> cm-session dependency). Only
// `KnownHosts` (real file I/O) stays here. Re-exported so external callers
// (`cm-ui`) keep importing them as `cm_session::{...}` unchanged.
pub use cm_core::ssh::{
    HostKeyDecision, HostKeyInfo, HostKeySituation, HostKeyVerifier, KbdInteractiveChallenge,
    KbdInteractiveHandler, KbdInteractivePrompt, KnownHostSource, SshAuthInput,
};

/// Terminal type advertised to the remote in the PTY request.
const TERM_TYPE: &str = "xterm-256color";

/// Typed SSH session errors. Never carries secret material.
#[derive(Debug, thiserror::Error)]
pub enum SshError {
    /// TCP connect / SSH handshake failed.
    #[error("connect failed: {0}")]
    Connect(String),
    /// The server host key was rejected (unknown/mismatch declined by the verifier).
    #[error("host key rejected: {0}")]
    HostKey(String),
    /// Authentication failed (all configured methods rejected).
    #[error("authentication failed: {0}")]
    Auth(String),
    /// Opening the session channel / requesting a PTY or shell failed.
    #[error("channel error: {0}")]
    Channel(String),
    /// A private key could not be loaded.
    #[error("key load failed: {0}")]
    Key(String),
    /// An OS thread could not be started.
    #[error("failed to start session thread: {0}")]
    Thread(#[source] std::io::Error),
    #[error("invalid SSH network target: {0}")]
    Target(#[from] cm_core::DestinationError),
    /// The terminal engine failed to initialize.
    #[error("terminal engine init failed: {0}")]
    Engine(#[source] EngineError),
}

/// Hard cap on keyboard-interactive challenge rounds within a single auth
/// attempt — guards against a hostile/broken server looping the client
/// forever; every parser loop must be bounded.
const MAX_KBD_INTERACTIVE_ROUNDS: u32 = 16;
const MAX_SSH_SOURCE_EVENT_BYTES: usize = 32 * 1024;
/// Hard cap on non-terminal channel messages observed while awaiting shell
/// confirmation or waiting for channel writability before sending a startup
/// command; keeps the pre-pump wait/write loops strictly bounded.
const MAX_SHELL_READY_MESSAGES: usize = 64;
/// Wall-clock bound on waiting for shell confirmation and writing the optional
/// startup command before failing the connection cleanly.
const SHELL_READY_TIMEOUT: Duration = Duration::from_secs(15);

/// Internal test-only timing overrides threaded through [`drive`] /
/// [`drive_inner`]. Production [`SshTerminalSession::connect`] always uses
/// [`Self::default`] (no overrides).
#[derive(Debug, Default, Clone, Copy)]
struct DriverTimingOverrides {
    keepalive_interval: Option<Duration>,
    shell_ready_timeout: Option<Duration>,
}

/// Password mode can answer one ordinary, hidden password challenge. Other
/// challenges (OTP, password changes, multiple or echoed prompts) require the
/// explicit keyboard-interactive UI rather than reusing a stored password.
struct PasswordChallengeHandler {
    password: Secret,
    answered: AtomicBool,
}

impl KbdInteractiveHandler for PasswordChallengeHandler {
    fn respond(&self, challenge: &KbdInteractiveChallenge) -> Option<Vec<Secret>> {
        if challenge.prompts.is_empty() {
            return Some(Vec::new());
        }
        let [prompt] = challenge.prompts.as_slice() else {
            return None;
        };
        let text = prompt.text.trim();
        if prompt.echo
            || !(text.eq_ignore_ascii_case("password:") || text.eq_ignore_ascii_case("password"))
            || self.answered.swap(true, Ordering::Relaxed)
        {
            return None;
        }
        Some(vec![self.password.clone()])
    }
}

/// Pads or truncates `answers` to exactly `expected` entries. Defensive: a
/// misbehaving [`KbdInteractiveHandler`] must never desync the protocol
/// exchange or panic the auth attempt — it just answers empty for any prompt
/// it didn't cover.
fn align_answers(expected: usize, mut answers: Vec<Secret>) -> Vec<Secret> {
    if answers.len() != expected {
        answers.resize_with(expected, || Secret::from_string(String::new()));
    }
    answers
}

/// The known-hosts stores consulted on connect: ConMan's own (writable) plus the
/// user's OpenSSH file (read-only — never mutated).
#[derive(Debug, Clone)]
pub struct KnownHosts {
    conman_path: PathBuf,
    user_path: Option<PathBuf>,
}

const MAX_KNOWN_HOSTS_FILE_BYTES: usize = 1024 * 1024;

impl KnownHosts {
    /// ConMan store under the OS data dir; user store at `~/.ssh/known_hosts`.
    #[must_use]
    pub fn with_defaults() -> Self {
        let conman_path = dirs::data_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("conman")
            .join("known_hosts");
        let user_path = dirs::home_dir().map(|h| h.join(".ssh").join("known_hosts"));
        Self {
            conman_path,
            user_path,
        }
    }

    /// Explicit paths (tests pin temp files; pass `None` to skip the user file).
    #[must_use]
    pub fn with_paths(conman_path: PathBuf, user_path: Option<PathBuf>) -> Self {
        Self {
            conman_path,
            user_path,
        }
    }

    /// Run the lookup-order policy and, for unknown/mismatch, consult `verifier`.
    /// Returns whether to accept the key. On accept of an unknown/mismatch, the
    /// key is written to ConMan's store (never to the user file).
    fn verify(
        &self,
        host: &str,
        port: u16,
        key: &PublicKey,
        verifier: &dyn HostKeyVerifier,
    ) -> bool {
        // Snapshot both configured files before consulting either one. This
        // makes every path read bounded and ensures file errors cannot degrade
        // into an unknown-host prompt.
        let conman = match bounded_known_hosts_snapshot(&self.conman_path) {
            Ok(snapshot) => snapshot,
            Err(_) => return false,
        };
        let user = match self.user_path.as_deref() {
            Some(path) => match bounded_known_hosts_snapshot(path) {
                Ok(snapshot) => snapshot,
                Err(_) => return false,
            },
            None => None,
        };

        // Validate each snapshot through russh before making trust decisions.
        // The dependency parser remains the single source of OpenSSH matching
        // semantics, including hashed and wildcard host patterns.
        for snapshot in [conman.as_ref(), user.as_ref()].into_iter().flatten() {
            if known_host_keys_path(host, port, snapshot.path()).is_err() {
                return false;
            }
        }

        // 1. ConMan store.
        if let Some(snapshot) = &conman {
            match check_known_hosts_path(host, port, key, snapshot.path()) {
                Ok(true) => return true, // match -> silent accept
                Err(russh::keys::Error::KeyChanged { .. }) => {
                    let stored = stored_fingerprint(host, port, key, snapshot.path());
                    return self.prompt_and_maybe_store(
                        host,
                        port,
                        key,
                        verifier,
                        HostKeySituation::Mismatch {
                            stored_fingerprint: stored,
                            source: KnownHostSource::ConManStore,
                        },
                    );
                }
                Ok(false) => {}
                Err(_) => return false,
            }
        }
        // 2. User ~/.ssh/known_hosts (read-only).
        if let Some(snapshot) = &user {
            match check_known_hosts_path(host, port, key, snapshot.path()) {
                Ok(true) => return true,
                Err(russh::keys::Error::KeyChanged { .. }) => {
                    let stored = stored_fingerprint(host, port, key, snapshot.path());
                    return self.prompt_and_maybe_store(
                        host,
                        port,
                        key,
                        verifier,
                        HostKeySituation::Mismatch {
                            stored_fingerprint: stored,
                            source: KnownHostSource::UserKnownHosts,
                        },
                    );
                }
                Ok(false) => {}
                Err(_) => return false,
            }
        }
        // 3. Unknown.
        self.prompt_and_maybe_store(host, port, key, verifier, HostKeySituation::Unknown)
    }

    fn prompt_and_maybe_store(
        &self,
        host: &str,
        port: u16,
        key: &PublicKey,
        verifier: &dyn HostKeyVerifier,
        situation: HostKeySituation,
    ) -> bool {
        let algorithm = key.algorithm().as_str().to_owned();
        let fp = fingerprint(key);
        let info = HostKeyInfo {
            host: host.to_owned(),
            port,
            algorithm: algorithm.clone(),
            fingerprint: fp.clone(),
            situation: situation.clone(),
        };

        tracing::warn!(
            host,
            port,
            algorithm = %algorithm,
            fingerprint = %fp,
            situation = ?situation,
            "ssh: host key unknown/mismatch, prompting"
        );

        match verifier.decide(&info) {
            HostKeyDecision::Accept => {
                // Store/replace in ConMan's store only — never the user file.
                match replace_conman_host_key(host, port, key, &self.conman_path) {
                    Ok(()) => {
                        tracing::info!(host, port, algorithm = %algorithm, fingerprint = %fp, "ssh: host key accepted and stored");
                        true
                    }
                    Err(error) => {
                        tracing::error!(host, port, algorithm = %algorithm, fingerprint = %fp, %error, "ssh: accepted host key could not be persisted; connection rejected");
                        false
                    }
                }
            }
            HostKeyDecision::Reject => false,
        }
    }
}

/// Read a trust file once, with an exact input cap, and put the immutable bytes
/// in a private temporary path for the russh parser. Missing files are the
/// only non-error absence; callers fail closed on every other read/parse error.
fn bounded_known_hosts_snapshot(path: &Path) -> std::io::Result<Option<tempfile::NamedTempFile>> {
    let Some(bytes) = read_bounded_regular_file(path)? else {
        return Ok(None);
    };
    let mut snapshot = tempfile::NamedTempFile::new()?;
    snapshot.write_all(&bytes)?;
    Ok(Some(snapshot))
}

fn read_bounded_regular_file(path: &Path) -> std::io::Result<Option<Vec<u8>>> {
    #[cfg(windows)]
    let file = {
        let absolute_path = if path.is_absolute() {
            None
        } else {
            Some(std::env::current_dir()?.join(path))
        };
        let path = absolute_path.as_deref().unwrap_or(path);
        match cm_platform::secure_temp::open_regular_file_nofollow(path) {
            Ok(file) => file,
            Err(cm_platform::secure_temp::SecureTempError::Io(error))
                if error.kind() == std::io::ErrorKind::NotFound =>
            {
                match std::fs::symlink_metadata(path) {
                    Ok(_) => {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "trust store exists but cannot be opened safely",
                        ));
                    }
                    Err(path_error) if path_error.kind() == std::io::ErrorKind::NotFound => {
                        return Ok(None);
                    }
                    Err(error) => return Err(error),
                }
            }
            Err(error) => {
                return Err(std::io::Error::other(error));
            }
        }
    };
    #[cfg(not(windows))]
    let file = {
        let path_metadata = match std::fs::symlink_metadata(path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        if !path_metadata.file_type().is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "trust store is not a regular file",
            ));
        }

        let file = std::fs::File::open(path)?;
        let opened_metadata = file.metadata()?;
        if !opened_metadata.is_file() || !same_file_identity(&path_metadata, &opened_metadata) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "trust store changed while opening",
            ));
        }
        file
    };
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "trust store is not a regular file",
        ));
    }
    let mut bytes = Vec::with_capacity(MAX_KNOWN_HOSTS_FILE_BYTES + 1);
    file.take((MAX_KNOWN_HOSTS_FILE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_KNOWN_HOSTS_FILE_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "trust store exceeds 1 MiB",
        ));
    }
    Ok(Some(bytes))
}

#[cfg(not(windows))]
fn same_file_identity(before: &std::fs::Metadata, after: &std::fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        before.dev() == after.dev() && before.ino() == after.ino()
    }
    #[cfg(not(unix))]
    {
        before.is_file() && after.is_file() && before.len() == after.len()
    }
}

fn stored_fingerprint(host: &str, port: u16, key: &PublicKey, snapshot: &Path) -> String {
    known_host_keys_path(host, port, snapshot)
        .ok()
        .and_then(|entries| {
            entries
                .into_iter()
                .find(|(_, stored)| stored.algorithm() == key.algorithm())
                .map(|(_, stored)| fingerprint(&stored))
        })
        .unwrap_or_else(|| "<unknown>".to_owned())
}

/// Process-wide serialization for ConMan's owned known-hosts document. Each
/// session gets its own [`KnownHosts`] value, so a field-local mutex would not
/// prevent two simultaneous accepts from losing one another's update.
fn known_hosts_write_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

/// Atomically store exactly one identity for `host:port` in ConMan's trust
/// document. russh's `learn_known_hosts_path` only appends; after a key change
/// its checker encounters the stale same-algorithm entry first and reports a
/// mismatch forever. ConMan owns this file, so replacing every entry for the
/// endpoint is both simpler and unambiguous. The user's OpenSSH file is never
/// passed here and remains read-only.
fn replace_conman_host_key(
    host: &str,
    port: u16,
    key: &PublicKey,
    path: &Path,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let _guard = known_hosts_write_lock()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;

    let endpoint = if port == 22 {
        host.to_owned()
    } else {
        format!("[{host}]:{port}")
    };
    let existing = read_bounded_regular_file(path)?
        .map(String::from_utf8)
        .transpose()
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?
        .unwrap_or_default();
    let mut document = existing
        .lines()
        .filter(|line| line.split_whitespace().next() != Some(endpoint.as_str()))
        .collect::<Vec<_>>()
        .join("\n");
    if !document.is_empty() {
        document.push('\n');
    }
    document.push_str(&endpoint);
    document.push(' ');
    document.push_str(&key.to_openssh()?);
    document.push('\n');
    if document.len() > MAX_KNOWN_HOSTS_FILE_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "trust store exceeds 1 MiB",
        )
        .into());
    }

    let mut temporary = tempfile::NamedTempFile::new_in(parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        temporary
            .as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    temporary.write_all(document.as_bytes())?;
    temporary.as_file().sync_all()?;
    temporary.persist(path).map_err(|error| error.error)?;
    Ok(())
}

/// SHA256 fingerprint string (`SHA256:...`).
fn fingerprint(key: &PublicKey) -> String {
    key.fingerprint(HashAlg::Sha256).to_string()
}

/// russh client handler: delegates server-key checking to the [`KnownHosts`]
/// policy + [`HostKeyVerifier`]. Records a rejection reason so the driver can
/// surface [`SshError::HostKey`] specifically.
struct ClientHandler {
    host: String,
    port: u16,
    known_hosts: KnownHosts,
    verifier: Arc<dyn HostKeyVerifier>,
    rejected: Arc<Mutex<Option<String>>>,
}

impl russh::client::Handler for ClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let key = match server_public_key {
            russh::keys::PublicKeyOrCertificate::PublicKey { key, .. } => key,
            russh::keys::PublicKeyOrCertificate::Certificate(_) => {
                *self
                    .rejected
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) =
                    Some("host key certificate rejected (unsupported)".to_owned());
                return Ok(false);
            }
        };
        if self
            .known_hosts
            .verify(&self.host, self.port, key, &*self.verifier)
        {
            Ok(true)
        } else {
            *self
                .rejected
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(format!(
                "{} key {} not trusted",
                key.algorithm().as_str(),
                fingerprint(key)
            ));
            Ok(false)
        }
    }
}

// Session

/// Outbound work for the tokio driver: bytes to write to the channel, or a
/// window resize. (`out_tx` dropping signals shutdown.)
enum Outbound {
    Data(OutputChunk),
    Resize { cols: u32, rows: u32 },
}

/// SSH-backed [`Transport`]: hands encoded input/responses and resizes to the
/// tokio driver over a bounded, capacity-credited channel.
struct SshTransport {
    out_tx: TokioSender<Outbound>,
    out_credits: OutputCredits,
    resource_limit: Arc<std::sync::atomic::AtomicBool>,
}

impl Transport for SshTransport {
    fn write(&mut self, bytes: &[u8]) {
        if !bytes.is_empty() {
            let _ = self
                .out_credits
                .send(&self.out_tx, bytes, |chunk, _| Outbound::Data(chunk));
        }
    }

    fn resize(&mut self, size: TerminalSize) {
        let _ = self.out_tx.blocking_send(Outbound::Resize {
            cols: u32::from(size.cols),
            rows: u32::from(size.rows),
        });
    }

    fn resource_limit_exceeded(&mut self) {
        self.resource_limit
            .store(true, std::sync::atomic::Ordering::Release);
    }
}

/// A live SSH terminal session. `Send`; the `!Send` engine is confined to its
/// owner thread.
///
/// Implements both [`TerminalSession`] and [`Session`] (unified trait).
#[derive(Debug)]
pub struct SshTerminalSession {
    control_tx: Sender<Msg>,
    owner_wake: Arc<OwnerWake>,
    admission: AdmissionProducer,
    resource_limit: Arc<std::sync::atomic::AtomicBool>,
    cancellation: SessionCancelHandle,
    /// Unified surface — always `Surface::TerminalGrid(_)` for this type.
    surface: Surface,
    status: Arc<Mutex<SessionStatus>>,
    owner_handle: Mutex<Option<JoinHandle<()>>>,
    driver_handle: Mutex<Option<JoinHandle<()>>>,
}

impl SshTerminalSession {
    /// Begin connecting. Returns immediately in [`SessionStatus::Connecting`];
    /// the async handshake/auth/shell update [`status`](Self::status) to
    /// `Connected` or `Failed`. Snapshots flow once the remote shell produces
    /// output.
    ///
    /// # Errors
    /// Returns [`SshError`] only for synchronous setup failures (engine init,
    /// thread spawn). Network/auth/host-key failures surface via `status`.
    /// Terminal options are captured for this session's lifetime.
    // The explicit caller-owned staging budget and native session ports stay
    // visible at this constructor boundary; no hidden default ledger is used.
    #[allow(clippy::too_many_arguments)]
    pub fn connect(
        cfg: &SshSettings,
        target: SessionNetworkTarget,
        auth: SshAuthInput,
        verifier: Arc<dyn HostKeyVerifier>,
        known_hosts: KnownHosts,
        size: TerminalSize,
        options: TerminalOptions,
        terminal_staging: StreamStagingBudget,
    ) -> Result<Self, SshError> {
        Self::connect_inner(
            cfg,
            target,
            auth,
            verifier,
            known_hosts,
            size,
            options,
            terminal_staging,
            DriverTimingOverrides::default(),
        )
    }

    /// Test-only helper that substitutes the russh keepalive timer duration
    /// when `cfg.keepalive_secs` is `Some` (after running full production
    /// validation on `cfg.keepalive_secs`). Keeps loopback tests fast without
    /// relaxing [`SshSettings::KEEPALIVE_MIN_SECS`].
    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub fn connect_with_keepalive_override_for_test(
        cfg: &SshSettings,
        target: SessionNetworkTarget,
        auth: SshAuthInput,
        verifier: Arc<dyn HostKeyVerifier>,
        known_hosts: KnownHosts,
        size: TerminalSize,
        options: TerminalOptions,
        terminal_staging: StreamStagingBudget,
        keepalive_override: Duration,
    ) -> Result<Self, SshError> {
        Self::connect_inner(
            cfg,
            target,
            auth,
            verifier,
            known_hosts,
            size,
            options,
            terminal_staging,
            DriverTimingOverrides {
                keepalive_interval: Some(keepalive_override),
                shell_ready_timeout: None,
            },
        )
    }

    /// Test-only helper that substitutes the wall-clock shell-readiness/startup
    /// write timeout so stalled-shell tests stay fast without weakening the
    /// production [`SHELL_READY_TIMEOUT`].
    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub fn connect_with_shell_ready_timeout_for_test(
        cfg: &SshSettings,
        target: SessionNetworkTarget,
        auth: SshAuthInput,
        verifier: Arc<dyn HostKeyVerifier>,
        known_hosts: KnownHosts,
        size: TerminalSize,
        options: TerminalOptions,
        terminal_staging: StreamStagingBudget,
        shell_ready_timeout: Duration,
    ) -> Result<Self, SshError> {
        Self::connect_inner(
            cfg,
            target,
            auth,
            verifier,
            known_hosts,
            size,
            options,
            terminal_staging,
            DriverTimingOverrides {
                keepalive_interval: None,
                shell_ready_timeout: Some(shell_ready_timeout),
            },
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn connect_inner(
        cfg: &SshSettings,
        target: SessionNetworkTarget,
        auth: SshAuthInput,
        verifier: Arc<dyn HostKeyVerifier>,
        known_hosts: KnownHosts,
        size: TerminalSize,
        options: TerminalOptions,
        terminal_staging: StreamStagingBudget,
        timing_overrides: DriverTimingOverrides,
    ) -> Result<Self, SshError> {
        target.validate_for_port(cfg.port)?;
        let (control_tx, control_rx) = mpsc::channel::<Msg>();
        let owner_wake = Arc::new(OwnerWake::new());
        let (admission, admission_rx) = admission::channel_with_wake(Arc::clone(&owner_wake));
        let (remote, remote_rx) = remote::channel_with_wake(Arc::clone(&owner_wake));
        let (snapshot_tx, snapshot_rx) = latest_channel::<cm_core::StagedArc<GridSnapshot>>();
        let (ready_tx, ready_rx) = mpsc::channel::<Result<(), EngineError>>();
        let (out_tx, out_rx) = tokio::sync::mpsc::channel::<Outbound>(OUTPUT_QUEUE_ITEMS);
        let out_credits = OutputCredits::new();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let cancel_admission = admission.clone();
        let cancel_remote = remote.clone();
        let cancel_shutdown = shutdown_tx.clone();
        let cancel_control = control_tx.clone();
        let cancel_wake = Arc::clone(&owner_wake);
        let cancellation = SessionCancelHandle::new(move || {
            cancel_admission.close();
            cancel_remote.close();
            let _ = cancel_shutdown.send(true);
            let _ = cancel_control.send(Msg::Shutdown);
            cancel_wake.notify();
        });
        let status = Arc::new(Mutex::new(SessionStatus::Connecting));
        let resource_limit = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let start = Instant::now();

        // Engine-owner thread (shared byte pump; SSH transport).
        let owner_handle = thread::Builder::new()
            .name("vt-engine-owner".to_owned())
            .spawn({
                let transport = SshTransport {
                    out_tx,
                    out_credits,
                    resource_limit: Arc::clone(&resource_limit),
                };
                move || {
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
                }
            })
            .map_err(SshError::Thread)?;

        // Surface engine init failure synchronously.
        match ready_rx.recv() {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                let _ = owner_handle.join();
                return Err(SshError::Engine(e));
            }
            Err(_) => {
                let _ = owner_handle.join();
                return Err(SshError::Engine(EngineError::Init(
                    "engine owner thread exited".to_owned(),
                )));
            }
        }

        // tokio driver thread.
        let driver_cfg = cfg.clone();
        let driver_admission = admission.clone();
        let driver_remote = remote.clone();
        let driver_shutdown = shutdown_rx;
        let driver_status = Arc::clone(&status);
        let driver_handle = thread::Builder::new()
            .name("ssh-driver".to_owned())
            .spawn(move || {
                let rt = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt,
                    Err(e) => {
                        set_status(
                            &driver_status,
                            SessionStatus::Failed(format!("runtime: {e}")),
                        );
                        driver_admission.close();
                        driver_remote.close();
                        return;
                    }
                };
                rt.block_on(drive(
                    driver_cfg,
                    target,
                    auth,
                    verifier,
                    known_hosts,
                    size,
                    out_rx,
                    &driver_status,
                    start,
                    driver_shutdown,
                    driver_remote.clone(),
                    timing_overrides,
                ));
                driver_admission.close();
                driver_remote.finish();
            })
            .map_err(SshError::Thread)?;

        Ok(Self {
            control_tx,
            owner_wake,
            admission,
            resource_limit,
            cancellation,
            surface: Surface::TerminalGrid(snapshot_rx),
            status,
            owner_handle: Mutex::new(Some(owner_handle)),
            driver_handle: Mutex::new(Some(driver_handle)),
        })
    }
}

impl TerminalSession for SshTerminalSession {
    fn snapshots(&self) -> &cm_core::latest::LatestReceiver<cm_core::StagedArc<GridSnapshot>> {
        match &self.surface {
            Surface::TerminalGrid(rx) => rx,
            _ => unreachable!("SshTerminalSession always has TerminalGrid surface"),
        }
    }
}

impl Drop for SshTerminalSession {
    fn drop(&mut self) {
        let already_done = self
            .owner_handle
            .lock()
            .map(|g| g.is_none())
            .unwrap_or(true);
        if already_done {
            return;
        }
        self.cancellation.cancel();
    }
}

/// Unified [`Session`] implementation for [`SshTerminalSession`].
///
/// `surface` returns `Surface::TerminalGrid`; `status` and `shutdown`
/// delegate to the `TerminalSession` impl. Pixel resize commands approximate
/// cell dimensions from pixel dimensions using an 8×16 font size; the UI
/// should submit cell dimensions when it has precise font metrics.
impl Session for SshTerminalSession {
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
        self.status
            .lock()
            .map_or(SessionStatus::Disconnected, |s| s.clone())
    }

    fn shutdown(&self) {
        self.cancellation.cancel();
        if let Some(h) = self.owner_handle.lock().ok().and_then(|mut g| g.take()) {
            let _ = h.join();
        }
        if let Some(h) = self.driver_handle.lock().ok().and_then(|mut g| g.take()) {
            let _ = h.join();
        }
        if let Ok(mut s) = self.status.lock()
            && !matches!(
                *s,
                SessionStatus::Exited(_) | SessionStatus::Failed(_) | SessionStatus::ResourceLimit
            )
        {
            *s = SessionStatus::Disconnected;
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

fn set_status(status: &Arc<Mutex<SessionStatus>>, new: SessionStatus) {
    if let Ok(mut s) = status.lock() {
        *s = new;
    }
}

/// Build the russh client config from [`SshSettings`], leaving keepalive
/// fields at `russh::client::Config::default()` when `keepalive_secs` is `None`.
fn build_client_config(
    cfg: &SshSettings,
    keepalive_override: Option<Duration>,
) -> Result<russh::client::Config, SshError> {
    let mut config = russh::client::Config::default();
    if let Some(secs) = cfg.keepalive_secs {
        SshSettings::validate_keepalive_secs(Some(secs))
            .map_err(|e| SshError::Connect(e.to_string()))?;
        // Verified against locked russh 0.61.2:
        // - `Config::default()` sets `keepalive_interval: None` and
        //   `keepalive_max: 3`.
        // - When `keepalive_interval` is `Some(d)`, russh sends
        //   `keepalive@openssh.com` (`want_reply = true`) once authenticated
        //   if nothing has arrived from the server for `d`.
        // - Any non-DISCONNECT packet received from the server (including
        //   standard OpenSSH/russh `SSH_MSG_REQUEST_FAILURE` or
        //   `SSH_MSG_REQUEST_SUCCESS`) resets `alive_timeouts = 0`, so keeping
        //   `keepalive_max: 3` keeps healthy sessions alive and matches
        //   OpenSSH's `ServerAliveCountMax 3`.
        config.keepalive_interval =
            Some(keepalive_override.unwrap_or_else(|| Duration::from_secs(u64::from(secs))));
    }
    Ok(config)
}

/// Defensively validates and normalizes `cfg.startup_command`, returning the
/// interactive shell payload (`<cmd>\r`) or `None` when unset/empty.
fn prepare_startup_command(cfg: &SshSettings) -> Result<Option<Vec<u8>>, SshError> {
    SshSettings::validate_startup_command(cfg.startup_command.as_deref())
        .map_err(|e| SshError::Connect(e.to_string()))?;
    let Some(cmd) = SshSettings::normalize_startup_command(cfg.startup_command.clone()) else {
        return Ok(None);
    };
    let mut payload = Vec::with_capacity(cmd.len() + 1);
    payload.extend_from_slice(cmd.as_bytes());
    payload.push(b'\r');
    Ok(Some(payload))
}

/// The async SSH driver: connect → verify → auth → PTY + shell → byte pump.
#[allow(clippy::too_many_arguments)]
async fn drive(
    cfg: SshSettings,
    target: SessionNetworkTarget,
    auth: SshAuthInput,
    verifier: Arc<dyn HostKeyVerifier>,
    known_hosts: KnownHosts,
    size: TerminalSize,
    mut out_rx: TokioReceiver<Outbound>,
    status: &Arc<Mutex<SessionStatus>>,
    start: Instant,
    mut shutdown_rx: watch::Receiver<bool>,
    remote: RemoteSender,
    timing_overrides: DriverTimingOverrides,
) {
    match drive_inner(
        &cfg,
        &target,
        auth,
        verifier,
        known_hosts,
        size,
        &mut out_rx,
        status,
        start,
        &mut shutdown_rx,
        &remote,
        timing_overrides,
    )
    .await
    {
        Ok(()) => {}
        Err(e) => {
            // C16: catch-all so no SshError variant is ever silent -
            // every failure that reaches here gets one WARN line before the
            // status flips to Failed.
            tracing::warn!(host = %cfg.host, error = %e, "ssh: session failed");
            set_status(status, SessionStatus::Failed(e.to_string()));
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn drive_inner(
    cfg: &SshSettings,
    target: &SessionNetworkTarget,
    auth: SshAuthInput,
    verifier: Arc<dyn HostKeyVerifier>,
    known_hosts: KnownHosts,
    size: TerminalSize,
    out_rx: &mut TokioReceiver<Outbound>,
    status: &Arc<Mutex<SessionStatus>>,
    start: Instant,
    shutdown_rx: &mut watch::Receiver<bool>,
    remote: &RemoteSender,
    timing_overrides: DriverTimingOverrides,
) -> Result<(), SshError> {
    let config = Arc::new(build_client_config(
        cfg,
        timing_overrides.keepalive_interval,
    )?);
    let startup_payload = prepare_startup_command(cfg)?;

    tracing::info!(
        host = %cfg.host,
        port = cfg.port,
        username = %cfg.username,
        "ssh: connecting"
    );

    let rejected = Arc::new(Mutex::new(None::<String>));
    let handler = ClientHandler {
        host: cfg.host.clone(),
        port: cfg.port,
        known_hosts,
        verifier,
        rejected: Arc::clone(&rejected),
    };

    let connection = match target {
        SessionNetworkTarget::NativeResolution => {
            russh::client::connect(Arc::clone(&config), (cfg.host.as_str(), cfg.port), handler)
                .await
        }
        SessionNetworkTarget::ApprovedAddresses(addresses) => {
            let stream = connect_approved_addresses(addresses)
                .await
                .map_err(russh::Error::IO);
            match stream {
                Ok(stream) => {
                    if config.as_ref().nodelay {
                        let _ = stream.set_nodelay(true);
                    }
                    russh::client::connect_stream(config, stream, handler).await
                }
                Err(error) => Err(error),
            }
        }
    };
    let mut handle = match connection {
        Ok(h) => h,
        Err(e) => {
            let reason = rejected
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .take();
            if let Some(reason) = reason {
                tracing::warn!(host = %cfg.host, port = cfg.port, reason = %reason, "ssh: host key rejected");
                return Err(SshError::HostKey(reason));
            }
            tracing::warn!(host = %cfg.host, port = cfg.port, error = %e, "ssh: TCP/handshake connect failed");
            return Err(SshError::Connect(e.to_string()));
        }
    };

    // fix-connect-credential-logging: debug-build-only diagnostic for the
    // effective username actually handed to SSH auth. NEVER the
    // password/key/passphrase carried in `auth` - only the username.
    #[cfg(debug_assertions)]
    tracing::info!(
        username = %cfg.username,
        host = %cfg.host,
        port = cfg.port,
        "ssh: authenticating"
    );

    if !authenticate(&mut handle, &cfg.username, auth).await? {
        tracing::warn!(username = %cfg.username, host = %cfg.host, "ssh: all auth methods rejected");
        return Err(SshError::Auth("all methods rejected".to_owned()));
    }

    let channel = handle.channel_open_session().await.map_err(|e| {
        tracing::warn!(host = %cfg.host, error = %e, "ssh: channel/PTY/shell request failed");
        SshError::Channel(e.to_string())
    })?;
    let (mut read_half, write_half) = channel.split();
    write_half
        .request_pty(
            false,
            TERM_TYPE,
            u32::from(size.cols),
            u32::from(size.rows),
            0,
            0,
            &[],
        )
        .await
        .map_err(|e| {
            tracing::warn!(host = %cfg.host, error = %e, "ssh: channel/PTY/shell request failed");
            SshError::Channel(e.to_string())
        })?;
    let initial_exit_code = if let Some(startup_payload) = startup_payload {
        write_half.request_shell(true).await.map_err(|e| {
            tracing::warn!(host = %cfg.host, error = %e, "ssh: channel/PTY/shell request failed");
            SshError::Channel(e.to_string())
        })?;
        let shell_ready_timeout = timing_overrides
            .shell_ready_timeout
            .unwrap_or(SHELL_READY_TIMEOUT);
        match await_shell_ready_and_send_startup_command(
            &mut read_half,
            &write_half,
            &handle,
            startup_payload,
            &cfg.host,
            status,
            shutdown_rx,
            remote,
            shell_ready_timeout,
        )
        .await?
        {
            StartupSendOutcome::Sent { initial_exit_code } => initial_exit_code,
            StartupSendOutcome::Cancelled => {
                if let Ok(mut s) = status.lock()
                    && !matches!(
                        *s,
                        SessionStatus::Exited(_)
                            | SessionStatus::Failed(_)
                            | SessionStatus::ResourceLimit
                    )
                {
                    *s = SessionStatus::Disconnected;
                }
                return Ok(());
            }
        }
    } else {
        write_half.request_shell(false).await.map_err(|e| {
            tracing::warn!(host = %cfg.host, error = %e, "ssh: channel/PTY/shell request failed");
            SshError::Channel(e.to_string())
        })?;
        None
    };

    set_status(status, SessionStatus::Connected);
    tracing::info!(
        host = %cfg.host,
        username = %cfg.username,
        connect_ms = start.elapsed().as_millis(),
        "ssh: shell ready"
    );

    pump(
        read_half,
        write_half,
        out_rx,
        status,
        &cfg.host,
        shutdown_rx,
        remote,
        initial_exit_code,
    )
    .await;
    Ok(())
}

enum StartupSendOutcome {
    Sent { initial_exit_code: Option<u32> },
    Cancelled,
}

/// Forward one inbound SSH data payload to the engine owner with the same
/// 32 KiB per-event cap enforced by [`pump`].
async fn forward_remote_data(
    data: &[u8],
    status: &Arc<Mutex<SessionStatus>>,
    shutdown_rx: &mut watch::Receiver<bool>,
    remote: &RemoteSender,
) -> bool {
    if data.len() > MAX_SSH_SOURCE_EVENT_BYTES {
        set_status(
            status,
            SessionStatus::Failed("SSH source event exceeded 32 KiB".to_owned()),
        );
        return false;
    }
    for part in data.chunks(REMOTE_CHUNK_BYTES) {
        if !remote.send_async(part.to_vec(), shutdown_rx).await {
            return false;
        }
    }
    true
}

/// Write `startup_payload` once to `write_half`, racing the pinned write future
/// against cancellation, wall-clock `deadline`, and inbound channel messages so
/// a zero-window peer cannot deadlock `shutdown()` or stall indefinitely.
/// Never logs or includes the payload in error strings in case a user placed
/// sensitive text in the startup command field.
#[allow(clippy::too_many_arguments)]
async fn write_startup_command(
    read_half: &mut russh::ChannelReadHalf,
    write_half: &russh::ChannelWriteHalf<russh::client::Msg>,
    startup_payload: Vec<u8>,
    host: &str,
    status: &Arc<Mutex<SessionStatus>>,
    shutdown_rx: &mut watch::Receiver<bool>,
    remote: &RemoteSender,
    deadline: tokio::time::Instant,
    exit_code: &mut Option<u32>,
) -> Result<bool, SshError> {
    let write_fut = write_half.data_bytes(startup_payload);
    tokio::pin!(write_fut);
    let deadline_sleep = tokio::time::sleep_until(deadline);
    tokio::pin!(deadline_sleep);

    for _ in 0..MAX_SHELL_READY_MESSAGES {
        if *shutdown_rx.borrow() {
            return Ok(false);
        }
        tokio::select! {
            biased;
            changed = shutdown_rx.changed() => {
                let _ = changed;
                return Ok(false);
            }
            res = &mut write_fut => {
                res.map_err(|e| {
                    tracing::warn!(host, error = %e, "ssh: startup command write failed");
                    SshError::Channel(format!("failed to send startup command: {e}"))
                })?;
                return Ok(true);
            }
            () = &mut deadline_sleep => {
                tracing::warn!(host, "ssh: timed out waiting to send startup command");
                return Err(SshError::Channel(
                    "failed to send startup command: timed out waiting for shell readiness"
                        .to_owned(),
                ));
            }
            incoming = read_half.wait() => match incoming {
                Some(russh::ChannelMsg::Eof) | Some(russh::ChannelMsg::Close) | None => {
                    tracing::warn!(host, "ssh: channel closed while sending startup command");
                    return Err(SshError::Channel(
                        "failed to send startup command: channel closed".to_owned(),
                    ));
                }
                Some(russh::ChannelMsg::Data { data })
                | Some(russh::ChannelMsg::ExtendedData { data, .. }) => {
                    if !forward_remote_data(&data, status, shutdown_rx, remote).await {
                        return Ok(false);
                    }
                }
                Some(russh::ChannelMsg::ExitStatus { exit_status }) => {
                    *exit_code = Some(exit_status);
                }
                Some(_) => {}
            },
        }
    }

    tracing::warn!(host, "ssh: startup command write exceeded message limit");
    Err(SshError::Channel(
        "failed to send startup command: channel did not become writable".to_owned(),
    ))
}

/// Drains already-queued channel notifications without blocking. Returns
/// `Ok(true)` if the channel remains open, `Ok(false)` on shutdown or
/// source-event limit, or `Err(SshError::Channel)` if the channel already
/// closed/EOF'd.
async fn drain_queued_startup_channel_msgs(
    read_half: &mut russh::ChannelReadHalf,
    host: &str,
    status: &Arc<Mutex<SessionStatus>>,
    shutdown_rx: &mut watch::Receiver<bool>,
    remote: &RemoteSender,
    exit_code: &mut Option<u32>,
) -> Result<bool, SshError> {
    for _ in 0..MAX_SHELL_READY_MESSAGES {
        let maybe_msg = tokio::select! {
            biased;
            msg = read_half.wait() => Some(msg),
            () = std::future::ready(()) => None,
        };
        let Some(incoming) = maybe_msg else {
            return Ok(true);
        };
        match incoming {
            Some(russh::ChannelMsg::Eof) | Some(russh::ChannelMsg::Close) | None => {
                tracing::warn!(host, "ssh: channel closed while sending startup command");
                return Err(SshError::Channel(
                    "failed to send startup command: channel closed".to_owned(),
                ));
            }
            Some(russh::ChannelMsg::Data { data })
            | Some(russh::ChannelMsg::ExtendedData { data, .. }) => {
                if !forward_remote_data(&data, status, shutdown_rx, remote).await {
                    return Ok(false);
                }
            }
            Some(russh::ChannelMsg::ExitStatus { exit_status }) => {
                *exit_code = Some(exit_status);
            }
            Some(_) => {}
        }
    }
    Ok(true)
}

/// Waits for shell acceptance after `request_shell(true)`, verifies the
/// channel/session is still open, and writes the startup command payload once
/// before `Connected` is emitted and before [`pump`] begins reading user input.
#[allow(clippy::too_many_arguments)]
async fn await_shell_ready_and_send_startup_command(
    read_half: &mut russh::ChannelReadHalf,
    write_half: &russh::ChannelWriteHalf<russh::client::Msg>,
    handle: &russh::client::Handle<ClientHandler>,
    startup_payload: Vec<u8>,
    host: &str,
    status: &Arc<Mutex<SessionStatus>>,
    shutdown_rx: &mut watch::Receiver<bool>,
    remote: &RemoteSender,
    shell_ready_timeout: Duration,
) -> Result<StartupSendOutcome, SshError> {
    let deadline = tokio::time::Instant::now() + shell_ready_timeout;
    let deadline_sleep = tokio::time::sleep_until(deadline);
    tokio::pin!(deadline_sleep);

    let mut shell_ready = false;
    let mut exit_code: Option<u32> = None;
    for _ in 0..MAX_SHELL_READY_MESSAGES {
        if *shutdown_rx.borrow() {
            return Ok(StartupSendOutcome::Cancelled);
        }
        let incoming = tokio::select! {
            biased;
            changed = shutdown_rx.changed() => {
                let _ = changed;
                return Ok(StartupSendOutcome::Cancelled);
            }
            () = &mut deadline_sleep => {
                tracing::warn!(host, "ssh: timed out waiting for shell readiness");
                return Err(SshError::Channel(
                    "failed to send startup command: timed out waiting for shell readiness"
                        .to_owned(),
                ));
            }
            msg = read_half.wait() => msg,
        };
        match incoming {
            Some(russh::ChannelMsg::Success) => {
                shell_ready = true;
                break;
            }
            Some(russh::ChannelMsg::Failure) => {
                tracing::warn!(host, "ssh: shell request rejected before startup command");
                return Err(SshError::Channel("shell request rejected".to_owned()));
            }
            Some(russh::ChannelMsg::Eof) | Some(russh::ChannelMsg::Close) | None => {
                tracing::warn!(
                    host,
                    "ssh: channel closed before startup command could be sent"
                );
                return Err(SshError::Channel(
                    "failed to send startup command: channel closed".to_owned(),
                ));
            }
            Some(russh::ChannelMsg::Data { data })
            | Some(russh::ChannelMsg::ExtendedData { data, .. }) => {
                if !forward_remote_data(&data, status, shutdown_rx, remote).await {
                    return Ok(StartupSendOutcome::Cancelled);
                }
            }
            Some(russh::ChannelMsg::ExitStatus { exit_status }) => {
                exit_code = Some(exit_status);
            }
            Some(_) => {}
        }
    }
    if !shell_ready {
        tracing::warn!(host, "ssh: shell readiness exceeded message limit");
        return Err(SshError::Channel(
            "failed to send startup command: shell did not confirm ready".to_owned(),
        ));
    }

    if !drain_queued_startup_channel_msgs(
        read_half,
        host,
        status,
        shutdown_rx,
        remote,
        &mut exit_code,
    )
    .await?
    {
        return Ok(StartupSendOutcome::Cancelled);
    }
    if handle.is_closed() {
        tracing::warn!(host, "ssh: session closed before startup command write");
        return Err(SshError::Channel(
            "failed to send startup command: session closed".to_owned(),
        ));
    }

    if !write_startup_command(
        read_half,
        write_half,
        startup_payload,
        host,
        status,
        shutdown_rx,
        remote,
        deadline,
        &mut exit_code,
    )
    .await?
    {
        return Ok(StartupSendOutcome::Cancelled);
    }

    Ok(StartupSendOutcome::Sent {
        initial_exit_code: exit_code,
    })
}

async fn connect_approved_addresses(
    addresses: &[std::net::SocketAddr],
) -> std::io::Result<TcpStream> {
    let mut last_error = None;
    for address in addresses {
        match TcpStream::connect(*address).await {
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

/// Candidate RSA signature hash algorithms to try, in order, against
/// `handle`'s server (BUG-ssh-rsa-sha2). `PrivateKeyWithHashAlg::new` maps
/// `None` to the legacy `ssh-rsa` (SHA-1) signature algorithm, which modern
/// OpenSSH (8.8+, ~2021 on) rejects outright when `PubkeyAcceptedAlgorithms`
/// excludes it — the exact failure this fixes. Mirrors the OpenSSH client:
/// prefer the server's advertised `server-sig-algs` (RFC 8332) when present;
/// otherwise try SHA-2 first (accepted by all OpenSSH >= 7.2 / ~2016) and
/// fall back to legacy `ssh-rsa` only if the server still wants it.
///
/// Non-RSA keys (Ed25519/ECDSA) always get the single `None` candidate: the
/// hash-alg concept is RSA-only (`PrivateKeyWithHashAlg::new` ignores it for
/// other key types), and skipping the negotiation round-trip avoids the
/// `best_supported_rsa_hash` up-to-1s wait for keys where it can't matter.
async fn rsa_hash_candidates(
    handle: &russh::client::Handle<ClientHandler>,
    algorithm: russh::keys::ssh_key::Algorithm,
) -> Vec<Option<HashAlg>> {
    if !algorithm.is_rsa() {
        return vec![None];
    }
    match handle.best_supported_rsa_hash().await {
        // The server sent `server-sig-algs`: `Some(hash)` is its best
        // SHA-2 variant, `Some(None)` means it advertised the extension but
        // only accepts legacy `ssh-rsa` — either way, trust it and stop.
        Ok(Some(hash)) => vec![hash],
        // No extension info (older/non-conforming server): try SHA-2 first,
        // then fall back to `ssh-rsa` if both are rejected.
        Ok(None) | Err(_) => vec![Some(HashAlg::Sha512), Some(HashAlg::Sha256), None],
    }
}

/// Public-key auth for a locally-held [`russh::keys::PrivateKey`] (the
/// `Key { path }` and `KeyMaterial` arms), retrying across
/// [`rsa_hash_candidates`] until one succeeds or the candidates are
/// exhausted.
async fn authenticate_publickey_negotiated(
    handle: &mut russh::client::Handle<ClientHandler>,
    user: &str,
    key: Arc<russh::keys::PrivateKey>,
) -> Result<bool, SshError> {
    let candidates = rsa_hash_candidates(handle, key.algorithm()).await;
    for hash_alg in candidates {
        let signed = PrivateKeyWithHashAlg::new(Arc::clone(&key), hash_alg);
        let res = handle
            .authenticate_publickey(user, signed)
            .await
            .map_err(|e| SshError::Auth(e.to_string()))?;
        if res.success() {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Try the configured authentication method.
async fn authenticate(
    handle: &mut russh::client::Handle<ClientHandler>,
    user: &str,
    auth: SshAuthInput,
) -> Result<bool, SshError> {
    // C6: which method is attempted, not any secret material.
    #[cfg(debug_assertions)]
    {
        let method = match &auth {
            SshAuthInput::Password(_) => "password",
            SshAuthInput::Key { .. } => "key",
            SshAuthInput::KeyMaterial { .. } => "key-material",
            SshAuthInput::Agent => "agent",
            SshAuthInput::KeyboardInteractive { .. } => "kbd-interactive",
        };
        tracing::debug!(username = %user, method, "ssh: auth method attempt");
    }

    match auth {
        SshAuthInput::Password(secret) => {
            let password = String::from_utf8_lossy(secret.expose()).into_owned();
            let res = handle
                .authenticate_password(user, password)
                .await
                .map_err(|e| SshError::Auth(e.to_string()))?;
            match res {
                russh::client::AuthResult::Success => Ok(true),
                russh::client::AuthResult::Failure {
                    remaining_methods,
                    partial_success: false,
                } if remaining_methods.contains(&russh::MethodKind::KeyboardInteractive) => {
                    let handler = PasswordChallengeHandler {
                        password: secret,
                        answered: AtomicBool::new(false),
                    };
                    keyboard_interactive_auth(handle, user, &handler).await
                }
                russh::client::AuthResult::Failure { .. } => Ok(false),
            }
        }
        SshAuthInput::Key { path, passphrase } => {
            let pass = passphrase
                .as_ref()
                .map(|s| String::from_utf8_lossy(s.expose()).into_owned());
            let key = load_secret_key(&path, pass.as_deref()).map_err(|e| {
                // C9: path is a filesystem location, not secret material
                // fine to log. The key bytes/passphrase never are.
                tracing::warn!(path = %path.display(), error = %e, "ssh: key load failed");
                SshError::Key(e.to_string())
            })?;
            authenticate_publickey_negotiated(handle, user, Arc::new(key)).await
        }
        // a stored credential's key material, fetched from the keychain
        // (no path on disk — decode the PEM text directly).
        SshAuthInput::KeyMaterial {
            key_pem,
            passphrase,
        } => {
            let pem = String::from_utf8_lossy(key_pem.expose()).into_owned();
            let pass = passphrase
                .as_ref()
                .map(|s| String::from_utf8_lossy(s.expose()).into_owned());
            let key = decode_secret_key(&pem, pass.as_deref()).map_err(|e| {
                // C9: no path (there is none) and NEVER the PEM text.
                tracing::warn!(error = %e, "ssh: key load failed");
                SshError::Key(e.to_string())
            })?;
            authenticate_publickey_negotiated(handle, user, Arc::new(key)).await
        }
        // ssh-agent: Unix reaches it via the domain socket in `SSH_AUTH_SOCK`;
        // Windows via the OpenSSH agent named pipe. Either way, an
        // absent/unreachable agent fails soft to `SshError::Auth` — never a
        // panic — so the caller sees a clear error instead of a hang.
        #[cfg(unix)]
        SshAuthInput::Agent => {
            let mut agent = russh::keys::agent::client::AgentClient::connect_env()
                .await
                .map_err(|e| {
                    tracing::warn!(error = %e, "ssh: agent unavailable");
                    SshError::Auth(format!("agent: {e}"))
                })?;
            try_agent_identities(handle, user, &mut agent).await
        }
        #[cfg(windows)]
        SshAuthInput::Agent => {
            let mut agent = russh::keys::agent::client::AgentClient::connect_named_pipe(
                WINDOWS_OPENSSH_AGENT_PIPE,
            )
            .await
            .map_err(|e| {
                tracing::warn!(error = %e, "ssh: agent unavailable");
                SshError::Auth(format!("agent: {e}"))
            })?;
            try_agent_identities(handle, user, &mut agent).await
        }
        #[cfg(not(any(unix, windows)))]
        SshAuthInput::Agent => Err(SshError::Auth(
            "ssh-agent authentication is not yet supported on this platform".to_owned(),
        )),
        SshAuthInput::KeyboardInteractive { handler } => {
            keyboard_interactive_auth(handle, user, handler.as_ref()).await
        }
    }
}

/// The Windows OpenSSH agent's well-known named pipe path. The
/// service listens here when `ssh-agent` is running (Services.msc /
/// `Set-Service ssh-agent -StartupType Automatic`).
#[cfg(windows)]
const WINDOWS_OPENSSH_AGENT_PIPE: &str = r"\\.\pipe\openssh-ssh-agent";

/// Walk the agent's identities, trying each against the server in turn.
/// Shared between the Unix (`SSH_AUTH_SOCK`) and Windows (named-pipe)
/// transports — only how `agent` was connected differs.
async fn try_agent_identities<S>(
    handle: &mut russh::client::Handle<ClientHandler>,
    user: &str,
    agent: &mut russh::keys::agent::client::AgentClient<S>,
) -> Result<bool, SshError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send,
{
    let identities = agent
        .request_identities()
        .await
        .map_err(|e| SshError::Auth(format!("agent identities: {e}")))?;
    for id in identities {
        if let russh::keys::agent::AgentIdentity::PublicKey { key, .. } = id {
            // BUG-ssh-rsa-sha2: agent-held RSA keys need the same SHA-2
            // negotiation as local keys. The agent protocol (RFC 8332 /
            // draft-miller-ssh-agent) signs with whatever `hash_alg` we ask
            // for via signature-request flags, so the fix is the same
            // candidate list — just handed to the agent instead of signed
            // in-process.
            let candidates = rsa_hash_candidates(handle, key.algorithm()).await;
            let mut authenticated = false;
            for hash_alg in candidates {
                let res = handle
                    .authenticate_publickey_with(user, key.clone(), hash_alg, agent)
                    .await
                    .map_err(|e| SshError::Auth(format!("agent auth: {e}")))?;
                if res.success() {
                    authenticated = true;
                    break;
                }
            }
            if authenticated {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// Drive the keyboard-interactive challenge/response exchange: start the
/// method, then answer each `InfoRequest` round via `handler` until the
/// server reports success/failure or the round cap is hit. A round with zero
/// prompts (a valid but unusual server behavior) is answered with zero
/// responses rather than treated as an error — fail soft, never panic, on
/// malformed or empty challenges.
async fn keyboard_interactive_auth(
    handle: &mut russh::client::Handle<ClientHandler>,
    user: &str,
    handler: &dyn KbdInteractiveHandler,
) -> Result<bool, SshError> {
    use russh::client::KeyboardInteractiveAuthResponse as Resp;

    let mut response = handle
        .authenticate_keyboard_interactive_start(user, None)
        .await
        .map_err(|e| SshError::Auth(format!("keyboard-interactive: {e}")))?;

    for round in 0..MAX_KBD_INTERACTIVE_ROUNDS {
        match response {
            Resp::Success => return Ok(true),
            Resp::Failure { .. } => return Ok(false),
            Resp::InfoRequest {
                name,
                instructions,
                prompts,
            } => {
                let challenge = KbdInteractiveChallenge {
                    name,
                    instructions,
                    prompts: prompts
                        .into_iter()
                        .map(|p| KbdInteractivePrompt {
                            text: p.prompt,
                            echo: p.echo,
                        })
                        .collect(),
                };
                // C10: round/prompt-count/name only - NEVER the prompt
                // text or the user's answers.
                tracing::debug!(
                    round,
                    prompt_count = challenge.prompts.len(),
                    name = %challenge.name,
                    "ssh: kbd-interactive round"
                );
                let Some(answers) = handler.respond(&challenge) else {
                    // The user aborted the prompt: fail this auth method
                    // cleanly rather than sending a bogus response.
                    return Ok(false);
                };
                let responses: Vec<String> = align_answers(challenge.prompts.len(), answers)
                    .into_iter()
                    .map(|s| String::from_utf8_lossy(s.expose()).into_owned())
                    .collect();
                response = handle
                    .authenticate_keyboard_interactive_respond(responses)
                    .await
                    .map_err(|e| SshError::Auth(format!("keyboard-interactive: {e}")))?;
            }
        }
    }
    tracing::warn!(
        max = MAX_KBD_INTERACTIVE_ROUNDS,
        "ssh: kbd-interactive exceeded max rounds"
    );
    Err(SshError::Auth(
        "keyboard-interactive: too many challenge rounds".to_owned(),
    ))
}

/// Bidirectional pump: channel data → engine owner; outbound → channel.
#[allow(clippy::too_many_arguments)]
async fn pump(
    mut read_half: russh::ChannelReadHalf,
    write_half: russh::ChannelWriteHalf<russh::client::Msg>,
    out_rx: &mut TokioReceiver<Outbound>,
    status: &Arc<Mutex<SessionStatus>>,
    host: &str,
    shutdown_rx: &mut watch::Receiver<bool>,
    remote: &RemoteSender,
    initial_exit_code: Option<u32>,
) {
    let mut exit_code: Option<u32> = initial_exit_code;
    loop {
        tokio::select! {
            biased;
            changed = shutdown_rx.changed() => {
                let _ = changed;
                break;
            }
            incoming = read_half.wait() => match incoming {
                Some(russh::ChannelMsg::Data { data })
                | Some(russh::ChannelMsg::ExtendedData { data, .. }) => {
                    if !forward_remote_data(&data, status, shutdown_rx, remote).await {
                        break;
                    }
                }
                Some(russh::ChannelMsg::ExitStatus { exit_status }) => {
                    exit_code = Some(exit_status);
                }
                Some(russh::ChannelMsg::Eof) | Some(russh::ChannelMsg::Close) | None => break,
                Some(_) => {}
            },
            outbound = out_rx.recv() => match outbound {
                Some(Outbound::Data(chunk)) => {
                    let (bytes, credit) = chunk.into_parts();
                    if write_half.data_bytes(bytes).await.is_err() { break; }
                    drop(credit);
                }
                Some(Outbound::Resize { cols, rows }) => {
                    let _ = write_half.window_change(cols, rows, 0, 0).await;
                }
                None => {
                    // Engine owner shut down (out_tx dropped): close the channel.
                    let _ = write_half.eof().await;
                    break;
                }
            },
        }
    }

    // C15: a clean session end (server sent ExitStatus, or the channel
    // just closed) previously logged nothing at all - only C16's catch-all
    // covers failures. `exit_code` is `?`-debug-formatted since it's an
    // `Option<u32>`, not secret.
    tracing::info!(host, exit_code = ?exit_code, "ssh: session ended");

    let final_status = match exit_code {
        Some(code) => SessionStatus::Exited(ExitStatus {
            success: code == 0,
            code,
        }),
        None => SessionStatus::Disconnected,
    };
    if let Ok(mut s) = status.lock()
        && !matches!(*s, SessionStatus::Failed(_) | SessionStatus::ResourceLimit)
    {
        *s = final_status;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_challenge_only_answers_one_hidden_password_prompt() {
        for (text, echo, accepted) in [
            ("Password: ", false, true),
            (" password ", false, true),
            ("PASSWORD:", false, true),
            ("Password:", true, false),
            ("Verification code:", false, false),
            ("New password:", false, false),
        ] {
            let handler = PasswordChallengeHandler {
                password: Secret::from_string("test-secret".to_owned()),
                answered: AtomicBool::new(false),
            };
            let mut challenge = KbdInteractiveChallenge {
                name: String::new(),
                instructions: String::new(),
                prompts: vec![],
            };
            assert!(handler.respond(&challenge).unwrap().is_empty());
            challenge.prompts.push(KbdInteractivePrompt {
                text: text.to_owned(),
                echo,
            });
            let answers = handler.respond(&challenge);
            assert_eq!(answers.is_some(), accepted, "{text:?}, echo={echo}");
            if let Some(answers) = answers {
                assert_eq!(answers[0].expose(), b"test-secret");
                assert!(
                    handler.respond(&challenge).is_none(),
                    "never resend the password"
                );
            }
        }
        let handler = PasswordChallengeHandler {
            password: Secret::from_string("test-secret".to_owned()),
            answered: AtomicBool::new(false),
        };
        let challenge = KbdInteractiveChallenge {
            name: String::new(),
            instructions: String::new(),
            prompts: vec![
                KbdInteractivePrompt {
                    text: "Password:".to_owned(),
                    echo: false,
                },
                KbdInteractivePrompt {
                    text: "OTP:".to_owned(),
                    echo: false,
                },
            ],
        };
        assert!(handler.respond(&challenge).is_none());
    }

    /// A programmatic verifier for tests: always returns the configured decision
    /// and records what it was asked about.
    struct FixedVerifier {
        decision: HostKeyDecision,
        seen: Mutex<Vec<HostKeyInfo>>,
    }

    impl FixedVerifier {
        fn new(decision: HostKeyDecision) -> Arc<Self> {
            Arc::new(Self {
                decision,
                seen: Mutex::new(Vec::new()),
            })
        }
    }

    impl HostKeyVerifier for FixedVerifier {
        fn decide(&self, info: &HostKeyInfo) -> HostKeyDecision {
            self.seen.lock().unwrap().push(info.clone());
            self.decision
        }
    }

    // Two distinct, valid ed25519 public keys (generated by ssh-keygen; comment
    // stripped — server keys have none, and known_hosts round-trips drop it).
    const PUBKEY_A: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJUY/4JXWLBxpLza/TsG3MKndev7hC98QFUH9ZG8Dykw";
    const PUBKEY_B: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJnchvzC0kIY3cGhATTU9WSu00D0lUSq/uGsIUo+66tM";

    fn pubkey(openssh: &str) -> PublicKey {
        PublicKey::from_openssh(openssh).expect("valid test pubkey")
    }

    #[test]
    fn terminal_session_is_object_safe() {
        fn assert_obj_safe<T: TerminalSession>() {}
        assert_obj_safe::<SshTerminalSession>();
        let _: Option<Box<dyn TerminalSession>> = None;
    }

    #[test]
    fn unknown_host_accept_stores_in_conman_only() {
        let pubkey = pubkey(PUBKEY_A);

        let dir = std::env::temp_dir().join(format!("conman-kh-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let conman = dir.join("known_hosts");
        let user = dir.join("user_known_hosts");
        let _ = std::fs::remove_file(&conman);
        let _ = std::fs::write(&user, ""); // empty user store

        let kh = KnownHosts::with_paths(conman.clone(), Some(user.clone()));
        let v = FixedVerifier::new(HostKeyDecision::Accept);

        // Unknown -> prompted, accepted, stored in ConMan store.
        assert!(kh.verify("10.0.0.5", 22, &pubkey, &*v));
        assert_eq!(
            v.seen.lock().unwrap()[0].situation,
            HostKeySituation::Unknown
        );
        assert!(
            conman.exists(),
            "accepted key should be written to ConMan store"
        );
        // User store untouched (still empty).
        assert_eq!(std::fs::read_to_string(&user).unwrap(), "");

        // Now it's a known match -> accepted with NO prompt.
        let v2 = FixedVerifier::new(HostKeyDecision::Reject);
        assert!(kh.verify("10.0.0.5", 22, &pubkey, &*v2));
        assert!(v2.seen.lock().unwrap().is_empty(), "match must not prompt");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mismatch_is_detected_and_can_be_rejected() {
        let key_a = pubkey(PUBKEY_A);
        let key_b = pubkey(PUBKEY_B);

        let dir = std::env::temp_dir().join(format!("conman-kh2-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let conman = dir.join("known_hosts");
        let _ = std::fs::remove_file(&conman);

        let kh = KnownHosts::with_paths(conman.clone(), None);
        // Seed ConMan store with key A.
        learn_known_hosts_path("host.test", 22, &key_a, &conman).unwrap();

        // Present key B -> mismatch; reject.
        let v = FixedVerifier::new(HostKeyDecision::Reject);
        assert!(!kh.verify("host.test", 22, &key_b, &*v));
        match &v.seen.lock().unwrap()[0].situation {
            HostKeySituation::Mismatch { source, .. } => {
                assert_eq!(*source, KnownHostSource::ConManStore);
            }
            other => panic!("expected mismatch, got {other:?}"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn hashed_user_known_host_still_matches_without_prompting() {
        let dir = tempfile::tempdir().unwrap();
        let conman = dir.path().join("known_hosts");
        let user = dir.path().join("user_known_hosts");
        let base64 = "AAAAC3NzaC1lZDI1NTE5AAAAILIG2T/B0l0gaqj3puu510tu9N1OkQ4znY3LYuEm5zCF";
        std::fs::write(
            &user,
            format!(
                "|1|O33ESRMWPVkMYIwJ1Uw+n877jTo=|nuuC5vEqXlEZ/8BXQR7m619W6Ak= ssh-ed25519 {base64}\n"
            ),
        )
        .unwrap();
        let verifier = FixedVerifier::new(HostKeyDecision::Reject);
        let known_hosts = KnownHosts::with_paths(conman.clone(), Some(user.clone()));

        assert!(known_hosts.verify(
            "example.com",
            22,
            &pubkey(&format!("ssh-ed25519 {base64}")),
            &*verifier
        ));
        assert!(verifier.seen.lock().unwrap().is_empty());
    }

    #[test]
    fn oversized_or_unreadable_trust_file_fails_closed_without_prompt() {
        let dir = tempfile::tempdir().unwrap();
        let conman = dir.path().join("known_hosts");
        let user = dir.path().join("user_known_hosts");
        std::fs::write(&conman, "").unwrap();
        std::fs::write(&user, vec![b'#'; MAX_KNOWN_HOSTS_FILE_BYTES + 1]).unwrap();
        let verifier = FixedVerifier::new(HostKeyDecision::Accept);
        let known_hosts = KnownHosts::with_paths(conman.clone(), Some(user.clone()));

        assert!(!known_hosts.verify("host.test", 22, &pubkey(PUBKEY_A), &*verifier));
        assert!(verifier.seen.lock().unwrap().is_empty());

        std::fs::write(&user, "host.test ssh-ed25519 not-base64\n").unwrap();
        let verifier = FixedVerifier::new(HostKeyDecision::Accept);
        let known_hosts = KnownHosts::with_paths(conman, Some(user));
        assert!(!known_hosts.verify("host.test", 22, &pubkey(PUBKEY_A), &*verifier));
        assert!(verifier.seen.lock().unwrap().is_empty());

        let unreadable = dir.path().join("is-a-directory");
        std::fs::create_dir(&unreadable).unwrap();
        let verifier = FixedVerifier::new(HostKeyDecision::Accept);
        let known_hosts = KnownHosts::with_paths(unreadable, None);
        assert!(!known_hosts.verify("host.test", 22, &pubkey(PUBKEY_A), &*verifier));
        assert!(verifier.seen.lock().unwrap().is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn symlink_trust_file_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        let link = dir.path().join("known_hosts");
        std::fs::write(&target, "").unwrap();
        std::os::unix::fs::symlink(target, link.clone()).unwrap();
        let verifier = FixedVerifier::new(HostKeyDecision::Accept);
        let known_hosts = KnownHosts::with_paths(link, None);

        assert!(!known_hosts.verify("host.test", 22, &pubkey(PUBKEY_A), &*verifier));
        assert!(verifier.seen.lock().unwrap().is_empty());
    }

    #[test]
    fn accepted_key_is_not_written_when_replacement_would_exceed_cap() {
        let dir = tempfile::tempdir().unwrap();
        let conman = dir.path().join("known_hosts");
        std::fs::write(&conman, vec![b'#'; MAX_KNOWN_HOSTS_FILE_BYTES]).unwrap();
        let verifier = FixedVerifier::new(HostKeyDecision::Accept);
        let known_hosts = KnownHosts::with_paths(conman.clone(), None);

        assert!(!known_hosts.verify("host.test", 22, &pubkey(PUBKEY_A), &*verifier));
        assert_eq!(
            std::fs::metadata(&conman).unwrap().len(),
            MAX_KNOWN_HOSTS_FILE_BYTES as u64
        );
        assert_eq!(verifier.seen.lock().unwrap().len(), 1);
    }

    #[test]
    fn accepted_conman_mismatch_replaces_old_key_and_is_silent_next_time() {
        let key_a = pubkey(PUBKEY_A);
        let key_b = pubkey(PUBKEY_B);
        let dir = tempfile::tempdir().unwrap();
        let conman = dir.path().join("known_hosts");
        let user = dir.path().join("user_known_hosts");
        std::fs::write(&user, format!("host.test {PUBKEY_A}\n")).unwrap();
        learn_known_hosts_path("host.test", 22, &key_a, &conman).unwrap();

        let kh = KnownHosts::with_paths(conman.clone(), Some(user.clone()));
        let accept = FixedVerifier::new(HostKeyDecision::Accept);
        assert!(kh.verify("host.test", 22, &key_b, &*accept));

        let reject = FixedVerifier::new(HostKeyDecision::Reject);
        assert!(
            kh.verify("host.test", 22, &key_b, &*reject),
            "the replacement in ConMan's store must win before the read-only user mismatch"
        );
        assert!(reject.seen.lock().unwrap().is_empty());
        assert_eq!(
            std::fs::read_to_string(&user).unwrap(),
            format!("host.test {PUBKEY_A}\n"),
            "ConMan must never rewrite the user's OpenSSH trust store"
        );

        let stored = std::fs::read_to_string(&conman).unwrap();
        assert!(stored.contains(PUBKEY_B));
        assert!(!stored.contains(PUBKEY_A));
    }

    #[test]
    fn accepted_host_key_is_rejected_when_conman_store_cannot_persist_it() {
        let key = pubkey(PUBKEY_A);
        let dir = tempfile::tempdir().unwrap();
        let blocked_parent = dir.path().join("not-a-directory");
        std::fs::write(&blocked_parent, "occupied").unwrap();
        let kh = KnownHosts::with_paths(blocked_parent.join("known_hosts"), None);
        let accept = FixedVerifier::new(HostKeyDecision::Accept);

        assert!(
            !kh.verify("host.test", 22, &key, &*accept),
            "Accept means accept and remember; storage failure must not be reported as trusted"
        );
    }

    // Keyboard-interactive prompt-collection model.

    /// N prompts (with echo flags preserved) map to N answers, and a
    /// mismatched-length handler response is padded/truncated rather than
    /// desyncing the exchange or panicking.
    #[test]
    fn kbd_interactive_prompts_map_to_one_answer_each() {
        let challenge = KbdInteractiveChallenge {
            name: "Two-factor".to_owned(),
            instructions: "Enter your password and code".to_owned(),
            prompts: vec![
                KbdInteractivePrompt {
                    text: "Password: ".to_owned(),
                    echo: false,
                },
                KbdInteractivePrompt {
                    text: "Verification code: ".to_owned(),
                    echo: true,
                },
            ],
        };
        assert_eq!(challenge.prompts.len(), 2);
        assert!(!challenge.prompts[0].echo, "password prompt must not echo");
        assert!(challenge.prompts[1].echo, "OTP prompt may echo");

        // Exact-length answers pass through unchanged.
        let exact = align_answers(
            challenge.prompts.len(),
            vec![
                Secret::from_string("hunter2".to_owned()),
                Secret::from_string("123456".to_owned()),
            ],
        );
        assert_eq!(exact.len(), 2);

        // A short handler response is padded with empty secrets, never panics.
        let short = align_answers(3, vec![Secret::from_string("only-one".to_owned())]);
        assert_eq!(short.len(), 3);
        assert_eq!(short[1].expose(), b"");
        assert_eq!(short[2].expose(), b"");

        // A long handler response is truncated to the expected count.
        let long = align_answers(
            1,
            vec![
                Secret::from_string("a".to_owned()),
                Secret::from_string("b".to_owned()),
            ],
        );
        assert_eq!(long.len(), 1);

        // Zero prompts (a malformed/empty challenge) map to zero answers,
        // never a panic.
        let empty = align_answers(0, vec![]);
        assert!(empty.is_empty());
    }

    #[test]
    fn ssh_auth_input_debug_never_prints_secret_material() {
        let password = SshAuthInput::Password(Secret::from_string("hunter2".to_owned()));
        assert!(!format!("{password:?}").contains("hunter2"));

        let key_material = SshAuthInput::KeyMaterial {
            key_pem: Secret::from_string("-----BEGIN OPENSSH PRIVATE KEY-----".to_owned()),
            passphrase: None,
        };
        assert!(!format!("{key_material:?}").contains("BEGIN OPENSSH"));
    }

    #[test]
    fn build_client_config_defaults_unchanged_when_keepalive_none() {
        let default = russh::client::Config::default();
        let settings = SshSettings::new(
            "example.test",
            22,
            "alice",
            cm_core::SshAuthMethod::Password,
        );
        let built = build_client_config(&settings, None).expect("default settings valid");
        assert_eq!(built.keepalive_interval, default.keepalive_interval);
        assert_eq!(built.keepalive_interval, None);
        assert_eq!(built.keepalive_max, default.keepalive_max);
        assert_eq!(built.keepalive_max, 3);

        // Even with a test override supplied, `keepalive_secs: None` keeps
        // keepalive disabled so defaults stay untouched.
        let built_with_override = build_client_config(&settings, Some(Duration::from_millis(50)))
            .expect("default settings valid");
        assert_eq!(built_with_override.keepalive_interval, None);
        assert_eq!(built_with_override.keepalive_max, default.keepalive_max);
    }

    #[test]
    fn build_client_config_sets_interval_and_rejects_out_of_range() {
        let default = russh::client::Config::default();
        let min_settings = SshSettings::new(
            "example.test",
            22,
            "alice",
            cm_core::SshAuthMethod::Password,
        )
        .with_keepalive_secs(Some(SshSettings::KEEPALIVE_MIN_SECS));
        let built_min = build_client_config(&min_settings, None).expect("min keepalive valid");
        assert_eq!(
            built_min.keepalive_interval,
            Some(Duration::from_secs(u64::from(
                SshSettings::KEEPALIVE_MIN_SECS
            )))
        );
        assert_eq!(built_min.keepalive_max, default.keepalive_max);

        let max_settings = SshSettings::new(
            "example.test",
            22,
            "alice",
            cm_core::SshAuthMethod::Password,
        )
        .with_keepalive_secs(Some(SshSettings::KEEPALIVE_MAX_SECS));
        let built_max = build_client_config(&max_settings, None).expect("max keepalive valid");
        assert_eq!(
            built_max.keepalive_interval,
            Some(Duration::from_secs(u64::from(
                SshSettings::KEEPALIVE_MAX_SECS
            )))
        );

        let built_override = build_client_config(&min_settings, Some(Duration::from_millis(100)))
            .expect("override valid when keepalive_secs is valid");
        assert_eq!(
            built_override.keepalive_interval,
            Some(Duration::from_millis(100))
        );

        for invalid in [
            0,
            SshSettings::KEEPALIVE_MIN_SECS - 1,
            SshSettings::KEEPALIVE_MAX_SECS + 1,
        ] {
            let mut bad = SshSettings::new(
                "example.test",
                22,
                "alice",
                cm_core::SshAuthMethod::Password,
            );
            bad.keepalive_secs = Some(invalid);
            assert!(
                matches!(
                    build_client_config(&bad, Some(Duration::from_millis(100))),
                    Err(SshError::Connect(_))
                ),
                "expected invalid keepalive {invalid} to be rejected even with override"
            );
        }
    }

    #[test]
    fn prepare_startup_command_normalizes_appends_cr_and_rejects_invalid() {
        let mut settings = SshSettings::new(
            "example.test",
            22,
            "alice",
            cm_core::SshAuthMethod::Password,
        );
        assert_eq!(prepare_startup_command(&settings).unwrap(), None);

        settings.startup_command = Some(String::new());
        assert_eq!(prepare_startup_command(&settings).unwrap(), None);

        settings.startup_command = Some("echo ready".to_owned());
        assert_eq!(
            prepare_startup_command(&settings).unwrap(),
            Some(b"echo ready\r".to_vec())
        );

        let max_cmd = "a".repeat(SshSettings::STARTUP_COMMAND_MAX_BYTES);
        settings.startup_command = Some(max_cmd.clone());
        let mut expected_max = max_cmd.into_bytes();
        expected_max.push(b'\r');
        assert_eq!(
            prepare_startup_command(&settings).unwrap(),
            Some(expected_max)
        );

        let secret_newline = "DO_NOT_ECHO_TOKEN\nsecond-line";
        settings.startup_command = Some(secret_newline.to_owned());
        let err = prepare_startup_command(&settings).unwrap_err();
        let msg = err.to_string();
        assert!(
            !msg.contains("DO_NOT_ECHO_TOKEN"),
            "error leaked command: {msg}"
        );

        let over_limit = format!(
            "DO_NOT_ECHO_OVER_{}",
            "x".repeat(SshSettings::STARTUP_COMMAND_MAX_BYTES)
        );
        settings.startup_command = Some(over_limit);
        let err = prepare_startup_command(&settings).unwrap_err();
        let msg = err.to_string();
        assert!(
            !msg.contains("DO_NOT_ECHO_OVER"),
            "error leaked command: {msg}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn write_startup_command_returns_channel_error_when_session_closed() {
        use std::process::Command;

        let dir = tempfile::tempdir().unwrap();
        let host_key_path = dir.path().join("hostkey");
        let status = Command::new("ssh-keygen")
            .args(["-t", "ed25519", "-N", "", "-q", "-f"])
            .arg(&host_key_path)
            .status()
            .expect("run ssh-keygen");
        assert!(status.success());
        let host_key = load_secret_key(&host_key_path, None).expect("load host key");

        let mut server_cfg = crate::test_support::SshServerConfig::new(host_key);
        server_cfg.accept_password = Some("pw".to_owned());
        let server = crate::test_support::LoopbackSshServer::spawn(server_cfg);

        struct AcceptAllHandler;
        impl russh::client::Handler for AcceptAllHandler {
            type Error = russh::Error;
            async fn check_server_key(
                &mut self,
                _: &russh::keys::PublicKeyOrCertificate,
            ) -> Result<bool, Self::Error> {
                Ok(true)
            }
        }

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let mut handle = russh::client::connect(
                Arc::new(russh::client::Config::default()),
                ("127.0.0.1", server.port),
                AcceptAllHandler,
            )
            .await
            .expect("connect loopback");
            assert!(
                handle
                    .authenticate_password("tester", "pw")
                    .await
                    .expect("auth")
                    .success()
            );
            let channel = handle.channel_open_session().await.expect("open session");
            let (mut read_half, write_half) = channel.split();
            handle
                .disconnect(russh::Disconnect::ByApplication, "close for test", "en")
                .await
                .expect("disconnect");
            // Wait until the background session task exits so `write_half.data_bytes`
            // hits a genuine `SendError` write failure.
            while read_half.wait().await.is_some() {}

            let status = Arc::new(Mutex::new(SessionStatus::Connecting));
            let (_shutdown_tx, mut shutdown_rx) = watch::channel(false);
            let (remote, _remote_rx) = remote::channel();
            let mut exit_code = None;
            let err = write_startup_command(
                &mut read_half,
                &write_half,
                b"SECRET_PAYLOAD_NEVER_LOG\r".to_vec(),
                "127.0.0.1",
                &status,
                &mut shutdown_rx,
                &remote,
                tokio::time::Instant::now() + Duration::from_secs(2),
                &mut exit_code,
            )
            .await
            .expect_err("closed channel write must fail");
            let msg = err.to_string();
            assert!(
                matches!(err, SshError::Channel(_)),
                "expected SshError::Channel, got {err:?}"
            );
            assert!(
                !msg.contains("SECRET_PAYLOAD_NEVER_LOG"),
                "error leaked startup command: {msg}"
            );
        });
    }
}
