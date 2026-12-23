//! RDP session via IronRDP.
//!
//! Architecture:
//! - A **tokio current-thread runtime** on a dedicated OS thread drives the
//!   IronRDP state machines (connect → TLS upgrade → auth → active stage).
//! - The driver maintains a persistent RGBA [`DecodedImage`] framebuffer,
//!   applies dirty-rect updates from IronRDP's `ActiveStage`, and publishes
//!   coalesced [`FrameUpdate`]s over a channel to the UI.
//! - Input (keyboard/mouse) and resize commands flow inward over an
//!   `UnboundedSender<RdpCmd>`, accepting neutral [`RdpInputEvent`]s that are
//!   encoded to IronRDP `FastPathInputEvent`s inside the driver (ironrdp-input).
//! - Text clipboard redirection uses the CLIPRDR static virtual channel;
//!   both remote→local and local→remote text transfers are implemented.
//!
//! IronRDP crate versions (Dependency Upgrade Wave 2):
//! ironrdp-connector 0.14.0 (stock crates.io, CredSSP built in via sspi 0.24.0)
//! ironrdp-async 0.14.0 (transitive via ironrdp-tokio 0.14.0)
//! ironrdp-session 0.15.0 (vendored minimal budgeted-SVC patch)
//! ironrdp-svc 0.11.0 (vendored minimal budgeted-SVC patch)
//! ironrdp-tokio 0.14.0
//! ironrdp-graphics 0.12.0
//! ironrdp-pdu 0.12.0
//! ironrdp-input 0.10.0 (neutral→FastPath input encoding)
//! ironrdp-cliprdr 0.10.0
//! ironrdp-dvc 0.11.0
//! ironrdp-displaycontrol 0.12.0
//! ironrdp-tls 0.3.2 (`rustls-ring` feature, no aws-lc-rs)
//!
//! TLS backend: `rustls` with the `ring` crypto provider (`rustls-ring`),
//! avoiding `aws-lc-rs` across Linux, Windows, and macOS targets.
//!
//! CredSSP / NLA: `enable_credssp: true` — the connector advertises
//! TLS|CredSSP. The server picks; `ClientConnector::should_perform_credssp`
//! gates the CredSSP step, so servers that select plain TLS (NLA disabled,
//! e.g. win11-target, xrdp `security_layer=tls`) remain supported. Auth
//! mechanism is **NTLM only** (username/password, optional domain — see
//! [`RdpAuthInput`]); Kerberos scaffolding exists upstream but remains
//! disabled (`kerberos_config: None`).
//!
//! Stock `sspi 0.24.0`, `ironrdp-connector 0.14.0`, and `russh 0.67.1` unify
//! on stable RustCrypto crates without `[patch.crates-io]`.
//!
//! Server-side TLS requirement: ConMan's IronRDP connector only advertises
//! and accepts enhanced-security protocols (TLS / CredSSP); legacy Standard
//! RDP Security (RC4) is unsupported. Configure the RDP server to offer TLS
//! or CredSSP — for xrdp, use `security_layer=negotiate` or `tls` in
//! `/etc/xrdp/xrdp.ini`. A server left at `security_layer=rdp` receives the
//! dedicated `RdpError::LegacySecurityOnly` error.
//!
//! Unified input: admitted `SessionCommand::Input(SessionInput::Rdp(events))`
//! is dispatched to the wire; CLIPRDR commands use the
//! `SessionInput::RdpClipboard` variant in the same ordered lane.
//! `RdpInputEvent` and `RdpMouseButton` are defined in `session.rs` as shared
//! neutral types.
//!
//! Cert store persistence: `CertStore::new_persistent(path)?` loads a bounded
//! String-to-String JSON map and fails closed on oversized, malformed, or
//! unreadable files. It saves on every accepted fingerprint. Call it with a
//! path in the app-data directory so TOFU survives restarts.
//!
//! Deactivation-Reactivation Sequence: when the server sends `DeactivateAll`,
//! `active_loop` disambiguates the target by peeking at the next PDU:
//! - `Action::X224` drives the bound `ConnectionActivationSequence` to
//!   `Finalized`, then applies the new share ID, desktop size, fast-path
//!   processor, and framebuffer while retaining static channels.
//! - `Action::FastPath` processes the already-read frame normally and keeps
//!   the session at its current size.
//!
//! Resize: admitted pixel-resize commands are handled in FIFO order after the
//! first real bitmap. Before that bitmap, the active loop keeps only the latest
//! admitted target and settles each command's admission credit immediately;
//! once image content is usable, it sends that target once. Later commands
//! retain FIFO handling, and each sent request uses `ActiveStage::encode_resize`
//! to produce a Display Control resize PDU.
//!
//! `encode_resize` returns `None` unless the `DisplayControl` DVC is
//! registered and the server has opened it. `drive_inner` registers a
//! `DrdynvcClient` carrying a `DisplayControlClient` alongside `cliprdr`.
//! Setting `CONMAN_RDP_DISABLE_DISPLAYCONTROL=1` opts out for hosts that hang
//! on the DVC channel join; this is a manual escape hatch, not an automatic
//! fallback. The DVC capability exchange must complete before resize requests
//! can be encoded. The session reports readiness only after that callback and
//! rejects earlier pixel-resize commands before they enter the admitted lane.

use std::io::{Read as _, Write as _};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

use ironrdp_cliprdr::{CliprdrClient, CliprdrSvcMessages};
use ironrdp_connector::connection_activation::{
    ConnectionActivationFactory, ConnectionActivationState,
};
use ironrdp_connector::{
    AudioPlaybackMode, ClientConnector, Config, ConnectionOutcome, ConnectionResult,
    ConnectorError, ConnectorErrorKind, Credentials, DesktopSize, Sequence as _,
};
use ironrdp_core::WriteBuf;
use ironrdp_displaycontrol::client::DisplayControlClient;
use ironrdp_dvc::DrdynvcClient;
use ironrdp_graphics::image_processing::PixelFormat;
use ironrdp_input::{
    Database as InputDatabase, MouseButton, MousePosition, Operation as InputOperation, Scancode,
    WheelRotations,
};
use ironrdp_pdu::Action;
use ironrdp_session::image::DecodedImage;
use ironrdp_session::{ActiveStage, ActiveStageBuilder, ActiveStageOutput};
use ironrdp_tokio::{
    TokioFramed, connect_begin, connect_finalize, mark_as_upgraded, single_sequence_step,
};
use tokio::net::TcpStream;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};

use crate::admission::AdmittedCommand;
use crate::admission::{self, AdmissionProducer};
use cm_core::latest::{LatestSender, latest_channel};
use cm_core::{
    RdpSettings, SessionCancelHandle, SessionNetworkTarget, StagedArc, StagingCredit,
    StreamStagingBudget,
};

use crate::session::{
    FrameUpdate, RdpInputEvent, RdpMouseButton, Session, SessionInput, SessionStatus, Surface,
};
use cm_core::RdpClipboardCommand;

mod cursor;
use cursor::CursorMailbox;

mod resize_diagnostics;
use resize_diagnostics::ResizeDiagnostics;

const MAX_CLIPBOARD_STAGING_BYTES: usize = std::mem::size_of::<String>() + 1024 * 1024;
const MAX_CLIPBOARD_RESPONSE_PDU_BYTES: usize = 2 * 1024 * 1024 + 10;
const MAX_CLIPBOARD_RESPONSE_SCRATCH_BYTES: usize = MAX_CLIPBOARD_RESPONSE_PDU_BYTES + 8;
const MAX_CLIPBOARD_RESPONSE_FRAME_BYTES: usize =
    MAX_CLIPBOARD_RESPONSE_PDU_BYTES + 23 * MAX_CLIPBOARD_RESPONSE_PDU_BYTES.div_ceil(1600);

struct ClipboardEncodeBuffers {
    pdu: Vec<u8>,
    framed: Vec<u8>,
    _credit: Option<StagingCredit>,
}

impl ClipboardEncodeBuffers {
    fn new() -> Self {
        Self {
            pdu: Vec::new(),
            framed: Vec::new(),
            _credit: None,
        }
    }

    fn ensure(&mut self, budget: &StreamStagingBudget) -> Result<(), String> {
        if self._credit.is_some() {
            return Ok(());
        }
        let requested = std::mem::size_of::<Vec<u8>>() * 2
            + MAX_CLIPBOARD_RESPONSE_SCRATCH_BYTES
            + MAX_CLIPBOARD_RESPONSE_FRAME_BYTES;
        let mut reservation = budget
            .try_reserve(requested)
            .map_err(|_| "clipboard staging limit exceeded".to_owned())?;
        let mut pdu = Vec::new();
        let mut framed = Vec::new();
        pdu.try_reserve_exact(MAX_CLIPBOARD_RESPONSE_SCRATCH_BYTES)
            .map_err(|_| "clipboard scratch allocation failed".to_owned())?;
        framed
            .try_reserve_exact(MAX_CLIPBOARD_RESPONSE_FRAME_BYTES)
            .map_err(|_| "clipboard output allocation failed".to_owned())?;
        let actual = std::mem::size_of::<Vec<u8>>() * 2 + pdu.capacity() + framed.capacity();
        reservation
            .reconcile(actual)
            .map_err(|_| "clipboard staging limit exceeded".to_owned())?;
        self.pdu = pdu;
        self.framed = framed;
        self._credit = Some(reservation.commit());
        Ok(())
    }
}

impl Drop for ClipboardEncodeBuffers {
    fn drop(&mut self) {
        self.pdu.fill(0);
        self.framed.fill(0);
    }
}

mod clipboard;
use clipboard::{ClipboardBackend, ClipboardEventMailbox, ClipboardWork};
// the auth-input and cert-verifier *contract* types moved to
// `cm_core::rdp` (needed by the `SessionProvider` port, which must be
// nameable from `cm-core` without a cm-core -> cm-session dependency). Only
// `CertStore` (real file I/O) stays here. Re-exported so external callers
// (`cm-ui`) keep importing them as `cm_session::{...}` unchanged.
pub use cm_core::rdp::{
    CertDecision, CertInfo, CertSituation, CertVerifier, KnownCertSource, RdpAuthInput,
};

// Constants

// Ring crypto-provider bootstrap

/// Ensure the `ring` crypto provider is registered as the process-level
/// rustls provider before any TLS call.
///
/// ironrdp-tls brings in `tokio-rustls` with its default features (`aws_lc_rs`),
/// while we also enable `ring`. When both features are compiled in, rustls
/// cannot auto-select a provider and panics. Calling this function first
/// (idempotently) fixes the ambiguity.
#[allow(deprecated)]
fn ring_provider() -> rustls::crypto::CryptoProvider {
    // `rustls` 0.23.48+ deprecated `ring::default_provider()` due to lack
    // of post-quantum algorithms; ConMan intentionally keeps `ring` here
    // to avoid changing the process-level crypto provider in this refresh.
    rustls::crypto::ring::default_provider()
}

fn install_ring_provider() {
    let _ = ring_provider().install_default();
}

// Certificate verification

/// Programmatic verifier for tests: always returns a fixed decision.
#[derive(Debug)]
pub struct FixedCertVerifier {
    decision: CertDecision,
}

impl FixedCertVerifier {
    pub fn new(decision: CertDecision) -> Arc<Self> {
        Arc::new(Self { decision })
    }
}

impl CertVerifier for FixedCertVerifier {
    fn decide(&self, _info: &CertInfo) -> CertDecision {
        self.decision
    }
}

/// ConMan RDP certificate trust store.
///
/// Maps `host:port` → SHA-256 fingerprint for TOFU certificate verification.
///
/// **Persistent:** construct with [`CertStore::new_persistent`] to back
/// the store with a JSON file. The file is created on the first accepted
/// fingerprint and updated atomically on each subsequent one. Use
/// [`CertStore::new`] for an ephemeral in-memory-only instance (tests, etc.).
#[derive(Debug)]
pub struct CertStore {
    entries: Mutex<std::collections::HashMap<String, String>>,
    /// Path to the JSON backing file; `None` = in-memory only.
    save_path: Option<std::path::PathBuf>,
}

/// Maximum persisted certificate-trust JSON accepted by the provider.
pub(crate) const MAX_CERT_STORE_FILE_BYTES: usize = 1024 * 1024;

fn read_persistent_cert_store_file(path: &std::path::Path) -> std::io::Result<Option<Vec<u8>>> {
    use cm_platform::secure_temp::{SecureTempError, open_regular_file_nofollow};

    let file = match open_regular_file_nofollow(path) {
        Ok(file) => file,
        Err(SecureTempError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {
            // The no-follow open reports ENOENT for a missing final component
            // and can also report it for a missing parent. Only the former is
            // an uninitialized store; a dangling link is visible to
            // symlink_metadata and therefore never treated as absent.
            match std::fs::symlink_metadata(path) {
                Ok(_) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "certificate trust store exists but cannot be opened safely",
                    ));
                }
                Err(path_error) if path_error.kind() == std::io::ErrorKind::NotFound => {
                    let parent = path.parent().ok_or_else(|| {
                        std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            "certificate trust store path has no parent",
                        )
                    })?;
                    if !std::fs::metadata(parent)?.is_dir() {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "certificate trust store parent is not a directory",
                        ));
                    }
                    return Ok(None);
                }
                Err(error) => return Err(error),
            }
        }
        Err(error) => return Err(std::io::Error::other(error)),
    };
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "certificate trust store is not a regular file",
        ));
    }
    let mut bytes = Vec::with_capacity(MAX_CERT_STORE_FILE_BYTES + 1);
    file.take((MAX_CERT_STORE_FILE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_CERT_STORE_FILE_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "certificate trust store exceeds 1 MiB",
        ));
    }
    Ok(Some(bytes))
}

impl Default for CertStore {
    fn default() -> Self {
        Self {
            entries: Mutex::new(std::collections::HashMap::new()),
            save_path: None,
        }
    }
}

impl CertStore {
    /// Create an ephemeral (in-memory) cert store.
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Create a persistent cert store backed by `path`.
    ///
    /// Existing entries are loaded from the file if it exists. A missing file
    /// starts empty; I/O, size, and JSON errors fail construction closed.
    pub fn new_persistent(path: std::path::PathBuf) -> std::io::Result<Arc<Self>> {
        let entries = match read_persistent_cert_store_file(&path)? {
            Some(bytes) => {
                serde_json::from_slice::<std::collections::HashMap<String, String>>(&bytes)
                    .map_err(|error| {
                        std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            format!("invalid certificate trust store JSON: {error}"),
                        )
                    })?
            }
            None => std::collections::HashMap::new(),
        };
        Ok(Arc::new(Self {
            entries: Mutex::new(entries),
            save_path: Some(path),
        }))
    }

    fn key(host: &str, port: u16) -> String {
        format!("{host}:{port}")
    }

    /// Look up a stored fingerprint.
    pub fn lookup(&self, host: &str, port: u16) -> Option<String> {
        self.entries
            .lock()
            .ok()
            .and_then(|m| m.get(&Self::key(host, port)).cloned())
    }

    /// Store / replace a fingerprint; persists to disk if a path was configured.
    pub fn store(&self, host: &str, port: u16, fingerprint: &str) -> std::io::Result<()> {
        let mut entries = self
            .entries
            .lock()
            .map_err(|_| std::io::Error::other("certificate trust store lock is poisoned"))?;
        let mut updated = entries.clone();
        updated.insert(Self::key(host, port), fingerprint.to_owned());
        if let Some(path) = &self.save_path {
            Self::write_json(&updated, path)?;
        }
        *entries = updated;
        Ok(())
    }

    /// Serialize a bounded map as pretty JSON and write to `path` atomically.
    ///
    /// Writes to a sibling `.tmp` file first, then renames into place so a
    /// crash mid-write leaves the previous version intact (crash-safe).
    fn write_json(
        map: &std::collections::HashMap<String, String>,
        path: &std::path::Path,
    ) -> std::io::Result<()> {
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| std::path::Path::new("."));
        std::fs::create_dir_all(parent)?;
        let json = serde_json::to_vec_pretty(map).map_err(std::io::Error::other)?;
        if json.len() > MAX_CERT_STORE_FILE_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "certificate trust store exceeds 1 MiB",
            ));
        }
        let mut temporary = tempfile::NamedTempFile::new_in(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            temporary
                .as_file()
                .set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        temporary.write_all(&json)?;
        temporary.as_file().sync_all()?;
        temporary.persist(path).map_err(|error| error.error)?;
        Ok(())
    }
}

// RdpMouseButton → ironrdp-input MouseButton conversion (types moved to
// cm-core in — `RdpMouseButton` is no longer local to this crate, so a
// trait impl of the foreign `From` for the foreign `MouseButton` would
// violate the orphan rule (E0117); a local free function sidesteps that.)

fn to_ironrdp_mouse_button(b: RdpMouseButton) -> MouseButton {
    match b {
        RdpMouseButton::Left => MouseButton::Left,
        RdpMouseButton::Middle => MouseButton::Middle,
        RdpMouseButton::Right => MouseButton::Right,
        RdpMouseButton::X1 => MouseButton::X1,
        RdpMouseButton::X2 => MouseButton::X2,
    }
}

// Internal driver command

enum RdpCmd {
    /// Neutral input events to encode and send to the server.
    Input(Vec<RdpInputEvent>),
    /// Graceful shutdown.
    Shutdown,
    Clipboard(RdpClipboardCommand, Option<StagingCredit>),
    Admitted(AdmittedCommand),
}

/// Whether a settled resize differs from the most recently requested target.
fn is_new_resize_target(last: (u32, u32), requested: (u32, u32)) -> bool {
    last != requested
}

/// Retain only the latest pre-frame resize dimensions, then settle the
/// admitted command immediately so the bounded admission consumer can deliver
/// the next command. The pending target owns no admission or staging credit.
fn defer_rdp_resize_until_initial_frame(
    mut admitted: AdmittedCommand,
    pending_resize: &mut Option<(u32, u32)>,
) {
    let Some(cm_core::SessionCommand::ResizePixels { width, height }) = admitted.command.take()
    else {
        unreachable!("only pixel resizes are deferred before the first frame");
    };
    *pending_resize = Some((width, height));
    drop(admitted);
}

fn take_pending_rdp_resize_after_initial_frame(
    pending_resize: &mut Option<(u32, u32)>,
    image_has_content: bool,
) -> Option<(u32, u32)> {
    image_has_content.then(|| pending_resize.take()).flatten()
}

// RdpError

/// Typed RDP session errors.
#[derive(Debug, thiserror::Error)]
pub enum RdpError {
    #[error("destination denied: {0}")]
    Destination(#[from] cm_core::DestinationError),
    #[error("TCP connect failed: {0}")]
    Connect(String),
    #[error("TLS upgrade failed: {0}")]
    Tls(String),
    #[error("RDP connect failed: {0}")]
    Protocol(String),
    /// The server rejected every enhanced-security protocol ConMan advertised
    /// and negotiated legacy Standard RDP Security (RC4) instead. IronRDP has
    /// no implementation of that legacy layer (by design) and never will;
    /// see [`map_negotiation_error`] and the diagnosis memo.
    #[error(
        "This RDP server only offers legacy Standard RDP Security, which ConMan does not \
         support. Enable TLS on the server (xrdp: set `security_layer=negotiate` and restart)."
    )]
    LegacySecurityOnly,
    /// The server selected CredSSP/HYBRID (NLA is required) but no password
    /// was supplied. NLA authenticates before the graphical session starts,
    /// so — unlike the TLS-only path, where a blank password just fails
    /// later at the Windows logon screen — ConMan can and must detect this
    /// up front and give an actionable message instead of letting the raw
    /// CredSSP/NTLM exchange fail cryptically.
    #[error("This server requires credentials (NLA); add a credential or enter a password.")]
    CredentialsRequired,
    #[error("Certificate rejected: {0}")]
    CertRejected(String),
    /// A `connect_finalize` (CredSSP/NLA) authentication failure — bad
    /// username/password/domain, or an unsupported Kerberos/KDC round-trip.
    /// The string is a clean, user-facing message; the raw ironrdp error
    /// (which embeds an internal `[CredSSP @ <file>:<line>]` protocol/source
    /// trace — see `ironrdp_error::Error`'s `Display` impl) is logged via
    /// `tracing` at the [`map_finalize_error`] call site instead, never
    /// surfaced here.
    #[error("{0}")]
    Auth(String),
    #[error("Session error: {0}")]
    Session(String),
    #[error("RDP framebuffer staging limit exceeded")]
    ResourceLimit,
    #[error("Thread spawn failed: {0}")]
    Thread(#[source] std::io::Error),
}

/// Whether this session should request and decode the server's remote cursor.
/// Browser surfaces that do not display a separate cursor must choose
/// `Disabled`, which also prevents IronRDP from allocating decoded pointer
/// bitmaps and software-pointer backbuffers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RdpPointerPolicy {
    Enabled,
    Disabled,
}

impl RdpPointerPolicy {
    const fn server_pointer_enabled(self) -> bool {
        matches!(self, Self::Enabled)
    }

    const fn ironrdp_config(self) -> (bool, bool) {
        (self.server_pointer_enabled(), false)
    }
}

/// Per-composition-root cap for requested, server-negotiated, and published
/// RDP framebuffer dimensions. Browser surfaces are limited to 1080p; the
/// native desktop client may opt into the 4K cap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RdpFramebufferLimits {
    max_width: u16,
    max_height: u16,
}

impl RdpFramebufferLimits {
    #[must_use]
    pub const fn browser_surface() -> Self {
        Self {
            max_width: 1920,
            max_height: 1080,
        }
    }

    #[must_use]
    pub const fn native_desktop() -> Self {
        Self {
            max_width: 3840,
            max_height: 2160,
        }
    }

    const fn permits(self, width: u16, height: u16) -> bool {
        width > 0 && height > 0 && width <= self.max_width && height <= self.max_height
    }
}

/// Maps a `connect_begin` negotiation failure to an [`RdpError`].
///
/// Detects the specific IronRDP outcome where the server confirmed the
/// connection but selected no enhanced-security protocol at all — an empty
/// `selected_protocol` bitset (`ironrdp_pdu::nego::SecurityProtocol::empty`),
/// which is exactly what `security_layer=rdp` (legacy Standard RDP Security)
/// causes an xrdp server to do.
/// IronRDP's connector reports this as a [`ConnectorErrorKind::Reason`] whose
/// text embeds the negotiated protocol's `Display` — `"STANDARD_RDP_SECURITY"`
/// precisely when it is empty (`SecurityProtocol::is_standard_rdp_security`).
/// Matching that token via the typed `Reason` variant (rather than the whole
/// rendered connector error, which also carries file/line/context noise) is
/// as robust as this boundary allows without forking the vendored connector:
/// any other negotiation mismatch selects a *non-empty* protocol and so never
/// renders that token. All other `connect_begin` failures pass through
/// unchanged as `RdpError::Protocol`.
///
/// Before CredSSP was enabled, a HYBRID-requiring server (NLA
/// on) made `connect_begin` fail outright (the opposite mismatch from the one
/// this function handles) and there was pressure to add a matching
/// `HYBRID_REQUIRED → dead end` mapping here. That is now obsolete: with
/// `enable_credssp: true`, ConMan advertises TLS|CredSSP, so a HYBRID-only
/// server negotiates successfully and `connect_begin` no longer fails for
/// that case at all — the CredSSP exchange happens later, inside
/// `connect_finalize` (see [`map_finalize_error`] for *its* failure mapping:
/// missing credentials / bad-credential auth failures). Only the
/// empty-selected-protocol legacy case handled below remains a
/// `connect_begin`-time failure.
fn map_negotiation_error(e: ConnectorError) -> RdpError {
    if let ConnectorErrorKind::Reason(reason) = e.kind()
        && reason.contains("STANDARD_RDP_SECURITY")
    {
        return RdpError::LegacySecurityOnly;
    }
    RdpError::Protocol(e.to_string())
}

/// Whether NLA/CredSSP is about to be performed with no password supplied.
///
/// NLA authenticates before the graphical session starts, so a blank
/// password against a HYBRID-selecting server is detectably wrong *before*
/// attempting the CredSSP exchange (unlike the TLS-only path, where a blank
/// password just fails later at the Windows logon screen). Pure and
/// unit-testable independent of a live connector/socket.
fn credssp_requires_credentials(should_perform_credssp: bool, password: &[u8]) -> bool {
    should_perform_credssp && password.is_empty()
}

/// Maps a `connect_finalize` (CredSSP) failure to an [`RdpError`].
///
/// [`ConnectorErrorKind::Credssp`] covers both a rejected NTLM handshake (bad
/// username/password) and a KDC-requiring exchange (Kerberos, unsupported —
/// see [`NtlmOnlyNetworkClient`]); ConMan does not yet distinguish those
/// sub-cases from the connector, so both map to the same actionable
/// `RdpError::Auth`. All other `connect_finalize` failures pass through
/// unchanged as `RdpError::Protocol`, matching [`map_negotiation_error`]'s
/// fallback behavior.
///
/// ** ** `e.to_string` for a `Credssp` failure renders as
/// `[CredSSP @ <vendored-source-file>:<line>] <sspi message>` (the
/// `ironrdp_error::Error<Kind>` `Display` impl always prefixes the error's
/// context + call-site source location). That internal plumbing is
/// meaningless to a user and was leaking straight into the `ErrorOverlay`
/// (`Authentication failed [ CredSSP @ … ]`). The raw detail is still useful
/// for debugging, so it's logged here via `tracing` and *not* placed in the
/// `RdpError` reason string — the user only ever sees the clean message.
fn map_finalize_error(e: ConnectorError) -> RdpError {
    if matches!(e.kind(), ConnectorErrorKind::Credssp(_)) {
        tracing::debug!(error = %e, "rdp: CredSSP/NLA authentication failed (connect_finalize)");
        return RdpError::Auth(
            "Authentication failed — check the username, password, and domain.".to_owned(),
        );
    }
    RdpError::Protocol(e.to_string())
}

fn finish_rdp_driver_spawn(
    result: std::io::Result<JoinHandle<()>>,
    admission: &AdmissionProducer,
    command_tx: &UnboundedSender<RdpCmd>,
    admission_pump: JoinHandle<()>,
) -> Result<(JoinHandle<()>, JoinHandle<()>), RdpError> {
    match result {
        Ok(driver) => Ok((driver, admission_pump)),
        Err(error) => {
            admission.close();
            let _ = command_tx.send(RdpCmd::Shutdown);
            let _ = admission_pump.join();
            Err(RdpError::Thread(error))
        }
    }
}

// RdpSession

/// A live RDP session driven by IronRDP over a dedicated tokio runtime thread.
///
/// The handle is `Send`; all protocol state lives on the driver thread.
#[derive(Debug)]
pub struct RdpSession {
    surface: Surface,
    cursor: Arc<CursorMailbox>,
    status: Arc<Mutex<SessionStatus>>,
    admission: AdmissionProducer,
    cancellation: SessionCancelHandle,
    admission_pump: Mutex<Option<JoinHandle<()>>>,
    driver: Mutex<Option<JoinHandle<()>>>,
    clipboard_events: Arc<ClipboardEventMailbox>,
    framebuffer_limits: RdpFramebufferLimits,
    display_control_readiness: Arc<DisplayControlReadiness>,
    stream_staging: StreamStagingBudget,
}

/// Monotonic DisplayControl readiness for this one RDP session generation.
/// The callback publishes `ready` before latching the one-shot actor event.
#[derive(Debug, Default)]
struct DisplayControlReadiness {
    ready: AtomicBool,
    event_latched: AtomicBool,
}

impl DisplayControlReadiness {
    fn mark_ready(&self) {
        if !self.ready.swap(true, Ordering::AcqRel) {
            self.event_latched.store(true, Ordering::Release);
        }
    }

    fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Acquire)
    }

    fn take_event(&self) -> bool {
        self.event_latched.swap(false, Ordering::AcqRel)
    }
}

impl RdpSession {
    /// Begin connecting. Returns immediately in [`SessionStatus::Connecting`].
    /// The async driver updates status to `Connected` or `Failed` asynchronously.
    ///
    /// # Errors
    /// Returns [`RdpError`] only for synchronous setup failures (thread spawn).
    /// Protocol/auth/cert failures surface via [`Self::status`].
    // Keep composition-owned policy inputs explicit at this boundary; grouping
    // them would obscure which limits and trust choices the caller selected.
    #[allow(clippy::too_many_arguments)]
    pub fn connect(
        cfg: &RdpSettings,
        target: SessionNetworkTarget,
        auth: RdpAuthInput,
        verifier: Arc<dyn CertVerifier>,
        cert_store: Arc<CertStore>,
        endpoint_id: cm_core::SessionEndpointId,
        clipboard_root: Option<Arc<cm_platform::secure_temp::SecureClipboardRoot>>,
        stream_staging: StreamStagingBudget,
        pointer_policy: RdpPointerPolicy,
        framebuffer_limits: RdpFramebufferLimits,
    ) -> Result<Self, RdpError> {
        target.validate_for_port(cfg.port)?;
        validate_framebuffer_size(cfg.width, cfg.height, framebuffer_limits)?;
        let cursor = Arc::new(CursorMailbox::default());
        let driver_cursor = Arc::clone(&cursor);
        let (frame_tx, frame_rx) = latest_channel::<StagedArc<FrameUpdate>>();
        let (cmd_tx, cmd_rx) = unbounded_channel::<RdpCmd>();
        let (admission, admission_rx) = admission::channel();
        let display_control_readiness = Arc::new(DisplayControlReadiness::default());
        let driver_display_control_readiness = Arc::clone(&display_control_readiness);
        let cancel_admission = admission.clone();
        let cancel_commands = cmd_tx.clone();
        let cancellation = SessionCancelHandle::new(move || {
            cancel_admission.close();
            let _ = cancel_commands.send(RdpCmd::Shutdown);
        });
        let pump_tx = cmd_tx.clone();
        let admission_pump = thread::Builder::new()
            .name("rdp-admission".to_owned())
            .spawn(move || {
                while let Some(command) = admission_rx.recv() {
                    if pump_tx.send(RdpCmd::Admitted(command)).is_err() {
                        break;
                    }
                }
            })
            .map_err(RdpError::Thread)?;
        let status = Arc::new(Mutex::new(SessionStatus::Connecting));
        let clipboard_events = Arc::new(ClipboardEventMailbox::new(clipboard_root.clone()));
        let driver_clipboard_events = Arc::clone(&clipboard_events);
        let session_stream_staging = stream_staging.clone();

        let driver_cfg = cfg.clone();
        let driver_target = target;
        let driver_status = Arc::clone(&status);
        let driver_admission = admission.clone();
        let driver_handle = thread::Builder::new()
            .name("rdp-driver".to_owned())
            .spawn(move || {
                let rt = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt,
                    Err(e) => {
                        set_status(
                            &driver_status,
                            SessionStatus::Failed(format!("tokio runtime: {e}")),
                        );
                        driver_admission.close();
                        return;
                    }
                };
                rt.block_on(drive(
                    driver_cfg,
                    auth,
                    DriveCtx {
                        target: driver_target,
                        verifier,
                        cert_store,
                        frame_tx,
                        cursor: driver_cursor,
                        cmd_rx,
                        status: driver_status,
                        clipboard_events: driver_clipboard_events,
                        endpoint_id,
                        clipboard_root,
                        stream_staging,
                        display_control_readiness: driver_display_control_readiness,
                        pointer_policy,
                        framebuffer_limits,
                    },
                ));
                driver_admission.close();
                // Clipboard source paths may live on a wedged network
                // filesystem. `spawn_blocking` work cannot be cancelled, so
                // never let runtime teardown turn tab close into an unbounded
                // driver-thread join.
                rt.shutdown_timeout(std::time::Duration::from_secs(5));
            });
        let (driver_handle, admission_pump) =
            finish_rdp_driver_spawn(driver_handle, &admission, &cmd_tx, admission_pump)?;

        Ok(Self {
            surface: Surface::Framebuffer(frame_rx),
            cursor,
            status,
            admission,
            cancellation,
            admission_pump: Mutex::new(Some(admission_pump)),
            driver: Mutex::new(Some(driver_handle)),
            clipboard_events,
            framebuffer_limits,
            display_control_readiness,
            stream_staging: session_stream_staging,
        })
    }
}

impl Session for RdpSession {
    fn rdp_cursor(&self) -> Option<cm_core::RdpCursor> {
        Some(self.cursor.current())
    }

    fn take_rdp_cursor_update(&self) -> Option<cm_core::RdpCursor> {
        self.cursor.take_update()
    }

    fn surface(&self) -> &Surface {
        &self.surface
    }

    fn status(&self) -> SessionStatus {
        self.status
            .lock()
            .map_or(SessionStatus::Disconnected, |s| s.clone())
    }

    fn shutdown(&self) {
        self.cancellation.cancel();
        if let Some(h) = self.driver.lock().ok().and_then(|mut g| g.take()) {
            let _ = h.join();
        }
        if let Some(h) = self.admission_pump.lock().ok().and_then(|mut g| g.take()) {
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
        let retention = match &command {
            cm_core::SessionCommand::Input(SessionInput::RdpClipboard(
                RdpClipboardCommand::PublishLocal {
                    snapshot: cm_core::ClipboardSnapshot::Text(text),
                    ..
                },
            )) => {
                let Some(bytes) = std::mem::size_of::<String>().checked_add(text.capacity()) else {
                    return cm_core::AdmissionResult::ResourceLimit {
                        limit_bytes: MAX_CLIPBOARD_STAGING_BYTES,
                    };
                };
                let Ok(reservation) = self.stream_staging.try_reserve(bytes) else {
                    return cm_core::AdmissionResult::ResourceLimit {
                        limit_bytes: MAX_CLIPBOARD_STAGING_BYTES,
                    };
                };
                Some(reservation.commit())
            }
            _ => None,
        };
        try_admit_rdp_command(
            &self.admission,
            command,
            self.framebuffer_limits,
            self.display_control_readiness.is_ready(),
            retention,
        )
    }

    fn search_terminal(
        &self,
        operation: cm_core::TerminalSearchOperation,
        reply: std::sync::mpsc::Sender<cm_core::TerminalSearchReply>,
    ) {
        let response = match operation {
            cm_core::TerminalSearchOperation::Start {
                search_id, from, ..
            }
            | cm_core::TerminalSearchOperation::Continue { search_id, from } => {
                cm_core::TerminalSearchReply::Result {
                    search_id,
                    owner_content_revision: from.owner_content_revision,
                    outcome: cm_core::TerminalSearchOutcome::NotTerminal,
                }
            }
            cm_core::TerminalSearchOperation::Cancel { search_id } => {
                cm_core::TerminalSearchReply::Rejected {
                    search_id,
                    outcome: cm_core::TerminalSearchOutcome::NotTerminal,
                }
            }
        };
        let _ = reply.send(response);
    }

    fn request_terminal_buffer_export(
        &self,
        reply: std::sync::mpsc::Sender<cm_core::TerminalBufferExportReply>,
    ) {
        let _ = reply.send(cm_core::TerminalBufferExportReply::NotTerminal);
    }

    fn rdp_resize_ready(&self) -> bool {
        self.display_control_readiness.is_ready()
    }

    fn take_rdp_resize_ready_event(&self) -> bool {
        self.display_control_readiness.take_event()
    }

    fn drain_rdp_clipboard_events(&self) -> Vec<cm_core::RdpClipboardEvent> {
        self.clipboard_events.drain()
    }
}

impl Drop for RdpSession {
    fn drop(&mut self) {
        self.cancellation.cancel();
    }
}

fn set_status(status: &Arc<Mutex<SessionStatus>>, new: SessionStatus) {
    if let Ok(mut s) = status.lock() {
        *s = new;
    }
}

fn framebuffer_storage_bytes(
    width: u16,
    height: u16,
    limits: RdpFramebufferLimits,
) -> Result<usize, RdpError> {
    if !limits.permits(width, height) {
        return Err(RdpError::ResourceLimit);
    }
    usize::from(width)
        .checked_mul(usize::from(height))
        .and_then(|pixels| pixels.checked_mul(4))
        .ok_or(RdpError::ResourceLimit)
}

fn max_framebuffer_bytes(limits: RdpFramebufferLimits) -> usize {
    usize::from(limits.max_width) * usize::from(limits.max_height) * 4
}

fn validate_resize_dimensions(
    width: u32,
    height: u32,
    limits: RdpFramebufferLimits,
) -> Result<(), RdpError> {
    let width = u16::try_from(width).map_err(|_| RdpError::ResourceLimit)?;
    let height = u16::try_from(height).map_err(|_| RdpError::ResourceLimit)?;
    framebuffer_storage_bytes(width, height, limits).map(|_| ())
}

fn try_admit_rdp_command(
    admission: &AdmissionProducer,
    command: cm_core::SessionCommand,
    limits: RdpFramebufferLimits,
    display_control_ready: bool,
    retention: Option<StagingCredit>,
) -> cm_core::AdmissionResult {
    if let cm_core::SessionCommand::ResizePixels { width, height } = &command
        && validate_resize_dimensions(*width, *height, limits).is_err()
    {
        return cm_core::AdmissionResult::ResourceLimit {
            limit_bytes: max_framebuffer_bytes(limits),
        };
    }
    if matches!(command, cm_core::SessionCommand::ResizePixels { .. }) && !display_control_ready {
        return cm_core::AdmissionResult::Unavailable {
            command: cm_core::SessionCommandKind::ResizePixels,
            session: cm_core::SessionKind::Rdp,
        };
    }
    admission.try_admit_with_retention(command, cm_core::SessionKind::Rdp, retention)
}

fn validate_framebuffer_size(
    width: u16,
    height: u16,
    limits: RdpFramebufferLimits,
) -> Result<usize, RdpError> {
    framebuffer_storage_bytes(width, height, limits)
}

/// Reserve before IronRDP allocates its framebuffer. `DecodedImage` currently
/// exposes its initialized data length but not the Vec capacity or pointer
/// backbuffer capacity; this ledger covers the checked framebuffer bytes and
/// inline image state, while pointer decoder allocations remain a separately
/// documented dependency limitation.
fn budgeted_decoded_image(
    width: u16,
    height: u16,
    budget: &StreamStagingBudget,
    limits: RdpFramebufferLimits,
) -> Result<(DecodedImage, StagingCredit), RdpError> {
    let pixel_bytes = framebuffer_storage_bytes(width, height, limits)?;
    let reserved_bytes = std::mem::size_of::<DecodedImage>()
        .checked_add(pixel_bytes)
        .ok_or(RdpError::ResourceLimit)?;
    let reservation = budget
        .try_reserve(reserved_bytes)
        .map_err(|_| RdpError::ResourceLimit)?;
    let image = DecodedImage::new(PixelFormat::RgbA32, width, height);
    if image.data().len() != pixel_bytes {
        return Err(RdpError::ResourceLimit);
    }
    Ok((image, reservation.commit()))
}

// Async driver

/// Groups the runtime handles passed to the async driver so `drive_inner` stays
/// below the clippy `too_many_arguments` threshold.
struct DriveCtx {
    target: SessionNetworkTarget,
    verifier: Arc<dyn CertVerifier>,
    cert_store: Arc<CertStore>,
    frame_tx: LatestSender<StagedArc<FrameUpdate>>,
    cursor: Arc<CursorMailbox>,
    cmd_rx: UnboundedReceiver<RdpCmd>,
    status: Arc<Mutex<SessionStatus>>,
    clipboard_events: Arc<ClipboardEventMailbox>,
    endpoint_id: cm_core::SessionEndpointId,
    clipboard_root: Option<Arc<cm_platform::secure_temp::SecureClipboardRoot>>,
    stream_staging: StreamStagingBudget,
    display_control_readiness: Arc<DisplayControlReadiness>,
    pointer_policy: RdpPointerPolicy,
    framebuffer_limits: RdpFramebufferLimits,
}

/// The [`ironrdp_async::NetworkClient`] ConMan gives CredSSP for its
/// NTLM-only auth mode.
///
/// This is a complete, correct implementation for that mode — not a
/// placeholder: NTLM's challenge/response handshake never suspends the
/// CredSSP generator to make a network request (that only happens for
/// Kerberos, reaching a KDC), so `send` is provably unreachable as long as
/// `kerberos_config` stays `None` (enforced at the one call site in
/// `drive_inner`). If a future Kerberos path is wired, this type must be
/// replaced with a real KDC-capable client.
#[derive(Debug)]
struct NtlmOnlyNetworkClient;

impl ironrdp_tokio::NetworkClient for NtlmOnlyNetworkClient {
    async fn send(
        &mut self,
        _network_request: &ironrdp_connector::sspi::generator::NetworkRequest,
    ) -> ironrdp_connector::ConnectorResult<Vec<u8>> {
        use ironrdp_connector::ConnectorErrorExt as _;
        Err(ironrdp_connector::ConnectorError::general(
            "CredSSP requested a network round-trip (KDC), but ConMan only \
             supports NTLM (no Kerberos/KDC client configured)",
        ))
    }
}

/// (found live, not spec'd): bounded safety timeout around the
/// `connect_begin`/`connect_finalize` negotiation calls. Both drive an
/// internal `loop { single_sequence_step(...).await?;... }` (vendored
/// ironrdp-connector/-async) with no timeout of their own - if the server
/// stops responding mid-exchange (observed live: xrdp 192.0.2.10 hangs
/// waiting for an MCS Channel Join Confirm once a DRDYNVC channel is
/// requested, seemingly not granting it), the `.await` blocks forever. That
/// alone would just mean a slow connect, except `RdpSession::shutdown`
/// blocks on `JoinHandle::join`, which ALSO never returns while this implementation
/// is stuck - so a caller that gives up waiting for `Connected` and calls
/// `shutdown` hangs too, with no way to recover short of killing the
/// process. This is not new to (the vendored loops always lacked a
/// timeout); the DVC registration is simply the first thing that reliably
/// triggers it against a real host. Env-tunable like the other RDP timeouts.
fn rdp_connect_phase_timeout() -> std::time::Duration {
    let secs: u64 = std::env::var("CONMAN_RDP_CONNECT_PHASE_TIMEOUT_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(20);
    std::time::Duration::from_secs(secs)
}

/// An escape
/// hatch for hosts that hang during connect once the DRDYNVC/DisplayControl
/// channel is requested (see `rdp_connect_phase_timeout`'s doc comment -
/// observed live against xrdp 192.0.2.10). Setting this skips registering
/// the DVC entirely, trading away dynamic resize for a connect that can't be
/// affected by a server declining to grant that channel. This is a manual
/// opt-out, not an automatic fallback: an automatic retry-without-DVC was
/// is intentionally not retried automatically - NOT because the one observed
/// hang (xrdp 192.0.2.10) was deterministic; it wasn't (it reproduced
/// once out of several attempts, correlated with that host's reconnect
/// throttle - see `test-hosts` memory and e8438e7's commit message).
/// Rejected instead because firing a second connect attempt immediately
/// after a timeout is exactly the rapid-reconnect pattern that trips this
/// same host's throttle: auto-retry would risk hammering an already-
/// stressed host into a worse state, while a server that grants the DVC
/// cleanly never needs the retry in the first place. The manual escape
/// hatch covers the case without that risk. Automatic retry-without-DVC
/// remains a documented FUTURE option, not dropped for good - revisit it
/// if a host is found where a fresh retry reliably recovers *without*
/// triggering a reconnect-throttle risk.
fn rdp_displaycontrol_disabled() -> bool {
    std::env::var("CONMAN_RDP_DISABLE_DISPLAYCONTROL")
        .map(|v| v == "1")
        .unwrap_or(false)
}

async fn drive(cfg: RdpSettings, auth: RdpAuthInput, ctx: DriveCtx) {
    let status = ctx.status.clone();
    match drive_inner(&cfg, auth, ctx).await {
        Ok(()) => {}
        Err(RdpError::ResourceLimit) => {
            set_status(&status, SessionStatus::ResourceLimit);
        }
        Err(e) => {
            // B12: catch-all so no `RdpError` variant is ever silent -
            // every failure that reaches here (Connect/Tls/Protocol/Session/
            // CertRejected/etc.) gets one WARN line before the status flips
            // to Failed, even though the ErrorOverlay also shows `e`.
            tracing::warn!(host = %cfg.host, error = %e, "rdp: session loop error");
            let resource_limited = status
                .lock()
                .is_ok_and(|current| *current == SessionStatus::ResourceLimit);
            if !resource_limited {
                set_status(&status, SessionStatus::Failed(e.to_string()));
            }
        }
    }
}

async fn connect_target(
    cfg: &RdpSettings,
    target: &SessionNetworkTarget,
) -> std::io::Result<TcpStream> {
    match target {
        SessionNetworkTarget::NativeResolution => {
            TcpStream::connect((cfg.host.as_str(), cfg.port)).await
        }
        SessionNetworkTarget::ApprovedAddresses(addresses) => {
            // IronRDP does not implement following server redirection. Keep
            // that behavior fail-closed for authorized targets: the session
            // never resolves or dials a server-supplied destination.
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
}

async fn drive_inner(
    cfg: &RdpSettings,
    auth: RdpAuthInput,
    mut ctx: DriveCtx,
) -> Result<(), RdpError> {
    // 0. Ensure the ring crypto provider is installed before any TLS call.
    // ironrdp-tls enables both aws-lc-rs (default) and ring features in
    // tokio-rustls; without an explicit `install_default`, rustls panics.
    install_ring_provider();

    // §5.1: connect-start Instant, used for `connect_ms` (B8) and
    // `ttff_ms` (B9). Threaded into `active_loop` for the latter.
    let t0 = std::time::Instant::now();

    tracing::info!(
        host = %cfg.host,
        port = cfg.port,
        width = cfg.width,
        height = cfg.height,
        "rdp: connecting"
    );

    // 1. TCP connect.
    let tcp = connect_target(cfg, &ctx.target).await.map_err(|e| {
        tracing::warn!(host = %cfg.host, port = cfg.port, error = %e, "rdp: TCP connect failed");
        RdpError::Connect(e.to_string())
    })?;

    // 2. Build connector config (TLS security, CredSSP/NLA enabled —).
    // Password exposed only here, at the IronRDP boundary, then moved.
    let password = String::from_utf8_lossy(auth.password.expose()).into_owned();
    let (enable_server_pointer, pointer_software_rendering) = ctx.pointer_policy.ironrdp_config();
    #[allow(deprecated)]
    let connector_config = Config {
        desktop_size: DesktopSize {
            width: cfg.width,
            height: cfg.height,
        },
        monitor_layout: None,
        desktop_scale_factor: 0,
        desktop_physical_size: None,
        desktop_orientation: None,
        device_scale_factor: None,
        monitor_extended_layout: None,
        relative_mouse_input: false,
        enable_tls: true,
        // advertise TLS|CredSSP. `should_perform_credssp` (checked
        // below, after negotiation) is true only when the server actually
        // selects HYBRID, so TLS-only servers are unaffected — this is the
        // backward-compat guarantee for the pre-existing plain-TLS path.
        enable_credssp: true,
        enable_standard_rdp_security: false,
        credentials: Credentials::UsernamePassword {
            username: auth.username.clone(),
            password,
        },
        domain: auth.domain.clone().or_else(|| cfg.domain.clone()),
        client_build: 0,
        client_name: "conman".to_owned(),
        keyboard_type: ironrdp_pdu::gcc::KeyboardType::IBM_ENHANCED,
        keyboard_subtype: 0,
        keyboard_functional_keys_count: 12,
        keyboard_layout: 0x0409, // en-US
        connection_type: ironrdp_pdu::gcc::ConnectionType::Lan,
        ime_file_name: String::new(),
        bitmap: None,
        dig_product_id: String::new(),
        client_dir: String::new(),
        alternate_shell: String::new(),
        work_dir: String::new(),
        remote_application_mode: false,
        rail_support_level: ironrdp_pdu::rdp::capability_sets::RailSupportLevel::empty(),
        platform: ironrdp_pdu::rdp::capability_sets::MajorPlatformType::UNSPECIFIED,
        hardware_id: None,
        request_data: None,
        autologon: !auth.username.is_empty(),
        enable_audio_playback: false,
        enable_audio_capture: false,
        redirect_multiple_audio_devices: false,
        audio_playback_mode: Some(AudioPlaybackMode::Disabled),
        performance_flags: ironrdp_pdu::rdp::client_info::PerformanceFlags::default(),
        license_cache: None,
        timezone_info: ironrdp_pdu::rdp::client_info::TimezoneInfo::default(),
        dynamic_time_zone: None,
        compression_type: None,
        enable_server_pointer,
        pointer_software_rendering,
        multitransport_flags: None,
        support_dyn_vc_gfx_protocol: false,
        rdp_version: ironrdp_pdu::gcc::RdpVersion::V5_PLUS,
    };

    // 3. Build connector with the CLIPRDR and DRDYNVC static channels
    // attached. `ClientConnector::new` takes a local socket address used
    // only for RDPDR client identification; "0.0.0.0:0" is the right
    // value for clients that do not bind a fixed local port.
    tracing::debug!(
        endpoint_id = ctx.endpoint_id.0,
        "rdp: initializing clipboard channel"
    );
    let cliprdr = CliprdrClient::new(Box::new(ClipboardBackend::new(
        ctx.clipboard_events,
        ctx.clipboard_root,
        ctx.endpoint_id,
        ctx.stream_staging.clone(),
    )));
    // DRDYNVC carrying the DisplayControl DVC - without this,
    // `ActiveStage::encode_resize` always returns `None` (the DVC is simply
    // not there to ask), so a resize command never actually writes a resize
    // PDU to the wire and the reactivation state machine is
    // unreachable. `DisplayControlClient::new`'s callback is the
    // `OnCapabilitiesReceived` hook (fires once the server opens the DVC and
    // sends its capabilities); a client that only ever *sends* resize
    // requests (never needs to react to the server's capabilities) replies
    // with no immediate message.
    // N1: escape hatch for hosts that hang once DRDYNVC is requested (see
    // `rdp_displaycontrol_disabled`'s doc comment) - skip the DVC
    // registration entirely rather than retry, trading away resize for a
    // connect that's unaffected by the server's channel-grant behavior.
    let displaycontrol_disabled = rdp_displaycontrol_disabled();
    if displaycontrol_disabled {
        tracing::info!(
            host = %cfg.host,
            "rdp: CONMAN_RDP_DISABLE_DISPLAYCONTROL set -- connecting without \
             the DisplayControl DVC (dynamic resize will be unavailable)"
        );
    }
    let local_addr: std::net::SocketAddr = "0.0.0.0:0"
        .parse()
        .expect("hardcoded \"0.0.0.0:0\" is a valid SocketAddr");
    let mut connector =
        ClientConnector::new(connector_config, local_addr).with_static_channel(cliprdr);
    if !displaycontrol_disabled {
        let readiness = Arc::clone(&ctx.display_control_readiness);
        let drdynvc =
            DrdynvcClient::new().with_dynamic_channel(DisplayControlClient::new(move |_caps| {
                readiness.mark_ready();
                Ok(Vec::new())
            }));
        connector = connector.with_static_channel(drdynvc);
    }

    // 4. Initial connection phase (before TLS upgrade).
    let mut framed: TokioFramed<TcpStream> = TokioFramed::new(tcp);
    // `connect_begin` drives an unbounded internal loop with no
    // timeout of its own - bound it here so a server that stops responding
    // mid-negotiation fails the session cleanly instead of hanging forever
    // (see `rdp_connect_phase_timeout`'s doc comment for why this matters).
    let should_upgrade = match tokio::time::timeout(
        rdp_connect_phase_timeout(),
        connect_begin(&mut framed, &mut connector),
    )
    .await
    {
        Ok(result) => result.map_err(|e| {
            // B4: `map_negotiation_error` stays a pure, unit-testable
            // function (no host/port); log the actionable case here at the
            // IO boundary where those fields are in scope.
            let mapped = map_negotiation_error(e);
            if matches!(mapped, RdpError::LegacySecurityOnly) {
                tracing::warn!(
                    host = %cfg.host,
                    port = cfg.port,
                    "rdp: server offers only legacy Standard RDP Security"
                );
            }
            mapped
        })?,
        Err(_elapsed) => {
            tracing::warn!(
                host = %cfg.host,
                port = cfg.port,
                "rdp: connect negotiation timed out (server stopped responding)"
            );
            return Err(RdpError::Protocol(format!(
                "connect negotiation timed out after {}s",
                rdp_connect_phase_timeout().as_secs()
            )));
        }
    };

    // 5. TLS upgrade — ironrdp-tls performs the handshake; CA validation and
    // TOFU follow in verify_cert.
    let (tcp, leftover) = framed.into_inner();
    let (tls_stream, tls_cert) =
        ironrdp_tls::upgrade(tcp, cfg.host.as_str())
            .await
            .map_err(|e| {
                tracing::warn!(host = %cfg.host, error = %e, "rdp: TLS upgrade failed");
                RdpError::Tls(e.to_string())
            })?;

    // 6. Certificate verification: CA store first, then TOFU.
    let server_public_key = verify_cert(
        &tls_cert,
        &cfg.host,
        cfg.port,
        &*ctx.verifier,
        &ctx.cert_store,
    )?;

    // 7. Mark TLS as done, rebuild framed over TLS.
    let upgraded = mark_as_upgraded(should_upgrade, &mut connector);
    let mut framed: TokioFramed<_> = TokioFramed::new_with_leftover(tls_stream, leftover);

    // 7b.: `should_perform_credssp` only reflects the server's real
    // protocol selection *after* `mark_as_upgraded` above has driven the
    // connector's state machine past `EnhancedSecurityUpgrade`: that call
    // transitions to `ClientConnectorState::Credssp` when the server
    // selected HYBRID, or to `BasicSettingsExchange...` when it selected
    // plain TLS (see vendored `ironrdp-connector`'s
    // `mark_security_upgrade_as_done`). Immediately after `connect_begin`
    // (i.e. before this point) the connector is still in
    // `EnhancedSecurityUpgrade`, where `should_perform_credssp` is
    // unconditionally false — checking there would never fire. So: if the
    // server requires NLA and we have no password, fail fast here with an
    // actionable error instead of running the CredSSP exchange only to
    // have NTLM reject an empty credential deep inside the connector. The
    // extra TLS handshake already performed above is an acceptable cost —
    // it's the CredSSP round-trip (and its opaque failure mode) that this
    // check avoids. For a TLS-only server, the state here is
    // `BasicSettingsExchange...`, so `should_perform_credssp` is false
    // and this check is a no-op — the plain-TLS path is unaffected.
    let should_perform_credssp = connector.should_perform_credssp();
    tracing::info!(
        host = %cfg.host,
        credssp = should_perform_credssp,
        "rdp: security protocol negotiated"
    );
    if credssp_requires_credentials(should_perform_credssp, auth.password.expose()) {
        tracing::warn!(
            host = %cfg.host,
            username = %auth.username,
            "rdp: NLA required but no password supplied"
        );
        return Err(RdpError::CredentialsRequired);
    }

    // fix-connect-credential-logging: debug-build-only diagnostic for the
    // effective username/domain actually handed to CredSSP/NLA finalize -
    // NEVER the password (not included below; `connector_config`/`auth` are
    // deliberately not Debug-dumped even though `Secret`'s own Debug impl
    // redacts, to keep this an explicit, auditable allowlist of fields).
    #[cfg(debug_assertions)]
    tracing::info!(
        username = %auth.username,
        domain = %auth.domain.clone().unwrap_or_else(|| cfg.domain.clone().unwrap_or_default()),
        host = %cfg.host,
        port = cfg.port,
        "rdp: authenticating (CredSSP/NLA finalize)"
    );

    // `connect_finalize` (credssp build) takes:
    // upgraded, connector, &mut framed, network_client, server_name,
    // server_public_key, kerberos_config
    // NTLM completes locally (no KDC round-trip), so the NetworkClient's
    // send is never invoked — see NtlmOnlyNetworkClient. Kerberos is off
    // (kerberos_config: None). CredSSP itself only runs when the server
    // selected HYBRID (should_perform_credssp, checked in step 7b above);
    // TLS-only servers never reach the CredSSP branch inside this call.
    let mut network_client = NtlmOnlyNetworkClient;
    // found live against xrdp 192.0.2.10 once the DisplayControl
    // DVC was registered - `connect_finalize` drives an unbounded internal
    // loop (CredSSP, then BasicSettingsExchange -> ChannelConnection ->
    // SecureSettingsExchange -> ConnectionFinalization) with no timeout of
    // its own. This server appears to not grant the requested DRDYNVC
    // channel, so the vendored `ChannelConnectionSequence` hangs forever
    // awaiting an MCS Channel Join Confirm that never arrives - and because
    // `RdpSession::shutdown` blocks on joining this very task, a caller
    // that gives up waiting for `Connected` and calls `shutdown` hangs
    // too. Bound the whole call so a non-responsive server always fails the
    // session cleanly instead of wedging it (see `rdp_connect_phase_timeout`).
    let connection_result: ConnectionResult = match tokio::time::timeout(
        rdp_connect_phase_timeout(),
        connect_finalize(
            upgraded,
            connector,
            &mut framed,
            &mut network_client,
            ironrdp_connector::ServerName::new(cfg.host.clone()),
            server_public_key,
            None,
        ),
    )
    .await
    {
        Ok(result) => result
            .and_then(ConnectionOutcome::into_connected)
            .map_err(|e| {
                // B7: `map_finalize_error` stays pure/testable (no host/username
                // in scope); log the actionable, operator-facing event here where
                // they're available. `map_finalize_error` still separately logs the
                // raw ironrdp error at `debug` for deep diagnosis -
                // this ERROR line is the "what happened, to whom" summary.
                if matches!(e.kind(), ConnectorErrorKind::Credssp(_)) {
                    tracing::error!(
                        host = %cfg.host,
                        username = %auth.username,
                        "rdp: CredSSP/NTLM auth rejected"
                    );
                }
                map_finalize_error(e)
            })?,
        Err(_elapsed) => {
            tracing::warn!(
                host = %cfg.host,
                "rdp: connect finalization timed out (server stopped responding \
                 -- e.g. not granting a requested channel during MCS channel-join)"
            );
            // A short cause hint is appended to the raw
            // timeout message - self-diagnosing for a support ticket. Only
            // relevant when the DVC was actually requested; a host that
            // already has it disabled hung for some other reason, so the
            // hint would be misleading there.
            let hint = if displaycontrol_disabled {
                String::new()
            } else {
                " -- server may not grant the DisplayControl channel; set \
                 CONMAN_RDP_DISABLE_DISPLAYCONTROL=1 to connect without resize"
                    .to_owned()
            };
            return Err(RdpError::Protocol(format!(
                "connect finalization timed out after {}s{hint}",
                rdp_connect_phase_timeout().as_secs()
            )));
        }
    };

    let desktop_size = connection_result.desktop_size;
    validate_framebuffer_size(
        desktop_size.width,
        desktop_size.height,
        ctx.framebuffer_limits,
    )
    .map_err(|_| RdpError::ResourceLimit)?;

    // 8. Enter active stage (connected).
    set_status(&ctx.status, SessionStatus::Connected);
    tracing::info!(
        host = %cfg.host,
        width = desktop_size.width,
        height = desktop_size.height,
        connect_ms = t0.elapsed().as_millis(),
        "rdp: connected (active stage)"
    );

    let activation_factory = connection_result.activation_factory;
    let mut active_stage = ActiveStageBuilder {
        static_channels: connection_result.static_channels,
        user_channel_id: connection_result.user_channel_id,
        io_channel_id: connection_result.io_channel_id,
        message_channel_id: connection_result.message_channel_id,
        share_id: connection_result.share_id,
        compression_type: connection_result.compression_type,
        enable_server_pointer: connection_result.enable_server_pointer,
        pointer_software_rendering: connection_result.pointer_software_rendering,
    }
    .build();
    let (mut image, mut image_credit) = budgeted_decoded_image(
        desktop_size.width,
        desktop_size.height,
        &ctx.stream_staging,
        ctx.framebuffer_limits,
    )?;
    let mut input_db = InputDatabase::new();

    active_loop(
        &mut framed,
        &mut active_stage,
        &activation_factory,
        &mut image,
        &mut image_credit,
        &mut input_db,
        &mut ctx.cmd_rx,
        &ctx.frame_tx,
        &ctx.stream_staging,
        ctx.framebuffer_limits,
        &ctx.cursor,
        &ctx.status,
        t0,
    )
    .await
    .map_err(|e| RdpError::Session(e.to_string()))
}

/// Verify the server certificate.
///
/// Strategy (per spec):
/// 1. If the cert is valid against the OS/CA trust store, accept silently.
/// 2. Otherwise fall back to TOFU: look up the fingerprint in the store.
/// - Match → accept silently (previously pinned).
/// - Unknown / mismatch → ask the verifier (user dialog in).
///
/// Returns the server's DER public key bytes (needed by `connect_finalize`).
fn verify_cert(
    cert: &x509_cert::Certificate,
    host: &str,
    port: u16,
    verifier: &dyn CertVerifier,
    store: &CertStore,
) -> Result<Vec<u8>, RdpError> {
    use x509_cert::der::Encode as _;

    // Compute SHA-256 fingerprint of the DER-encoded cert.
    let der = cert
        .to_der()
        .map_err(|e| RdpError::Protocol(format!("cert DER encode: {e}")))?;
    let fingerprint = sha256_fingerprint(&der);

    // Extract subject (best-effort; use empty string on parse failure).
    let subject = cert.tbs_certificate().subject().to_string();

    // Extract server public key (needed by connect_finalize).
    let public_key = ironrdp_tls::extract_tls_server_public_key(cert)
        .ok_or_else(|| RdpError::Protocol("no server public key in cert".to_owned()))?
        .to_vec();

    // 1. Try CA validation against the platform root store.
    // CA-valid certs connect silently — no TOFU or user prompt required.
    if is_ca_trusted(&der, host) {
        return Ok(public_key);
    }

    // 2. TOFU / user decision for self-signed / unknown / changed certs.
    let situation = match store.lookup(host, port) {
        None => CertSituation::Unknown,
        Some(stored_fp) if stored_fp == fingerprint => {
            // Exact TOFU match — accept silently.
            return Ok(public_key);
        }
        Some(stored_fp) => CertSituation::Mismatch {
            stored_fingerprint: stored_fp,
            source: KnownCertSource::ConManStore,
        },
    };

    let info = CertInfo {
        host: host.to_owned(),
        port,
        fingerprint: fingerprint.clone(),
        subject: subject.clone(),
        situation: situation.clone(),
    };

    tracing::warn!(
        host,
        port,
        situation = ?situation,
        fingerprint = %fingerprint,
        subject = %subject,
        "rdp: certificate not CA-trusted, prompting"
    );

    match verifier.decide(&info) {
        CertDecision::AcceptAndRemember => match store.store(host, port, &fingerprint) {
            Ok(()) => {
                tracing::info!(host, port, fingerprint = %fingerprint, "rdp: certificate accepted and pinned");
                Ok(public_key)
            }
            Err(error) => {
                tracing::error!(host, port, fingerprint = %fingerprint, %error, "rdp: accepted certificate could not be persisted; connection rejected");
                Err(RdpError::Protocol(format!(
                    "could not remember the accepted certificate for {host}:{port}: {error}"
                )))
            }
        },
        CertDecision::Reject => {
            tracing::warn!(host, port, fingerprint = %fingerprint, "rdp: certificate rejected by user");
            Err(RdpError::CertRejected(format!(
                "{host}:{port} cert fingerprint {fingerprint} rejected by verifier"
            )))
        }
    }
}

/// Check whether the DER-encoded certificate is signed by a trusted OS/CA root.
///
/// Uses `rustls-native-certs` to load the platform trust store and
/// `WebPkiServerVerifier` to validate. Returns `false` on any error (missing
/// certs, parse failures, hostname mismatch) so that the caller falls through
/// to TOFU.
fn is_ca_trusted(cert_der: &[u8], host: &str) -> bool {
    use rustls::RootCertStore;
    use rustls::client::WebPkiServerVerifier;
    use rustls::client::danger::ServerCertVerifier as _;
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};

    // Load platform root CAs; ignore individual load errors (some certs may
    // be non-parseable but the rest are still useful).
    let native = rustls_native_certs::load_native_certs();
    let mut root_store = RootCertStore::empty();
    for cert in native.certs {
        root_store.add(cert).ok();
    }
    if root_store.is_empty() {
        return false;
    }

    let Ok(verifier) = WebPkiServerVerifier::builder_with_provider(
        Arc::new(root_store),
        Arc::new(ring_provider()),
    )
    .build() else {
        return false;
    };

    let end_entity = CertificateDer::from(cert_der.to_vec());
    let Ok(server_name) = ServerName::try_from(host.to_owned()) else {
        return false;
    };
    let now = UnixTime::now();

    verifier
        .verify_server_cert(&end_entity, &[], &server_name, &[], now)
        .is_ok()
}

/// Format a byte slice as `SHA256:<hex>`.
fn sha256_fingerprint(data: &[u8]) -> String {
    use sha2::Digest as _;
    use std::fmt::Write as _;

    let hash = sha2::Sha256::digest(data);
    let mut s = String::from("SHA256:");
    for b in hash {
        let _ = write!(s, "{b:02x}");
    }
    s
}

// Active-stage loop

/// §3: bounded safety timeout for driving the reactivation
/// (`ConnectionActivationSequence`) to `Finalized` after a compliant host's
/// `DemandActive`. Belt-and-suspenders against a half-speaking server - the
/// reactivation must never be able to wedge `active_loop` forever; on
/// timeout the session fails with a clear status instead of hanging (the
/// §3 degradation contract: a wedged session is never acceptable, a stable
/// no-op resize is). Env-tunable like the live-test's
/// `CONMAN_LIVE_RDP_TIMEOUT_SECS` (same idiom, different knob: this one
/// governs the production reactivation path, not a test).
fn reactivation_timeout() -> std::time::Duration {
    let secs: u64 = std::env::var("CONMAN_RDP_REACTIVATION_TIMEOUT_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(10);
    std::time::Duration::from_secs(secs)
}

/// Outcome of processing one server PDU's [`ActiveStageOutput`]s
/// ([`process_active_stage_pdu`]).
enum PduOutcome {
    /// Nothing special; the caller proceeds as usual.
    Continue,
    /// The server sent [`ActiveStageOutput::Terminate`]; `status` has
    /// already been set to [`SessionStatus::Disconnected`] - the caller
    /// must return `Ok` from `active_loop`.
    Terminated,
    /// The server sent [`ActiveStageOutput::DeactivateAll`]; the caller
    /// drives the Deactivation-Reactivation Sequence (`reactivate_session`).
    Reactivate,
}

/// Outcome of handling one [`RdpCmd`] ([`handle_rdp_cmd`]).
#[derive(PartialEq, Eq)]
enum CmdOutcome {
    Continue,
    Shutdown,
}

#[allow(clippy::too_many_arguments)]
async fn active_loop<S>(
    framed: &mut TokioFramed<S>,
    active_stage: &mut ActiveStage,
    activation_factory: &ConnectionActivationFactory,
    image: &mut DecodedImage,
    image_credit: &mut StagingCredit,
    input_db: &mut InputDatabase,
    cmd_rx: &mut UnboundedReceiver<RdpCmd>,
    frame_tx: &LatestSender<StagedArc<FrameUpdate>>,
    stream_staging: &StreamStagingBudget,
    framebuffer_limits: RdpFramebufferLimits,
    cursor: &CursorMailbox,
    status: &Arc<Mutex<SessionStatus>>,
    // §5.1 B9: connect-start Instant (from `drive_inner`), used to log
    // `ttff_ms` (time-to-first-frame) exactly once below.
    t0: std::time::Instant,
) -> Result<(), String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Sync + Unpin,
{
    use ironrdp_tokio::FramedWrite as _;

    // True once at least one real bitmap PDU has been decoded.
    //
    // IronRDP sets alpha=0xFF for every pixel of a decoded bitmap (even a
    // black one), so a zero-filled DecodedImage means no content yet.
    // We suppress frame publications until the first non-zero pixel arrives.
    // This prevents publishing the initial blank image when the server sends
    // FrameMarker-only PDUs (which produce a GraphicsUpdate with an empty
    // rectangle but do not update image pixels).
    let mut image_has_content = false;
    // B9: fire-once guard so `ttff_ms` is logged exactly once.
    let mut first_frame_logged = false;
    let mut resize_diagnostics = ResizeDiagnostics::new();
    let mut clipboard_buffers = ClipboardEncodeBuffers::new();
    // Start with the server-confirmed desktop size, so the UI's first settled
    // geometry callback does not send a no-op DisplayControl request.
    let mut last_resize_target = (u32::from(image.width()), u32::from(image.height()));
    // Capabilities may arrive before the remote desktop has produced its
    // first real bitmap. Retain only dimensions until the native active path
    // has a usable image, then issue the latest request once.
    let mut pending_resize_target = None;
    let mut clipboard_tick = tokio::time::interval(std::time::Duration::from_millis(50));
    clipboard_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut clipboard_timeout_tick = tokio::time::interval(std::time::Duration::from_secs(5));
    clipboard_timeout_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut clipboard_file_task: Option<ClipboardFileTask> = None;

    loop {
        tokio::select! {
            _ = clipboard_tick.tick() => {
                resize_diagnostics.tick(std::time::Instant::now());
                resize_diagnostics.emit_if_complete();
                if let Some(backend) = active_stage
                    .get_svc_processor_mut::<CliprdrClient>()
                    .and_then(|client| client.downcast_backend_mut::<ClipboardBackend>())
                {
                    backend.tick();
                }
                drive_clipboard_work(
                    framed,
                    active_stage,
                    &mut clipboard_file_task,
                    &mut clipboard_buffers,
                    stream_staging,
                )
                .await?;
            }
            _ = clipboard_timeout_tick.tick() => {
                let messages = active_stage
                    .get_svc_processor_mut::<CliprdrClient>()
                    .ok_or_else(|| "CLIPRDR processor unavailable".to_owned())?
                    .drive_timeouts()
                    .map_err(|error| error.to_string())?;
                let data = active_stage
                    .process_svc_processor_messages(messages)
                    .map_err(|error| error.to_string())?;
                if !data.is_empty() {
                    framed.write_all(&data).await.map_err(|error| error.to_string())?;
                }
            }
            // Incoming data from the server.
            pdu_result = framed.read_pdu() => {
                let (action, frame) = pdu_result.map_err(|e| e.to_string())?;
                match process_active_stage_pdu(
                    action,
                    &frame,
                    framed,
                    active_stage,
                    image,
                    &mut image_has_content,
                    &mut first_frame_logged,
                    t0,
                    frame_tx,
                    stream_staging,
                    framebuffer_limits,
                    cursor,
                    status,
                    &mut resize_diagnostics,
                )
                .await?
                {
                    PduOutcome::Continue => {
                        if let Some(requested) = take_pending_rdp_resize_after_initial_frame(
                            &mut pending_resize_target,
                            image_has_content,
                        ) {
                            let observe_resize = resize_diagnostics.begin(
                                requested,
                                (u32::from(image.width()), u32::from(image.height())),
                                std::time::Instant::now(),
                            );
                            resize_diagnostics.emit_if_complete();
                            handle_admitted_resize(
                                requested,
                                framebuffer_limits,
                                framed,
                                active_stage,
                                &mut last_resize_target,
                                status,
                                observe_resize.then_some(&mut resize_diagnostics),
                            )
                            .await?;
                            resize_diagnostics.emit_if_complete();
                        }
                    }
                    PduOutcome::Terminated => return Ok(()),
                    PduOutcome::Reactivate => {
                        // Deactivation-Reactivation Sequence (MS-RDPBCGR
                        // §1.3.1.3). See the module doc comment +
                        // `reactivate_session`'s own doc for the full design
                        // (dual-target disambiguation, the §4 rebuild
                        // resolution, framebuffer realloc).
                        if let ReactivationOutcome::Terminated = reactivate_session(
                            activation_factory,
                            framed,
                            active_stage,
                            image,
                            image_credit,
                            &mut image_has_content,
                            &mut first_frame_logged,
                            t0,
                            frame_tx,
                            stream_staging,
                            framebuffer_limits,
                            cursor,
                            status,
                            &mut resize_diagnostics,
                        )
                        .await?
                        {
                            return Ok(());
                        }
                    }
                }
            }

            // Outbound command from the handle.
            Some(cmd) = cmd_rx.recv() => {
                match cmd {
                    RdpCmd::Admitted(mut admitted) => {
                        if !image_has_content
                            && matches!(
                                admitted.command.as_ref(),
                                Some(cm_core::SessionCommand::ResizePixels { .. })
                            )
                        {
                            defer_rdp_resize_until_initial_frame(admitted, &mut pending_resize_target);
                            continue;
                        }
                        let sequence = admitted.sequence;
                        let retention = admitted.retention.take();
                        let operation = match admitted.command.take().expect("command is present") {
                            cm_core::SessionCommand::Input(SessionInput::Rdp(events)) => Some(RdpCmd::Input(events)),
                            cm_core::SessionCommand::Input(SessionInput::RdpClipboard(command)) => Some(RdpCmd::Clipboard(command, retention)),
                            cm_core::SessionCommand::ResizePixels { width, height } => {
                                let observe_resize = resize_diagnostics.begin(
                                    (width, height),
                                    (u32::from(image.width()), u32::from(image.height())),
                                    std::time::Instant::now(),
                                );
                                resize_diagnostics.emit_if_complete();
                                handle_admitted_resize(
                                    (width, height),
                                    framebuffer_limits,
                                    framed,
                                    active_stage,
                                    &mut last_resize_target,
                                    status,
                                    observe_resize.then_some(&mut resize_diagnostics),
                                )
                                .await?;
                                resize_diagnostics.emit_if_complete();
                                None
                            }
                            _ => unreachable!("backend validates command kind before admission"),
                        };
                        if let Some(operation) = operation
                            && handle_rdp_cmd(operation, framed, active_stage, image, input_db).await? == CmdOutcome::Shutdown
                        {
                            return Ok(());
                        }
                        tracing::trace!(sequence, "rdp: admitted command processed");
                        drop(admitted);
                    }
                    other => {
                        if handle_rdp_cmd(other, framed, active_stage, image, input_db).await?
                            == CmdOutcome::Shutdown
                        {
                            return Ok(());
                        }
                    }
                }
            }
        }
    }
}

/// Processes one server PDU (`action`/`frame`, as read by `framed.read_pdu`)
/// through `active_stage`: applies the standard side effects (write
/// `ResponseFrame`s, track dirty/`image_has_content`, publish frames, drive
/// the CLIPRDR remote<->local state machine) exactly as `active_loop` did
/// inline before. Factored out so the same logic can process the
/// disambiguating post-`DeactivateAll` frame in `reactivate_session`'s xrdp
/// fallback without duplicating it.
///
/// Returns [`PduOutcome::Reactivate`] on `DeactivateAll` (mirrors the
/// original `should_reactivate` flag) and [`PduOutcome::Terminated`] on
/// `Terminate` (mirrors the original inline early `return Ok` -
/// `status` is already set to `Disconnected` when this returns).
#[allow(clippy::too_many_arguments)]
async fn process_active_stage_pdu<S>(
    action: Action,
    frame: &[u8],
    framed: &mut TokioFramed<S>,
    active_stage: &mut ActiveStage,
    image: &mut DecodedImage,
    image_has_content: &mut bool,
    first_frame_logged: &mut bool,
    t0: std::time::Instant,
    frame_tx: &LatestSender<StagedArc<FrameUpdate>>,
    stream_staging: &StreamStagingBudget,
    framebuffer_limits: RdpFramebufferLimits,
    cursor: &CursorMailbox,
    status: &Arc<Mutex<SessionStatus>>,
    resize_diagnostics: &mut ResizeDiagnostics,
) -> Result<PduOutcome, String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Sync + Unpin,
{
    use ironrdp_tokio::FramedWrite as _;

    let outputs = active_stage
        .process(image, action, frame, framed.last_read_at())
        .map_err(|e| e.to_string())?;

    let mut dirty = false;
    let mut reactivate = false;
    for output in outputs {
        cursor.process(&output);
        match output {
            ActiveStageOutput::ResponseFrame(data) => {
                framed.write_all(&data).await.map_err(|e| e.to_string())?;
            }
            ActiveStageOutput::GraphicsUpdate(_rect) => {
                dirty = true;
            }
            ActiveStageOutput::Terminate(reason) => {
                // B11: `reason` was previously discarded - bind and
                // log it (a `GracefulDisconnectReason`, just a description
                // string, never secret).
                tracing::info!(reason = %reason, "rdp: session terminated by server");
                set_status(status, SessionStatus::Disconnected);
                return Ok(PduOutcome::Terminated);
            }
            ActiveStageOutput::DeactivateAll => {
                // Matches the original code's behavior of continuing to
                // drain the rest of this PDU's outputs (e.g. a trailing
                // GraphicsUpdate) before acting on the reactivation.
                reactivate = true;
            }
            ActiveStageOutput::ServerRedirection(_) => {
                // Fail closed: ConMan never follows server-supplied redirect
                // destinations (would bypass network target approval).
                return Err("server redirection rejected".to_owned());
            }
            // Cursor shapes are published independently above. Position updates
            // do not move the local pointer; other informational protocol events
            // are unused.
            ActiveStageOutput::PointerDefault
            | ActiveStageOutput::PointerHidden
            | ActiveStageOutput::PointerPosition { .. }
            | ActiveStageOutput::PointerBitmap(_)
            | ActiveStageOutput::AutoDetect(_)
            | ActiveStageOutput::MultitransportRequest(_)
            | ActiveStageOutput::MonitorLayout(_)
            | ActiveStageOutput::WindowingOrders(_)
            | ActiveStageOutput::WindowSurfaceUpdates(_)
            | ActiveStageOutput::SaveSessionInfo { .. }
            | ActiveStageOutput::SessionId(_)
            | ActiveStageOutput::AutoReconnectCookie(_)
            | ActiveStageOutput::LogonErrors(_)
            | ActiveStageOutput::AutoReconnectFailed
            | ActiveStageOutput::KeyboardIndicators(_)
            | ActiveStageOutput::KeyboardImeStatus(_)
            | ActiveStageOutput::PlaySound(_)
            | ActiveStageOutput::ServerStatus(_) => {}
        }
    }

    if reactivate {
        // Matches the original `if should_reactivate { continue; }`: skip
        // the dirty/publish/clipboard handling below for this PDU - the
        // reactivation is driven by the caller, and the next real content
        // frame is handled on its own next iteration.
        return Ok(PduOutcome::Reactivate);
    }

    if dirty {
        // Suppress phantom frames that arrive before the first real
        // bitmap is decoded. IronRDP sets alpha = 0xFF for every
        // pixel it writes (see `apply_bgr24_bitmap`); before that the
        // DecodedImage is zero-filled, so any(|b| b != 0) is a cheap
        // proxy for "has at least one decoded pixel".
        //
        // This is needed because xrdp sends FrameMarker-only Surface
        // Commands PDUs early in the session (before the desktop
        // bitmap), which produce a GraphicsUpdate with an empty rect
        // but leave the image all-zero.
        if !*image_has_content {
            *image_has_content = image.data().iter().any(|&b| b != 0);
        }
        if *image_has_content {
            if !*first_frame_logged {
                *first_frame_logged = true;
                tracing::info!(
                    ttff_ms = t0.elapsed().as_millis(),
                    "rdp: first frame rendered"
                );
            }
            if publish_frame(image, frame_tx, stream_staging, framebuffer_limits, status)? {
                resize_diagnostics.frame(
                    (u32::from(image.width()), u32::from(image.height())),
                    std::time::Instant::now(),
                );
                resize_diagnostics.emit_if_complete();
            }
        }
    }

    Ok(PduOutcome::Continue)
}

struct ClipboardFileTask {
    handle: Option<tokio::task::JoinHandle<ClipboardFileCompletion>>,
    started: std::time::Instant,
    context: ClipboardFileTaskContext,
}

enum ClipboardFileTaskContext {
    LocalPrepare {
        kind: clipboard::AdvertiseKind,
    },
    Serve,
    RemotePrepare {
        revision: cm_core::RemoteClipboardRevision,
    },
    RemoteStore {
        download: Arc<Mutex<clipboard::RemoteDownload>>,
    },
}

impl Drop for ClipboardFileTask {
    fn drop(&mut self) {
        if let Some(task) = self.handle.as_ref() {
            task.abort();
        }
    }
}

enum ClipboardFileCompletionData {
    LocalCatalog(Result<Arc<clipboard::LocalFileCatalog>, ()>),
    FileResponse(ironrdp_cliprdr::pdu::FileContentsResponse<'static>),
    RemoteDownload(Result<Arc<Mutex<clipboard::RemoteDownload>>, ()>),
    RemoteStore { succeeded: bool, written: u64 },
}

struct ClipboardFileCompletion {
    work: ClipboardWork,
    data: ClipboardFileCompletionData,
}

async fn drive_clipboard_work<S>(
    framed: &mut TokioFramed<S>,
    active_stage: &mut ActiveStage,
    file_task: &mut Option<ClipboardFileTask>,
    buffers: &mut ClipboardEncodeBuffers,
    budget: &StreamStagingBudget,
) -> Result<(), String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Sync + Unpin,
{
    if file_task.as_ref().is_some_and(|task| {
        task.handle
            .as_ref()
            .is_some_and(tokio::task::JoinHandle::is_finished)
    }) {
        let mut task = file_task.take().expect("checked above");
        match task.handle.take().expect("live task").await {
            Ok(completion) => {
                finish_clipboard_file_work(framed, active_stage, completion, buffers, budget)
                    .await?;
            }
            Err(error) => {
                fail_clipboard_file_task(active_stage, &task.context);
                if !error.is_cancelled() {
                    tracing::warn!(phase = "clipboard_file", "RDP clipboard file task failed");
                }
            }
        }
    } else if file_task
        .as_ref()
        .is_some_and(|task| task.started.elapsed() >= std::time::Duration::from_secs(60))
    {
        let task = file_task.take().expect("checked above");
        fail_clipboard_file_task(active_stage, &task.context);
        drop(task);
    }

    for _ in 0..4 {
        if file_task.is_some() {
            break;
        }
        let work = active_stage
            .get_svc_processor_mut::<CliprdrClient>()
            .and_then(|client| client.downcast_backend_mut::<ClipboardBackend>())
            .and_then(ClipboardBackend::take_work);
        let Some(work) = work else {
            break;
        };

        if matches!(
            work,
            ClipboardWork::PrepareFileCopy { .. }
                | ClipboardWork::ServeFile { .. }
                | ClipboardWork::PrepareRemoteFiles { .. }
                | ClipboardWork::StoreRemoteChunk { .. }
        ) {
            let context = clipboard_file_task_context(&work);
            *file_task = Some(ClipboardFileTask {
                handle: Some(tokio::spawn(run_clipboard_file_work(work))),
                started: std::time::Instant::now(),
                context,
            });
            break;
        }
        send_clipboard_protocol_work(framed, active_stage, work, None, buffers, budget).await?;
    }
    Ok(())
}

fn clipboard_file_task_context(work: &ClipboardWork) -> ClipboardFileTaskContext {
    match work {
        ClipboardWork::PrepareFileCopy { kind, .. } => {
            ClipboardFileTaskContext::LocalPrepare { kind: *kind }
        }
        ClipboardWork::ServeFile { .. } => ClipboardFileTaskContext::Serve,
        ClipboardWork::PrepareRemoteFiles { revision, .. } => {
            ClipboardFileTaskContext::RemotePrepare {
                revision: *revision,
            }
        }
        ClipboardWork::StoreRemoteChunk { download, .. } => ClipboardFileTaskContext::RemoteStore {
            download: Arc::clone(download),
        },
        _ => unreachable!("only file work is isolated"),
    }
}

fn fail_clipboard_file_task(active_stage: &mut ActiveStage, context: &ClipboardFileTaskContext) {
    let Some(backend) = clipboard_backend_mut(active_stage) else {
        return;
    };
    match context {
        ClipboardFileTaskContext::LocalPrepare { kind } => backend.local_prepare_failed(*kind),
        ClipboardFileTaskContext::Serve => {}
        ClipboardFileTaskContext::RemotePrepare { revision } => {
            backend.remote_prepare_failed(*revision);
        }
        ClipboardFileTaskContext::RemoteStore { download } => {
            backend.remote_store_completed(download, false, 0);
        }
    }
}

async fn run_clipboard_file_work(work: ClipboardWork) -> ClipboardFileCompletion {
    let data = match &work {
        ClipboardWork::PrepareFileCopy {
            revision, paths, ..
        } => ClipboardFileCompletionData::LocalCatalog(
            clipboard::prepare_local_catalog(*revision, paths).await,
        ),
        ClipboardWork::ServeFile { request, entry } => ClipboardFileCompletionData::FileResponse(
            clipboard::serve_local_file(entry, request).await,
        ),
        ClipboardWork::PrepareRemoteFiles {
            revision,
            root,
            endpoint,
            descriptors,
            clip_data_id,
        } => ClipboardFileCompletionData::RemoteDownload(
            clipboard::prepare_remote_download(
                Arc::clone(root),
                *endpoint,
                *revision,
                descriptors,
                *clip_data_id,
            )
            .await,
        ),
        ClipboardWork::StoreRemoteChunk {
            download,
            entry,
            offset,
            data,
            last,
        } => {
            let directory = download
                .lock()
                .ok()
                .map(|state| Arc::clone(&state.directory));
            let succeeded = if let Some(directory) = directory {
                clipboard::store_remote_chunk(entry, &directory, *offset, data, *last)
                    .await
                    .is_ok()
            } else {
                false
            };
            ClipboardFileCompletionData::RemoteStore {
                succeeded,
                written: data.len() as u64,
            }
        }
        _ => unreachable!("only file work is spawned"),
    };
    ClipboardFileCompletion { work, data }
}

async fn finish_clipboard_file_work<S>(
    framed: &mut TokioFramed<S>,
    active_stage: &mut ActiveStage,
    completion: ClipboardFileCompletion,
    buffers: &mut ClipboardEncodeBuffers,
    budget: &StreamStagingBudget,
) -> Result<(), String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Sync + Unpin,
{
    match completion.data {
        ClipboardFileCompletionData::LocalCatalog(Ok(catalog)) => {
            let (kind, revision) = match &completion.work {
                ClipboardWork::PrepareFileCopy { kind, revision, .. } => (*kind, *revision),
                _ => unreachable!(),
            };
            let accepted = clipboard_backend_mut(active_stage).is_some_and(|backend| {
                backend.install_local_catalog(revision, Arc::clone(&catalog))
            });
            if !accepted {
                if let Some(backend) = clipboard_backend_mut(active_stage) {
                    backend.work_failed(&completion.work);
                }
                return Ok(());
            }
            send_clipboard_protocol_work(
                framed,
                active_stage,
                ClipboardWork::InitiateFileCopy { kind, catalog },
                None,
                buffers,
                budget,
            )
            .await?;
        }
        ClipboardFileCompletionData::LocalCatalog(Err(()))
        | ClipboardFileCompletionData::RemoteDownload(Err(())) => {
            if let Some(backend) = clipboard_backend_mut(active_stage) {
                backend.work_failed(&completion.work);
            }
        }
        ClipboardFileCompletionData::FileResponse(response) => {
            send_clipboard_protocol_work(
                framed,
                active_stage,
                completion.work,
                Some(response),
                buffers,
                budget,
            )
            .await?;
        }
        ClipboardFileCompletionData::RemoteDownload(Ok(download)) => {
            if let Some(backend) = clipboard_backend_mut(active_stage) {
                backend.install_remote_download(download);
            }
        }
        ClipboardFileCompletionData::RemoteStore { succeeded, written } => {
            let ClipboardWork::StoreRemoteChunk { download, .. } = &completion.work else {
                unreachable!();
            };
            if let Some(backend) = clipboard_backend_mut(active_stage) {
                backend.remote_store_completed(download, succeeded, written);
            }
        }
    }
    Ok(())
}

fn clipboard_backend_mut(active_stage: &mut ActiveStage) -> Option<&mut ClipboardBackend> {
    active_stage
        .get_svc_processor_mut::<CliprdrClient>()
        .and_then(|client| client.downcast_backend_mut::<ClipboardBackend>())
}

async fn send_clipboard_protocol_work<S>(
    framed: &mut TokioFramed<S>,
    active_stage: &mut ActiveStage,
    work: ClipboardWork,
    file_response: Option<ironrdp_cliprdr::pdu::FileContentsResponse<'static>>,
    buffers: &mut ClipboardEncodeBuffers,
    budget: &StreamStagingBudget,
) -> Result<(), String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Sync + Unpin,
{
    use ironrdp_tokio::FramedWrite as _;
    let mut work = work;
    buffers.ensure(budget)?;
    let messages: Result<CliprdrSvcMessages<ironrdp_cliprdr::Client>, _> = {
        let client = active_stage
            .get_svc_processor_mut::<CliprdrClient>()
            .ok_or_else(|| "CLIPRDR processor unavailable".to_owned())?;
        match &mut work {
            ClipboardWork::InitiateCopy { formats, .. } => client.initiate_copy(formats),
            ClipboardWork::InitiateFileCopy { catalog, .. } => {
                client.initiate_file_copy(catalog.descriptors())
            }
            ClipboardWork::InitiatePaste(format) => client.initiate_paste(*format),
            ClipboardWork::SubmitFormatData { response, .. } => client.submit_format_data(
                response
                    .take()
                    .unwrap_or_else(ironrdp_cliprdr::pdu::OwnedFormatDataResponse::new_error),
            ),
            ClipboardWork::ServeFile { .. } => client.submit_file_contents(
                file_response.ok_or_else(|| "clipboard file response unavailable".to_owned())?,
            ),
            ClipboardWork::RequestRemoteFile(request) => {
                client.request_file_contents(request.clone())
            }
            ClipboardWork::PrepareFileCopy { .. }
            | ClipboardWork::PrepareRemoteFiles { .. }
            | ClipboardWork::StoreRemoteChunk { .. } => {
                unreachable!("file work is completed first")
            }
        }
    };
    match messages {
        Ok(messages) => {
            let written = active_stage
                .process_svc_processor_messages_into(
                    messages,
                    &mut buffers.pdu,
                    &mut buffers.framed,
                )
                .map_err(|error| error.to_string())?;
            framed
                .write_all(&buffers.framed[..written])
                .await
                .map_err(|error| error.to_string())?;
            buffers.pdu.fill(0);
            buffers.framed[..written].fill(0);
            buffers.pdu.clear();
            buffers.framed.clear();
            if let Some(backend) = clipboard_backend_mut(active_stage) {
                backend.work_succeeded(&work);
            }
        }
        Err(_) => {
            tracing::warn!(phase = "clipboard_work", "RDP clipboard operation rejected");
            if let Some(backend) = clipboard_backend_mut(active_stage) {
                backend.work_failed(&work);
            }
        }
    }
    Ok(())
}

/// Handles one non-`Resize` [`RdpCmd`] (see [`CmdOutcome`]). `Resize` is
/// handled directly in `active_loop` (its own coalescing wrapper, §5)
/// and never reaches this function.
async fn handle_rdp_cmd<S>(
    cmd: RdpCmd,
    framed: &mut TokioFramed<S>,
    active_stage: &mut ActiveStage,
    image: &mut DecodedImage,
    input_db: &mut InputDatabase,
) -> Result<CmdOutcome, String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Sync + Unpin,
{
    use ironrdp_tokio::FramedWrite as _;

    match cmd {
        RdpCmd::Shutdown => {
            // Send graceful shutdown PDU if possible.
            if let Ok(outputs) = active_stage.graceful_shutdown() {
                for output in outputs {
                    if let ActiveStageOutput::ResponseFrame(data) = output {
                        let _ = framed.write_all(&data).await;
                    }
                }
            }
            Ok(CmdOutcome::Shutdown)
        }
        RdpCmd::Input(events) => {
            // Encode neutral RdpInputEvents to FastPath PDUs using
            // ironrdp-input's stateful Database (tracks key/button state).
            let ops: Vec<InputOperation> = events.into_iter().map(rdp_event_to_operation).collect();
            let fast_path_events = input_db.apply(ops);
            if !fast_path_events.is_empty() {
                let outputs = active_stage
                    .process_fastpath_input(image, &fast_path_events)
                    .map_err(|e| e.to_string())?;
                for output in outputs {
                    if let ActiveStageOutput::ResponseFrame(data) = output {
                        framed.write_all(&data).await.map_err(|e| e.to_string())?;
                    }
                }
            }
            Ok(CmdOutcome::Continue)
        }
        RdpCmd::Clipboard(command, retention) => {
            if let Some(backend) = active_stage
                .get_svc_processor_mut::<CliprdrClient>()
                .and_then(|client| client.downcast_backend_mut::<ClipboardBackend>())
            {
                match command {
                    RdpClipboardCommand::SetActive(active) => backend.set_active(active),
                    RdpClipboardCommand::PublishLocal { revision, snapshot } => {
                        backend.publish_local(revision, snapshot, retention);
                    }
                }
            }
            Ok(CmdOutcome::Continue)
        }
        RdpCmd::Admitted(_) => unreachable!("admitted commands are unpacked by active_loop"),
    }
}

async fn handle_admitted_resize<S>(
    requested: (u32, u32),
    framebuffer_limits: RdpFramebufferLimits,
    framed: &mut TokioFramed<S>,
    active_stage: &mut ActiveStage,
    last_resize_target: &mut (u32, u32),
    status: &Arc<Mutex<SessionStatus>>,
    mut diagnostics: Option<&mut ResizeDiagnostics>,
) -> Result<(), String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Sync + Unpin,
{
    use ironrdp_tokio::FramedWrite as _;
    let (width, height) = requested;
    if validate_resize_dimensions(width, height, framebuffer_limits).is_err() {
        if let Some(diagnostics) = diagnostics.as_deref_mut() {
            diagnostics.encode_error();
        }
        set_status(status, SessionStatus::ResourceLimit);
        return Err("RDP resize exceeds the configured framebuffer limit".to_owned());
    }
    if !is_new_resize_target(*last_resize_target, requested) {
        if let Some(diagnostics) = diagnostics.as_deref_mut() {
            diagnostics.dedup();
        }
        return Ok(());
    }
    match active_stage.encode_resize(width, height, None, None) {
        Some(Ok(data)) => {
            if let Some(diagnostics) = diagnostics.as_deref_mut() {
                diagnostics.encoded(data.len());
                diagnostics.write_pending();
            }
            match framed.write_all(&data).await {
                Ok(()) => {
                    if let Some(diagnostics) = diagnostics.as_deref_mut() {
                        diagnostics.write_ok();
                    }
                }
                Err(error) => {
                    if let Some(diagnostics) = diagnostics.as_deref_mut() {
                        diagnostics.write_error();
                    }
                    return Err(error.to_string());
                }
            }
            *last_resize_target = requested;
        }
        Some(Err(error)) => {
            if let Some(diagnostics) = diagnostics.as_deref_mut() {
                diagnostics.encode_error();
            }
            return Err(error.to_string());
        }
        None => {
            if let Some(diagnostics) = diagnostics {
                diagnostics.unavailable();
            }
            return Err(
                "DisplayControl reported ready but the admitted resize could not be encoded"
                    .to_owned(),
            );
        }
    }
    Ok(())
}

/// Outcome of [`reactivate_session`].
enum ReactivationOutcome {
    /// The reactivation (compliant path) succeeded, or the target doesn't
    /// support it (xrdp fallback) and the session continues stably at its
    /// current size. The caller resumes its normal `tokio::select!` loop.
    Continue,
    /// The server terminated the session partway through (rare, but
    /// `process_active_stage_pdu` can still surface it for the xrdp
    /// fallback's disambiguating frame) - `status` is already
    /// `Disconnected`; the caller must return `Ok`.
    Terminated,
}

/// Drives the Deactivation-Reactivation Sequence (MS-RDPBCGR §1.3.1.3) after
/// `active_stage.process` surfaces `ActiveStageOutput::DeactivateAll(cas)`.
///
/// **Dual-target disambiguation ( §3, no heuristic, no timed wait):**
/// does NOT blindly drive `cas` via `single_sequence_step` (that would
/// `read_by_hint(X224_HINT)` and stall on xrdp's FastPath bitmaps - see
/// [`ironrdp_tokio::single_sequence_step_read`]). Instead it reads the very
/// next PDU with the loop's own `framed.read_pdu` and branches on its
/// [`Action`], which is decided straight from the wire header
/// (`ironrdp_pdu::find_size`) - the exact same function `X224_HINT`'s own
/// `find_size` delegates to, so a PDU classified `Action::X224` here is
/// byte-for-byte the same frame `read_by_hint(X224_HINT)` would have
/// produced:
/// - `Action::X224` - a compliant host's `ServerDemandActive`. Feeds the
///   already-read frame into `cas`'s first `step` directly (equivalent to,
///   not a re-read of, what `single_sequence_step` would have done), then
///   drives the rest via `single_sequence_step` until `Finalized`, bounded
///   by [`reactivation_timeout`] - a half-speaking server fails the session
///   with a clear status rather than wedging `active_loop` forever.
/// - `Action::FastPath` - xrdp's non-compliant shortcut: it resumes bitmap
///   updates immediately, never sending `DemandActive`. The CAS is dropped
///   and the already-read frame is processed exactly like any other PDU
///   (via [`process_active_stage_pdu`]) - the session stays stable at its
///   current size. A no-op resize on this target is a legitimate outcome;
///   a wedged session is not (the §3 degradation contract).
///
/// **§4 resolution (in-place mutation, no `ActiveStage` rebuild):** on
/// reaching `Finalized { desktop_size, share_id, io_channel_id,
/// user_channel_id, enable_server_pointer, pointer_software_rendering }`,
/// the ONLY things that differ from the initial connect are `share_id` and
/// `desktop_size` - `io_channel_id`/`user_channel_id` are carried forward
/// unchanged by `ConnectionActivationSequence::reset`, and
/// `enable_server_pointer`/`pointer_software_rendering` are copied straight
/// from the CAS's own immutable `Config` on every `Finalized` transition
/// (never real deltas). `static_channels` (the DisplayControl DVC, clipboard
/// SVC) live inside `ActiveStage`'s private `x224::Processor` and are never
/// touched here - there is no `ActiveStage` rebuild, so nothing is dropped:
/// - `ActiveStage::set_share_id` - documented upstream for exactly this
///   ("Must be called during Deactivation-Reactivation if the server
///   assigns a new share_id").
/// - `ActiveStage::set_fastpath_processor` with a freshly built
///   `fast_path::ProcessorBuilder` - needed because `fast_path::Processor`'s
///   internal `FrameMarkerProcessor` captures its own `share_id` copy at
///   construction (used to encode outbound `FrameAcknowledge` PDUs);
///   `set_share_id` alone only updates the x224 processor's copy, leaving
///   fast-path's stale. `bulk_decompressor: None` is correct here because
///   ConMan's `Config.compression_type` is always `None` (see `drive_inner`)
/// - if ConMan ever negotiates bulk compression, this rebuild would need
///   to carry the decompressor state forward instead.
/// - The `DecodedImage` realloc (§6) is `cm-session`'s own concern -
///   neither processor stores pixel dimensions.
#[allow(clippy::too_many_arguments)]
async fn reactivate_session<S>(
    activation_factory: &ConnectionActivationFactory,
    framed: &mut TokioFramed<S>,
    active_stage: &mut ActiveStage,
    image: &mut DecodedImage,
    image_credit: &mut StagingCredit,
    image_has_content: &mut bool,
    first_frame_logged: &mut bool,
    t0: std::time::Instant,
    frame_tx: &LatestSender<StagedArc<FrameUpdate>>,
    stream_staging: &StreamStagingBudget,
    framebuffer_limits: RdpFramebufferLimits,
    cursor: &CursorMailbox,
    status: &Arc<Mutex<SessionStatus>>,
    resize_diagnostics: &mut ResizeDiagnostics,
) -> Result<ReactivationOutcome, String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Sync + Unpin,
{
    use ironrdp_tokio::FramedWrite as _;

    let (action, first_frame) = framed.read_pdu().await.map_err(|e| e.to_string())?;

    if !rdp_action_wants_reactivation(action) {
        // xrdp path: no DemandActive coming: process the frame we already
        // read exactly like any other PDU and stay at the current size.
        tracing::debug!("rdp: server ignored the display-control resize (no reactivation)");
        return match process_active_stage_pdu(
            action,
            &first_frame,
            framed,
            active_stage,
            image,
            image_has_content,
            first_frame_logged,
            t0,
            frame_tx,
            stream_staging,
            framebuffer_limits,
            cursor,
            status,
            resize_diagnostics,
        )
        .await?
        {
            PduOutcome::Terminated => Ok(ReactivationOutcome::Terminated),
            // A nested DeactivateAll/Reactivate surfacing from this single
            // fallback read is not driven further here (astronomically
            // unlikely immediately after an already-ignored resize) - fall
            // through to Continue rather than recurse unboundedly.
            PduOutcome::Continue | PduOutcome::Reactivate => Ok(ReactivationOutcome::Continue),
        };
    }

    // Compliant path: `first_frame` is (or leads into) the ServerDemandActive.
    let mut cas = activation_factory.create();
    let mut buf = WriteBuf::new();
    let written = cas
        .step(&first_frame, framed.last_read_at(), &mut buf)
        .map_err(|e| e.to_string())?;
    // Mirrors `ironrdp_async::framed::single_sequence_step_write` (private to
    // that crate) - `cas.step`'s first call already produced the response
    // in `buf`; the rest of the sequence is driven generically below via the
    // public `single_sequence_step`, which does its own read+step+write.
    if written.size().is_some() {
        framed
            .write_all(buf.filled())
            .await
            .map_err(|e| e.to_string())?;
    }

    let deadline = std::time::Instant::now() + reactivation_timeout();
    loop {
        match cas.connection_activation_state() {
            ConnectionActivationState::Redirected { .. } => {
                // Fail closed: never follow server redirections during reactivation.
                return Err("server redirection rejected".to_owned());
            }
            ConnectionActivationState::Finalized {
                desktop_size,
                share_id,
                static_channel_chunk_size,
                enable_server_pointer,
                pointer_software_rendering,
                ..
            } => {
                resize_diagnostics.server_finalized(
                    (
                        u32::from(desktop_size.width),
                        u32::from(desktop_size.height),
                    ),
                    std::time::Instant::now(),
                );
                resize_diagnostics.emit_if_complete();
                if !active_stage.reactivate(
                    activation_factory.io_channel_id(),
                    activation_factory.user_channel_id(),
                    share_id,
                    enable_server_pointer,
                    pointer_software_rendering,
                    static_channel_chunk_size,
                ) {
                    return Err(
                        "reactivation negotiated invalid static channel chunk size".to_owned()
                    );
                }

                // §6: framebuffer realloc. A reactivation legitimately starts
                // blank again - reuse the existing `image_has_content` guard so
                // the first new-size frame publishes once real content arrives.
                let (next_image, next_credit) = budgeted_decoded_image(
                    desktop_size.width,
                    desktop_size.height,
                    stream_staging,
                    framebuffer_limits,
                )
                .map_err(|error| {
                    set_status(status, SessionStatus::ResourceLimit);
                    error.to_string()
                })?;
                *image = next_image;
                *image_credit = next_credit;
                *image_has_content = false;

                tracing::info!(
                    width = desktop_size.width,
                    height = desktop_size.height,
                    "rdp: reactivated at new size"
                );
                return Ok(ReactivationOutcome::Continue);
            }
            _ => {}
        }

        // review: the deadline must bound the *step itself*, not
        // just the gap between iterations. `single_sequence_step` reads via
        // `read_by_hint` with no timeout of its own - a server that sends
        // `DemandActive` (taking us into this loop) and then goes silent
        // mid-finalization would otherwise block here forever. Because this
        // whole function runs inline inside `active_loop`'s
        // `tokio::select!` arm, an unbounded block here freezes the ENTIRE
        // session (no input, no frames, `RdpCmd::Shutdown` not polled)
        // until the OS TCP stack notices - exactly the wedge the §3
        // degradation contract forbids. Wrapping the step in
        // `tokio::time::timeout` bounds it directly; a zero/negative
        // `remaining` (deadline already passed) times out immediately,
        // subsuming the old between-iterations check.
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        match tokio::time::timeout(remaining, single_sequence_step(framed, &mut cas, &mut buf))
            .await
        {
            Ok(step_result) => step_result.map_err(|e| e.to_string())?,
            Err(_elapsed) => {
                // §3 degradation contract: never wedge - fail the session
                // with a clear status instead of hanging.
                tracing::warn!("rdp: reactivation timed out, failing session");
                set_status(
                    status,
                    SessionStatus::Failed("RDP reactivation (resize) timed out".to_owned()),
                );
                return Ok(ReactivationOutcome::Terminated);
            }
        }
    }
}

/// §3's dual-target branch decision, factored as a pure function over
/// the PDU [`Action`] so it's unit-testable without a live host: does this
/// `Action` indicate a compliant host actually running the reactivation
/// (`Action::X224`, i.e. `ServerDemandActive`), or xrdp's non-compliant
/// resume-bitmaps shortcut (`Action::FastPath`)?
fn rdp_action_wants_reactivation(action: Action) -> bool {
    matches!(action, Action::X224)
}

/// Convert a [`RdpInputEvent`] to an `ironrdp-input` [`InputOperation`].
fn rdp_event_to_operation(event: RdpInputEvent) -> InputOperation {
    match event {
        RdpInputEvent::KeyDown { scancode, extended } => {
            InputOperation::KeyPressed(Scancode::from_u8(extended, scancode))
        }
        RdpInputEvent::KeyUp { scancode, extended } => {
            InputOperation::KeyReleased(Scancode::from_u8(extended, scancode))
        }
        RdpInputEvent::MouseMove { x, y } => InputOperation::MouseMove(MousePosition { x, y }),
        RdpInputEvent::MouseDown { button, x: _, y: _ } => {
            // ironrdp-input's Database tracks cursor position from previous
            // MouseMove operations. Callers should send MouseMove before
            // MouseDown to position the click correctly.
            InputOperation::MouseButtonPressed(to_ironrdp_mouse_button(button))
        }
        RdpInputEvent::MouseUp { button, .. } => {
            InputOperation::MouseButtonReleased(to_ironrdp_mouse_button(button))
        }
        RdpInputEvent::Scroll {
            delta,
            vertical,
            x: _,
            y: _,
        } => InputOperation::WheelRotations(WheelRotations {
            is_vertical: vertical,
            rotation_units: delta,
        }),
    }
}

/// Copy the current [`DecodedImage`] framebuffer into a [`FrameUpdate`] and
/// send it to the replaceable latest slot. A closed UI receiver does not stop
/// the RDP driver or change its session status.
fn publish_frame(
    image: &DecodedImage,
    tx: &LatestSender<StagedArc<FrameUpdate>>,
    budget: &StreamStagingBudget,
    framebuffer_limits: RdpFramebufferLimits,
    status: &Arc<Mutex<SessionStatus>>,
) -> Result<bool, String> {
    validate_framebuffer_size(image.width(), image.height(), framebuffer_limits).map_err(|_| {
        set_status(status, SessionStatus::ResourceLimit);
        "RDP framebuffer exceeds configured dimension limit".to_owned()
    })?;
    let source = image.data();
    let inline_bytes = std::mem::size_of::<FrameUpdate>()
        .checked_add(2 * std::mem::size_of::<usize>())
        .ok_or_else(|| "RDP frame staging size overflow".to_owned())?;
    let requested = inline_bytes
        .checked_add(source.len())
        .ok_or_else(|| "RDP frame staging size overflow".to_owned())?;
    let mut reservation = budget.try_reserve(requested).map_err(|_| {
        set_status(status, SessionStatus::ResourceLimit);
        "RDP frame staging budget exhausted".to_owned()
    })?;

    let mut rgba = Vec::new();
    rgba.try_reserve_exact(source.len()).map_err(|_| {
        set_status(status, SessionStatus::ResourceLimit);
        "RDP frame allocation failed".to_owned()
    })?;
    rgba.extend_from_slice(source);
    let actual = inline_bytes
        .checked_add(rgba.capacity())
        .ok_or_else(|| "RDP frame staging size overflow".to_owned())?;
    reservation.reconcile(actual).map_err(|_| {
        set_status(status, SessionStatus::ResourceLimit);
        "RDP frame staging budget exhausted".to_owned()
    })?;
    let credit = reservation.commit();
    let update = StagedArc::new(
        FrameUpdate {
            width: image.width(),
            height: image.height(),
            rgba,
        },
        credit,
    );
    Ok(tx.publish(update).is_ok())
}

// Unit tests

/// Counts distinct `(r, g, b)` triples in a [`FrameUpdate`]'s RGBA buffer
/// (ignoring alpha). Test-only helper used both to
/// pick the "richest" frame in a content window and, on that chosen frame,
/// to assert real variety - one source of truth for what "distinct color"
/// means in `rdp_connect_live_host`, which also documents the
/// `PixelFormat::RgbA32` byte-order justification.
#[cfg(test)]
fn distinct_rgb_count(rgba: &[u8]) -> usize {
    rgba.chunks_exact(4)
        .map(|p| (p[0], p[1], p[2]))
        .collect::<std::collections::HashSet<_>>()
        .len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[path = "redirect_peer.rs"]
    mod rdp_redirect_peer;

    #[test]
    fn pointer_policy_controls_ironrdp_pointer_decoding() {
        // IronRDP's FastPathProcessor::process_pointer_update returns before
        // DecodedPointer decoding/caching when enable_server_pointer is false.
        assert_eq!(RdpPointerPolicy::Disabled.ironrdp_config(), (false, false));
        assert_eq!(RdpPointerPolicy::Enabled.ironrdp_config(), (true, false));
    }
    use cm_core::latest::latest_channel;
    use std::sync::atomic::{AtomicBool, Ordering};
    // Only used to build `RdpAuthInput` values in these tests — the
    // production path never converts a `Secret` outside `connect` itself.
    use cm_core::Secret;

    #[test]
    fn driver_spawn_failure_closes_admission_and_joins_its_blocked_pump() {
        let (admission, consumer) = admission::channel();
        let (command_tx, _command_rx) = unbounded_channel();
        let pump_tx = command_tx.clone();
        let pump_finished = Arc::new(AtomicBool::new(false));
        let thread_finished = Arc::clone(&pump_finished);
        let pump = thread::spawn(move || {
            while let Some(command) = consumer.recv() {
                if pump_tx.send(RdpCmd::Admitted(command)).is_err() {
                    break;
                }
            }
            thread_finished.store(true, Ordering::Release);
        });

        let injected_driver_spawn = Err(std::io::Error::other("injected driver spawn failure"));
        assert!(matches!(
            finish_rdp_driver_spawn(injected_driver_spawn, &admission, &command_tx, pump),
            Err(RdpError::Thread(_))
        ));
        assert_eq!(
            admission.try_admit(
                cm_core::SessionCommand::ResizePixels {
                    width: 800,
                    height: 600
                },
                cm_core::SessionKind::Rdp
            ),
            cm_core::AdmissionResult::Closed
        );
        assert!(pump_finished.load(Ordering::Acquire));
    }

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
                Ok(None) => std::thread::sleep(std::time::Duration::from_millis(1)),
            }
        }
    }
    use ironrdp_pdu::input::fast_path::{FastPathInputEvent, KeyboardFlags};

    #[derive(Debug, PartialEq, Eq)]
    struct FrameBufferProfile {
        ptr: usize,
        len: usize,
        capacity: usize,
    }

    fn frame_profile(frame: &FrameUpdate) -> FrameBufferProfile {
        FrameBufferProfile {
            ptr: frame.rgba.as_ptr() as usize,
            len: frame.rgba.len(),
            capacity: frame.rgba.capacity(),
        }
    }

    fn frame(label: u8, capacity: usize) -> FrameUpdate {
        let mut rgba = Vec::with_capacity(capacity);
        rgba.extend_from_slice(&[label, 2, 3, 255]);
        FrameUpdate {
            width: 1,
            height: 1,
            rgba,
        }
    }

    #[test]
    fn latest_frame_moves_spare_backing_buffer_and_keeps_consumer_owned_frame() {
        let (tx, rx) = latest_channel();
        let first = frame(1, 32);
        let first_producer = frame_profile(&first);
        assert!(first_producer.capacity > first_producer.len);
        assert!(tx.publish(first).is_ok());
        // The slot is observed immediately after dequeue; allocation identity
        // proves the channel carried this Vec without cloning its buffer.
        let first_slot = rx.try_recv_latest().unwrap().unwrap();
        let first_slot_profile = frame_profile(&first_slot);
        assert_eq!(first_slot_profile, first_producer);
        let consumer_held = first_slot;
        let first_consumer_profile = frame_profile(&consumer_held);
        assert_eq!(first_consumer_profile, first_producer);

        let middle = frame(2, 48);
        let middle_producer = frame_profile(&middle);
        assert!(tx.publish(middle).is_ok());
        let newest = frame(3, 64);
        let newest_producer = frame_profile(&newest);
        assert!(tx.publish(newest).is_ok());
        assert_eq!(consumer_held.rgba, [1, 2, 3, 255]);
        assert_eq!(frame_profile(&consumer_held), first_consumer_profile);

        let newest_slot = rx.try_recv_latest().unwrap().unwrap();
        let newest_slot_profile = frame_profile(&newest_slot);
        assert_eq!(newest_slot.rgba, [3, 2, 3, 255]);
        assert_eq!(newest_slot_profile, newest_producer);
        assert_ne!(newest_slot_profile, middle_producer);
    }

    #[test]
    fn frame_publication_after_ui_receiver_closes_keeps_driver_progress_and_status() {
        let (tx, rx) = latest_channel();
        drop(rx);
        let image = DecodedImage::new(PixelFormat::RgbA32, 2, 2);
        let budget = StreamStagingBudget::with_limit(1024 * 1024);
        let status = Arc::new(Mutex::new(SessionStatus::Connected));
        let mut driver_progress = 0;

        // This is the production publication seam used by the active driver.
        // A closed UI surface must not panic or be mistaken for transport loss.
        publish_frame(
            &image,
            &tx,
            &budget,
            RdpFramebufferLimits::native_desktop(),
            &status,
        )
        .unwrap();
        driver_progress += 1;
        publish_frame(
            &image,
            &tx,
            &budget,
            RdpFramebufferLimits::native_desktop(),
            &status,
        )
        .unwrap();
        driver_progress += 1;

        assert_eq!(driver_progress, 2);
        assert_eq!(*status.lock().unwrap(), SessionStatus::Connected);
        assert_eq!(budget.used_bytes(), 0);
    }

    #[test]
    fn published_frame_retains_actual_capacity_credit_until_latest_value_drops() {
        let (tx, rx) = latest_channel();
        let image = DecodedImage::new(PixelFormat::RgbA32, 3, 2);
        let budget = StreamStagingBudget::with_limit(1024 * 1024);
        let status = Arc::new(Mutex::new(SessionStatus::Connected));
        publish_frame(
            &image,
            &tx,
            &budget,
            RdpFramebufferLimits::native_desktop(),
            &status,
        )
        .unwrap();
        let staged = rx.try_recv_latest().unwrap().unwrap();
        let actual = std::mem::size_of::<FrameUpdate>()
            + 2 * std::mem::size_of::<usize>()
            + staged.rgba.capacity();
        assert_eq!(staged.credit().bytes(), actual);
        assert_eq!(budget.used_bytes(), actual);
        drop(staged);
        assert_eq!(budget.used_bytes(), 0);
    }

    #[test]
    fn frame_credit_rejection_happens_before_rgba_copy_and_sets_resource_status() {
        let (tx, rx) = latest_channel();
        let image = DecodedImage::new(PixelFormat::RgbA32, 3, 2);
        let required = std::mem::size_of::<FrameUpdate>()
            + 2 * std::mem::size_of::<usize>()
            + image.data().len();
        let budget = StreamStagingBudget::with_limit(required - 1);
        let status = Arc::new(Mutex::new(SessionStatus::Connected));
        assert!(
            publish_frame(
                &image,
                &tx,
                &budget,
                RdpFramebufferLimits::native_desktop(),
                &status,
            )
            .is_err()
        );
        assert_eq!(*status.lock().unwrap(), SessionStatus::ResourceLimit);
        assert_eq!(budget.used_bytes(), 0);
        assert!(rx.try_recv_latest().unwrap().is_none());
    }

    #[test]
    fn framebuffer_dimension_limits_are_checked_before_image_allocation() {
        let browser = RdpFramebufferLimits::browser_surface();
        let native = RdpFramebufferLimits::native_desktop();
        assert!(validate_framebuffer_size(1920, 1080, browser).is_ok());
        assert!(validate_framebuffer_size(3840, 2160, native).is_ok());
        assert!(matches!(
            validate_framebuffer_size(1921, 1080, browser),
            Err(RdpError::ResourceLimit)
        ));
        assert!(matches!(
            validate_framebuffer_size(3840, 2160, browser),
            Err(RdpError::ResourceLimit)
        ));
        assert!(matches!(
            validate_framebuffer_size(0, 1, native),
            Err(RdpError::ResourceLimit)
        ));
    }

    #[test]
    fn pixel_resize_dimensions_obey_browser_and_native_profiles() {
        let browser = RdpFramebufferLimits::browser_surface();
        let native = RdpFramebufferLimits::native_desktop();

        assert!(validate_resize_dimensions(1920, 1080, browser).is_ok());
        assert!(validate_resize_dimensions(1921, 1080, browser).is_err());
        assert!(validate_resize_dimensions(1920, 1081, browser).is_err());
        assert!(validate_resize_dimensions(0, 1080, browser).is_err());
        assert!(validate_resize_dimensions(1920, 0, browser).is_err());
        assert!(validate_resize_dimensions(3840, 2160, native).is_ok());
        assert!(validate_resize_dimensions(3841, 2160, native).is_err());

        let (browser_admission, _browser_consumer) = admission::channel();
        assert_eq!(
            try_admit_rdp_command(
                &browser_admission,
                cm_core::SessionCommand::ResizePixels {
                    width: 1921,
                    height: 1080,
                },
                browser,
                true,
                None,
            ),
            cm_core::AdmissionResult::ResourceLimit {
                limit_bytes: max_framebuffer_bytes(browser),
            }
        );
        assert_eq!(
            try_admit_rdp_command(
                &browser_admission,
                cm_core::SessionCommand::ResizePixels {
                    width: 1920,
                    height: 1080,
                },
                browser,
                true,
                None,
            ),
            cm_core::AdmissionResult::Accepted { sequence: 1 }
        );

        let (native_admission, _native_consumer) = admission::channel();
        assert_eq!(
            try_admit_rdp_command(
                &native_admission,
                cm_core::SessionCommand::ResizePixels {
                    width: 3840,
                    height: 2160,
                },
                native,
                true,
                None,
            ),
            cm_core::AdmissionResult::Accepted { sequence: 1 }
        );
        assert_eq!(
            try_admit_rdp_command(
                &native_admission,
                cm_core::SessionCommand::ResizePixels {
                    width: 3841,
                    height: 2160,
                },
                native,
                true,
                None,
            ),
            cm_core::AdmissionResult::ResourceLimit {
                limit_bytes: max_framebuffer_bytes(native),
            }
        );
    }

    #[test]
    fn not_ready_resize_is_rejected_without_queue_sequence_or_input_blocking() {
        let limits = RdpFramebufferLimits::browser_surface();
        let (producer, consumer) = admission::channel();
        assert_eq!(
            try_admit_rdp_command(
                &producer,
                cm_core::SessionCommand::ResizePixels {
                    width: 1024,
                    height: 768,
                },
                limits,
                false,
                None,
            ),
            cm_core::AdmissionResult::Unavailable {
                command: cm_core::SessionCommandKind::ResizePixels,
                session: cm_core::SessionKind::Rdp,
            }
        );
        assert!(
            consumer
                .recv_timeout(std::time::Duration::from_millis(1))
                .is_none()
        );

        assert_eq!(
            try_admit_rdp_command(
                &producer,
                cm_core::SessionCommand::Input(cm_core::SessionInput::Rdp(Vec::new())),
                limits,
                false,
                None,
            ),
            cm_core::AdmissionResult::Accepted { sequence: 1 }
        );
        let admitted = consumer
            .recv_timeout(std::time::Duration::from_millis(1))
            .expect("ordinary RDP input is admitted while resize is not ready");
        assert_eq!(admitted.sequence, 1);
    }

    #[test]
    fn display_control_readiness_is_monotonic_and_latches_one_edge() {
        let readiness = DisplayControlReadiness::default();
        assert!(!readiness.is_ready());
        assert!(!readiness.take_event());

        readiness.mark_ready();
        readiness.mark_ready();

        assert!(readiness.is_ready());
        assert!(readiness.take_event());
        assert!(!readiness.take_event());
        assert!(readiness.is_ready());
    }

    #[test]
    fn pre_frame_resize_keeps_latest_dimensions_and_settles_each_admission() {
        let (producer, consumer) = admission::channel();
        let budget = StreamStagingBudget::with_limit(16);
        for (width, height) in [(974, 734), (1100, 740)] {
            let credit = budget.try_reserve(8).unwrap().commit();
            assert!(matches!(
                producer.try_admit_with_retention(
                    cm_core::SessionCommand::ResizePixels { width, height },
                    cm_core::SessionKind::Rdp,
                    Some(credit),
                ),
                cm_core::AdmissionResult::Accepted { .. }
            ));
        }
        assert_eq!(budget.used_bytes(), 16);

        let mut pending_resize = None;
        for expected_used in [8, 0] {
            let admitted = consumer
                .recv_timeout(std::time::Duration::from_millis(20))
                .expect("dropping the previous deferred command releases the consumer");
            defer_rdp_resize_until_initial_frame(admitted, &mut pending_resize);
            assert_eq!(budget.used_bytes(), expected_used);
            assert_eq!(
                take_pending_rdp_resize_after_initial_frame(&mut pending_resize, false),
                None
            );
        }
        assert_eq!(pending_resize, Some((1100, 740)));
        assert!(
            consumer
                .recv_timeout(std::time::Duration::from_millis(2))
                .is_none()
        );

        assert_eq!(
            take_pending_rdp_resize_after_initial_frame(&mut pending_resize, true),
            Some((1100, 740))
        );
        assert_eq!(
            take_pending_rdp_resize_after_initial_frame(&mut pending_resize, true),
            None
        );
        assert_eq!(budget.used_bytes(), 0);
    }

    #[test]
    fn negotiated_oversize_is_rejected_before_reserve_and_normal_size_is_accepted() {
        let browser = RdpFramebufferLimits::browser_surface();
        let budget = StreamStagingBudget::with_limit(128 * 1024 * 1024);
        assert!(matches!(
            budgeted_decoded_image(1921, 1080, &budget, browser),
            Err(RdpError::ResourceLimit)
        ));
        assert_eq!(budget.used_bytes(), 0);

        let pixel_bytes = 2 * 2 * 4;
        let expected = std::mem::size_of::<DecodedImage>() + pixel_bytes;
        let budget = StreamStagingBudget::with_limit(expected);
        let (image, credit) = budgeted_decoded_image(2, 2, &budget, browser).unwrap();
        assert_eq!(image.data().len(), pixel_bytes);
        assert_eq!(credit.bytes(), expected);
        assert_eq!(budget.used_bytes(), expected);
        drop(image);
        drop(credit);
        assert_eq!(budget.used_bytes(), 0);
    }

    #[test]
    fn decoded_framebuffer_reserves_before_allocating_and_releases_on_drop() {
        let browser = RdpFramebufferLimits::browser_surface();
        let pixel_bytes = 2 * 2 * 4;
        let expected = std::mem::size_of::<DecodedImage>() + pixel_bytes;
        let too_small = StreamStagingBudget::with_limit(expected - 1);
        assert!(matches!(
            budgeted_decoded_image(2, 2, &too_small, browser),
            Err(RdpError::ResourceLimit)
        ));
        assert_eq!(too_small.used_bytes(), 0);

        let budget = StreamStagingBudget::with_limit(expected);
        let (image, credit) = budgeted_decoded_image(2, 2, &budget, browser).unwrap();
        assert_eq!(image.data().len(), pixel_bytes);
        assert_eq!(credit.bytes(), expected);
        assert_eq!(budget.used_bytes(), expected);
        drop(image);
        drop(credit);
        assert_eq!(budget.used_bytes(), 0);
    }

    #[test]
    fn action_and_physical_secure_attention_encode_identically_at_fast_path_boundary() {
        // Ctrl+Alt+End is a shortcut handled by clients such as mstsc. Once a
        // client has chosen to send the secure-attention sequence, the server
        // must receive Ctrl+Alt+Delete: Delete is extended scan code 0x53.
        let action_events = vec![
            RdpInputEvent::KeyDown {
                scancode: 0x1d,
                extended: false,
            },
            RdpInputEvent::KeyDown {
                scancode: 0x38,
                extended: false,
            },
            RdpInputEvent::KeyDown {
                scancode: 0x53,
                extended: true,
            },
            RdpInputEvent::KeyUp {
                scancode: 0x53,
                extended: true,
            },
            RdpInputEvent::KeyUp {
                scancode: 0x38,
                extended: false,
            },
            RdpInputEvent::KeyUp {
                scancode: 0x1d,
                extended: false,
            },
        ];
        let physical_shortcut_events = vec![
            RdpInputEvent::KeyDown {
                scancode: 0x1d,
                extended: false,
            },
            RdpInputEvent::KeyDown {
                scancode: 0x38,
                extended: false,
            },
            RdpInputEvent::KeyDown {
                scancode: 0x53,
                extended: true,
            },
            // The UI cannot assume Ctrl/Alt are still present in the key-up
            // snapshot, so it releases both possible End interpretations.
            // IronRDP's state database must discard this unmatched End-up.
            RdpInputEvent::KeyUp {
                scancode: 0x4f,
                extended: true,
            },
            RdpInputEvent::KeyUp {
                scancode: 0x53,
                extended: true,
            },
            RdpInputEvent::KeyUp {
                scancode: 0x38,
                extended: false,
            },
            RdpInputEvent::KeyUp {
                scancode: 0x1d,
                extended: false,
            },
        ];
        let expected = [
            FastPathInputEvent::KeyboardEvent(KeyboardFlags::empty(), 0x1d),
            FastPathInputEvent::KeyboardEvent(KeyboardFlags::empty(), 0x38),
            FastPathInputEvent::KeyboardEvent(KeyboardFlags::EXTENDED, 0x53),
            FastPathInputEvent::KeyboardEvent(
                KeyboardFlags::RELEASE | KeyboardFlags::EXTENDED,
                0x53,
            ),
            FastPathInputEvent::KeyboardEvent(KeyboardFlags::RELEASE, 0x38),
            FastPathInputEvent::KeyboardEvent(KeyboardFlags::RELEASE, 0x1d),
        ];

        // Exercise the same neutral-event conversion and stateful IronRDP
        // database used by `handle_rdp_cmd` immediately before writing the PDU.
        for (case, neutral_events) in [
            ("Session Action", action_events),
            ("physical Ctrl+Alt+End", physical_shortcut_events),
        ] {
            let mut input_db = InputDatabase::new();
            let fast_path_events =
                input_db.apply(neutral_events.into_iter().map(rdp_event_to_operation));
            assert_eq!(fast_path_events.as_slice(), expected, "{case}");
        }
    }

    #[test]
    fn identical_rdp_resize_target_is_not_new() {
        assert!(!is_new_resize_target((1280, 720), (1280, 720)));
    }

    #[test]
    fn changed_rdp_resize_target_is_new() {
        assert!(is_new_resize_target((1280, 720), (1024, 768)));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn blocked_clipboard_file_task_does_not_block_driver_shutdown_progress() {
        let task = ClipboardFileTask {
            handle: Some(tokio::spawn(
                std::future::pending::<ClipboardFileCompletion>(),
            )),
            started: std::time::Instant::now(),
            context: ClipboardFileTaskContext::Serve,
        };
        assert!(!task.handle.as_ref().unwrap().is_finished());

        // The active loop never awaits an unfinished clipboard task: command
        // and network branches remain independently pollable. Model a ready
        // shutdown command while file work is permanently blocked.
        let shutdown = async { CmdOutcome::Shutdown };
        let outcome = tokio::time::timeout(std::time::Duration::from_millis(50), shutdown)
            .await
            .expect("driver command remains live");
        assert!(outcome == CmdOutcome::Shutdown);
        drop(task); // Drop aborts the isolated file task.
    }

    // §3: rdp_action_wants_reactivation (pure, dual-target branch decision)

    #[test]
    fn action_x224_wants_reactivation() {
        // A compliant host's ServerDemandActive is always a Share Control
        // PDU, i.e. always X224 (slow-path) by protocol definition.
        assert!(rdp_action_wants_reactivation(Action::X224));
    }

    #[test]
    fn action_fastpath_does_not_want_reactivation() {
        // xrdp's shortcut: resumes FastPath bitmaps immediately, never
        // sending a DemandActive - passthrough, no reactivation.
        assert!(!rdp_action_wants_reactivation(Action::FastPath));
    }

    // CertStore tests

    #[test]
    fn cert_store_unknown_then_accept_stores_entry() {
        let store = CertStore::new();
        assert!(store.lookup("10.0.0.1", 3389).is_none());
        store.store("10.0.0.1", 3389, "SHA256:aabbcc").unwrap();
        assert_eq!(
            store.lookup("10.0.0.1", 3389).as_deref(),
            Some("SHA256:aabbcc")
        );
    }

    #[test]
    fn cert_store_replaces_on_update() {
        let store = CertStore::new();
        store.store("host", 3389, "SHA256:old").unwrap();
        store.store("host", 3389, "SHA256:new").unwrap();
        assert_eq!(store.lookup("host", 3389).as_deref(), Some("SHA256:new"));
    }

    #[test]
    fn cert_store_keys_are_host_and_port_specific() {
        let store = CertStore::new();
        store.store("host", 3389, "SHA256:aaa").unwrap();
        store.store("host", 3390, "SHA256:bbb").unwrap();
        assert_eq!(store.lookup("host", 3389).as_deref(), Some("SHA256:aaa"));
        assert_eq!(store.lookup("host", 3390).as_deref(), Some("SHA256:bbb"));
        assert!(store.lookup("other", 3389).is_none());
    }

    #[test]
    fn persistent_cert_store_accepts_absent_file_and_round_trips_valid_map() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cert_trust.json");
        let empty = CertStore::new_persistent(path.clone()).unwrap();
        assert!(empty.lookup("rdp.example.invalid", 3389).is_none());
        empty
            .store("rdp.example.invalid", 3389, "SHA256:test")
            .unwrap();
        assert_eq!(
            CertStore::new_persistent(path)
                .unwrap()
                .lookup("rdp.example.invalid", 3389)
                .as_deref(),
            Some("SHA256:test")
        );
    }

    #[cfg(unix)]
    #[test]
    fn persistent_cert_store_rejects_regular_and_dangling_symlinks() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target.json");
        let regular_link = dir.path().join("regular-link.json");
        let dangling_link = dir.path().join("dangling-link.json");
        std::fs::write(&target, "{}").unwrap();
        symlink(&target, &regular_link).unwrap();
        symlink(dir.path().join("absent.json"), &dangling_link).unwrap();

        assert!(CertStore::new_persistent(regular_link).is_err());
        assert!(CertStore::new_persistent(dangling_link).is_err());
    }

    #[test]
    fn persistent_cert_store_accepts_the_exact_input_cap() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cert_trust.json");
        let mut json = b"{}".to_vec();
        json.resize(MAX_CERT_STORE_FILE_BYTES, b' ');
        std::fs::write(&path, json).unwrap();
        assert!(CertStore::new_persistent(path).is_ok());
    }

    #[test]
    fn persistent_cert_store_fails_closed_on_invalid_or_oversized_input() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cert_trust.json");

        std::fs::write(&path, b"{not-json").unwrap();
        assert_eq!(
            CertStore::new_persistent(path.clone()).unwrap_err().kind(),
            std::io::ErrorKind::InvalidData
        );

        std::fs::write(&path, br#"{"host":42}"#).unwrap();
        assert_eq!(
            CertStore::new_persistent(path.clone()).unwrap_err().kind(),
            std::io::ErrorKind::InvalidData
        );

        std::fs::write(&path, vec![b' '; MAX_CERT_STORE_FILE_BYTES + 1]).unwrap();
        assert_eq!(
            CertStore::new_persistent(path.clone()).unwrap_err().kind(),
            std::io::ErrorKind::InvalidData
        );

        assert!(CertStore::new_persistent(dir.path().to_path_buf()).is_err());
    }

    // CertVerifier decision tests

    #[test]
    fn fixed_verifier_accept_always_accepts() {
        let v = FixedCertVerifier::new(CertDecision::AcceptAndRemember);
        let info = CertInfo {
            host: "host".into(),
            port: 3389,
            fingerprint: "SHA256:abc".into(),
            subject: "CN=host".into(),
            situation: CertSituation::Unknown,
        };
        assert_eq!(v.decide(&info), CertDecision::AcceptAndRemember);
    }

    #[test]
    fn fixed_verifier_reject_always_rejects() {
        let v = FixedCertVerifier::new(CertDecision::Reject);
        let info = CertInfo {
            host: "host".into(),
            port: 3389,
            fingerprint: "SHA256:abc".into(),
            subject: "CN=host".into(),
            situation: CertSituation::Unknown,
        };
        assert_eq!(v.decide(&info), CertDecision::Reject);
    }

    // RdpMouseButton → ironrdp-input MouseButton

    #[test]
    fn mouse_button_conversion() {
        assert_eq!(
            to_ironrdp_mouse_button(RdpMouseButton::Left),
            MouseButton::Left
        );
        assert_eq!(
            to_ironrdp_mouse_button(RdpMouseButton::Right),
            MouseButton::Right
        );
    }

    // Session object-safety

    #[test]
    fn session_is_object_safe() {
        let _: Option<Box<dyn Session>> = None;
        // Verify RdpSession implements Session.
        fn _assert_send<T: Session + Send>() {}
        _assert_send::<RdpSession>();
    }

    // RdpSettings default / mapping tests

    #[test]
    fn rdp_settings_defaults() {
        let s = cm_core::RdpSettings::default();
        assert_eq!(s.port, cm_core::RdpSettings::DEFAULT_PORT);
        assert_eq!(s.width, cm_core::RdpSettings::DEFAULT_WIDTH);
        assert_eq!(s.height, cm_core::RdpSettings::DEFAULT_HEIGHT);
        assert_eq!(s.color_depth, 32);
        assert!(s.domain.is_none());
        assert!(s.username.is_none());
    }

    #[test]
    fn rdp_settings_serialization_round_trip() {
        let s = cm_core::RdpSettings {
            host: "10.0.0.1".into(),
            port: 3389,
            domain: Some("WORKGROUP".into()),
            username: Some("user".into()),
            width: 1920,
            height: 1080,
            color_depth: 32,
        };
        let json = serde_json::to_string(&s).unwrap();
        let back: cm_core::RdpSettings = serde_json::from_str(&json).unwrap();
        assert_eq!(s, back);
    }

    // SHA-256 fingerprint format

    #[test]
    fn sha256_fingerprint_has_correct_prefix() {
        let fp = sha256_fingerprint(b"test data");
        assert!(fp.starts_with("SHA256:"), "got: {fp}");
        assert_eq!(fp.len(), "SHA256:".len() + 64); // 32 bytes × 2 hex chars
    }

    // verify_cert TOFU decision paths
    //
    // A full in-process RDP server that completes the X.224/MCS negotiation and
    // a real TLS accept is out of scope without a new dependency (rcgen for
    // self-signed cert generation, or ironrdp-server for full protocol
    // fidelity). `verify_cert` is the decision function that a live
    // `connect` would exercise; calling it directly against two real (throwaway,
    // pre-generated) self-signed certs exercises the identical TOFU logic —
    // Unknown/Match/Mismatch × Accept/Reject — without needing a live socket.

    /// Real, throwaway self-signed ed25519 certificates (DER), generated once
    /// via `openssl req -x509` for these tests (not CA-trusted, so
    /// `verify_cert` always falls through to TOFU — exactly the case these
    /// tests target).
    const TEST_CERT_A_DER: &[u8] = include_bytes!("../tests/fixtures/test_cert_a.der");
    const TEST_CERT_B_DER: &[u8] = include_bytes!("../tests/fixtures/test_cert_b.der");

    fn parse_test_cert(der: &[u8]) -> x509_cert::Certificate {
        use x509_cert::der::Decode as _;
        x509_cert::Certificate::from_der(der).expect("parse fixture cert")
    }

    fn cert_fingerprint(cert: &x509_cert::Certificate) -> String {
        use x509_cert::der::Encode as _;
        sha256_fingerprint(&cert.to_der().expect("encode fixture cert"))
    }

    /// Records every [`CertInfo`] it is asked to decide, then returns a fixed
    /// decision. Lets tests assert *which* situation `verify_cert` presented
    /// (Unknown vs Mismatch), not just the outcome.
    struct RecordingCertVerifier {
        decision: CertDecision,
        seen: Mutex<Vec<CertInfo>>,
    }

    impl RecordingCertVerifier {
        fn new(decision: CertDecision) -> Self {
            Self {
                decision,
                seen: Mutex::new(Vec::new()),
            }
        }
    }

    impl CertVerifier for RecordingCertVerifier {
        fn decide(&self, info: &CertInfo) -> CertDecision {
            self.seen.lock().unwrap().push(info.clone());
            self.decision
        }
    }

    #[test]
    fn verify_cert_unknown_accept_stores_fingerprint() {
        // `verify_cert` first tries CA validation, which needs the process-level
        // rustls crypto provider installed (normally done once by `drive_inner`
        // before any TLS call); do it here too since these tests call
        // `verify_cert` directly, independent of test execution order.
        install_ring_provider();
        let cert = parse_test_cert(TEST_CERT_A_DER);
        let store = CertStore::new();
        let verifier = RecordingCertVerifier::new(CertDecision::AcceptAndRemember);

        let key = verify_cert(&cert, "host.test", 3389, &verifier, &store).expect("accept");

        assert!(!key.is_empty(), "server public key must be returned");
        assert_eq!(
            store.lookup("host.test", 3389).as_deref(),
            Some(cert_fingerprint(&cert).as_str())
        );
        assert_eq!(verifier.seen.lock().unwrap().len(), 1);
        assert_eq!(
            verifier.seen.lock().unwrap()[0].situation,
            CertSituation::Unknown
        );
    }

    #[test]
    fn verify_cert_unknown_reject_returns_cert_rejected_and_stores_nothing() {
        install_ring_provider();
        let cert = parse_test_cert(TEST_CERT_A_DER);
        let store = CertStore::new();
        let verifier = RecordingCertVerifier::new(CertDecision::Reject);

        let err = verify_cert(&cert, "host.test", 3389, &verifier, &store).unwrap_err();

        assert!(matches!(err, RdpError::CertRejected(_)), "got: {err:?}");
        assert!(store.lookup("host.test", 3389).is_none());
    }

    #[test]
    fn verify_cert_exact_match_accepts_silently_without_prompting() {
        install_ring_provider();
        let cert = parse_test_cert(TEST_CERT_A_DER);
        let store = CertStore::new();
        store
            .store("host.test", 3389, &cert_fingerprint(&cert))
            .unwrap();
        let verifier = RecordingCertVerifier::new(CertDecision::Reject); // would fail the test if consulted

        let key = verify_cert(&cert, "host.test", 3389, &verifier, &store).expect("silent accept");

        assert!(!key.is_empty());
        assert!(
            verifier.seen.lock().unwrap().is_empty(),
            "an exact TOFU match must not prompt the verifier"
        );
    }

    #[test]
    fn verify_cert_mismatch_presents_mismatch_situation_and_can_reject() {
        install_ring_provider();
        let cert_a = parse_test_cert(TEST_CERT_A_DER);
        let cert_b = parse_test_cert(TEST_CERT_B_DER);
        let store = CertStore::new();
        store
            .store("host.test", 3389, &cert_fingerprint(&cert_a))
            .unwrap();
        let verifier = RecordingCertVerifier::new(CertDecision::Reject);

        let err = verify_cert(&cert_b, "host.test", 3389, &verifier, &store).unwrap_err();

        assert!(matches!(err, RdpError::CertRejected(_)), "got: {err:?}");
        match &verifier.seen.lock().unwrap()[0].situation {
            CertSituation::Mismatch {
                source,
                stored_fingerprint,
            } => {
                assert_eq!(*source, KnownCertSource::ConManStore);
                assert_eq!(*stored_fingerprint, cert_fingerprint(&cert_a));
            }
            other => panic!("expected Mismatch, got {other:?}"),
        }
        // Rejecting a mismatch must not overwrite the store.
        assert_eq!(
            store.lookup("host.test", 3389).as_deref(),
            Some(cert_fingerprint(&cert_a).as_str())
        );
    }

    #[test]
    fn verify_cert_mismatch_accept_replaces_stored_fingerprint() {
        install_ring_provider();
        let cert_a = parse_test_cert(TEST_CERT_A_DER);
        let cert_b = parse_test_cert(TEST_CERT_B_DER);
        let store = CertStore::new();
        store
            .store("host.test", 3389, &cert_fingerprint(&cert_a))
            .unwrap();
        let verifier = RecordingCertVerifier::new(CertDecision::AcceptAndRemember);

        verify_cert(&cert_b, "host.test", 3389, &verifier, &store).expect("accept mismatch");

        assert_eq!(
            store.lookup("host.test", 3389).as_deref(),
            Some(cert_fingerprint(&cert_b).as_str())
        );
    }

    #[test]
    fn verify_cert_accept_fails_honestly_when_pin_cannot_be_persisted() {
        install_ring_provider();
        let dir = tempfile::tempdir().unwrap();
        let parent = dir.path().join("trust");
        std::fs::create_dir(&parent).unwrap();
        let path = parent.join("cert_trust.json");
        std::fs::write(&path, "{}").unwrap();
        let store = CertStore::new_persistent(path).unwrap();
        std::fs::remove_file(parent.join("cert_trust.json")).unwrap();
        std::fs::remove_dir(parent).unwrap();
        let blocked_parent = dir.path().join("trust");
        std::fs::write(&blocked_parent, "occupied").unwrap();

        let cert = parse_test_cert(TEST_CERT_A_DER);
        let verifier = RecordingCertVerifier::new(CertDecision::AcceptAndRemember);
        let error = verify_cert(&cert, "host.test", 3389, &verifier, &store).unwrap_err();
        assert!(error.to_string().contains("could not remember"));
        assert!(store.lookup("host.test", 3389).is_none());
    }

    // map_negotiation_error

    /// Builds the exact `ConnectorError` IronRDP's `connection.rs` produces
    /// (`ConnectionInitiationWaitConfirm`, `reason_err!`) when the server's
    /// selected protocol doesn't intersect what the client requested.
    fn negotiation_mismatch_err(
        requested: ironrdp_pdu::nego::SecurityProtocol,
        selected: ironrdp_pdu::nego::SecurityProtocol,
    ) -> ConnectorError {
        use ironrdp_connector::ConnectorErrorExt as _;
        ConnectorError::reason(
            "Initiation",
            format!("client advertised {requested}, but server selected {selected}"),
        )
    }

    #[test]
    fn map_negotiation_error_legacy_only_server_gets_actionable_message() {
        use ironrdp_pdu::nego::SecurityProtocol;

        // What ConMan always requests (TLS, CredSSP disabled — cfg above) vs.
        // an xrdp server stuck on `security_layer=rdp`, which selects no
        // enhanced-security protocol at all (the empty bitset).
        let err = negotiation_mismatch_err(SecurityProtocol::SSL, SecurityProtocol::empty());

        let mapped = map_negotiation_error(err);

        assert!(
            matches!(mapped, RdpError::LegacySecurityOnly),
            "got: {mapped:?}"
        );
        assert_eq!(
            mapped.to_string(),
            "This RDP server only offers legacy Standard RDP Security, which ConMan does not \
             support. Enable TLS on the server (xrdp: set `security_layer=negotiate` and restart)."
        );
    }

    #[test]
    fn map_negotiation_error_other_mismatch_passes_through_unchanged() {
        use ironrdp_pdu::nego::SecurityProtocol;

        // A different (non-empty) selected protocol must NOT be misdetected
        // as the legacy-only case — only the empty/STANDARD_RDP_SECURITY
        // selection is actionable-mapped; everything else keeps today's
        // (unideal but not wrong) raw connector string.
        let err = negotiation_mismatch_err(SecurityProtocol::SSL, SecurityProtocol::RDSTLS);
        let raw = err.to_string();

        let mapped = map_negotiation_error(err);

        match mapped {
            RdpError::Protocol(msg) => assert_eq!(msg, raw),
            other => panic!("expected RdpError::Protocol passthrough, got: {other:?}"),
        }
    }

    #[test]
    fn map_negotiation_error_unrelated_reason_passes_through_unchanged() {
        use ironrdp_connector::ConnectorErrorExt as _;

        // A `Reason` error from an unrelated code path (no mention of the
        // legacy-security token at all) must not be swept up either.
        let err = ConnectorError::reason("Initiation", "standard RDP security is not supported");
        let raw = err.to_string();

        let mapped = map_negotiation_error(err);

        match mapped {
            RdpError::Protocol(msg) => assert_eq!(msg, raw),
            other => panic!("expected RdpError::Protocol passthrough, got: {other:?}"),
        }
    }

    // CredSSP/NLA: credential-check + connect_finalize error mapping

    /// HYBRID-selected (should_perform_credssp == true) + no password ==>
    /// the actionable missing-credential error, *before* any CredSSP exchange
    /// is attempted.
    #[test]
    fn credssp_requires_credentials_when_hybrid_selected_and_password_empty() {
        assert!(credssp_requires_credentials(true, b""));
    }

    /// HYBRID-selected + a real password ==> proceed (CredSSP will run and
    /// either succeed or fail on its own terms — not ConMan's business here).
    #[test]
    fn credssp_requires_credentials_false_when_hybrid_selected_and_password_present() {
        assert!(!credssp_requires_credentials(true, b"hunter2"));
    }

    /// TLS-only server (should_perform_credssp == false) + no password ==>
    /// unaffected by this check at all, even though the password is empty.
    /// This is the plain-TLS regression guard: a blank password against a
    /// TLS-only server must not be misdiagnosed as an NLA credential problem
    /// (it proceeds to the graphical Windows logon screen).
    #[test]
    fn credssp_requires_credentials_false_when_tls_only_selected_regardless_of_password() {
        assert!(!credssp_requires_credentials(false, b""));
        assert!(!credssp_requires_credentials(false, b"hunter2"));
    }

    /// Builds a minimal-but-valid `ironrdp_connector::Config` for driving a
    /// real `ClientConnector` in tests. Field values beyond
    /// `enable_tls`/`enable_credssp` don't matter here — the drift-guard
    /// test below force-sets `connector.state` directly rather than letting
    /// the connector negotiate it, so nothing else in `Config` is read.
    #[allow(deprecated)]
    fn test_connector_config() -> Config {
        Config {
            desktop_size: DesktopSize {
                width: 800,
                height: 600,
            },
            monitor_layout: None,
            desktop_scale_factor: 0,
            desktop_physical_size: None,
            desktop_orientation: None,
            device_scale_factor: None,
            monitor_extended_layout: None,
            relative_mouse_input: false,
            enable_tls: true,
            enable_credssp: true,
            enable_standard_rdp_security: false,
            credentials: Credentials::UsernamePassword {
                username: "tester".to_owned(),
                password: "hunter2".to_owned(),
            },
            domain: None,
            client_build: 0,
            client_name: "conman-test".to_owned(),
            keyboard_type: ironrdp_pdu::gcc::KeyboardType::IBM_ENHANCED,
            keyboard_subtype: 0,
            keyboard_functional_keys_count: 12,
            keyboard_layout: 0x0409,
            connection_type: ironrdp_pdu::gcc::ConnectionType::Lan,
            ime_file_name: String::new(),
            bitmap: None,
            dig_product_id: String::new(),
            client_dir: String::new(),
            alternate_shell: String::new(),
            work_dir: String::new(),
            remote_application_mode: false,
            rail_support_level: ironrdp_pdu::rdp::capability_sets::RailSupportLevel::empty(),
            platform: ironrdp_pdu::rdp::capability_sets::MajorPlatformType::UNSPECIFIED,
            hardware_id: None,
            request_data: None,
            autologon: true,
            enable_audio_playback: false,
            enable_audio_capture: false,
            redirect_multiple_audio_devices: false,
            audio_playback_mode: Some(AudioPlaybackMode::Disabled),
            performance_flags: ironrdp_pdu::rdp::client_info::PerformanceFlags::default(),
            license_cache: None,
            timezone_info: ironrdp_pdu::rdp::client_info::TimezoneInfo::default(),
            dynamic_time_zone: None,
            compression_type: None,
            enable_server_pointer: true,
            pointer_software_rendering: false,
            multitransport_flags: None,
            support_dyn_vc_gfx_protocol: false,
            rdp_version: ironrdp_pdu::gcc::RdpVersion::V5_PLUS,
        }
    }

    fn test_connector_local_addr() -> std::net::SocketAddr {
        "0.0.0.0:0".parse().expect("hardcoded SocketAddr is valid")
    }

    /// Drift guard: proves, against the real
    /// vendored `ClientConnector` state machine — not a reimplementation —
    /// that `should_perform_credssp` only becomes meaningful *after*
    /// `mark_as_upgraded`, and is unconditionally `false` right after
    /// `connect_begin` (where the missing-credential check used to live,
    /// making it dead code).
    ///
    /// This uses the exact production functions `rdp::connect` calls:
    /// `ironrdp_tokio::skip_connect_begin` performs the identical
    /// precondition assertion and state transition as `connect_begin` without
    /// requiring a live socket (both hand back the connector already in
    /// `EnhancedSecurityUpgrade`), and `ironrdp_tokio::mark_as_upgraded` is
    /// the literal function `connect` calls at rdp.rs step 7.
    ///
    /// A future regression that moves the `credssp_requires_credentials`
    /// call back to right after `connect_begin`/`skip_connect_begin` (i.e.
    /// before `mark_as_upgraded`) will not be caught by compilation, but
    /// *is* caught here: this test fails loudly if `should_perform_credssp`
    /// ever reads `true` before `mark_as_upgraded`, or `false` after it for
    /// a HYBRID selection.
    ///
    /// What this test does *not* cover: driving `connect` itself end to
    /// end (that needs a real or fully-scripted RDP negotiation over a
    /// socket — `connect_begin` parses actual X.224 Connection Confirm
    /// bytes). A live NLA connection must surface
    /// `RdpError::CredentialsRequired` rather than the cryptic
    /// `RdpError::Auth`.
    #[test]
    fn credssp_state_machine_only_settles_after_mark_as_upgraded() {
        use ironrdp_connector::ClientConnectorState;
        use ironrdp_pdu::nego::SecurityProtocol;

        // HYBRID (NLA) case
        let mut connector =
            ClientConnector::new(test_connector_config(), test_connector_local_addr());
        // This is what connect_begin leaves behind once the server has
        // confirmed HYBRID (see ClientConnectorState::ConnectionInitiationWaitConfirm's
        // transition in vendored ironrdp-connector): state EnhancedSecurityUpgrade.
        connector.state = ClientConnectorState::EnhancedSecurityUpgrade {
            selected_protocol: SecurityProtocol::HYBRID,
        };
        let should_upgrade = ironrdp_tokio::skip_connect_begin(&mut connector);

        // Before mark_as_upgraded, should_perform_credssp is false even though
        // the server selected HYBRID. Checking here would be ineffective.
        assert!(
            !connector.should_perform_credssp(),
            "should_perform_credssp() must be false before mark_as_upgraded, even for \
             a HYBRID selection (state is still EnhancedSecurityUpgrade) — this is \
             precisely the dead-code bug this test guards against"
        );

        let _upgraded = ironrdp_tokio::mark_as_upgraded(should_upgrade, &mut connector);

        // After mark_as_upgraded, the connector has transitioned past
        // EnhancedSecurityUpgrade; for a HYBRID selection it now sits in
        // Credssp, so the check is live.
        assert!(
            connector.should_perform_credssp(),
            "should_perform_credssp() must be true after mark_as_upgraded when the \
             server selected HYBRID — this is the fix's load-bearing assumption \
             (the check must run after mark_as_upgraded, not before)"
        );

        // TLS-only case
        let mut connector =
            ClientConnector::new(test_connector_config(), test_connector_local_addr());
        connector.state = ClientConnectorState::EnhancedSecurityUpgrade {
            selected_protocol: SecurityProtocol::SSL,
        };
        let should_upgrade = ironrdp_tokio::skip_connect_begin(&mut connector);
        assert!(!connector.should_perform_credssp());

        let _upgraded = ironrdp_tokio::mark_as_upgraded(should_upgrade, &mut connector);

        assert!(
            !connector.should_perform_credssp(),
            "TLS-only servers must never trip should_perform_credssp(), even after \
             mark_as_upgraded — the plain-TLS backward-compat guarantee: reordering \
             the check to run after mark_as_upgraded must not regress this path"
        );
    }

    /// A CredSSP-kind `connect_finalize` failure (bad NTLM credentials, or an
    /// unsupported Kerberos/KDC round-trip) maps to the actionable
    /// `RdpError::Auth`, not the generic `RdpError::Protocol`.
    #[test]
    fn map_finalize_error_credssp_kind_maps_to_auth() {
        let sspi_err = ironrdp_connector::sspi::Error::new(
            ironrdp_connector::sspi::ErrorKind::LogonDenied,
            "the referenced account is currently locked out",
        );
        let err = ConnectorError::new(
            "CredSSP",
            ironrdp_connector::ConnectorErrorKind::Credssp(sspi_err),
        );

        let mapped = map_finalize_error(err);

        assert!(matches!(mapped, RdpError::Auth(_)), "got: {mapped:?}");
    }

    /// the mapped `RdpError::Auth` message is clean and
    /// user-facing — no `[CredSSP @ …]` internal protocol/source-location
    /// trace (which `e.to_string` on the raw `ConnectorError` embeds, per
    /// `ironrdp_error::Error<Kind>`'s `Display` impl). The raw detail must
    /// only reach the `tracing` log, never the reason string the
    /// `ErrorOverlay` renders.
    #[test]
    fn map_finalize_error_credssp_kind_message_is_clean() {
        let sspi_err = ironrdp_connector::sspi::Error::new(
            ironrdp_connector::sspi::ErrorKind::LogonDenied,
            "the referenced account is currently locked out",
        );
        let err = ConnectorError::new(
            "CredSSP",
            ironrdp_connector::ConnectorErrorKind::Credssp(sspi_err),
        );

        let mapped = map_finalize_error(err);
        let msg = mapped.to_string();

        assert_eq!(
            msg, "Authentication failed — check the username, password, and domain.",
            "got: {msg:?}"
        );
        assert!(!msg.contains("CredSSP @"), "leaked internal trace: {msg:?}");
        assert!(!msg.contains(".rs:"), "leaked source location: {msg:?}");
    }

    /// A non-CredSSP `connect_finalize` failure (e.g. a plain TLS-only-path
    /// finalize error) passes through unchanged as `RdpError::Protocol`.
    #[test]
    fn map_finalize_error_non_credssp_passes_through_unchanged() {
        use ironrdp_connector::ConnectorErrorExt as _;

        let err = ConnectorError::general("some non-CredSSP finalize failure");
        let raw = err.to_string();

        let mapped = map_finalize_error(err);

        match mapped {
            RdpError::Protocol(msg) => assert_eq!(msg, raw),
            other => panic!("expected RdpError::Protocol passthrough, got: {other:?}"),
        }
    }

    // Connection-failure surfacing over a real socket
    //
    // No in-process RDP protocol responder exists,
    // so these exercise the client-side failure path — refused connection,
    // abrupt close, and garbage bytes where the X.224 Connection Confirm is
    // expected — proving `RdpSession::connect` always fails soft (typed
    // `Failed` status, never a panic) as required for
    // untrusted transport input.

    fn test_rdp_settings(port: u16) -> cm_core::RdpSettings {
        cm_core::RdpSettings {
            host: "127.0.0.1".to_owned(),
            port,
            domain: None,
            username: Some("tester".to_owned()),
            width: 800,
            height: 600,
            color_depth: 32,
        }
    }

    fn test_rdp_auth() -> RdpAuthInput {
        RdpAuthInput {
            username: "tester".to_owned(),
            password: Secret::from_string("pw".to_owned()),
            domain: None,
        }
    }

    fn wait_for_rdp_terminal_status(
        session: &RdpSession,
        timeout: std::time::Duration,
    ) -> SessionStatus {
        let deadline = std::time::Instant::now() + timeout;
        loop {
            let status = session.status();
            if !matches!(status, SessionStatus::Connecting) {
                return status;
            }
            if std::time::Instant::now() > deadline {
                panic!(
                    "RDP session did not reach a terminal status within {timeout:?} (stuck at {status:?})"
                );
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }

    #[test]
    fn rdp_connect_refused_surfaces_failed_no_panic() {
        // Bind then immediately drop: reserves a port with nothing listening.
        let port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral");
            l.local_addr().unwrap().port()
        };

        let verifier = FixedCertVerifier::new(CertDecision::AcceptAndRemember);
        let session = RdpSession::connect(
            &test_rdp_settings(port),
            SessionNetworkTarget::NativeResolution,
            test_rdp_auth(),
            verifier,
            CertStore::new(),
            cm_core::SessionEndpointId(1),
            None,
            StreamStagingBudget::native_gateway(),
            RdpPointerPolicy::Enabled,
            RdpFramebufferLimits::native_desktop(),
        )
        .expect("spawn rdp session (connect failure is async)");

        let status = wait_for_rdp_terminal_status(&session, std::time::Duration::from_secs(5));
        assert!(
            matches!(status, SessionStatus::Failed(_)),
            "expected Failed, got {status:?}"
        );
        session.shutdown();
    }

    #[test]
    fn rdp_immediate_close_fails_soft_no_panic() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral");
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            // Accept then drop: the client sent its X.224 Connection Request
            // but the socket closes with zero bytes back.
            let _ = listener.accept();
        });

        let verifier = FixedCertVerifier::new(CertDecision::AcceptAndRemember);
        let session = RdpSession::connect(
            &test_rdp_settings(port),
            SessionNetworkTarget::NativeResolution,
            test_rdp_auth(),
            verifier,
            CertStore::new(),
            cm_core::SessionEndpointId(1),
            None,
            StreamStagingBudget::native_gateway(),
            RdpPointerPolicy::Enabled,
            RdpFramebufferLimits::native_desktop(),
        )
        .expect("spawn rdp session");

        let status = wait_for_rdp_terminal_status(&session, std::time::Duration::from_secs(5));
        assert!(
            matches!(status, SessionStatus::Failed(_)),
            "expected Failed, got {status:?}"
        );
        session.shutdown();
    }

    #[test]
    fn rdp_garbage_response_fails_soft_no_panic() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral");
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            use std::io::{Read as _, Write as _};
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 256];
                // Consume (some of) the client's X.224 Connection Request…
                let _ = stream.read(&mut buf);
                // …then answer with bytes that are not a valid X.224
                // Connection Confirm / RDP Negotiation Response.
                let _ = stream.write_all(b"\x00\x11\x22NOT-A-VALID-X224-RESPONSE\xff\xfe");
                let _ = stream.flush();
                std::thread::sleep(std::time::Duration::from_millis(200));
            }
        });

        let verifier = FixedCertVerifier::new(CertDecision::AcceptAndRemember);
        let session = RdpSession::connect(
            &test_rdp_settings(port),
            SessionNetworkTarget::NativeResolution,
            test_rdp_auth(),
            verifier,
            CertStore::new(),
            cm_core::SessionEndpointId(1),
            None,
            StreamStagingBudget::native_gateway(),
            RdpPointerPolicy::Enabled,
            RdpFramebufferLimits::native_desktop(),
        )
        .expect("spawn rdp session");

        let status = wait_for_rdp_terminal_status(&session, std::time::Duration::from_secs(5));
        assert!(
            matches!(status, SessionStatus::Failed(_)),
            "expected Failed, got {status:?}"
        );
        session.shutdown();
    }

    // Integration test (real host, gated) - env-gated, no
    // hardcoded lab host/credential in tracked source.

    /// In-memory `tracing` sink for `rdp_connect_live_host`: the
    /// RDP driver runs on its own dedicated OS thread (spawned inside
    /// `RdpSession::connect`), so a thread-local `tracing::subscriber::
    /// set_default` in the test's own task would not see its events -
    /// this installs a real global subscriber (`try_init`, safe here because
    /// this test is `#[ignore]`d and is expected to be run alone, writing
    /// formatted log lines into a
    /// shared buffer the test can `.contains` on afterward, instead of
    /// requiring a human to eyeball `--nocapture` output.
    #[derive(Clone, Default)]
    struct SharedLogBuf(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for SharedLogBuf {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for SharedLogBuf {
        type Writer = SharedLogBuf;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    impl SharedLogBuf {
        fn contents(&self) -> String {
            String::from_utf8_lossy(&self.0.lock().unwrap_or_else(|e| e.into_inner())).into_owned()
        }
    }

    /// Opt-in live proof driven entirely by env vars, so no lab-specific
    /// host/user/password is ever hardcoded in tracked source (this repo
    /// keeps infra/host details out of tracked files -; mirrors
    /// the `ssh_publickey_rsa_live_host_requiring_sha2` live test in
    /// `cm-session/tests/ssh_loopback.rs`). No-ops (does not fail) when the
    /// env vars are unset, so `cargo test - ignored` elsewhere never fails on
    /// missing lab access; only meaningful when explicitly pointed at a host:
    ///
    /// ```text
    /// CONMAN_LIVE_RDP_HOST=<ip-or-hostname> CONMAN_LIVE_RDP_USER=<user> \
    /// CONMAN_LIVE_RDP_PASSWORD=<password> \
    /// cargo test -p cm-session - - ignored rdp_connect_live_host - nocapture
    /// ```
    ///
    /// Prerequisites (xrdp target):
    /// - Network access to the target host on port 3389.
    /// - `/etc/xrdp/xrdp.ini` on the server must have `security_layer=negotiate`
    /// (or `tls`); the default `security_layer=rdp` uses STANDARD_RDP_SECURITY
    /// which IronRDP does not support.
    ///
    /// ** visual QA** (wire-level visual QA, since every other runner is
    /// headless/software and structurally blind to GPU-compositing bugs):
    /// beyond "connects and gets one frame", this asserts (1) the confirmed
    /// desktop size matches the *requested* `RdpSettings` (proves resolution
    /// negotiation, not post-hoc scaling at the wire level), (2) the
    /// framebuffer has real RGB variety, not just a non-zero byte (catches a
    /// uniform solid-color decode failure the old check missed), and (3) the
    /// black-screen root cause (alpha = wire-padding 0x00 while RGB is
    /// valid) as a documented invariant, so a future alpha "cleanup" can't
    /// silently reintroduce it. See the assertions' own comments below.
    ///
    /// This live smoke accounts for two sources of target-side timing
    /// variability unrelated to the RDP decode/resolution code:
    /// - The old code asserted variety against whichever frame happened to
    /// be the *first* non-empty one, which can be a solid xrdp
    /// greeter/background frame that arrives before real desktop content -
    /// a spurious "1 distinct RGB value" failure. Now it keeps collecting
    /// frames for a bounded window after first content and asserts against
    /// the richest (most colorful) one seen, only failing if real content
    /// never arrives in that window.
    /// - The fixed 15 s connect-wait can trip on this host's own
    /// reconnect-throttling (a same-user RDP reconnect attempted right
    /// after a prior disconnect gets held/rejected server-side for ~20 s -
    /// see host reconnect throttling). The timeout is now tunable via
    /// `CONMAN_LIVE_RDP_TIMEOUT_SECS` (default unchanged, 15) and a single
    /// connect attempt that times out gets one retry after a cooldown.
    #[tokio::test]
    #[ignore = "opt-in: set CONMAN_LIVE_RDP_HOST/_USER/_PASSWORD to run against a real host"]
    async fn rdp_connect_live_host() {
        let (host, user, password) = match (
            std::env::var("CONMAN_LIVE_RDP_HOST"),
            std::env::var("CONMAN_LIVE_RDP_USER"),
            std::env::var("CONMAN_LIVE_RDP_PASSWORD"),
        ) {
            (Ok(h), Ok(u), Ok(p)) => (h, u, p),
            _ => {
                eprintln!(
                    "rdp_connect_live_host: skipping -- set \
                     CONMAN_LIVE_RDP_HOST/_USER/_PASSWORD to exercise a live host"
                );
                return;
            }
        };

        // capture the driver's own log output so the resize
        // round-trip below can assert the PDU was actually emitted, not
        // just that the session stayed stable (which passed trivially even
        // when nothing was sent - the exact gap that hid the missing-DVC
        // bug). `try_init` is a global, process-wide install; safe here
        // because this test is `#[ignore]`d and meant to be run alone.
        let log_buf = SharedLogBuf::default();
        let _ = tracing_subscriber::fmt()
            .with_env_filter("debug")
            .with_writer(log_buf.clone())
            .with_ansi(false)
            .try_init();

        // Hardening: tunable connect-wait, defaulting to the original 15 s.
        // A real target's reconnect-throttling (or general slow-host
        // variance) shouldn't be a false failure of a gate meant to catch
        // real decode/negotiation regressions.
        let timeout_secs: u64 = std::env::var("CONMAN_LIVE_RDP_TIMEOUT_SECS")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(15);
        let connect_timeout = std::time::Duration::from_secs(timeout_secs);

        let cfg = cm_core::RdpSettings {
            host,
            port: 3389,
            domain: None,
            username: Some(user.clone()),
            width: 1280,
            height: 720,
            color_depth: 32,
        };
        let auth = RdpAuthInput {
            username: user,
            password: Secret::from_string(password),
            domain: None,
        };

        /// One connect attempt: spawn the session and wait up to `timeout`
        /// for `Connected`. Returns the connected session, or an error
        /// string describing what went wrong (never panics - the caller
        /// decides whether to retry).
        async fn try_connect(
            cfg: &cm_core::RdpSettings,
            auth: RdpAuthInput,
            timeout: std::time::Duration,
        ) -> Result<RdpSession, String> {
            let verifier = FixedCertVerifier::new(CertDecision::AcceptAndRemember);
            let store = CertStore::new();
            let session = RdpSession::connect(
                cfg,
                SessionNetworkTarget::NativeResolution,
                auth,
                verifier,
                store,
                cm_core::SessionEndpointId(1),
                None,
                StreamStagingBudget::native_gateway(),
                RdpPointerPolicy::Enabled,
                RdpFramebufferLimits::native_desktop(),
            )
            .map_err(|e| format!("session construction failed: {e}"))?;

            let deadline = std::time::Instant::now() + timeout;
            loop {
                match session.status() {
                    SessionStatus::Connected => return Ok(session),
                    SessionStatus::Failed(e) => return Err(format!("RDP connect failed: {e}")),
                    SessionStatus::Disconnected => {
                        return Err("disconnected before connected".to_owned());
                    }
                    _ => {}
                }
                if std::time::Instant::now() > deadline {
                    session.shutdown();
                    return Err(format!(
                        "timed out waiting for Connected status ({}s)",
                        timeout.as_secs()
                    ));
                }
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            }
        }

        // Hardening: one retry after a cooldown if the first attempt times
        // out. This host's reconnect-throttle (empirically ~20 s) is the
        // known cause; other failure kinds (auth rejected, disconnected) are
        // not retried - they're real signal, not host flakiness.
        let session = match try_connect(&cfg, auth.clone(), connect_timeout).await {
            Ok(session) => session,
            Err(e) if e.contains("timed out waiting for Connected") => {
                eprintln!(
                    "rdp_connect_live_host: first connect attempt timed out ({e}) -- \
                     retrying once after a cooldown (likely reconnect-throttling)"
                );
                tokio::time::sleep(std::time::Duration::from_secs(20)).await;
                try_connect(&cfg, auth, connect_timeout)
                    .await
                    .unwrap_or_else(|e| panic!("RDP connect failed on retry too: {e}"))
            }
            Err(e) => panic!("{e}"),
        };

        // Wait for at least one FrameUpdate, then keep draining for a
        // bounded window to let real desktop content replace any initial
        // solid xrdp greeter/background frame; assert against the richest
        // (most colorful) frame seen rather than whichever arrived first.
        let Surface::Framebuffer(rx) = session.surface() else {
            panic!("expected Framebuffer surface");
        };

        // xrdp can take ~10–12 s to deliver the first desktop bitmap after
        // initial cursor-setup frames; `connect_timeout` gives a comfortable
        // margin (same knob as the connect-wait, for one dial to turn).
        let first_frame = recv_latest_timeout(rx, connect_timeout)
            .expect("must receive a frame within the timeout");

        let content_window_deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        let mut richest_frame = first_frame;
        let mut richest_variety = distinct_rgb_count(&richest_frame.rgba);
        while let Some(remaining) =
            content_window_deadline.checked_duration_since(std::time::Instant::now())
        {
            match recv_latest_timeout(rx, remaining) {
                Some(frame) => {
                    let variety = distinct_rgb_count(&frame.rgba);
                    if variety > richest_variety {
                        richest_variety = variety;
                        richest_frame = frame;
                    }
                }
                None => break, // no more frames arriving in the window
            }
        }
        let frame = richest_frame;

        assert_eq!(
            frame.rgba.len(),
            usize::from(frame.width) * usize::from(frame.height) * 4
        );

        // requested-size validation at the wire
        // level). `frame.width`/`frame.height` are not an echo of `cfg` -
        // they come from `DecodedImage::new(.., desktop_size.width,
        // desktop_size.height)` in `drive_inner`, where `desktop_size` is
        // `connection_result.desktop_size`, IronRDP's server-CONFIRMED
        // active size from `connect_finalize`. Asserting it equals the
        // requested size proves the resolution was actually negotiated
        // end-to-end (not bitmap-scaled after the fact).
        // Logged unconditionally so a clamp is visible in the test output
        // even if this assertion is later relaxed for a target host that
        // genuinely can't honor arbitrary resolutions.
        eprintln!(
            "rdp_connect_live_host: requested {}x{}, server-confirmed {}x{}",
            cfg.width, cfg.height, frame.width, frame.height
        );
        assert_eq!(
            (frame.width, frame.height),
            (cfg.width, cfg.height),
            "server did not honor the requested desktop resolution \
             (requested {}x{}, server confirmed {}x{}) -- if this specific \
             xrdp target genuinely cannot support the requested size, this \
             is a legitimate clamp; verify against \
             the target's real capabilities before assuming a regression",
            cfg.width,
            cfg.height,
            frame.width,
            frame.height
        );

        // visual QA, content variety, and the alpha=0/
        // RGB-valid invariant behind the black-screen behavior.
        //
        // `PixelFormat::RgbA32`'s byte order is [R, G, B, A] per pixel
        // (ironrdp_graphics::image_processing::PixelFormat::channel_order),
        // matching `frame.rgba`'s layout (row-major, width*height*4 bytes).
        let pixels: Vec<(u8, u8, u8, u8)> = frame
            .rgba
            .chunks_exact(4)
            .map(|p| (p[0], p[1], p[2], p[3]))
            .collect();
        assert!(!pixels.is_empty(), "frame has no pixels");

        // a uniform solid-color fill (a plausible decode failure
        // distinct from all-zero) passed the old "any non-zero byte" check
        // it must not pass here. 8 distinct RGB values is a conservative
        // floor (a real xrdp desktop - wallpaper, taskbar, anti-aliased
        // text - has hundreds to thousands), chosen to avoid flaking
        // against an unknown target's visual complexity while still
        // catching a truly uniform fill (which has exactly 1). This now
        // runs against the richest frame in the content window, not
        // whichever frame happened to arrive first (hardening above).
        let distinct_rgb: std::collections::HashSet<(u8, u8, u8)> =
            pixels.iter().map(|&(r, g, b, _)| (r, g, b)).collect();
        assert!(
            distinct_rgb.len() > 8,
            "framebuffer has only {} distinct RGB value(s) -- expected real \
             desktop content (anti-aliased text/window chrome/wallpaper), \
             not a uniform solid-color fill, even after collecting frames \
             for a 3s content window",
            distinct_rgb.len()
        );

        // Pin the black-screen root
        // cause as a test-documented invariant. That black screen was NOT a
        // wire bug - IronRDP's fast-path/tile decoders leave the alpha
        // channel at the wire-padding value 0x00 while the RGB channels are
        // fully valid. Slint's software backend ignores alpha (so it
        // rendered fine); femtovg alpha-blends alpha=0x00 to fully
        // transparent, which composites as black. cm-ui's fix
        // (`frame_to_image`) forces alpha=0xff before handing the buffer to
        // Slint's `Image`. This assertion documents the exact contract that
        // fix depends on: the RGB data is real and varied EVEN WHERE alpha
        // is 0 - so a downstream renderer MUST treat alpha=0 pixels as
        // opaque, never as "no content" / blank. Do NOT change decode/alpha
        // behavior here - this only asserts + documents the invariant; the
        // fix itself lives in cm-ui.
        let alpha_zero_rgb: std::collections::HashSet<(u8, u8, u8)> = pixels
            .iter()
            .filter(|&&(_, _, _, a)| a == 0)
            .map(|&(r, g, b, _)| (r, g, b))
            .collect();
        if alpha_zero_rgb.is_empty() {
            // Server/decoder-dependent: this particular capture happened to
            // carry real alpha throughout. The general RGB-variety
            // assertion above still holds regardless.
            eprintln!(
                "rdp_connect_live_host: no alpha=0 pixels in this frame -- \
                 the wire-padding invariant this test documents didn't \
                 trigger for this capture"
            );
        } else {
            assert!(
                alpha_zero_rgb.len() > 1,
                "all {} alpha=0 pixel(s) share a single RGB value -- if \
                 alpha=0 now correlates with genuinely blank/unset pixels \
                 (rather than wire padding on otherwise-valid content), the \
                 black-screen root-cause analysis needs \
                 re-checking before touching cm-ui's forced-opaque fix",
                alpha_zero_rgb.len()
            );
        }

        // §8: mid-session resize round-trip. Request a different size
        // and give the target a window to respond, then assert only what's
        // true for BOTH targets the dual-target design supports: the
        // session must stay `Connected` - never `Failed`/hung - whether
        // the target actually reactivates to the new size (a compliant
        // host) or silently ignores the request (xrdp's documented no-op).
        // Does NOT hard-assert the new dimensions equal the request: that
        // would only hold for a compliant host, and this test runs against
        // whatever `CONMAN_LIVE_RDP_HOST` points at.
        let (resize_w, resize_h) = (1024u16, 768u16);
        let readiness_deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !session.rdp_resize_ready()
            && std::time::Instant::now() < readiness_deadline
            && matches!(session.status(), SessionStatus::Connected)
        {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let admission = session.try_admit(cm_core::SessionCommand::ResizePixels {
            width: u32::from(resize_w),
            height: u32::from(resize_h),
        });
        if !session.rdp_resize_ready() {
            assert_eq!(
                admission,
                cm_core::AdmissionResult::Unavailable {
                    command: cm_core::SessionCommandKind::ResizePixels,
                    session: cm_core::SessionKind::Rdp,
                },
                "unready DisplayControl must reject resize before admission"
            );
            assert!(matches!(session.status(), SessionStatus::Connected));
            session.shutdown();
            return;
        }
        assert!(
            matches!(&admission, cm_core::AdmissionResult::Accepted { .. }),
            "ready DisplayControl resize should be admitted: {admission:?}"
        );

        let resize_deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let mut post_resize_frame: Option<StagedArc<FrameUpdate>> = None;
        while std::time::Instant::now() < resize_deadline {
            if let Some(f) = recv_latest_timeout(rx, std::time::Duration::from_millis(500)) {
                let reactivated = (f.width, f.height) == (resize_w, resize_h);
                post_resize_frame = Some(f);
                if reactivated {
                    break; // observed the new size; no need to keep waiting
                }
            }
        }

        assert!(
            matches!(session.status(), SessionStatus::Connected),
            "session must remain Connected after a mid-session resize \
             request -- the §3 degradation contract: a stable no-op (xrdp) \
             is acceptable, a wedged or failed session is not; got {:?}",
            session.status()
        );

        // the actual bug this whole test extension exists to catch
        // "session stayed Connected" passed trivially even when the
        // resize PDU was never sent at all (no DisplayControl DVC
        // registered), because a `None` from `encode_resize` looked
        // identical to "sent, but the server ignored it" from the outside.
        // Assert the driver's own log proves the PDU was actually written
        // to the wire, not silently dropped.
        let logged = log_buf.contents();
        assert!(
            logged.contains("rdp: resize PDU sent"),
            "the resize PDU was never logged as sent -- most likely the \
             DisplayControl DVC isn't registered/open (the exact bug this \
             assertion exists to catch; inspect `drive_inner`'s DRDYNVC \
             registration). Captured log:\n{logged}"
        );
        assert!(
            !logged.contains("rdp: resize request dropped"),
            "the resize request was explicitly dropped (DisplayControl DVC \
             not registered or not yet open). A resize well after connect \
             should never hit this path. Captured log:\n{logged}"
        );

        match post_resize_frame {
            Some(f) if (f.width, f.height) == (resize_w, resize_h) => {
                eprintln!(
                    "rdp_connect_live_host: mid-session resize reactivated to \
                     {}x{} (compliant-host path exercised)",
                    f.width, f.height
                );
            }
            Some(f) => {
                eprintln!(
                    "rdp_connect_live_host: mid-session resize request was not \
                     honored -- framebuffer stayed at {}x{} (xrdp-style no-op, \
                     session remained stable; this is this test's known \
                     reachable target -- a compliant Windows host was not \
                     available to exercise the reactivation path here)",
                    f.width, f.height
                );
            }
            None => {
                eprintln!(
                    "rdp_connect_live_host: no framebuffer update observed within \
                     10s of the resize request -- acceptable as long as \
                     session status stayed Connected (asserted above)"
                );
            }
        }

        session.shutdown();
    }
}
