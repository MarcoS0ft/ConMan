//! `cm-session` — session orchestration for ConMan.
//!
//! Provides two session families:
//!
//! 1. **Terminal sessions** — local PTY shell ([`LocalTerminalSession`]) and
//!    SSH/TELNET remote terminals ([`SshTerminalSession`],
//!    [`TelnetTerminalSession`]). All implement [`TerminalSession`]
//!    and [`Session`]. Gated on
//!    `engine-libghostty`.
//!
//! 2. **RDP session** — [`RdpSession`] driven by IronRDP over tokio. Implements
//!    [`Session`] (Framebuffer surface). Always available.

//!
//! The libghostty engine requires the zig 0.17.1 toolchain.

/// Hard memory ceiling for retained terminal history in one terminal pane.
///
/// This remains available without the optional libghostty engine feature so
/// backend capability projection can report the same limit the engine enforces.
pub const MAX_TERMINAL_HISTORY_BYTES_PER_PANE: usize = 64 * 1024 * 1024;

mod admission;
mod challenge_router;
mod wake;

pub use challenge_router::{
    ChallengeClock, ChallengeIdAllocator, ChallengeRouterError,
    MAX_CHALLENGES_PER_SESSION_GENERATION, MAX_SESSION_CHALLENGE_ROUTERS, ProcessChallengeClock,
    SESSION_CHALLENGE_TTL_MS, SessionChallengeRouter,
};

mod session_actor;
pub use session_actor::{
    MAX_SESSION_ACTOR_SLOTS, SessionActor, SessionActorError, SessionActorEvent,
    SessionActorSurface, SessionCommitError, SessionKey, SessionReservation,
};

#[cfg(all(test, unix, feature = "engine-libghostty"))]
#[allow(dead_code)]
#[path = "../tests/support/mod.rs"]
mod test_support;

mod pane;
pub use pane::{
    FocusDir, MAX_PANES, MAX_SPLIT_RATIO, MIN_SPLIT_RATIO, PaneDivider, PaneGroup, PaneGroupShape,
    PaneLayout, PaneRect, PaneShapeNode, Side,
};

mod session;
pub use session::{
    ExitStatus, FailedSession, FrameUpdate, RdpInputEvent, RdpMouseButton, Session, SessionInput,
    SessionStatus, Surface, TerminalSession,
};

mod rdp;
pub use rdp::{
    CertDecision, CertInfo, CertSituation, CertStore, CertVerifier, FixedCertVerifier,
    KnownCertSource, RdpAuthInput, RdpError, RdpFramebufferLimits, RdpPointerPolicy, RdpSession,
};

#[cfg(feature = "engine-libghostty")]
mod engine_owner;
#[cfg(feature = "engine-libghostty")]
mod libghostty;
#[cfg(feature = "engine-libghostty")]
mod local;
#[cfg(feature = "engine-libghostty")]
mod output;
#[cfg(feature = "engine-libghostty")]
mod remote;
#[cfg(feature = "engine-libghostty")]
mod ssh;
#[cfg(feature = "engine-libghostty")]
mod telnet;

#[cfg(feature = "engine-libghostty")]
pub use libghostty::{EngineError, LibghosttyEngine};
#[cfg(feature = "engine-libghostty")]
pub use local::{LocalTerminalSession, SessionError};
#[cfg(feature = "engine-libghostty")]
pub use ssh::{
    HostKeyDecision, HostKeyInfo, HostKeySituation, HostKeyVerifier, KbdInteractiveChallenge,
    KbdInteractiveHandler, KbdInteractivePrompt, KnownHostSource, KnownHosts, SshAuthInput,
    SshError, SshTerminalSession,
};
#[cfg(feature = "engine-libghostty")]
pub use telnet::{TelnetError, TelnetTerminalSession};

// the `SessionProvider` port adapter needs `LocalTerminalSession`
// (local.rs) and `SshTerminalSession` (ssh.rs), both gated on
// `engine-libghostty` — so the adapter is gated the same way (mirrors the
// existing "zig-free build has no complete session story yet" shape; see
// AI_GUIDANCE.md's `--no-default-features` note).
#[cfg(feature = "engine-libghostty")]
mod provider;
#[cfg(feature = "engine-libghostty")]
pub use provider::{SessionProviderImpl, SessionTrustStorePaths};
