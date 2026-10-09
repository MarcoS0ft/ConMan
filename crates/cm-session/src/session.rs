//! Session abstractions for ConMan.
//!
//! The unified [`Session`] trait and its supporting neutral types live in
//! `cm_core::session` because [`crate::SessionProvider`] returns
//! `Box<dyn Session>` and `cm-core` cannot depend on this crate. They are
//! re-exported here for the transport implementations.
//!
//! [`TerminalSession`] (below) is the terminal-specific trait used by the
//! terminal transports.

pub use cm_core::session::{
    ExitStatus, FailedSession, FrameUpdate, RdpInputEvent, RdpMouseButton, Session, SessionInput,
    SessionStatus, Surface,
};

use cm_core::StagedArc;
use cm_core::latest::LatestReceiver;
use cm_core::terminal::GridSnapshot;

/// A live terminal session over some byte-stream transport.
///
/// The handle is `Send` (it holds only channels + state); the `!Send` VT engine
/// stays confined to its owner thread — only bytes (in) and owned
/// [`GridSnapshot`]s (out) cross threads. Object-safe so the
/// UI can hold `Box<dyn TerminalSession>` per tab.
///
/// Implementors also implement [`Session`] (unified lifecycle + surface).
pub trait TerminalSession: Session {
    /// Latest viewport snapshot; poll with `try_recv_latest`.
    fn snapshots(&self) -> &LatestReceiver<StagedArc<GridSnapshot>>;
}
