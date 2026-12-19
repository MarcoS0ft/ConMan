//! Target-neutral default split decision logic shared by the native
//! `controller` and browser `application_ui`.
//!
//! Pure data and classification only — no Slint handles, no session handles,
//! and no I/O. Compiled for both native and `wasm32` targets.

// Consumed by the native controller today; browser `application_ui` wiring
// lands in the next commit.
#![cfg_attr(target_arch = "wasm32", allow(dead_code))]

use cm_core::{ConnectionId, ConnectionKind};

/// Facts about the currently focused pane needed to decide what a default
/// `Split right` / `Split down` opens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FocusedPaneFacts {
    pub(crate) origin_connection_id: Option<ConnectionId>,
    /// Saved connection kind when `origin_connection_id` still resolves in the
    /// workspace connection tree; `None` if unsaved or deleted since the pane
    /// opened.
    pub(crate) saved_connection_kind: Option<ConnectionKind>,
    pub(crate) is_remote: bool,
    pub(crate) is_rdp: bool,
}

/// Why the split picker was opened instead of spawning directly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SplitPickerReason {
    Explicit,
    Rdp,
    QuickConnect,
    DeletedConnection,
}

impl SplitPickerReason {
    #[must_use]
    pub(crate) const fn hint(self) -> &'static str {
        match self {
            Self::Explicit => "",
            Self::Rdp => "RDP sessions are not duplicated automatically — choose what to open.",
            Self::QuickConnect => {
                "This session was opened with Quick connect — choose what to open."
            }
            Self::DeletedConnection => "The original connection was deleted — choose what to open.",
        }
    }
}

/// Pure outcome of `Split right` / `Split down` for the active tab's focused pane.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SplitDecision {
    SameConnection(ConnectionId),
    LocalShell,
    Picker(SplitPickerReason),
}

/// Classify what a default split opens for the focused pane.
///
/// Security & UX invariants:
/// - RDP panes (saved or quick-connect) always open the picker so a second
///   logon of the same user never silently evicts the first session.
/// - Quick-connect SSH/Telnet panes have no saved connection id and never copy
///   resolved `Direct` auth material into an extra pane; they open the picker
///   with a hint instead.
/// - Saved Local/SSH/Telnet panes whose profile still exists open another
///   session of the same connection.
/// - Deleted saved profiles fall back to the picker; unsaved local shells open
///   a local shell (or picker if local terminal is unavailable).
#[must_use]
pub(crate) fn classify_split_action(facts: FocusedPaneFacts) -> SplitDecision {
    if facts.is_rdp || facts.saved_connection_kind == Some(ConnectionKind::Rdp) {
        return SplitDecision::Picker(SplitPickerReason::Rdp);
    }
    match (facts.origin_connection_id, facts.saved_connection_kind) {
        (Some(conn_id), Some(_)) => SplitDecision::SameConnection(conn_id),
        (Some(_), None) => SplitDecision::Picker(SplitPickerReason::DeletedConnection),
        (None, _) if facts.is_remote => SplitDecision::Picker(SplitPickerReason::QuickConnect),
        (None, _) => SplitDecision::LocalShell,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_split_action_covers_full_decision_table() {
        let id = ConnectionId::new(42);

        // Saved Local, SSH, and Telnet profiles that still exist open the same connection.
        for (kind, is_remote) in [
            (ConnectionKind::LocalTerminal, false),
            (ConnectionKind::Ssh, true),
            (ConnectionKind::Telnet, true),
        ] {
            assert_eq!(
                classify_split_action(FocusedPaneFacts {
                    origin_connection_id: Some(id),
                    saved_connection_kind: Some(kind),
                    is_remote,
                    is_rdp: false,
                }),
                SplitDecision::SameConnection(id),
                "saved {kind:?} must split into SameConnection"
            );
        }

        // Unsaved local shell opens a local shell.
        assert_eq!(
            classify_split_action(FocusedPaneFacts {
                origin_connection_id: None,
                saved_connection_kind: None,
                is_remote: false,
                is_rdp: false,
            }),
            SplitDecision::LocalShell
        );

        // Saved RDP and quick-connect RDP always open the picker (never silent duplicate).
        assert_eq!(
            classify_split_action(FocusedPaneFacts {
                origin_connection_id: Some(id),
                saved_connection_kind: Some(ConnectionKind::Rdp),
                is_remote: true,
                is_rdp: true,
            }),
            SplitDecision::Picker(SplitPickerReason::Rdp)
        );
        assert_eq!(
            classify_split_action(FocusedPaneFacts {
                origin_connection_id: None,
                saved_connection_kind: None,
                is_remote: true,
                is_rdp: true,
            }),
            SplitDecision::Picker(SplitPickerReason::Rdp)
        );
        // Even if a saved profile was mutated to RDP since opening, never silently duplicate.
        assert_eq!(
            classify_split_action(FocusedPaneFacts {
                origin_connection_id: Some(id),
                saved_connection_kind: Some(ConnectionKind::Rdp),
                is_remote: true,
                is_rdp: false,
            }),
            SplitDecision::Picker(SplitPickerReason::Rdp)
        );

        // Quick-connect SSH/Telnet opens the picker with the spec's hint line.
        assert_eq!(
            classify_split_action(FocusedPaneFacts {
                origin_connection_id: None,
                saved_connection_kind: None,
                is_remote: true,
                is_rdp: false,
            }),
            SplitDecision::Picker(SplitPickerReason::QuickConnect)
        );
        assert_eq!(
            SplitPickerReason::QuickConnect.hint(),
            "This session was opened with Quick connect — choose what to open."
        );
        assert_eq!(SplitPickerReason::Explicit.hint(), "");

        // Deleted saved profile (SSH/Telnet/Local) opens the picker.
        assert_eq!(
            classify_split_action(FocusedPaneFacts {
                origin_connection_id: Some(id),
                saved_connection_kind: None,
                is_remote: true,
                is_rdp: false,
            }),
            SplitDecision::Picker(SplitPickerReason::DeletedConnection)
        );
        assert_eq!(
            classify_split_action(FocusedPaneFacts {
                origin_connection_id: Some(id),
                saved_connection_kind: None,
                is_remote: false,
                is_rdp: false,
            }),
            SplitDecision::Picker(SplitPickerReason::DeletedConnection)
        );
    }
}
