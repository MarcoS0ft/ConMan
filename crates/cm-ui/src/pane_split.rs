//! Target-neutral default split decision logic shared by the native
//! `controller` and browser `application_ui`.
//!
//! Pure data and classification only — no Slint handles, no session handles,
//! and no I/O. Compiled for both native and `wasm32` targets.

use cm_core::{
    ConnectionId, ConnectionKind,
    pane::{
        FocusDir, MAX_SPLIT_RATIO, MIN_SPLIT_RATIO, PaneDivider, PaneExtentLimits, PaneGroup,
        PaneLayout, Side, SplitCheck,
    },
};

/// Ratio step applied by `Ctrl+Shift+Alt+Arrows` keyboard divider resize (5%
/// of the split container's axis).
pub(crate) const KEY_RESIZE_STEP: f32 = 0.05;

/// Warning toast emitted when splitting would drop an affected pane below the
/// minimum content floor (`cm_core::pane::MIN_PANE_CONTENT_WIDTH` × `HEIGHT`).
pub(crate) const PANE_TOO_SMALL_TOAST: &str = "Not enough space to split this pane.";

/// Probe whether removing `source_pane` and re-splitting beside `target_pane`
/// along `(layout, side)` keeps every affected leaf at or above `limits`'s
/// minimum content floor.
#[must_use]
pub(crate) fn check_intra_tab_resplit(
    group: &PaneGroup,
    source_pane: usize,
    target_pane: usize,
    layout: PaneLayout,
    side: Side,
    limits: PaneExtentLimits,
) -> SplitCheck {
    let mut probe = group.clone();
    if probe.close(source_pane).is_none() {
        return SplitCheck::InvalidTarget;
    }
    let adjusted_dst =
        crate::pane_drag::adjust_target_after_source_removal(source_pane, target_pane);
    probe.check_split_at(adjusted_dst, layout, side, limits)
}

/// Pick the split divider adjacent to `group.focused()` that should move for a
/// keyboard resize in `dir`, returning `(split_id, next_ratio)` clamped to
/// `[MIN_SPLIT_RATIO, MAX_SPLIT_RATIO]`.
///
/// Prefers the focused pane's trailing edge (right for `Left`/`Right`, bottom
/// for `Up`/`Down`) and falls back to its leading edge when the focused pane
/// sits on the outer boundary. Returns `None` when no matching divider exists
/// or when the chosen divider is already clamped at its limit in `dir`.
#[must_use]
pub(crate) fn keyboard_resize_target(group: &PaneGroup, dir: FocusDir) -> Option<(usize, f32)> {
    if group.count() <= 1 {
        return None;
    }
    let focused = group.focused();
    let rects = group.rects();
    let focused_rect = rects.iter().find(|r| r.pane == focused)?;
    let is_horiz = matches!(dir, FocusDir::Left | FocusDir::Right);
    let delta = match dir {
        FocusDir::Right | FocusDir::Down => KEY_RESIZE_STEP,
        FocusDir::Left | FocusDir::Up => -KEY_RESIZE_STEP,
    };
    const EPS: f32 = 1e-3;

    let mut trailing: Option<PaneDivider> = None;
    let mut leading: Option<PaneDivider> = None;

    for d in group.dividers() {
        if d.is_vertical != is_horiz {
            continue;
        }
        let (d_axis, d_cross_start, f_axis_start, f_axis_end, f_cross_start, f_cross_end) =
            if is_horiz {
                (
                    d.x,
                    d.y,
                    focused_rect.x,
                    focused_rect.x + focused_rect.w,
                    focused_rect.y,
                    focused_rect.y + focused_rect.h,
                )
            } else {
                (
                    d.y,
                    d.x,
                    focused_rect.y,
                    focused_rect.y + focused_rect.h,
                    focused_rect.x,
                    focused_rect.x + focused_rect.w,
                )
            };
        let cross_covers =
            d_cross_start <= f_cross_start + EPS && d_cross_start + d.extent >= f_cross_end - EPS;
        if !cross_covers {
            continue;
        }
        if (d_axis - f_axis_end).abs() <= EPS {
            if trailing.is_none_or(|prev| d.axis_extent < prev.axis_extent) {
                trailing = Some(d);
            }
        } else if (d_axis - f_axis_start).abs() <= EPS
            && leading.is_none_or(|prev| d.axis_extent < prev.axis_extent)
        {
            leading = Some(d);
        }
    }

    let chosen = trailing.or(leading)?;
    let next = (chosen.ratio + delta).clamp(MIN_SPLIT_RATIO, MAX_SPLIT_RATIO);
    if (next - chosen.ratio).abs() <= 1e-5 {
        return None;
    }
    Some((chosen.split, next))
}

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
