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

/// Choose the split axis automatically for `focused_pane` inside `group`.
///
/// Picks [`PaneLayout::HSplit`] when the focused pane's logical content
/// `width >= height` and [`PaneLayout::VSplit`] otherwise (defaulting to
/// [`PaneLayout::HSplit`] when `limits.has_valid_area()` is `false`). If the
/// primary axis returns [`SplitCheck::TooSmall`], falls back to the orthogonal
/// axis when it fits `limits`.
///
/// Always evaluates the unzoomed `PaneGroup` leaf rects, matching P0.2's floor
/// enforcement.
pub(crate) fn choose_auto_split_axis(
    group: &PaneGroup,
    focused_pane: usize,
    limits: PaneExtentLimits,
) -> Result<PaneLayout, SplitCheck> {
    let primary = if !limits.has_valid_area() {
        PaneLayout::HSplit
    } else {
        let Some(rect) = group.rects().into_iter().find(|r| r.pane == focused_pane) else {
            return Err(SplitCheck::InvalidTarget);
        };
        let (w, h) = limits.leaf_content_dims(rect);
        if w >= h {
            PaneLayout::HSplit
        } else {
            PaneLayout::VSplit
        }
    };
    match group.check_split_at(focused_pane, primary, Side::After, limits) {
        SplitCheck::Allowed => Ok(primary),
        SplitCheck::TooSmall => {
            let fallback = match primary {
                PaneLayout::HSplit => PaneLayout::VSplit,
                PaneLayout::VSplit | PaneLayout::Single => PaneLayout::HSplit,
            };
            match group.check_split_at(focused_pane, fallback, Side::After, limits) {
                SplitCheck::Allowed => Ok(fallback),
                err => Err(err),
            }
        }
        err => Err(err),
    }
}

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

    #[test]
    fn choose_auto_split_axis_covers_aspect_fallback_and_limits() {
        use cm_core::pane::MAX_PANES;

        let chrome = 28.0;
        let gutter = 4.0;

        // Wide pane -> HSplit.
        let wide = PaneGroup::single();
        assert_eq!(
            choose_auto_split_axis(
                &wide,
                0,
                PaneExtentLimits::new(1024.0, 720.0, chrome, gutter)
            ),
            Ok(PaneLayout::HSplit)
        );

        // Tall pane -> VSplit.
        let tall = PaneGroup::single();
        assert_eq!(
            choose_auto_split_axis(
                &tall,
                0,
                PaneExtentLimits::new(600.0, 900.0, chrome, gutter)
            ),
            Ok(PaneLayout::VSplit)
        );

        // Square content area (area_w = 500, area_h = 500 + chrome) -> HSplit (w >= h).
        let square = PaneGroup::single();
        assert_eq!(
            choose_auto_split_axis(
                &square,
                0,
                PaneExtentLimits::new(500.0, 500.0 + chrome, chrome, gutter)
            ),
            Ok(PaneLayout::HSplit)
        );

        // Wide pane whose HSplit would drop below MIN_PANE_CONTENT_WIDTH (160px)
        // falls back to VSplit when height allows.
        // For area_w = 320, gutter = 4: cards_w = 316, half = 158, content = 154 < 160.
        // For area_h = 260, chrome = 28, gutter = 4: cards_h = 256, half = 128, content = 96 >= 96.
        let fallback_v = PaneGroup::single();
        assert_eq!(
            choose_auto_split_axis(
                &fallback_v,
                0,
                PaneExtentLimits::new(320.0, 260.0, chrome, gutter)
            ),
            Ok(PaneLayout::VSplit)
        );

        // Tall pane whose VSplit would drop below MIN_PANE_CONTENT_HEIGHT (96px)
        // falls back to HSplit when width allows.
        // For area_w = 332, gutter = 4: cards_w = 328, half = 164, content = 160 >= 160.
        // For area_h = 200 (wait: make content h > w!):
        // Actually use an HSplit tree with a tall leaf where content_h > content_w
        // yet content_h < 2*(96+32)+4 = 260 — impossible for single leaf since 160*2+4=324,
        // so construct a VSplit with 2 leaves? Let's use custom min_content_height!
        let mut fallback_h_limits = PaneExtentLimits::new(400.0, 460.0, chrome, gutter);
        fallback_h_limits.min_content_width = 160.0;
        fallback_h_limits.min_content_height = 200.0;
        // Single leaf content: (392, 424) -> tall -> primary VSplit (424 -> 196 < 200),
        // fallback HSplit (392 -> 194 >= 160) -> Ok(HSplit).
        let fallback_h = PaneGroup::single();
        assert_eq!(
            choose_auto_split_axis(&fallback_h, 0, fallback_h_limits),
            Ok(PaneLayout::HSplit)
        );

        // Both axes TooSmall -> Err(SplitCheck::TooSmall).
        let tiny = PaneGroup::single();
        assert_eq!(
            choose_auto_split_axis(
                &tiny,
                0,
                PaneExtentLimits::new(300.0, 200.0, chrome, gutter)
            ),
            Err(SplitCheck::TooSmall)
        );

        // At MAX_PANES -> Err(SplitCheck::AtLimit).
        let mut full = PaneGroup::single();
        for _ in 1..MAX_PANES {
            assert!(full.split_at(0, PaneLayout::HSplit, Side::After).is_some());
        }
        assert_eq!(full.count(), MAX_PANES);
        assert_eq!(
            choose_auto_split_axis(
                &full,
                0,
                PaneExtentLimits::new(4000.0, 3000.0, chrome, gutter)
            ),
            Err(SplitCheck::AtLimit)
        );

        // Out-of-range focused pane -> Err(SplitCheck::InvalidTarget).
        let one = PaneGroup::single();
        assert_eq!(
            choose_auto_split_axis(
                &one,
                9,
                PaneExtentLimits::new(1024.0, 720.0, chrome, gutter)
            ),
            Err(SplitCheck::InvalidTarget)
        );

        // Invalid / non-positive / NaN area -> defaults to HSplit (and still enforces AtLimit).
        for (w, h) in [
            (0.0, 720.0),
            (1024.0, 0.0),
            (-10.0, 500.0),
            (f32::NAN, 720.0),
        ] {
            assert_eq!(
                choose_auto_split_axis(&one, 0, PaneExtentLimits::new(w, h, chrome, gutter)),
                Ok(PaneLayout::HSplit),
                "invalid area ({w}, {h}) must default to HSplit"
            );
            assert_eq!(
                choose_auto_split_axis(&full, 0, PaneExtentLimits::new(w, h, chrome, gutter)),
                Err(SplitCheck::AtLimit),
                "invalid area ({w}, {h}) must still enforce MAX_PANES"
            );
        }
    }
}
