//! Pure hit-testing, drop-zone preview geometry, eligibility checks, and
//! intra-tab pane-id remapping for P14.14 Slice (a) drag-to-split and
//! intra-tab `pane-chrome` header rearrangement.
//!
//! Target-neutral (shared by native `controller` and browser `application_ui`)
//! and kept free of Slint window handles and controller state so every geometry
//! rule and edge case can be exhaustively unit-tested without a window.

// Consumed by the native controller today; browser `application_ui` drag-drop
// wiring lands in a follow-up commit of P14.13 Part B.
#![cfg_attr(target_arch = "wasm32", allow(dead_code))]

use std::borrow::Cow;
#[cfg(not(target_arch = "wasm32"))]
use std::collections::BTreeSet;

use cm_core::pane::{MAX_PANES, PaneLayout, PaneRect as FractionalPaneRect, Side};

/// Normalized outer-edge band width (`0.30` = outer 30% on each side, leaving
/// `[0.30, 0.70]` as the central 40% zone).
const EDGE_BAND: f32 = 0.30;
const CENTER_MIN: f32 = EDGE_BAND;
const CENTER_MAX: f32 = 1.0 - EDGE_BAND;

/// Status-bar hint shown when the user drags the currently active tab downward
/// into the session area (P14.14 spec Part 1).
pub(crate) const HINT_DRAG_ACTIVE_TAB: &str = "Drag a background tab onto this session to split";
/// Status-bar hint shown when dragging a multi-pane background tab downward.
pub(crate) const HINT_MULTI_PANE_SOURCE: &str = "Only single-pane tabs can be docked into a split";
/// Status-bar hint shown when the active tab is Home (empty launchpad).
pub(crate) const HINT_HOME_DESTINATION: &str = "Open a session first to split into it";
/// Status-bar hint shown when agent mode blocks launching a connection into a split.
pub(crate) const HINT_EXECUTE_SCOPE_BLOCKED: &str = "agent mode: execute scope not granted";

/// Status-bar hint shown when the active destination tab is already at
/// `cm_core::pane::MAX_PANES`.
pub(crate) fn hint_pane_limit_reached() -> String {
    format!("Pane limit reached ({MAX_PANES} panes max)")
}

/// Which drop zones a gesture allows inside a target pane.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HitMode {
    /// Tab-dock mode: only the outer 30% edge bands match; the middle 40%
    /// returns `None` so releasing there cancels safely.
    EdgeOnly,
    /// Intra-tab `pane-chrome` rearrange mode: the middle 40% matches
    /// [`DropZone::Center`] (swap) and the outer 30% bands match directional
    /// edges (re-split).
    CenterAndEdges,
}

/// Target zone within a pane rectangle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DropZone {
    Left,
    Right,
    Top,
    Bottom,
    Center,
}

impl DropZone {
    /// Translate a directional edge zone into its `(PaneLayout, Side)` split
    /// specification. Returns `None` for [`DropZone::Center`], which is handled
    /// as a pane swap rather than a split.
    pub(crate) fn to_split(self) -> Option<(PaneLayout, Side)> {
        match self {
            Self::Left => Some((PaneLayout::HSplit, Side::Before)),
            Self::Right => Some((PaneLayout::HSplit, Side::After)),
            Self::Top => Some((PaneLayout::VSplit, Side::Before)),
            Self::Bottom => Some((PaneLayout::VSplit, Side::After)),
            Self::Center => None,
        }
    }
}

/// Pane bounding rectangle in logical pixels relative to the session surface
/// origin `(0, 0)`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct PaneRect {
    pub(crate) id: usize,
    pub(crate) x: f32,
    pub(crate) y: f32,
    pub(crate) w: f32,
    pub(crate) h: f32,
}

/// Scale fractional `cm_core::pane::PaneRect` values (`0.0..=1.0`) into logical
/// pixel [`PaneRect`]s for a session surface of `(area_w, area_h)`.
///
/// When `gutter <= 0.0` (single-pane tab rendered edge-to-edge), rects map
/// directly to `(r.x * area_w, r.y * area_h, r.w * area_w, r.h * area_h)`.
/// When `gutter > 0.0` (multi-pane tab, unzoomed or zoomed, rendered inside
/// `pane-cards-area` with `Theme.pane-split-gutter` outer margins and
/// inter-pane gutters), each rect matches `app.slint`'s `PaneSlot` geometry:
/// - `cards_w = (area_w - gutter).max(0.0)`, `cards_h = (area_h - gutter).max(0.0)`
/// - `x = gutter + r.x * cards_w`, `y = gutter + r.y * cards_h`
/// - `w = (r.w * cards_w - gutter).max(0.0)`, `h = (r.h * cards_h - gutter).max(0.0)`
///
/// Returns an empty vector when `area_w` or `area_h` is non-finite or
/// non-positive, or `gutter` is non-finite.
pub(crate) fn scaled_pane_rects(
    fractional: &[FractionalPaneRect],
    area_w: f32,
    area_h: f32,
    gutter: f32,
) -> Vec<PaneRect> {
    if !area_w.is_finite()
        || !area_h.is_finite()
        || !gutter.is_finite()
        || area_w <= 0.0
        || area_h <= 0.0
    {
        return Vec::new();
    }
    if gutter <= 0.0 {
        return fractional
            .iter()
            .map(|r| PaneRect {
                id: r.pane,
                x: r.x * area_w,
                y: r.y * area_h,
                w: r.w * area_w,
                h: r.h * area_h,
            })
            .collect();
    }
    let cards_w = (area_w - gutter).max(0.0);
    let cards_h = (area_h - gutter).max(0.0);
    fractional
        .iter()
        .map(|r| PaneRect {
            id: r.pane,
            x: gutter + r.x * cards_w,
            y: gutter + r.y * cards_h,
            w: (r.w * cards_w - gutter).max(0.0),
            h: (r.h * cards_h - gutter).max(0.0),
        })
        .collect()
}

/// Pure drop-zone hit test against `pane_rects` in session-surface logical px.
///
/// Ignores non-finite coordinates, zero/negative-size rects, and any rect
/// whose `id` matches `exclude_pane`.
///
/// Corner ties between equal normalized edge distances are broken
/// deterministically in the order `Left`, `Right`, `Top`, `Bottom`.
pub(crate) fn hit_test_drop_zone(
    mode: HitMode,
    pointer_x: f32,
    pointer_y: f32,
    pane_rects: &[PaneRect],
    exclude_pane: Option<usize>,
) -> Option<(usize, DropZone)> {
    if !pointer_x.is_finite() || !pointer_y.is_finite() {
        return None;
    }

    for rect in pane_rects {
        if exclude_pane == Some(rect.id) {
            continue;
        }
        if !rect.x.is_finite()
            || !rect.y.is_finite()
            || !rect.w.is_finite()
            || !rect.h.is_finite()
            || rect.w <= 0.0
            || rect.h <= 0.0
        {
            continue;
        }
        let within_x = pointer_x >= rect.x && pointer_x <= rect.x + rect.w;
        let within_y = pointer_y >= rect.y && pointer_y <= rect.y + rect.h;
        if !within_x || !within_y {
            continue;
        }

        let nx = ((pointer_x - rect.x) / rect.w).clamp(0.0, 1.0);
        let ny = ((pointer_y - rect.y) / rect.h).clamp(0.0, 1.0);
        let in_center =
            (CENTER_MIN..=CENTER_MAX).contains(&nx) && (CENTER_MIN..=CENTER_MAX).contains(&ny);

        if in_center {
            return match mode {
                HitMode::CenterAndEdges => Some((rect.id, DropZone::Center)),
                HitMode::EdgeOnly => None,
            };
        }

        // Deterministic tie-break order: Left, Right, Top, Bottom.
        let candidates = [
            (DropZone::Left, nx),
            (DropZone::Right, 1.0 - nx),
            (DropZone::Top, ny),
            (DropZone::Bottom, 1.0 - ny),
        ];
        let mut best_zone = candidates[0].0;
        let mut best_dist = candidates[0].1;
        for &(zone, dist) in &candidates[1..] {
            if dist < best_dist {
                best_dist = dist;
                best_zone = zone;
            }
        }
        return Some((rect.id, best_zone));
    }

    None
}

/// Preview overlay rectangle `(x, y, w, h)` in session-surface logical px for
/// a matched `(pane, zone)`.
pub(crate) fn drop_zone_preview_rect(pane: &PaneRect, zone: DropZone) -> (f32, f32, f32, f32) {
    match zone {
        DropZone::Left => (pane.x, pane.y, pane.w * 0.5, pane.h),
        DropZone::Right => (pane.x + pane.w * 0.5, pane.y, pane.w * 0.5, pane.h),
        DropZone::Top => (pane.x, pane.y, pane.w, pane.h * 0.5),
        DropZone::Bottom => (pane.x, pane.y + pane.h * 0.5, pane.w, pane.h * 0.5),
        DropZone::Center => (pane.x, pane.y, pane.w, pane.h),
    }
}

/// Eligibility outcome for dragging a tab downward into the active session area.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TabDockEligibility {
    Eligible,
    Ineligible(Cow<'static, str>),
}

/// Check whether `src_tab` can be docked into `active_tab` as a split pane,
/// returning the status-bar explanation hint when ineligible.
pub(crate) fn check_tab_dock_eligibility(
    src_tab: usize,
    src_is_empty: bool,
    src_pane_count: usize,
    active_tab: usize,
    dst_is_empty: bool,
    dst_pane_count: usize,
) -> TabDockEligibility {
    if src_is_empty {
        return TabDockEligibility::Ineligible(Cow::Borrowed(""));
    }
    if src_tab == active_tab {
        return TabDockEligibility::Ineligible(Cow::Borrowed(HINT_DRAG_ACTIVE_TAB));
    }
    if dst_is_empty {
        return TabDockEligibility::Ineligible(Cow::Borrowed(HINT_HOME_DESTINATION));
    }
    if src_pane_count != 1 {
        return TabDockEligibility::Ineligible(Cow::Borrowed(HINT_MULTI_PANE_SOURCE));
    }
    if dst_pane_count >= MAX_PANES {
        return TabDockEligibility::Ineligible(Cow::Owned(hint_pane_limit_reached()));
    }
    TabDockEligibility::Eligible
}

/// Check whether a saved connection dragged from the connection tree can split
/// into the active session tab, returning the status-bar hint when ineligible.
pub(crate) fn check_tree_session_drop_eligibility(
    dst_is_empty: bool,
    dst_pane_count: usize,
    execute_blocked: bool,
) -> TabDockEligibility {
    if execute_blocked {
        return TabDockEligibility::Ineligible(Cow::Borrowed(HINT_EXECUTE_SCOPE_BLOCKED));
    }
    if dst_is_empty {
        return TabDockEligibility::Ineligible(Cow::Borrowed(HINT_HOME_DESTINATION));
    }
    if dst_pane_count >= MAX_PANES {
        return TabDockEligibility::Ineligible(Cow::Owned(hint_pane_limit_reached()));
    }
    TabDockEligibility::Eligible
}

/// Adjust `target_pane` after removing `source_pane` (`source_pane != target_pane`)
/// during an intra-tab re-split, matching `PaneGroup::close`'s dense renumbering.
pub(crate) fn adjust_target_after_source_removal(source_pane: usize, target_pane: usize) -> usize {
    if source_pane < target_pane {
        target_pane - 1
    } else {
        target_pane
    }
}

/// Bijection mapping a pre-move dense pane id to its post-move dense pane id
/// after an intra-tab re-split removes `source_pane` and appends it at
/// `new_pane_idx` (`count - 1`).
pub(crate) fn remap_pane_id_after_intra_tab_move(
    pane_id: usize,
    source_pane: usize,
    new_pane_idx: usize,
) -> usize {
    if pane_id == source_pane {
        new_pane_idx
    } else if pane_id > source_pane {
        pane_id - 1
    } else {
        pane_id
    }
}

/// Remap a set of dense pane ids in lockstep with an intra-tab re-split that
/// moves `source_pane` to `new_pane_idx` (`count - 1`), preserving exact
/// session membership while filtering out any stale out-of-range ids
/// (`id > new_pane_idx`) so the bijection stays strictly closed on
/// `0..=new_pane_idx`.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn remap_pane_set_after_intra_tab_move(
    panes: &mut BTreeSet<usize>,
    source_pane: usize,
    new_pane_idx: usize,
) {
    *panes = panes
        .iter()
        .copied()
        .filter(|&id| id <= new_pane_idx)
        .map(|id| remap_pane_id_after_intra_tab_move(id, source_pane, new_pane_idx))
        .collect();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unit_pane(id: usize, x: f32, y: f32, w: f32, h: f32) -> PaneRect {
        PaneRect { id, x, y, w, h }
    }

    #[test]
    fn edge_only_matches_outer_30_percent_and_returns_none_in_center_40() {
        let panes = [unit_pane(0, 0.0, 0.0, 1000.0, 500.0)];

        assert_eq!(
            hit_test_drop_zone(HitMode::EdgeOnly, 100.0, 250.0, &panes, None),
            Some((0, DropZone::Left))
        );
        assert_eq!(
            hit_test_drop_zone(HitMode::EdgeOnly, 900.0, 250.0, &panes, None),
            Some((0, DropZone::Right))
        );
        assert_eq!(
            hit_test_drop_zone(HitMode::EdgeOnly, 500.0, 50.0, &panes, None),
            Some((0, DropZone::Top))
        );
        assert_eq!(
            hit_test_drop_zone(HitMode::EdgeOnly, 500.0, 450.0, &panes, None),
            Some((0, DropZone::Bottom))
        );

        // Middle 40% (including boundary 0.30 and 0.70) produces None in EdgeOnly.
        assert_eq!(
            hit_test_drop_zone(HitMode::EdgeOnly, 500.0, 250.0, &panes, None),
            None
        );
        assert_eq!(
            hit_test_drop_zone(HitMode::EdgeOnly, 300.0, 150.0, &panes, None),
            None
        );
        assert_eq!(
            hit_test_drop_zone(HitMode::EdgeOnly, 700.0, 350.0, &panes, None),
            None
        );

        // Just outside the 40% center band matches the corresponding edge.
        assert_eq!(
            hit_test_drop_zone(HitMode::EdgeOnly, 299.0, 250.0, &panes, None),
            Some((0, DropZone::Left))
        );
        assert_eq!(
            hit_test_drop_zone(HitMode::EdgeOnly, 701.0, 250.0, &panes, None),
            Some((0, DropZone::Right))
        );
        assert_eq!(
            hit_test_drop_zone(HitMode::EdgeOnly, 500.0, 149.0, &panes, None),
            Some((0, DropZone::Top))
        );
        assert_eq!(
            hit_test_drop_zone(HitMode::EdgeOnly, 500.0, 351.0, &panes, None),
            Some((0, DropZone::Bottom))
        );
    }

    #[test]
    fn center_and_edges_matches_center_40_and_all_outer_edges() {
        let panes = [unit_pane(2, 100.0, 200.0, 400.0, 200.0)];

        // Exact center and inner 40% boundaries.
        assert_eq!(
            hit_test_drop_zone(HitMode::CenterAndEdges, 300.0, 300.0, &panes, None),
            Some((2, DropZone::Center))
        );
        assert_eq!(
            hit_test_drop_zone(HitMode::CenterAndEdges, 220.0, 260.0, &panes, None),
            Some((2, DropZone::Center))
        );
        assert_eq!(
            hit_test_drop_zone(HitMode::CenterAndEdges, 380.0, 340.0, &panes, None),
            Some((2, DropZone::Center))
        );

        // Outer 30% bands.
        assert_eq!(
            hit_test_drop_zone(HitMode::CenterAndEdges, 140.0, 300.0, &panes, None),
            Some((2, DropZone::Left))
        );
        assert_eq!(
            hit_test_drop_zone(HitMode::CenterAndEdges, 460.0, 300.0, &panes, None),
            Some((2, DropZone::Right))
        );
        assert_eq!(
            hit_test_drop_zone(HitMode::CenterAndEdges, 300.0, 220.0, &panes, None),
            Some((2, DropZone::Top))
        );
        assert_eq!(
            hit_test_drop_zone(HitMode::CenterAndEdges, 300.0, 380.0, &panes, None),
            Some((2, DropZone::Bottom))
        );
    }

    #[test]
    fn corners_tie_break_deterministically_by_normalized_distance() {
        let panes = [unit_pane(0, 0.0, 0.0, 800.0, 400.0)];

        // Exact corners: equal normalized distance (0.0) breaks Left, Right, Top, Bottom.
        assert_eq!(
            hit_test_drop_zone(HitMode::CenterAndEdges, 0.0, 0.0, &panes, None),
            Some((0, DropZone::Left))
        );
        assert_eq!(
            hit_test_drop_zone(HitMode::CenterAndEdges, 800.0, 0.0, &panes, None),
            Some((0, DropZone::Right))
        );
        assert_eq!(
            hit_test_drop_zone(HitMode::CenterAndEdges, 0.0, 400.0, &panes, None),
            Some((0, DropZone::Left))
        );
        assert_eq!(
            hit_test_drop_zone(HitMode::CenterAndEdges, 800.0, 400.0, &panes, None),
            Some((0, DropZone::Right))
        );

        // Near top-left but closer normalized to Top (nx=0.20, ny=0.10) -> Top.
        assert_eq!(
            hit_test_drop_zone(HitMode::EdgeOnly, 160.0, 40.0, &panes, None),
            Some((0, DropZone::Top))
        );
        // Near top-left but closer normalized to Left (nx=0.05, ny=0.20) -> Left.
        assert_eq!(
            hit_test_drop_zone(HitMode::EdgeOnly, 40.0, 80.0, &panes, None),
            Some((0, DropZone::Left))
        );
        // Near bottom-right but closer normalized to Bottom (nx=0.80, ny=0.95) -> Bottom.
        assert_eq!(
            hit_test_drop_zone(HitMode::EdgeOnly, 640.0, 380.0, &panes, None),
            Some((0, DropZone::Bottom))
        );
        // Near bottom-right but closer normalized to Right (nx=0.95, ny=0.80) -> Right.
        assert_eq!(
            hit_test_drop_zone(HitMode::EdgeOnly, 760.0, 320.0, &panes, None),
            Some((0, DropZone::Right))
        );
    }

    #[test]
    fn excludes_source_pane_and_handles_outside_zero_size_and_nan() {
        let panes = [
            unit_pane(0, 0.0, 0.0, 500.0, 500.0),
            unit_pane(1, 500.0, 0.0, 500.0, 500.0),
            unit_pane(2, 0.0, 0.0, 0.0, 500.0),
            unit_pane(3, 0.0, 0.0, 500.0, -10.0),
            unit_pane(4, f32::NAN, 0.0, 500.0, 500.0),
        ];

        // Source == target suppressed.
        assert_eq!(
            hit_test_drop_zone(HitMode::CenterAndEdges, 250.0, 250.0, &panes, Some(0)),
            None
        );
        // Sibling pane still matches when source is excluded.
        assert_eq!(
            hit_test_drop_zone(HitMode::CenterAndEdges, 750.0, 250.0, &panes, Some(0)),
            Some((1, DropZone::Center))
        );
        // Outside bounds (including upward into tab strip y < 0).
        assert_eq!(
            hit_test_drop_zone(HitMode::CenterAndEdges, 250.0, -20.0, &panes, None),
            None
        );
        assert_eq!(
            hit_test_drop_zone(HitMode::EdgeOnly, 1001.0, 250.0, &panes, None),
            None
        );
        // Non-finite pointer coords.
        assert_eq!(
            hit_test_drop_zone(HitMode::CenterAndEdges, f32::NAN, 250.0, &panes, None),
            None
        );
        assert_eq!(
            hit_test_drop_zone(HitMode::CenterAndEdges, 250.0, f32::INFINITY, &panes, None),
            None
        );
        // Zero/negative/NaN rects alone never match.
        assert_eq!(
            hit_test_drop_zone(HitMode::CenterAndEdges, 0.0, 100.0, &panes[2..], None),
            None
        );
    }

    #[test]
    fn preview_rects_and_split_conversions_cover_all_five_zones() {
        let pane = unit_pane(1, 100.0, 50.0, 400.0, 300.0);

        assert_eq!(
            drop_zone_preview_rect(&pane, DropZone::Left),
            (100.0, 50.0, 200.0, 300.0)
        );
        assert_eq!(
            drop_zone_preview_rect(&pane, DropZone::Right),
            (300.0, 50.0, 200.0, 300.0)
        );
        assert_eq!(
            drop_zone_preview_rect(&pane, DropZone::Top),
            (100.0, 50.0, 400.0, 150.0)
        );
        assert_eq!(
            drop_zone_preview_rect(&pane, DropZone::Bottom),
            (100.0, 200.0, 400.0, 150.0)
        );
        assert_eq!(
            drop_zone_preview_rect(&pane, DropZone::Center),
            (100.0, 50.0, 400.0, 300.0)
        );

        assert_eq!(
            DropZone::Left.to_split(),
            Some((PaneLayout::HSplit, Side::Before))
        );
        assert_eq!(
            DropZone::Right.to_split(),
            Some((PaneLayout::HSplit, Side::After))
        );
        assert_eq!(
            DropZone::Top.to_split(),
            Some((PaneLayout::VSplit, Side::Before))
        );
        assert_eq!(
            DropZone::Bottom.to_split(),
            Some((PaneLayout::VSplit, Side::After))
        );
        assert_eq!(DropZone::Center.to_split(), None);
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn intra_tab_index_adjustment_and_broadcast_remapping_preserve_identities() {
        // source < target shifts target down by 1.
        assert_eq!(adjust_target_after_source_removal(0, 2), 1);
        assert_eq!(adjust_target_after_source_removal(1, 2), 1);
        // source > target leaves target unchanged.
        assert_eq!(adjust_target_after_source_removal(2, 0), 0);
        assert_eq!(adjust_target_after_source_removal(2, 1), 1);

        // Moving pane 0 to end (index 2 in 3-pane tab): [A, B, C] -> [B, C, A].
        let mut set = BTreeSet::from([0, 2]); // A and C
        remap_pane_set_after_intra_tab_move(&mut set, 0, 2);
        assert_eq!(set, BTreeSet::from([1, 2])); // C is now 1, A is now 2.

        // Moving pane 2 to end (index 2 in 3-pane tab): identity permutation.
        let mut set2 = BTreeSet::from([0, 2]);
        remap_pane_set_after_intra_tab_move(&mut set2, 2, 2);
        assert_eq!(set2, BTreeSet::from([0, 2]));

        // Moving pane 1 to end (index 3 in 4-pane tab): [A, B, C, D] -> [A, C, D, B].
        let mut set3 = BTreeSet::from([0, 1, 3]); // A, B, D
        remap_pane_set_after_intra_tab_move(&mut set3, 1, 3);
        assert_eq!(set3, BTreeSet::from([0, 2, 3])); // A=0, D=2, B=3.

        // Stale out-of-range ids (> new_pane_idx) are dropped instead of shifting into valid range.
        let mut stale = BTreeSet::from([0, 2, 3]); // 2-pane tab (new_pane_idx = 1): 2 and 3 are stale.
        remap_pane_set_after_intra_tab_move(&mut stale, 0, 1);
        assert_eq!(stale, BTreeSet::from([1])); // Only valid pane 0 remaps to 1; 2 and 3 are dropped.
    }

    #[test]
    fn scaled_pane_rects_accounts_for_split_gutter_and_leaves_gutter_unhit() {
        let single = [FractionalPaneRect {
            pane: 0,
            x: 0.0,
            y: 0.0,
            w: 1.0,
            h: 1.0,
        }];
        // Single-pane tab (gutter = 0): edge-to-edge.
        assert_eq!(
            scaled_pane_rects(&single, 1000.0, 600.0, 0.0),
            vec![unit_pane(0, 0.0, 0.0, 1000.0, 600.0)]
        );
        // Zoomed split tab (pane_group.count() > 1, gutter = 4): inset by 4px on every side.
        assert_eq!(
            scaled_pane_rects(&single, 1000.0, 600.0, 4.0),
            vec![unit_pane(0, 4.0, 4.0, 992.0, 592.0)]
        );
        // Non-finite gutter or dimensions return empty.
        assert!(scaled_pane_rects(&single, 1000.0, 600.0, f32::NAN).is_empty());
        assert!(scaled_pane_rects(&single, 0.0, 600.0, 4.0).is_empty());

        // 2-pane asymmetric H-split (0.35 | 0.65) with 4px gutter inside 1004x604 area
        // (cards_w = 1000, cards_h = 600).
        let split = [
            FractionalPaneRect {
                pane: 0,
                x: 0.0,
                y: 0.0,
                w: 0.35,
                h: 1.0,
            },
            FractionalPaneRect {
                pane: 1,
                x: 0.35,
                y: 0.0,
                w: 0.65,
                h: 1.0,
            },
        ];
        let rects = scaled_pane_rects(&split, 1004.0, 604.0, 4.0);
        assert_eq!(
            rects,
            vec![
                unit_pane(0, 4.0, 4.0, 346.0, 596.0),   // x: 4..=350
                unit_pane(1, 354.0, 4.0, 646.0, 596.0), // x: 354..=1000
            ]
        );
        // Pointer inside the 4px inter-pane gutter (350 < x < 354) must return None.
        assert_eq!(
            hit_test_drop_zone(HitMode::CenterAndEdges, 352.0, 300.0, &rects, None),
            None
        );
        assert_eq!(
            hit_test_drop_zone(HitMode::EdgeOnly, 351.0, 300.0, &rects, None),
            None
        );
        // Pointer inside the 4px outer margin (x < 4 or x > 1000) must return None.
        assert_eq!(
            hit_test_drop_zone(HitMode::EdgeOnly, 2.0, 300.0, &rects, None),
            None
        );
        assert_eq!(
            hit_test_drop_zone(HitMode::EdgeOnly, 1002.0, 300.0, &rects, None),
            None
        );
        // Just inside pane 0 right edge and pane 1 left edge still hit cleanly.
        assert_eq!(
            hit_test_drop_zone(HitMode::EdgeOnly, 349.5, 300.0, &rects, None),
            Some((0, DropZone::Right))
        );
        assert_eq!(
            hit_test_drop_zone(HitMode::EdgeOnly, 354.5, 300.0, &rects, None),
            Some((1, DropZone::Left))
        );
    }

    #[test]
    fn tab_dock_eligibility_covers_every_guard_and_hint() {
        assert_eq!(
            check_tab_dock_eligibility(0, true, 1, 1, false, 1),
            TabDockEligibility::Ineligible(Cow::Borrowed(""))
        );
        assert_eq!(
            check_tab_dock_eligibility(1, false, 1, 1, false, 1),
            TabDockEligibility::Ineligible(Cow::Borrowed(HINT_DRAG_ACTIVE_TAB))
        );
        assert_eq!(
            check_tab_dock_eligibility(1, false, 1, 0, true, 1),
            TabDockEligibility::Ineligible(Cow::Borrowed(HINT_HOME_DESTINATION))
        );
        assert_eq!(
            check_tab_dock_eligibility(0, false, 2, 1, false, 1),
            TabDockEligibility::Ineligible(Cow::Borrowed(HINT_MULTI_PANE_SOURCE))
        );
        assert_eq!(
            check_tab_dock_eligibility(0, false, 1, 1, false, MAX_PANES),
            TabDockEligibility::Ineligible(Cow::Owned(hint_pane_limit_reached()))
        );
        assert_eq!(
            check_tab_dock_eligibility(0, false, 1, 1, false, 1),
            TabDockEligibility::Eligible
        );
        assert_eq!(
            check_tab_dock_eligibility(0, false, 1, 1, false, MAX_PANES - 1),
            TabDockEligibility::Eligible
        );

        assert_eq!(
            check_tree_session_drop_eligibility(false, 1, true),
            TabDockEligibility::Ineligible(Cow::Borrowed(HINT_EXECUTE_SCOPE_BLOCKED))
        );
        assert_eq!(
            check_tree_session_drop_eligibility(true, 1, false),
            TabDockEligibility::Ineligible(Cow::Borrowed(HINT_HOME_DESTINATION))
        );
        assert_eq!(
            check_tree_session_drop_eligibility(false, MAX_PANES, false),
            TabDockEligibility::Ineligible(Cow::Owned(hint_pane_limit_reached()))
        );
        assert_eq!(
            check_tree_session_drop_eligibility(false, 1, false),
            TabDockEligibility::Eligible
        );
    }

    #[test]
    fn multi_pane_non_overlapping_rects_resolve_exact_target_pane_and_zone() {
        // 3-pane layout: left half (0), top-right quarter (1), bottom-right quarter (2).
        let panes = [
            unit_pane(0, 0.0, 0.0, 500.0, 600.0),
            unit_pane(1, 500.0, 0.0, 500.0, 300.0),
            unit_pane(2, 500.0, 300.0, 500.0, 300.0),
        ];

        assert_eq!(
            hit_test_drop_zone(HitMode::EdgeOnly, 520.0, 150.0, &panes, None),
            Some((1, DropZone::Left))
        );
        assert_eq!(
            hit_test_drop_zone(HitMode::EdgeOnly, 750.0, 580.0, &panes, None),
            Some((2, DropZone::Bottom))
        );
        assert_eq!(
            hit_test_drop_zone(HitMode::CenterAndEdges, 750.0, 450.0, &panes, Some(0)),
            Some((2, DropZone::Center))
        );
        assert_eq!(
            hit_test_drop_zone(HitMode::CenterAndEdges, 250.0, 300.0, &panes, Some(0)),
            None
        );
    }
}
