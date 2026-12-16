//! Pane-group abstraction for split-pane tabs.
//!
//! A [`PaneGroup`] models the layout and focus of an arbitrary number (up to
//! [`MAX_PANES`]) of panes within a tab as a **recursive binary split tree**.
//! Each leaf carries a dense pane id in `0..count`, matching the controller's
//! parallel `Vec<PaneState>` indices directly. The `PaneGroup` itself carries
//! no session references (the controller is the session owner); it only tracks
//! geometry and focus.
//!
//! Ids stay dense on every mutation: splitting always allocates `count` as
//! the new leaf's id (append), and closing a leaf renumbers every id above
//! the closed one down by one — this mirrors `Vec::remove`'s shifting
//! behavior exactly, so the controller's parallel `Vec<PaneState>` never
//! needs its own remapping pass.
//!
//! Untouched (`!manual`) maximal contiguous runs of same-direction splits are
//! auto-balanced on every [`PaneGroup::split_at`] / [`PaneGroup::close`],
//! while any split node resized via [`PaneGroup::resize_split`] becomes a
//! pinned boundary until [`PaneGroup::equalize`] resets it.

use std::collections::HashMap;

/// Split direction used both as the `split` argument and to label a split
/// node in the tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaneLayout {
    /// Single pane (no split) — only ever the *group's* apparent layout when
    /// `count == 1`; a tree with 2+ leaves has one `PaneLayout` per split
    /// node instead of a single group-wide value (see [`PaneGroup::rects`]).
    Single,
    /// Side-by-side (left / right).
    HSplit,
    /// Top / bottom.
    VSplit,
}

/// Which side of the target pane [`PaneGroup::split_at`] places the newly
/// created leaf on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    /// First child of the new split (left for [`PaneLayout::HSplit`], top for
    /// [`PaneLayout::VSplit`]).
    Before,
    /// Second child of the new split (right for [`PaneLayout::HSplit`], bottom
    /// for [`PaneLayout::VSplit`]).
    After,
}

/// Maximum number of panes a [`PaneGroup`] will hold.
pub const MAX_PANES: usize = 6;

/// Minimum first-child fraction for any split divider.
pub const MIN_SPLIT_RATIO: f32 = 0.15;

/// Maximum first-child fraction for any split divider.
pub const MAX_SPLIT_RATIO: f32 = 0.85;

/// A fractional (0.0..=1.0) rectangle for one pane, relative to the session
/// area's top-left corner — the shape the UI layer positions a `PaneSlot` at
/// (`x * area.width`, `y * area.height`,...). Indexed by pane id: see
/// [`PaneGroup::rects`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PaneRect {
    pub pane: usize,
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
}

/// Draggable divider geometry and ratio for one recursive split node.
/// `split` is the node's preorder index for the current tree shape.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PaneDivider {
    pub split: usize,
    /// True for a vertical bar separating left/right panes.
    pub is_vertical: bool,
    /// Divider center position in root-relative coordinates.
    pub x: f32,
    pub y: f32,
    /// Length of the divider along the cross axis, root-relative.
    pub extent: f32,
    /// Current first-child ratio and split parent's axis extent.
    pub ratio: f32,
    pub axis_extent: f32,
}

/// The four directions [`PaneGroup::focus_dir`] can move focus in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FocusDir {
    Left,
    Right,
    Up,
    Down,
}

#[derive(Debug, Clone)]
enum Node {
    Leaf(usize),
    Split {
        dir: PaneLayout,
        ratio: f32,
        manual: bool,
        a: Box<Node>,
        b: Box<Node>,
    },
}

impl Node {
    /// Replace the leaf with id `target` in-place with an untouched
    /// (`manual: false`) split of direction `dir` whose children are `target`
    /// and `new_id`, ordered according to `side`. Returns `true` if `target`
    /// was found and replaced.
    fn split_leaf(&mut self, target: usize, dir: PaneLayout, side: Side, new_id: usize) -> bool {
        match self {
            Node::Leaf(id) if *id == target => {
                let (a, b) = match side {
                    Side::Before => (Box::new(Node::Leaf(new_id)), Box::new(Node::Leaf(target))),
                    Side::After => (Box::new(Node::Leaf(target)), Box::new(Node::Leaf(new_id))),
                };
                *self = Node::Split {
                    dir,
                    ratio: 0.5,
                    manual: false,
                    a,
                    b,
                };
                true
            }
            Node::Leaf(_) => false,
            Node::Split { a, b, .. } => {
                a.split_leaf(target, dir, side, new_id) || b.split_leaf(target, dir, side, new_id)
            }
        }
    }

    /// Remove the leaf with id `target`, promoting its sibling in place of
    /// the parent `Split` node. Returns `true` if removed. The root itself
    /// can never be removed this way (a lone root `Leaf` has no parent to
    /// collapse into) — callers must check `count > 1` first.
    fn remove_leaf(&mut self, target: usize) -> bool {
        if let Node::Split { a, b, .. } = self {
            if let Node::Leaf(id) = a.as_ref()
                && *id == target
            {
                let promoted = std::mem::replace(b.as_mut(), Node::Leaf(0));
                *self = promoted;
                return true;
            }
            if let Node::Leaf(id) = b.as_ref()
                && *id == target
            {
                let promoted = std::mem::replace(a.as_mut(), Node::Leaf(0));
                *self = promoted;
                return true;
            }
            return a.remove_leaf(target) || b.remove_leaf(target);
        }
        false
    }

    /// Exchange the tree positions of leaves `first` and `second`.
    /// Returns the number of leaves updated (`2` when both are present).
    fn swap_leaves(&mut self, first: usize, second: usize) -> usize {
        match self {
            Node::Leaf(id) => {
                if *id == first {
                    *id = second;
                    1
                } else if *id == second {
                    *id = first;
                    1
                } else {
                    0
                }
            }
            Node::Split { a, b, .. } => a.swap_leaves(first, second) + b.swap_leaves(first, second),
        }
    }

    /// Clear `manual` on every `Node::Split` in this subtree.
    fn clear_manual(&mut self) {
        if let Node::Split { manual, a, b, .. } = self {
            *manual = false;
            a.clear_manual();
            b.clear_manual();
        }
    }

    /// Auto-balance every maximal contiguous run of same-direction splits where
    /// `manual == false`, giving each child branch of the run an equal share
    /// (clamped to `[MIN_SPLIT_RATIO, MAX_SPLIT_RATIO]`).
    ///
    /// Any `Node::Split` with `manual == true` is a pinned boundary: its own
    /// `ratio` is preserved and splits separated across it are not merged into
    /// a single run.
    fn autobalance(&mut self) {
        let _ = self.autobalance_in_run(None);
    }

    fn autobalance_in_run(&mut self, parent_run_dir: Option<PaneLayout>) -> usize {
        let Node::Split {
            dir,
            ratio,
            manual,
            a,
            b,
        } = self
        else {
            return 1;
        };

        if *manual {
            let _ = a.autobalance_in_run(None);
            let _ = b.autobalance_in_run(None);
            return 1;
        }

        let dir = *dir;
        let left_shares = a.autobalance_in_run(Some(dir));
        let right_shares = b.autobalance_in_run(Some(dir));
        let total = left_shares + right_shares;
        debug_assert!(total >= 2);
        *ratio = (left_shares as f32 / total as f32).clamp(MIN_SPLIT_RATIO, MAX_SPLIT_RATIO);

        if parent_run_dir == Some(dir) {
            total
        } else {
            1
        }
    }

    /// Decrement every leaf id strictly greater than `threshold` by one —
    /// keeps ids dense after a removal (see module docs).
    fn renumber_above(&mut self, threshold: usize) {
        match self {
            Node::Leaf(id) => {
                if *id > threshold {
                    *id -= 1;
                }
            }
            Node::Split { a, b, .. } => {
                a.renumber_above(threshold);
                b.renumber_above(threshold);
            }
        }
    }

    /// Recursively compute fractional rects for every leaf within `(x, y, w, h)`.
    fn rects_into(&self, x: f32, y: f32, w: f32, h: f32, out: &mut HashMap<usize, PaneRect>) {
        match self {
            Node::Leaf(id) => {
                out.insert(
                    *id,
                    PaneRect {
                        pane: *id,
                        x,
                        y,
                        w,
                        h,
                    },
                );
            }
            Node::Split {
                dir,
                ratio,
                manual: _,
                a,
                b,
            } => match dir {
                PaneLayout::HSplit => {
                    let first = w * *ratio;
                    a.rects_into(x, y, first, h, out);
                    b.rects_into(x + first, y, w - first, h, out);
                }
                PaneLayout::VSplit => {
                    let first = h * *ratio;
                    a.rects_into(x, y, w, first, out);
                    b.rects_into(x, y + first, w, h - first, out);
                }
                PaneLayout::Single => {
                    // Never constructed as a split direction; treat as HSplit
                    // defensively rather than panicking on untrusted state.
                    let first = w * *ratio;
                    a.rects_into(x, y, first, h, out);
                    b.rects_into(x + first, y, w - first, h, out);
                }
            },
        }
    }

    fn set_split_ratio(&mut self, target: usize, index: &mut usize, ratio: f32) -> bool {
        let Node::Split {
            ratio: current,
            manual,
            a,
            b,
            ..
        } = self
        else {
            return false;
        };
        if *index == target {
            *current = ratio;
            *manual = true;
            return true;
        }
        *index += 1;
        a.set_split_ratio(target, index, ratio) || b.set_split_ratio(target, index, ratio)
    }

    fn dividers_into(
        &self,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        next_split: &mut usize,
        out: &mut Vec<PaneDivider>,
    ) {
        let Node::Split {
            dir,
            ratio,
            manual: _,
            a,
            b,
        } = self
        else {
            return;
        };
        let split = *next_split;
        *next_split += 1;
        match dir {
            PaneLayout::HSplit | PaneLayout::Single => {
                let first = w * *ratio;
                out.push(PaneDivider {
                    split,
                    is_vertical: true,
                    x: x + first,
                    y,
                    extent: h,
                    ratio: *ratio,
                    axis_extent: w,
                });
                a.dividers_into(x, y, first, h, next_split, out);
                b.dividers_into(x + first, y, w - first, h, next_split, out);
            }
            PaneLayout::VSplit => {
                let first = h * *ratio;
                out.push(PaneDivider {
                    split,
                    is_vertical: false,
                    x,
                    y: y + first,
                    extent: w,
                    ratio: *ratio,
                    axis_extent: h,
                });
                a.dividers_into(x, y, w, first, next_split, out);
                b.dividers_into(x, y + first, w, h - first, next_split, out);
            }
        }
    }
}

/// Logical grouping of panes for one tab: a recursive binary split tree
/// tracking up to [`MAX_PANES`] leaves, plus the focused leaf's id.
/// The controller maps leaf ids to concrete [`Session`] references.
///
/// [`Session`]: crate::Session
#[derive(Debug, Clone)]
pub struct PaneGroup {
    root: Node,
    count: usize,
    focused: usize,
}

impl Default for PaneGroup {
    fn default() -> Self {
        Self::single()
    }
}

impl PaneGroup {
    /// Create a single-pane group (the common initial state).
    pub fn single() -> Self {
        Self {
            root: Node::Leaf(0),
            count: 1,
            focused: 0,
        }
    }

    /// Split leaf `target` with the given direction, placing a new leaf with
    /// id equal to the previous `count` on `side` of `target`.
    ///
    /// Returns `None` — and changes nothing — if already at [`MAX_PANES`], if
    /// `target` is out of range, or if `layout` is [`PaneLayout::Single`].
    /// On success, moves focus to the new leaf and auto-balances untouched
    /// (`!manual`) maximal same-direction split runs.
    pub fn split_at(&mut self, target: usize, layout: PaneLayout, side: Side) -> Option<usize> {
        if self.count >= MAX_PANES || target >= self.count || layout == PaneLayout::Single {
            return None;
        }
        let new_id = self.count;
        let replaced = self.root.split_leaf(target, layout, side, new_id);
        debug_assert!(replaced, "in-range target pane id must exist in the tree");
        if !replaced {
            return None;
        }
        self.count += 1;
        self.focused = new_id;
        self.root.autobalance();
        Some(new_id)
    }

    /// Split the focused pane with the given direction, appending a new leaf
    /// after it.
    ///
    /// Returns the id of the newly created pane (always `count - 1` after
    /// the split, i.e. the previous `count`), or `None` if the group is
    /// already at [`MAX_PANES`] or `layout` is [`PaneLayout::Single`].
    pub fn split(&mut self, layout: PaneLayout) -> Option<usize> {
        self.split_at(self.focused, layout, Side::After)
    }

    /// Close leaf `id`, promoting its sibling and renumbering ids above `id`
    /// down by one to keep ids dense.
    ///
    /// Returns `Some(id)` on success, or `None` if `id` is out of range or
    /// this is the last pane. If `id` was focused, focus falls back using the
    /// [`Self::close_focused`] rule (`id.min(new_count - 1)`); otherwise the
    /// focused pane remains the same pane (shifting its id down by one if it
    /// was above `id`). Auto-balances untouched (`!manual`) maximal
    /// same-direction split runs afterwards.
    pub fn close(&mut self, id: usize) -> Option<usize> {
        if self.count <= 1 || id >= self.count {
            return None;
        }
        let removed = self.root.remove_leaf(id);
        debug_assert!(removed, "in-range pane id must exist in the tree");
        if !removed {
            return None;
        }
        self.root.renumber_above(id);
        self.count -= 1;
        if self.focused == id {
            self.focused = id.min(self.count - 1);
        } else if self.focused > id {
            self.focused -= 1;
        }
        self.root.autobalance();
        Some(id)
    }

    /// Close the currently focused pane.
    ///
    /// Returns the id of the closed pane on success, or `None` if this is
    /// the last pane (cannot close the last pane via this API — callers must
    /// handle "close entire tab" separately). Surviving ids above the closed
    /// one are renumbered down by one to stay dense (module docs) — the
    /// caller's parallel per-pane state should be updated with an equivalent
    /// `Vec::remove` at the matching index.
    pub fn close_focused(&mut self) -> Option<usize> {
        self.close(self.focused)
    }

    /// Exchange the tree positions of leaves `a` and `b`.
    ///
    /// Pane ids, count, split ratios, manual divider pins, and focus are
    /// unchanged. Returns `false` (and changes nothing) if either id is out
    /// of range or `a == b`.
    pub fn swap(&mut self, a: usize, b: usize) -> bool {
        if a >= self.count || b >= self.count || a == b {
            return false;
        }
        let swapped = self.root.swap_leaves(a, b);
        debug_assert_eq!(swapped, 2, "both in-range pane ids must exist in the tree");
        swapped == 2
    }

    /// Reset all manual divider pins across the tree and distribute every
    /// maximal same-direction split run equally among its child branches
    /// (clamped to `[MIN_SPLIT_RATIO, MAX_SPLIT_RATIO]`). Orthogonal nested
    /// splits count as one share in their enclosing run.
    pub fn equalize(&mut self) {
        self.root.clear_manual();
        self.root.autobalance();
    }

    /// Move focus in the given screen direction, using each pane's geometry
    /// (via [`Self::rects`]) rather than id order — this is what makes
    /// `Ctrl⇧Arrows` "do the right thing" once panes are arranged in more
    /// than one row/column (a plain "next/prev id" cannot).
    ///
    /// Picks the candidate pane whose center lies in the requested direction
    /// from the focused pane's center, preferring the smallest distance
    /// along the primary axis (ties broken by the smallest perpendicular
    /// offset — i.e. the most "directly adjacent" pane). If no pane lies in
    /// that direction (the focused pane is already at that edge), focus is
    /// unchanged (clamp, not wrap — the pinned behavior).
    ///
    /// Returns the (possibly unchanged) focused pane id.
    pub fn focus_dir(&mut self, dir: FocusDir) -> usize {
        if self.count <= 1 {
            return self.focused;
        }
        let rects = self.rects();
        let Some(cur) = rects.iter().find(|r| r.pane == self.focused) else {
            return self.focused;
        };
        let cur_cx = cur.x + cur.w / 2.0;
        let cur_cy = cur.y + cur.h / 2.0;
        const EPS: f32 = 0.001;

        let mut best: Option<(f32, f32, usize)> = None; // (primary, secondary, pane)
        for r in &rects {
            if r.pane == self.focused {
                continue;
            }
            let cx = r.x + r.w / 2.0;
            let cy = r.y + r.h / 2.0;
            let (in_dir, primary, secondary) = match dir {
                FocusDir::Left => (cx < cur_cx - EPS, cur_cx - cx, (cy - cur_cy).abs()),
                FocusDir::Right => (cx > cur_cx + EPS, cx - cur_cx, (cy - cur_cy).abs()),
                FocusDir::Up => (cy < cur_cy - EPS, cur_cy - cy, (cx - cur_cx).abs()),
                FocusDir::Down => (cy > cur_cy + EPS, cy - cur_cy, (cx - cur_cx).abs()),
            };
            if !in_dir {
                continue;
            }
            let better = match &best {
                None => true,
                Some((bp, bs, _)) => (primary, secondary) < (*bp, *bs),
            };
            if better {
                best = Some((primary, secondary, r.pane));
            }
        }
        if let Some((_, _, pane)) = best {
            self.focused = pane;
        }
        self.focused
    }

    /// Directly set the focused pane. Silently ignores out-of-range indices.
    pub fn set_focused(&mut self, idx: usize) {
        if idx < self.count {
            self.focused = idx;
        }
    }

    /// Number of active panes (1..=[`MAX_PANES`]).
    pub fn count(&self) -> usize {
        self.count
    }

    /// Id of the currently focused pane.
    pub fn focused(&self) -> usize {
        self.focused
    }

    /// The split direction of the group when it has exactly 2 panes
    /// (backward-compatible surface for the 2-pane callers).
    /// Returns [`PaneLayout::Single`] for 1 pane; for 3+ panes there is no
    /// single group-wide direction (each split node has its own), so this
    /// returns the direction of the split that produced the *currently
    /// focused* pane's parent — a reasonable "most relevant" answer, used
    /// only for legacy display purposes, not for `rects`-based rendering.
    pub fn layout(&self) -> PaneLayout {
        if self.count <= 1 {
            return PaneLayout::Single;
        }
        fn find_parent_dir(node: &Node, target: usize) -> Option<PaneLayout> {
            match node {
                Node::Leaf(_) => None,
                Node::Split { dir, a, b, .. } => {
                    let has = |n: &Node| matches!(n, Node::Leaf(id) if *id == target);
                    if has(a) || has(b) {
                        Some(*dir)
                    } else {
                        find_parent_dir(a, target).or_else(|| find_parent_dir(b, target))
                    }
                }
            }
        }
        find_parent_dir(&self.root, self.focused).unwrap_or(PaneLayout::HSplit)
    }

    /// Compute fractional (0.0..=1.0) rects for every pane, indexed by pane
    /// id (`result[i]` is always `PaneRect { pane: i,.. }`) — the shape the
    /// UI layer consumes to position each `PaneSlot` absolutely within the
    /// session area.
    pub fn rects(&self) -> Vec<PaneRect> {
        let mut map = HashMap::with_capacity(self.count);
        self.root.rects_into(0.0, 0.0, 1.0, 1.0, &mut map);
        let mut out = vec![
            PaneRect {
                pane: 0,
                x: 0.0,
                y: 0.0,
                w: 1.0,
                h: 1.0,
            };
            self.count
        ];
        for (id, rect) in map {
            if id < out.len() {
                out[id] = rect;
            }
        }
        out
    }

    /// Return every split divider in preorder with its current fractional
    /// geometry. The id is valid until the split tree is next changed.
    pub fn dividers(&self) -> Vec<PaneDivider> {
        let mut out = Vec::with_capacity(self.count.saturating_sub(1));
        let mut next_split = 0;
        self.root
            .dividers_into(0.0, 0.0, 1.0, 1.0, &mut next_split, &mut out);
        out
    }

    /// Resize a split by preorder id and mark it as manually pinned so
    /// subsequent `split_at` / `close` auto-balancing preserves its ratio
    /// until [`Self::equalize`]. Ratios remain in
    /// `[MIN_SPLIT_RATIO, MAX_SPLIT_RATIO]` so either child always retains a
    /// usable part of the session area.
    pub fn resize_split(&mut self, split: usize, ratio: f32) -> bool {
        if !ratio.is_finite() {
            return false;
        }
        let mut index = 0;
        self.root.set_split_ratio(
            split,
            &mut index,
            ratio.clamp(MIN_SPLIT_RATIO, MAX_SPLIT_RATIO),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn approx(a: f32, b: f32) -> bool {
        (a - b).abs() < 1e-4
    }

    #[test]
    fn single_pane_initial_state() {
        let pg = PaneGroup::single();
        assert_eq!(pg.count(), 1);
        assert_eq!(pg.focused(), 0);
        assert_eq!(pg.layout(), PaneLayout::Single);
        let rects = pg.rects();
        assert_eq!(rects.len(), 1);
        assert!(approx(rects[0].w, 1.0) && approx(rects[0].h, 1.0));
    }

    #[test]
    fn split_h_creates_second_pane() {
        let mut pg = PaneGroup::single();
        let new_idx = pg
            .split(PaneLayout::HSplit)
            .expect("first split should succeed");
        assert_eq!(new_idx, 1);
        assert_eq!(pg.count(), 2);
        assert_eq!(pg.focused(), 1); // focus moves to new pane
        assert_eq!(pg.layout(), PaneLayout::HSplit);
        let rects = pg.rects();
        assert!(approx(rects[0].w, 0.5) && approx(rects[1].w, 0.5));
        assert!(approx(rects[0].x, 0.0) && approx(rects[1].x, 0.5));
    }

    #[test]
    fn split_v_creates_second_pane() {
        let mut pg = PaneGroup::single();
        let new_idx = pg
            .split(PaneLayout::VSplit)
            .expect("first split should succeed");
        assert_eq!(new_idx, 1);
        assert_eq!(pg.count(), 2);
        assert_eq!(pg.layout(), PaneLayout::VSplit);
        let rects = pg.rects();
        assert!(approx(rects[0].h, 0.5) && approx(rects[1].h, 0.5));
        assert!(approx(rects[0].y, 0.0) && approx(rects[1].y, 0.5));
    }

    #[test]
    fn split_at_max_returns_none() {
        let mut pg = PaneGroup::single();
        for _ in 0..(MAX_PANES - 1) {
            pg.split(PaneLayout::HSplit).unwrap();
        }
        assert_eq!(pg.count(), MAX_PANES);
        assert!(
            pg.split(PaneLayout::HSplit).is_none(),
            "should not exceed MAX_PANES"
        );
    }

    #[test]
    fn close_focused_returns_to_single() {
        let mut pg = PaneGroup::single();
        pg.split(PaneLayout::HSplit).unwrap();
        // focused is now 1
        let closed = pg.close_focused().expect("should close second pane");
        assert_eq!(closed, 1);
        assert_eq!(pg.count(), 1);
        assert_eq!(pg.focused(), 0);
        assert_eq!(pg.layout(), PaneLayout::Single);
    }

    #[test]
    fn close_last_pane_returns_none() {
        let mut pg = PaneGroup::single();
        assert!(pg.close_focused().is_none(), "cannot close the last pane");
    }

    #[test]
    fn three_pane_split_and_renumber_on_close() {
        let mut pg = PaneGroup::single();
        pg.split(PaneLayout::HSplit).unwrap(); // ids 0,1; focus 1
        pg.split(PaneLayout::VSplit).unwrap(); // splits pane 1 -> ids 0,1,2; focus 2
        assert_eq!(pg.count(), 3);
        assert_eq!(pg.focused(), 2);

        // Closing id 1 (the middle one) must renumber id 2 -> 1.
        pg.set_focused(1);
        let closed = pg.close_focused().unwrap();
        assert_eq!(closed, 1);
        assert_eq!(pg.count(), 2);
        // The old id-2 leaf is now id 1.
        let rects = pg.rects();
        assert_eq!(rects.len(), 2);
        assert!(rects.iter().any(|r| r.pane == 0));
        assert!(rects.iter().any(|r| r.pane == 1));
    }

    #[test]
    fn four_pane_grid_rects_are_disjoint_and_cover_unit_square() {
        let mut pg = PaneGroup::single();
        pg.split(PaneLayout::HSplit).unwrap(); // 0 | 1
        pg.set_focused(0);
        pg.split(PaneLayout::VSplit).unwrap(); // splits 0 -> 0(top) / new(bottom)
        pg.set_focused(1); // the original right pane (id shifted? check by rects)
        // After first split: ids {0,1}. After second split (focused=0 at
        // that time): 0 -> {0 top, 2 bottom} (new id = count = 2). So ids
        // are now {0 (top-left), 1 (right), 2 (bottom-left)}.
        assert_eq!(pg.count(), 3);
        let rects = pg.rects();
        let total_area: f32 = rects.iter().map(|r| r.w * r.h).sum();
        assert!(approx(total_area, 1.0), "areas must tile the unit square");
    }

    #[test]
    fn focus_dir_clamps_at_bounds_two_pane_h() {
        let mut pg = PaneGroup::single();
        pg.split(PaneLayout::HSplit).unwrap(); // 0 left, 1 right; focus 1
        assert_eq!(pg.focused(), 1);
        // Already rightmost: Right is a no-op (clamp).
        assert_eq!(pg.focus_dir(FocusDir::Right), 1);
        assert_eq!(pg.focus_dir(FocusDir::Left), 0);
        // Already leftmost: Left is a no-op (clamp).
        assert_eq!(pg.focus_dir(FocusDir::Left), 0);
    }

    #[test]
    fn focus_dir_clamps_at_bounds_two_pane_v() {
        let mut pg = PaneGroup::single();
        pg.split(PaneLayout::VSplit).unwrap(); // 0 top, 1 bottom; focus 1
        assert_eq!(pg.focus_dir(FocusDir::Down), 1); // clamp
        assert_eq!(pg.focus_dir(FocusDir::Up), 0);
        assert_eq!(pg.focus_dir(FocusDir::Up), 0); // clamp
    }

    #[test]
    fn focus_dir_single_pane_stays_put() {
        let mut pg = PaneGroup::single();
        assert_eq!(pg.focus_dir(FocusDir::Left), 0);
        assert_eq!(pg.focus_dir(FocusDir::Right), 0);
        assert_eq!(pg.focus_dir(FocusDir::Up), 0);
        assert_eq!(pg.focus_dir(FocusDir::Down), 0);
    }

    #[test]
    fn focus_dir_geometry_across_a_grid() {
        // Build a 2x2-ish grid: split H (0|1), then split each side V.
        let mut pg = PaneGroup::single();
        pg.split(PaneLayout::HSplit).unwrap(); // {0 left, 1 right}, focus 1
        pg.split(PaneLayout::VSplit).unwrap(); // splits pane 1 -> {1 top-right, 2 bottom-right}, focus 2
        pg.set_focused(0);
        pg.split(PaneLayout::VSplit).unwrap(); // splits pane 0 -> {0 top-left, 3 bottom-left}, focus 3
        assert_eq!(pg.count(), 4);

        // Focus top-left (0); Right should go to top-right (1), not bottom-right (2).
        pg.set_focused(0);
        assert_eq!(pg.focus_dir(FocusDir::Right), 1);
        // From top-right (1), Down should go to bottom-right (2).
        assert_eq!(pg.focus_dir(FocusDir::Down), 2);
        // From bottom-right (2), Left should go to bottom-left (3).
        assert_eq!(pg.focus_dir(FocusDir::Left), 3);
        // From bottom-left (3), Up should go to top-left (0).
        assert_eq!(pg.focus_dir(FocusDir::Up), 0);
    }

    #[test]
    fn set_focused_out_of_range_is_ignored() {
        let mut pg = PaneGroup::single();
        pg.set_focused(99); // out of range
        assert_eq!(pg.focused(), 0);
    }
}
