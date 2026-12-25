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

/// Minimum logical width of a post-split pane's content area (roughly 20 cells).
pub const MIN_PANE_CONTENT_WIDTH: f32 = 160.0;

/// Minimum logical height of a post-split pane's content area (roughly 5 rows),
/// excluding the split-pane chrome header and card gutter.
pub const MIN_PANE_CONTENT_HEIGHT: f32 = 96.0;

/// Logical pixel tolerance for boundary comparisons (absorbs `f32` rounding on
/// exact autobalanced shares such as `1/3` or `1/6`).
const EXTENT_EPS: f32 = 1e-2;

/// Logical pixel extents and chrome insets used to enforce minimum split-pane
/// dimensions inside a split container rectangle (`pane-area`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PaneExtentLimits {
    /// Width of the split container (`pane-area`) in logical pixels.
    pub area_width: f32,
    /// Height of the split container (`pane-area`) in logical pixels.
    pub area_height: f32,
    /// Per-pane chrome header height subtracted from each split cell's height.
    pub chrome_height: f32,
    /// Comfortable Cards outer/inter-pane gutter subtracted from each split cell.
    pub gutter: f32,
    /// Minimum content width per leaf in logical pixels.
    pub min_content_width: f32,
    /// Minimum content height per leaf in logical pixels.
    pub min_content_height: f32,
}

impl PaneExtentLimits {
    /// Construct limits with the standard [`MIN_PANE_CONTENT_WIDTH`] ×
    /// [`MIN_PANE_CONTENT_HEIGHT`] floor.
    pub const fn new(area_width: f32, area_height: f32, chrome_height: f32, gutter: f32) -> Self {
        Self {
            area_width,
            area_height,
            chrome_height,
            gutter,
            min_content_width: MIN_PANE_CONTENT_WIDTH,
            min_content_height: MIN_PANE_CONTENT_HEIGHT,
        }
    }

    /// Whether the container dimensions are known and finite for floor checks.
    /// Non-positive or non-finite area sizes bypass floor enforcement so
    /// unlaid-out initialization paths are not blocked.
    #[inline]
    pub fn has_valid_area(self) -> bool {
        self.area_width.is_finite()
            && self.area_height.is_finite()
            && self.area_width > 0.0
            && self.area_height > 0.0
    }

    /// Compute the `(content_width, content_height)` of a split leaf rect
    /// inside this container, matching `pane-cards-area` -> `PaneSlot::pane-content`.
    pub fn leaf_content_dims(self, rect: PaneRect) -> (f32, f32) {
        let gutter = self.gutter.max(0.0);
        let chrome = self.chrome_height.max(0.0);
        let cards_w = (self.area_width - gutter).max(0.0);
        let cards_h = (self.area_height - gutter).max(0.0);
        (
            rect.w * cards_w - gutter,
            rect.h * cards_h - gutter - chrome,
        )
    }

    /// Minimum cell `(cell_w, cell_h)` inside `pane-cards-area` required for
    /// a single split leaf to meet the content floor.
    fn min_cell_dims(self) -> (f32, f32) {
        let gutter = self.gutter.max(0.0);
        let chrome = self.chrome_height.max(0.0);
        (
            self.min_content_width.max(0.0) + gutter,
            self.min_content_height.max(0.0) + gutter + chrome,
        )
    }
}

/// Outcome of checking whether a split is permitted by pane count and extent limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SplitCheck {
    Allowed,
    AtLimit,
    TooSmall,
    InvalidTarget,
}

/// Bounded step budget for iterative tree-to-shape and shape-to-tree traversals.
/// Any valid full binary tree with `n <= MAX_PANES` leaves has `2n - 1` nodes
/// and requires `3n - 2` post-order work frames (`16` for `MAX_PANES = 6`).
const MAX_SHAPE_STEPS: usize = MAX_PANES * 4;

/// Tolerance used when inferring whether a restored split matches its natural
/// auto-balanced share (`w_first / (w_first + w_second)`) or was manually
/// resized.
const AUTOBALANCE_RATIO_EPS: f32 = 1e-4;

/// Structural mirror of one node in a [`PaneGroup`] split tree.
///
/// Carries split directions, ratios, and dense leaf ids without exposing tree
/// internals or taking a `serde` dependency. Higher layers (`cm-ui`) translate
/// between this shape and `cm-core`'s persisted layout snapshots.
#[derive(Debug, Clone, PartialEq)]
pub enum PaneShapeNode {
    Leaf(usize),
    Split {
        dir: PaneLayout,
        ratio: f32,
        first: Box<PaneShapeNode>,
        second: Box<PaneShapeNode>,
    },
}

/// Complete structural shape of a [`PaneGroup`]: split tree plus focused pane
/// id.
#[derive(Debug, Clone, PartialEq)]
pub struct PaneGroupShape {
    pub root: PaneShapeNode,
    pub focused: usize,
}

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

    /// Minimum `(cell_w, cell_h)` this subtree requires so every leaf meets
    /// `(min_cell_w, min_cell_h)` under its current fixed internal split ratios.
    fn min_subtree_extent(&self, min_cell_w: f32, min_cell_h: f32) -> (f32, f32) {
        match self {
            Node::Leaf(_) => (min_cell_w, min_cell_h),
            Node::Split {
                dir, ratio, a, b, ..
            } => {
                let (aw, ah) = a.min_subtree_extent(min_cell_w, min_cell_h);
                let (bw, bh) = b.min_subtree_extent(min_cell_w, min_cell_h);
                let r = ratio.clamp(MIN_SPLIT_RATIO, MAX_SPLIT_RATIO);
                let inv = 1.0 - r;
                match dir {
                    PaneLayout::HSplit | PaneLayout::Single => ((aw / r).max(bw / inv), ah.max(bh)),
                    PaneLayout::VSplit => (aw.max(bw), (ah / r).max(bh / inv)),
                }
            }
        }
    }

    fn divider_ratio_bounds(
        &self,
        target: usize,
        index: &mut usize,
        cell_w: f32,
        cell_h: f32,
        min_cell_w: f32,
        min_cell_h: f32,
    ) -> Option<(f32, f32)> {
        let Node::Split {
            dir, ratio, a, b, ..
        } = self
        else {
            return None;
        };
        let split = *index;
        *index += 1;
        if split == target {
            let (min_aw, min_ah) = a.min_subtree_extent(min_cell_w, min_cell_h);
            let (min_bw, min_bh) = b.min_subtree_extent(min_cell_w, min_cell_h);
            let (parent_px, min_a_px, min_b_px) = match dir {
                PaneLayout::HSplit | PaneLayout::Single => (cell_w, min_aw, min_bw),
                PaneLayout::VSplit => (cell_h, min_ah, min_bh),
            };
            if parent_px <= 0.0 || !parent_px.is_finite() {
                // `limits.has_valid_area()` was already checked by the caller,
                // so a non-positive cell extent means `0 < area <= gutter`
                // (over-constrained): lock at the current clamped ratio.
                let pinned = ratio.clamp(MIN_SPLIT_RATIO, MAX_SPLIT_RATIO);
                return Some((pinned, pinned));
            }
            let min_r = (min_a_px / parent_px).clamp(MIN_SPLIT_RATIO, MAX_SPLIT_RATIO);
            let max_r = (1.0 - min_b_px / parent_px).clamp(MIN_SPLIT_RATIO, MAX_SPLIT_RATIO);
            return if min_r <= max_r {
                Some((min_r, max_r))
            } else {
                // Over-constrained container: lock at the current clamped ratio
                // so dragging cannot worsen either side.
                let pinned = ratio.clamp(MIN_SPLIT_RATIO, MAX_SPLIT_RATIO);
                Some((pinned, pinned))
            };
        }
        let r = ratio.clamp(MIN_SPLIT_RATIO, MAX_SPLIT_RATIO);
        let (aw, ah, bw, bh) = match dir {
            PaneLayout::HSplit | PaneLayout::Single => {
                let first = cell_w * r;
                (first, cell_h, cell_w - first, cell_h)
            }
            PaneLayout::VSplit => {
                let first = cell_h * r;
                (cell_w, first, cell_w, cell_h - first)
            }
        };
        a.divider_ratio_bounds(target, index, aw, ah, min_cell_w, min_cell_h)
            .or_else(|| b.divider_ratio_bounds(target, index, bw, bh, min_cell_w, min_cell_h))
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

    /// Bounded iterative conversion into the public [`PaneShapeNode`] mirror.
    fn to_shape(&self) -> PaneShapeNode {
        enum Frame<'a> {
            Visit(&'a Node),
            BuildSplit { dir: PaneLayout, ratio: f32 },
        }

        let mut work = Vec::with_capacity(MAX_PANES * 2);
        let mut built = Vec::with_capacity(MAX_PANES);
        work.push(Frame::Visit(self));

        for _ in 0..MAX_SHAPE_STEPS {
            let Some(frame) = work.pop() else {
                break;
            };
            match frame {
                Frame::Visit(Node::Leaf(id)) => {
                    built.push(PaneShapeNode::Leaf(*id));
                }
                Frame::Visit(Node::Split {
                    dir, ratio, a, b, ..
                }) => {
                    work.push(Frame::BuildSplit {
                        dir: *dir,
                        ratio: *ratio,
                    });
                    work.push(Frame::Visit(b.as_ref()));
                    work.push(Frame::Visit(a.as_ref()));
                }
                Frame::BuildSplit { dir, ratio } => {
                    if let (Some(second), Some(first)) = (built.pop(), built.pop()) {
                        built.push(PaneShapeNode::Split {
                            dir,
                            ratio,
                            first: Box::new(first),
                            second: Box::new(second),
                        });
                    }
                }
            }
        }

        debug_assert!(work.is_empty() && built.len() == 1);
        built.pop().unwrap_or(PaneShapeNode::Leaf(0))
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

    /// Check whether splitting leaf `target` along `layout` (`side`) fits
    /// within [`MAX_PANES`] and keeps every affected leaf (the target, the new
    /// child, and any sibling shrunk by C2 same-axis autobalance) at or above
    /// `limits`'s minimum content floor.
    #[must_use]
    pub fn check_split_at(
        &self,
        target: usize,
        layout: PaneLayout,
        side: Side,
        limits: PaneExtentLimits,
    ) -> SplitCheck {
        if self.count >= MAX_PANES {
            return SplitCheck::AtLimit;
        }
        if target >= self.count || layout == PaneLayout::Single {
            return SplitCheck::InvalidTarget;
        }
        if !limits.has_valid_area() {
            return SplitCheck::Allowed;
        }
        let before = self.rects();
        let mut probe = self.clone();
        let Some(new_id) = probe.split_at(target, layout, side) else {
            return SplitCheck::InvalidTarget;
        };
        let after = probe.rects();
        for rect in after {
            let affected = rect.pane == new_id
                || rect.pane == target
                || before.get(rect.pane).is_some_and(|prev| {
                    rect.w < prev.w - AUTOBALANCE_RATIO_EPS
                        || rect.h < prev.h - AUTOBALANCE_RATIO_EPS
                });
            if !affected {
                continue;
            }
            let (content_w, content_h) = limits.leaf_content_dims(rect);
            if content_w + EXTENT_EPS < limits.min_content_width
                || content_h + EXTENT_EPS < limits.min_content_height
            {
                return SplitCheck::TooSmall;
            }
        }
        SplitCheck::Allowed
    }

    /// Convenience predicate for [`Self::check_split_at`].
    #[must_use]
    pub fn can_split_at_within(
        &self,
        target: usize,
        layout: PaneLayout,
        side: Side,
        limits: PaneExtentLimits,
    ) -> bool {
        matches!(
            self.check_split_at(target, layout, side, limits),
            SplitCheck::Allowed
        )
    }

    /// Compute valid `[min_ratio, max_ratio]` bounds for preorder split divider
    /// `split` so every leaf in both child subtrees remains at or above
    /// `limits`'s content floor under current nested ratios.
    ///
    /// Returns `None` if `split` is out of range for the current tree.
    #[must_use]
    pub fn divider_ratio_bounds(
        &self,
        split: usize,
        limits: PaneExtentLimits,
    ) -> Option<(f32, f32)> {
        if self.count <= 1 {
            return None;
        }
        if !limits.has_valid_area() {
            return (split < self.count - 1).then_some((MIN_SPLIT_RATIO, MAX_SPLIT_RATIO));
        }
        let gutter = limits.gutter.max(0.0);
        let cards_w = (limits.area_width - gutter).max(0.0);
        let cards_h = (limits.area_height - gutter).max(0.0);
        let (min_cell_w, min_cell_h) = limits.min_cell_dims();
        let mut index = 0;
        self.root
            .divider_ratio_bounds(split, &mut index, cards_w, cards_h, min_cell_w, min_cell_h)
    }

    /// Clamp a requested divider `ratio` against [`Self::divider_ratio_bounds`].
    /// Returns `None` if `ratio` is non-finite or `split` is out of range.
    #[must_use]
    pub fn clamp_divider_ratio(
        &self,
        split: usize,
        ratio: f32,
        limits: PaneExtentLimits,
    ) -> Option<f32> {
        if !ratio.is_finite() {
            return None;
        }
        let (min_r, max_r) = self.divider_ratio_bounds(split, limits)?;
        Some(ratio.clamp(min_r, max_r))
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

    /// Export the exact tree structure, split directions, ratios, dense leaf
    /// ids, and focused pane id as a [`PaneGroupShape`].
    #[must_use]
    pub fn to_shape(&self) -> PaneGroupShape {
        PaneGroupShape {
            root: self.root.to_shape(),
            focused: self.focused,
        }
    }

    /// Defensively reconstruct a [`PaneGroup`] from a [`PaneGroupShape`].
    ///
    /// Returns `None` for any shape a valid [`PaneGroup`] could not have
    /// produced:
    /// - [`PaneLayout::Single`] used as a split direction,
    /// - non-finite ratios or ratios outside `MIN_SPLIT_RATIO..=MAX_SPLIT_RATIO`,
    /// - leaf count `== 0` or `> MAX_PANES`, or node depth `> MAX_PANES`,
    /// - leaf ids not forming a dense permutation of `0..leaf_count`,
    /// - `focused >= leaf_count`.
    ///
    /// Splits whose ratio differs from their natural auto-balanced share
    /// (`left_shares / (left_shares + right_shares)`) beyond epsilon are marked
    /// manually pinned so subsequent splits/closes preserve user-resized
    /// dividers until [`Self::equalize`].
    #[must_use]
    pub fn from_shape(shape: &PaneGroupShape) -> Option<Self> {
        enum Frame<'a> {
            Visit(&'a PaneShapeNode, usize),
            BuildSplit { dir: PaneLayout, ratio: f32 },
        }

        let mut work: Vec<Frame<'_>> = Vec::with_capacity(MAX_PANES * 2);
        let mut built: Vec<(Node, Option<(PaneLayout, usize)>)> = Vec::with_capacity(MAX_PANES);
        let mut seen = [false; MAX_PANES];
        let mut leaf_count: usize = 0;

        work.push(Frame::Visit(&shape.root, 1));

        for _ in 0..MAX_SHAPE_STEPS {
            let Some(frame) = work.pop() else {
                break;
            };
            match frame {
                Frame::Visit(node, depth) => {
                    if depth > MAX_PANES {
                        return None;
                    }
                    match node {
                        PaneShapeNode::Leaf(id) => {
                            let id = *id;
                            if id >= MAX_PANES || seen[id] {
                                return None;
                            }
                            seen[id] = true;
                            leaf_count += 1;
                            if leaf_count > MAX_PANES {
                                return None;
                            }
                            built.push((Node::Leaf(id), None));
                        }
                        PaneShapeNode::Split {
                            dir,
                            ratio,
                            first,
                            second,
                        } => {
                            if !matches!(dir, PaneLayout::HSplit | PaneLayout::VSplit) {
                                return None;
                            }
                            if !ratio.is_finite()
                                || !(MIN_SPLIT_RATIO..=MAX_SPLIT_RATIO).contains(ratio)
                            {
                                return None;
                            }
                            let next_depth = depth + 1;
                            if next_depth > MAX_PANES {
                                return None;
                            }
                            work.push(Frame::BuildSplit {
                                dir: *dir,
                                ratio: *ratio,
                            });
                            work.push(Frame::Visit(second.as_ref(), next_depth));
                            work.push(Frame::Visit(first.as_ref(), next_depth));
                        }
                    }
                }
                Frame::BuildSplit { dir, ratio } => {
                    let (b, right_run) = built.pop()?;
                    let (a, left_run) = built.pop()?;
                    let left_shares = match left_run {
                        Some((d, shares)) if d == dir => shares,
                        _ => 1,
                    };
                    let right_shares = match right_run {
                        Some((d, shares)) if d == dir => shares,
                        _ => 1,
                    };
                    let total = left_shares + right_shares;
                    let expected =
                        (left_shares as f32 / total as f32).clamp(MIN_SPLIT_RATIO, MAX_SPLIT_RATIO);
                    let manual = (ratio - expected).abs() > AUTOBALANCE_RATIO_EPS;
                    let run_info = if manual { None } else { Some((dir, total)) };
                    built.push((
                        Node::Split {
                            dir,
                            ratio,
                            manual,
                            a: Box::new(a),
                            b: Box::new(b),
                        },
                        run_info,
                    ));
                }
            }
        }

        if !work.is_empty() || built.len() != 1 || leaf_count == 0 || leaf_count > MAX_PANES {
            return None;
        }
        if !seen[..leaf_count].iter().all(|&present| present) {
            return None;
        }
        if shape.focused >= leaf_count {
            return None;
        }

        let (root, _) = built.pop()?;
        Some(Self {
            root,
            count: leaf_count,
            focused: shape.focused,
        })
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

    fn collect_leaf_ids(node: &Node, out: &mut Vec<usize>) {
        match node {
            Node::Leaf(id) => out.push(*id),
            Node::Split { a, b, .. } => {
                collect_leaf_ids(a, out);
                collect_leaf_ids(b, out);
            }
        }
    }

    fn assert_rect_approx(r: PaneRect, pane: usize, x: f32, y: f32, w: f32, h: f32) {
        assert_eq!(r.pane, pane, "rect pane id mismatch");
        assert!(
            approx(r.x, x) && approx(r.y, y) && approx(r.w, w) && approx(r.h, h),
            "pane {pane}: expected ({x:.4}, {y:.4}, {w:.4}, {h:.4}), got ({:.4}, {:.4}, {:.4}, {:.4})",
            r.x,
            r.y,
            r.w,
            r.h
        );
    }

    fn assert_group_invariants(pg: &PaneGroup) {
        let count = pg.count();
        assert!(
            (1..=MAX_PANES).contains(&count),
            "count out of bounds: {count}"
        );
        assert!(
            pg.focused() < count,
            "focused {} out of range for count {count}",
            pg.focused()
        );

        // Tree leaf ids must be an exact permutation of 0..count.
        let mut leaf_ids = Vec::new();
        collect_leaf_ids(&pg.root, &mut leaf_ids);
        assert_eq!(leaf_ids.len(), count, "tree leaf count must equal count()");
        leaf_ids.sort_unstable();
        let expected_ids: Vec<usize> = (0..count).collect();
        assert_eq!(leaf_ids, expected_ids, "leaf ids must be dense 0..count");

        // Rects must be indexed by dense id, cover the unit square, and never overlap.
        let rects = pg.rects();
        assert_eq!(rects.len(), count);
        let eps = 1e-4;
        let mut area_sum = 0.0_f32;
        for (idx, r) in rects.iter().enumerate() {
            assert_eq!(r.pane, idx, "rects[{idx}] must carry pane id {idx}");
            assert!(
                r.x.is_finite() && r.y.is_finite() && r.w.is_finite() && r.h.is_finite(),
                "non-finite rect: {r:?}"
            );
            assert!(r.x >= -eps && r.y >= -eps, "rect origin negative: {r:?}");
            assert!(
                r.w > 0.0 && r.h > 0.0,
                "rect must have positive area: {r:?}"
            );
            assert!(
                r.x + r.w <= 1.0 + eps && r.y + r.h <= 1.0 + eps,
                "rect exceeds unit square: {r:?}"
            );
            area_sum += r.w * r.h;
        }
        assert!(
            approx(area_sum, 1.0),
            "rects must tile unit square, got area {area_sum}"
        );

        for i in 0..rects.len() {
            for j in (i + 1)..rects.len() {
                let a = rects[i];
                let b = rects[j];
                let separated_x = a.x + a.w <= b.x + eps || b.x + b.w <= a.x + eps;
                let separated_y = a.y + a.h <= b.y + eps || b.y + b.h <= a.y + eps;
                assert!(
                    separated_x || separated_y,
                    "rects {i} ({a:?}) and {j} ({b:?}) overlap"
                );
            }
        }

        // Dividers must match count - 1, have sequential preorder indices, and clamped ratios.
        let dividers = pg.dividers();
        assert_eq!(dividers.len(), count - 1);
        for (idx, d) in dividers.iter().enumerate() {
            assert_eq!(d.split, idx);
            assert!(
                d.x.is_finite()
                    && d.y.is_finite()
                    && d.extent.is_finite()
                    && d.ratio.is_finite()
                    && d.axis_extent.is_finite(),
                "non-finite divider: {d:?}"
            );
            assert!(
                d.ratio >= MIN_SPLIT_RATIO - eps && d.ratio <= MAX_SPLIT_RATIO + eps,
                "divider ratio {} outside [{MIN_SPLIT_RATIO}, {MAX_SPLIT_RATIO}]",
                d.ratio
            );
        }
    }

    #[test]
    fn split_at_before_vs_after_geometry_for_h_and_v() {
        // HSplit Side::Before -> new leaf (1) on left, target (0) on right.
        let mut pg = PaneGroup::single();
        assert_eq!(pg.split_at(0, PaneLayout::HSplit, Side::Before), Some(1));
        assert_eq!(pg.focused(), 1);
        let rects = pg.rects();
        assert_rect_approx(rects[1], 1, 0.0, 0.0, 0.5, 1.0);
        assert_rect_approx(rects[0], 0, 0.5, 0.0, 0.5, 1.0);
        assert_group_invariants(&pg);

        // HSplit Side::After -> target (0) on left, new leaf (1) on right.
        let mut pg = PaneGroup::single();
        assert_eq!(pg.split_at(0, PaneLayout::HSplit, Side::After), Some(1));
        assert_eq!(pg.focused(), 1);
        let rects = pg.rects();
        assert_rect_approx(rects[0], 0, 0.0, 0.0, 0.5, 1.0);
        assert_rect_approx(rects[1], 1, 0.5, 0.0, 0.5, 1.0);
        assert_group_invariants(&pg);

        // VSplit Side::Before -> new leaf (1) on top, target (0) on bottom.
        let mut pg = PaneGroup::single();
        assert_eq!(pg.split_at(0, PaneLayout::VSplit, Side::Before), Some(1));
        assert_eq!(pg.focused(), 1);
        let rects = pg.rects();
        assert_rect_approx(rects[1], 1, 0.0, 0.0, 1.0, 0.5);
        assert_rect_approx(rects[0], 0, 0.0, 0.5, 1.0, 0.5);
        assert_group_invariants(&pg);

        // VSplit Side::After -> target (0) on top, new leaf (1) on bottom.
        let mut pg = PaneGroup::single();
        assert_eq!(pg.split_at(0, PaneLayout::VSplit, Side::After), Some(1));
        assert_eq!(pg.focused(), 1);
        let rects = pg.rects();
        assert_rect_approx(rects[0], 0, 0.0, 0.0, 1.0, 0.5);
        assert_rect_approx(rects[1], 1, 0.0, 0.5, 1.0, 0.5);
        assert_group_invariants(&pg);
    }

    #[test]
    fn split_at_non_focused_target_moves_focus_to_new_leaf() {
        let mut pg = PaneGroup::single();
        assert_eq!(pg.split_at(0, PaneLayout::HSplit, Side::After), Some(1));
        assert_eq!(pg.focused(), 1);

        // Split non-focused pane 0 vertically with Side::Before.
        assert_eq!(pg.split_at(0, PaneLayout::VSplit, Side::Before), Some(2));
        assert_eq!(pg.count(), 3);
        assert_eq!(pg.focused(), 2);
        let rects = pg.rects();
        assert_rect_approx(rects[2], 2, 0.0, 0.0, 0.5, 0.5);
        assert_rect_approx(rects[0], 0, 0.0, 0.5, 0.5, 0.5);
        assert_rect_approx(rects[1], 1, 0.5, 0.0, 0.5, 1.0);
        assert_group_invariants(&pg);
    }

    #[test]
    fn split_at_rejects_limit_out_of_range_and_single_without_mutating() {
        let mut pg = PaneGroup::single();
        assert_eq!(pg.split_at(0, PaneLayout::Single, Side::After), None);
        assert_eq!(pg.split_at(0, PaneLayout::Single, Side::Before), None);
        assert_eq!(pg.split(PaneLayout::Single), None);
        assert_eq!(pg.split_at(1, PaneLayout::HSplit, Side::After), None);
        assert_eq!(
            pg.split_at(usize::MAX, PaneLayout::VSplit, Side::Before),
            None
        );
        assert_eq!(pg.count(), 1);
        assert_eq!(pg.focused(), 0);

        for i in 1..MAX_PANES {
            assert_eq!(pg.split_at(i - 1, PaneLayout::HSplit, Side::After), Some(i));
        }
        pg.set_focused(2);
        let rects_before = pg.rects();
        let dividers_before = pg.dividers();
        assert_eq!(pg.split_at(0, PaneLayout::VSplit, Side::Before), None);
        assert_eq!(pg.split_at(2, PaneLayout::HSplit, Side::After), None);
        assert_eq!(pg.count(), MAX_PANES);
        assert_eq!(pg.focused(), 2);
        assert_eq!(pg.rects(), rects_before);
        assert_eq!(pg.dividers(), dividers_before);
        assert_group_invariants(&pg);
    }

    #[test]
    fn close_every_position_in_2_3_and_6_pane_trees_keeps_dense_ids() {
        // 2-pane tree
        let mut two = PaneGroup::single();
        two.split_at(0, PaneLayout::HSplit, Side::After).unwrap();

        // 3-pane mixed tree
        let mut three = two.clone();
        three.split_at(1, PaneLayout::VSplit, Side::Before).unwrap();

        // 6-pane mixed tree
        let mut six = three.clone();
        six.split_at(0, PaneLayout::VSplit, Side::After).unwrap();
        six.split_at(3, PaneLayout::HSplit, Side::Before).unwrap();
        six.split_at(2, PaneLayout::HSplit, Side::After).unwrap();
        assert_eq!(six.count(), MAX_PANES);

        for template in [&two, &three, &six] {
            let n = template.count();
            for id in 0..n {
                let mut pg = template.clone();
                assert_eq!(pg.close(id), Some(id));
                assert_eq!(pg.count(), n - 1);
                assert_group_invariants(&pg);
            }
        }
    }

    #[test]
    fn close_focus_rules_for_focused_lower_and_higher_closed_ids() {
        // Build a 2x2 grid with distinct rects per pane:
        // 0: top-left, 1: top-right, 2: bottom-right, 3: bottom-left.
        let mut grid = PaneGroup::single();
        grid.split_at(0, PaneLayout::HSplit, Side::After).unwrap();
        grid.split_at(1, PaneLayout::VSplit, Side::After).unwrap();
        grid.split_at(0, PaneLayout::VSplit, Side::After).unwrap();
        assert_eq!(grid.count(), 4);

        // Closed id < focused id: focused pane stays the same pane (id shifts down).
        let mut pg = grid.clone();
        pg.set_focused(2); // bottom-right
        let orig_focused = pg.rects()[2];
        assert_eq!(pg.close(0), Some(0)); // close top-left
        assert_eq!(pg.focused(), 1);
        assert_rect_approx(
            pg.rects()[1],
            1,
            orig_focused.x,
            orig_focused.y,
            orig_focused.w,
            orig_focused.h,
        );
        assert_group_invariants(&pg);

        // Closed id > focused id: focused pane stays the same pane (id unchanged).
        let mut pg = grid.clone();
        pg.set_focused(1); // top-right
        let orig_focused = pg.rects()[1];
        assert_eq!(pg.close(3), Some(3)); // close bottom-left
        assert_eq!(pg.focused(), 1);
        assert_rect_approx(
            pg.rects()[1],
            1,
            orig_focused.x,
            orig_focused.y,
            orig_focused.w,
            orig_focused.h,
        );
        assert_group_invariants(&pg);

        // Closed id == focused id (middle): follows close_focused rule (id.min(count - 1)).
        let mut pg = grid.clone();
        pg.set_focused(1);
        assert_eq!(pg.close(1), Some(1));
        assert_eq!(pg.focused(), 1);
        assert_group_invariants(&pg);

        // Closed id == focused id (last): clamps to new last id.
        let mut pg = grid.clone();
        pg.set_focused(3);
        assert_eq!(pg.close(3), Some(3));
        assert_eq!(pg.focused(), 2);
        assert_group_invariants(&pg);

        // Closed id == focused id (0): stays 0.
        let mut pg = grid.clone();
        pg.set_focused(0);
        assert_eq!(pg.close(0), Some(0));
        assert_eq!(pg.focused(), 0);
        assert_group_invariants(&pg);
    }

    #[test]
    fn close_rejects_last_pane_and_out_of_range_without_mutating() {
        let mut single = PaneGroup::single();
        assert_eq!(single.close(0), None);
        assert_eq!(single.close(1), None);
        assert_eq!(single.close(usize::MAX), None);
        assert_eq!(single.count(), 1);
        assert_eq!(single.focused(), 0);

        let mut pg = PaneGroup::single();
        pg.split(PaneLayout::HSplit).unwrap();
        pg.set_focused(0);
        let rects = pg.rects();
        let dividers = pg.dividers();
        assert_eq!(pg.close(2), None);
        assert_eq!(pg.close(99), None);
        assert_eq!(pg.count(), 2);
        assert_eq!(pg.focused(), 0);
        assert_eq!(pg.rects(), rects);
        assert_eq!(pg.dividers(), dividers);
    }

    #[test]
    fn swap_exchanges_rects_preserves_state_and_is_involutive() {
        let mut pg = PaneGroup::single();
        pg.split_at(0, PaneLayout::HSplit, Side::After).unwrap();
        pg.split_at(1, PaneLayout::VSplit, Side::After).unwrap();
        pg.split_at(0, PaneLayout::VSplit, Side::After).unwrap();
        assert!(pg.resize_split(0, 0.35)); // pins root divider
        pg.set_focused(2);

        let before_rects = pg.rects();
        let before_dividers = pg.dividers();
        assert!(pg.swap(0, 2));
        assert_eq!(pg.count(), 4);
        assert_eq!(pg.focused(), 2);
        assert_eq!(pg.dividers(), before_dividers);
        assert_group_invariants(&pg);

        let after_rects = pg.rects();
        assert_rect_approx(
            after_rects[0],
            0,
            before_rects[2].x,
            before_rects[2].y,
            before_rects[2].w,
            before_rects[2].h,
        );
        assert_rect_approx(
            after_rects[2],
            2,
            before_rects[0].x,
            before_rects[0].y,
            before_rects[0].w,
            before_rects[0].h,
        );
        assert_eq!(after_rects[1], before_rects[1]);
        assert_eq!(after_rects[3], before_rects[3]);

        // Manual pin on divider 0 must survive swap.
        let mut probe = pg.clone();
        probe.split_at(1, PaneLayout::HSplit, Side::After).unwrap();
        assert!(approx(probe.dividers()[0].ratio, 0.35));

        // Involutive: swapping back restores exact original geometry.
        assert!(pg.swap(2, 0));
        assert_eq!(pg.rects(), before_rects);
        assert_eq!(pg.dividers(), before_dividers);
        assert_eq!(pg.focused(), 2);
    }

    #[test]
    fn swap_invalid_args_return_false_without_mutating() {
        let mut single = PaneGroup::single();
        assert!(!single.swap(0, 0));
        assert!(!single.swap(0, 1));
        assert!(!single.swap(1, 0));

        let mut pg = PaneGroup::single();
        pg.split(PaneLayout::HSplit).unwrap();
        let rects = pg.rects();
        let dividers = pg.dividers();
        assert!(!pg.swap(0, 0));
        assert!(!pg.swap(1, 1));
        assert!(!pg.swap(0, 2));
        assert!(!pg.swap(2, 0));
        assert!(!pg.swap(99, 100));
        assert_eq!(pg.rects(), rects);
        assert_eq!(pg.dividers(), dividers);
    }

    #[test]
    fn autobalance_sequential_same_axis_splits_and_close_h_and_v() {
        for layout in [PaneLayout::HSplit, PaneLayout::VSplit] {
            let mut pg = PaneGroup::single();
            pg.split(layout).unwrap(); // 2 panes -> 1/2
            pg.split(layout).unwrap(); // 3 panes -> 1/3
            let rects3 = pg.rects();
            for r in &rects3 {
                let extent = if layout == PaneLayout::HSplit {
                    r.w
                } else {
                    r.h
                };
                assert!(
                    approx(extent, 1.0 / 3.0),
                    "expected 1/3 for {layout:?}, got {extent}"
                );
            }
            assert_group_invariants(&pg);

            pg.split(layout).unwrap(); // 4 panes -> 1/4
            let rects4 = pg.rects();
            for r in &rects4 {
                let extent = if layout == PaneLayout::HSplit {
                    r.w
                } else {
                    r.h
                };
                assert!(
                    approx(extent, 0.25),
                    "expected 1/4 for {layout:?}, got {extent}"
                );
            }
            assert_group_invariants(&pg);

            // Closing any pane of the 4 returns all 3 survivors to thirds.
            for close_id in 0..4 {
                let mut closed = pg.clone();
                assert_eq!(closed.close(close_id), Some(close_id));
                for r in closed.rects() {
                    let extent = if layout == PaneLayout::HSplit {
                        r.w
                    } else {
                        r.h
                    };
                    assert!(
                        approx(extent, 1.0 / 3.0),
                        "after closing {close_id}, expected 1/3 for {layout:?}, got {extent}"
                    );
                }
                assert_group_invariants(&closed);
            }

            // Fill to MAX_PANES (6) -> 1/6 each, all divider ratios inside clamp.
            pg.split_at(0, layout, Side::Before).unwrap(); // 5 panes
            pg.split_at(2, layout, Side::After).unwrap(); // 6 panes
            assert_eq!(pg.count(), MAX_PANES);
            for r in pg.rects() {
                let extent = if layout == PaneLayout::HSplit {
                    r.w
                } else {
                    r.h
                };
                assert!(
                    approx(extent, 1.0 / MAX_PANES as f32),
                    "expected 1/{MAX_PANES} for {layout:?}, got {extent}"
                );
            }
            assert_group_invariants(&pg);
        }
    }

    #[test]
    fn resize_split_pins_divider_across_split_and_close_until_equalize() {
        let mut pg = PaneGroup::single();
        pg.split(PaneLayout::HSplit).unwrap(); // 0 | 1
        assert!(pg.resize_split(0, 0.30)); // pin root at 0.30

        // Splitting pane 1 keeps root pinned at 0.30; right half splits 50/50 of 0.70.
        pg.split_at(1, PaneLayout::HSplit, Side::After).unwrap(); // 0 | (1 | 2)
        assert!(approx(pg.dividers()[0].ratio, 0.30));
        let rects = pg.rects();
        assert!(approx(rects[0].w, 0.30));
        assert!(approx(rects[1].w, 0.35));
        assert!(approx(rects[2].w, 0.35));

        // Another HSplit on right auto-balances right untouched run to thirds of 0.70; root stays 0.30.
        pg.split_at(2, PaneLayout::HSplit, Side::After).unwrap(); // 0 | (1 | (2 | 3))
        assert!(approx(pg.dividers()[0].ratio, 0.30));
        let rects = pg.rects();
        assert!(approx(rects[0].w, 0.30));
        assert!(approx(rects[1].w, 0.70 / 3.0));
        assert!(approx(rects[2].w, 0.70 / 3.0));
        assert!(approx(rects[3].w, 0.70 / 3.0));

        // Splitting pane 0 creates an untouched run on the left, NOT merged across pinned root.
        pg.split_at(0, PaneLayout::HSplit, Side::After).unwrap(); // (0 | 4) | (1 | (2 | 3))
        assert!(approx(pg.dividers()[0].ratio, 0.30));
        let rects = pg.rects();
        assert!(approx(rects[0].w, 0.15));
        assert!(approx(rects[4].w, 0.15));
        assert!(approx(rects[1].w, 0.70 / 3.0));
        assert!(approx(rects[2].w, 0.70 / 3.0));
        assert!(approx(rects[3].w, 0.70 / 3.0));

        // Closing pane 3 on the right preserves root at 0.30 and re-balances right side to halves.
        assert_eq!(pg.close(3), Some(3));
        assert!(approx(pg.dividers()[0].ratio, 0.30));
        let rects = pg.rects();
        assert!(approx(rects[0].w, 0.15));
        assert!(approx(rects[3].w, 0.15)); // former pane 4
        assert!(approx(rects[1].w, 0.35));
        assert!(approx(rects[2].w, 0.35));

        // equalize() clears manual pins across the whole tree and restores equal quarters.
        pg.equalize();
        for r in pg.rects() {
            assert!(
                approx(r.w, 0.25),
                "expected 0.25 after equalize, got {}",
                r.w
            );
        }

        // Subsequent split_at auto-balances across the previously pinned root (now 1/5 each).
        pg.split_at(0, PaneLayout::HSplit, Side::After).unwrap();
        for r in pg.rects() {
            assert!(
                approx(r.w, 0.20),
                "expected 0.20 after post-equalize split, got {}",
                r.w
            );
        }
        assert_group_invariants(&pg);
    }

    #[test]
    fn resize_split_invalid_inputs_do_not_pin_divider() {
        let mut pg = PaneGroup::single();
        pg.split(PaneLayout::HSplit).unwrap();
        assert!(!pg.resize_split(0, f32::NAN));
        assert!(!pg.resize_split(0, f32::INFINITY));
        assert!(!pg.resize_split(0, f32::NEG_INFINITY));
        assert!(!pg.resize_split(1, 0.30)); // out of range split id

        // Root divider must still be untouched (`manual == false`) so a 3rd HSplit produces thirds.
        pg.split(PaneLayout::HSplit).unwrap();
        for r in pg.rects() {
            assert!(approx(r.w, 1.0 / 3.0));
        }
    }

    #[test]
    fn equalize_mixed_axis_treats_orthogonal_subtree_as_one_share_and_is_idempotent() {
        // 3 columns: pane 0 | (panes 1, 3, 4 stacked vertically) | pane 2
        let mut pg = PaneGroup::single();
        pg.split_at(0, PaneLayout::HSplit, Side::After).unwrap(); // 0 | 1
        pg.split_at(1, PaneLayout::HSplit, Side::After).unwrap(); // 0 | 1 | 2
        pg.split_at(1, PaneLayout::VSplit, Side::After).unwrap(); // 0 | (1 / 3) | 2
        pg.split_at(3, PaneLayout::VSplit, Side::After).unwrap(); // 0 | (1 / 3 / 4) | 2

        // Distort every divider manually.
        for split_idx in 0..pg.dividers().len() {
            let ratio = if split_idx % 2 == 0 { 0.20 } else { 0.80 };
            assert!(pg.resize_split(split_idx, ratio));
        }

        pg.equalize();
        let rects = pg.rects();
        assert_rect_approx(rects[0], 0, 0.0, 0.0, 1.0 / 3.0, 1.0);
        assert_rect_approx(rects[1], 1, 1.0 / 3.0, 0.0, 1.0 / 3.0, 1.0 / 3.0);
        assert_rect_approx(rects[3], 3, 1.0 / 3.0, 1.0 / 3.0, 1.0 / 3.0, 1.0 / 3.0);
        assert_rect_approx(rects[4], 4, 1.0 / 3.0, 2.0 / 3.0, 1.0 / 3.0, 1.0 / 3.0);
        assert_rect_approx(rects[2], 2, 2.0 / 3.0, 0.0, 1.0 / 3.0, 1.0);

        // Idempotent: calling equalize again changes nothing.
        let dividers_once = pg.dividers();
        pg.equalize();
        assert_eq!(pg.rects(), rects);
        assert_eq!(pg.dividers(), dividers_once);

        // Single-pane equalize is a safe no-op.
        let mut single = PaneGroup::single();
        single.equalize();
        assert_group_invariants(&single);
    }

    #[test]
    fn ratio_clamp_constants_enforced_in_resize_and_autobalance() {
        let mut pg = PaneGroup::single();
        pg.split(PaneLayout::HSplit).unwrap();
        assert!(pg.resize_split(0, 0.0));
        assert!(approx(pg.dividers()[0].ratio, MIN_SPLIT_RATIO));
        assert!(pg.resize_split(0, -5.0));
        assert!(approx(pg.dividers()[0].ratio, MIN_SPLIT_RATIO));
        assert!(pg.resize_split(0, 1.0));
        assert!(approx(pg.dividers()[0].ratio, MAX_SPLIT_RATIO));
        assert!(pg.resize_split(0, 5.0));
        assert!(approx(pg.dividers()[0].ratio, MAX_SPLIT_RATIO));

        // Verify autobalance itself clamps ratios when a synthetic run exceeds 1/MIN_SPLIT_RATIO shares.
        let mut right_heavy = Node::Leaf(0);
        for id in 1..8 {
            right_heavy = Node::Split {
                dir: PaneLayout::HSplit,
                ratio: 0.5,
                manual: false,
                a: Box::new(Node::Leaf(id)),
                b: Box::new(right_heavy),
            };
        }
        right_heavy.autobalance();
        if let Node::Split { ratio, .. } = right_heavy {
            // 1 / 8 = 0.125 -> clamped up to MIN_SPLIT_RATIO (0.15).
            assert!(approx(ratio, MIN_SPLIT_RATIO));
        } else {
            panic!("expected root split");
        }

        let mut left_heavy = Node::Leaf(0);
        for id in 1..8 {
            left_heavy = Node::Split {
                dir: PaneLayout::HSplit,
                ratio: 0.5,
                manual: false,
                a: Box::new(left_heavy),
                b: Box::new(Node::Leaf(id)),
            };
        }
        left_heavy.autobalance();
        if let Node::Split { ratio, .. } = left_heavy {
            // 7 / 8 = 0.875 -> clamped down to MAX_SPLIT_RATIO (0.85).
            assert!(approx(ratio, MAX_SPLIT_RATIO));
        } else {
            panic!("expected root split");
        }
    }

    #[test]
    fn wrapper_equivalence_for_two_pane_and_alternating_axis_sequences() {
        // 2-pane split + close_focused
        let mut pg = PaneGroup::single();
        assert_eq!(pg.split(PaneLayout::HSplit), Some(1));
        assert_rect_approx(pg.rects()[0], 0, 0.0, 0.0, 0.5, 1.0);
        assert_rect_approx(pg.rects()[1], 1, 0.5, 0.0, 0.5, 1.0);
        let divs = pg.dividers();
        assert_eq!(divs.len(), 1);
        assert!(divs[0].is_vertical);
        assert!(approx(divs[0].x, 0.5) && approx(divs[0].y, 0.0) && approx(divs[0].extent, 1.0));
        assert!(approx(divs[0].ratio, 0.5) && approx(divs[0].axis_extent, 1.0));
        assert_eq!(pg.close_focused(), Some(1));
        assert_eq!(pg.count(), 1);
        assert_eq!(pg.focused(), 0);
        assert!(pg.dividers().is_empty());

        // Alternating HSplit -> VSplit -> HSplit -> VSplit matches pre-P14.5 0.5 geometry verbatim.
        let mut alt = PaneGroup::single();
        assert_eq!(alt.split(PaneLayout::HSplit), Some(1));
        assert_eq!(alt.split(PaneLayout::VSplit), Some(2));
        assert_eq!(alt.split(PaneLayout::HSplit), Some(3));
        assert_eq!(alt.split(PaneLayout::VSplit), Some(4));
        let rects = alt.rects();
        assert_rect_approx(rects[0], 0, 0.0, 0.0, 0.5, 1.0);
        assert_rect_approx(rects[1], 1, 0.5, 0.0, 0.5, 0.5);
        assert_rect_approx(rects[2], 2, 0.5, 0.5, 0.25, 0.5);
        assert_rect_approx(rects[3], 3, 0.75, 0.5, 0.25, 0.25);
        assert_rect_approx(rects[4], 4, 0.75, 0.75, 0.25, 0.25);

        let divs = alt.dividers();
        assert_eq!(divs.len(), 4);
        assert!(divs[0].is_vertical && approx(divs[0].x, 0.5) && approx(divs[0].ratio, 0.5));
        assert!(!divs[1].is_vertical && approx(divs[1].y, 0.5) && approx(divs[1].ratio, 0.5));
        assert!(divs[2].is_vertical && approx(divs[2].x, 0.75) && approx(divs[2].ratio, 0.5));
        assert!(!divs[3].is_vertical && approx(divs[3].y, 0.75) && approx(divs[3].ratio, 0.5));
    }

    #[test]
    fn deterministic_invariant_sweep_preserves_all_invariants() {
        let mut seed: u64 = 0xC04A_0014_0005_D1CE;
        let mut next_u64 = || -> u64 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };

        let mut pg = PaneGroup::single();
        assert_group_invariants(&pg);

        let mut saw_max = false;
        let mut saw_single_again = false;
        let mut saw_swap = false;
        let mut saw_resize = false;
        let mut saw_equalize = false;

        for _ in 0..1_000 {
            let op = next_u64() % 11;
            let layout = match next_u64() % 5 {
                0 | 1 => PaneLayout::HSplit,
                2 | 3 => PaneLayout::VSplit,
                _ => PaneLayout::Single,
            };
            let side = if next_u64() % 2 == 0 {
                Side::Before
            } else {
                Side::After
            };

            match op {
                0 | 1 => {
                    // Valid or occasionally out-of-range split_at.
                    let target = (next_u64() as usize) % (pg.count() + 2);
                    let _ = pg.split_at(target, layout, side);
                }
                2 => {
                    let _ = pg.split(layout);
                }
                3 | 4 => {
                    // Valid or occasionally out-of-range close.
                    let id = (next_u64() as usize) % (pg.count() + 2);
                    let _ = pg.close(id);
                }
                5 => {
                    let _ = pg.close_focused();
                }
                6 => {
                    let a = (next_u64() as usize) % (pg.count() + 1);
                    let b = (next_u64() as usize) % (pg.count() + 1);
                    if pg.swap(a, b) {
                        saw_swap = true;
                    }
                }
                7 => {
                    let split_id = (next_u64() as usize) % (pg.count() + 1);
                    let ratio = match next_u64() % 8 {
                        0 => f32::NAN,
                        1 => f32::INFINITY,
                        2 => -0.5,
                        3 => 1.5,
                        _ => (next_u64() % 100) as f32 / 100.0,
                    };
                    if pg.resize_split(split_id, ratio) {
                        saw_resize = true;
                    }
                }
                8 => {
                    pg.equalize();
                    saw_equalize = true;
                }
                9 => {
                    let dir = match next_u64() % 4 {
                        0 => FocusDir::Left,
                        1 => FocusDir::Right,
                        2 => FocusDir::Up,
                        _ => FocusDir::Down,
                    };
                    let _ = pg.focus_dir(dir);
                }
                _ => {
                    let idx = (next_u64() as usize) % (pg.count() + 2);
                    pg.set_focused(idx);
                }
            }

            assert_group_invariants(&pg);
            if pg.count() == MAX_PANES {
                saw_max = true;
            }
            if pg.count() == 1 {
                saw_single_again = true;
            }
        }

        assert!(saw_max, "sweep must reach MAX_PANES");
        assert!(saw_single_again, "sweep must collapse back to 1 pane");
        assert!(saw_swap, "sweep must execute valid swaps");
        assert!(saw_resize, "sweep must execute valid resizes");
        assert!(saw_equalize, "sweep must execute equalizes");
    }

    fn split_node(
        dir: PaneLayout,
        ratio: f32,
        first: PaneShapeNode,
        second: PaneShapeNode,
    ) -> PaneShapeNode {
        PaneShapeNode::Split {
            dir,
            ratio,
            first: Box::new(first),
            second: Box::new(second),
        }
    }

    fn assert_shape_roundtrip_matches(g: &PaneGroup) {
        let shape = g.to_shape();
        let g2 = PaneGroup::from_shape(&shape).expect("valid PaneGroup shape must round-trip");
        assert_eq!(g2.count(), g.count(), "count mismatch after round-trip");
        assert_eq!(
            g2.focused(),
            g.focused(),
            "focused mismatch after round-trip"
        );
        assert_eq!(g2.layout(), g.layout(), "layout mismatch after round-trip");
        assert_eq!(g2.rects(), g.rects(), "rects mismatch after round-trip");
        assert_eq!(
            g2.dividers(),
            g.dividers(),
            "dividers mismatch after round-trip"
        );
        assert_eq!(g2.to_shape(), shape, "re-exported shape mismatch");

        let mut ids_orig = Vec::new();
        let mut ids_rt = Vec::new();
        collect_leaf_ids(&g.root, &mut ids_orig);
        collect_leaf_ids(&g2.root, &mut ids_rt);
        assert_eq!(ids_rt, ids_orig, "leaf id preorder mismatch");

        assert_group_invariants(&g2);
    }

    #[test]
    fn shape_roundtrip_single_and_maximal_depth_chain() {
        let single = PaneGroup::single();
        assert_eq!(
            single.to_shape(),
            PaneGroupShape {
                root: PaneShapeNode::Leaf(0),
                focused: 0,
            }
        );
        assert_shape_roundtrip_matches(&single);

        // Maximal 6-pane linear chain has node depth == MAX_PANES (6).
        let mut chain = PaneGroup::single();
        for _ in 1..MAX_PANES {
            chain.split(PaneLayout::HSplit).unwrap();
        }
        assert_eq!(chain.count(), MAX_PANES);
        chain.set_focused(3);
        assert_shape_roundtrip_matches(&chain);
    }

    #[test]
    fn shape_roundtrip_over_p14_5_invariant_sweep() {
        let mut seed: u64 = 0xC04A_0014_0005_D1CE;
        let mut next_u64 = || -> u64 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };

        let mut pg = PaneGroup::single();
        assert_shape_roundtrip_matches(&pg);

        for _ in 0..1_000 {
            let op = next_u64() % 11;
            let layout = match next_u64() % 5 {
                0 | 1 => PaneLayout::HSplit,
                2 | 3 => PaneLayout::VSplit,
                _ => PaneLayout::Single,
            };
            let side = if next_u64() % 2 == 0 {
                Side::Before
            } else {
                Side::After
            };

            match op {
                0 | 1 => {
                    let target = (next_u64() as usize) % (pg.count() + 2);
                    let _ = pg.split_at(target, layout, side);
                }
                2 => {
                    let _ = pg.split(layout);
                }
                3 | 4 => {
                    let id = (next_u64() as usize) % (pg.count() + 2);
                    let _ = pg.close(id);
                }
                5 => {
                    let _ = pg.close_focused();
                }
                6 => {
                    let a = (next_u64() as usize) % (pg.count() + 1);
                    let b = (next_u64() as usize) % (pg.count() + 1);
                    let _ = pg.swap(a, b);
                }
                7 => {
                    let split_id = (next_u64() as usize) % (pg.count() + 1);
                    let ratio = match next_u64() % 8 {
                        0 => f32::NAN,
                        1 => f32::INFINITY,
                        2 => -0.5,
                        3 => 1.5,
                        _ => (next_u64() % 100) as f32 / 100.0,
                    };
                    let _ = pg.resize_split(split_id, ratio);
                }
                8 => {
                    pg.equalize();
                }
                9 => {
                    let dir = match next_u64() % 4 {
                        0 => FocusDir::Left,
                        1 => FocusDir::Right,
                        2 => FocusDir::Up,
                        _ => FocusDir::Down,
                    };
                    let _ = pg.focus_dir(dir);
                }
                _ => {
                    let idx = (next_u64() as usize) % (pg.count() + 2);
                    pg.set_focused(idx);
                }
            }

            assert_shape_roundtrip_matches(&pg);
        }
    }

    #[test]
    fn shape_roundtrip_preserves_swap_permutations() {
        for layout in [PaneLayout::HSplit, PaneLayout::VSplit] {
            let mut pg = PaneGroup::single();
            pg.split_at(0, layout, Side::After).unwrap();
            assert!(pg.swap(0, 1));
            pg.set_focused(0);
            assert_shape_roundtrip_matches(&pg);

            let restored = PaneGroup::from_shape(&pg.to_shape()).unwrap();
            let rects = restored.rects();
            if layout == PaneLayout::HSplit {
                assert_rect_approx(rects[1], 1, 0.0, 0.0, 0.5, 1.0);
                assert_rect_approx(rects[0], 0, 0.5, 0.0, 0.5, 1.0);
            } else {
                assert_rect_approx(rects[1], 1, 0.0, 0.0, 1.0, 0.5);
                assert_rect_approx(rects[0], 0, 0.0, 0.5, 1.0, 0.5);
            }
        }

        // Multi-swap 4-pane grid with custom ratios preserves exact leaf placement.
        let mut grid = PaneGroup::single();
        grid.split_at(0, PaneLayout::HSplit, Side::After).unwrap();
        grid.split_at(1, PaneLayout::VSplit, Side::After).unwrap();
        grid.split_at(0, PaneLayout::VSplit, Side::After).unwrap();
        assert!(grid.resize_split(0, 0.35));
        assert!(grid.swap(0, 3));
        assert!(grid.swap(1, 2));
        grid.set_focused(2);
        assert_shape_roundtrip_matches(&grid);

        // Manually constructed valid permutation [2, 0, 1].
        let shape = PaneGroupShape {
            root: split_node(
                PaneLayout::HSplit,
                1.0 / 3.0,
                PaneShapeNode::Leaf(2),
                split_node(
                    PaneLayout::HSplit,
                    0.5,
                    PaneShapeNode::Leaf(0),
                    PaneShapeNode::Leaf(1),
                ),
            ),
            focused: 0,
        };
        let pg = PaneGroup::from_shape(&shape).expect("dense permutation must be accepted");
        assert_group_invariants(&pg);
        assert_rect_approx(pg.rects()[2], 2, 0.0, 0.0, 1.0 / 3.0, 1.0);
        assert_rect_approx(pg.rects()[0], 0, 1.0 / 3.0, 0.0, 1.0 / 3.0, 1.0);
        assert_rect_approx(pg.rects()[1], 1, 2.0 / 3.0, 0.0, 1.0 / 3.0, 1.0);
    }

    #[test]
    fn from_shape_reconstructs_c2_manual_flags_for_equalized_and_resized_splits() {
        // 1. Untouched 3-column HSplit stays manual=false so a 4th HSplit autobalances to 0.25.
        let mut equalized = PaneGroup::single();
        equalized.split(PaneLayout::HSplit).unwrap();
        equalized.split(PaneLayout::HSplit).unwrap();
        let mut restored = PaneGroup::from_shape(&equalized.to_shape()).unwrap();
        restored
            .split_at(2, PaneLayout::HSplit, Side::After)
            .unwrap();
        for r in restored.rects() {
            assert!(
                approx(r.w, 0.25),
                "equalized split should stay unpinned after restore, got {}",
                r.w
            );
        }

        // 2. Resized root (0.30) is restored as manual=true while untouched right run stays
        //    manual=false: splitting right keeps root at 0.30 and balances right into thirds.
        let mut resized = PaneGroup::single();
        resized.split(PaneLayout::HSplit).unwrap();
        assert!(resized.resize_split(0, 0.30));
        resized
            .split_at(1, PaneLayout::HSplit, Side::After)
            .unwrap();
        let mut restored = PaneGroup::from_shape(&resized.to_shape()).unwrap();
        restored
            .split_at(2, PaneLayout::HSplit, Side::After)
            .unwrap();
        assert!(approx(restored.dividers()[0].ratio, 0.30));
        let rects = restored.rects();
        assert!(approx(rects[0].w, 0.30));
        assert!(approx(rects[1].w, 0.70 / 3.0));
        assert!(approx(rects[2].w, 0.70 / 3.0));
        assert!(approx(rects[3].w, 0.70 / 3.0));

        // equalize() clears the restored pin and produces four equal quarters.
        restored.equalize();
        for r in restored.rects() {
            assert!(approx(r.w, 0.25));
        }

        // 3. Orthogonal nested split counts as 1 share: 0 | (1 / 2) restored unpinned so
        //    splitting pane 0 horizontally yields 3 equal 1/3 columns.
        let mut mixed = PaneGroup::single();
        mixed.split_at(0, PaneLayout::HSplit, Side::After).unwrap();
        mixed.split_at(1, PaneLayout::VSplit, Side::After).unwrap();
        let mut restored = PaneGroup::from_shape(&mixed.to_shape()).unwrap();
        restored
            .split_at(0, PaneLayout::HSplit, Side::After)
            .unwrap();
        let rects = restored.rects();
        assert!(approx(rects[0].w, 1.0 / 3.0));
        assert!(approx(rects[3].w, 1.0 / 3.0));
        assert!(approx(rects[1].w, 1.0 / 3.0));
        assert!(approx(rects[2].w, 1.0 / 3.0));

        // 4. Exact boundary clamp ratios (MIN_SPLIT_RATIO / MAX_SPLIT_RATIO) round-trip
        //    cleanly and stay pinned on subsequent splits.
        for boundary in [MIN_SPLIT_RATIO, MAX_SPLIT_RATIO] {
            let mut pg = PaneGroup::single();
            pg.split(PaneLayout::HSplit).unwrap();
            assert!(pg.resize_split(0, boundary));
            let mut restored = PaneGroup::from_shape(&pg.to_shape()).unwrap();
            assert!(approx(restored.dividers()[0].ratio, boundary));
            restored
                .split_at(1, PaneLayout::HSplit, Side::After)
                .unwrap();
            assert!(approx(restored.dividers()[0].ratio, boundary));
            assert_group_invariants(&restored);
        }
    }

    #[test]
    fn from_shape_rejects_single_split_direction() {
        let root_single = PaneGroupShape {
            root: split_node(
                PaneLayout::Single,
                0.5,
                PaneShapeNode::Leaf(0),
                PaneShapeNode::Leaf(1),
            ),
            focused: 0,
        };
        assert!(PaneGroup::from_shape(&root_single).is_none());

        let nested_single = PaneGroupShape {
            root: split_node(
                PaneLayout::HSplit,
                0.5,
                PaneShapeNode::Leaf(0),
                split_node(
                    PaneLayout::Single,
                    0.5,
                    PaneShapeNode::Leaf(1),
                    PaneShapeNode::Leaf(2),
                ),
            ),
            focused: 0,
        };
        assert!(PaneGroup::from_shape(&nested_single).is_none());
    }

    #[test]
    fn from_shape_rejects_over_max_panes_and_excessive_depth() {
        // 7 leaves in a balanced depth-4 tree (with id 6).
        let seven_leaves_unique = PaneGroupShape {
            root: split_node(
                PaneLayout::HSplit,
                0.5,
                split_node(
                    PaneLayout::VSplit,
                    0.5,
                    split_node(
                        PaneLayout::HSplit,
                        0.5,
                        PaneShapeNode::Leaf(0),
                        PaneShapeNode::Leaf(1),
                    ),
                    split_node(
                        PaneLayout::HSplit,
                        0.5,
                        PaneShapeNode::Leaf(2),
                        PaneShapeNode::Leaf(3),
                    ),
                ),
                split_node(
                    PaneLayout::VSplit,
                    0.5,
                    split_node(
                        PaneLayout::HSplit,
                        0.5,
                        PaneShapeNode::Leaf(4),
                        PaneShapeNode::Leaf(5),
                    ),
                    PaneShapeNode::Leaf(6),
                ),
            ),
            focused: 0,
        };
        assert!(PaneGroup::from_shape(&seven_leaves_unique).is_none());

        // 7 leaves where the 7th reuses id 0.
        let seven_leaves_dup = PaneGroupShape {
            root: split_node(
                PaneLayout::HSplit,
                0.5,
                split_node(
                    PaneLayout::VSplit,
                    0.5,
                    split_node(
                        PaneLayout::HSplit,
                        0.5,
                        PaneShapeNode::Leaf(0),
                        PaneShapeNode::Leaf(1),
                    ),
                    split_node(
                        PaneLayout::HSplit,
                        0.5,
                        PaneShapeNode::Leaf(2),
                        PaneShapeNode::Leaf(3),
                    ),
                ),
                split_node(
                    PaneLayout::VSplit,
                    0.5,
                    split_node(
                        PaneLayout::HSplit,
                        0.5,
                        PaneShapeNode::Leaf(4),
                        PaneShapeNode::Leaf(5),
                    ),
                    PaneShapeNode::Leaf(0),
                ),
            ),
            focused: 0,
        };
        assert!(PaneGroup::from_shape(&seven_leaves_dup).is_none());

        // Degenerate deep chains exceeding MAX_PANES depth (depth 7 and depth 20),
        // both right-leaning and left-leaning.
        for depth in [MAX_PANES + 1, 20] {
            let mut right_chain = PaneShapeNode::Leaf(0);
            let mut left_chain = PaneShapeNode::Leaf(0);
            for i in 1..depth {
                let id = i % MAX_PANES;
                right_chain = split_node(
                    PaneLayout::HSplit,
                    0.5,
                    PaneShapeNode::Leaf(id),
                    right_chain,
                );
                left_chain =
                    split_node(PaneLayout::VSplit, 0.5, left_chain, PaneShapeNode::Leaf(id));
            }
            assert!(
                PaneGroup::from_shape(&PaneGroupShape {
                    root: right_chain,
                    focused: 0,
                })
                .is_none()
            );
            assert!(
                PaneGroup::from_shape(&PaneGroupShape {
                    root: left_chain,
                    focused: 0,
                })
                .is_none()
            );
        }
    }

    #[test]
    fn from_shape_rejects_non_dense_leaf_ids() {
        // Duplicate [0, 0].
        let dup_two = PaneGroupShape {
            root: split_node(
                PaneLayout::HSplit,
                0.5,
                PaneShapeNode::Leaf(0),
                PaneShapeNode::Leaf(0),
            ),
            focused: 0,
        };
        assert!(PaneGroup::from_shape(&dup_two).is_none());

        // Duplicate in 3-leaf tree [0, 1, 1].
        let dup_three = PaneGroupShape {
            root: split_node(
                PaneLayout::HSplit,
                0.5,
                PaneShapeNode::Leaf(0),
                split_node(
                    PaneLayout::VSplit,
                    0.5,
                    PaneShapeNode::Leaf(1),
                    PaneShapeNode::Leaf(1),
                ),
            ),
            focused: 0,
        };
        assert!(PaneGroup::from_shape(&dup_three).is_none());

        // Gap [0, 2].
        let gap = PaneGroupShape {
            root: split_node(
                PaneLayout::HSplit,
                0.5,
                PaneShapeNode::Leaf(0),
                PaneShapeNode::Leaf(2),
            ),
            focused: 0,
        };
        assert!(PaneGroup::from_shape(&gap).is_none());

        // Shifted [1, 2] (missing 0).
        let shifted = PaneGroupShape {
            root: split_node(
                PaneLayout::VSplit,
                0.5,
                PaneShapeNode::Leaf(1),
                PaneShapeNode::Leaf(2),
            ),
            focused: 0,
        };
        assert!(PaneGroup::from_shape(&shifted).is_none());

        // Single leaf with non-zero or out-of-range id.
        for bad_id in [1, MAX_PANES, usize::MAX] {
            let single_bad = PaneGroupShape {
                root: PaneShapeNode::Leaf(bad_id),
                focused: 0,
            };
            assert!(PaneGroup::from_shape(&single_bad).is_none());
        }

        // Leaf id == MAX_PANES inside a split.
        let id_at_max = PaneGroupShape {
            root: split_node(
                PaneLayout::HSplit,
                0.5,
                PaneShapeNode::Leaf(0),
                PaneShapeNode::Leaf(MAX_PANES),
            ),
            focused: 0,
        };
        assert!(PaneGroup::from_shape(&id_at_max).is_none());
    }

    #[test]
    fn from_shape_rejects_non_finite_and_out_of_range_ratios() {
        let bad_ratios = [
            f32::NAN,
            f32::INFINITY,
            f32::NEG_INFINITY,
            -0.5,
            0.0,
            0.14,
            0.1499,
            0.8501,
            0.86,
            1.0,
            2.0,
        ];

        for ratio in bad_ratios {
            let root_bad = PaneGroupShape {
                root: split_node(
                    PaneLayout::HSplit,
                    ratio,
                    PaneShapeNode::Leaf(0),
                    PaneShapeNode::Leaf(1),
                ),
                focused: 0,
            };
            assert!(
                PaneGroup::from_shape(&root_bad).is_none(),
                "ratio {ratio:?} at root must be rejected"
            );

            let nested_bad = PaneGroupShape {
                root: split_node(
                    PaneLayout::HSplit,
                    0.5,
                    PaneShapeNode::Leaf(0),
                    split_node(
                        PaneLayout::VSplit,
                        ratio,
                        PaneShapeNode::Leaf(1),
                        PaneShapeNode::Leaf(2),
                    ),
                ),
                focused: 0,
            };
            assert!(
                PaneGroup::from_shape(&nested_bad).is_none(),
                "ratio {ratio:?} nested must be rejected"
            );
        }
    }

    #[test]
    fn from_shape_rejects_out_of_range_focused() {
        for bad_focused in [1, 2, usize::MAX] {
            let single = PaneGroupShape {
                root: PaneShapeNode::Leaf(0),
                focused: bad_focused,
            };
            assert!(PaneGroup::from_shape(&single).is_none());
        }

        let three_tree = split_node(
            PaneLayout::HSplit,
            1.0 / 3.0,
            PaneShapeNode::Leaf(0),
            split_node(
                PaneLayout::HSplit,
                0.5,
                PaneShapeNode::Leaf(1),
                PaneShapeNode::Leaf(2),
            ),
        );
        for bad_focused in [3, 4, MAX_PANES, usize::MAX] {
            let shape = PaneGroupShape {
                root: three_tree.clone(),
                focused: bad_focused,
            };
            assert!(PaneGroup::from_shape(&shape).is_none());
        }
        // In-range focused values 0, 1, 2 all succeed.
        for good_focused in 0..3 {
            let shape = PaneGroupShape {
                root: three_tree.clone(),
                focused: good_focused,
            };
            let pg = PaneGroup::from_shape(&shape).expect("in-range focused must succeed");
            assert_eq!(pg.focused(), good_focused);
            assert_group_invariants(&pg);
        }
    }

    #[test]
    fn alternating_splits_at_1024x720_refuse_sliver_pane() {
        // Both full 1024x720 and sidebar-adjusted 764x640 must refuse the
        // alternating 2^-k split that would shrink below 160x96 content px.
        for (area_w, area_h) in [(1024.0, 720.0), (764.0, 640.0)] {
            let limits = PaneExtentLimits::new(area_w, area_h, 28.0, 4.0);
            let mut pg = PaneGroup::single();
            let mut refused = false;
            for step in 0..(MAX_PANES - 1) {
                let dir = if step % 2 == 0 {
                    PaneLayout::HSplit
                } else {
                    PaneLayout::VSplit
                };
                match pg.check_split_at(pg.focused(), dir, Side::After, limits) {
                    SplitCheck::Allowed => {
                        pg.split_at(pg.focused(), dir, Side::After)
                            .expect("allowed split succeeds");
                    }
                    SplitCheck::TooSmall => {
                        refused = true;
                        break;
                    }
                    other => panic!("unexpected check result {other:?} at step {step}"),
                }
            }
            assert!(
                refused,
                "alternating splits at {area_w}x{area_h} must refuse sliver"
            );
            for rect in pg.rects() {
                let (cw, ch) = limits.leaf_content_dims(rect);
                assert!(
                    cw + EXTENT_EPS >= MIN_PANE_CONTENT_WIDTH
                        && ch + EXTENT_EPS >= MIN_PANE_CONTENT_HEIGHT,
                    "surviving pane {} ({cw:.1}x{ch:.1}) fell below floor at {area_w}x{area_h}",
                    rect.pane
                );
            }
        }
    }

    #[test]
    fn contiguous_same_axis_autobalance_allows_split_while_above_floor() {
        // 3 equal HSplit panes: 3 * (160 + 4) + 4 = 496px wide fits; 4 panes need 660px.
        let limits_3 = PaneExtentLimits::new(500.0, 300.0, 28.0, 4.0);
        let mut pg = PaneGroup::single();
        assert_eq!(
            pg.check_split_at(0, PaneLayout::HSplit, Side::After, limits_3),
            SplitCheck::Allowed
        );
        let p1 = pg.split_at(0, PaneLayout::HSplit, Side::After).unwrap();
        assert_eq!(
            pg.check_split_at(p1, PaneLayout::HSplit, Side::After, limits_3),
            SplitCheck::Allowed
        );
        let p2 = pg.split_at(p1, PaneLayout::HSplit, Side::After).unwrap();
        // 4th contiguous HSplit would drop every pane to ~120px < 160px.
        assert_eq!(
            pg.check_split_at(p2, PaneLayout::HSplit, Side::After, limits_3),
            SplitCheck::TooSmall
        );

        // At 660px (cards_w = 656, 656/4 = 164, content = 160), 4th split is allowed.
        let limits_4 = PaneExtentLimits::new(660.0, 300.0, 28.0, 4.0);
        assert_eq!(
            pg.check_split_at(p2, PaneLayout::HSplit, Side::After, limits_4),
            SplitCheck::Allowed
        );
        assert!(pg.can_split_at_within(p2, PaneLayout::HSplit, Side::After, limits_4));
    }

    #[test]
    fn check_split_at_ignores_unrelated_tiny_sibling_but_checks_autobalance() {
        // Manually pin root HSplit at 0.15 in a 1000px container: leaf 0 is 145px (< 160),
        // leaf 1 is 841px. Splitting leaf 1 vertically must still be allowed because
        // leaf 0 is unaffected, while splitting leaf 1 horizontally fails if it shrinks leaf 0.
        let limits = PaneExtentLimits::new(1000.0, 400.0, 28.0, 4.0);
        let mut pg = PaneGroup::single();
        let p1 = pg.split_at(0, PaneLayout::HSplit, Side::After).unwrap();
        assert!(pg.resize_split(0, 0.15));
        assert_eq!(
            pg.check_split_at(p1, PaneLayout::VSplit, Side::After, limits),
            SplitCheck::Allowed
        );
        // Root is manual so HSplit on leaf 1 does NOT rebalance leaf 0; both halves are ~418px.
        assert_eq!(
            pg.check_split_at(p1, PaneLayout::HSplit, Side::After, limits),
            SplitCheck::Allowed
        );
        // Equalizing clears the pin; now a 3rd HSplit checks the tiny sibling? No, it rebalances
        // all 3 to ~328px each, which is >= 160px and allowed!
        pg.equalize();
        assert_eq!(
            pg.check_split_at(p1, PaneLayout::HSplit, Side::After, limits),
            SplitCheck::Allowed
        );
    }

    #[test]
    fn divider_ratio_bounds_respect_subtree_floors_and_chrome() {
        // Horizontal: 644px area, gutter=4 -> cards_w=640; min_cell_w=164 -> 164/640 = 0.25625
        let h_limits = PaneExtentLimits::new(644.0, 400.0, 28.0, 4.0);
        let mut h = PaneGroup::single();
        let _ = h.split_at(0, PaneLayout::HSplit, Side::After).unwrap();
        let (min_r, max_r) = h.divider_ratio_bounds(0, h_limits).unwrap();
        assert!(approx(min_r, 164.0 / 640.0));
        assert!(approx(max_r, 1.0 - 164.0 / 640.0));
        assert!(approx(
            h.clamp_divider_ratio(0, 0.15, h_limits).unwrap(),
            min_r
        ));
        assert!(approx(
            h.clamp_divider_ratio(0, 0.85, h_limits).unwrap(),
            max_r
        ));
        assert!(h.clamp_divider_ratio(0, f32::NAN, h_limits).is_none());

        // Vertical: 404px area, gutter=4, chrome=28 -> cards_h=400; min_cell_h=128 -> 128/400 = 0.32
        let v_limits = PaneExtentLimits::new(644.0, 404.0, 28.0, 4.0);
        let mut v = PaneGroup::single();
        let _ = v.split_at(0, PaneLayout::VSplit, Side::After).unwrap();
        let (vmin, vmax) = v.divider_ratio_bounds(0, v_limits).unwrap();
        assert!(approx(vmin, 128.0 / 400.0));
        assert!(approx(vmax, 1.0 - 128.0 / 400.0));

        // Nested asymmetric subtree: left side has HSplit(0.25, 0.75) inside 1004px (cards_w=1000).
        // Left child requires 164 / 0.25 = 656px -> root divider min_ratio = 0.656.
        let nested_limits = PaneExtentLimits::new(1004.0, 400.0, 28.0, 4.0);
        let mut nested = PaneGroup::single();
        let _ = nested.split_at(0, PaneLayout::HSplit, Side::After).unwrap();
        let _ = nested.split_at(0, PaneLayout::HSplit, Side::After).unwrap();
        assert!(nested.resize_split(1, 0.25));
        let (nmin, nmax) = nested.divider_ratio_bounds(0, nested_limits).unwrap();
        assert!(approx(nmin, 0.656));
        assert!(approx(nmax, 1.0 - 164.0 / 1000.0));

        // Wide container collapses to [MIN_SPLIT_RATIO, MAX_SPLIT_RATIO].
        let wide = PaneExtentLimits::new(2000.0, 1200.0, 28.0, 4.0);
        assert_eq!(
            h.divider_ratio_bounds(0, wide),
            Some((MIN_SPLIT_RATIO, MAX_SPLIT_RATIO))
        );

        // Over-constrained container locks at current clamped ratio without panicking.
        let tiny = PaneExtentLimits::new(280.0, 200.0, 28.0, 4.0);
        let (tmin, tmax) = h.divider_ratio_bounds(0, tiny).unwrap();
        assert!(approx(tmin, 0.5) && approx(tmax, 0.5));
        assert!(approx(h.clamp_divider_ratio(0, 0.2, tiny).unwrap(), 0.5));

        // Unknown area bypasses floor checks.
        let unknown = PaneExtentLimits::new(0.0, 0.0, 28.0, 4.0);
        assert_eq!(
            h.check_split_at(0, PaneLayout::HSplit, Side::After, unknown),
            SplitCheck::Allowed
        );
        assert_eq!(
            h.divider_ratio_bounds(0, unknown),
            Some((MIN_SPLIT_RATIO, MAX_SPLIT_RATIO))
        );

        // Positive area at or below gutter (0 < area <= gutter) is over-constrained
        // and locks at the current clamped ratio rather than opening to [MIN, MAX].
        assert!(h.resize_split(0, 0.35));
        for deg_w in [2.0, 4.0] {
            let deg = PaneExtentLimits::new(deg_w, 400.0, 28.0, 4.0);
            let (dmin, dmax) = h.divider_ratio_bounds(0, deg).unwrap();
            assert!(approx(dmin, 0.35) && approx(dmax, 0.35));
            assert!(approx(h.clamp_divider_ratio(0, 0.8, deg).unwrap(), 0.35));
        }
        let deg_h = PaneExtentLimits::new(644.0, 4.0, 28.0, 4.0);
        assert!(v.resize_split(0, 0.62));
        let (dvmin, dvmax) = v.divider_ratio_bounds(0, deg_h).unwrap();
        assert!(approx(dvmin, 0.62) && approx(dvmax, 0.62));
    }
}
