//! Layout persistence mapping, named layouts, and "Open all in split" group grids.
//!
//! Pure tree-translation helpers live at the top of this module so every
//! snapshot-capture, deleted-connection-pruning, and grid-construction rule can
//! be unit-tested without a Slint window:
//! - [`tab_shape_to_layout_snapshot`] maps `cm_session::PaneGroupShape` + per-pane
//!   origins into `cm_core::TabLayoutSnapshot`, omitting unsaved remote
//!   quick-connect leaves and collapsing their parent splits (Memo P14.12 §5).
//! - [`prune_missing_connections`] removes deleted connection ids from a
//!   `TabLayoutSnapshot`, letting surviving siblings take the space.
//! - [`layout_snapshot_to_shape`] translates a validated `TabLayoutSnapshot`
//!   back into `(PaneGroupShape, Vec<SessionTabEntry>)` for `PaneGroup::from_shape`.
//! - [`build_group_grid_snapshots`] chunks direct child connections into balanced
//!   grids of up to `MAX_PANES` (`6`) panes per tab using `PaneGroup::split_at` +
//!   `equalize()`.

use std::cell::RefCell;
use std::rc::Rc;

use cm_core::{
    AppStateService, ConnectionId, ConnectionSettings, LayoutError, MAX_LAYOUT_DEPTH,
    MAX_LAYOUT_PANES, MAX_LAYOUT_SPLIT_RATIO, MIN_LAYOUT_SPLIT_RATIO, NamedLayout,
    PaneTreeSnapshot, SessionNetworkTarget, SessionTabEntry, SplitDir, TabLayoutSnapshot,
    TerminalOptions,
};
use cm_session::{
    FailedSession, MAX_PANES, MAX_SPLIT_RATIO, MIN_SPLIT_RATIO, PaneGroup, PaneGroupShape,
    PaneLayout, PaneShapeNode, Session, Side, Surface,
};
use slint::{ComponentHandle, Image, SharedString, VecModel};

use crate::domain_ui_id::parse_group_id;
use crate::selection::PaneSelectionState;
use crate::terminal_renderer::TerminalRenderer;
use crate::{AppWindow, SavedLayoutItem, TabItem, ToastEntry};

use super::*;

/// Pending dialog mode for [`LayoutNameDialog`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum PendingLayoutDialogMode {
    /// Save the tab identified by its stable `Tab::num` under a new or overwritten name.
    Save { tab_num: u32 },
    /// Rename an existing saved layout in place.
    Rename { old_name: String },
}

/// Pending confirmation state when "Open all in split" targets a group with
/// more than [`MAX_PANES`] direct child connections.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct PendingGroupGridConfirm {
    pub(super) group_name: String,
    pub(super) conn_ids: Vec<ConnectionId>,
}

/// Shared per-action context for opening one or more [`TabLayoutSnapshot`]s
/// (Restore-last, Open Named Layout, Open Group as Grid).
///
/// Tracks whether an execute-scope refusal toast has already been emitted for
/// this user action so a multi-pane or multi-tab action produces at most one
/// refusal toast, never one per pane.
pub(super) struct LayoutOpenContext {
    pub(super) action_label: String,
    pub(super) execute_blocked_toasted: bool,
    pub(super) opened_tabs: usize,
}

impl LayoutOpenContext {
    pub(super) fn new(action_label: impl Into<String>) -> Self {
        Self {
            action_label: action_label.into(),
            execute_blocked_toasted: false,
            opened_tabs: 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum OpenTabOutcome {
    /// A new tab was opened and pushed onto `State::tabs` at this index.
    Opened(usize),
    /// All leaves in the snapshot referenced missing/deleted connections or were invalid.
    NoValidLeaves,
    /// Refused by the agent-mode execute-scope gate (0 panes opened).
    Blocked,
}

// ── Pure layout-tree mapping, pruning & grid construction ───────────────────

/// Classifies a single live pane for layout snapshot persistence per Memo P14.12 §5:
/// - Saved connections (`origin_connection_id: Some(id)` with `id > 0`) -> `Connection(id)`.
/// - Genuine local shells (`origin_connection_id: None`, `!is_remote`) -> `Local`.
/// - Unsaved remote quick-connect panes (`origin_connection_id: None`, `is_remote`) -> `None`
///   (omitted from the snapshot so its sibling takes the space).
#[must_use]
pub(super) fn pane_to_session_tab_entry(
    origin_connection_id: Option<ConnectionId>,
    is_remote: bool,
) -> Option<SessionTabEntry> {
    match origin_connection_id {
        Some(id) if id.get() > 0 => Some(SessionTabEntry::Connection(id)),
        Some(_) => None,
        None if !is_remote => Some(SessionTabEntry::Local),
        None => None,
    }
}

/// Captures a live [`Tab`] into a [`TabLayoutSnapshot`], returning `None` for
/// the Home tab or any tab whose panes are all unpersistable (e.g. only unsaved
/// quick-connect remote panes).
#[must_use]
pub(super) fn tab_to_layout_snapshot(tab: &Tab) -> Option<TabLayoutSnapshot> {
    if tab.is_empty {
        return None;
    }
    let shape = tab.pane_group.to_shape();
    let entries: Vec<Option<SessionTabEntry>> = tab
        .panes_iter()
        .map(|pane| pane_to_session_tab_entry(pane.origin_connection_id, pane.is_remote))
        .collect();
    tab_shape_to_layout_snapshot(&shape, &entries)
}

enum PrunedNode {
    Leaf {
        old_id: usize,
        entry: SessionTabEntry,
    },
    Split {
        dir: SplitDir,
        ratio: f32,
        first: Box<PrunedNode>,
        second: Box<PrunedNode>,
    },
}

fn prune_shape_node(
    node: &PaneShapeNode,
    entries: &[Option<SessionTabEntry>],
    depth: usize,
) -> Option<PrunedNode> {
    if depth > MAX_LAYOUT_DEPTH {
        return None;
    }
    match node {
        PaneShapeNode::Leaf(id) => {
            let entry = entries.get(*id)?.as_ref()?.clone();
            Some(PrunedNode::Leaf { old_id: *id, entry })
        }
        PaneShapeNode::Split {
            dir,
            ratio,
            first,
            second,
        } => {
            let split_dir = match dir {
                PaneLayout::HSplit => SplitDir::Right,
                PaneLayout::VSplit => SplitDir::Down,
                PaneLayout::Single => return None,
            };
            let clamped_ratio = if ratio.is_finite() {
                ratio.clamp(MIN_LAYOUT_SPLIT_RATIO, MAX_LAYOUT_SPLIT_RATIO)
            } else {
                0.5
            };
            let pruned_first = prune_shape_node(first, entries, depth + 1);
            let pruned_second = prune_shape_node(second, entries, depth + 1);
            match (pruned_first, pruned_second) {
                (Some(f), Some(s)) => Some(PrunedNode::Split {
                    dir: split_dir,
                    ratio: clamped_ratio,
                    first: Box::new(f),
                    second: Box::new(s),
                }),
                (Some(f), None) => Some(f),
                (None, Some(s)) => Some(s),
                (None, None) => None,
            }
        }
    }
}

fn finalize_pruned_node(
    node: PrunedNode,
    target_old_focus: usize,
    next_idx: &mut usize,
    focused_out: &mut Option<usize>,
) -> PaneTreeSnapshot {
    match node {
        PrunedNode::Leaf { old_id, entry } => {
            let idx = *next_idx;
            *next_idx += 1;
            if old_id == target_old_focus {
                *focused_out = Some(idx);
            }
            PaneTreeSnapshot::Leaf(entry)
        }
        PrunedNode::Split {
            dir,
            ratio,
            first,
            second,
        } => {
            let f = finalize_pruned_node(*first, target_old_focus, next_idx, focused_out);
            let s = finalize_pruned_node(*second, target_old_focus, next_idx, focused_out);
            PaneTreeSnapshot::Split {
                dir,
                ratio,
                first: Box::new(f),
                second: Box::new(s),
            }
        }
    }
}

/// Converts a `PaneGroupShape` plus parallel per-pane optional entries into a
/// `TabLayoutSnapshot`.
///
/// Any leaf whose entry is `None` is omitted and its parent split collapses so
/// the surviving sibling takes the space. `focused` is mapped to the dense
/// left-to-right pre-order index of the focused leaf among surviving leaves,
/// falling back to `0` if the focused leaf was omitted.
#[must_use]
pub(super) fn tab_shape_to_layout_snapshot(
    shape: &PaneGroupShape,
    entries: &[Option<SessionTabEntry>],
) -> Option<TabLayoutSnapshot> {
    let pruned = prune_shape_node(&shape.root, entries, 1)?;
    let mut next_idx = 0usize;
    let mut focused_out = None;
    let panes = finalize_pruned_node(pruned, shape.focused, &mut next_idx, &mut focused_out);
    if next_idx == 0 || next_idx > MAX_LAYOUT_PANES {
        return None;
    }
    Some(TabLayoutSnapshot {
        panes,
        focused: focused_out.unwrap_or(0).min(next_idx - 1),
    })
}

fn prune_snapshot_node<F>(
    node: &PaneTreeSnapshot,
    exists: &F,
    old_idx: &mut usize,
    new_idx: &mut usize,
    old_focused: usize,
    new_focused: &mut Option<usize>,
    depth: usize,
) -> Option<PaneTreeSnapshot>
where
    F: Fn(ConnectionId) -> bool,
{
    if depth > MAX_LAYOUT_DEPTH {
        return None;
    }
    match node {
        PaneTreeSnapshot::Leaf(entry) => {
            let current_old = *old_idx;
            *old_idx += 1;
            let keep = match entry {
                SessionTabEntry::Local => true,
                SessionTabEntry::Connection(id) => id.get() > 0 && exists(*id),
            };
            if keep {
                let current_new = *new_idx;
                *new_idx += 1;
                if current_old == old_focused {
                    *new_focused = Some(current_new);
                }
                Some(PaneTreeSnapshot::Leaf(entry.clone()))
            } else {
                None
            }
        }
        PaneTreeSnapshot::Split {
            dir,
            ratio,
            first,
            second,
        } => {
            let f = prune_snapshot_node(
                first,
                exists,
                old_idx,
                new_idx,
                old_focused,
                new_focused,
                depth + 1,
            );
            let s = prune_snapshot_node(
                second,
                exists,
                old_idx,
                new_idx,
                old_focused,
                new_focused,
                depth + 1,
            );
            match (f, s) {
                (Some(first_node), Some(second_node)) => Some(PaneTreeSnapshot::Split {
                    dir: *dir,
                    ratio: ratio.clamp(MIN_LAYOUT_SPLIT_RATIO, MAX_LAYOUT_SPLIT_RATIO),
                    first: Box::new(first_node),
                    second: Box::new(second_node),
                }),
                (Some(first_node), None) => Some(first_node),
                (None, Some(second_node)) => Some(second_node),
                (None, None) => None,
            }
        }
    }
}

/// Drops any `SessionTabEntry::Connection(id)` not present according to
/// `connection_exists`, collapsing parent splits so surviving siblings take the
/// space and adjusting `focused` cleanly. Returns `None` if zero leaves survive.
#[must_use]
pub(super) fn prune_missing_connections<F>(
    snapshot: &TabLayoutSnapshot,
    connection_exists: F,
) -> Option<TabLayoutSnapshot>
where
    F: Fn(ConnectionId) -> bool,
{
    let sanitized = snapshot.sanitize()?;
    let mut old_idx = 0usize;
    let mut new_idx = 0usize;
    let mut new_focused = None;
    let panes = prune_snapshot_node(
        &sanitized.panes,
        &connection_exists,
        &mut old_idx,
        &mut new_idx,
        sanitized.focused,
        &mut new_focused,
        1,
    )?;
    if new_idx == 0 {
        return None;
    }
    Some(TabLayoutSnapshot {
        panes,
        focused: new_focused.unwrap_or(0).min(new_idx - 1),
    })
}

fn snapshot_node_to_shape(
    node: &PaneTreeSnapshot,
    leaves: &mut Vec<SessionTabEntry>,
    depth: usize,
) -> Option<PaneShapeNode> {
    if depth > MAX_LAYOUT_DEPTH {
        return None;
    }
    match node {
        PaneTreeSnapshot::Leaf(entry) => {
            if leaves.len() >= MAX_PANES {
                return None;
            }
            let id = leaves.len();
            leaves.push(entry.clone());
            Some(PaneShapeNode::Leaf(id))
        }
        PaneTreeSnapshot::Split {
            dir,
            ratio,
            first,
            second,
        } => {
            let layout = match dir {
                SplitDir::Right => PaneLayout::HSplit,
                SplitDir::Down => PaneLayout::VSplit,
            };
            if !ratio.is_finite() {
                return None;
            }
            let clamped = ratio.clamp(MIN_SPLIT_RATIO, MAX_SPLIT_RATIO);
            let f = snapshot_node_to_shape(first, leaves, depth + 1)?;
            let s = snapshot_node_to_shape(second, leaves, depth + 1)?;
            Some(PaneShapeNode::Split {
                dir: layout,
                ratio: clamped,
                first: Box::new(f),
                second: Box::new(s),
            })
        }
    }
}

/// Translates a `TabLayoutSnapshot` into a `PaneGroupShape` with dense leaf ids
/// `0..n` in left-to-right pre-order plus the parallel `Vec<SessionTabEntry>`.
#[must_use]
pub(super) fn layout_snapshot_to_shape(
    snapshot: &TabLayoutSnapshot,
) -> Option<(PaneGroupShape, Vec<SessionTabEntry>)> {
    let sanitized = snapshot.sanitize()?;
    let mut leaves = Vec::with_capacity(MAX_PANES);
    let root = snapshot_node_to_shape(&sanitized.panes, &mut leaves, 1)?;
    if leaves.is_empty() || leaves.len() > MAX_PANES {
        return None;
    }
    let focused = sanitized.focused.min(leaves.len() - 1);
    Some((PaneGroupShape { root, focused }, leaves))
}

/// Bounded iterative leaf counter for layout display metadata (`"N panes"`).
#[must_use]
pub(super) fn count_snapshot_leaves(panes: &PaneTreeSnapshot) -> usize {
    let mut stack = Vec::with_capacity(MAX_LAYOUT_DEPTH + 1);
    stack.push(panes);
    let mut count = 0usize;
    for _ in 0..(MAX_LAYOUT_PANES * 4) {
        let Some(node) = stack.pop() else { break };
        match node {
            PaneTreeSnapshot::Leaf(_) => count += 1,
            PaneTreeSnapshot::Split { first, second, .. } => {
                stack.push(second.as_ref());
                stack.push(first.as_ref());
            }
        }
    }
    count
}

/// Builds a balanced grid [`PaneGroup`] for `n` (`1..=MAX_PANES`) panes using
/// repeated `split_at` + `equalize()`:
/// - `1`: single pane
/// - `2`: 2 equal columns (`1x2`)
/// - `3`: 3 equal columns (`1x3`)
/// - `4`: 2x2 grid
/// - `5`: 2 rows (3 equal columns on top, 2 equal columns on bottom)
/// - `6`: 3x2 grid (3 equal columns x 2 equal rows)
fn build_balanced_grid_group(n: usize) -> Option<PaneGroup> {
    if n == 0 || n > MAX_PANES {
        return None;
    }
    let mut group = PaneGroup::single();
    match n {
        1 => {}
        2 => {
            group.split_at(0, PaneLayout::HSplit, Side::After)?;
        }
        3 => {
            let p1 = group.split_at(0, PaneLayout::HSplit, Side::After)?;
            group.split_at(p1, PaneLayout::HSplit, Side::After)?;
        }
        4 => {
            let bottom = group.split_at(0, PaneLayout::VSplit, Side::After)?;
            group.split_at(0, PaneLayout::HSplit, Side::After)?;
            group.split_at(bottom, PaneLayout::HSplit, Side::After)?;
        }
        5 => {
            let bottom = group.split_at(0, PaneLayout::VSplit, Side::After)?;
            let top_mid = group.split_at(0, PaneLayout::HSplit, Side::After)?;
            group.split_at(top_mid, PaneLayout::HSplit, Side::After)?;
            group.split_at(bottom, PaneLayout::HSplit, Side::After)?;
        }
        6 => {
            let bottom = group.split_at(0, PaneLayout::VSplit, Side::After)?;
            let top_mid = group.split_at(0, PaneLayout::HSplit, Side::After)?;
            group.split_at(top_mid, PaneLayout::HSplit, Side::After)?;
            let bot_mid = group.split_at(bottom, PaneLayout::HSplit, Side::After)?;
            group.split_at(bot_mid, PaneLayout::HSplit, Side::After)?;
        }
        _ => return None,
    }
    group.equalize();
    group.set_focused(0);
    Some(group)
}

fn fill_shape_in_preorder(
    node: &PaneShapeNode,
    conn_ids: &[ConnectionId],
    cursor: &mut usize,
    depth: usize,
) -> Option<PaneTreeSnapshot> {
    if depth > MAX_LAYOUT_DEPTH {
        return None;
    }
    match node {
        PaneShapeNode::Leaf(_) => {
            let id = *conn_ids.get(*cursor)?;
            *cursor += 1;
            Some(PaneTreeSnapshot::Leaf(SessionTabEntry::Connection(id)))
        }
        PaneShapeNode::Split {
            dir,
            ratio,
            first,
            second,
        } => {
            let split_dir = match dir {
                PaneLayout::HSplit => SplitDir::Right,
                PaneLayout::VSplit => SplitDir::Down,
                PaneLayout::Single => return None,
            };
            let f = fill_shape_in_preorder(first, conn_ids, cursor, depth + 1)?;
            let s = fill_shape_in_preorder(second, conn_ids, cursor, depth + 1)?;
            Some(PaneTreeSnapshot::Split {
                dir: split_dir,
                ratio: ratio.clamp(MIN_LAYOUT_SPLIT_RATIO, MAX_LAYOUT_SPLIT_RATIO),
                first: Box::new(f),
                second: Box::new(s),
            })
        }
    }
}

/// Chunks `conn_ids` (direct child connections of a group in tree order) into
/// batches of `MAX_PANES` (`6`) and builds one balanced-grid
/// [`TabLayoutSnapshot`] per batch, preserving connection order left-to-right,
/// top-to-bottom.
#[must_use]
pub(super) fn build_group_grid_snapshots(conn_ids: &[ConnectionId]) -> Vec<TabLayoutSnapshot> {
    let mut out = Vec::with_capacity(conn_ids.len().div_ceil(MAX_PANES));
    for chunk in conn_ids.chunks(MAX_PANES) {
        let Some(group) = build_balanced_grid_group(chunk.len()) else {
            continue;
        };
        let shape = group.to_shape();
        let mut cursor = 0usize;
        if let Some(panes) = fill_shape_in_preorder(&shape.root, chunk, &mut cursor, 1)
            && cursor == chunk.len()
        {
            out.push(TabLayoutSnapshot { panes, focused: 0 });
        }
    }
    out
}

/// Formats the confirmation prompt required by P14.12 when opening a group with
/// more than [`MAX_PANES`] direct connections.
#[must_use]
pub(super) fn group_grid_confirm_title(conn_count: usize) -> String {
    let tabs = conn_count.div_ceil(MAX_PANES);
    format!("Open {conn_count} connections in {tabs} tabs?")
}

fn pane_count_meta(count: usize) -> String {
    if count == 1 {
        "1 pane".to_owned()
    } else {
        format!("{count} panes")
    }
}

fn format_layout_error(err: &LayoutError) -> String {
    match err {
        LayoutError::EmptyName => "Layout name cannot be empty.".to_owned(),
        LayoutError::NameTooLong { max, .. } => {
            format!("Layout name must be at most {max} characters.")
        }
        LayoutError::InvalidNameChars => {
            "Layout name cannot contain control characters.".to_owned()
        }
        LayoutError::DuplicateName(name) => format!("A layout named \"{name}\" already exists."),
        LayoutError::LimitReached { max } => {
            format!("Maximum of {max} saved layouts reached. Delete one first.")
        }
        LayoutError::NotFound(name) => format!("Layout \"{name}\" no longer exists."),
        other => other.to_string(),
    }
}

// ── Shared tab-layout reconstruction & session opener ───────────────────────

#[allow(clippy::too_many_arguments)]
fn open_leaf_pane(
    state: &Rc<RefCell<State>>,
    ui: &AppWindow,
    weak: &slint::Weak<AppWindow>,
    hk_pending: &HkQueue,
    kbd_pending: &KbdQueue,
    cert_pending: &CertQueue,
    secrets: &Arc<dyn cm_core::CredentialStore>,
    toast_model: &Rc<VecModel<ToastEntry>>,
    toast_next_id: &Rc<RefCell<i32>>,
    entry: &SessionTabEntry,
    pane_content_dims: (f32, f32),
    multi_pane: bool,
    pane_id: usize,
    tab_num: u32,
) -> Option<PaneState> {
    // Non-primary split panes (`pane_id > 0`) with `SessionStatus::Failed` are
    // toasted and auto-collapsed by the existing tick loop in `sessions.rs`;
    // primary-pane remote failures in a single-pane tab show `ErrorOverlay`,
    // whereas primary-pane remote failures in a multi-pane tab and primary-pane
    // local spawn failures (single or split) surface an inline error toast.
    let toast_on_failure = multi_pane && pane_id == 0;
    let toast_on_local_failure = pane_id == 0;
    let (
        fonts,
        font_family,
        font_size_px,
        scale,
        scrollback_limit,
        local_defaults,
        terminal_padding,
        provider,
    ) = {
        let st = state.borrow();
        (
            st.fonts.clone(),
            st.font_family.clone(),
            st.font_size_px,
            st.scale,
            st.scrollback_limit,
            st.local_settings.clone(),
            st.terminal_padding,
            st.session_provider.clone(),
        )
    };
    let renderer = TerminalRenderer::with_font_system(
        fonts,
        &font_family,
        font_size_px,
        scale,
        util::terminal_theme_for(ui),
    );
    let (content_w, content_h) = pane_content_dims;
    let (term_w, term_h, size) = if content_w > 0.0 && content_h > 0.0 {
        let (tw, th) = panes::inset_terminal_dims(content_w, content_h, terminal_padding);
        let sz = if tw > 0.0 && th > 0.0 {
            util::grid_for(&renderer, tw, th, scale)
        } else {
            INITIAL_SIZE
        };
        (tw, th, sz)
    } else {
        (0.0, 0.0, INITIAL_SIZE)
    };
    let options = TerminalOptions {
        max_scrollback: scrollback_limit,
    };
    let Some(endpoint_id) = state.borrow_mut().allocate_endpoint_id() else {
        tracing::error!("session endpoint ID space exhausted");
        return None;
    };

    match entry {
        SessionTabEntry::Local => {
            let (session, title, identity) =
                match provider.spawn_local(&local_defaults, size, options) {
                    Ok(session) => {
                        let title = if multi_pane {
                            "Local shell".to_owned()
                        } else {
                            format!("shell {tab_num}")
                        };
                        let identity = if multi_pane {
                            "local shell".to_owned()
                        } else {
                            title.clone()
                        };
                        (session, title, identity)
                    }
                    Err(e) => {
                        let reason = e.to_string();
                        tracing::warn!("layout open: local shell spawn failed: {reason}");
                        if toast_on_local_failure {
                            super::push_error_toast(
                                toast_model,
                                toast_next_id,
                                format!("Local shell: {reason}"),
                            );
                        }
                        let title = if multi_pane {
                            "Local shell".to_owned()
                        } else {
                            format!("shell {tab_num}")
                        };
                        let session: Box<dyn Session> = Box::new(FailedSession::new(reason));
                        (session, title.clone(), title)
                    }
                };
            Some(PaneState {
                endpoint_id,
                session,
                renderer,
                last: None,
                snapshot_gen: 0,
                cached_terminal_image: None,
                cached_terminal_key: None,
                cols: size.cols,
                rows: size.rows,
                scale,
                surface_w: term_w,
                surface_h: term_h,
                sel: PaneSelectionState::default(),
                last_frame: None,
                rdp_w: 0,
                rdp_h: 0,
                last_rdp_resize_px: None,
                connect_info: None,
                is_remote: false,
                origin_connection_id: None,
                identity,
                title,
                insecure_transport: false,
                kind: String::new(),
                connect_started: std::time::Instant::now(),
            })
        }
        SessionTabEntry::Connection(conn_id) => {
            let conn = {
                let st = state.borrow();
                st.conn_tree.conn_by_id(conn_id.get()).cloned()
            }?;
            {
                let st = state.borrow();
                if let Err(e) = st.io.repo.record_recent(conn.id, crate::tree::now_secs()) {
                    tracing::warn!("record_recent: {e}");
                }
                launchpad::refresh_new_tab_recents(&st);
            }
            match &conn.settings {
                ConnectionSettings::Local(ls) => {
                    let effective_local = if *ls == cm_core::LocalSettings::default() {
                        local_defaults
                    } else {
                        ls.clone()
                    };
                    let session: Box<dyn Session> =
                        match provider.spawn_local(&effective_local, size, options) {
                            Ok(s) => s,
                            Err(e) => {
                                let reason = e.to_string();
                                tracing::warn!(
                                    conn = %conn.name,
                                    "layout open: local connection spawn failed: {reason}"
                                );
                                if toast_on_local_failure {
                                    super::push_error_toast(
                                        toast_model,
                                        toast_next_id,
                                        format!("{}: {reason}", conn.name),
                                    );
                                }
                                Box::new(FailedSession::new(reason))
                            }
                        };
                    Some(PaneState {
                        endpoint_id,
                        session,
                        renderer,
                        last: None,
                        snapshot_gen: 0,
                        cached_terminal_image: None,
                        cached_terminal_key: None,
                        cols: size.cols,
                        rows: size.rows,
                        scale,
                        surface_w: term_w,
                        surface_h: term_h,
                        sel: PaneSelectionState::default(),
                        last_frame: None,
                        rdp_w: 0,
                        rdp_h: 0,
                        last_rdp_resize_px: None,
                        connect_info: None,
                        is_remote: false,
                        origin_connection_id: Some(conn.id),
                        identity: conn.name.clone(),
                        title: conn.name.clone(),
                        insecure_transport: false,
                        kind: String::new(),
                        connect_started: std::time::Instant::now(),
                    })
                }
                ConnectionSettings::Telnet(settings) => {
                    let session: Box<dyn Session> = match provider.connect_telnet(
                        settings,
                        SessionNetworkTarget::NativeResolution,
                        size,
                        options,
                    ) {
                        Ok(s) => s,
                        Err(e) => {
                            let reason = e.to_string();
                            tracing::warn!(
                                conn = %conn.name,
                                "layout open: Telnet connect failed: {reason}"
                            );
                            if toast_on_failure {
                                super::push_error_toast(
                                    toast_model,
                                    toast_next_id,
                                    format!("{}: {reason}", conn.name),
                                );
                            }
                            Box::new(FailedSession::new(reason))
                        }
                    };
                    Some(PaneState {
                        endpoint_id,
                        session,
                        renderer,
                        last: None,
                        snapshot_gen: 0,
                        cached_terminal_image: None,
                        cached_terminal_key: None,
                        cols: size.cols,
                        rows: size.rows,
                        scale,
                        surface_w: term_w,
                        surface_h: term_h,
                        sel: PaneSelectionState::default(),
                        last_frame: None,
                        rdp_w: 0,
                        rdp_h: 0,
                        last_rdp_resize_px: None,
                        connect_info: Some(ConnectInfo::Telnet(settings.clone())),
                        is_remote: true,
                        origin_connection_id: Some(conn.id),
                        identity: conn.name.clone(),
                        title: conn.name.clone(),
                        insecure_transport: true,
                        kind: "TELNET".to_owned(),
                        connect_started: std::time::Instant::now(),
                    })
                }
                ConnectionSettings::Ssh(s) => {
                    let effective_settings = {
                        let st = state.borrow();
                        sessions::effective_ssh_settings(
                            &conn,
                            st.conn_tree.groups(),
                            s,
                            st.keys_panel.credentials(),
                        )
                    };
                    let resolved = {
                        let st = state.borrow();
                        sessions::resolve_ssh_auth_with_handler(
                            &conn,
                            st.conn_tree.groups(),
                            s,
                            secrets.as_ref(),
                            st.keys_panel.credentials(),
                            Some(Arc::new(sessions::UiKbdInteractiveHandler {
                                weak_ui: weak.clone(),
                                pending: kbd_pending.clone(),
                            })),
                        )
                    };
                    let session: Box<dyn Session> = match resolved {
                        Ok(auth) => {
                            {
                                let st = state.borrow();
                                sessions::log_ssh_launch_auth(
                                    &conn,
                                    st.conn_tree.groups(),
                                    &effective_settings,
                                    st.keys_panel.credentials(),
                                );
                            }
                            let verifier = sessions::ssh_host_key_verifier(state, weak, hk_pending);
                            match provider.connect_ssh(
                                &effective_settings,
                                SessionNetworkTarget::NativeResolution,
                                auth,
                                verifier,
                                size,
                                options,
                            ) {
                                Ok(s) => s,
                                Err(e) => {
                                    let reason = e.to_string();
                                    tracing::warn!(
                                        conn = %conn.name,
                                        "layout open: SSH connect failed: {reason}"
                                    );
                                    if toast_on_failure {
                                        super::push_error_toast(
                                            toast_model,
                                            toast_next_id,
                                            format!("{}: {reason}", conn.name),
                                        );
                                    }
                                    Box::new(FailedSession::new(reason))
                                }
                            }
                        }
                        Err(e) => {
                            let reason = e.to_string();
                            tracing::warn!(
                                conn = %conn.name,
                                "layout open: SSH auth resolve failed: {reason}"
                            );
                            if toast_on_failure {
                                super::push_error_toast(
                                    toast_model,
                                    toast_next_id,
                                    format!("{}: {reason}", conn.name),
                                );
                            }
                            Box::new(FailedSession::new(reason))
                        }
                    };
                    Some(PaneState {
                        endpoint_id,
                        session,
                        renderer,
                        last: None,
                        snapshot_gen: 0,
                        cached_terminal_image: None,
                        cached_terminal_key: None,
                        cols: size.cols,
                        rows: size.rows,
                        scale,
                        surface_w: term_w,
                        surface_h: term_h,
                        sel: PaneSelectionState::default(),
                        last_frame: None,
                        rdp_w: 0,
                        rdp_h: 0,
                        last_rdp_resize_px: None,
                        connect_info: Some(ConnectInfo::Ssh(SshConnectInfo {
                            settings: effective_settings,
                            auth_source: SshAuthSource::Credential(conn.id),
                        })),
                        is_remote: true,
                        origin_connection_id: Some(conn.id),
                        identity: conn.name.clone(),
                        title: conn.name.clone(),
                        insecure_transport: false,
                        kind: "SSH".to_owned(),
                        connect_started: std::time::Instant::now(),
                    })
                }
                ConnectionSettings::Rdp(s) => {
                    let mut effective_rdp = s.clone();
                    let target_px = if content_w > 0.0 && content_h > 0.0 {
                        Some((
                            (content_w * scale).round().max(1.0) as u32,
                            (content_h * scale).round().max(1.0) as u32,
                        ))
                    } else {
                        None
                    };
                    let (width, height) = sessions::pane_resolution_override(
                        target_px,
                        (effective_rdp.width, effective_rdp.height),
                    );
                    effective_rdp.width = width;
                    effective_rdp.height = height;

                    let resolved = {
                        let st = state.borrow();
                        sessions::resolve_rdp_auth(
                            &conn,
                            st.conn_tree.groups(),
                            s,
                            secrets.as_ref(),
                            st.keys_panel.credentials(),
                        )
                    };
                    let session: Box<dyn Session> = match resolved {
                        Ok(auth) => {
                            {
                                let st = state.borrow();
                                sessions::log_rdp_launch_auth(
                                    &conn,
                                    st.conn_tree.groups(),
                                    &effective_rdp,
                                    st.keys_panel.credentials(),
                                );
                            }
                            let verifier =
                                sessions::rdp_certificate_verifier(state, weak, cert_pending);
                            match provider.connect_rdp(
                                &effective_rdp,
                                SessionNetworkTarget::NativeResolution,
                                auth,
                                verifier,
                                endpoint_id,
                            ) {
                                Ok(s) => s,
                                Err(e) => {
                                    let reason = e.to_string();
                                    tracing::warn!(
                                        conn = %conn.name,
                                        "layout open: RDP connect failed: {reason}"
                                    );
                                    if toast_on_failure {
                                        super::push_error_toast(
                                            toast_model,
                                            toast_next_id,
                                            format!("{}: {reason}", conn.name),
                                        );
                                    }
                                    Box::new(FailedSession::new(reason))
                                }
                            }
                        }
                        Err(e) => {
                            let reason = e.to_string();
                            tracing::warn!(
                                conn = %conn.name,
                                "layout open: RDP auth resolve failed: {reason}"
                            );
                            if toast_on_failure {
                                super::push_error_toast(
                                    toast_model,
                                    toast_next_id,
                                    format!("{}: {reason}", conn.name),
                                );
                            }
                            Box::new(FailedSession::new(reason))
                        }
                    };
                    Some(PaneState {
                        endpoint_id,
                        session,
                        renderer,
                        last: None,
                        snapshot_gen: 0,
                        cached_terminal_image: None,
                        cached_terminal_key: None,
                        cols: INITIAL_SIZE.cols,
                        rows: INITIAL_SIZE.rows,
                        scale,
                        surface_w: content_w,
                        surface_h: content_h,
                        sel: PaneSelectionState::default(),
                        last_frame: None,
                        rdp_w: 0,
                        rdp_h: 0,
                        last_rdp_resize_px: None,
                        connect_info: Some(ConnectInfo::Rdp(RdpConnectInfo {
                            settings: effective_rdp,
                            auth_source: RdpAuthSource::Credential(conn.id),
                        })),
                        is_remote: true,
                        origin_connection_id: Some(conn.id),
                        identity: conn.name.clone(),
                        title: conn.name.clone(),
                        insecure_transport: false,
                        kind: "RDP".to_owned(),
                        connect_started: std::time::Instant::now(),
                    })
                }
            }
        }
    }
}

/// Opens a single [`TabLayoutSnapshot`] as a brand-new tab with its exact split
/// tree, ratios, focus, per-pane origins, colours, and failure presentation.
///
/// Shared by:
/// - Restore-last V2 (`startup::restore_session_tabs`)
/// - Named Layouts (`open_named_layout`)
/// - Open Group as Grid (`open_group_as_grid_confirmed`)
#[allow(clippy::too_many_arguments)]
pub(super) fn open_tab_layout_snapshot(
    state: &Rc<RefCell<State>>,
    tab_model: &Rc<VecModel<TabItem>>,
    ui: &AppWindow,
    weak: &slint::Weak<AppWindow>,
    hk_pending: &HkQueue,
    kbd_pending: &KbdQueue,
    cert_pending: &CertQueue,
    secrets: &Arc<dyn cm_core::CredentialStore>,
    toast_model: &Rc<VecModel<ToastEntry>>,
    toast_next_id: &Rc<RefCell<i32>>,
    snapshot: &TabLayoutSnapshot,
    open_ctx: &mut LayoutOpenContext,
    select_after: bool,
    persist_after: bool,
) -> OpenTabOutcome {
    let pruned = {
        let st = state.borrow();
        prune_missing_connections(snapshot, |id| st.conn_tree.conn_by_id(id.get()).is_some())
    };
    let Some(pruned) = pruned else {
        return OpenTabOutcome::NoValidLeaves;
    };
    let Some((shape, entries)) = layout_snapshot_to_shape(&pruned) else {
        return OpenTabOutcome::NoValidLeaves;
    };
    let Some(pane_group) = PaneGroup::from_shape(&shape) else {
        return OpenTabOutcome::NoValidLeaves;
    };

    let metrics = panes::split_pane_metrics(ui);
    let (geom, tab_num) = {
        let st = state.borrow();
        let used: Vec<u32> = st.tabs.iter().map(|t| t.num).collect();
        (st.viewport_geometry(), tabs::lowest_free_number(&used))
    };
    let rects = pane_group.rects();
    let multi_pane = pane_group.count() > 1;
    let area_known = geom.area_w > 0.0 && geom.area_h > 0.0;
    let mut built_panes: Vec<PaneState> = Vec::with_capacity(entries.len());

    for (pane_id, entry) in entries.iter().enumerate() {
        // Per-session execute-scope gate (matches `connect_in_split`).
        // Refusal produces 0 panes and emits at most 1 toast per action.
        if sessions::agent_mode_execute_blocked(&state.borrow().agent_mode) {
            tracing::warn!(
                action = %open_ctx.action_label,
                pane_id,
                "agent mode: layout session open blocked while automation is active without execute scope"
            );
            if !open_ctx.execute_blocked_toasted {
                open_ctx.execute_blocked_toasted = true;
                super::push_error_toast(
                    toast_model,
                    toast_next_id,
                    format!(
                        "{}: agent mode: execute scope not granted",
                        open_ctx.action_label
                    ),
                );
            }
            for pane in built_panes {
                pane.session.shutdown();
            }
            return OpenTabOutcome::Blocked;
        }

        let pane_content_dims = if !area_known {
            (0.0, 0.0)
        } else if multi_pane {
            let rect = rects.get(pane_id).copied().unwrap_or(cm_session::PaneRect {
                pane: pane_id,
                x: 0.0,
                y: 0.0,
                w: 1.0,
                h: 1.0,
            });
            panes::split_pane_rect_dims(
                rect,
                geom.area_w,
                geom.area_h,
                metrics.chrome_height,
                metrics.gutter,
            )
        } else {
            (geom.area_w, geom.area_h)
        };

        let Some(pane_state) = open_leaf_pane(
            state,
            ui,
            weak,
            hk_pending,
            kbd_pending,
            cert_pending,
            secrets,
            toast_model,
            toast_next_id,
            entry,
            pane_content_dims,
            multi_pane,
            pane_id,
            tab_num,
        ) else {
            for pane in built_panes {
                pane.session.shutdown();
            }
            return OpenTabOutcome::NoValidLeaves;
        };
        built_panes.push(pane_state);
    }

    if built_panes.is_empty() {
        return OpenTabOutcome::NoValidLeaves;
    }

    let focused_pane = pane_group.focused();
    let (tab_idx, tab_item, primary_status, primary_identity, primary_kind, has_insecure, is_rdp) = {
        let mut st = state.borrow_mut();
        let mut tab = Tab {
            panes: built_panes,
            pane_group,
            num: tab_num,
            is_empty: false,
            custom_title: None,
            last_focused_pane: focused_pane,
            broadcast_target: panes::BroadcastTarget::default(),
            broadcast_saved_groups: Vec::new(),
            search: super::search::SearchState::default(),
            needs_resize: !area_known,
            zoomed_pane: None,
        };
        if area_known {
            panes::settle_tab_pane_sizes(&mut tab, geom, metrics);
        }
        let item = panes::build_tab_item(&tab, &st.conn_tree);
        let primary = tab.primary_pane();
        let primary_status = primary.session.status();
        let primary_identity = primary.identity.clone();
        let primary_kind = primary.kind.clone();
        let has_insecure = tab.has_insecure_transport();
        let is_rdp = !multi_pane && matches!(primary.session.surface(), Surface::Framebuffer(_));
        st.tabs.push(tab);
        let idx = st.tabs.len() - 1;
        if select_after {
            st.active = idx;
            st.drop_overlay = panes::DropOverlayCache::default();
        }
        st.wake_redraw();
        (
            idx,
            item,
            primary_status,
            primary_identity,
            primary_kind,
            has_insecure,
            is_rdp,
        )
    };

    tab_model.push(tab_item);
    open_ctx.opened_tabs += 1;

    if select_after {
        ui.invoke_dismiss_settings_page();
        ui.set_active_tab(tab_idx as i32);
        ui.set_tab_scroll_reveal_rev(ui.get_tab_scroll_reveal_rev().wrapping_add(1));
        let (layout_int, focused_int) = {
            let st = state.borrow();
            let tab = &st.tabs[tab_idx];
            overlays::update_overlays_from_status(ui, tab, &primary_status);
            (
                panes::layout_to_int(tab.pane_group.layout()),
                tab.pane_group.focused() as i32,
            )
        };
        ui.set_pane_layout(layout_int);
        ui.set_active_pane(focused_int);
        ui.set_pane_zoomed(false);
        ui.set_session_identity(SharedString::from(primary_identity));
        ui.set_connecting_kind(SharedString::from(primary_kind));
        ui.set_session_insecure(has_insecure);
        ui.set_rdp_active(is_rdp);
        ui.set_rdp_frame(Image::default());
        ui.set_frame(Image::default());
        ui.set_launchpad_open(false);
        panes::rebuild_pane_cells(state);
        panes::refresh_pane_move_targets(state, tab_model, ui);
        panes::sync_broadcast_on_tab_transition(state, ui);
        tabs::defer_focus_active_session(ui);
    } else {
        panes::refresh_pane_move_targets(state, tab_model, ui);
    }

    if persist_after {
        startup::persist_session_tabs(state);
    }
    OpenTabOutcome::Opened(tab_idx)
}

// ── Named Layouts & Group Grid Controller Wiring ────────────────────────────

pub(super) fn wire_layouts(ctx: &Ctx) {
    ctx.ui.set_layouts_available(true);
    refresh_saved_layouts(&ctx.state);
    wire_open_save_layout(ctx);
    wire_commit_layout_name(ctx);
    wire_cancel_layout_name(ctx);
    wire_open_saved_layout(ctx);
    wire_open_group_in_split(ctx);
    wire_group_grid_confirm(ctx);
}

/// Refreshes the Launchpad saved-layouts list model from `app_state`.
pub(super) fn refresh_saved_layouts(state: &Rc<RefCell<State>>) {
    let st = state.borrow();
    refresh_saved_layouts_for_state(&st);
}

pub(super) fn refresh_saved_layouts_for_state(st: &State) {
    let layouts = match AppStateService::new(st.app_state.as_ref()).list_named_layouts() {
        Ok(list) => list,
        Err(e) => {
            tracing::warn!("list_named_layouts: {e}");
            Vec::new()
        }
    };
    let items: Vec<SavedLayoutItem> = layouts
        .into_iter()
        .map(|layout| SavedLayoutItem {
            name: SharedString::from(layout.name),
            meta: SharedString::from(pane_count_meta(count_snapshot_leaves(&layout.tab.panes))),
        })
        .collect();
    st.launchpad_saved_layouts_model.set_vec(items);
}

/// Returns all persisted named layouts for Command Palette listing.
pub(super) fn list_named_layouts_for_palette(st: &State) -> Vec<NamedLayout> {
    match AppStateService::new(st.app_state.as_ref()).list_named_layouts() {
        Ok(list) => list,
        Err(e) => {
            tracing::warn!("list_named_layouts: {e}");
            Vec::new()
        }
    }
}

/// Opens the Save Layout dialog for tab `tab_idx` (or refuses with a warning
/// toast when targeting Home or a tab with zero persistable panes).
pub(super) fn open_save_layout_dialog(state: &Rc<RefCell<State>>, ui: &AppWindow, tab_idx: usize) {
    let check = {
        let mut st = state.borrow_mut();
        match st.tabs.get(tab_idx) {
            None => None,
            Some(tab) if tab.is_empty => Some(Err("Cannot save layout from the Home tab.")),
            Some(tab) => match tab_to_layout_snapshot(tab) {
                Some(_) => {
                    let tab_num = tab.num;
                    let suggested = tab.effective_title();
                    st.pending_layout_dialog = Some(PendingLayoutDialogMode::Save { tab_num });
                    Some(Ok(suggested))
                }
                None => Some(Err(
                    "Cannot save layout: unsaved quick-connect sessions cannot be saved.",
                )),
            },
        }
    };
    let Some(result) = check else { return };
    match result {
        Err(msg) => {
            let (toast_model, toast_next_id) = {
                let st = state.borrow();
                (st.io.toast_model.clone(), st.io.toast_next_id.clone())
            };
            panes::push_toast_with_kind(&toast_model, &toast_next_id, msg.to_owned(), 2);
        }
        Ok(suggested) => {
            ui.invoke_dismiss_tab_list();
            ui.invoke_dismiss_session_actions();
            ui.invoke_rdp_release_keys();
            ui.set_layout_name_title(SharedString::from("Save layout"));
            ui.set_layout_name_placeholder(SharedString::from("e.g. Prod cluster"));
            ui.set_layout_name_action_label(SharedString::from("Save"));
            ui.set_layout_name_text(SharedString::from(suggested));
            ui.set_layout_name_error(SharedString::default());
            ui.set_layout_name_overwrite_pending(false);
            ui.set_layout_name_overwrite_message(SharedString::default());
            ui.set_layout_name_open(true);
            ui.set_layout_name_open_revision(ui.get_layout_name_open_revision().wrapping_add(1));
        }
    }
}

/// Opens the Rename Layout dialog prefilled with `old_name`.
pub(super) fn open_rename_layout_dialog(
    state: &Rc<RefCell<State>>,
    ui: &AppWindow,
    old_name: String,
) {
    {
        let mut st = state.borrow_mut();
        st.pending_layout_dialog = Some(PendingLayoutDialogMode::Rename {
            old_name: old_name.clone(),
        });
    }
    ui.invoke_dismiss_tab_list();
    ui.invoke_dismiss_session_actions();
    ui.invoke_rdp_release_keys();
    ui.set_layout_name_title(SharedString::from("Rename layout"));
    ui.set_layout_name_placeholder(SharedString::from("New layout name"));
    ui.set_layout_name_action_label(SharedString::from("Rename"));
    ui.set_layout_name_text(SharedString::from(old_name));
    ui.set_layout_name_error(SharedString::default());
    ui.set_layout_name_overwrite_pending(false);
    ui.set_layout_name_overwrite_message(SharedString::default());
    ui.set_layout_name_open(true);
    ui.set_layout_name_open_revision(ui.get_layout_name_open_revision().wrapping_add(1));
}

/// Opens a saved layout by `name` in a new tab (selecting it and dismissing
/// Settings/Palette cleanly).
pub(super) fn open_named_layout(
    state: &Rc<RefCell<State>>,
    tab_model: &Rc<VecModel<TabItem>>,
    ui: &AppWindow,
    name: &str,
) {
    let (layout_opt, hk_pending, kbd_pending, cert_pending, secrets, toast_model, toast_next_id) = {
        let st = state.borrow();
        let layout = AppStateService::new(st.app_state.as_ref())
            .list_named_layouts()
            .ok()
            .and_then(|list| list.into_iter().find(|l| l.name == name));
        (
            layout,
            st.hk_pending.clone(),
            st.kbd_pending.clone(),
            st.cert_pending.clone(),
            st.io.secrets.clone(),
            st.io.toast_model.clone(),
            st.io.toast_next_id.clone(),
        )
    };
    let Some(layout) = layout_opt else {
        panes::push_toast_with_kind(
            &toast_model,
            &toast_next_id,
            format!("Layout \"{name}\" was not found."),
            2,
        );
        return;
    };

    let weak = ui.as_weak();
    let mut open_ctx = LayoutOpenContext::new(format!("Open layout \"{name}\""));
    match open_tab_layout_snapshot(
        state,
        tab_model,
        ui,
        &weak,
        &hk_pending,
        &kbd_pending,
        &cert_pending,
        &secrets,
        &toast_model,
        &toast_next_id,
        &layout.tab,
        &mut open_ctx,
        true,
        true,
    ) {
        OpenTabOutcome::Opened(_) | OpenTabOutcome::Blocked => {}
        OpenTabOutcome::NoValidLeaves => {
            panes::push_toast_with_kind(
                &toast_model,
                &toast_next_id,
                format!("Layout \"{name}\" has no remaining connections to open."),
                2,
            );
        }
    }
}

/// Deletes a saved layout by `name`, refreshes Launchpad, and surfaces a toast.
pub(super) fn delete_named_layout(state: &Rc<RefCell<State>>, name: &str) {
    let (result, toast_model, toast_next_id) = {
        let st = state.borrow();
        let res = AppStateService::new(st.app_state.as_ref()).delete_named_layout(name);
        if res.is_ok() {
            refresh_saved_layouts_for_state(&st);
        }
        (res, st.io.toast_model.clone(), st.io.toast_next_id.clone())
    };
    match result {
        Ok(true) => {
            panes::push_toast_with_kind(
                &toast_model,
                &toast_next_id,
                format!("Deleted layout \"{name}\"."),
                1,
            );
        }
        Ok(false) => {
            panes::push_toast_with_kind(
                &toast_model,
                &toast_next_id,
                format!("Layout \"{name}\" was not found."),
                2,
            );
        }
        Err(e) => {
            super::push_error_toast(&toast_model, &toast_next_id, format_layout_error(&e));
        }
    }
}

/// Entry point for the tree group context menu's "Open all in split" action.
pub(super) fn request_open_group_in_split(
    state: &Rc<RefCell<State>>,
    tab_model: &Rc<VecModel<TabItem>>,
    ui: &AppWindow,
    group_id_raw: &str,
) {
    let Ok(group_id) = parse_group_id(group_id_raw) else {
        return;
    };
    let (group_name, conn_ids, toast_model, toast_next_id, execute_blocked) = {
        let st = state.borrow();
        let Some(group) = st.conn_tree.group_by_id(group_id.get()) else {
            return;
        };
        let ids = st.conn_tree.direct_child_connection_ids(group_id);
        (
            group.name.clone(),
            ids,
            st.io.toast_model.clone(),
            st.io.toast_next_id.clone(),
            sessions::agent_mode_execute_blocked(&st.agent_mode),
        )
    };

    if execute_blocked {
        tracing::warn!(
            group = %group_name,
            "agent mode: open-group-in-split blocked while automation is active without execute scope"
        );
        super::push_error_toast(
            &toast_model,
            &toast_next_id,
            format!("Open group \"{group_name}\": agent mode: execute scope not granted"),
        );
        return;
    }

    if conn_ids.is_empty() {
        panes::push_toast_with_kind(
            &toast_model,
            &toast_next_id,
            format!("Group \"{group_name}\" has no direct connections to open."),
            2,
        );
        return;
    }

    if conn_ids.len() <= MAX_PANES {
        open_group_grid_connections(state, tab_model, ui, &group_name, &conn_ids);
        return;
    }

    let count = conn_ids.len();
    let tabs_needed = count.div_ceil(MAX_PANES);
    let title = group_grid_confirm_title(count);
    let message = format!(
        "\"{group_name}\" has {count} direct connections. Opening all in split will create {tabs_needed} tabs (up to {MAX_PANES} panes per tab)."
    );
    {
        let mut st = state.borrow_mut();
        st.pending_group_grid_confirm = Some(PendingGroupGridConfirm {
            group_name,
            conn_ids,
        });
    }
    ui.invoke_rdp_release_keys();
    ui.set_group_grid_confirm_title(SharedString::from(title));
    ui.set_group_grid_confirm_message(SharedString::from(message));
    ui.set_group_grid_confirm_action_label(SharedString::from("Open"));
    ui.set_group_grid_confirm_open(true);
}

fn open_group_grid_connections(
    state: &Rc<RefCell<State>>,
    tab_model: &Rc<VecModel<TabItem>>,
    ui: &AppWindow,
    group_name: &str,
    conn_ids: &[ConnectionId],
) -> bool {
    let snapshots = build_group_grid_snapshots(conn_ids);
    if snapshots.is_empty() {
        return false;
    }
    let (hk_pending, kbd_pending, cert_pending, secrets, toast_model, toast_next_id) = {
        let st = state.borrow();
        (
            st.hk_pending.clone(),
            st.kbd_pending.clone(),
            st.cert_pending.clone(),
            st.io.secrets.clone(),
            st.io.toast_model.clone(),
            st.io.toast_next_id.clone(),
        )
    };
    let weak = ui.as_weak();
    let mut open_ctx = LayoutOpenContext::new(format!("Open group \"{group_name}\""));
    let last_idx = snapshots.len() - 1;
    let mut last_opened_tab = None;
    for (i, snap) in snapshots.iter().enumerate() {
        let is_last = i == last_idx;
        match open_tab_layout_snapshot(
            state,
            tab_model,
            ui,
            &weak,
            &hk_pending,
            &kbd_pending,
            &cert_pending,
            &secrets,
            &toast_model,
            &toast_next_id,
            snap,
            &mut open_ctx,
            is_last,
            false,
        ) {
            OpenTabOutcome::Opened(idx) => {
                last_opened_tab = Some(idx);
            }
            OpenTabOutcome::Blocked => {
                // Stop immediately on execute-gate refusal (1 toast already emitted).
                break;
            }
            OpenTabOutcome::NoValidLeaves => {}
        }
    }
    if let Some(idx) = last_opened_tab {
        // Ensure the last opened tab is selected and persisted once all chunks are open.
        if state.borrow().active != idx {
            tabs::select_tab(state, ui, idx as i32);
        } else {
            startup::persist_session_tabs(state);
        }
        true
    } else {
        false
    }
}

fn wire_open_save_layout(ctx: &Ctx) {
    ctx.ui.on_open_save_layout({
        let state = ctx.state.clone();
        let weak = ctx.ui.as_weak();
        move |tab_idx| {
            let Some(ui) = weak.upgrade() else { return };
            let idx = if tab_idx < 0 {
                state.borrow().active
            } else {
                tab_idx as usize
            };
            open_save_layout_dialog(&state, &ui, idx);
        }
    });
}

fn wire_commit_layout_name(ctx: &Ctx) {
    ctx.ui.on_commit_layout_name({
        let state = ctx.state.clone();
        let weak = ctx.ui.as_weak();
        move |raw_name, overwrite| {
            let Some(ui) = weak.upgrade() else { return };
            let mode = state.borrow().pending_layout_dialog.clone();
            let Some(mode) = mode else {
                ui.invoke_dismiss_layout_name_dialog();
                return;
            };
            match mode {
                PendingLayoutDialogMode::Save { tab_num } => {
                    let (save_res, toast_model, toast_next_id) = {
                        let st = state.borrow();
                        let tab_snap = st
                            .tabs
                            .iter()
                            .find(|t| t.num == tab_num)
                            .and_then(tab_to_layout_snapshot);
                        let res = match tab_snap {
                            None => Err(LayoutError::NotFound("tab".to_owned())),
                            Some(tab) => {
                                let svc = AppStateService::new(st.app_state.as_ref());
                                svc.save_named_layout(
                                    NamedLayout {
                                        name: raw_name.to_string(),
                                        tab,
                                    },
                                    overwrite,
                                )
                            }
                        };
                        if res.is_ok() {
                            refresh_saved_layouts_for_state(&st);
                        }
                        (res, st.io.toast_model.clone(), st.io.toast_next_id.clone())
                    };
                    match save_res {
                        Ok(()) => {
                            state.borrow_mut().pending_layout_dialog = None;
                            ui.set_layout_name_error(SharedString::default());
                            ui.set_layout_name_overwrite_pending(false);
                            ui.set_layout_name_overwrite_message(SharedString::default());
                            ui.invoke_dismiss_layout_name_dialog();
                            let trimmed = raw_name.trim();
                            panes::push_toast_with_kind(
                                &toast_model,
                                &toast_next_id,
                                format!("Saved layout \"{trimmed}\"."),
                                1,
                            );
                            tabs::defer_focus_active_session(&ui);
                        }
                        Err(LayoutError::DuplicateName(existing)) => {
                            ui.set_layout_name_error(SharedString::default());
                            ui.set_layout_name_overwrite_pending(true);
                            ui.set_layout_name_overwrite_message(SharedString::from(format!(
                                "Overwrite existing layout '{existing}'?"
                            )));
                        }
                        Err(err) => {
                            ui.set_layout_name_overwrite_pending(false);
                            ui.set_layout_name_overwrite_message(SharedString::default());
                            ui.set_layout_name_error(SharedString::from(format_layout_error(&err)));
                        }
                    }
                }
                PendingLayoutDialogMode::Rename { old_name } => {
                    let (rename_res, toast_model, toast_next_id) = {
                        let st = state.borrow();
                        let svc = AppStateService::new(st.app_state.as_ref());
                        let res = svc.rename_named_layout(&old_name, raw_name.as_str());
                        if res.is_ok() {
                            refresh_saved_layouts_for_state(&st);
                        }
                        (res, st.io.toast_model.clone(), st.io.toast_next_id.clone())
                    };
                    match rename_res {
                        Ok(()) => {
                            state.borrow_mut().pending_layout_dialog = None;
                            ui.set_layout_name_error(SharedString::default());
                            ui.set_layout_name_overwrite_pending(false);
                            ui.set_layout_name_overwrite_message(SharedString::default());
                            ui.invoke_dismiss_layout_name_dialog();
                            let trimmed = raw_name.trim();
                            panes::push_toast_with_kind(
                                &toast_model,
                                &toast_next_id,
                                format!("Renamed layout to \"{trimmed}\"."),
                                1,
                            );
                            tabs::defer_focus_active_session(&ui);
                        }
                        Err(err) => {
                            ui.set_layout_name_error(SharedString::from(format_layout_error(&err)));
                        }
                    }
                }
            }
        }
    });
}

fn wire_cancel_layout_name(ctx: &Ctx) {
    ctx.ui.on_cancel_layout_name({
        let state = ctx.state.clone();
        let weak = ctx.ui.as_weak();
        move || {
            state.borrow_mut().pending_layout_dialog = None;
            if let Some(ui) = weak.upgrade() {
                ui.set_layout_name_error(SharedString::default());
                ui.set_layout_name_overwrite_pending(false);
                ui.set_layout_name_overwrite_message(SharedString::default());
                ui.invoke_dismiss_layout_name_dialog();
                tabs::defer_focus_active_session(&ui);
            }
        }
    });
}

fn wire_open_saved_layout(ctx: &Ctx) {
    ctx.ui.on_open_saved_layout({
        let state = ctx.state.clone();
        let tab_model = ctx.tab_model.clone();
        let weak = ctx.ui.as_weak();
        move |name| {
            let Some(ui) = weak.upgrade() else { return };
            open_named_layout(&state, &tab_model, &ui, name.as_str());
        }
    });
}

fn wire_open_group_in_split(ctx: &Ctx) {
    ctx.ui.on_open_group_in_split({
        let state = ctx.state.clone();
        let tab_model = ctx.tab_model.clone();
        let weak = ctx.ui.as_weak();
        move |group_id| {
            let Some(ui) = weak.upgrade() else { return };
            request_open_group_in_split(&state, &tab_model, &ui, group_id.as_str());
        }
    });
}

fn wire_group_grid_confirm(ctx: &Ctx) {
    ctx.ui.on_group_grid_confirm_accept({
        let state = ctx.state.clone();
        let tab_model = ctx.tab_model.clone();
        let weak = ctx.ui.as_weak();
        move || {
            let Some(ui) = weak.upgrade() else { return };
            let pending = state.borrow_mut().pending_group_grid_confirm.take();
            ui.set_group_grid_confirm_open(false);
            let opened = if let Some(pending) = pending {
                open_group_grid_connections(
                    &state,
                    &tab_model,
                    &ui,
                    &pending.group_name,
                    &pending.conn_ids,
                )
            } else {
                false
            };
            if !opened {
                tabs::defer_focus_active_session(&ui);
            }
        }
    });

    ctx.ui.on_group_grid_confirm_cancel({
        let state = ctx.state.clone();
        let weak = ctx.ui.as_weak();
        move || {
            state.borrow_mut().pending_group_grid_confirm = None;
            if let Some(ui) = weak.upgrade() {
                ui.set_group_grid_confirm_open(false);
                tabs::defer_focus_active_session(&ui);
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: i64) -> ConnectionId {
        ConnectionId::new(n)
    }

    #[test]
    fn pane_classification_follows_memo_section_5() {
        // Saved remote & saved local -> Connection(id)
        assert_eq!(
            pane_to_session_tab_entry(Some(id(7)), true),
            Some(SessionTabEntry::Connection(id(7)))
        );
        assert_eq!(
            pane_to_session_tab_entry(Some(id(8)), false),
            Some(SessionTabEntry::Connection(id(8)))
        );
        // Genuine local shell -> Local
        assert_eq!(
            pane_to_session_tab_entry(None, false),
            Some(SessionTabEntry::Local)
        );
        // Unsaved remote quick-connect -> omitted!
        assert_eq!(pane_to_session_tab_entry(None, true), None);
        // Invalid non-positive id -> omitted
        assert_eq!(pane_to_session_tab_entry(Some(id(0)), true), None);
    }

    #[test]
    fn round_trip_3_pane_mixed_tree_preserves_rects_dividers_and_focus() {
        let mut group = PaneGroup::single();
        let p1 = group.split_at(0, PaneLayout::HSplit, Side::After).unwrap();
        let p2 = group.split_at(p1, PaneLayout::VSplit, Side::After).unwrap();
        assert_eq!((p1, p2), (1, 2));
        assert!(group.resize_split(0, 0.35));
        assert!(group.resize_split(1, 0.65));
        group.set_focused(2);

        let entries = vec![
            Some(SessionTabEntry::Connection(id(10))),
            Some(SessionTabEntry::Local),
            Some(SessionTabEntry::Connection(id(20))),
        ];
        let snap = tab_shape_to_layout_snapshot(&group.to_shape(), &entries).unwrap();
        assert_eq!(snap.focused, 2);

        let (shape_back, entries_back) = layout_snapshot_to_shape(&snap).unwrap();
        let restored = PaneGroup::from_shape(&shape_back).unwrap();
        assert_eq!(restored.focused(), group.focused());
        assert_eq!(restored.rects(), group.rects());
        assert_eq!(restored.dividers(), group.dividers());
        assert_eq!(
            entries_back,
            vec![
                SessionTabEntry::Connection(id(10)),
                SessionTabEntry::Local,
                SessionTabEntry::Connection(id(20)),
            ]
        );
    }

    #[test]
    fn quick_connect_remote_omission_collapses_parent_and_adjusts_focus() {
        // 3 panes: [0 (conn 1) | [1 (quick-connect remote -> None) / 2 (Local)]]
        let mut group = PaneGroup::single();
        let p1 = group.split_at(0, PaneLayout::HSplit, Side::After).unwrap();
        let p2 = group.split_at(p1, PaneLayout::VSplit, Side::After).unwrap();
        assert_eq!((p1, p2), (1, 2));
        group.set_focused(2);

        let entries = vec![
            Some(SessionTabEntry::Connection(id(1))),
            None, // unsaved remote quick-connect
            Some(SessionTabEntry::Local),
        ];
        let snap = tab_shape_to_layout_snapshot(&group.to_shape(), &entries).unwrap();
        assert_eq!(count_snapshot_leaves(&snap.panes), 2);
        assert_eq!(snap.focused, 1); // old pane 2 is now dense index 1
        assert_eq!(
            snap.panes,
            PaneTreeSnapshot::Split {
                dir: SplitDir::Right,
                ratio: 0.5,
                first: Box::new(PaneTreeSnapshot::Leaf(SessionTabEntry::Connection(id(1)))),
                second: Box::new(PaneTreeSnapshot::Leaf(SessionTabEntry::Local)),
            }
        );

        // If the omitted pane was focused, focus falls back to 0.
        group.set_focused(1);
        let snap2 = tab_shape_to_layout_snapshot(&group.to_shape(), &entries).unwrap();
        assert_eq!(snap2.focused, 0);

        // If ALL panes are unsaved remote quick-connects, tab is omitted.
        let none_entries = vec![None, None, None];
        assert!(tab_shape_to_layout_snapshot(&group.to_shape(), &none_entries).is_none());
    }

    #[test]
    fn prune_missing_connections_collapses_siblings_and_skips_all_deleted() {
        let snap = TabLayoutSnapshot {
            panes: PaneTreeSnapshot::Split {
                dir: SplitDir::Right,
                ratio: 0.4,
                first: Box::new(PaneTreeSnapshot::Leaf(SessionTabEntry::Connection(id(1)))),
                second: Box::new(PaneTreeSnapshot::Split {
                    dir: SplitDir::Down,
                    ratio: 0.6,
                    first: Box::new(PaneTreeSnapshot::Leaf(SessionTabEntry::Connection(id(2)))),
                    second: Box::new(PaneTreeSnapshot::Leaf(SessionTabEntry::Connection(id(3)))),
                }),
            },
            focused: 2, // conn 3
        };

        // Delete conn 2 -> conn 3 takes the whole right half and stays focused (index 1).
        let pruned = prune_missing_connections(&snap, |cid| cid != id(2)).unwrap();
        assert_eq!(pruned.focused, 1);
        assert_eq!(
            pruned.panes,
            PaneTreeSnapshot::Split {
                dir: SplitDir::Right,
                ratio: 0.4,
                first: Box::new(PaneTreeSnapshot::Leaf(SessionTabEntry::Connection(id(1)))),
                second: Box::new(PaneTreeSnapshot::Leaf(SessionTabEntry::Connection(id(3)))),
            }
        );

        // Delete all connections -> returns None.
        assert!(prune_missing_connections(&snap, |_| false).is_none());
    }

    #[test]
    fn group_grid_snapshots_chunk_1_6_7_13_in_tree_order() {
        for (n, expected_tabs, expected_counts) in [
            (0usize, 0usize, vec![]),
            (1, 1, vec![1usize]),
            (4, 1, vec![4]),
            (5, 1, vec![5]),
            (6, 1, vec![6]),
            (7, 2, vec![6, 1]),
            (13, 3, vec![6, 6, 1]),
        ] {
            let ids: Vec<ConnectionId> = (1..=(n as i64)).map(id).collect();
            let snaps = build_group_grid_snapshots(&ids);
            assert_eq!(snaps.len(), expected_tabs, "n={n}");
            let counts: Vec<usize> = snaps
                .iter()
                .map(|s| count_snapshot_leaves(&s.panes))
                .collect();
            assert_eq!(counts, expected_counts, "n={n}");

            // Verify every snapshot converts cleanly via PaneGroup::from_shape
            // and preserves exact tree order across all chunks.
            let mut seen_ids = Vec::new();
            for snap in &snaps {
                let (shape, entries) = layout_snapshot_to_shape(snap).unwrap();
                let group = PaneGroup::from_shape(&shape).unwrap();
                assert_eq!(group.count(), entries.len());
                assert_eq!(group.focused(), 0);
                for entry in entries {
                    let SessionTabEntry::Connection(cid) = entry else {
                        panic!("expected connection entry");
                    };
                    seen_ids.push(cid);
                }
            }
            assert_eq!(seen_ids, ids, "tree order preserved for n={n}");
        }

        // Verify 6-pane grid is exact 3x2 (w=1/3, h=1/2).
        let six_ids: Vec<ConnectionId> = (1..=6).map(id).collect();
        let snap6 = &build_group_grid_snapshots(&six_ids)[0];
        let (shape6, _) = layout_snapshot_to_shape(snap6).unwrap();
        let g6 = PaneGroup::from_shape(&shape6).unwrap();
        for rect in g6.rects() {
            assert!((rect.w - (1.0 / 3.0)).abs() < 1e-4, "rect={rect:?}");
            assert!((rect.h - 0.5).abs() < 1e-4, "rect={rect:?}");
        }
    }

    #[test]
    fn group_grid_confirm_title_formats_exact_copy() {
        assert_eq!(group_grid_confirm_title(7), "Open 7 connections in 2 tabs?");
        assert_eq!(
            group_grid_confirm_title(13),
            "Open 13 connections in 3 tabs?"
        );
    }

    #[test]
    fn swapped_leaf_ids_round_trip_through_prune_and_from_shape() {
        // Start with 3 panes: [0 | [1 / 2]] then swap leaves so leaf IDs are
        // permuted relative to left-to-right pre-order: [2 | [0 / 1]].
        let mut group = PaneGroup::single();
        let p1 = group.split_at(0, PaneLayout::HSplit, Side::After).unwrap();
        let p2 = group.split_at(p1, PaneLayout::VSplit, Side::After).unwrap();
        assert_eq!((p1, p2), (1, 2));
        assert!(group.resize_split(0, 0.35));
        assert!(group.resize_split(1, 0.65));
        assert!(group.swap(0, 2));
        assert!(group.swap(1, 2));
        // Now tree leaves in pre-order are: left=1, top-right=2, bottom-right=0.
        // Focus leaf 0 (bottom-right), which holds Connection(10).
        group.set_focused(0);

        let entries = vec![
            Some(SessionTabEntry::Connection(id(10))), // leaf 0 (bottom-right)
            Some(SessionTabEntry::Connection(id(20))), // leaf 1 (left)
            Some(SessionTabEntry::Local),              // leaf 2 (top-right)
        ];

        let orig_rects = group.rects();
        let orig_focused_rect = orig_rects[group.focused()];
        let expected_by_rect: Vec<(cm_session::PaneRect, SessionTabEntry)> = vec![
            (orig_rects[1], SessionTabEntry::Connection(id(20))),
            (orig_rects[2], SessionTabEntry::Local),
            (orig_rects[0], SessionTabEntry::Connection(id(10))),
        ];

        // Round-trip: PaneGroupShape -> TabLayoutSnapshot -> prune_missing_connections -> PaneGroup::from_shape.
        let snap = tab_shape_to_layout_snapshot(&group.to_shape(), &entries).unwrap();
        let pruned = prune_missing_connections(&snap, |cid| cid == id(10) || cid == id(20))
            .expect("all connections exist");
        let (shape_back, entries_back) = layout_snapshot_to_shape(&pruned).unwrap();
        let restored = PaneGroup::from_shape(&shape_back).unwrap();

        assert_eq!(restored.count(), 3);
        assert_eq!(restored.dividers(), group.dividers());
        let restored_rects = restored.rects();
        let restored_focused_rect = restored_rects[restored.focused()];
        assert!((restored_focused_rect.x - orig_focused_rect.x).abs() < 1e-4);
        assert!((restored_focused_rect.y - orig_focused_rect.y).abs() < 1e-4);
        assert!((restored_focused_rect.w - orig_focused_rect.w).abs() < 1e-4);
        assert!((restored_focused_rect.h - orig_focused_rect.h).abs() < 1e-4);
        assert_eq!(
            entries_back[restored.focused()],
            SessionTabEntry::Connection(id(10))
        );

        for (i, (expected_rect, expected_entry)) in expected_by_rect.iter().enumerate() {
            let r = restored_rects[i];
            assert!((r.x - expected_rect.x).abs() < 1e-4);
            assert!((r.y - expected_rect.y).abs() < 1e-4);
            assert!((r.w - expected_rect.w).abs() < 1e-4);
            assert!((r.h - expected_rect.h).abs() < 1e-4);
            assert_eq!(&entries_back[i], expected_entry);
        }

        // Also prune the left pane (conn 20) and confirm bottom-right (conn 10) stays focused
        // while [Local / conn 10] expands to full width.
        let pruned_left = prune_missing_connections(&snap, |cid| cid == id(10)).unwrap();
        let (shape_pruned, entries_pruned) = layout_snapshot_to_shape(&pruned_left).unwrap();
        let restored_pruned = PaneGroup::from_shape(&shape_pruned).unwrap();
        assert_eq!(restored_pruned.count(), 2);
        assert_eq!(restored_pruned.focused(), 1);
        assert_eq!(entries_pruned[0], SessionTabEntry::Local);
        assert_eq!(entries_pruned[1], SessionTabEntry::Connection(id(10)));
        assert!((restored_pruned.rects()[1].w - 1.0).abs() < 1e-4);
    }
}
