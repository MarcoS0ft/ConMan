//! Pure drop-target resolution, bounded cycle checking, and deterministic sort
//! assignment for P14.14 Slice (b) connection-tree drag-and-drop.
//!
//! Compiled unconditionally (native + `wasm32`) and kept free of Slint window
//! handles and repository/controller state so both `controller::tree_ctl` and
//! `application_ui::workspace` share one single source of truth that can be
//! exhaustively unit-tested without a window.

use cm_core::{Connection, ConnectionId, Group, GroupId};

use crate::ConnRow;
use crate::domain_ui_id::{parse_connection_id, parse_group_id};

/// Maximum ancestor walk depth matching `crate::tree::MAX_DEPTH`.
const MAX_GROUP_DEPTH: usize = 64;

/// Top and bottom band fraction (25% each) on a group row that targets
/// before/after sibling insertion; the middle 50% (`[0.25, 0.75]`) targets
/// moving into that group.
const GROUP_EDGE_BAND: f32 = 0.25;

/// Bounded ancestor/descendant cycle check for group moves.
///
/// Walks upward from `candidate_parent_id` with a strict iteration bound
/// (`groups.len().min(MAX_GROUP_DEPTH) + 1`) so malformed cycles in input can
/// never loop forever. Returns `true` if `candidate_parent_id == dragged_group_id`,
/// if any ancestor equals `dragged_group_id`, or if the walk bound is exhausted
/// (fail-closed).
pub(crate) fn is_group_self_or_descendant(
    groups: &[Group],
    dragged_group_id: GroupId,
    candidate_parent_id: GroupId,
) -> bool {
    let max_steps = groups.len().min(MAX_GROUP_DEPTH).saturating_add(1);
    let mut current = candidate_parent_id;
    for _ in 0..max_steps {
        if current == dragged_group_id {
            return true;
        }
        let Some(group) = groups.iter().find(|g| g.id == current) else {
            return false;
        };
        let Some(parent) = group.parent_id else {
            return false;
        };
        current = parent;
    }
    true
}

/// Resolved logical drop target within the flattened connection tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TreeDropTarget {
    /// Insert immediately before the row at this flat index (same parent).
    BeforeRow(usize),
    /// Insert immediately after the row at this flat index (same parent).
    AfterRow(usize),
    /// Append into the group row at this flat index (`next_sort_in_group`).
    IntoGroup(usize),
    /// Append to the end of root-level items (below the last visible row).
    IntoRootEnd,
}

/// Visual indicator state derived from resolving a pointer Y in the tree list.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct TreeDropIndicator {
    pub(crate) target: Option<TreeDropTarget>,
    /// Whether the horizontal insertion line should be shown.
    pub(crate) line_visible: bool,
    /// Insertion line Y coordinate in tree content logical px.
    pub(crate) line_y: f32,
    /// Flat row index of the highlighted destination group, or `-1` when none.
    pub(crate) group_index: i32,
}

impl TreeDropIndicator {
    pub(crate) const fn none() -> Self {
        Self {
            target: None,
            line_visible: false,
            line_y: 0.0,
            group_index: -1,
        }
    }
}

/// Single connection parent/sort update produced by [`plan_tree_drop`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ConnectionMove {
    pub(crate) id: ConnectionId,
    pub(crate) group_id: Option<GroupId>,
    pub(crate) sort: i64,
}

/// Single group parent/sort update produced by [`plan_tree_drop`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct GroupMove {
    pub(crate) id: GroupId,
    pub(crate) parent_id: Option<GroupId>,
    pub(crate) sort: i64,
}

/// Concrete repository/workspace mutations computed for a tree drag drop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TreeMovePlan {
    Connections(Vec<ConnectionMove>),
    Groups(Vec<GroupMove>),
}

/// Pure equivalent of `ConnectionTree::next_sort_in_group`: returns one past
/// the maximum `sort` of all connections and groups directly under `parent_id`
/// (or `0` when empty).
pub(crate) fn next_sort_in_group(
    connections: &[Connection],
    groups: &[Group],
    parent_id: Option<GroupId>,
) -> i64 {
    connections
        .iter()
        .filter(|c| c.group_id == parent_id)
        .map(|c| c.sort)
        .chain(
            groups
                .iter()
                .filter(|g| g.parent_id == parent_id)
                .map(|g| g.sort),
        )
        .max()
        .map(|m| m.saturating_add(1))
        .unwrap_or(0)
}

/// Return the flat index of the last visible descendant of `group_row_idx`
/// (or `group_row_idx` itself when collapsed or empty).
fn subtree_end_index(rows: &[ConnRow], group_row_idx: usize) -> usize {
    let base_depth = rows[group_row_idx].depth;
    let mut end = group_row_idx;
    for (idx, row) in rows.iter().enumerate().skip(group_row_idx + 1) {
        if row.depth > base_depth {
            end = idx;
        } else {
            break;
        }
    }
    end
}

/// Resolve pointer Y (in tree content logical px) into a validated
/// [`TreeDropTarget`] and its exact visual indicator state.
///
/// Every candidate target is validated through [`plan_tree_drop`] so a visible
/// insertion line or group highlight is guaranteed to commit a real change on
/// drop (never a no-op or an invalid self/descendant group cycle).
pub(crate) fn resolve_tree_drop_target(
    rows: &[ConnRow],
    groups: &[Group],
    connections: &[Connection],
    dragged_idx: usize,
    pointer_y: f32,
    row_height: f32,
) -> TreeDropIndicator {
    if rows.is_empty()
        || dragged_idx >= rows.len()
        || !pointer_y.is_finite()
        || !row_height.is_finite()
        || row_height <= 0.0
        || pointer_y < 0.0
    {
        return TreeDropIndicator::none();
    }

    let dragged = &rows[dragged_idx];
    let total_h = rows.len() as f32 * row_height;

    if pointer_y >= total_h {
        let target = TreeDropTarget::IntoRootEnd;
        return if plan_tree_drop(rows, groups, connections, dragged_idx, target).is_some() {
            TreeDropIndicator {
                target: Some(target),
                line_visible: true,
                line_y: total_h,
                group_index: -1,
            }
        } else {
            TreeDropIndicator::none()
        };
    }

    let row_idx = ((pointer_y / row_height).floor() as usize).min(rows.len() - 1);
    let local_frac = ((pointer_y - row_idx as f32 * row_height) / row_height).clamp(0.0, 1.0);
    let hovered = &rows[row_idx];

    if !dragged.is_group {
        if hovered.is_group {
            let target = TreeDropTarget::IntoGroup(row_idx);
            return if plan_tree_drop(rows, groups, connections, dragged_idx, target).is_some() {
                TreeDropIndicator {
                    target: Some(target),
                    line_visible: false,
                    line_y: 0.0,
                    group_index: row_idx as i32,
                }
            } else {
                TreeDropIndicator::none()
            };
        }

        if row_idx == dragged_idx {
            return TreeDropIndicator::none();
        }
        let (target, line_y) = if local_frac < 0.5 {
            (
                TreeDropTarget::BeforeRow(row_idx),
                row_idx as f32 * row_height,
            )
        } else {
            (
                TreeDropTarget::AfterRow(row_idx),
                (row_idx + 1) as f32 * row_height,
            )
        };
        return if plan_tree_drop(rows, groups, connections, dragged_idx, target).is_some() {
            TreeDropIndicator {
                target: Some(target),
                line_visible: true,
                line_y,
                group_index: -1,
            }
        } else {
            TreeDropIndicator::none()
        };
    }

    // Dragging a group row.
    if !hovered.is_group {
        return TreeDropIndicator::none();
    }
    let Ok(dragged_gid) = parse_group_id(dragged.id.as_str()) else {
        return TreeDropIndicator::none();
    };
    let Ok(hovered_gid) = parse_group_id(hovered.id.as_str()) else {
        return TreeDropIndicator::none();
    };
    if is_group_self_or_descendant(groups, dragged_gid, hovered_gid) {
        return TreeDropIndicator::none();
    }

    if local_frac < GROUP_EDGE_BAND {
        let target = TreeDropTarget::BeforeRow(row_idx);
        if plan_tree_drop(rows, groups, connections, dragged_idx, target).is_some() {
            TreeDropIndicator {
                target: Some(target),
                line_visible: true,
                line_y: row_idx as f32 * row_height,
                group_index: -1,
            }
        } else {
            TreeDropIndicator::none()
        }
    } else if local_frac > 1.0 - GROUP_EDGE_BAND {
        let target = TreeDropTarget::AfterRow(row_idx);
        if plan_tree_drop(rows, groups, connections, dragged_idx, target).is_some() {
            let line_row = subtree_end_index(rows, row_idx) + 1;
            TreeDropIndicator {
                target: Some(target),
                line_visible: true,
                line_y: line_row as f32 * row_height,
                group_index: -1,
            }
        } else {
            TreeDropIndicator::none()
        }
    } else {
        let target = TreeDropTarget::IntoGroup(row_idx);
        if plan_tree_drop(rows, groups, connections, dragged_idx, target).is_some() {
            TreeDropIndicator {
                target: Some(target),
                line_visible: false,
                line_y: 0.0,
                group_index: row_idx as i32,
            }
        } else {
            TreeDropIndicator::none()
        }
    }
}

/// Compute the minimal deterministic parent/sort updates for dropping
/// `rows[dragged_idx]` onto `target`. Returns `None` if the drop is invalid
/// or a no-op.
pub(crate) fn plan_tree_drop(
    rows: &[ConnRow],
    groups: &[Group],
    connections: &[Connection],
    dragged_idx: usize,
    target: TreeDropTarget,
) -> Option<TreeMovePlan> {
    let dragged = rows.get(dragged_idx)?;
    if !dragged.is_group {
        let cid = parse_connection_id(dragged.id.as_str()).ok()?;
        let dragged_conn = connections.iter().find(|c| c.id == cid)?;
        plan_connection_drop(rows, groups, connections, dragged_conn, target)
    } else {
        let gid = parse_group_id(dragged.id.as_str()).ok()?;
        let dragged_group = groups.iter().find(|g| g.id == gid)?;
        plan_group_drop(rows, groups, connections, dragged_group, target)
    }
}

fn plan_connection_drop(
    rows: &[ConnRow],
    groups: &[Group],
    connections: &[Connection],
    dragged: &Connection,
    target: TreeDropTarget,
) -> Option<TreeMovePlan> {
    match target {
        TreeDropTarget::IntoGroup(row_idx) => {
            let hovered = rows.get(row_idx)?;
            if !hovered.is_group {
                return None;
            }
            let dest_gid = parse_group_id(hovered.id.as_str()).ok()?;
            if !groups.iter().any(|g| g.id == dest_gid) {
                return None;
            }
            if dragged.group_id == Some(dest_gid) {
                return None;
            }
            let sort = next_sort_in_group(connections, groups, Some(dest_gid));
            Some(TreeMovePlan::Connections(vec![ConnectionMove {
                id: dragged.id,
                group_id: Some(dest_gid),
                sort,
            }]))
        }
        TreeDropTarget::IntoRootEnd => {
            let mut root_conns: Vec<&Connection> = connections
                .iter()
                .filter(|c| c.group_id.is_none())
                .collect();
            root_conns.sort_by_key(|c| (c.sort, c.id.get()));

            if dragged.group_id.is_none() {
                if root_conns.last().is_some_and(|c| c.id == dragged.id) {
                    return None;
                }
                let mut ordered: Vec<ConnectionId> = root_conns
                    .iter()
                    .map(|c| c.id)
                    .filter(|&id| id != dragged.id)
                    .collect();
                ordered.push(dragged.id);
                let moves = connection_sort_diffs(&root_conns, dragged, None, &ordered);
                if moves.is_empty() {
                    None
                } else {
                    Some(TreeMovePlan::Connections(moves))
                }
            } else {
                let sort = next_sort_in_group(connections, groups, None);
                Some(TreeMovePlan::Connections(vec![ConnectionMove {
                    id: dragged.id,
                    group_id: None,
                    sort,
                }]))
            }
        }
        TreeDropTarget::BeforeRow(row_idx) | TreeDropTarget::AfterRow(row_idx) => {
            let hovered = rows.get(row_idx)?;
            if hovered.is_group {
                return None;
            }
            let anchor_id = parse_connection_id(hovered.id.as_str()).ok()?;
            if anchor_id == dragged.id {
                return None;
            }
            let anchor = connections.iter().find(|c| c.id == anchor_id)?;
            let dest_group = anchor.group_id;

            let mut siblings: Vec<&Connection> = connections
                .iter()
                .filter(|c| c.group_id == dest_group)
                .collect();
            siblings.sort_by_key(|c| (c.sort, c.id.get()));

            let original: Vec<ConnectionId> = siblings.iter().map(|c| c.id).collect();
            let mut ordered: Vec<ConnectionId> = original
                .iter()
                .copied()
                .filter(|&id| id != dragged.id)
                .collect();
            let anchor_pos = ordered.iter().position(|&id| id == anchor_id)?;
            let insert_pos = match target {
                TreeDropTarget::BeforeRow(_) => anchor_pos,
                TreeDropTarget::AfterRow(_) => anchor_pos + 1,
                _ => return None,
            };
            ordered.insert(insert_pos, dragged.id);

            if dragged.group_id == dest_group && ordered == original {
                return None;
            }

            let moves = connection_sort_diffs(&siblings, dragged, dest_group, &ordered);
            if moves.is_empty() {
                None
            } else {
                Some(TreeMovePlan::Connections(moves))
            }
        }
    }
}

fn connection_sort_diffs(
    dest_siblings: &[&Connection],
    dragged: &Connection,
    dest_group: Option<GroupId>,
    ordered: &[ConnectionId],
) -> Vec<ConnectionMove> {
    let mut moves = Vec::new();
    for (pos, &id) in ordered.iter().enumerate() {
        let Ok(sort) = i64::try_from(pos) else {
            return Vec::new();
        };
        let (old_group, old_sort) = if id == dragged.id {
            (dragged.group_id, dragged.sort)
        } else if let Some(existing) = dest_siblings.iter().find(|c| c.id == id) {
            (existing.group_id, existing.sort)
        } else {
            continue;
        };
        if old_group != dest_group || old_sort != sort {
            moves.push(ConnectionMove {
                id,
                group_id: dest_group,
                sort,
            });
        }
    }
    moves
}

fn plan_group_drop(
    rows: &[ConnRow],
    groups: &[Group],
    connections: &[Connection],
    dragged: &Group,
    target: TreeDropTarget,
) -> Option<TreeMovePlan> {
    match target {
        TreeDropTarget::IntoGroup(row_idx) => {
            let hovered = rows.get(row_idx)?;
            if !hovered.is_group {
                return None;
            }
            let dest_gid = parse_group_id(hovered.id.as_str()).ok()?;
            if !groups.iter().any(|g| g.id == dest_gid) {
                return None;
            }
            if is_group_self_or_descendant(groups, dragged.id, dest_gid) {
                return None;
            }
            if dragged.parent_id == Some(dest_gid) {
                return None;
            }
            let sort = next_sort_in_group(connections, groups, Some(dest_gid));
            Some(TreeMovePlan::Groups(vec![GroupMove {
                id: dragged.id,
                parent_id: Some(dest_gid),
                sort,
            }]))
        }
        TreeDropTarget::IntoRootEnd => {
            let mut root_groups: Vec<&Group> =
                groups.iter().filter(|g| g.parent_id.is_none()).collect();
            root_groups.sort_by_key(|g| (g.sort, g.id.get()));

            if dragged.parent_id.is_none() {
                if root_groups.last().is_some_and(|g| g.id == dragged.id) {
                    return None;
                }
                let mut ordered: Vec<GroupId> = root_groups
                    .iter()
                    .map(|g| g.id)
                    .filter(|&id| id != dragged.id)
                    .collect();
                ordered.push(dragged.id);
                let moves = group_sort_diffs(&root_groups, dragged, None, &ordered);
                if moves.is_empty() {
                    None
                } else {
                    Some(TreeMovePlan::Groups(moves))
                }
            } else {
                let sort = next_sort_in_group(connections, groups, None);
                Some(TreeMovePlan::Groups(vec![GroupMove {
                    id: dragged.id,
                    parent_id: None,
                    sort,
                }]))
            }
        }
        TreeDropTarget::BeforeRow(row_idx) | TreeDropTarget::AfterRow(row_idx) => {
            let hovered = rows.get(row_idx)?;
            if !hovered.is_group {
                return None;
            }
            let anchor_id = parse_group_id(hovered.id.as_str()).ok()?;
            if is_group_self_or_descendant(groups, dragged.id, anchor_id) {
                return None;
            }
            let anchor = groups.iter().find(|g| g.id == anchor_id)?;
            let dest_parent = anchor.parent_id;
            if let Some(dp) = dest_parent
                && is_group_self_or_descendant(groups, dragged.id, dp)
            {
                return None;
            }

            let mut siblings: Vec<&Group> = groups
                .iter()
                .filter(|g| g.parent_id == dest_parent)
                .collect();
            siblings.sort_by_key(|g| (g.sort, g.id.get()));

            let original: Vec<GroupId> = siblings.iter().map(|g| g.id).collect();
            let mut ordered: Vec<GroupId> = original
                .iter()
                .copied()
                .filter(|&id| id != dragged.id)
                .collect();
            let anchor_pos = ordered.iter().position(|&id| id == anchor_id)?;
            let insert_pos = match target {
                TreeDropTarget::BeforeRow(_) => anchor_pos,
                TreeDropTarget::AfterRow(_) => anchor_pos + 1,
                _ => return None,
            };
            ordered.insert(insert_pos, dragged.id);

            if dragged.parent_id == dest_parent && ordered == original {
                return None;
            }

            let moves = group_sort_diffs(&siblings, dragged, dest_parent, &ordered);
            if moves.is_empty() {
                None
            } else {
                Some(TreeMovePlan::Groups(moves))
            }
        }
    }
}

fn group_sort_diffs(
    dest_siblings: &[&Group],
    dragged: &Group,
    dest_parent: Option<GroupId>,
    ordered: &[GroupId],
) -> Vec<GroupMove> {
    let mut moves = Vec::new();
    for (pos, &id) in ordered.iter().enumerate() {
        let Ok(sort) = i64::try_from(pos) else {
            return Vec::new();
        };
        let (old_parent, old_sort) = if id == dragged.id {
            (dragged.parent_id, dragged.sort)
        } else if let Some(existing) = dest_siblings.iter().find(|g| g.id == id) {
            (existing.parent_id, existing.sort)
        } else {
            continue;
        };
        if old_parent != dest_parent || old_sort != sort {
            moves.push(GroupMove {
                id,
                parent_id: dest_parent,
                sort,
            });
        }
    }
    moves
}

#[cfg(test)]
mod tests {
    use cm_core::{ConnectionKind, ConnectionSettings, LocalSettings};

    use super::*;
    use crate::tree::ConnectionTree;

    fn grp(id: i64, parent_id: Option<i64>, name: &str, sort: i64) -> Group {
        Group {
            id: GroupId::new(id),
            parent_id: parent_id.map(GroupId::new),
            name: name.to_owned(),
            sort,
            default_credential: None,
            color: None,
        }
    }

    fn conn(id: i64, group_id: Option<i64>, name: &str, sort: i64) -> Connection {
        Connection::new(
            ConnectionId::new(id),
            group_id.map(GroupId::new),
            name.to_owned(),
            ConnectionKind::LocalTerminal,
            ConnectionSettings::Local(LocalSettings::default()),
            None,
            sort,
            0,
            0,
        )
        .unwrap()
    }

    // ── is_group_self_or_descendant ───────────────────────────────────────

    #[test]
    fn descendant_check_detects_self_direct_deep_and_unrelated() {
        let groups = vec![
            grp(1, None, "A", 0),
            grp(2, Some(1), "A1", 0),
            grp(3, Some(2), "A1a", 0),
            grp(4, Some(3), "A1a1", 0),
            grp(5, None, "B", 1),
            grp(6, Some(5), "B1", 0),
        ];

        // Self.
        assert!(is_group_self_or_descendant(
            &groups,
            GroupId::new(1),
            GroupId::new(1)
        ));
        // Direct child.
        assert!(is_group_self_or_descendant(
            &groups,
            GroupId::new(1),
            GroupId::new(2)
        ));
        // Deeply nested descendant.
        assert!(is_group_self_or_descendant(
            &groups,
            GroupId::new(1),
            GroupId::new(4)
        ));
        // Moving child under its own parent is NOT a cycle (ancestor is not a descendant).
        assert!(!is_group_self_or_descendant(
            &groups,
            GroupId::new(4),
            GroupId::new(1)
        ));
        // Sibling group.
        assert!(!is_group_self_or_descendant(
            &groups,
            GroupId::new(1),
            GroupId::new(5)
        ));
        // Unrelated nested group.
        assert!(!is_group_self_or_descendant(
            &groups,
            GroupId::new(1),
            GroupId::new(6)
        ));
    }

    #[test]
    fn descendant_check_terminates_and_fails_closed_on_malformed_cycle() {
        // Malformed 2-cycle between 2 and 3, plus unrelated group 1.
        let groups = vec![
            grp(1, None, "A", 0),
            grp(2, Some(3), "CycA", 0),
            grp(3, Some(2), "CycB", 0),
        ];
        assert!(
            is_group_self_or_descendant(&groups, GroupId::new(1), GroupId::new(2)),
            "malformed cycle must terminate boundedly and fail closed"
        );
        // Self-loop on group 2.
        let self_loop = vec![grp(1, None, "A", 0), grp(2, Some(2), "SelfLoop", 0)];
        assert!(is_group_self_or_descendant(
            &self_loop,
            GroupId::new(1),
            GroupId::new(2)
        ));
    }

    // ── resolve_tree_drop_target & plan_tree_drop ─────────────────────────

    #[test]
    fn resolve_between_connection_rows_and_suppresses_noop_boundaries() {
        let conns = vec![
            conn(10, None, "c1", 0),
            conn(11, None, "c2", 1),
            conn(12, None, "c3", 2),
        ];
        let tree = ConnectionTree::new(vec![], conns.clone());
        let rows = tree.flat();
        let row_h = 26.0;

        // Drag c1 (idx 0) onto self -> None.
        assert_eq!(
            resolve_tree_drop_target(&rows, &[], &conns, 0, 13.0, row_h).target,
            None
        );
        // Drag c1 (idx 0) to top half of c2 (idx 1) -> immediate no-op boundary -> None.
        assert_eq!(
            resolve_tree_drop_target(&rows, &[], &conns, 0, 26.0 + 4.0, row_h).target,
            None
        );
        // Drag c1 (idx 0) to bottom half of c2 (idx 1) -> AfterRow(1), line at 52px.
        let ind = resolve_tree_drop_target(&rows, &[], &conns, 0, 26.0 + 20.0, row_h);
        assert_eq!(ind.target, Some(TreeDropTarget::AfterRow(1)));
        assert!(ind.line_visible);
        assert_eq!(ind.line_y, 52.0);
        assert_eq!(ind.group_index, -1);

        // Plan for c1 after c2: order becomes [c2(0), c1(1), c3(2)].
        let plan = plan_tree_drop(&rows, &[], &conns, 0, TreeDropTarget::AfterRow(1))
            .expect("reorder plan");
        assert_eq!(
            plan,
            TreeMovePlan::Connections(vec![
                ConnectionMove {
                    id: ConnectionId::new(11),
                    group_id: None,
                    sort: 0,
                },
                ConnectionMove {
                    id: ConnectionId::new(10),
                    group_id: None,
                    sort: 1,
                },
            ])
        );

        // Drag c3 (idx 2) to top half of c1 (idx 0) -> BeforeRow(0), line at 0px.
        let ind2 = resolve_tree_drop_target(&rows, &[], &conns, 2, 5.0, row_h);
        assert_eq!(ind2.target, Some(TreeDropTarget::BeforeRow(0)));
        assert_eq!(ind2.line_y, 0.0);

        // Drag c3 (idx 2) below last row -> already last root conn -> None.
        assert_eq!(
            resolve_tree_drop_target(&rows, &[], &conns, 2, 100.0, row_h).target,
            None
        );
        // Drag c1 (idx 0) below last row -> IntoRootEnd, line at 78px.
        let ind3 = resolve_tree_drop_target(&rows, &[], &conns, 0, 100.0, row_h);
        assert_eq!(ind3.target, Some(TreeDropTarget::IntoRootEnd));
        assert_eq!(ind3.line_y, 78.0);
    }

    #[test]
    fn resolve_connection_onto_expanded_and_collapsed_group_assigns_next_sort() {
        let groups = vec![grp(1, None, "Expanded", 0), grp(2, None, "Collapsed", 1)];
        let conns = vec![
            conn(10, Some(1), "in-exp", 5),
            conn(11, Some(2), "in-col", 9),
            conn(12, None, "root-c", 0),
        ];
        let mut tree = ConnectionTree::new(groups.clone(), conns.clone());
        tree.toggle_expand(2); // collapse group 2
        let rows = tree.flat();
        // Flat rows: 0=Expanded, 1=in-exp, 2=Collapsed, 3=root-c
        assert_eq!(rows.len(), 4);

        // Drag root-c (idx 3) onto Expanded (idx 0) -> IntoGroup(0), sort = 6.
        let ind_exp = resolve_tree_drop_target(&rows, &groups, &conns, 3, 10.0, 26.0);
        assert_eq!(ind_exp.target, Some(TreeDropTarget::IntoGroup(0)));
        assert!(!ind_exp.line_visible);
        assert_eq!(ind_exp.group_index, 0);
        assert_eq!(
            plan_tree_drop(&rows, &groups, &conns, 3, TreeDropTarget::IntoGroup(0)),
            Some(TreeMovePlan::Connections(vec![ConnectionMove {
                id: ConnectionId::new(12),
                group_id: Some(GroupId::new(1)),
                sort: 6,
            }]))
        );

        // Drag root-c (idx 3) onto Collapsed (idx 2) -> IntoGroup(2), sort = 10.
        let ind_col = resolve_tree_drop_target(&rows, &groups, &conns, 3, 2.0 * 26.0 + 13.0, 26.0);
        assert_eq!(ind_col.target, Some(TreeDropTarget::IntoGroup(2)));
        assert_eq!(ind_col.group_index, 2);
        assert_eq!(
            plan_tree_drop(&rows, &groups, &conns, 3, TreeDropTarget::IntoGroup(2)),
            Some(TreeMovePlan::Connections(vec![ConnectionMove {
                id: ConnectionId::new(12),
                group_id: Some(GroupId::new(2)),
                sort: 10,
            }]))
        );

        // Drag in-exp (idx 1) onto its own parent Expanded (idx 0) -> None.
        assert_eq!(
            resolve_tree_drop_target(&rows, &groups, &conns, 1, 13.0, 26.0).target,
            None
        );

        // Drag in-exp (idx 1) below last row -> IntoRootEnd (group_id = None, next_sort = 2).
        // (max sort at root: Collapsed group sort=1, root-c sort=0 -> next = 2)
        let ind_root = resolve_tree_drop_target(&rows, &groups, &conns, 1, 120.0, 26.0);
        assert_eq!(ind_root.target, Some(TreeDropTarget::IntoRootEnd));
        assert_eq!(
            plan_tree_drop(&rows, &groups, &conns, 1, TreeDropTarget::IntoRootEnd),
            Some(TreeMovePlan::Connections(vec![ConnectionMove {
                id: ConnectionId::new(10),
                group_id: None,
                sort: 2,
            }]))
        );
    }

    #[test]
    fn resolve_group_reorder_nesting_and_rejects_self_or_descendant() {
        let groups = vec![
            grp(1, None, "A", 0),
            grp(2, Some(1), "A1", 0),
            grp(3, None, "B", 1),
        ];
        let conns = vec![conn(10, Some(3), "b-conn", 0)];
        let mut tree = ConnectionTree::new(groups.clone(), conns.clone());
        tree.expanded.insert(2);
        let rows = tree.flat();
        // Flat rows: 0=A, 1=A1, 2=B, 3=b-conn
        assert_eq!(rows.len(), 4);

        // Drag A (idx 0) onto self (idx 0) or descendant A1 (idx 1) -> None.
        assert_eq!(
            resolve_tree_drop_target(&rows, &groups, &conns, 0, 13.0, 26.0).target,
            None
        );
        assert_eq!(
            resolve_tree_drop_target(&rows, &groups, &conns, 0, 26.0 + 13.0, 26.0).target,
            None
        );
        assert_eq!(
            plan_tree_drop(&rows, &groups, &conns, 0, TreeDropTarget::IntoGroup(1)),
            None
        );

        // Drag A (idx 0) to top 25% of B (idx 2): A is already immediately before B -> None.
        assert_eq!(
            resolve_tree_drop_target(&rows, &groups, &conns, 0, 2.0 * 26.0 + 2.0, 26.0).target,
            None
        );

        // Drag A (idx 0) to middle 50% of B (idx 2) -> IntoGroup(2).
        let ind_into = resolve_tree_drop_target(&rows, &groups, &conns, 0, 2.0 * 26.0 + 13.0, 26.0);
        assert_eq!(ind_into.target, Some(TreeDropTarget::IntoGroup(2)));
        assert_eq!(ind_into.group_index, 2);
        assert_eq!(
            plan_tree_drop(&rows, &groups, &conns, 0, TreeDropTarget::IntoGroup(2)),
            Some(TreeMovePlan::Groups(vec![GroupMove {
                id: GroupId::new(1),
                parent_id: Some(GroupId::new(3)),
                sort: 1, // b-conn has sort 0 in group 3 -> next_sort_in_group = 1
            }]))
        );

        // Drag A (idx 0) to bottom 25% of expanded B (idx 2) -> AfterRow(2),
        // line drawn after B's subtree (idx 3 -> y = 4 * 26 = 104).
        let ind_after =
            resolve_tree_drop_target(&rows, &groups, &conns, 0, 2.0 * 26.0 + 24.0, 26.0);
        assert_eq!(ind_after.target, Some(TreeDropTarget::AfterRow(2)));
        assert!(ind_after.line_visible);
        assert_eq!(ind_after.line_y, 104.0);
        assert_eq!(
            plan_tree_drop(&rows, &groups, &conns, 0, TreeDropTarget::AfterRow(2)),
            Some(TreeMovePlan::Groups(vec![
                GroupMove {
                    id: GroupId::new(3),
                    parent_id: None,
                    sort: 0,
                },
                GroupMove {
                    id: GroupId::new(1),
                    parent_id: None,
                    sort: 1,
                },
            ]))
        );

        // Drag A (idx 0) onto connection row b-conn (idx 3) -> None.
        assert_eq!(
            resolve_tree_drop_target(&rows, &groups, &conns, 0, 3.0 * 26.0 + 13.0, 26.0).target,
            None
        );

        // Out-of-bounds / NaN / negative pointer Y -> None.
        assert_eq!(
            resolve_tree_drop_target(&rows, &groups, &conns, 0, -5.0, 26.0).target,
            None
        );
        assert_eq!(
            resolve_tree_drop_target(&rows, &groups, &conns, 0, f32::NAN, 26.0).target,
            None
        );
        assert_eq!(
            resolve_tree_drop_target(&rows, &groups, &conns, 99, 10.0, 26.0).target,
            None
        );
    }

    #[test]
    fn duplicate_sibling_sorts_and_cross_group_between_siblings_normalize_cleanly() {
        let groups = vec![grp(1, None, "G1", 0), grp(2, None, "G2", 1)];
        // All connections in G1 share sort == 0 (legacy/imported ties broken by id).
        let conns = vec![
            conn(10, Some(1), "a", 0),
            conn(11, Some(1), "b", 0),
            conn(12, Some(1), "c", 0),
            conn(20, Some(2), "x", 5),
        ];
        let tree = ConnectionTree::new(groups.clone(), conns.clone());
        let rows = tree.flat();
        // Flat: 0=G1, 1=a, 2=b, 3=c, 4=G2, 5=x

        // Reorder c (idx 3) before a (idx 1) within G1 -> [c(0), a(1), b(2)].
        let plan = plan_tree_drop(&rows, &groups, &conns, 3, TreeDropTarget::BeforeRow(1))
            .expect("reorder with duplicate sorts");
        assert_eq!(
            plan,
            TreeMovePlan::Connections(vec![
                ConnectionMove {
                    id: ConnectionId::new(10),
                    group_id: Some(GroupId::new(1)),
                    sort: 1,
                },
                ConnectionMove {
                    id: ConnectionId::new(11),
                    group_id: Some(GroupId::new(1)),
                    sort: 2,
                },
            ])
        );

        // Move x (idx 5, in G2) before b (idx 2, in G1) -> [a(0), x(1), b(2), c(3)].
        let cross_plan = plan_tree_drop(&rows, &groups, &conns, 5, TreeDropTarget::BeforeRow(2))
            .expect("cross-group between siblings");
        assert_eq!(
            cross_plan,
            TreeMovePlan::Connections(vec![
                ConnectionMove {
                    id: ConnectionId::new(20),
                    group_id: Some(GroupId::new(1)),
                    sort: 1,
                },
                ConnectionMove {
                    id: ConnectionId::new(11),
                    group_id: Some(GroupId::new(1)),
                    sort: 2,
                },
                ConnectionMove {
                    id: ConnectionId::new(12),
                    group_id: Some(GroupId::new(1)),
                    sort: 3,
                },
            ])
        );
    }

    #[test]
    fn nested_group_dropped_at_root_end_moves_to_root_with_next_sort() {
        let groups = vec![
            grp(1, None, "RootA", 2),
            grp(2, Some(1), "Child", 0),
            grp(3, None, "RootB", 5),
        ];
        let mut tree = ConnectionTree::new(groups.clone(), vec![]);
        tree.expanded.insert(1);
        let rows = tree.flat();
        // Flat: 0=RootA, 1=Child, 2=RootB

        let ind = resolve_tree_drop_target(&rows, &groups, &[], 1, 200.0, 26.0);
        assert_eq!(ind.target, Some(TreeDropTarget::IntoRootEnd));
        assert!(ind.line_visible);
        assert_eq!(ind.line_y, 78.0);
        assert_eq!(
            plan_tree_drop(&rows, &groups, &[], 1, TreeDropTarget::IntoRootEnd),
            Some(TreeMovePlan::Groups(vec![GroupMove {
                id: GroupId::new(2),
                parent_id: None,
                sort: 6,
            }]))
        );
    }
}
