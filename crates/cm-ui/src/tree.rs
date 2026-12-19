//! Connection and group tree flattening for the Connections side panel.
//!
//! [`ConnectionTree`] maintains the full list of groups and connections loaded
//! from the repository plus the expand/collapse state per group.
//! [`ConnectionTree::flat`] produces the [`ConnRow`] list the Slint `ListView`
//! consumes; the Rust controller calls this after every mutation and pushes the
//! result into the model.
//!
//! The tree is bounded by [`MAX_DEPTH`] against pathological (or corrupt)
//! circular parent chains.

use std::collections::HashSet;
#[cfg(not(target_arch = "wasm32"))]
use std::time::{SystemTime, UNIX_EPOCH};
#[cfg(target_arch = "wasm32")]
use web_time::{SystemTime, UNIX_EPOCH};

use cm_core::{
    ColorLabel, Connection, ConnectionId, ConnectionKind, ConnectionRepository, ConnectionSettings,
    Credential, CredentialId, Group, GroupId, RepositoryError, SshAuthMethod,
};
use slint::SharedString;

use crate::ConnRow;
use crate::domain_ui_id::{connection_id_text, group_id_text, parse_connection_id, parse_group_id};

/// Maximum recursion depth when flattening (guards against cycles in a
/// corrupt tree; a valid N-node tree has paths of at most N steps).
const MAX_DEPTH: usize = 64;

/// Map an optional [`ColorLabel`] to the Slint colour-label index (`0` = none,
/// `1..=8` matching [`ColorLabel::ALL`]).
pub(crate) fn color_label_to_idx(color: Option<ColorLabel>) -> i32 {
    match color {
        None => 0,
        Some(c) => ColorLabel::ALL
            .iter()
            .position(|&candidate| candidate == c)
            .map(|idx| idx as i32 + 1)
            .unwrap_or(0),
    }
}

/// Map a Slint colour-label index (`0` = none, `1..=8`) back to [`ColorLabel`].
pub(crate) fn color_label_from_idx(idx: i32) -> Option<ColorLabel> {
    usize::try_from(idx - 1)
        .ok()
        .and_then(|i| ColorLabel::ALL.get(i).copied())
}

/// Resolve the effective Slint colour-label index for an optional connection ID.
pub(crate) fn effective_connection_color_idx(
    conn_id: Option<ConnectionId>,
    connections: &[Connection],
    groups: &[Group],
) -> i32 {
    let Some(id) = conn_id else { return 0 };
    let Some(conn) = connections.iter().find(|c| c.id == id) else {
        return 0;
    };
    color_label_to_idx(cm_core::effective_color(conn, groups))
}

/// Resolve the effective Slint colour-label index for an optional group ID.
pub(crate) fn effective_group_color_idx(group_id: Option<GroupId>, groups: &[Group]) -> i32 {
    let Some(id) = group_id else { return 0 };
    color_label_to_idx(cm_core::effective_group_color(id, groups))
}

/// Returns the current Unix epoch in seconds (used for `created_at` /
/// `updated_at` on newly created entities). Falls back to 0 on error.
pub(crate) fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

// ConnectionTree

/// Maintains connection + group state for the Connections panel.
///
/// Call [`flat`][ConnectionTree::flat] to get the ordered, visible row list
/// honouring current expand/collapse state.
#[derive(Debug)]
pub struct ConnectionTree {
    pub(crate) groups: Vec<Group>,
    pub(crate) connections: Vec<Connection>,
    /// Group IDs that are currently expanded.
    pub(crate) expanded: HashSet<i64>,
    /// The currently selected connection id (not group).
    pub(crate) selected_conn_id: Option<i64>,
}

impl ConnectionTree {
    /// Load from the repository (lists all groups and connections once).
    pub fn load(repo: &dyn ConnectionRepository) -> Result<Self, RepositoryError> {
        let groups = repo.list_groups()?;
        let connections = repo.list_connections()?;
        Ok(Self::new(groups, connections))
    }

    /// Build from pre-fetched lists. Root groups start expanded.
    pub fn new(groups: Vec<Group>, connections: Vec<Connection>) -> Self {
        let expanded: HashSet<i64> = groups
            .iter()
            .filter(|g| g.parent_id.is_none())
            .map(|g| g.id.get())
            .collect();
        Self {
            groups,
            connections,
            expanded,
            selected_conn_id: None,
        }
    }

    /// Reload groups and connections from the repository, preserving
    /// expand/collapse state and selection.
    pub fn reload(&mut self, repo: &dyn ConnectionRepository) -> Result<(), RepositoryError> {
        let prev_expanded = self.expanded.clone();
        let prev_sel = self.selected_conn_id;
        self.groups = repo.list_groups()?;
        self.connections = repo.list_connections()?;
        self.expanded = prev_expanded;
        self.selected_conn_id = prev_sel;
        Ok(())
    }

    /// Toggle the expanded/collapsed state of a group.
    pub fn toggle_expand(&mut self, group_id: i64) {
        if self.expanded.contains(&group_id) {
            self.expanded.remove(&group_id);
        } else {
            self.expanded.insert(group_id);
        }
    }

    /// Mark a connection as selected (highlights the row).
    pub fn select_conn(&mut self, conn_id: i64) {
        self.selected_conn_id = Some(conn_id);
    }

    /// Returns the flat, ordered list of visible rows respecting expand/collapse.
    pub fn flat(&self) -> Vec<ConnRow> {
        let mut out = Vec::new();

        // Root-level groups (parent_id == None).
        let mut root_groups: Vec<&Group> = self
            .groups
            .iter()
            .filter(|g| g.parent_id.is_none())
            .collect();
        root_groups.sort_by_key(|g| (g.sort, g.id.get()));

        for group in root_groups {
            self.push_group(group, 0, &mut out);
        }

        // Root-level connections (group_id == None).
        let mut root_conns: Vec<&Connection> = self
            .connections
            .iter()
            .filter(|c| c.group_id.is_none())
            .collect();
        root_conns.sort_by_key(|c| (c.sort, c.id.get()));

        for conn in root_conns {
            out.push(self.make_conn_row(conn, 0));
        }

        out
    }

    fn make_group_row(&self, group: &Group, depth: usize, expanded: bool) -> ConnRow {
        ConnRow {
            id: group_id_text(group.id),
            label: SharedString::from(group.name.as_str()),
            host: SharedString::from(""),
            kind: SharedString::from(""),
            status: SharedString::from(""),
            is_group: true,
            expanded,
            selected: false,
            depth: depth as i32,
            color_label: color_label_to_idx(cm_core::effective_group_color(group.id, &self.groups)),
        }
    }

    /// Returns direct child connection IDs of `group_id` in tree order
    /// (`(sort, id)`), excluding nested subgroups and their descendants.
    /// Includes all connection kinds (SSH, RDP, Telnet, Local).
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn direct_child_connection_ids(&self, group_id: GroupId) -> Vec<ConnectionId> {
        let mut group_conns: Vec<&Connection> = self
            .connections
            .iter()
            .filter(|c| c.group_id == Some(group_id))
            .collect();
        group_conns.sort_by_key(|c| (c.sort, c.id.get()));
        group_conns.into_iter().map(|c| c.id).collect()
    }

    fn push_group(&self, group: &Group, depth: usize, out: &mut Vec<ConnRow>) {
        if depth >= MAX_DEPTH {
            return;
        }
        let expanded = self.expanded.contains(&group.id.get());
        out.push(self.make_group_row(group, depth, expanded));

        if !expanded {
            return;
        }

        // Sub-groups of this group.
        let mut sub_groups: Vec<&Group> = self
            .groups
            .iter()
            .filter(|g| g.parent_id == Some(group.id))
            .collect();
        sub_groups.sort_by_key(|g| (g.sort, g.id.get()));
        for sg in sub_groups {
            self.push_group(sg, depth + 1, out);
        }

        // Connections in this group.
        let mut group_conns: Vec<&Connection> = self
            .connections
            .iter()
            .filter(|c| c.group_id == Some(group.id))
            .collect();
        group_conns.sort_by_key(|c| (c.sort, c.id.get()));
        for conn in group_conns {
            out.push(self.make_conn_row(conn, depth + 1));
        }
    }

    fn make_conn_row(&self, conn: &Connection, depth: usize) -> ConnRow {
        let selected = self.selected_conn_id == Some(conn.id.get());
        let (host, kind_str) = conn_host_kind(&conn.settings);
        ConnRow {
            id: connection_id_text(conn.id),
            label: SharedString::from(conn.name.as_str()),
            host: SharedString::from(host.as_str()),
            kind: SharedString::from(kind_str),
            status: SharedString::from("disconnected"),
            is_group: false,
            expanded: false,
            selected,
            depth: depth as i32,
            color_label: color_label_to_idx(cm_core::effective_color(conn, &self.groups)),
        }
    }

    /// Returns a flat list filtered by `query` (case-insensitive substring
    /// match on label, host, or kind). Groups are shown only when they have at
    /// least one matching descendant; expand/collapse state is ignored.
    /// When `query` is empty this is equivalent to [`flat`][Self::flat].
    pub fn flat_filtered(&self, query: &str) -> Vec<ConnRow> {
        if query.is_empty() {
            return self.flat();
        }
        let q = query.to_lowercase();
        // Collect all matching connection ids.
        let matching_conn_ids: std::collections::HashSet<i64> = self
            .connections
            .iter()
            .filter(|c| {
                let (host, kind) = conn_host_kind(&c.settings);
                c.name.to_lowercase().contains(&q)
                    || host.to_lowercase().contains(&q)
                    || kind.to_lowercase().contains(&q)
            })
            .map(|c| c.id.get())
            .collect();
        // Collect groups whose name matches OR that contain a matching connection
        // (including nested). We traverse from root → leaf so we can mark
        // ancestors.
        let mut out = Vec::new();
        let mut root_groups: Vec<&Group> = self
            .groups
            .iter()
            .filter(|g| g.parent_id.is_none())
            .collect();
        root_groups.sort_by_key(|g| (g.sort, g.id.get()));
        for group in root_groups {
            self.push_group_filtered(group, 0, &q, &matching_conn_ids, &mut out);
        }
        // Root-level connections.
        let mut root_conns: Vec<&Connection> = self
            .connections
            .iter()
            .filter(|c| c.group_id.is_none())
            .collect();
        root_conns.sort_by_key(|c| (c.sort, c.id.get()));
        for conn in root_conns {
            if matching_conn_ids.contains(&conn.id.get()) {
                out.push(self.make_conn_row(conn, 0));
            }
        }
        out
    }

    /// Returns `true` when `group` or any descendant has a name/host/kind
    /// matching `q` or has a connection id in `matching_conn_ids`.
    fn group_has_match(
        &self,
        group: &Group,
        q: &str,
        matching_conn_ids: &std::collections::HashSet<i64>,
        depth: usize,
    ) -> bool {
        if depth >= MAX_DEPTH {
            return false;
        }
        if group.name.to_lowercase().contains(q) {
            return true;
        }
        if self
            .connections
            .iter()
            .filter(|c| c.group_id == Some(group.id))
            .any(|c| matching_conn_ids.contains(&c.id.get()))
        {
            return true;
        }
        self.groups
            .iter()
            .filter(|g| g.parent_id == Some(group.id))
            .any(|sg| self.group_has_match(sg, q, matching_conn_ids, depth + 1))
    }

    fn push_group_filtered(
        &self,
        group: &Group,
        depth: usize,
        q: &str,
        matching_conn_ids: &std::collections::HashSet<i64>,
        out: &mut Vec<ConnRow>,
    ) {
        if depth >= MAX_DEPTH {
            return;
        }
        if !self.group_has_match(group, q, matching_conn_ids, 0) {
            return;
        }
        out.push(self.make_group_row(group, depth, true));
        // Sub-groups.
        let mut sub_groups: Vec<&Group> = self
            .groups
            .iter()
            .filter(|g| g.parent_id == Some(group.id))
            .collect();
        sub_groups.sort_by_key(|g| (g.sort, g.id.get()));
        for sg in sub_groups {
            self.push_group_filtered(sg, depth + 1, q, matching_conn_ids, out);
        }
        // Connections in this group.
        let mut group_conns: Vec<&Connection> = self
            .connections
            .iter()
            .filter(|c| c.group_id == Some(group.id) && matching_conn_ids.contains(&c.id.get()))
            .collect();
        group_conns.sort_by_key(|c| (c.sort, c.id.get()));
        for conn in group_conns {
            out.push(self.make_conn_row(conn, depth + 1));
        }
    }

    // Row-lookup helpers used by the controller

    /// The group_id encoded in a flat row (group rows carry the group id;
    /// connection rows carry the group_id of the connection).
    pub fn group_id_at_flat_idx(&self, flat_idx: usize) -> Option<i64> {
        let flat = self.flat();
        let row = flat.get(flat_idx)?;
        if row.is_group {
            parse_group_id(row.id.as_str()).ok().map(|id| id.get())
        } else {
            let id = parse_connection_id(row.id.as_str()).ok()?;
            self.connections
                .iter()
                .find(|connection| connection.id == id)
                .and_then(|connection| connection.group_id.map(|group| group.get()))
        }
    }

    pub fn group_id_at_flat_row(&self, flat_idx: usize) -> Option<GroupId> {
        self.group_id_at_flat_idx(flat_idx).map(GroupId::new)
    }

    /// The row id and is_group flag at a flat index.
    pub fn row_at_flat_idx(&self, flat_idx: usize) -> Option<(SharedString, bool)> {
        let flat = self.flat();
        flat.get(flat_idx).map(|r| (r.id.clone(), r.is_group))
    }

    /// Look up a group by id.
    pub fn group_by_id(&self, id: i64) -> Option<&Group> {
        self.groups.iter().find(|g| g.id.get() == id)
    }

    /// Look up a connection by id.
    pub fn conn_by_id(&self, id: i64) -> Option<&Connection> {
        self.connections.iter().find(|c| c.id.get() == id)
    }

    pub fn groups(&self) -> &[Group] {
        &self.groups
    }

    pub fn connections(&self) -> &[Connection] {
        &self.connections
    }

    /// Next sort value for a new sibling at root or inside `parent_id`.
    pub fn next_sort_in_group(&self, parent_id: Option<GroupId>) -> i64 {
        self.connections
            .iter()
            .filter(|c| c.group_id == parent_id)
            .map(|c| c.sort)
            .chain(
                self.groups
                    .iter()
                    .filter(|g| g.parent_id == parent_id)
                    .map(|g| g.sort),
            )
            .max()
            .map(|m| m + 1)
            .unwrap_or(0)
    }

    pub fn next_group_sort_in_parent(&self, parent_id: Option<GroupId>) -> i64 {
        self.groups
            .iter()
            .filter(|g| g.parent_id == parent_id)
            .map(|g| g.sort)
            .max()
            .map(|m| m + 1)
            .unwrap_or(0)
    }
}

/// Derives the display host string and protocol chip label from settings.
pub fn conn_host_kind(settings: &ConnectionSettings) -> (String, &'static str) {
    match settings {
        ConnectionSettings::Ssh(s) => (format!("{}@{}:{}", s.username, s.host, s.port), "SSH"),
        ConnectionSettings::Rdp(s) => {
            let user = s.username.as_deref().unwrap_or("");
            (format!("{}@{}:{}", user, s.host, s.port), "RDP")
        }
        ConnectionSettings::Telnet(s) => (format!("{}:{}", s.host, s.port), "TELNET"),
        ConnectionSettings::Local(_) => (String::new(), "LOCAL"),
    }
}

/// Build a default connection for a new SSH connection.
pub fn new_ssh_connection(name: &str, group_id: Option<GroupId>, sort: i64) -> Connection {
    use cm_core::SshSettings;
    Connection::new(
        ConnectionId::UNSAVED,
        group_id,
        name.to_owned(),
        ConnectionKind::Ssh,
        ConnectionSettings::Ssh(SshSettings::new(
            String::new(),
            SshSettings::DEFAULT_PORT,
            String::new(),
            SshAuthMethod::Password,
        )),
        None,
        sort,
        now_secs(),
        now_secs(),
    )
    // SAFETY: SshSettings always matches ConnectionKind::Ssh.
    .expect("default SSH connection is always valid")
}

/// Build a default local connection.
pub fn new_local_connection(name: &str, group_id: Option<GroupId>, sort: i64) -> Connection {
    use cm_core::LocalSettings;
    Connection::new(
        ConnectionId::UNSAVED,
        group_id,
        name.to_owned(),
        ConnectionKind::LocalTerminal,
        ConnectionSettings::Local(LocalSettings::default()),
        None,
        sort,
        now_secs(),
        now_secs(),
    )
    .expect("default local connection is always valid")
}

// Credential name list helper

/// Build the flat credential name list for all dropdowns.
///
/// Index 0 is always the "inherit" sentinel; subsequent entries are
/// `"<folder>/<name>"` paths (or just `"<name>"` for root credentials).
pub fn build_cred_name_list(
    credentials: &[Credential],
    folders: &[cm_core::CredentialFolder],
    inherit_label: &str,
) -> Vec<SharedString> {
    let mut out = vec![SharedString::from(inherit_label)];
    // Root credentials first (no folder).
    let mut root_creds: Vec<&Credential> = credentials
        .iter()
        .filter(|c| c.folder_id.is_none())
        .collect();
    root_creds.sort_by_key(|c| &c.name);
    for c in root_creds {
        out.push(SharedString::from(c.name.as_str()));
    }
    // Credentials inside folders, using a simple folder-name prefix.
    for folder in folders {
        let folder_name = &folder.name;
        let mut folder_creds: Vec<&Credential> = credentials
            .iter()
            .filter(|c| c.folder_id == Some(folder.id))
            .collect();
        folder_creds.sort_by_key(|c| &c.name);
        for c in folder_creds {
            out.push(SharedString::from(
                format!("{}/{}", folder_name, c.name).as_str(),
            ));
        }
    }
    out
}

/// Find the `selected-cred-idx` for a given `CredentialId` in the flat list.
///
/// Returns 0 (inherit sentinel) when `cred_id` is `None` or not found.
pub fn cred_name_idx(
    cred_id: Option<CredentialId>,
    credentials: &[Credential],
    folders: &[cm_core::CredentialFolder],
) -> i32 {
    let Some(id) = cred_id else { return 0 };
    // Look up the credential's display name, then find it in the ordered list.
    let Some(cred) = credentials.iter().find(|c| c.id == id) else {
        return 0;
    };
    let name = if let Some(fid) = cred.folder_id {
        let folder_name = folders
            .iter()
            .find(|f| f.id == fid)
            .map(|f| f.name.as_str())
            .unwrap_or("");
        format!("{}/{}", folder_name, cred.name)
    } else {
        cred.name.clone()
    };
    let full_list = build_cred_name_list(credentials, folders, "");
    full_list
        .iter()
        .position(|s| s.as_str() == name.as_str())
        .map(|i| i as i32)
        .unwrap_or(0)
}

// Tests

#[cfg(test)]
mod tests {
    use super::*;
    use cm_core::{ConnectionSettings, LocalSettings, SshSettings, TelnetSettings};

    fn make_group(id: i64, parent_id: Option<i64>, name: &str, sort: i64) -> Group {
        Group {
            id: GroupId::new(id),
            parent_id: parent_id.map(GroupId::new),
            name: name.to_owned(),
            sort,
            default_credential: None,
            color: None,
        }
    }

    fn make_ssh(id: i64, group_id: Option<i64>, name: &str, sort: i64) -> Connection {
        Connection::new(
            ConnectionId::new(id),
            group_id.map(GroupId::new),
            name.to_owned(),
            ConnectionKind::Ssh,
            ConnectionSettings::Ssh(SshSettings::new(
                "10.0.0.1",
                22,
                "ops",
                SshAuthMethod::Password,
            )),
            None,
            sort,
            0,
            0,
        )
        .unwrap()
    }

    fn make_local(id: i64, group_id: Option<i64>, name: &str, sort: i64) -> Connection {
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

    // ── flatten tests ────────────────────────────────────────────────────

    #[test]
    fn flat_rows_preserve_signed_i64_connection_and_group_ids() {
        let tree = ConnectionTree::new(
            vec![make_group(i64::MIN, None, "negative", 0)],
            vec![
                make_ssh(i64::MAX, None, "maximum", 0),
                make_ssh(-1, None, "minus-one", 1),
            ],
        );
        let rows = tree.flat();
        assert_eq!(rows[0].id.as_str(), i64::MIN.to_string());
        assert_eq!(rows[1].id.as_str(), i64::MAX.to_string());
        assert_eq!(rows[2].id.as_str(), "-1");
    }

    #[test]
    fn flat_empty_tree() {
        let tree = ConnectionTree::new(vec![], vec![]);
        assert_eq!(tree.flat().len(), 0);
    }

    #[test]
    fn telnet_host_and_badge_have_no_empty_username_prefix() {
        let (host, kind) = conn_host_kind(&ConnectionSettings::Telnet(TelnetSettings {
            host: "lab-router".to_owned(),
            port: 2323,
        }));
        assert_eq!(host, "lab-router:2323");
        assert_eq!(kind, "TELNET");
    }

    #[test]
    fn flat_single_group_with_connections_expanded() {
        let groups = vec![make_group(1, None, "Lab", 0)];
        let conns = vec![
            make_ssh(10, Some(1), "web-01", 0),
            make_ssh(11, Some(1), "db-01", 1),
        ];
        let tree = ConnectionTree::new(groups, conns);
        let flat = tree.flat();
        assert_eq!(flat.len(), 3);
        assert!(flat[0].is_group);
        assert_eq!(flat[0].label.as_str(), "Lab");
        assert_eq!(flat[0].depth, 0);
        assert!(!flat[1].is_group);
        assert_eq!(flat[1].depth, 1);
        assert_eq!(flat[2].depth, 1);
    }

    #[test]
    fn flat_subgroup_depth() {
        let groups = vec![
            make_group(1, None, "Lab", 0),
            make_group(2, Some(1), "Prod", 0),
        ];
        let conns = vec![
            make_ssh(10, Some(1), "web-01", 0),
            make_ssh(20, Some(2), "db-prod", 0),
        ];
        let mut tree = ConnectionTree::new(groups, conns);
        tree.expanded.insert(2); // expand Prod
        let flat = tree.flat();
        // Lab(0), Prod(1), db-prod(2), web-01(1)
        assert_eq!(flat.len(), 4);
        assert_eq!(flat[0].label.as_str(), "Lab");
        assert_eq!(flat[0].depth, 0);
        assert_eq!(flat[1].label.as_str(), "Prod");
        assert_eq!(flat[1].depth, 1);
        assert_eq!(flat[2].label.as_str(), "db-prod");
        assert_eq!(flat[2].depth, 2);
        assert_eq!(flat[3].label.as_str(), "web-01");
        assert_eq!(flat[3].depth, 1);
    }

    #[test]
    fn toggle_expand_hides_children() {
        let groups = vec![make_group(1, None, "Lab", 0)];
        let conns = vec![make_ssh(10, Some(1), "web-01", 0)];
        let mut tree = ConnectionTree::new(groups, conns);
        assert_eq!(tree.flat().len(), 2);

        tree.toggle_expand(1);
        assert_eq!(tree.flat().len(), 1);

        tree.toggle_expand(1);
        assert_eq!(tree.flat().len(), 2);
    }

    #[test]
    fn selected_connection_marked() {
        let groups = vec![make_group(1, None, "Lab", 0)];
        let conns = vec![make_ssh(10, Some(1), "web-01", 0)];
        let mut tree = ConnectionTree::new(groups, conns);
        tree.select_conn(10);
        let flat = tree.flat();
        assert!(!flat[0].selected); // group
        assert!(flat[1].selected); // connection
    }

    #[test]
    fn groups_rendered_before_same_level_connections() {
        // Within the same parent, sub-groups are listed before connections.
        let groups = vec![make_group(1, None, "A", 0), make_group(2, Some(1), "B", 0)];
        let conns = vec![
            make_ssh(10, Some(1), "leaf-of-A", 0),
            make_ssh(20, Some(2), "leaf-of-B", 0),
        ];
        let mut tree = ConnectionTree::new(groups, conns);
        tree.expanded.insert(2);
        let flat = tree.flat();
        let labels: Vec<&str> = flat.iter().map(|r| r.label.as_str()).collect();
        assert_eq!(labels, ["A", "B", "leaf-of-B", "leaf-of-A"]);
    }

    #[test]
    fn profile_form_kind_local_conn() {
        let conn = make_local(1, None, "shell", 0);
        let (host, kind) = conn_host_kind(&conn.settings);
        assert_eq!(kind, "LOCAL");
        assert_eq!(host, "");
    }

    #[test]
    fn profile_form_kind_ssh_conn() {
        let conn = make_ssh(1, None, "web", 0);
        let (host, kind) = conn_host_kind(&conn.settings);
        assert_eq!(kind, "SSH");
        assert!(host.contains("ops@"));
    }

    #[test]
    fn next_sort_root_empty() {
        let tree = ConnectionTree::new(vec![], vec![]);
        assert_eq!(tree.next_sort_in_group(None), 0);
    }

    #[test]
    fn next_sort_after_existing() {
        let conns = vec![make_ssh(1, None, "a", 3), make_ssh(2, None, "b", 7)];
        let tree = ConnectionTree::new(vec![], conns);
        assert_eq!(tree.next_sort_in_group(None), 8);
    }
}
