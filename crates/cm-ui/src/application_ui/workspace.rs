use crate::generated_ui::{ConnProfile, CredFormData, GroupForm};
use cm_core::application::{
    AppCommand, CredentialSecretIntent, InlineSecretIntent, LocalSettingsIntent, MutationMeta,
    SecretChange, WorkspaceDto, WorkspaceMutation,
};
use cm_core::{
    Connection, ConnectionId, ConnectionKind, ConnectionSettings, Credential, CredentialFolder,
    CredentialFolderId, CredentialId, CredentialKind, CredentialSource, Group, GroupId,
    RdpSettings, SshAuthMethod, SshSettings, TelnetSettings,
};
use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel};
use std::{
    cell::Cell,
    collections::{HashMap, HashSet},
    rc::Rc,
};

use super::{PendingUiAction, SharedUiState};

#[derive(Clone, Copy)]
struct PendingGroupDelete {
    id: GroupId,
    group_count: usize,
    connection_count: usize,
    revision: cm_core::application::WorkspaceRevision,
}

fn build_group_name_list(groups: &[cm_core::Group]) -> Vec<SharedString> {
    let mut sorted: Vec<&cm_core::Group> = groups.iter().collect();
    sorted.sort_by_key(|group| (group.sort, group.id.get()));
    let mut names = vec![SharedString::from("Root (no group)")];
    names.extend(
        sorted
            .into_iter()
            .map(|group| SharedString::from(group.name.as_str())),
    );
    names
}

fn refresh_conn_model(ui: &crate::AppWindow, shared: &SharedUiState) {
    let rows = {
        let state = shared.borrow();
        state
            .conn_tree
            .as_ref()
            .map(|tree| tree.flat_filtered(&state.conn_filter))
            .unwrap_or_default()
    };
    ui.set_connections(ModelRc::from(Rc::new(VecModel::from(rows))));
}

fn refresh_cred_model(ui: &crate::AppWindow, shared: &SharedUiState) {
    let rows = {
        let state = shared.borrow();
        state
            .keys_panel
            .as_ref()
            .map(|keys| keys.flat_filtered(&state.cred_filter))
            .unwrap_or_default()
    };
    ui.set_credentials(ModelRc::from(Rc::new(VecModel::from(rows))));
}

pub(super) fn install_workspace_models(
    ui: &crate::AppWindow,
    shared: &SharedUiState,
    workspace: &WorkspaceDto,
) {
    let (conn_rows, cred_rows) = {
        let mut state = shared.borrow_mut();
        let conn_filter = state.conn_filter.clone();
        let cred_filter = state.cred_filter.clone();
        let conn_rows = match state.conn_tree.as_mut() {
            Some(tree) => {
                tree.groups = workspace.groups.clone();
                tree.connections = workspace.connections.clone();
                let live_groups: HashSet<i64> = tree.groups.iter().map(|g| g.id.get()).collect();
                tree.expanded.retain(|id| live_groups.contains(id));
                if let Some(selected) = tree.selected_conn_id
                    && !tree.connections.iter().any(|c| c.id.get() == selected)
                {
                    tree.selected_conn_id = None;
                }
                tree.flat_filtered(&conn_filter)
            }
            None => {
                let tree = crate::tree::ConnectionTree::new(
                    workspace.groups.clone(),
                    workspace.connections.clone(),
                );
                let rows = tree.flat_filtered(&conn_filter);
                state.conn_tree = Some(tree);
                rows
            }
        };
        let cred_rows = match state.keys_panel.as_mut() {
            Some(keys) => {
                keys.folders = workspace.credential_folders.clone();
                keys.credentials = workspace.credentials.clone();
                let live_folders: HashSet<i64> = keys.folders.iter().map(|f| f.id.get()).collect();
                keys.expanded.retain(|id| live_folders.contains(id));
                if let Some(selected) = keys.selected_cred_id
                    && !keys.credentials.iter().any(|c| c.id.get() == selected)
                {
                    keys.selected_cred_id = None;
                }
                keys.flat_filtered(&cred_filter)
            }
            None => {
                let keys = crate::keys::KeysPanel::new(
                    workspace.credential_folders.clone(),
                    workspace.credentials.clone(),
                );
                let rows = keys.flat_filtered(&cred_filter);
                state.keys_panel = Some(keys);
                rows
            }
        };
        (conn_rows, cred_rows)
    };
    let connections = Rc::new(VecModel::from(conn_rows));
    let credentials = Rc::new(VecModel::from(cred_rows));
    ui.set_connections(ModelRc::from(connections));
    ui.set_credentials(ModelRc::from(credentials));
    ui.set_group_name_list(ModelRc::from(Rc::new(VecModel::from(
        build_group_name_list(&workspace.groups),
    ))));
    ui.set_cred_name_list(ModelRc::from(Rc::new(VecModel::from(
        crate::tree::build_cred_name_list(
            &workspace.credentials,
            &workspace.credential_folders,
            "Inherit from group",
        ),
    ))));
    ui.set_folder_name_list(ModelRc::from(Rc::new(VecModel::from(
        crate::keys::KeysPanel::build_folder_name_list(&workspace.credential_folders),
    ))));
    ui.set_cred_folder_parent_name_list(ModelRc::from(Rc::new(VecModel::from(
        crate::keys::KeysPanel::build_folder_name_list(&workspace.credential_folders),
    ))));
    super::recovery::install(ui, workspace);
}

pub(super) fn wire_workspace(ui: &crate::AppWindow, shared: &SharedUiState) {
    let weak = ui.as_weak();
    ui.on_select_panel(move |index| {
        let Some(ui) = weak.upgrade() else { return };
        if index == 2 {
            ui.invoke_open_settings_page();
            return;
        }
        if (0..=1).contains(&index) {
            ui.set_active_panel(index);
            if ui.get_sidebar_collapsed() {
                ui.set_sidebar_collapsed(false);
            }
        }
    });
    let weak = ui.as_weak();
    ui.on_settings_page_closed(move || {
        let weak = weak.clone();
        slint::Timer::single_shot(std::time::Duration::from_millis(1), move || {
            if let Some(ui) = weak.upgrade()
                && !ui.get_settings_page_open()
                && !ui.get_launchpad_open()
                && !ui.get_blocking_modal_open()
            {
                ui.invoke_focus_active_session();
            }
        });
    });
    let weak = ui.as_weak();
    ui.on_toggle_sidebar(move || {
        if let Some(ui) = weak.upgrade() {
            ui.set_sidebar_collapsed(!ui.get_sidebar_collapsed());
        }
    });
    wire_tree_view_controls(ui, shared);
    wire_request_workspace_control(ui, shared);
    wire_editor_tracking(ui, shared);
    wire_new_connection(ui, shared);
    wire_edit_connection(ui, shared);
    wire_duplicate_connection(ui, shared);
    wire_profile_save(ui, shared);
    wire_new_group(ui, shared);
    wire_edit_group(ui, shared);
    wire_group_save(ui, shared);
    wire_new_credential(ui, shared);
    wire_edit_credential(ui, shared);
    wire_credential_save(ui, shared);
    wire_delete_connection(ui, shared);
    wire_delete_credential(ui, shared);
    wire_new_credential_folder(ui, shared);
    wire_edit_credential_folder(ui, shared);
    wire_save_credential_folder(ui, shared);
    wire_reorder_conn_group(ui, shared);
    wire_reorder_credential_folder(ui, shared);
    wire_tree_drag(ui, shared);
}

fn wire_tree_view_controls(ui: &crate::AppWindow, shared: &SharedUiState) {
    let weak = ui.as_weak();
    let state = shared.clone();
    ui.on_conn_filter_changed(move |query| {
        let Some(ui) = weak.upgrade() else { return };
        let has_tree = {
            let mut current = state.borrow_mut();
            current.conn_filter = query.to_string();
            current.conn_tree.is_some()
        };
        if has_tree {
            refresh_conn_model(&ui, &state);
        }
    });

    let weak = ui.as_weak();
    let state = shared.clone();
    ui.on_toggle_conn_row(move |idx| {
        let Some(ui) = weak.upgrade() else { return };
        let Ok(idx) = usize::try_from(idx) else {
            return;
        };
        let toggled = {
            let mut current = state.borrow_mut();
            let filter = current.conn_filter.clone();
            if let Some(tree) = current.conn_tree.as_mut() {
                let flat = tree.flat_filtered(&filter);
                if let Some(row) = flat.get(idx)
                    && row.is_group
                    && let Ok(id) = crate::domain_ui_id::parse_group_id(row.id.as_str())
                {
                    tree.toggle_expand(id.get());
                    true
                } else {
                    false
                }
            } else {
                false
            }
        };
        if toggled {
            refresh_conn_model(&ui, &state);
        }
    });

    let weak = ui.as_weak();
    let state = shared.clone();
    ui.on_row_selected(move |idx| {
        let Some(ui) = weak.upgrade() else { return };
        let Ok(idx) = usize::try_from(idx) else {
            return;
        };
        let selected = {
            let mut current = state.borrow_mut();
            let filter = current.conn_filter.clone();
            if let Some(tree) = current.conn_tree.as_mut() {
                let flat = tree.flat_filtered(&filter);
                if let Some(row) = flat.get(idx)
                    && !row.is_group
                    && let Ok(id) = crate::domain_ui_id::parse_connection_id(row.id.as_str())
                {
                    tree.select_conn(id.get());
                    true
                } else {
                    false
                }
            } else {
                false
            }
        };
        if selected {
            refresh_conn_model(&ui, &state);
        }
    });

    let weak = ui.as_weak();
    let state = shared.clone();
    ui.on_cred_filter_changed(move |query| {
        let Some(ui) = weak.upgrade() else { return };
        let has_panel = {
            let mut current = state.borrow_mut();
            current.cred_filter = query.to_string();
            current.keys_panel.is_some()
        };
        if has_panel {
            refresh_cred_model(&ui, &state);
        }
    });

    let weak = ui.as_weak();
    let state = shared.clone();
    ui.on_toggle_cred_row(move |idx| {
        let Some(ui) = weak.upgrade() else { return };
        let Ok(idx) = usize::try_from(idx) else {
            return;
        };
        let toggled = {
            let mut current = state.borrow_mut();
            let filter = current.cred_filter.clone();
            if let Some(keys) = current.keys_panel.as_mut() {
                let flat = keys.flat_filtered(&filter);
                if let Some(row) = flat.get(idx)
                    && row.is_folder
                    && let Ok(id) = crate::domain_ui_id::parse_credential_folder_id(row.id.as_str())
                {
                    keys.toggle_expand(id.get());
                    true
                } else {
                    false
                }
            } else {
                false
            }
        };
        if toggled {
            refresh_cred_model(&ui, &state);
        }
    });
}

fn wire_request_workspace_control(ui: &crate::AppWindow, shared: &SharedUiState) {
    let weak = ui.as_weak();
    let state = shared.clone();
    ui.on_request_workspace_control(move || {
        let Some(ui) = weak.upgrade() else { return };
        let allowed = {
            let current = state.borrow();
            current.control_request.is_none()
                && !current.authority_latched_closed
                && !current.refresh_required
                && current.workspace.is_some()
                && current.revision.is_some()
                && current.control
                    == Some(cm_core::application::ApplicationControl::ReadOnlyOtherApplication)
                && current.bootstrap.as_ref().is_some_and(|bootstrap| {
                    bootstrap
                        .capabilities
                        .contains(&cm_core::application::Capability::ControlTransfer)
                })
        };
        if !allowed {
            return;
        }
        if let Some(request_id) = super::submit(
            &ui,
            &state,
            AppCommand::RequestControl,
            PendingUiAction::RequestControl,
        ) {
            state.borrow_mut().control_request = Some(request_id);
            ui.set_workspace_control_request_pending(true);
        }
    });
}

fn wire_editor_tracking(ui: &crate::AppWindow, shared: &SharedUiState) {
    macro_rules! edited {
        ($callback:ident, $kind:expr, $error:ident) => {{
            let state = shared.clone();
            let weak = ui.as_weak();
            ui.$callback(move || {
                if let Some(editor) = state.borrow_mut().editor_mut($kind).as_mut() {
                    editor.edit_generation = editor.edit_generation.wrapping_add(1);
                }
                if let Some(ui) = weak.upgrade() {
                    ui.$error(SharedString::default());
                }
            });
        }};
    }
    {
        let state = shared.clone();
        let weak = ui.as_weak();
        ui.on_profile_form_edited(move || {
            if let Some(editor) = state
                .borrow_mut()
                .editor_mut(super::state::EditorKind::Profile)
                .as_mut()
            {
                editor.edit_generation = editor.edit_generation.wrapping_add(1);
                editor.connect_after_save = false;
            }
            let Some(ui) = weak.upgrade() else { return };
            ui.set_profile_save_error(SharedString::default());
            ui.set_profile_ssh_keepalive_error(SharedString::default());
            ui.set_profile_ssh_startup_command_error(SharedString::default());
            let mut form = ui.get_profile_form();
            let new_inherited = {
                let st = state.borrow();
                st.workspace.as_ref().map_or(0, |ws| {
                    let gid = group_at_index(form.selected_group_idx, &ws.groups);
                    crate::tree::effective_group_color_idx(gid, &ws.groups)
                })
            };
            if form.inherited_color != new_inherited {
                form.inherited_color = new_inherited;
                ui.set_profile_form(form);
            }
        });
    }
    {
        let state = shared.clone();
        let weak = ui.as_weak();
        ui.on_group_form_edited(move || {
            if let Some(editor) = state
                .borrow_mut()
                .editor_mut(super::state::EditorKind::Group)
                .as_mut()
            {
                editor.edit_generation = editor.edit_generation.wrapping_add(1);
            }
            let Some(ui) = weak.upgrade() else { return };
            ui.set_group_save_error(SharedString::default());
            let mut form = ui.get_group_form();
            let form_id = crate::domain_ui_id::parse_group_form_id(form.id.as_str())
                .unwrap_or(GroupId::UNSAVED);
            let new_inherited = {
                let st = state.borrow();
                st.workspace.as_ref().map_or(0, |ws| {
                    let pid = group_at_index(form.selected_parent_idx, &ws.groups).filter(|&gid| {
                        form_id == GroupId::UNSAVED || !would_cycle(form_id, gid, &ws.groups)
                    });
                    crate::tree::effective_group_color_idx(pid, &ws.groups)
                })
            };
            if form.inherited_color != new_inherited {
                form.inherited_color = new_inherited;
                ui.set_group_form(form);
            }
        });
    }
    edited!(
        on_cred_form_edited,
        super::state::EditorKind::Credential,
        set_cred_save_error
    );
    edited!(
        on_cred_folder_form_edited,
        super::state::EditorKind::CredentialFolder,
        set_cred_folder_save_error
    );
    macro_rules! cancelled {
        ($callback:ident, $kind:expr) => {{
            let state = shared.clone();
            let weak = ui.as_weak();
            ui.$callback(move || {
                let mut state = state.borrow_mut();
                if $kind == super::state::EditorKind::Profile {
                    state.profile_duplicate_settings = None;
                }
                *state.editor_mut($kind) = None;
                drop(state);
                if let Some(ui) = weak.upgrade() {
                    super::set_editor_pending(&ui, $kind, false);
                }
            });
        }};
    }
    cancelled!(
        on_profile_editor_cancelled,
        super::state::EditorKind::Profile
    );
    cancelled!(on_group_editor_cancelled, super::state::EditorKind::Group);
    cancelled!(
        on_cred_editor_cancelled,
        super::state::EditorKind::Credential
    );
    cancelled!(
        on_cred_folder_editor_cancelled,
        super::state::EditorKind::CredentialFolder
    );
}

fn begin_editor(shared: &SharedUiState, ui: &crate::AppWindow, kind: super::state::EditorKind) {
    shared.borrow_mut().open_editor(kind);
    super::set_editor_pending(ui, kind, false);
    super::set_editor_error(ui, kind, "");
    if kind == super::state::EditorKind::Profile {
        ui.set_profile_ssh_advanced_expanded(false);
    }
}

fn editor_ticket(
    shared: &SharedUiState,
    kind: super::state::EditorKind,
) -> Option<super::state::EditorCorrelation> {
    shared
        .borrow()
        .editor(kind)
        .map(|e| super::state::EditorCorrelation {
            kind,
            instance: e.instance,
            edit_generation: e.edit_generation,
            connect_after_save: e.connect_after_save,
        })
}

fn group_at_index(index: i32, groups: &[Group]) -> Option<GroupId> {
    if index <= 0 {
        return None;
    }
    let mut values: Vec<&Group> = groups.iter().collect();
    values.sort_by_key(|group| (group.sort, group.id.get()));
    values.get((index - 1) as usize).map(|group| group.id)
}

fn group_index(id: Option<GroupId>, groups: &[Group]) -> i32 {
    let Some(id) = id else { return 0 };
    let mut values: Vec<&Group> = groups.iter().collect();
    values.sort_by_key(|group| (group.sort, group.id.get()));
    values
        .iter()
        .position(|group| group.id == id)
        .map(|idx| idx as i32 + 1)
        .unwrap_or(0)
}

fn credential_at_index(
    index: i32,
    credentials: &[Credential],
    folders: &[CredentialFolder],
) -> Option<CredentialId> {
    if index <= 0 {
        return None;
    }
    let mut values: Vec<&Credential> = credentials
        .iter()
        .filter(|cred| cred.folder_id.is_none())
        .collect();
    values.sort_by_key(|cred| &cred.name);
    let root_count = values.len();
    if (index as usize) <= root_count {
        return values.get(index as usize - 1).map(|cred| cred.id);
    }
    let mut at = root_count;
    for folder in folders {
        let mut children: Vec<&Credential> = credentials
            .iter()
            .filter(|cred| cred.folder_id == Some(folder.id))
            .collect();
        children.sort_by_key(|cred| &cred.name);
        for child in children {
            at += 1;
            if at == index as usize {
                return Some(child.id);
            }
        }
    }
    None
}

fn credential_index(
    id: Option<CredentialId>,
    credentials: &[Credential],
    folders: &[CredentialFolder],
) -> i32 {
    let Some(id) = id else { return 0 };
    let mut at = 0_i32;
    let mut root: Vec<&Credential> = credentials
        .iter()
        .filter(|cred| cred.folder_id.is_none())
        .collect();
    root.sort_by_key(|cred| &cred.name);
    for cred in root {
        at += 1;
        if cred.id == id {
            return at;
        }
    }
    for folder in folders {
        let mut children: Vec<&Credential> = credentials
            .iter()
            .filter(|cred| cred.folder_id == Some(folder.id))
            .collect();
        children.sort_by_key(|cred| &cred.name);
        for cred in children {
            at += 1;
            if cred.id == id {
                return at;
            }
        }
    }
    0
}

fn folder_at_index(index: i32, folders: &[CredentialFolder]) -> Option<CredentialFolderId> {
    if index <= 0 {
        return None;
    }
    let mut values: Vec<&CredentialFolder> = folders.iter().collect();
    values.sort_by_key(|folder| (folder.sort, folder.id.get()));
    values.get((index - 1) as usize).map(|folder| folder.id)
}

fn folder_index(id: Option<CredentialFolderId>, folders: &[CredentialFolder]) -> i32 {
    let Some(id) = id else { return 0 };
    let mut values: Vec<&CredentialFolder> = folders.iter().collect();
    values.sort_by_key(|folder| (folder.sort, folder.id.get()));
    values
        .iter()
        .position(|folder| folder.id == id)
        .map(|idx| idx as i32 + 1)
        .unwrap_or(0)
}

fn next_sort<T>(values: impl Iterator<Item = T>, sort: impl Fn(T) -> i64) -> Option<i64> {
    values
        .map(sort)
        .max()
        .map(|max| max.checked_add(1))
        .unwrap_or(Some(0))
}

pub(super) fn open_new_profile_editor(ui: &crate::AppWindow, shared: &SharedUiState, kind: i32) {
    let Some(workspace) = shared.borrow().workspace.clone() else {
        return;
    };
    shared.borrow_mut().profile_duplicate_settings = None;
    let default_port = match kind {
        1 => "3389",
        2 => "23",
        _ => "22",
    };
    let form = ConnProfile {
        id: SharedString::default(),
        name: "New Connection".into(),
        group_id: SharedString::default(),
        kind,
        host: "".into(),
        port: default_port.into(),
        username: "".into(),
        auth_method: 1,
        selected_cred_idx: 0,
        effective_cred_name: "".into(),
        effective_cred_username: "".into(),
        effective_inherited: false,
        selected_group_idx: group_index(None, &workspace.groups),
        rdp_domain: "".into(),
        rdp_resolution: format!(
            "{}x{}",
            RdpSettings::DEFAULT_WIDTH,
            RdpSettings::DEFAULT_HEIGHT
        )
        .into(),
        cred_mode: if kind == 2 { 2 } else { 0 },
        inline_password: "".into(),
        inline_has_secret: false,
        color: 0,
        inherited_color: 0,
        ssh_keepalive_secs: "".into(),
        ssh_startup_command: "".into(),
    };
    ui.set_profile_save_error(SharedString::default());
    ui.set_profile_ssh_keepalive_error(SharedString::default());
    ui.set_profile_ssh_startup_command_error(SharedString::default());
    ui.set_profile_ssh_advanced_expanded(false);
    ui.set_profile_form(form);
    begin_editor(shared, ui, super::state::EditorKind::Profile);
    ui.set_profile_editor_open(true);
}

fn wire_new_connection(ui: &crate::AppWindow, shared: &SharedUiState) {
    let weak = ui.as_weak();
    let state = shared.clone();
    ui.on_new_connection(move |parent| {
        let Some(ui) = weak.upgrade() else { return };
        let Ok(parent_id) = crate::domain_ui_id::parse_optional_group_id(parent.as_str()) else {
            super::push_toast(&ui, &state, "Invalid parent group ID.");
            return;
        };
        let workspace = state.borrow().workspace.clone();
        let Some(workspace) = workspace else { return };
        state.borrow_mut().profile_duplicate_settings = None;
        let form = ConnProfile {
            id: SharedString::default(),
            name: "New Connection".into(),
            group_id: parent_id
                .map(crate::domain_ui_id::group_id_text)
                .unwrap_or_default(),
            kind: 0,
            host: "".into(),
            port: "22".into(),
            username: "".into(),
            auth_method: 1,
            selected_cred_idx: 0,
            effective_cred_name: "".into(),
            effective_cred_username: "".into(),
            effective_inherited: false,
            selected_group_idx: group_index(parent_id, &workspace.groups),
            rdp_domain: "".into(),
            rdp_resolution: format!(
                "{}x{}",
                RdpSettings::DEFAULT_WIDTH,
                RdpSettings::DEFAULT_HEIGHT
            )
            .into(),
            cred_mode: 0,
            inline_password: "".into(),
            inline_has_secret: false,
            color: 0,
            inherited_color: crate::tree::effective_group_color_idx(parent_id, &workspace.groups),
            ssh_keepalive_secs: "".into(),
            ssh_startup_command: "".into(),
        };
        ui.set_profile_form(form);
        begin_editor(&state, &ui, super::state::EditorKind::Profile);
        ui.set_profile_editor_open(true);
    });
}

pub(super) fn open_profile_editor_for_connection(
    ui: &crate::AppWindow,
    shared: &SharedUiState,
    id: ConnectionId,
) -> bool {
    let Some(workspace) = shared.borrow().workspace.clone() else {
        return false;
    };
    let Some(conn) = workspace.connections.iter().find(|conn| conn.id == id) else {
        return false;
    };
    let values = profile_values(conn);
    let (mut cred_mode, direct_cred, inline_user, inline_domain, has_secret) =
        match &conn.credential_source {
            Some(CredentialSource::Inline {
                username,
                domain,
                has_secret,
            }) => (1, None, Some(username.clone()), domain.clone(), *has_secret),
            Some(CredentialSource::Prompt) => (2, None, None, None, false),
            Some(CredentialSource::Object(id)) => (0, Some(*id), None, None, false),
            None => (0, None, None, None, false),
        };
    let username = inline_user.unwrap_or(values.username);
    let domain = inline_domain.unwrap_or(values.rdp_domain);
    let is_keyboard_interactive = values.kind == 0 && values.auth_method == 3;
    if is_keyboard_interactive {
        cred_mode = 2;
    }
    let eff = if is_keyboard_interactive {
        None
    } else {
        direct_cred.or_else(|| {
            conn.group_id
                .and_then(|gid| inherited_credential(gid, &workspace.groups))
        })
    };
    let form = ConnProfile {
        id: crate::domain_ui_id::connection_id_text(conn.id),
        name: conn.name.clone().into(),
        group_id: conn
            .group_id
            .map(crate::domain_ui_id::group_id_text)
            .unwrap_or_default(),
        kind: values.kind,
        host: values.host.into(),
        port: values.port.into(),
        username: username.into(),
        auth_method: values.auth_method,
        selected_cred_idx: if is_keyboard_interactive {
            0
        } else {
            credential_index(
                direct_cred,
                &workspace.credentials,
                &workspace.credential_folders,
            )
        },
        effective_cred_name: eff
            .and_then(|id| workspace.credentials.iter().find(|c| c.id == id))
            .map(|c| c.name.clone())
            .unwrap_or_default()
            .into(),
        effective_cred_username: eff
            .and_then(|id| workspace.credentials.iter().find(|c| c.id == id))
            .and_then(|c| c.username.clone())
            .unwrap_or_default()
            .into(),
        effective_inherited: direct_cred.is_none() && eff.is_some(),
        selected_group_idx: group_index(conn.group_id, &workspace.groups),
        rdp_domain: domain.into(),
        rdp_resolution: values.rdp_resolution.into(),
        cred_mode,
        inline_password: "".into(),
        inline_has_secret: has_secret,
        color: crate::tree::color_label_to_idx(conn.color),
        inherited_color: crate::tree::effective_group_color_idx(conn.group_id, &workspace.groups),
        ssh_keepalive_secs: values.ssh_keepalive_secs.into(),
        ssh_startup_command: values.ssh_startup_command.into(),
    };
    shared.borrow_mut().profile_duplicate_settings = None;
    ui.set_profile_save_error(SharedString::default());
    ui.set_profile_ssh_keepalive_error(SharedString::default());
    ui.set_profile_ssh_startup_command_error(SharedString::default());
    ui.set_profile_ssh_advanced_expanded(false);
    ui.set_profile_form(form);
    begin_editor(shared, ui, super::state::EditorKind::Profile);
    ui.set_profile_editor_open(true);
    true
}

fn wire_edit_connection(ui: &crate::AppWindow, shared: &SharedUiState) {
    let weak = ui.as_weak();
    let state = shared.clone();
    ui.on_edit_conn(move |raw| {
        let Some(ui) = weak.upgrade() else { return };
        let Ok(id) = crate::domain_ui_id::parse_connection_id(raw.as_str()) else {
            return;
        };
        let _ = open_profile_editor_for_connection(&ui, &state, id);
    });
}

fn wire_duplicate_connection(ui: &crate::AppWindow, shared: &SharedUiState) {
    let weak = ui.as_weak();
    let state = shared.clone();
    ui.on_duplicate_conn_row(move |raw| {
        let Some(ui) = weak.upgrade() else { return };
        let Ok(id) = crate::domain_ui_id::parse_connection_id(raw.as_str()) else {
            return;
        };
        let Some(workspace) = state.borrow().workspace.clone() else {
            super::push_toast(&ui, &state, "The workspace is still loading.");
            return;
        };
        let Some(conn) = workspace.connections.iter().find(|conn| conn.id == id) else {
            super::push_toast(&ui, &state, "This connection is no longer available.");
            return;
        };
        if conn.kind == ConnectionKind::LocalTerminal
            && !state.borrow().native_local_terminal_available
        {
            super::push_toast(
                &ui,
                &state,
                "Local terminal profiles cannot be duplicated in this browser because their launch settings are unavailable.",
            );
            return;
        }
        if matches!(&conn.credential_source, Some(CredentialSource::Inline { .. })) {
            super::push_toast(
                &ui,
                &state,
                "This connection uses inline credentials that cannot be preserved by the browser. Replace them with a saved credential in Credentials before duplicating it.",
            );
            return;
        }

        let values = profile_values(conn);
        let (mut cred_mode, direct_cred, inline_user, inline_domain, has_secret) =
            match &conn.credential_source {
                Some(CredentialSource::Inline { .. }) => unreachable!("inline source rejected"),
                Some(CredentialSource::Prompt) => (2, None, None, None, false),
                Some(CredentialSource::Object(id)) => (0, Some(*id), None, None, false),
                None => (0, None, None, None, false),
            };
        let username = inline_user.unwrap_or(values.username);
        let domain = inline_domain.unwrap_or(values.rdp_domain);
        let is_keyboard_interactive = values.kind == 0 && values.auth_method == 3;
        if is_keyboard_interactive {
            cred_mode = 2;
        }
        let effective_credential = if cred_mode == 0 && !is_keyboard_interactive {
            direct_cred.or_else(|| {
                conn.group_id
                    .and_then(|group_id| inherited_credential(group_id, &workspace.groups))
            })
        } else {
            None
        };
        let form = ConnProfile {
            id: SharedString::default(),
            name: format!("{} (copy)", conn.name).into(),
            group_id: conn
                .group_id
                .map(crate::domain_ui_id::group_id_text)
                .unwrap_or_default(),
            kind: values.kind,
            host: values.host.into(),
            port: values.port.into(),
            username: username.into(),
            auth_method: values.auth_method,
            selected_cred_idx: if is_keyboard_interactive { 0 } else { credential_index(
                direct_cred,
                &workspace.credentials,
                &workspace.credential_folders,
            ) },
            effective_cred_name: effective_credential
                .and_then(|id| workspace.credentials.iter().find(|credential| credential.id == id))
                .map(|credential| credential.name.clone())
                .unwrap_or_default()
                .into(),
            effective_cred_username: effective_credential
                .and_then(|id| workspace.credentials.iter().find(|credential| credential.id == id))
                .and_then(|credential| credential.username.clone())
                .unwrap_or_default()
                .into(),
            effective_inherited: direct_cred.is_none() && effective_credential.is_some(),
            selected_group_idx: group_index(conn.group_id, &workspace.groups),
            rdp_domain: domain.into(),
            rdp_resolution: values.rdp_resolution.into(),
            cred_mode,
            inline_password: SharedString::default(),
            inline_has_secret: has_secret,
            color: crate::tree::color_label_to_idx(conn.color),
            inherited_color: crate::tree::effective_group_color_idx(
                conn.group_id,
                &workspace.groups,
            ),
            ssh_keepalive_secs: values.ssh_keepalive_secs.into(),
            ssh_startup_command: values.ssh_startup_command.into(),
        };
        ui.set_profile_form(form);
        begin_editor(&state, &ui, super::state::EditorKind::Profile);
        state.borrow_mut().profile_duplicate_settings = Some(conn.settings.clone());
        ui.set_profile_editor_open(true);
    });
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ProfileFormValues {
    kind: i32,
    host: String,
    port: String,
    username: String,
    auth_method: i32,
    rdp_domain: String,
    rdp_resolution: String,
    ssh_keepalive_secs: String,
    ssh_startup_command: String,
}

fn profile_values(conn: &Connection) -> ProfileFormValues {
    let default_resolution = format!(
        "{}x{}",
        RdpSettings::DEFAULT_WIDTH,
        RdpSettings::DEFAULT_HEIGHT
    );
    match &conn.settings {
        ConnectionSettings::Ssh(v) => ProfileFormValues {
            kind: 0,
            host: v.host.clone(),
            port: v.port.to_string(),
            username: v.username.clone(),
            auth_method: match v.auth_method {
                SshAuthMethod::Password => 1,
                SshAuthMethod::Agent => 2,
                SshAuthMethod::KeyboardInteractive => 3,
                SshAuthMethod::PublicKey { .. } => 0,
            },
            rdp_domain: String::new(),
            rdp_resolution: default_resolution,
            ssh_keepalive_secs: v.keepalive_secs.map(|s| s.to_string()).unwrap_or_default(),
            ssh_startup_command: v.startup_command.clone().unwrap_or_default(),
        },
        ConnectionSettings::Rdp(v) => ProfileFormValues {
            kind: 1,
            host: v.host.clone(),
            port: v.port.to_string(),
            username: v.username.clone().unwrap_or_default(),
            auth_method: 1,
            rdp_domain: v.domain.clone().unwrap_or_default(),
            rdp_resolution: format!("{}x{}", v.width, v.height),
            ssh_keepalive_secs: String::new(),
            ssh_startup_command: String::new(),
        },
        ConnectionSettings::Telnet(v) => ProfileFormValues {
            kind: 2,
            host: v.host.clone(),
            port: v.port.to_string(),
            username: String::new(),
            auth_method: 1,
            rdp_domain: String::new(),
            rdp_resolution: default_resolution,
            ssh_keepalive_secs: String::new(),
            ssh_startup_command: String::new(),
        },
        ConnectionSettings::Local(_) => ProfileFormValues {
            kind: 3,
            host: String::new(),
            port: String::new(),
            username: String::new(),
            auth_method: 1,
            rdp_domain: String::new(),
            rdp_resolution: default_resolution,
            ssh_keepalive_secs: String::new(),
            ssh_startup_command: String::new(),
        },
    }
}

fn inherited_credential(mut group_id: GroupId, groups: &[Group]) -> Option<CredentialId> {
    for _ in 0..=groups.len() {
        let group = groups.iter().find(|group| group.id == group_id)?;
        if group.default_credential.is_some() {
            return group.default_credential;
        }
        group_id = group.parent_id?;
    }
    None
}

fn wire_profile_save(ui: &crate::AppWindow, shared: &SharedUiState) {
    ui.set_profile_save_and_connect_available(true);
    {
        let weak = ui.as_weak();
        let state = shared.clone();
        ui.on_profile_save(move || {
            let Some(ui) = weak.upgrade() else { return };
            submit_profile_save(&ui, &state, false);
        });
    }
    {
        let weak = ui.as_weak();
        let state = shared.clone();
        ui.on_profile_save_and_connect(move || {
            let Some(ui) = weak.upgrade() else { return };
            submit_profile_save(&ui, &state, true);
        });
    }
}

fn submit_profile_save(ui: &crate::AppWindow, state: &SharedUiState, connect_after_save: bool) {
    ui.set_profile_ssh_keepalive_error(SharedString::default());
    ui.set_profile_ssh_startup_command_error(SharedString::default());
    let mut form = ui.get_profile_form();
    let Ok(id) = crate::domain_ui_id::parse_connection_form_id(form.id.as_str()) else {
        super::push_toast(ui, state, "Invalid connection ID.");
        return;
    };
    let Ok(_raw_group) = crate::domain_ui_id::parse_optional_group_id(form.group_id.as_str())
    else {
        super::push_toast(ui, state, "Invalid group ID.");
        return;
    };
    let workspace = state.borrow().workspace.clone();
    let Some(workspace) = workspace else {
        super::push_toast(ui, state, "The workspace is still loading.");
        return;
    };
    let existing = workspace.connections.iter().find(|conn| conn.id == id);
    let group_id = group_at_index(form.selected_group_idx, &workspace.groups);
    if form.selected_group_idx > 0 && group_id.is_none() {
        super::push_toast(ui, state, "The selected group no longer exists.");
        return;
    }
    let kind = match form.kind {
        1 => ConnectionKind::Rdp,
        2 => ConnectionKind::Telnet,
        3 => ConnectionKind::LocalTerminal,
        _ => ConnectionKind::Ssh,
    };
    let is_keyboard_interactive = kind == ConnectionKind::Ssh && form.auth_method == 3;
    if is_keyboard_interactive
        && existing.is_some_and(|connection| {
            matches!(
                connection.credential_source.as_ref(),
                Some(CredentialSource::Inline { .. })
            )
        })
    {
        ui.set_profile_save_error(
            "This inline profile cannot be converted to Keyboard Interactive in the browser. Create a new keyboard-interactive connection instead."
                .into(),
        );
        return;
    }
    if ui.get_shared_browser_credential_mode()
        && matches!(kind, ConnectionKind::Ssh | ConnectionKind::Rdp)
        && form.cred_mode == 1
        && !is_keyboard_interactive
    {
        let message = if existing.is_some_and(|connection| {
            matches!(
                connection.credential_source.as_ref(),
                Some(CredentialSource::Inline { .. })
            )
        }) {
            "Inline credentials are unavailable in the browser. Create a new connection using Reference."
        } else {
            "Inline passwords are unavailable for SSH and RDP profiles in the browser. Create a Password credential and use Reference."
        };
        ui.set_profile_save_error(message.into());
        return;
    }
    let direct = credential_at_index(
        form.selected_cred_idx,
        &workspace.credentials,
        &workspace.credential_folders,
    );
    let ssh_key_ref = if kind == ConnectionKind::Ssh && form.auth_method == 0 {
        if form.cred_mode != 0 {
            ui.set_profile_save_error(
                "Public-key authentication requires a saved SSH-key credential in Reference mode."
                    .into(),
            );
            return;
        }
        let effective_credential =
            direct.or_else(|| group_id.and_then(|id| inherited_credential(id, &workspace.groups)));
        let Some(credential_id) = effective_credential.filter(|id| {
            workspace.credentials.iter().any(|credential| {
                credential.id == *id
                    && matches!(
                        credential.kind,
                        CredentialKind::SshKey | CredentialKind::SshKeyWithPassphrase
                    )
            })
        }) else {
            ui.set_profile_save_error(
                "Select a saved SSH-key credential for public-key authentication.".into(),
            );
            return;
        };
        Some(cm_core::CredentialRef::new(
            credential_id,
            cm_core::CredentialPurpose::SshKey,
        ))
    } else {
        None
    };
    let duplicate_settings = state.borrow().profile_duplicate_settings.clone();
    let base_settings = existing
        .map(|connection| &connection.settings)
        .or(duplicate_settings.as_ref());
    let settings = match profile_settings(&form, kind, base_settings, ssh_key_ref) {
        Ok(value) => value,
        Err(ProfileSettingsError::SshAdvanced(err)) => {
            ui.set_profile_ssh_keepalive_error(err.keepalive_error.as_deref().unwrap_or("").into());
            ui.set_profile_ssh_startup_command_error(
                err.startup_command_error.as_deref().unwrap_or("").into(),
            );
            ui.set_profile_save_error(err.summary().into());
            ui.set_profile_ssh_advanced_expanded(true);
            return;
        }
        Err(ProfileSettingsError::General(error)) => {
            super::push_toast(ui, state, &error);
            return;
        }
    };
    let source = if is_keyboard_interactive {
        Some(CredentialSource::Prompt)
    } else {
        match form.cred_mode {
            1 => Some(CredentialSource::Inline {
                username: form.username.trim().to_owned(),
                domain: if kind == ConnectionKind::Rdp && !form.rdp_domain.trim().is_empty() {
                    Some(form.rdp_domain.trim().to_owned())
                } else {
                    None
                },
                has_secret: !form.inline_password.is_empty() || form.inline_has_secret,
            }),
            2 => Some(CredentialSource::Prompt),
            _ => direct.map(CredentialSource::Object),
        }
    };
    let sort = if let Some(existing_sort) = existing
        .filter(|connection| connection.group_id == group_id)
        .map(|c| c.sort)
    {
        existing_sort
    } else {
        let sibling = workspace
            .connections
            .iter()
            .filter(|c| c.group_id == group_id && c.id != id)
            .map(|c| c.sort)
            .max();
        let Some(sort) = sibling.map_or(Some(0), |v| v.checked_add(1)) else {
            super::push_toast(ui, state, "Connection ordering is exhausted.");
            return;
        };
        sort
    };
    let now = now_secs();
    let created = workspace
        .connections
        .iter()
        .find(|c| c.id == id)
        .map(|c| c.created_at)
        .unwrap_or(now);
    let color = crate::tree::color_label_from_idx(form.color);
    let connection = match Connection::new(
        id,
        group_id,
        form.name.to_string(),
        kind,
        settings,
        source,
        sort,
        created,
        now,
    ) {
        Ok(v) => v.with_color(color),
        Err(e) => {
            super::push_toast(ui, state, &format!("Invalid connection: {e}"));
            return;
        }
    };
    let password = if is_keyboard_interactive {
        String::new()
    } else {
        form.inline_password.to_string()
    };
    let secret_intent = if !is_keyboard_interactive && !password.is_empty() {
        InlineSecretIntent::Replace(cm_core::Secret::from_string(password))
    } else if id == ConnectionId::UNSAVED && connection.credential_source.is_none() {
        // Clear is valid only for a genuinely source-less new profile.
        // Object-backed profiles have no inline secret to clear.
        InlineSecretIntent::Clear
    } else {
        InlineSecretIntent::Keep
    };
    if let Some(editor) = state
        .borrow_mut()
        .editor_mut(super::state::EditorKind::Profile)
        .as_mut()
    {
        editor.connect_after_save = connect_after_save;
    }
    let correlation = editor_ticket(state, super::state::EditorKind::Profile);
    let accepted = submit_editor_mutation(
        ui,
        state,
        WorkspaceMutation::UpsertConnection {
            value: connection,
            secret_intent,
            local_settings_intent: if id == ConnectionId::UNSAVED
                && duplicate_settings
                    .as_ref()
                    .is_some_and(|settings| matches!(settings, ConnectionSettings::Local(_)))
            {
                LocalSettingsIntent::Replace
            } else {
                local_settings_intent(kind)
            },
        },
        correlation,
    );
    if accepted.is_some() {
        form.inline_password = SharedString::default();
        ui.set_profile_form(form);
    } else if let Some(editor) = state
        .borrow_mut()
        .editor_mut(super::state::EditorKind::Profile)
        .as_mut()
    {
        editor.connect_after_save = false;
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ProfileSettingsError {
    General(String),
    SshAdvanced(crate::profile_validation::SshAdvancedValidationError),
}

fn profile_settings(
    form: &ConnProfile,
    kind: ConnectionKind,
    base_settings: Option<&ConnectionSettings>,
    ssh_key_ref: Option<cm_core::CredentialRef>,
) -> Result<ConnectionSettings, ProfileSettingsError> {
    Ok(match kind {
        ConnectionKind::Ssh => {
            let (keepalive_secs, startup_command) =
                crate::profile_validation::validate_ssh_advanced_fields(
                    form.ssh_keepalive_secs.as_str(),
                    form.ssh_startup_command.as_str(),
                )
                .map_err(ProfileSettingsError::SshAdvanced)?;
            let mut settings = base_settings
                .and_then(|s| match s {
                    ConnectionSettings::Ssh(ssh) => Some(ssh.clone()),
                    _ => None,
                })
                .unwrap_or_else(|| {
                    SshSettings::new("", SshSettings::DEFAULT_PORT, "", SshAuthMethod::Password)
                });
            settings.host = form.host.to_string();
            settings.port = profile_port(form).map_err(ProfileSettingsError::General)?;
            settings.username = form.username.to_string();
            settings.auth_method = match form.auth_method {
                0 => SshAuthMethod::PublicKey {
                    key_ref: ssh_key_ref.ok_or_else(|| {
                        ProfileSettingsError::General(
                            "Select a saved SSH-key credential for public-key authentication."
                                .to_owned(),
                        )
                    })?,
                },
                2 => SshAuthMethod::Agent,
                3 => SshAuthMethod::KeyboardInteractive,
                _ => SshAuthMethod::Password,
            };
            settings.keepalive_secs = keepalive_secs;
            settings.startup_command = startup_command;
            ConnectionSettings::Ssh(settings)
        }
        ConnectionKind::Rdp => {
            let mut pair = form.rdp_resolution.split('x');
            let width = pair
                .next()
                .and_then(|x| x.parse::<u16>().ok())
                .unwrap_or(RdpSettings::DEFAULT_WIDTH);
            let height = pair
                .next()
                .and_then(|x| x.parse::<u16>().ok())
                .unwrap_or(RdpSettings::DEFAULT_HEIGHT);
            if pair.next().is_some() {
                return Err(ProfileSettingsError::General(
                    "Resolution must be WIDTHxHEIGHT".into(),
                ));
            }
            ConnectionSettings::Rdp(RdpSettings {
                host: form.host.to_string(),
                port: profile_port(form).map_err(ProfileSettingsError::General)?,
                domain: if form.rdp_domain.trim().is_empty() {
                    None
                } else {
                    Some(form.rdp_domain.trim().to_owned())
                },
                username: if form.username.trim().is_empty() {
                    None
                } else {
                    Some(form.username.trim().to_owned())
                },
                width,
                height,
                color_depth: base_settings
                    .and_then(|settings| match settings {
                        ConnectionSettings::Rdp(settings) => Some(settings.color_depth),
                        _ => None,
                    })
                    .unwrap_or(32),
            })
        }
        ConnectionKind::Telnet => ConnectionSettings::Telnet(TelnetSettings {
            host: form.host.trim().to_owned(),
            port: profile_port(form).map_err(ProfileSettingsError::General)?,
        }),
        ConnectionKind::LocalTerminal => ConnectionSettings::Local(
            base_settings
                .and_then(|settings| match settings {
                    ConnectionSettings::Local(settings) => Some(settings.clone()),
                    _ => None,
                })
                .unwrap_or_default(),
        ),
    })
}

fn profile_port(form: &ConnProfile) -> Result<u16, String> {
    form.port
        .as_str()
        .parse::<u16>()
        .map_err(|_| "Port must be between 1 and 65535".to_owned())
}

fn local_settings_intent(kind: ConnectionKind) -> LocalSettingsIntent {
    if kind == ConnectionKind::LocalTerminal {
        LocalSettingsIntent::Preserve
    } else {
        LocalSettingsIntent::Replace
    }
}

fn wire_new_group(ui: &crate::AppWindow, shared: &SharedUiState) {
    let weak = ui.as_weak();
    let state = shared.clone();
    ui.on_new_group(move |raw| {
        let Some(ui) = weak.upgrade() else { return };
        let Ok(parent) = crate::domain_ui_id::parse_optional_group_id(raw.as_str()) else {
            return;
        };
        let Some(ws) = state.borrow().workspace.clone() else {
            return;
        };
        let idx = group_index(parent, &ws.groups);
        ui.set_group_form(GroupForm {
            id: SharedString::default(),
            name: "New Group".into(),
            parent_id: parent
                .map(crate::domain_ui_id::group_id_text)
                .unwrap_or_default(),
            default_cred_idx: 0,
            selected_parent_idx: idx,
            color: 0,
            inherited_color: crate::tree::effective_group_color_idx(parent, &ws.groups),
        });
        begin_editor(&state, &ui, super::state::EditorKind::Group);
        ui.set_group_editor_open(true);
    });
}
fn wire_edit_group(ui: &crate::AppWindow, shared: &SharedUiState) {
    let weak = ui.as_weak();
    let state = shared.clone();
    ui.on_edit_group(move |raw| {
        let Some(ui) = weak.upgrade() else { return };
        let Ok(id) = crate::domain_ui_id::parse_group_id(raw.as_str()) else {
            return;
        };
        let Some(ws) = state.borrow().workspace.clone() else {
            return;
        };
        let Some(g) = ws.groups.iter().find(|g| g.id == id) else {
            return;
        };
        ui.set_group_form(GroupForm {
            id: crate::domain_ui_id::group_id_text(g.id),
            name: g.name.clone().into(),
            parent_id: g
                .parent_id
                .map(crate::domain_ui_id::group_id_text)
                .unwrap_or_default(),
            default_cred_idx: credential_index(
                g.default_credential,
                &ws.credentials,
                &ws.credential_folders,
            ),
            selected_parent_idx: group_index(g.parent_id, &ws.groups),
            color: crate::tree::color_label_to_idx(g.color),
            inherited_color: crate::tree::effective_group_color_idx(g.parent_id, &ws.groups),
        });
        begin_editor(&state, &ui, super::state::EditorKind::Group);
        ui.set_group_editor_open(true);
    });
}
fn wire_group_save(ui: &crate::AppWindow, shared: &SharedUiState) {
    let weak = ui.as_weak();
    let state = shared.clone();
    ui.on_group_save(move || {
        let Some(ui) = weak.upgrade() else { return };
        let form = ui.get_group_form();
        let Ok(id) = crate::domain_ui_id::parse_group_form_id(form.id.as_str()) else {
            super::push_toast(&ui, &state, "Invalid group ID.");
            return;
        };
        let Ok(_) = crate::domain_ui_id::parse_optional_group_id(form.parent_id.as_str()) else {
            super::push_toast(&ui, &state, "Invalid parent group ID.");
            return;
        };
        let Some(ws) = state.borrow().workspace.clone() else {
            return;
        };
        let parent = group_at_index(form.selected_parent_idx, &ws.groups);
        if form.selected_parent_idx > 0 && parent.is_none() {
            super::push_toast(&ui, &state, "The selected parent no longer exists.");
            return;
        }
        if id != GroupId::UNSAVED && parent.is_some_and(|p| would_cycle(id, p, &ws.groups)) {
            super::push_toast(
                &ui,
                &state,
                "A group cannot be moved into itself or a descendant.",
            );
            return;
        }
        let sort = next_sort(
            ws.groups
                .iter()
                .filter(|g| g.parent_id == parent && g.id != id),
            |g| g.sort,
        )
        .unwrap_or(0);
        let color = crate::tree::color_label_from_idx(form.color);
        let value = Group {
            id,
            parent_id: parent,
            name: form.name.to_string(),
            sort,
            default_credential: credential_at_index(
                form.default_cred_idx,
                &ws.credentials,
                &ws.credential_folders,
            ),
            color,
        };
        submit_editor_mutation(
            &ui,
            &state,
            WorkspaceMutation::UpsertGroup { value },
            editor_ticket(&state, super::state::EditorKind::Group),
        );
    });
}
fn would_cycle(id: GroupId, mut parent: GroupId, groups: &[Group]) -> bool {
    for _ in 0..=groups.len() {
        if parent == id {
            return true;
        }
        let Some(group) = groups.iter().find(|g| g.id == parent) else {
            return false;
        };
        let Some(next) = group.parent_id else {
            return false;
        };
        parent = next;
    }
    true
}

fn wire_new_credential(ui: &crate::AppWindow, shared: &SharedUiState) {
    let weak = ui.as_weak();
    let state = shared.clone();
    ui.on_new_cred(move |raw| {
        let Some(ui) = weak.upgrade() else { return };
        let Ok(folder) = crate::domain_ui_id::parse_optional_credential_folder_id(raw.as_str())
        else {
            return;
        };
        let Some(ws) = state.borrow().workspace.clone() else {
            return;
        };
        if ui.get_shared_browser_credential_mode()
            && !ui.get_workspace_saved_credentials_supported()
        {
            super::push_toast(
                &ui,
                &state,
                "Saved credentials are unavailable in this browser.",
            );
            return;
        }
        ui.set_cred_form(CredFormData {
            id: SharedString::default(),
            name: "New Credential".into(),
            kind: 0,
            username: SharedString::default(),
            folder_id: folder
                .map(crate::domain_ui_id::credential_folder_id_text)
                .unwrap_or_default(),
            selected_folder_idx: folder_index(folder, &ws.credential_folders),
            secret: SharedString::default(),
            passphrase: SharedString::default(),
            clear_secret: false,
        });
        begin_editor(&state, &ui, super::state::EditorKind::Credential);
        ui.set_cred_editor_open(true);
    });
}

fn eligible_folder_parents(
    editing: Option<CredentialFolderId>,
    folders: &[CredentialFolder],
) -> Vec<Option<CredentialFolderId>> {
    let mut excluded = std::collections::HashSet::new();
    if let Some(id) = editing {
        excluded.insert(id);
        loop {
            let before = excluded.len();
            let children: Vec<_> = folders
                .iter()
                .filter(|f| f.parent_id.is_some_and(|p| excluded.contains(&p)))
                .map(|f| f.id)
                .collect();
            excluded.extend(children);
            if excluded.len() == before {
                break;
            }
        }
    }
    let mut sorted: Vec<&CredentialFolder> = folders
        .iter()
        .filter(|f| !excluded.contains(&f.id))
        .collect();
    sorted.sort_by_key(|f| (f.sort, f.id.get()));
    let mut result = vec![None];
    result.extend(sorted.into_iter().map(|f| Some(f.id)));
    result
}

fn wire_new_credential_folder(ui: &crate::AppWindow, shared: &SharedUiState) {
    let weak = ui.as_weak();
    let state = shared.clone();
    ui.on_new_cred_folder(move |raw_parent| {
        let Some(ui) = weak.upgrade() else { return };
        let Ok(parent) =
            crate::domain_ui_id::parse_optional_credential_folder_id(raw_parent.as_str())
        else {
            return;
        };
        let Some(ws) = state.borrow().workspace.clone() else {
            return;
        };
        let choices = eligible_folder_parents(None, &ws.credential_folders);
        let names = folder_parent_names(&choices, &ws.credential_folders);
        ui.set_cred_folder_parent_name_list(ModelRc::from(Rc::new(VecModel::from(names))));
        ui.set_cred_folder_form(crate::generated_ui::CredFolderFormData {
            id: "".into(),
            name: "New Folder".into(),
            parent_id: parent
                .map(crate::domain_ui_id::credential_folder_id_text)
                .unwrap_or_default(),
            selected_parent_idx: choices.iter().position(|p| *p == parent).unwrap_or(0) as i32,
        });
        begin_editor(&state, &ui, super::state::EditorKind::CredentialFolder);
        ui.set_cred_folder_editor_open(true);
    });
}

fn wire_edit_credential_folder(ui: &crate::AppWindow, shared: &SharedUiState) {
    let weak = ui.as_weak();
    let state = shared.clone();
    ui.on_edit_cred_folder(move |raw| {
        let Some(ui) = weak.upgrade() else { return };
        let Ok(id) = crate::domain_ui_id::parse_credential_folder_id(raw.as_str()) else {
            return;
        };
        let Some(ws) = state.borrow().workspace.clone() else {
            return;
        };
        let Some(folder) = ws.credential_folders.iter().find(|f| f.id == id) else {
            return;
        };
        let choices = eligible_folder_parents(Some(id), &ws.credential_folders);
        let names = folder_parent_names(&choices, &ws.credential_folders);
        ui.set_cred_folder_parent_name_list(ModelRc::from(Rc::new(VecModel::from(names))));
        ui.set_cred_folder_form(crate::generated_ui::CredFolderFormData {
            id: crate::domain_ui_id::credential_folder_id_text(id),
            name: folder.name.clone().into(),
            parent_id: folder
                .parent_id
                .map(crate::domain_ui_id::credential_folder_id_text)
                .unwrap_or_default(),
            selected_parent_idx: choices
                .iter()
                .position(|p| *p == folder.parent_id)
                .unwrap_or(0) as i32,
        });
        begin_editor(&state, &ui, super::state::EditorKind::CredentialFolder);
        ui.set_cred_folder_editor_open(true);
    });
}

fn folder_parent_names(
    choices: &[Option<CredentialFolderId>],
    folders: &[CredentialFolder],
) -> Vec<SharedString> {
    choices
        .iter()
        .map(|choice| match choice {
            None => SharedString::from("Root (no folder)"),
            Some(id) => folders
                .iter()
                .find(|f| f.id == *id)
                .map(|f| f.name.clone().into())
                .unwrap_or_default(),
        })
        .collect()
}

fn wire_save_credential_folder(ui: &crate::AppWindow, shared: &SharedUiState) {
    let weak = ui.as_weak();
    let state = shared.clone();
    ui.on_cred_folder_save(move || {
        let Some(ui) = weak.upgrade() else { return };
        let form = ui.get_cred_folder_form();
        let Ok(id) = crate::domain_ui_id::parse_credential_folder_form_id(form.id.as_str()) else {
            super::set_editor_error(
                &ui,
                super::state::EditorKind::CredentialFolder,
                "Invalid credential folder ID.",
            );
            return;
        };
        let Some(ws) = state.borrow().workspace.clone() else {
            return;
        };
        let choices = eligible_folder_parents(
            (id != CredentialFolderId::UNSAVED).then_some(id),
            &ws.credential_folders,
        );
        let Some(parent) = usize::try_from(form.selected_parent_idx)
            .ok()
            .and_then(|i| choices.get(i))
            .copied()
        else {
            super::set_editor_error(
                &ui,
                super::state::EditorKind::CredentialFolder,
                "Select a valid parent folder.",
            );
            return;
        };
        if id != CredentialFolderId::UNSAVED
            && parent.is_some_and(|p| folder_would_cycle(id, p, &ws.credential_folders))
        {
            super::set_editor_error(
                &ui,
                super::state::EditorKind::CredentialFolder,
                "A folder cannot be moved into itself or a descendant.",
            );
            return;
        }
        let existing = ws.credential_folders.iter().find(|f| f.id == id);
        let sort = if existing.is_some_and(|f| f.parent_id == parent) {
            existing.map(|f| f.sort).unwrap_or(0)
        } else {
            let Some(sort) = next_sort(
                ws.credential_folders
                    .iter()
                    .filter(|f| f.parent_id == parent && f.id != id),
                |f| f.sort,
            ) else {
                super::set_editor_error(
                    &ui,
                    super::state::EditorKind::CredentialFolder,
                    "Folder ordering is exhausted.",
                );
                return;
            };
            sort
        };
        let value = CredentialFolder {
            id,
            parent_id: parent,
            name: form.name.to_string(),
            sort,
        };
        submit_editor_mutation(
            &ui,
            &state,
            WorkspaceMutation::UpsertCredentialFolder { value },
            editor_ticket(&state, super::state::EditorKind::CredentialFolder),
        );
    });
}

fn folder_would_cycle(
    id: CredentialFolderId,
    mut parent: CredentialFolderId,
    folders: &[CredentialFolder],
) -> bool {
    for _ in 0..=folders.len() {
        if parent == id {
            return true;
        }
        let Some(folder) = folders.iter().find(|f| f.id == parent) else {
            return false;
        };
        let Some(next) = folder.parent_id else {
            return false;
        };
        parent = next;
    }
    true
}

fn wire_reorder_conn_group(ui: &crate::AppWindow, shared: &SharedUiState) {
    let weak = ui.as_weak();
    let state = shared.clone();
    ui.on_reorder_conn_row(move |raw, direction| {
        let Some(ui) = weak.upgrade() else { return };
        let Ok(id) = crate::domain_ui_id::parse_connection_id(raw.as_str()) else {
            return;
        };
        let Some(workspace) = state.borrow().workspace.clone() else {
            return;
        };
        if state.borrow().refresh_required || state.borrow().ordering_plan.is_some() {
            return;
        }
        let Some(current) = workspace.connections.iter().find(|value| value.id == id) else {
            return;
        };
        let mut siblings: Vec<_> = workspace
            .connections
            .iter()
            .filter(|value| value.group_id == current.group_id)
            .collect();
        siblings.sort_by_key(|value| (value.sort, value.id.get()));
        let Some(index) = siblings.iter().position(|value| value.id == id) else {
            return;
        };
        let delta = if direction < 0 { -1isize } else { 1 };
        let Some(target) = index
            .checked_add_signed(delta)
            .filter(|target| *target < siblings.len())
        else {
            return;
        };
        let mut ordered: Vec<_> = siblings.iter().map(|value| value.id).collect();
        ordered.swap(index, target);
        let mut changes = Vec::new();
        for (position, moved_id) in ordered.iter().enumerate() {
            let Ok(sort) = i64::try_from(position) else {
                return;
            };
            let old = siblings
                .iter()
                .find(|value| value.id == *moved_id)
                .expect("ordered sibling exists");
            if old.sort != sort {
                changes.push(super::state::OrderedMove::Connection {
                    id: old.id,
                    group_id: old.group_id,
                    sort,
                });
            }
        }
        begin_order_plan(&ui, &state, super::state::OrderKind::Connections, changes);
    });

    let weak = ui.as_weak();
    let state = shared.clone();
    ui.on_reorder_group_row(move |raw, direction| {
        let Some(ui) = weak.upgrade() else { return };
        let Ok(id) = crate::domain_ui_id::parse_group_id(raw.as_str()) else {
            return;
        };
        let Some(workspace) = state.borrow().workspace.clone() else {
            return;
        };
        if state.borrow().refresh_required || state.borrow().ordering_plan.is_some() {
            return;
        }
        let Some(current) = workspace.groups.iter().find(|value| value.id == id) else {
            return;
        };
        let mut siblings: Vec<_> = workspace
            .groups
            .iter()
            .filter(|value| value.parent_id == current.parent_id)
            .collect();
        siblings.sort_by_key(|value| (value.sort, value.id.get()));
        let Some(index) = siblings.iter().position(|value| value.id == id) else {
            return;
        };
        let delta = if direction < 0 { -1isize } else { 1 };
        let Some(target) = index
            .checked_add_signed(delta)
            .filter(|target| *target < siblings.len())
        else {
            return;
        };
        let mut ordered: Vec<_> = siblings.iter().map(|value| value.id).collect();
        ordered.swap(index, target);
        let mut changes = Vec::new();
        for (position, moved_id) in ordered.iter().enumerate() {
            let Ok(sort) = i64::try_from(position) else {
                return;
            };
            let old = siblings
                .iter()
                .find(|value| value.id == *moved_id)
                .expect("ordered sibling exists");
            if old.sort != sort {
                changes.push(super::state::OrderedMove::Group {
                    id: old.id,
                    parent_id: old.parent_id,
                    sort,
                });
            }
        }
        begin_order_plan(&ui, &state, super::state::OrderKind::Groups, changes);
    });
}

fn apply_browser_tree_drop_indicator(
    ui: &crate::AppWindow,
    ind: crate::tree_drag::TreeDropIndicator,
) {
    if ui.get_tree_drop_line_visible() != ind.line_visible {
        ui.set_tree_drop_line_visible(ind.line_visible);
    }
    if ind.line_visible && (ui.get_tree_drop_line_y() - ind.line_y).abs() > 0.25 {
        ui.set_tree_drop_line_y(ind.line_y);
    }
    if ui.get_tree_drop_group_index() != ind.group_index {
        ui.set_tree_drop_group_index(ind.group_index);
    }
}

fn wire_tree_drag(ui: &crate::AppWindow, shared: &SharedUiState) {
    ui.set_tree_drag_available(true);

    let weak = ui.as_weak();
    let state = shared.clone();
    ui.on_tree_drag_move(move |source_idx, content_y, row_height| {
        let Some(ui) = weak.upgrade() else { return };
        if !ui.get_workspace_writable() || !ui.get_conn_filter().is_empty() {
            apply_browser_tree_drop_indicator(&ui, crate::tree_drag::TreeDropIndicator::none());
            return;
        }
        let Some(src) = usize::try_from(source_idx).ok() else {
            apply_browser_tree_drop_indicator(&ui, crate::tree_drag::TreeDropIndicator::none());
            return;
        };
        let workspace = {
            let current = state.borrow();
            if !current.conn_filter.is_empty()
                || current.refresh_required
                || current.ordering_plan.is_some()
            {
                None
            } else {
                current.workspace.clone()
            }
        };
        let Some(workspace) = workspace else {
            apply_browser_tree_drop_indicator(&ui, crate::tree_drag::TreeDropIndicator::none());
            return;
        };
        let model = ui.get_connections();
        let rows: Vec<crate::ConnRow> = (0..model.row_count())
            .filter_map(|i| model.row_data(i))
            .collect();
        let ind = crate::tree_drag::resolve_tree_drop_target(
            &rows,
            &workspace.groups,
            &workspace.connections,
            src,
            content_y,
            row_height,
        );
        apply_browser_tree_drop_indicator(&ui, ind);
    });

    let weak = ui.as_weak();
    let state = shared.clone();
    ui.on_tree_drag_drop(move |source_idx, content_y, row_height| {
        let Some(ui) = weak.upgrade() else { return };
        apply_browser_tree_drop_indicator(&ui, crate::tree_drag::TreeDropIndicator::none());
        if !ui.get_workspace_writable() || !ui.get_conn_filter().is_empty() {
            return;
        }
        let Ok(src) = usize::try_from(source_idx) else {
            return;
        };
        let workspace = {
            let current = state.borrow();
            if !current.conn_filter.is_empty()
                || current.refresh_required
                || current.ordering_plan.is_some()
            {
                return;
            }
            current.workspace.clone()
        };
        let Some(workspace) = workspace else { return };
        let model = ui.get_connections();
        let rows: Vec<crate::ConnRow> = (0..model.row_count())
            .filter_map(|i| model.row_data(i))
            .collect();
        let ind = crate::tree_drag::resolve_tree_drop_target(
            &rows,
            &workspace.groups,
            &workspace.connections,
            src,
            content_y,
            row_height,
        );
        let Some(target) = ind.target else { return };
        let Some(plan) = crate::tree_drag::plan_tree_drop(
            &rows,
            &workspace.groups,
            &workspace.connections,
            src,
            target,
        ) else {
            return;
        };
        match plan {
            crate::tree_drag::TreeMovePlan::Connections(moves) => {
                let changes: Vec<_> = moves
                    .into_iter()
                    .map(|m| super::state::OrderedMove::Connection {
                        id: m.id,
                        group_id: m.group_id,
                        sort: m.sort,
                    })
                    .collect();
                begin_order_plan(&ui, &state, super::state::OrderKind::Connections, changes);
            }
            crate::tree_drag::TreeMovePlan::Groups(moves) => {
                let changes: Vec<_> = moves
                    .into_iter()
                    .map(|m| super::state::OrderedMove::Group {
                        id: m.id,
                        parent_id: m.parent_id,
                        sort: m.sort,
                    })
                    .collect();
                begin_order_plan(&ui, &state, super::state::OrderKind::Groups, changes);
            }
        }
    });

    let weak = ui.as_weak();
    let cancel_state = shared.clone();
    ui.on_tree_drag_cancel(move || {
        if let Some(ui) = weak.upgrade() {
            apply_browser_tree_drop_indicator(&ui, crate::tree_drag::TreeDropIndicator::none());
            super::sessions::clear_browser_drop_overlay(&ui, &cancel_state);
        }
    });
}

fn wire_reorder_credential_folder(ui: &crate::AppWindow, shared: &SharedUiState) {
    let weak = ui.as_weak();
    let state = shared.clone();
    ui.on_reorder_cred_folder(move |raw, direction| {
        let Some(ui) = weak.upgrade() else { return };
        let Ok(id) = crate::domain_ui_id::parse_credential_folder_id(raw.as_str()) else {
            return;
        };
        let Some(workspace) = state.borrow().workspace.clone() else {
            return;
        };
        if state.borrow().refresh_required || state.borrow().ordering_plan.is_some() {
            return;
        }
        let Some(current) = workspace
            .credential_folders
            .iter()
            .find(|value| value.id == id)
        else {
            return;
        };
        let mut siblings: Vec<_> = workspace
            .credential_folders
            .iter()
            .filter(|value| value.parent_id == current.parent_id)
            .collect();
        siblings.sort_by_key(|value| (value.sort, value.id.get()));
        let Some(index) = siblings.iter().position(|value| value.id == id) else {
            return;
        };
        let delta = if direction < 0 { -1isize } else { 1 };
        let Some(target) = index
            .checked_add_signed(delta)
            .filter(|target| *target < siblings.len())
        else {
            return;
        };
        let mut ordered: Vec<_> = siblings.iter().map(|value| value.id).collect();
        ordered.swap(index, target);
        let mut changes = Vec::new();
        for (position, moved_id) in ordered.iter().enumerate() {
            let Ok(sort) = i64::try_from(position) else {
                return;
            };
            let old = siblings
                .iter()
                .find(|value| value.id == *moved_id)
                .expect("ordered sibling exists");
            if old.sort != sort {
                changes.push(super::state::OrderedMove::CredentialFolder {
                    id: old.id,
                    parent_id: old.parent_id,
                    sort,
                });
            }
        }
        begin_order_plan(
            &ui,
            &state,
            super::state::OrderKind::CredentialFolders,
            changes,
        );
    });
}

fn begin_order_plan(
    ui: &crate::AppWindow,
    shared: &SharedUiState,
    kind: super::state::OrderKind,
    changes: Vec<super::state::OrderedMove>,
) {
    if changes.is_empty() {
        return;
    }
    let (generation, revision) = {
        let mut state = shared.borrow_mut();
        if state.refresh_required || state.ordering_plan.is_some() {
            return;
        }
        state.next_order_plan_generation = state.next_order_plan_generation.wrapping_add(1).max(1);
        let generation = state.next_order_plan_generation;
        state.ordering_plan = Some(super::state::WorkspaceReorderPlan {
            generation,
            kind,
            changes,
            next_index: 0,
        });
        (generation, state.revision)
    };
    if kind == super::state::OrderKind::CredentialFolders {
        ui.set_cred_folder_reorder_pending(true);
    }
    let Some(revision) = revision else {
        stop_order_plan(ui, shared);
        return;
    };
    submit_next_order_plan_step(ui, shared, generation, revision);
}

pub(super) fn submit_next_order_plan_step(
    ui: &crate::AppWindow,
    shared: &SharedUiState,
    generation: u64,
    revision: cm_core::application::WorkspaceRevision,
) {
    let next = {
        let state = shared.borrow();
        let Some(plan) = state
            .ordering_plan
            .as_ref()
            .filter(|plan| plan.generation == generation)
        else {
            return;
        };
        plan.changes
            .get(plan.next_index)
            .copied()
            .map(|change| (plan.next_index, change))
    };
    let Some((step_index, change)) = next else {
        stop_order_plan(ui, shared);
        return;
    };
    let accepted = super::submit(
        ui,
        shared,
        AppCommand::Mutate {
            meta: MutationMeta {
                expected_revision: revision,
            },
            operation: change.into_mutation(),
        },
        PendingUiAction::MoveOrderedItem {
            plan_generation: generation,
            step_index,
        },
    );
    if accepted.is_none() {
        stop_order_plan(ui, shared);
    }
}

pub(super) fn stop_order_plan(ui: &crate::AppWindow, shared: &SharedUiState) {
    let plan = shared.borrow_mut().ordering_plan.take();
    if plan.is_some_and(|plan| plan.kind == super::state::OrderKind::CredentialFolders) {
        ui.set_cred_folder_reorder_pending(false);
    }
    super::events::require_refresh(ui, shared);
    super::events::submit_refresh(ui, shared);
}
fn wire_edit_credential(ui: &crate::AppWindow, shared: &SharedUiState) {
    let weak = ui.as_weak();
    let state = shared.clone();
    ui.on_edit_cred(move |raw| {
        let Some(ui) = weak.upgrade() else { return };
        let Ok(id) = crate::domain_ui_id::parse_credential_id(raw.as_str()) else {
            return;
        };
        let Some(ws) = state.borrow().workspace.clone() else {
            return;
        };
        let Some(c) = ws.credentials.iter().find(|c| c.id == id) else {
            return;
        };
        ui.set_cred_form(CredFormData {
            id: crate::domain_ui_id::credential_id_text(c.id),
            name: c.name.clone().into(),
            kind: match c.kind {
                CredentialKind::Password => 0,
                CredentialKind::SshKey => 1,
                CredentialKind::SshKeyWithPassphrase => 2,
            },
            username: c.username.clone().unwrap_or_default().into(),
            folder_id: c
                .folder_id
                .map(crate::domain_ui_id::credential_folder_id_text)
                .unwrap_or_default(),
            selected_folder_idx: folder_index(c.folder_id, &ws.credential_folders),
            secret: SharedString::default(),
            passphrase: SharedString::default(),
            clear_secret: false,
        });
        begin_editor(&state, &ui, super::state::EditorKind::Credential);
        ui.set_cred_editor_open(true);
    });
}
fn wire_credential_save(ui: &crate::AppWindow, shared: &SharedUiState) {
    let weak = ui.as_weak();
    let state = shared.clone();
    ui.on_cred_save(move || {
        let Some(ui) = weak.upgrade() else { return };
        let form = ui.get_cred_form();
        let Ok(id) = crate::domain_ui_id::parse_credential_form_id(form.id.as_str()) else {
            super::push_toast(&ui, &state, "Invalid credential ID.");
            return;
        };
        let Ok(_) =
            crate::domain_ui_id::parse_optional_credential_folder_id(form.folder_id.as_str())
        else {
            super::push_toast(&ui, &state, "Invalid credential folder ID.");
            return;
        };
        let Some(ws) = state.borrow().workspace.clone() else {
            return;
        };
        let folder = folder_at_index(form.selected_folder_idx, &ws.credential_folders);
        if form.selected_folder_idx > 0 && folder.is_none() {
            super::push_toast(&ui, &state, "The selected folder no longer exists.");
            return;
        }
        let kind = match form.kind {
            1 => CredentialKind::SshKey,
            2 => CredentialKind::SshKeyWithPassphrase,
            _ => CredentialKind::Password,
        };
        let value = Credential {
            id,
            name: form.name.to_string(),
            kind,
            folder_id: folder,
            username: if form.username.trim().is_empty() {
                None
            } else {
                Some(form.username.trim().to_string())
            },
        };
        let secret = form.secret.to_string();
        let passphrase = form.passphrase.to_string();
        let browser_mode = ui.get_shared_browser_credential_mode();
        let secret_store = ui.get_workspace_secret_store_supported();
        let secret_intent = match credential_secret_intent(
            id,
            kind,
            CredentialSecretCapabilities {
                browser_mode,
                saved_credentials: ui.get_workspace_saved_credentials_supported(),
                secret_store,
            },
            CredentialSecretInput {
                clear_secret: form.clear_secret,
                password: secret,
                passphrase,
            },
        ) {
            Ok(intent) => intent,
            Err(message) => {
                super::push_toast(&ui, &state, message);
                return;
            }
        };
        let mut clear_form = form.clone();
        clear_form.secret = SharedString::default();
        clear_form.passphrase = SharedString::default();
        clear_form.clear_secret = false;
        if submit_editor_mutation(
            &ui,
            &state,
            WorkspaceMutation::UpsertCredential {
                value,
                secret_intent,
            },
            editor_ticket(&state, super::state::EditorKind::Credential),
        )
        .is_some()
        {
            ui.set_cred_form(clear_form);
        }
    });
}

#[derive(Clone, Copy)]
struct CredentialSecretCapabilities {
    browser_mode: bool,
    saved_credentials: bool,
    secret_store: bool,
}

struct CredentialSecretInput {
    clear_secret: bool,
    password: String,
    passphrase: String,
}

fn credential_secret_intent(
    id: CredentialId,
    kind: CredentialKind,
    capabilities: CredentialSecretCapabilities,
    input: CredentialSecretInput,
) -> Result<CredentialSecretIntent, &'static str> {
    let CredentialSecretCapabilities {
        browser_mode,
        saved_credentials,
        secret_store,
    } = capabilities;
    let CredentialSecretInput {
        clear_secret,
        password: secret,
        passphrase,
    } = input;
    let keep = || match kind {
        CredentialKind::Password => CredentialSecretIntent {
            password: SecretChange::Keep,
            ssh_key: SecretChange::Clear,
            ssh_passphrase: SecretChange::Clear,
        },
        CredentialKind::SshKey => CredentialSecretIntent {
            password: SecretChange::Clear,
            ssh_key: SecretChange::Keep,
            ssh_passphrase: SecretChange::Clear,
        },
        CredentialKind::SshKeyWithPassphrase => CredentialSecretIntent {
            password: SecretChange::Clear,
            ssh_key: SecretChange::Keep,
            ssh_passphrase: SecretChange::Keep,
        },
    };
    if browser_mode {
        if id.get() == 0 && !saved_credentials {
            return Err("Saved credentials are unavailable in this browser.");
        }
        return match kind {
            CredentialKind::Password => {
                if id.get() == 0 && (!secret_store || secret.is_empty()) {
                    return Err(if secret_store {
                        "Enter a password to create this credential."
                    } else {
                        "Password storage is unavailable in this browser."
                    });
                }
                let wants_secret_change = clear_secret || !secret.is_empty();
                if wants_secret_change && (!saved_credentials || !secret_store) {
                    return Err("Password changes are unavailable for this credential.");
                }
                if !saved_credentials || !secret_store {
                    return Ok(keep());
                }
                let password = if clear_secret {
                    SecretChange::Clear
                } else if secret.is_empty() {
                    SecretChange::Keep
                } else {
                    SecretChange::Replace(cm_core::Secret::from_string(secret))
                };
                Ok(CredentialSecretIntent {
                    password,
                    ssh_key: SecretChange::Clear,
                    ssh_passphrase: SecretChange::Clear,
                })
            }
            CredentialKind::SshKey => {
                if id.get() == 0 && secret.is_empty() {
                    return Err("Paste a private SSH key to create this credential.");
                }
                let wants_secret_change = clear_secret || !secret.is_empty();
                if wants_secret_change && (!saved_credentials || !secret_store) {
                    return Err("SSH key changes are unavailable for this credential.");
                }
                if !saved_credentials || !secret_store {
                    return Ok(keep());
                }
                Ok(CredentialSecretIntent {
                    password: SecretChange::Clear,
                    ssh_key: if clear_secret {
                        SecretChange::Clear
                    } else if secret.is_empty() {
                        SecretChange::Keep
                    } else {
                        SecretChange::Replace(cm_core::Secret::from_string(secret))
                    },
                    ssh_passphrase: SecretChange::Clear,
                })
            }
            CredentialKind::SshKeyWithPassphrase => {
                Err("Browser SSH key passphrase storage is not available yet.")
            }
        };
    }
    let change = |value: String| {
        if value.is_empty() {
            SecretChange::Keep
        } else {
            SecretChange::Replace(cm_core::Secret::from_string(value))
        }
    };
    let (password, ssh_key, ssh_passphrase) = match kind {
        CredentialKind::Password => (change(secret), SecretChange::Clear, SecretChange::Clear),
        CredentialKind::SshKey => (SecretChange::Clear, change(secret), SecretChange::Clear),
        CredentialKind::SshKeyWithPassphrase => {
            (SecretChange::Clear, change(secret), change(passphrase))
        }
    };
    Ok(CredentialSecretIntent {
        password,
        ssh_key,
        ssh_passphrase,
    })
}

fn wire_delete_connection(ui: &crate::AppWindow, shared: &SharedUiState) {
    let weak = ui.as_weak();
    let state = shared.clone();
    let pending_group = Rc::new(Cell::new(None::<PendingGroupDelete>));
    let pending_delete = pending_group.clone();
    ui.on_delete_conn_row(move |raw, is_group| {
        let Some(ui) = weak.upgrade() else { return };
        if is_group {
            let Ok(id) = crate::domain_ui_id::parse_group_id(raw.as_str()) else {
                return;
            };
            let Some(workspace) = state.borrow().workspace.clone() else {
                super::push_toast(&ui, &state, "The workspace is still loading.");
                return;
            };
            let Some((group_count, connection_count, subtree_connections)) =
                group_delete_impact(&workspace, id)
            else {
                return;
            };
            if group_delete_needs_individual_cleanup(&workspace, &subtree_connections) {
                super::push_toast(
                    &ui,
                    &state,
                    "Delete connections individually first to resolve inline-secret cleanup.",
                );
                return;
            }
            pending_delete.set(Some(PendingGroupDelete {
                id,
                group_count,
                connection_count,
                revision: workspace.revision,
            }));
            ui.set_delete_confirm_target_name(
                workspace
                    .groups
                    .iter()
                    .find(|group| group.id == id)
                    .map_or_else(SharedString::default, |group| group.name.clone().into()),
            );
            ui.set_delete_confirm_is_group(true);
            ui.set_delete_confirm_group_count(group_count as i32);
            ui.set_delete_confirm_connection_count(connection_count as i32);
            ui.set_delete_confirm_open(true);
        } else {
            let Ok(id) = crate::domain_ui_id::parse_connection_id(raw.as_str()) else {
                return;
            };
            submit_mutation(&ui, &state, WorkspaceMutation::DeleteConnection { id });
        }
    });

    let weak = ui.as_weak();
    let pending = pending_group.clone();
    ui.on_delete_confirm_cancel(move || {
        pending.set(None);
        if let Some(ui) = weak.upgrade() {
            ui.set_delete_confirm_open(false);
        }
    });

    let weak = ui.as_weak();
    let state = shared.clone();
    ui.on_delete_confirm_accept(move || {
        let Some(ui) = weak.upgrade() else { return };
        ui.set_delete_confirm_open(false);
        let Some(pending) = pending_group.replace(None) else {
            return;
        };
        let Some(workspace) = state.borrow().workspace.clone() else {
            super::push_toast(&ui, &state, "The workspace is still loading.");
            return;
        };
        let Some((group_count, connection_count, subtree_connections)) =
            group_delete_impact(&workspace, pending.id)
        else {
            return;
        };
        if workspace.revision != pending.revision
            || group_count != pending.group_count
            || connection_count != pending.connection_count
        {
            super::push_toast(
                &ui,
                &state,
                "The workspace changed while confirmation was open. Review the group deletion again.",
            );
            return;
        }
        if group_delete_needs_individual_cleanup(&workspace, &subtree_connections) {
            super::push_toast(
                &ui,
                &state,
                "Delete connections individually first to resolve inline-secret cleanup.",
            );
            return;
        }
        submit_mutation(
            &ui,
            &state,
            WorkspaceMutation::DeleteGroup { id: pending.id },
        );
    });
}

fn group_delete_impact(
    workspace: &WorkspaceDto,
    root: GroupId,
) -> Option<(usize, usize, HashSet<ConnectionId>)> {
    if !workspace.groups.iter().any(|group| group.id == root) {
        return None;
    }
    let mut children: HashMap<GroupId, Vec<GroupId>> = HashMap::new();
    for group in &workspace.groups {
        if let Some(parent) = group.parent_id {
            children.entry(parent).or_default().push(group.id);
        }
    }
    let mut subtree = HashSet::from([root]);
    let mut pending = vec![root];
    while let Some(parent) = pending.pop() {
        if let Some(descendants) = children.get(&parent) {
            for child in descendants {
                if subtree.insert(*child) {
                    pending.push(*child);
                }
            }
        }
    }
    let connection_ids: HashSet<_> = workspace
        .connections
        .iter()
        .filter(|connection| {
            connection
                .group_id
                .is_some_and(|group| subtree.contains(&group))
        })
        .map(|connection| connection.id)
        .collect();
    Some((subtree.len(), connection_ids.len(), connection_ids))
}

fn group_delete_needs_individual_cleanup(
    workspace: &WorkspaceDto,
    connection_ids: &HashSet<ConnectionId>,
) -> bool {
    workspace.connections.iter().any(|connection| {
        connection_ids.contains(&connection.id)
            && matches!(
                connection.credential_source.as_ref(),
                Some(CredentialSource::Inline {
                    has_secret: true,
                    ..
                })
            )
    }) || workspace.recovery_required.iter().any(|reference| {
        matches!(
            reference,
            cm_core::application::SecretRefId::Connection { id, .. }
                if connection_ids.contains(id)
        )
    })
}
fn wire_delete_credential(ui: &crate::AppWindow, shared: &SharedUiState) {
    let weak = ui.as_weak();
    let state = shared.clone();
    ui.on_delete_cred_row(move |raw, is_folder| {
        let Some(ui) = weak.upgrade() else { return };
        if is_folder {
            let Ok(id) = crate::domain_ui_id::parse_credential_folder_id(raw.as_str()) else {
                return;
            };
            submit_mutation(
                &ui,
                &state,
                WorkspaceMutation::DeleteCredentialFolder { id },
            );
        } else {
            let Ok(id) = crate::domain_ui_id::parse_credential_id(raw.as_str()) else {
                return;
            };
            if ui.get_shared_browser_credential_mode() {
                let kind = state
                    .borrow()
                    .workspace
                    .as_ref()
                    .and_then(|ws| ws.credentials.iter().find(|credential| credential.id == id))
                    .map(|credential| credential.kind);
                if !kind.is_some_and(|kind| {
                    browser_credential_delete_supported(
                        true,
                        ui.get_workspace_saved_credentials_supported(),
                        ui.get_workspace_secret_store_supported(),
                        kind,
                    )
                }) {
                    super::push_toast(
                        &ui,
                        &state,
                        "Deleting saved credentials in this browser requires saved-credential and secret-store support for that credential type.",
                    );
                    return;
                }
            }
            submit_mutation(&ui, &state, WorkspaceMutation::DeleteCredential { id });
        }
    });
}

fn browser_credential_delete_supported(
    browser_mode: bool,
    saved_credentials: bool,
    secret_store: bool,
    kind: CredentialKind,
) -> bool {
    !browser_mode
        || (saved_credentials
            && secret_store
            && matches!(kind, CredentialKind::Password | CredentialKind::SshKey))
}

fn now_secs() -> i64 {
    crate::tree::now_secs()
}

pub(super) fn wire_refresh(ui: &crate::AppWindow, shared: &SharedUiState) {
    let weak = ui.as_weak();
    let state = shared.clone();
    ui.on_retry_workspace_refresh(move || {
        if let Some(ui) = weak.upgrade() {
            ui.set_workspace_load_error("".into());
            ui.set_workspace_refresh_pending(true);
            if super::submit(
                &ui,
                &state,
                cm_core::application::AppCommand::ListWorkspace,
                PendingUiAction::RefreshWorkspace,
            )
            .is_none()
            {
                ui.set_workspace_refresh_pending(false);
            }
        }
    });
}

pub(super) fn submit_mutation(
    ui: &crate::AppWindow,
    state: &SharedUiState,
    operation: WorkspaceMutation,
) {
    submit_editor_mutation(ui, state, operation, None);
}

pub(super) fn submit_editor_mutation(
    ui: &crate::AppWindow,
    state: &SharedUiState,
    operation: WorkspaceMutation,
    editor: Option<super::state::EditorCorrelation>,
) -> Option<cm_core::application::RequestId> {
    if let Some(ticket) = editor
        && state
            .borrow()
            .editor(ticket.kind)
            .is_some_and(|active| active.instance == ticket.instance && active.pending.is_some())
    {
        super::push_toast(ui, state, "This editor already has a save in progress.");
        return None;
    }
    let (revision, blocked) = {
        let current = state.borrow();
        (current.revision, current.refresh_required)
    };
    if blocked {
        super::push_toast(ui, state, "Refresh the workspace before saving changes.");
        return None;
    }
    let Some(revision) = revision else {
        super::push_toast(ui, state, "The workspace is still loading.");
        return None;
    };
    if state.borrow().ordering_plan.is_some() {
        super::push_toast(ui, state, "Wait for credential folder ordering to finish.");
        return None;
    }
    super::submit(
        ui,
        state,
        cm_core::application::AppCommand::Mutate {
            meta: cm_core::application::MutationMeta {
                expected_revision: revision,
            },
            operation,
        },
        PendingUiAction::Mutation { editor },
    )
}

#[allow(dead_code)]
fn _shared_names_model(items: Vec<String>) -> ModelRc<SharedString> {
    ModelRc::from(Rc::new(VecModel::from(
        items
            .into_iter()
            .map(SharedString::from)
            .collect::<Vec<_>>(),
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use cm_core::LocalSettings;
    use cm_core::application::{
        AppCommand, AppEvent, Application, ApplicationMailbox, RequestId, ResultClass, SubmitError,
    };
    use slint::Model;
    use std::{cell::RefCell, rc::Rc};

    #[derive(Default)]
    struct TestApplication(RefCell<ApplicationMailbox>);

    impl Application for TestApplication {
        fn submit(&self, command: AppCommand) -> Result<RequestId, SubmitError> {
            let class = if matches!(&command, AppCommand::Bootstrap) {
                ResultClass::Workspace
            } else {
                ResultClass::Standard
            };
            let mut mailbox = self.0.borrow_mut();
            let id = mailbox.accept(command)?;
            mailbox.reserve_result(id, class)?;
            Ok(id)
        }

        fn try_recv(&self) -> Option<AppEvent> {
            self.0.borrow_mut().try_recv()
        }
    }

    #[test]
    fn populated_group_confirmation_counts_subtree_and_blocks_inline_recovery() {
        let root = GroupId::new(1);
        let child = GroupId::new(2);
        let connection = Connection::new(
            ConnectionId::new(3),
            Some(child),
            "Saved profile".into(),
            ConnectionKind::Ssh,
            ConnectionSettings::Ssh(SshSettings::new(
                "host.example",
                22,
                "user",
                SshAuthMethod::Password,
            )),
            None,
            0,
            1,
            1,
        )
        .unwrap();
        let mut workspace = WorkspaceDto {
            revision: cm_core::application::WorkspaceRevision(7),
            recovery_required: Box::new([]),
            connections: vec![connection],
            groups: vec![
                Group {
                    id: root,
                    parent_id: None,
                    name: "Root".into(),
                    sort: 0,
                    default_credential: None,
                    color: None,
                },
                Group {
                    id: child,
                    parent_id: Some(root),
                    name: "Child".into(),
                    sort: 0,
                    default_credential: None,
                    color: None,
                },
            ],
            credentials: vec![],
            credential_folders: vec![],
        };

        let (group_count, connection_count, connections) =
            group_delete_impact(&workspace, root).expect("group exists");
        assert_eq!((group_count, connection_count), (2, 1));
        assert!(!group_delete_needs_individual_cleanup(
            &workspace,
            &connections
        ));

        workspace.connections[0].credential_source = Some(CredentialSource::Inline {
            username: "user".into(),
            domain: None,
            has_secret: true,
        });
        assert!(group_delete_needs_individual_cleanup(
            &workspace,
            &connections
        ));

        workspace.connections[0].credential_source = None;
        workspace.recovery_required = vec![cm_core::application::SecretRefId::Connection {
            id: ConnectionId::new(3),
            purpose: cm_core::CredentialPurpose::Password,
        }]
        .into_boxed_slice();
        assert!(group_delete_needs_individual_cleanup(
            &workspace,
            &connections
        ));
    }

    #[test]
    fn profile_save_without_workspace_reports_loading_without_submitting_mutation() {
        i_slint_backend_testing::init_no_event_loop();
        let application = Rc::new(TestApplication::default());
        let ui = crate::AppWindow::new().expect("AppWindow::new");
        let controller = super::super::attach_application_ui(
            &ui,
            super::super::CommonApplicationUiConfig {
                application: application.clone(),
                native_local_terminal_available: false,
                terminal_presentation_observer: Rc::new(
                    super::super::state::NoopTerminalPresentationObserver,
                ),
                rdp_presentation_observer: Rc::new(super::super::NoopRdpPresentationObserver),
                rdp_geometry_observer: None,
                browser_clipboard: None,
                browser_import_export: None,
                stream_staging_budget: cm_core::StreamStagingBudget::with_limit(1024 * 1024),
                build_identity: crate::BuildIdentity::default(),
            },
        )
        .expect("bootstrap is accepted");
        ui.set_profile_form(profile_form());

        // Exercise the registered profile-save callback while the authoritative
        // workspace has not arrived yet.
        ui.invoke_profile_save();

        assert_eq!(application.0.borrow().accepted_count(), 1);
        let toast = controller
            .state
            .borrow()
            .toast_model
            .row_data(0)
            .expect("loading feedback toast");
        assert_eq!(toast.message.as_str(), "The workspace is still loading.");
    }

    #[test]
    fn new_profile_with_saved_credential_uses_keep_and_is_accepted() {
        use cm_core::application::{ApplicationControl, InlineSecretIntent, WorkspaceMutation};
        use cm_core::{Credential, CredentialId};

        i_slint_backend_testing::init_no_event_loop();
        let application = Rc::new(TestApplication::default());
        let ui = crate::AppWindow::new().expect("AppWindow::new");
        let controller = super::super::attach_application_ui(
            &ui,
            super::super::CommonApplicationUiConfig {
                application: application.clone(),
                native_local_terminal_available: false,
                terminal_presentation_observer: Rc::new(
                    super::super::state::NoopTerminalPresentationObserver,
                ),
                rdp_presentation_observer: Rc::new(super::super::NoopRdpPresentationObserver),
                rdp_geometry_observer: None,
                browser_clipboard: None,
                browser_import_export: None,
                stream_staging_budget: cm_core::StreamStagingBudget::with_limit(1024 * 1024),
                build_identity: crate::BuildIdentity::default(),
            },
        )
        .expect("bootstrap is accepted");
        let _bootstrap = application.0.borrow_mut().take_command();
        let credential_id = CredentialId::new(55);
        controller.state.borrow_mut().workspace = Some(WorkspaceDto {
            recovery_required: Box::new([]),
            revision: cm_core::application::WorkspaceRevision(7),
            connections: vec![],
            groups: vec![],
            credentials: vec![Credential {
                id: credential_id,
                name: "Saved login".into(),
                kind: cm_core::CredentialKind::Password,
                folder_id: None,
                username: Some("alice".into()),
            }],
            credential_folders: vec![],
        });
        {
            let mut state = controller.state.borrow_mut();
            state.revision = Some(cm_core::application::WorkspaceRevision(7));
            state.control = Some(ApplicationControl::ControlledByThisApplication);
            state.authority_observed = true;
        }

        ui.invoke_new_connection("".into());
        let mut form = ui.get_profile_form();
        form.id = "".into();
        form.name = "Object-backed profile".into();
        form.kind = 1;
        form.host = "gateway.example".into();
        form.port = "3389".into();
        form.username = "alice".into();
        form.selected_cred_idx = 1;
        form.cred_mode = 0;
        form.inline_password = "".into();
        ui.set_profile_form(form);

        ui.invoke_profile_save();

        assert_eq!(application.0.borrow().accepted_count(), 2);
        let (_, command) = application
            .0
            .borrow_mut()
            .take_command()
            .expect("profile mutation accepted by Application");
        let AppCommand::Mutate { operation, .. } = command else {
            panic!("expected profile mutation, got {command:?}");
        };
        let WorkspaceMutation::UpsertConnection {
            value,
            secret_intent,
            ..
        } = operation
        else {
            panic!("expected connection upsert, got {operation:?}");
        };
        assert_eq!(
            value.credential_source,
            Some(CredentialSource::Object(credential_id))
        );
        assert!(matches!(secret_intent, InlineSecretIntent::Keep));
    }

    fn profile_form() -> ConnProfile {
        ConnProfile {
            id: "41".into(),
            name: "Renamed local profile".into(),
            group_id: "".into(),
            kind: 3,
            host: "".into(),
            port: "".into(),
            username: "".into(),
            auth_method: 0,
            selected_cred_idx: 0,
            effective_cred_name: "".into(),
            effective_cred_username: "".into(),
            effective_inherited: false,
            selected_group_idx: 0,
            rdp_domain: "".into(),
            rdp_resolution: "1280x720".into(),
            cred_mode: 0,
            inline_password: "".into(),
            inline_has_secret: false,
            color: 0,
            inherited_color: 0,
            ssh_keepalive_secs: "".into(),
            ssh_startup_command: "".into(),
        }
    }

    #[test]
    fn renaming_local_profile_preserves_program_args_working_dir_and_env() {
        assert_eq!(
            local_settings_intent(ConnectionKind::LocalTerminal),
            LocalSettingsIntent::Preserve
        );
        assert_eq!(
            local_settings_intent(ConnectionKind::Ssh),
            LocalSettingsIntent::Replace
        );
        let original = LocalSettings {
            program: Some("/opt/tools/diagnostic-shell".into()),
            args: vec!["--profile".into(), "production".into()],
            working_dir: Some("/srv/workspace".into()),
            env: vec![("TERM".into(), "xterm-256color".into())],
        };
        let existing = Connection::new(
            ConnectionId::new(41),
            None,
            "Old name".into(),
            ConnectionKind::LocalTerminal,
            ConnectionSettings::Local(original.clone()),
            None,
            0,
            10,
            11,
        )
        .unwrap();

        let updated = profile_settings(
            &profile_form(),
            ConnectionKind::LocalTerminal,
            Some(&existing.settings),
            None,
        )
        .unwrap();
        assert_eq!(updated, ConnectionSettings::Local(original));

        // A new Local profile or a kind change starts with fresh local
        // settings rather than borrowing another profile's launch behavior.
        assert_eq!(
            profile_settings(&profile_form(), ConnectionKind::LocalTerminal, None, None).unwrap(),
            ConnectionSettings::Local(LocalSettings::default())
        );
        let ssh = Connection::new(
            ConnectionId::new(42),
            None,
            "SSH".into(),
            ConnectionKind::Ssh,
            ConnectionSettings::Ssh(SshSettings::new(
                "host",
                22,
                "user",
                SshAuthMethod::Password,
            )),
            None,
            0,
            10,
            11,
        )
        .unwrap();
        assert_eq!(
            profile_settings(
                &profile_form(),
                ConnectionKind::LocalTerminal,
                Some(&ssh.settings),
                None,
            )
            .unwrap(),
            ConnectionSettings::Local(LocalSettings::default())
        );
    }

    #[test]
    fn duplicate_profile_settings_preserve_hidden_ssh_and_rdp_values() {
        let key_ref =
            cm_core::CredentialRef::new(CredentialId::new(83), cm_core::CredentialPurpose::SshKey);
        let ssh_base = ConnectionSettings::Ssh(
            SshSettings::new(
                "ssh.example",
                22,
                "alice",
                SshAuthMethod::PublicKey {
                    key_ref: key_ref.clone(),
                },
            )
            .with_keepalive_secs(Some(30))
            .with_startup_command(Some("echo hi".into())),
        );
        let mut ssh_form = profile_form();
        ssh_form.kind = 0;
        ssh_form.host = "ssh.example".into();
        ssh_form.port = "22".into();
        ssh_form.username = "alice".into();
        ssh_form.auth_method = 0;
        ssh_form.ssh_keepalive_secs = "30".into();
        ssh_form.ssh_startup_command = "echo hi".into();
        assert_eq!(
            profile_settings(
                &ssh_form,
                ConnectionKind::Ssh,
                Some(&ssh_base),
                Some(key_ref),
            )
            .unwrap(),
            ssh_base
        );

        let rdp_base = ConnectionSettings::Rdp(RdpSettings {
            host: "rdp.example".into(),
            port: 3389,
            domain: Some("CORP".into()),
            username: Some("alice".into()),
            width: 1600,
            height: 900,
            color_depth: 16,
        });
        let mut rdp_form = profile_form();
        rdp_form.kind = 1;
        rdp_form.host = "rdp.example".into();
        rdp_form.port = "3389".into();
        rdp_form.username = "alice".into();
        rdp_form.rdp_domain = "CORP".into();
        rdp_form.rdp_resolution = "1600x900".into();
        let ConnectionSettings::Rdp(duplicate) =
            profile_settings(&rdp_form, ConnectionKind::Rdp, Some(&rdp_base), None).unwrap()
        else {
            panic!("expected RDP settings");
        };
        assert_eq!(duplicate.color_depth, 16);
    }

    #[test]
    fn browser_profile_ssh_advanced_maps_and_validates_identically() {
        let conn = Connection::new(
            ConnectionId::new(12),
            None,
            "ssh-browser".into(),
            ConnectionKind::Ssh,
            ConnectionSettings::Ssh(
                SshSettings::new("ssh.lab", 22, "ops", SshAuthMethod::Password)
                    .with_keepalive_secs(Some(120))
                    .with_startup_command(Some("uname -a".into())),
            ),
            None,
            0,
            10,
            10,
        )
        .unwrap();
        let values = profile_values(&conn);
        assert_eq!(values.ssh_keepalive_secs, "120");
        assert_eq!(values.ssh_startup_command, "uname -a");

        let mut form = profile_form();
        form.kind = 0;
        form.host = "ssh.lab".into();
        form.port = "22".into();
        form.username = "ops".into();
        form.auth_method = 1;
        form.ssh_keepalive_secs = "4000".into();
        form.ssh_startup_command = "bad\ncmd".into();
        let err = profile_settings(&form, ConnectionKind::Ssh, Some(&conn.settings), None)
            .expect_err("invalid advanced SSH options must fail");
        match err {
            ProfileSettingsError::SshAdvanced(adv) => {
                assert!(
                    adv.keepalive_error
                        .as_deref()
                        .is_some_and(|m| m.contains("10–3600"))
                );
                assert!(adv.startup_command_error.is_some());
            }
            other => panic!("expected SshAdvanced error, got {other:?}"),
        }
    }

    #[test]
    fn browser_credential_secret_intent_is_keep_replace_clear_and_fail_closed() {
        let existing = CredentialId::new(72);
        let kept = credential_secret_intent(
            existing,
            CredentialKind::Password,
            CredentialSecretCapabilities {
                browser_mode: true,
                saved_credentials: true,
                secret_store: true,
            },
            CredentialSecretInput {
                clear_secret: false,
                password: String::new(),
                passphrase: String::new(),
            },
        )
        .unwrap();
        assert!(matches!(kept.password, SecretChange::Keep));
        assert!(matches!(kept.ssh_key, SecretChange::Clear));
        assert!(matches!(kept.ssh_passphrase, SecretChange::Clear));

        let replaced = credential_secret_intent(
            existing,
            CredentialKind::Password,
            CredentialSecretCapabilities {
                browser_mode: true,
                saved_credentials: true,
                secret_store: true,
            },
            CredentialSecretInput {
                clear_secret: false,
                password: "new value".into(),
                passphrase: String::new(),
            },
        )
        .unwrap();
        assert!(matches!(replaced.password, SecretChange::Replace(_)));
        assert!(matches!(replaced.ssh_key, SecretChange::Clear));
        assert!(matches!(replaced.ssh_passphrase, SecretChange::Clear));

        let created = credential_secret_intent(
            CredentialId::UNSAVED,
            CredentialKind::Password,
            CredentialSecretCapabilities {
                browser_mode: true,
                saved_credentials: true,
                secret_store: true,
            },
            CredentialSecretInput {
                clear_secret: false,
                password: "initial value".into(),
                passphrase: String::new(),
            },
        )
        .unwrap();
        assert!(matches!(created.password, SecretChange::Replace(_)));
        assert!(matches!(created.ssh_key, SecretChange::Clear));
        assert!(matches!(created.ssh_passphrase, SecretChange::Clear));

        let ssh_key = credential_secret_intent(
            CredentialId::UNSAVED,
            CredentialKind::SshKey,
            CredentialSecretCapabilities {
                browser_mode: true,
                saved_credentials: true,
                secret_store: true,
            },
            CredentialSecretInput {
                clear_secret: false,
                password: "-----BEGIN PRIVATE KEY-----\nkey\n-----END PRIVATE KEY-----\n".into(),
                passphrase: String::new(),
            },
        )
        .unwrap();
        assert!(matches!(ssh_key.password, SecretChange::Clear));
        assert!(matches!(ssh_key.ssh_key, SecretChange::Replace(_)));
        assert!(matches!(ssh_key.ssh_passphrase, SecretChange::Clear));

        let key_clear = credential_secret_intent(
            existing,
            CredentialKind::SshKey,
            CredentialSecretCapabilities {
                browser_mode: true,
                saved_credentials: true,
                secret_store: true,
            },
            CredentialSecretInput {
                clear_secret: true,
                password: String::new(),
                passphrase: String::new(),
            },
        )
        .unwrap();
        assert!(matches!(key_clear.ssh_key, SecretChange::Clear));
        assert!(
            credential_secret_intent(
                existing,
                CredentialKind::SshKeyWithPassphrase,
                CredentialSecretCapabilities {
                    browser_mode: true,
                    saved_credentials: true,
                    secret_store: true,
                },
                CredentialSecretInput {
                    clear_secret: false,
                    password: "key".into(),
                    passphrase: String::new(),
                },
            )
            .is_err()
        );

        let cleared = credential_secret_intent(
            existing,
            CredentialKind::Password,
            CredentialSecretCapabilities {
                browser_mode: true,
                saved_credentials: true,
                secret_store: true,
            },
            CredentialSecretInput {
                clear_secret: true,
                password: String::new(),
                passphrase: String::new(),
            },
        )
        .unwrap();
        assert!(matches!(cleared.password, SecretChange::Clear));

        let metadata_only = credential_secret_intent(
            existing,
            CredentialKind::Password,
            CredentialSecretCapabilities {
                browser_mode: true,
                saved_credentials: false,
                secret_store: false,
            },
            CredentialSecretInput {
                clear_secret: false,
                password: String::new(),
                passphrase: String::new(),
            },
        )
        .unwrap();
        assert!(matches!(metadata_only.password, SecretChange::Keep));
        assert!(
            credential_secret_intent(
                existing,
                CredentialKind::Password,
                CredentialSecretCapabilities {
                    browser_mode: true,
                    saved_credentials: false,
                    secret_store: true,
                },
                CredentialSecretInput {
                    clear_secret: false,
                    password: "attempted mutation".into(),
                    passphrase: String::new(),
                },
            )
            .is_err()
        );
        assert!(
            credential_secret_intent(
                CredentialId::UNSAVED,
                CredentialKind::Password,
                CredentialSecretCapabilities {
                    browser_mode: true,
                    saved_credentials: true,
                    secret_store: true,
                },
                CredentialSecretInput {
                    clear_secret: false,
                    password: String::new(),
                    passphrase: String::new(),
                },
            )
            .is_err()
        );
    }

    #[test]
    fn browser_delete_requires_supported_kind_and_both_storage_capabilities() {
        assert!(!browser_credential_delete_supported(
            true,
            true,
            false,
            CredentialKind::Password,
        ));
        assert!(!browser_credential_delete_supported(
            true,
            false,
            true,
            CredentialKind::Password,
        ));
        assert!(browser_credential_delete_supported(
            true,
            true,
            true,
            CredentialKind::Password,
        ));
        assert!(browser_credential_delete_supported(
            true,
            true,
            true,
            CredentialKind::SshKey,
        ));
        assert!(!browser_credential_delete_supported(
            true,
            true,
            true,
            CredentialKind::SshKeyWithPassphrase,
        ));
        assert!(browser_credential_delete_supported(
            false,
            false,
            false,
            CredentialKind::SshKey,
        ));
    }

    #[test]
    fn accepted_browser_password_save_clears_secret_for_new_and_existing_credentials() {
        i_slint_backend_testing::init_no_event_loop();
        assert_accepted_browser_password_save(CredentialId::UNSAVED, vec![]);
        assert_accepted_browser_password_save(
            CredentialId::new(55),
            vec![Credential {
                id: CredentialId::new(55),
                name: "Web credential".into(),
                kind: CredentialKind::Password,
                folder_id: None,
                username: Some("user".into()),
            }],
        );
    }

    fn assert_accepted_browser_password_save(id: CredentialId, credentials: Vec<Credential>) {
        let application = Rc::new(TestApplication::default());
        let ui = crate::AppWindow::new().expect("AppWindow::new");
        let controller = super::super::attach_application_ui(
            &ui,
            super::super::CommonApplicationUiConfig {
                application: application.clone(),
                native_local_terminal_available: false,
                terminal_presentation_observer: Rc::new(
                    super::super::state::NoopTerminalPresentationObserver,
                ),
                rdp_presentation_observer: Rc::new(super::super::NoopRdpPresentationObserver),
                rdp_geometry_observer: None,
                browser_clipboard: None,
                browser_import_export: None,
                stream_staging_budget: cm_core::StreamStagingBudget::with_limit(1024 * 1024),
                build_identity: crate::BuildIdentity::default(),
            },
        )
        .expect("bootstrap is accepted");
        {
            let mut state = controller.state.borrow_mut();
            state.revision = Some(cm_core::application::WorkspaceRevision(1));
            state.control =
                Some(cm_core::application::ApplicationControl::ControlledByThisApplication);
            state.workspace = Some(cm_core::application::WorkspaceDto {
                recovery_required: Box::new([]),
                revision: cm_core::application::WorkspaceRevision(1),
                connections: vec![],
                groups: vec![],
                credentials,
                credential_folders: vec![],
            });
            state.open_editor(super::super::state::EditorKind::Credential);
        }
        ui.set_shared_browser_credential_mode(true);
        ui.set_workspace_writable(true);
        ui.set_workspace_saved_credentials_supported(true);
        ui.set_workspace_secret_store_supported(true);
        ui.set_cred_editor_open(true);
        wire_credential_save(&ui, &controller.state);
        ui.set_cred_form(CredFormData {
            id: (if id.is_unsaved() {
                String::new()
            } else {
                id.get().to_string()
            })
            .into(),
            name: "Web credential".into(),
            kind: 0,
            username: "user".into(),
            folder_id: "".into(),
            selected_folder_idx: 0,
            secret: "captured password".into(),
            passphrase: "".into(),
            clear_secret: false,
        });

        ui.invoke_cred_save();

        let _bootstrap = application.0.borrow_mut().take_command();
        let (_, command) = application
            .0
            .borrow_mut()
            .take_command()
            .expect("credential mutation");
        let AppCommand::Mutate {
            operation:
                WorkspaceMutation::UpsertCredential {
                    value,
                    secret_intent,
                },
            ..
        } = command
        else {
            panic!("expected credential mutation");
        };
        assert_eq!(value.id, id);
        assert!(matches!(secret_intent.password, SecretChange::Replace(_)));
        assert!(ui.get_cred_form().secret.is_empty());
    }

    #[test]
    fn browser_tree_drag_submits_move_connection_and_move_group_and_respects_guards() {
        use cm_core::application::{ApplicationControl, WorkspaceMutation, WorkspaceRevision};

        i_slint_backend_testing::init_no_event_loop();
        let application = Rc::new(TestApplication::default());
        let ui = crate::AppWindow::new().expect("AppWindow::new");
        let controller = super::super::attach_application_ui(
            &ui,
            super::super::CommonApplicationUiConfig {
                application: application.clone(),
                native_local_terminal_available: false,
                terminal_presentation_observer: Rc::new(
                    super::super::state::NoopTerminalPresentationObserver,
                ),
                rdp_presentation_observer: Rc::new(super::super::NoopRdpPresentationObserver),
                rdp_geometry_observer: None,
                browser_clipboard: None,
                browser_import_export: None,
                stream_staging_budget: cm_core::StreamStagingBudget::with_limit(1024 * 1024),
                build_identity: crate::BuildIdentity::default(),
            },
        )
        .expect("bootstrap is accepted");
        let _bootstrap = application.0.borrow_mut().take_command();

        let g1 = Group {
            id: GroupId::new(1),
            parent_id: None,
            name: "G1".into(),
            sort: 0,
            default_credential: None,
            color: None,
        };
        let g2 = Group {
            id: GroupId::new(2),
            parent_id: None,
            name: "G2".into(),
            sort: 1,
            default_credential: None,
            color: None,
        };
        let c1 = Connection::new(
            ConnectionId::new(10),
            Some(GroupId::new(1)),
            "in-g1".into(),
            ConnectionKind::Ssh,
            ConnectionSettings::Ssh(SshSettings::new(
                "h1.example",
                22,
                "ops",
                SshAuthMethod::Password,
            )),
            None,
            4,
            0,
            0,
        )
        .unwrap();
        let c2 = Connection::new(
            ConnectionId::new(11),
            None,
            "root-c".into(),
            ConnectionKind::Ssh,
            ConnectionSettings::Ssh(SshSettings::new(
                "h2.example",
                22,
                "ops",
                SshAuthMethod::Password,
            )),
            None,
            0,
            0,
            0,
        )
        .unwrap();

        let ws = WorkspaceDto {
            recovery_required: Box::new([]),
            revision: WorkspaceRevision(3),
            connections: vec![c1, c2],
            groups: vec![g1, g2],
            credentials: vec![],
            credential_folders: vec![],
        };
        install_workspace_models(&ui, &controller.state, &ws);
        {
            let mut state = controller.state.borrow_mut();
            state.revision = Some(WorkspaceRevision(3));
            state.control = Some(ApplicationControl::ControlledByThisApplication);
            state.authority_observed = true;
            state.workspace = Some(ws);
        }
        assert!(ui.get_tree_drag_available());
        // Flat rows: 0=G1, 1=in-g1, 2=G2, 3=root-c

        // 1) Read-only guard suppresses browser drag.
        ui.set_workspace_writable(false);
        ui.invoke_tree_drag_drop(3, 13.0, 26.0);
        assert!(application.0.borrow_mut().take_command().is_none());

        // 2) Filter guard suppresses browser drag.
        ui.set_workspace_writable(true);
        ui.set_conn_filter("root".into());
        ui.invoke_tree_drag_drop(3, 13.0, 26.0);
        assert!(application.0.borrow_mut().take_command().is_none());
        ui.set_conn_filter("".into());

        // 3) Move root-c (idx 3) into G1 (idx 0) -> MoveConnection { id: 11, group_id: Some(1), sort: 5 }.
        ui.invoke_tree_drag_move(3, 13.0, 26.0);
        assert_eq!(ui.get_tree_drop_group_index(), 0);
        ui.invoke_tree_drag_drop(3, 13.0, 26.0);
        let (_, cmd) = application
            .0
            .borrow_mut()
            .take_command()
            .expect("MoveConnection submitted");
        match cmd {
            AppCommand::Mutate {
                operation: WorkspaceMutation::MoveConnection { id, group_id, sort },
                ..
            } => {
                assert_eq!(id, ConnectionId::new(11));
                assert_eq!(group_id, Some(GroupId::new(1)));
                assert_eq!(sort, 5);
            }
            other => panic!("expected MoveConnection, got {other:?}"),
        }

        // Clear the ordering plan to test MoveGroup next.
        controller.state.borrow_mut().ordering_plan = None;

        // 4) Dropping G1 (idx 0) onto itself -> rejected, zero commands.
        ui.invoke_tree_drag_drop(0, 13.0, 26.0);
        assert!(application.0.borrow_mut().take_command().is_none());

        // 5) Move G1 (idx 0) into G2 (idx 2, middle 50%) -> MoveGroup { id: 1, parent_id: Some(2), sort: 0 }.
        ui.invoke_tree_drag_drop(0, 2.0 * 26.0 + 13.0, 26.0);
        let (_, cmd) = application
            .0
            .borrow_mut()
            .take_command()
            .expect("MoveGroup submitted");
        match cmd {
            AppCommand::Mutate {
                operation:
                    WorkspaceMutation::MoveGroup {
                        id,
                        parent_id,
                        sort,
                    },
                ..
            } => {
                assert_eq!(id, GroupId::new(1));
                assert_eq!(parent_id, Some(GroupId::new(2)));
                assert_eq!(sort, 0);
            }
            other => panic!("expected MoveGroup, got {other:?}"),
        }
    }

    #[test]
    fn browser_profile_and_group_editors_wire_colour_and_group_inheritance() {
        use cm_core::application::{ApplicationControl, WorkspaceMutation, WorkspaceRevision};

        i_slint_backend_testing::init_no_event_loop();
        let application = Rc::new(TestApplication::default());
        let ui = crate::AppWindow::new().expect("AppWindow");
        let controller = super::super::attach_application_ui(
            &ui,
            super::super::CommonApplicationUiConfig {
                application: application.clone(),
                native_local_terminal_available: false,
                terminal_presentation_observer: Rc::new(
                    super::super::state::NoopTerminalPresentationObserver,
                ),
                rdp_presentation_observer: Rc::new(super::super::NoopRdpPresentationObserver),
                rdp_geometry_observer: None,
                browser_clipboard: None,
                browser_import_export: None,
                stream_staging_budget: cm_core::StreamStagingBudget::with_limit(1024 * 1024),
                build_identity: crate::BuildIdentity::default(),
            },
        )
        .expect("bootstrap is accepted");
        let _bootstrap = application.0.borrow_mut().take_command();

        let workspace = WorkspaceDto {
            recovery_required: Box::new([]),
            revision: WorkspaceRevision(5),
            groups: vec![Group {
                id: GroupId::new(10),
                parent_id: None,
                name: "Prod".into(),
                sort: 0,
                default_credential: None,
                color: Some(cm_core::ColorLabel::Teal),
            }],
            connections: vec![
                Connection::new(
                    ConnectionId::new(20),
                    Some(GroupId::new(10)),
                    "prod-web".into(),
                    ConnectionKind::Ssh,
                    ConnectionSettings::Ssh(SshSettings::new(
                        "prod.example",
                        22,
                        "ops",
                        SshAuthMethod::Password,
                    )),
                    None,
                    0,
                    1,
                    1,
                )
                .unwrap(),
            ],
            credentials: Vec::new(),
            credential_folders: Vec::new(),
        };
        {
            let mut state = controller.state.borrow_mut();
            state.revision = Some(workspace.revision);
            state.workspace = Some(workspace.clone());
            state.control = Some(ApplicationControl::ControlledByThisApplication);
            state.authority_observed = true;
        }
        install_workspace_models(&ui, &controller.state, &workspace);
        ui.set_workspace_writable(true);

        // Tree rows propagate group Teal (5) to both group and child connection.
        assert_eq!(ui.get_connections().row_data(0).unwrap().color_label, 5);
        assert_eq!(ui.get_connections().row_data(1).unwrap().color_label, 5);

        // Editing prod-web loads color=0 and inherited_color=5 (teal).
        ui.invoke_edit_conn("20".into());
        let mut form = ui.get_profile_form();
        assert_eq!(form.color, 0);
        assert_eq!(form.inherited_color, 5);
        // Switching Group to Root (index 0) dynamically clears inherited_color.
        form.selected_group_idx = 0;
        ui.set_profile_form(form);
        ui.invoke_profile_form_edited();
        assert_eq!(ui.get_profile_form().inherited_color, 0);
        // Switching back to Prod (index 1) restores inherited_color=5; setting explicit Red (1) submits Red.
        let mut form = ui.get_profile_form();
        form.selected_group_idx = 1;
        form.color = 1; // red
        ui.set_profile_form(form);
        ui.invoke_profile_form_edited();
        assert_eq!(ui.get_profile_form().inherited_color, 5);
        ui.invoke_profile_save();

        let (_, cmd) = application
            .0
            .borrow_mut()
            .take_command()
            .expect("UpsertConnection submitted");
        match cmd {
            AppCommand::Mutate {
                operation: WorkspaceMutation::UpsertConnection { value, .. },
                ..
            } => {
                assert_eq!(value.id, ConnectionId::new(20));
                assert_eq!(value.color, Some(cm_core::ColorLabel::Red));
            }
            other => panic!("expected UpsertConnection, got {other:?}"),
        }

        // Editing Prod group loads Teal (5) and saving Purple (7) submits Purple.
        ui.invoke_edit_group("10".into());
        assert_eq!(ui.get_group_form().color, 5);
        let mut gform = ui.get_group_form();
        gform.color = 7; // purple
        ui.set_group_form(gform);
        ui.invoke_group_save();

        let (_, cmd) = application
            .0
            .borrow_mut()
            .take_command()
            .expect("UpsertGroup submitted");
        match cmd {
            AppCommand::Mutate {
                operation: WorkspaceMutation::UpsertGroup { value },
                ..
            } => {
                assert_eq!(value.id, GroupId::new(10));
                assert_eq!(value.color, Some(cm_core::ColorLabel::Purple));
            }
            other => panic!("expected UpsertGroup, got {other:?}"),
        }
    }

    #[test]
    fn browser_profile_save_and_connect_launches_after_post_save_reconciliation() {
        use cm_core::application::ApplicationControl;
        i_slint_backend_testing::init_no_event_loop();
        let application = Rc::new(TestApplication::default());
        let ui = crate::AppWindow::new().expect("AppWindow");
        let mut controller = crate::application_ui::attach_application_ui(
            &ui,
            crate::application_ui::CommonApplicationUiConfig {
                application: application.clone(),
                native_local_terminal_available: false,
                terminal_presentation_observer: Rc::new(
                    crate::application_ui::state::NoopTerminalPresentationObserver,
                ),
                rdp_presentation_observer: Rc::new(
                    crate::application_ui::NoopRdpPresentationObserver,
                ),
                rdp_geometry_observer: None,
                browser_clipboard: None,
                browser_import_export: None,
                stream_staging_budget: cm_core::StreamStagingBudget::browser(),
                build_identity: crate::BuildIdentity::default(),
            },
        )
        .expect("attach");

        assert!(ui.get_profile_save_and_connect_available());

        let (bootstrap_req, _) = application
            .0
            .borrow_mut()
            .take_command()
            .expect("bootstrap");
        let _ = bootstrap_req;
        let workspace = WorkspaceDto {
            recovery_required: Box::new([]),
            revision: cm_core::application::WorkspaceRevision(1),
            groups: Vec::new(),
            connections: Vec::new(),
            credentials: Vec::new(),
            credential_folders: Vec::new(),
        };
        {
            let mut state = controller.state.borrow_mut();
            state.revision = Some(workspace.revision);
            state.workspace = Some(workspace.clone());
            state.control = Some(ApplicationControl::ControlledByThisApplication);
            state.authority_observed = true;
        }
        install_workspace_models(&ui, &controller.state, &workspace);
        ui.set_workspace_writable(true);

        ui.invoke_new_connection("".into());
        assert!(ui.get_profile_editor_open());
        let mut form = ui.get_profile_form();
        form.name = "App Host".into();
        form.host = "app.example.com".into();
        form.port = "22".into();
        form.username = "ops".into();
        form.cred_mode = 2; // Prompt
        ui.set_profile_form(form);
        ui.invoke_profile_form_edited();

        ui.invoke_profile_save_and_connect();
        let (save_req, cmd) = application
            .0
            .borrow_mut()
            .take_command()
            .expect("UpsertConnection");
        assert!(matches!(
            cmd,
            AppCommand::Mutate {
                operation: WorkspaceMutation::UpsertConnection { .. },
                ..
            }
        ));

        let saved_id = ConnectionId::new(77);
        let saved_conn = Connection::new(
            saved_id,
            None,
            "App Host".into(),
            ConnectionKind::Ssh,
            ConnectionSettings::Ssh(SshSettings::new(
                "app.example.com",
                22,
                "ops",
                SshAuthMethod::Password,
            )),
            Some(CredentialSource::Prompt),
            0,
            0,
            0,
        )
        .unwrap();

        application
            .0
            .borrow_mut()
            .enqueue_completion(
                save_req,
                Ok(cm_core::application::AppResult::MutationOutcome(
                    cm_core::application::MutationOutcome::Committed {
                        revision: cm_core::application::WorkspaceRevision(2),
                        result: cm_core::application::MutationResult::ConnectionId(saved_id),
                    },
                )),
            )
            .unwrap();
        controller.poll();

        // Post-save authoritative ListWorkspace refresh must run before launching.
        let (refresh_req, refresh_cmd) = application
            .0
            .borrow_mut()
            .take_command()
            .expect("ListWorkspace refresh");
        assert!(matches!(refresh_cmd, AppCommand::ListWorkspace));
        assert!(ui.get_profile_editor_open());

        let updated_ws = WorkspaceDto {
            recovery_required: Box::new([]),
            revision: cm_core::application::WorkspaceRevision(2),
            groups: Vec::new(),
            connections: vec![saved_conn],
            credentials: Vec::new(),
            credential_folders: Vec::new(),
        };
        application
            .0
            .borrow_mut()
            .enqueue_completion(
                refresh_req,
                Ok(cm_core::application::AppResult::Workspace(updated_ws)),
            )
            .unwrap();
        controller.poll();

        assert!(!ui.get_profile_editor_open());
        let (_, open_cmd) = application
            .0
            .borrow_mut()
            .take_command()
            .expect("OpenSession after reconciliation");
        assert!(matches!(
            open_cmd,
            AppCommand::OpenSession {
                target: cm_core::application::SessionTarget::Saved(id),
                ..
            } if id == saved_id
        ));
    }

    #[test]
    fn browser_profile_save_and_connect_suppresses_launch_on_intervening_edit() {
        use cm_core::application::ApplicationControl;
        i_slint_backend_testing::init_no_event_loop();
        let application = Rc::new(TestApplication::default());
        let ui = crate::AppWindow::new().expect("AppWindow");
        let mut controller = crate::application_ui::attach_application_ui(
            &ui,
            crate::application_ui::CommonApplicationUiConfig {
                application: application.clone(),
                native_local_terminal_available: false,
                terminal_presentation_observer: Rc::new(
                    crate::application_ui::state::NoopTerminalPresentationObserver,
                ),
                rdp_presentation_observer: Rc::new(
                    crate::application_ui::NoopRdpPresentationObserver,
                ),
                rdp_geometry_observer: None,
                browser_clipboard: None,
                browser_import_export: None,
                stream_staging_budget: cm_core::StreamStagingBudget::browser(),
                build_identity: crate::BuildIdentity::default(),
            },
        )
        .expect("attach");
        let _ = application.0.borrow_mut().take_command();
        let workspace = WorkspaceDto {
            recovery_required: Box::new([]),
            revision: cm_core::application::WorkspaceRevision(1),
            groups: Vec::new(),
            connections: Vec::new(),
            credentials: Vec::new(),
            credential_folders: Vec::new(),
        };
        {
            let mut state = controller.state.borrow_mut();
            state.revision = Some(workspace.revision);
            state.workspace = Some(workspace.clone());
            state.control = Some(ApplicationControl::ControlledByThisApplication);
            state.authority_observed = true;
        }
        install_workspace_models(&ui, &controller.state, &workspace);
        ui.set_workspace_writable(true);

        ui.invoke_new_connection("".into());
        let mut form = ui.get_profile_form();
        form.name = "Draft Host".into();
        form.host = "draft.example.com".into();
        form.port = "22".into();
        form.username = "ops".into();
        form.cred_mode = 2;
        ui.set_profile_form(form);
        ui.invoke_profile_form_edited();
        ui.invoke_profile_save_and_connect();

        let (save_req, _) = application
            .0
            .borrow_mut()
            .take_command()
            .expect("UpsertConnection");

        // User makes an intervening edit while the save is in flight.
        ui.invoke_profile_form_edited();

        let saved_id = ConnectionId::new(78);
        let saved_conn = Connection::new(
            saved_id,
            None,
            "Draft Host".into(),
            ConnectionKind::Ssh,
            ConnectionSettings::Ssh(SshSettings::new(
                "draft.example.com",
                22,
                "ops",
                SshAuthMethod::Password,
            )),
            Some(CredentialSource::Prompt),
            0,
            0,
            0,
        )
        .unwrap();

        application
            .0
            .borrow_mut()
            .enqueue_completion(
                save_req,
                Ok(cm_core::application::AppResult::MutationOutcome(
                    cm_core::application::MutationOutcome::Committed {
                        revision: cm_core::application::WorkspaceRevision(2),
                        result: cm_core::application::MutationResult::ConnectionId(saved_id),
                    },
                )),
            )
            .unwrap();
        controller.poll();

        let (refresh_req, _) = application
            .0
            .borrow_mut()
            .take_command()
            .expect("ListWorkspace");
        application
            .0
            .borrow_mut()
            .enqueue_completion(
                refresh_req,
                Ok(cm_core::application::AppResult::Workspace(WorkspaceDto {
                    recovery_required: Box::new([]),
                    revision: cm_core::application::WorkspaceRevision(2),
                    groups: Vec::new(),
                    connections: vec![saved_conn],
                    credentials: Vec::new(),
                    credential_folders: Vec::new(),
                })),
            )
            .unwrap();
        controller.poll();

        assert!(
            ui.get_profile_editor_open(),
            "editor must remain open when user edited during save"
        );
        assert!(
            application.0.borrow_mut().take_command().is_none(),
            "intervening edit must suppress post-save OpenSession launch"
        );
    }

    #[test]
    fn browser_profile_save_and_connect_suppresses_launch_on_control_loss() {
        use cm_core::application::ApplicationControl;
        i_slint_backend_testing::init_no_event_loop();
        let application = Rc::new(TestApplication::default());
        let ui = crate::AppWindow::new().expect("AppWindow");
        let mut controller = crate::application_ui::attach_application_ui(
            &ui,
            crate::application_ui::CommonApplicationUiConfig {
                application: application.clone(),
                native_local_terminal_available: false,
                terminal_presentation_observer: Rc::new(
                    crate::application_ui::state::NoopTerminalPresentationObserver,
                ),
                rdp_presentation_observer: Rc::new(
                    crate::application_ui::NoopRdpPresentationObserver,
                ),
                rdp_geometry_observer: None,
                browser_clipboard: None,
                browser_import_export: None,
                stream_staging_budget: cm_core::StreamStagingBudget::browser(),
                build_identity: crate::BuildIdentity::default(),
            },
        )
        .expect("attach");
        let _ = application.0.borrow_mut().take_command();
        let workspace = WorkspaceDto {
            recovery_required: Box::new([]),
            revision: cm_core::application::WorkspaceRevision(1),
            groups: Vec::new(),
            connections: Vec::new(),
            credentials: Vec::new(),
            credential_folders: Vec::new(),
        };
        {
            let mut state = controller.state.borrow_mut();
            state.revision = Some(workspace.revision);
            state.workspace = Some(workspace.clone());
            state.control = Some(ApplicationControl::ControlledByThisApplication);
            state.authority_observed = true;
        }
        install_workspace_models(&ui, &controller.state, &workspace);
        ui.set_workspace_writable(true);

        ui.invoke_new_connection("".into());
        let mut form = ui.get_profile_form();
        form.name = "Lost Control Host".into();
        form.host = "lost.example.com".into();
        form.port = "22".into();
        form.username = "ops".into();
        form.cred_mode = 2;
        ui.set_profile_form(form);
        ui.invoke_profile_form_edited();
        ui.invoke_profile_save_and_connect();

        let (save_req, _) = application
            .0
            .borrow_mut()
            .take_command()
            .expect("UpsertConnection");
        let saved_id = ConnectionId::new(79);
        let saved_conn = Connection::new(
            saved_id,
            None,
            "Lost Control Host".into(),
            ConnectionKind::Ssh,
            ConnectionSettings::Ssh(SshSettings::new(
                "lost.example.com",
                22,
                "ops",
                SshAuthMethod::Password,
            )),
            Some(CredentialSource::Prompt),
            0,
            0,
            0,
        )
        .unwrap();

        application
            .0
            .borrow_mut()
            .enqueue_completion(
                save_req,
                Ok(cm_core::application::AppResult::MutationOutcome(
                    cm_core::application::MutationOutcome::Committed {
                        revision: cm_core::application::WorkspaceRevision(2),
                        result: cm_core::application::MutationResult::ConnectionId(saved_id),
                    },
                )),
            )
            .unwrap();
        controller.poll();

        let (refresh_req, _) = application
            .0
            .borrow_mut()
            .take_command()
            .expect("ListWorkspace");

        // Control is lost while post-save ListWorkspace reconciliation is in flight.
        application
            .0
            .borrow_mut()
            .enqueue_notification(cm_core::application::AppNotification::ControlChanged {
                control: ApplicationControl::ReadOnlyOtherApplication,
            })
            .unwrap();
        controller.poll();
        assert!(!ui.get_workspace_writable());

        application
            .0
            .borrow_mut()
            .enqueue_completion(
                refresh_req,
                Ok(cm_core::application::AppResult::Workspace(WorkspaceDto {
                    recovery_required: Box::new([]),
                    revision: cm_core::application::WorkspaceRevision(2),
                    groups: Vec::new(),
                    connections: vec![saved_conn],
                    credentials: Vec::new(),
                    credential_folders: Vec::new(),
                })),
            )
            .unwrap();
        controller.poll();

        assert!(!ui.get_profile_editor_open());
        assert!(
            application.0.borrow_mut().take_command().is_none(),
            "control loss mid-refresh must suppress post-save OpenSession launch"
        );
    }

    #[test]
    fn browser_tree_expand_collapse_filter_selection_and_collapsed_drag() {
        i_slint_backend_testing::init_no_event_loop();
        let application = Rc::new(TestApplication::default());
        let ui = crate::AppWindow::new().expect("AppWindow");
        let controller = crate::application_ui::attach_application_ui(
            &ui,
            crate::application_ui::CommonApplicationUiConfig {
                application: application.clone(),
                native_local_terminal_available: false,
                terminal_presentation_observer: Rc::new(
                    crate::application_ui::state::NoopTerminalPresentationObserver,
                ),
                rdp_presentation_observer: Rc::new(
                    crate::application_ui::NoopRdpPresentationObserver,
                ),
                rdp_geometry_observer: None,
                browser_clipboard: None,
                browser_import_export: None,
                stream_staging_budget: cm_core::StreamStagingBudget::browser(),
                build_identity: crate::BuildIdentity::default(),
            },
        )
        .expect("attach");
        let _ = application.0.borrow_mut().take_command();

        let g1 = Group {
            id: GroupId::new(1),
            parent_id: None,
            name: "Prod".into(),
            default_credential: None,
            sort: 0,
            color: None,
        };
        let g2 = Group {
            id: GroupId::new(2),
            parent_id: None,
            name: "Stage".into(),
            default_credential: None,
            sort: 1,
            color: None,
        };
        let c1 = Connection::new(
            ConnectionId::new(10),
            Some(GroupId::new(1)),
            "prod-api".into(),
            ConnectionKind::Ssh,
            ConnectionSettings::Ssh(SshSettings::new(
                "api.prod.example",
                22,
                "ops",
                SshAuthMethod::Password,
            )),
            None,
            0,
            0,
            0,
        )
        .unwrap();
        let c2 = Connection::new(
            ConnectionId::new(11),
            Some(GroupId::new(2)),
            "stage-web".into(),
            ConnectionKind::Ssh,
            ConnectionSettings::Ssh(SshSettings::new(
                "web.stage.example",
                22,
                "ops",
                SshAuthMethod::Password,
            )),
            None,
            0,
            0,
            0,
        )
        .unwrap();
        let c3 = Connection::new(
            ConnectionId::new(12),
            None,
            "root-bastion".into(),
            ConnectionKind::Ssh,
            ConnectionSettings::Ssh(SshSettings::new(
                "bastion.example",
                22,
                "ops",
                SshAuthMethod::Password,
            )),
            None,
            0,
            0,
            0,
        )
        .unwrap();

        let f1 = CredentialFolder {
            id: CredentialFolderId::new(100),
            parent_id: None,
            name: "Corp Keys".into(),
            sort: 0,
        };
        let cred1 = Credential {
            id: CredentialId::new(200),
            folder_id: Some(CredentialFolderId::new(100)),
            name: "prod-ssh-key".into(),
            kind: CredentialKind::SshKey,
            username: Some("deploy".into()),
        };
        let cred2 = Credential {
            id: CredentialId::new(201),
            folder_id: None,
            name: "root-pass".into(),
            kind: CredentialKind::Password,
            username: Some("admin".into()),
        };

        let ws = WorkspaceDto {
            recovery_required: Box::new([]),
            revision: cm_core::application::WorkspaceRevision(1),
            groups: vec![g1.clone(), g2.clone()],
            connections: vec![c1.clone(), c2.clone(), c3.clone()],
            credentials: vec![cred1.clone(), cred2.clone()],
            credential_folders: vec![f1.clone()],
        };
        {
            let mut state = controller.state.borrow_mut();
            state.revision = Some(ws.revision);
            state.workspace = Some(ws.clone());
            state.control =
                Some(cm_core::application::ApplicationControl::ControlledByThisApplication);
            state.authority_observed = true;
        }
        install_workspace_models(&ui, &controller.state, &ws);
        ui.set_workspace_writable(true);

        // Initial rows (both root groups expanded): 0=Prod, 1=prod-api, 2=Stage, 3=stage-web, 4=root-bastion.
        assert_eq!(ui.get_connections().row_count(), 5);
        assert!(ui.get_connections().row_data(0).unwrap().expanded);
        assert_eq!(ui.get_credentials().row_count(), 3);
        assert!(ui.get_credentials().row_data(0).unwrap().expanded);

        // 1) Collapse Prod (idx 0) and Corp Keys folder (idx 0).
        ui.invoke_toggle_conn_row(0);
        assert_eq!(ui.get_connections().row_count(), 4);
        assert!(!ui.get_connections().row_data(0).unwrap().expanded);
        assert_eq!(ui.get_connections().row_data(1).unwrap().label, "Stage");

        ui.invoke_toggle_cred_row(0);
        assert_eq!(ui.get_credentials().row_count(), 2);
        assert!(!ui.get_credentials().row_data(0).unwrap().expanded);
        assert_eq!(ui.get_credentials().row_data(1).unwrap().label, "root-pass");

        // Negative / out-of-bounds / non-group toggles are harmless no-ops.
        ui.invoke_toggle_conn_row(-1);
        ui.invoke_toggle_conn_row(99);
        ui.invoke_toggle_conn_row(3); // root-bastion (not a group)
        assert_eq!(ui.get_connections().row_count(), 4);
        ui.invoke_toggle_cred_row(-1);
        ui.invoke_toggle_cred_row(1); // root-pass (not a folder)
        assert_eq!(ui.get_credentials().row_count(), 2);

        // 2) Row selection selects leaf connections, ignores groups, and survives refresh.
        ui.invoke_row_selected(0); // Prod group -> ignored
        assert!(!ui.get_connections().row_data(0).unwrap().selected);
        ui.invoke_row_selected(2); // stage-web -> selected
        assert!(ui.get_connections().row_data(2).unwrap().selected);

        // 3) Workspace refresh preserves collapsed groups/folders AND selected connection.
        let mut ws_v2 = ws.clone();
        ws_v2.revision = cm_core::application::WorkspaceRevision(2);
        controller.state.borrow_mut().workspace = Some(ws_v2.clone());
        controller.state.borrow_mut().revision = Some(ws_v2.revision);
        install_workspace_models(&ui, &controller.state, &ws_v2);
        assert_eq!(ui.get_connections().row_count(), 4);
        assert!(!ui.get_connections().row_data(0).unwrap().expanded);
        assert!(ui.get_connections().row_data(2).unwrap().selected);
        assert_eq!(ui.get_credentials().row_count(), 2);
        assert!(!ui.get_credentials().row_data(0).unwrap().expanded);

        // 4) Collapsed tree drag uses collapsed flat indices:
        // rows are 0=Prod (collapsed), 1=Stage, 2=stage-web, 3=root-bastion.
        // Dragging root-bastion (idx 3) onto collapsed Prod (idx 0) targets Prod.
        ui.invoke_tree_drag_move(3, 13.0, 26.0);
        assert_eq!(ui.get_tree_drop_group_index(), 0);
        ui.invoke_tree_drag_drop(3, 13.0, 26.0);
        let (_, cmd) = application
            .0
            .borrow_mut()
            .take_command()
            .expect("MoveConnection on collapsed tree");
        match cmd {
            AppCommand::Mutate {
                operation: WorkspaceMutation::MoveConnection { id, group_id, sort },
                ..
            } => {
                assert_eq!(id, ConnectionId::new(12));
                assert_eq!(group_id, Some(GroupId::new(1)));
                assert_eq!(sort, 1);
            }
            other => panic!("expected MoveConnection, got {other:?}"),
        }
        controller.state.borrow_mut().ordering_plan = None;

        // 5) Live filtering for connections and credentials, preserved across refresh,
        //    and suppresses tree-drag even if only conn_filter_changed was invoked.
        ui.invoke_conn_filter_changed("api".into());
        assert_eq!(ui.get_connections().row_count(), 2); // Prod + prod-api
        assert_eq!(ui.get_connections().row_data(1).unwrap().label, "prod-api");
        // Select filtered leaf row (idx 1 -> prod-api).
        ui.invoke_row_selected(1);
        assert!(ui.get_connections().row_data(1).unwrap().selected);
        // Drag is blocked while filter is active.
        ui.invoke_tree_drag_drop(1, 13.0, 26.0);
        assert!(application.0.borrow_mut().take_command().is_none());

        ui.invoke_cred_filter_changed("deploy".into());
        assert_eq!(ui.get_credentials().row_count(), 2); // Corp Keys + prod-ssh-key
        assert_eq!(
            ui.get_credentials().row_data(1).unwrap().label,
            "prod-ssh-key"
        );

        // Workspace refresh preserves active filters too.
        install_workspace_models(&ui, &controller.state, &ws_v2);
        assert_eq!(ui.get_connections().row_count(), 2);
        assert!(ui.get_connections().row_data(1).unwrap().selected);
        assert_eq!(ui.get_credentials().row_count(), 2);

        // Clearing filters restores collapsed Prod / Corp Keys and keeps selected prod-api
        // (then expanding Prod reveals prod-api still selected).
        ui.invoke_conn_filter_changed("".into());
        assert_eq!(ui.get_connections().row_count(), 4);
        assert!(!ui.get_connections().row_data(0).unwrap().expanded);
        ui.invoke_toggle_conn_row(0);
        assert_eq!(ui.get_connections().row_count(), 5);
        assert!(ui.get_connections().row_data(1).unwrap().selected);

        ui.invoke_cred_filter_changed("".into());
        assert_eq!(ui.get_credentials().row_count(), 2);
        assert!(!ui.get_credentials().row_data(0).unwrap().expanded);
    }
}
