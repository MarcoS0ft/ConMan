use slint::VecModel;
use std::{
    cell::RefCell,
    collections::{HashMap, VecDeque},
    rc::Rc,
};

use super::PendingUiAction;
use crate::palette::{PaletteMode, PalettePayload};
use crate::{PaletteAction, RecentItem, ToastEntry};
use cm_core::application::{
    Application, ApplicationControl, BootstrapDto, GatewayPreferences, RequestId, WorkspaceDto,
    WorkspaceMutation, WorkspaceRevision,
};
use cm_core::{ConnectionId, ConnectionSettings, CredentialFolderId, GroupId};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EditorKind {
    Profile,
    Group,
    Credential,
    CredentialFolder,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct EditorCorrelation {
    pub kind: EditorKind,
    pub instance: u64,
    pub edit_generation: u64,
    pub connect_after_save: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct EditorState {
    pub instance: u64,
    pub edit_generation: u64,
    pub pending: Option<RequestId>,
    pub connect_after_save: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OrderedMove {
    Connection {
        id: ConnectionId,
        group_id: Option<GroupId>,
        sort: i64,
    },
    Group {
        id: GroupId,
        parent_id: Option<GroupId>,
        sort: i64,
    },
    CredentialFolder {
        id: CredentialFolderId,
        parent_id: Option<CredentialFolderId>,
        sort: i64,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OrderKind {
    Connections,
    Groups,
    CredentialFolders,
}

impl OrderedMove {
    pub(crate) fn into_mutation(self) -> WorkspaceMutation {
        match self {
            Self::Connection { id, group_id, sort } => {
                WorkspaceMutation::MoveConnection { id, group_id, sort }
            }
            Self::Group {
                id,
                parent_id,
                sort,
            } => WorkspaceMutation::MoveGroup {
                id,
                parent_id,
                sort,
            },
            Self::CredentialFolder {
                id,
                parent_id,
                sort,
            } => WorkspaceMutation::MoveCredentialFolder {
                id,
                parent_id,
                sort,
            },
        }
    }
}

pub(crate) struct WorkspaceReorderPlan {
    pub generation: u64,
    pub kind: OrderKind,
    pub changes: Vec<OrderedMove>,
    pub next_index: usize,
}

pub(crate) struct UiState {
    pub application: Rc<dyn Application>,
    pub terminal_presentation_observer: Rc<dyn super::TerminalPresentationObserver>,
    pub rdp_presentation_observer: Rc<dyn super::RdpPresentationObserver>,
    pub rdp_geometry_observer: Option<Rc<dyn super::RdpGeometryObserver>>,
    pub browser_clipboard: Option<Rc<dyn super::BrowserClipboardGesturePort>>,
    pub browser_import_export: Option<Rc<dyn super::BrowserImportExportPort>>,
    /// Native compositions can provide their local shell independently of
    /// the gateway's remotely advertised GatewayTerminal capability.
    pub native_local_terminal_available: bool,
    pub browser_clipboard_state: Option<super::BrowserClipboardUiState>,
    pub browser_clipboard_bound_key: Option<super::BrowserClipboardSessionKey>,
    pub stream_staging_budget: cm_core::StreamStagingBudget,
    pub toast_model: Rc<VecModel<ToastEntry>>,
    pub toast_next_id: i32,
    pub bootstrap: Option<BootstrapDto>,
    /// Request ID of the latest Bootstrap result installed by the event pump.
    /// Consumers can distinguish a fresh completion from an older retained
    /// bootstrap snapshot during reconnect.
    pub bootstrap_completed_request: Option<RequestId>,
    pub control: Option<ApplicationControl>,
    pub authority_observed: bool,
    pub authority_latched_closed: bool,
    pub control_request: Option<RequestId>,
    pub workspace: Option<WorkspaceDto>,
    pub conn_tree: Option<crate::tree::ConnectionTree>,
    pub keys_panel: Option<crate::keys::KeysPanel>,
    pub conn_filter: String,
    pub cred_filter: String,
    /// Exact orphan reference and authoritative revision currently awaiting
    /// explicit deletion confirmation.
    pub recovery_confirmation: Option<(cm_core::application::SecretRefId, WorkspaceRevision)>,
    pub revision: Option<WorkspaceRevision>,
    pub preferences: Option<GatewayPreferences>,
    pub pending: HashMap<RequestId, PendingUiAction>,
    // At most `MAX_ACCEPTED` mutations can be accepted before their completions;
    // each staged result came from one of those requests and refresh gates new
    // writes, so this request-keyed set remains bounded by that same cap.
    pub committed_editors: HashMap<RequestId, super::CommittedEditor>,
    pub refresh_required: bool,
    /// A successful browser import requests one authoritative workspace refresh.
    /// The last key suppresses duplicate presentation of the same commit.
    pub browser_import_refresh_pending: Option<(String, u64)>,
    pub browser_import_refresh_last: Option<(String, u64)>,
    pub next_editor_instance: u64,
    /// Hidden connection settings retained only while editing an unsaved
    /// duplicate profile draft.
    pub profile_duplicate_settings: Option<ConnectionSettings>,
    pub profile_editor: Option<EditorState>,
    pub group_editor: Option<EditorState>,
    pub credential_editor: Option<EditorState>,
    pub credential_folder_editor: Option<EditorState>,
    pub preference_generation: u64,
    pub preferences_in_flight: Option<(RequestId, u64)>,
    pub desired_preferences: Option<GatewayPreferences>,
    pub next_order_plan_generation: u64,
    pub ordering_plan: Option<WorkspaceReorderPlan>,
    pub palette_mode: PaletteMode,
    pub palette_model: Rc<VecModel<PaletteAction>>,
    pub palette_payloads: Rc<RefCell<Vec<PalettePayload>>>,
    pub launchpad_recents_model: Rc<VecModel<RecentItem>>,
    pub new_tab_recents_model: Rc<VecModel<RecentItem>>,
    pub session_recents: VecDeque<(ConnectionId, i64)>,
    pub sessions: super::sessions::SessionUiState,
}

pub(crate) type SharedUiState = Rc<RefCell<UiState>>;

impl UiState {
    pub(super) fn new(
        application: Rc<dyn Application>,
        toast_model: Rc<VecModel<ToastEntry>>,
        terminal_presentation_observer: Rc<dyn super::TerminalPresentationObserver>,
        stream_staging_budget: cm_core::StreamStagingBudget,
    ) -> Self {
        Self {
            application,
            terminal_presentation_observer,
            rdp_presentation_observer: Rc::new(super::NoopRdpPresentationObserver),
            rdp_geometry_observer: None,
            browser_clipboard: None,
            browser_import_export: None,
            native_local_terminal_available: false,
            browser_clipboard_state: None,
            browser_clipboard_bound_key: None,
            stream_staging_budget,
            toast_model,
            toast_next_id: 1,
            bootstrap: None,
            bootstrap_completed_request: None,
            control: None,
            authority_observed: false,
            authority_latched_closed: false,
            control_request: None,
            workspace: None,
            conn_tree: None,
            keys_panel: None,
            conn_filter: String::new(),
            cred_filter: String::new(),
            recovery_confirmation: None,
            revision: None,
            preferences: None,
            pending: HashMap::new(),
            committed_editors: HashMap::new(),
            refresh_required: false,
            browser_import_refresh_pending: None,
            browser_import_refresh_last: None,
            next_editor_instance: 0,
            profile_duplicate_settings: None,
            profile_editor: None,
            group_editor: None,
            credential_editor: None,
            credential_folder_editor: None,
            preference_generation: 0,
            preferences_in_flight: None,
            desired_preferences: None,
            next_order_plan_generation: 0,
            ordering_plan: None,
            palette_mode: PaletteMode::Normal,
            palette_model: Rc::new(VecModel::default()),
            palette_payloads: Rc::new(RefCell::new(Vec::new())),
            launchpad_recents_model: Rc::new(VecModel::default()),
            new_tab_recents_model: Rc::new(VecModel::default()),
            session_recents: VecDeque::new(),
            sessions: super::sessions::SessionUiState::new(),
        }
    }
}

#[cfg(test)]
pub(super) struct NoopTerminalPresentationObserver;

#[cfg(test)]
impl super::TerminalPresentationObserver for NoopTerminalPresentationObserver {
    fn presented(
        &self,
        _session_id: cm_core::application::SessionId,
        _generation: u64,
        _snapshot: &std::sync::Arc<cm_core::terminal::GridSnapshot>,
    ) {
    }

    fn retired(
        &self,
        _session_id: cm_core::application::SessionId,
        _generation: u64,
        _snapshot: std::sync::Arc<cm_core::terminal::GridSnapshot>,
    ) {
    }
}

impl UiState {
    pub(super) fn editor_instance(&mut self) -> u64 {
        self.next_editor_instance = self.next_editor_instance.wrapping_add(1).max(1);
        self.next_editor_instance
    }

    pub(super) fn open_editor(&mut self, kind: EditorKind) -> EditorCorrelation {
        let instance = self.editor_instance();
        let editor = EditorState {
            instance,
            edit_generation: 0,
            pending: None,
            connect_after_save: false,
        };
        *self.editor_mut(kind) = Some(editor);
        EditorCorrelation {
            kind,
            instance,
            edit_generation: 0,
            connect_after_save: false,
        }
    }

    pub(super) fn editor_mut(&mut self, kind: EditorKind) -> &mut Option<EditorState> {
        match kind {
            EditorKind::Profile => &mut self.profile_editor,
            EditorKind::Group => &mut self.group_editor,
            EditorKind::Credential => &mut self.credential_editor,
            EditorKind::CredentialFolder => &mut self.credential_folder_editor,
        }
    }

    pub(super) fn editor(&self, kind: EditorKind) -> Option<EditorState> {
        match kind {
            EditorKind::Profile => self.profile_editor,
            EditorKind::Group => self.group_editor,
            EditorKind::Credential => self.credential_editor,
            EditorKind::CredentialFolder => self.credential_folder_editor,
        }
    }

    pub(super) fn record_session_recent(&mut self, id: ConnectionId, opened_at: i64) {
        const MAX_SESSION_RECENTS: usize = 20;
        self.session_recents.retain(|(existing, _)| *existing != id);
        self.session_recents.push_front((id, opened_at));
        self.session_recents.truncate(MAX_SESSION_RECENTS);
    }
}
