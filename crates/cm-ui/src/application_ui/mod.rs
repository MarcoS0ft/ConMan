//! Shared Slint consumer for the frozen `cm_core::application::Application` port.
//!
//! This module contains only UI-owned state and port commands. It does not
//! name repositories, machine configuration, sessions, or platform adapters.
use std::{cell::RefCell, rc::Rc, sync::Arc};

use cm_core::application::{
    AppCommand, Application, ApplicationControl, GatewayPreferences, ImportPreviewDto, RequestId,
    SessionId, SubmitError,
};
use cm_core::{FrameUpdate, StreamStagingBudget, terminal::GridSnapshot};
use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel};

use crate::{AppWindow, BuildIdentity, ToastEntry};

mod browser_clipboard;
mod events;
mod import_export;
mod palette;
mod preferences;
mod recovery;
mod sessions;
mod state;
mod workspace;

use state::{EditorCorrelation, SharedUiState, UiState};

const MAX_ACCEPTED: usize = 64;
type PreferencesObserver = Rc<dyn Fn(&GatewayPreferences)>;

/// Receives a terminal snapshot after the complete local image is published
/// to the Slint window, including its bounded per-session TabItem image when
/// that session is inactive. This acknowledges model publication and
/// readiness for selection only; it says nothing about GPU scanout, physical
/// display, or user visibility.
pub trait TerminalPresentationObserver {
    fn presented(&self, session_id: SessionId, generation: u64, snapshot: &Arc<GridSnapshot>);

    /// Release the observer's retained snapshot when the UI has removed its
    /// final current-surface reference. The exact Arc is transferred so an
    /// adapter can reject a stale retirement without releasing a newer frame.
    fn retired(&self, session_id: SessionId, generation: u64, snapshot: Arc<GridSnapshot>);
}

/// Receives an RDP frame after the complete decoded image is published to the
/// Slint window, including its bounded per-session TabItem image when that
/// session is inactive. This acknowledges model publication and readiness for
/// selection only; it says nothing about GPU scanout, physical display, or
/// user visibility.
pub trait RdpPresentationObserver {
    fn presented(&self, session_id: SessionId, generation: u64, frame: &Arc<FrameUpdate>);

    /// Release the observer's retained frame when the UI has replaced or
    /// rejected it. The exact Arc is transferred so an adapter can reject a
    /// stale retirement without releasing a newer frame.
    fn retired(&self, session_id: SessionId, generation: u64, frame: Arc<FrameUpdate>);
}

/// Reports the window-relative CSS position and content-box size of the active
/// RDP surface. Browser adapters combine the dimensions with the current
/// device-pixel ratio; native compositions leave the observer unset and
/// continue using native resize.
pub trait RdpGeometryObserver {
    fn observed(
        &self,
        session_id: SessionId,
        generation: u64,
        css_x: f32,
        css_y: f32,
        width: f32,
        height: f32,
    );

    /// Invalidate geometry when the active surface changes or is removed.
    fn invalidated(&self);

    /// Retire geometry for one exact session generation. Other visible
    /// surfaces may still have valid geometry and must remain observable.
    fn retired(&self, session_id: SessionId, generation: u64);
}

/// Exact generation-scoped session identity used by the browser clipboard
/// gesture port. Clipboard text and credit never cross this UI boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BrowserClipboardSessionKey {
    pub session_id: SessionId,
    pub generation: u64,
}

/// Sanitized clipboard status; payloads and browser exception details stay in
/// the browser adapter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BrowserClipboardStatus {
    PermissionDenied,
    Unavailable,
    OperationFailed,
    PasteAccepted,
    CopySucceeded,
}

/// Text-free browser clipboard presentation state for one exact session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BrowserClipboardUiState {
    pub key: BrowserClipboardSessionKey,
    pub copy_available: bool,
    pub status: Option<BrowserClipboardStatus>,
}

/// Receives text-free presentation changes from the browser clipboard owner.
pub trait BrowserClipboardUiObserver {
    /// Called on the Slint/UI thread. Implementations must never include
    /// clipboard contents or exception text.
    fn changed(&self, state: BrowserClipboardUiState);
}

/// Initiates browser clipboard work from a trusted Slint user gesture.
///
/// The browser implementation owns clipboard text, staging credits, and
/// asynchronous request correlation. These methods must start the browser API
/// synchronously before returning.
pub trait BrowserClipboardGesturePort {
    fn paste_from_user_activation(&self, key: BrowserClipboardSessionKey);
    /// Read text for the exact current terminal session and enqueue it as
    /// terminal paste input. The browser read must start in this gesture.
    fn paste_terminal_from_user_activation(&self, key: BrowserClipboardSessionKey);
    fn copy_from_user_activation(&self, key: BrowserClipboardSessionKey);
    /// Write bounded, locally selected terminal text to the browser clipboard.
    /// The payload is zeroized when the gesture adapter drops this value.
    fn copy_text_from_user_activation(
        &self,
        key: BrowserClipboardSessionKey,
        text: cm_core::Secret,
    );
    /// Immediately retire browser-owned offers and prevent a pending read from
    /// being submitted for a session that has lost UI authority or lifecycle.
    fn revoke(&self, key: BrowserClipboardSessionKey);
    fn set_observer(&self, observer: Rc<dyn BrowserClipboardUiObserver>);
}

/// Text-only state for the browser import/export dialog. Imported and
/// exported bytes remain owned by the browser adapter and never enter Slint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BrowserImportExportUiState {
    Idle,
    Selecting,
    Uploading {
        filename: String,
        sent_bytes: usize,
        total_bytes: usize,
    },
    Preview {
        filename: String,
        value: ImportPreviewDto,
        base_revision: u64,
        current_revision: u64,
        can_commit: bool,
    },
    Committing {
        filename: String,
        preview: ImportPreviewDto,
        expected_revision: u64,
    },
    ImportCommitted {
        filename: String,
        preview: ImportPreviewDto,
        secrets_imported: u32,
        new_revision: u64,
    },
    Exporting,
    ExportReady {
        filename: String,
        content_type: String,
        byte_count: usize,
    },
    Failed {
        operation: BrowserImportExportOperation,
        failure: BrowserImportExportFailure,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BrowserImportExportOperation {
    Import,
    Export,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BrowserImportExportFailure {
    PermissionDenied,
    Unavailable,
    TooLarge,
    InvalidFile,
    PreviewExpired,
    RevisionConflict,
    NotController,
    ResourceLimit,
    Transport,
    OperationFailed,
    OutcomeUncertain,
    NeedsReconcile,
}

/// Text-free status observer for the browser-owned import/export workflow.
pub trait BrowserImportExportUiObserver {
    fn changed(&self, state: BrowserImportExportUiState);
}

/// Browser-only user-activation and transfer port for Import/Export.
/// Implementations retain and clear all file bytes; the shared UI sees only
/// bounded preview metadata and download metadata.
pub trait BrowserImportExportPort {
    fn begin_import_from_user_activation(&self);
    fn commit_import(&self, expected_revision: u64);
    fn cancel_import(&self);
    fn begin_export_from_user_activation(&self);
    fn download_export_from_user_activation(&self);
    fn set_observer(&self, observer: Rc<dyn BrowserImportExportUiObserver>);
}

/// Observer used by native compositions that do not need transfer acknowledgements.
#[derive(Debug, Default)]
pub struct NoopRdpPresentationObserver;

impl RdpPresentationObserver for NoopRdpPresentationObserver {
    fn presented(&self, _session_id: SessionId, _generation: u64, _frame: &Arc<FrameUpdate>) {}

    fn retired(&self, _session_id: SessionId, _generation: u64, _frame: Arc<FrameUpdate>) {}
}

/// Platform-neutral inputs for common workspace and preference UI.
#[derive(Clone)]
pub struct CommonApplicationUiConfig {
    pub application: Rc<dyn Application>,
    /// Local shell availability supplied by the native composition. Browser
    /// roots always set false and derive their effective value from each
    /// authenticated GatewayTerminal capability.
    pub native_local_terminal_available: bool,
    pub terminal_presentation_observer: Rc<dyn TerminalPresentationObserver>,
    pub rdp_presentation_observer: Rc<dyn RdpPresentationObserver>,
    /// Optional browser viewport sampling. `None` keeps native sizing owned
    /// by the existing native session path.
    pub rdp_geometry_observer: Option<Rc<dyn RdpGeometryObserver>>,
    /// Optional browser gesture port. Native compositions must pass `None`.
    pub browser_clipboard: Option<Rc<dyn BrowserClipboardGesturePort>>,
    /// Optional browser Import/Export transport and user-activation port.
    pub browser_import_export: Option<Rc<dyn BrowserImportExportPort>>,
    /// Shared accounting ledger for decoded and rendered terminal and RDP images.
    pub stream_staging_budget: StreamStagingBudget,
    pub build_identity: BuildIdentity,
}

impl std::fmt::Debug for CommonApplicationUiConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CommonApplicationUiConfig")
            .field("build_identity", &self.build_identity)
            .finish_non_exhaustive()
    }
}

/// Errors returned before the shared controller is attached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UiAttachError {
    BootstrapSubmit(SubmitError),
    PreferencesObserverRegistrationClosed,
}

#[derive(Debug, Clone)]
pub(super) enum PendingUiAction {
    Bootstrap,
    RequestControl,
    RefreshWorkspace,
    Mutation {
        editor: Option<EditorCorrelation>,
    },
    MoveOrderedItem {
        plan_generation: u64,
        step_index: usize,
    },
    SetPreferences {
        generation: u64,
    },
    QueryOutcome {
        original: RequestId,
        action: Box<PendingUiAction>,
    },
}

#[derive(Debug, Clone)]
pub(super) struct CommittedEditor {
    pub request_id: RequestId,
    pub ticket: Option<EditorCorrelation>,
    pub result: cm_core::application::MutationResult,
    pub connect_after_save: bool,
}

/// Keeps the shared port state and Toast model alive for a window.
pub struct ApplicationUiController {
    _config: CommonApplicationUiConfig,
    pub(super) state: SharedUiState,
    _ui: slint::Weak<AppWindow>,
    _toast_model: Rc<VecModel<ToastEntry>>,
    preferences_observer: Option<PreferencesObserver>,
    bootstrap_request: Option<RequestId>,
    bootstrap_completed: bool,
    first_poll_started: bool,
}

impl std::fmt::Debug for ApplicationUiController {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApplicationUiController")
            .finish_non_exhaustive()
    }
}

/// Attach the shared C1 controller to a generated window and retain the
/// returned value until the window closes.
pub fn attach_application_ui(
    window: &AppWindow,
    config: CommonApplicationUiConfig,
) -> Result<ApplicationUiController, UiAttachError> {
    let toast_model = Rc::new(VecModel::from(Vec::<ToastEntry>::new()));
    let state = Rc::new(RefCell::new(UiState::new(
        config.application.clone(),
        toast_model.clone(),
        config.terminal_presentation_observer.clone(),
        config.stream_staging_budget.clone(),
    )));
    state.borrow_mut().rdp_presentation_observer = config.rdp_presentation_observer.clone();
    state.borrow_mut().rdp_geometry_observer = config.rdp_geometry_observer.clone();
    state.borrow_mut().native_local_terminal_available = config.native_local_terminal_available;
    state.borrow_mut().browser_clipboard = config.browser_clipboard.clone();
    state.borrow_mut().browser_import_export = config.browser_import_export.clone();
    window.set_toasts(ModelRc::from(toast_model.clone()));
    wire_toast_dismissed(window, &toast_model);
    window.set_settings_build_version(config.build_identity.version.clone().into());
    window.set_settings_build_details(config.build_identity.details.clone().into());
    window.set_workspace_loading(true);
    window.set_workspace_writable(false);
    window.set_workspace_load_error(SharedString::default());
    window.set_workspace_refresh_required(false);
    window.set_workspace_control_transfer_supported(false);
    window.set_shared_browser_credential_mode(true);
    window.set_workspace_saved_credentials_supported(false);
    window.set_workspace_secret_store_supported(false);
    window.set_workspace_control_request_available(false);
    window.set_workspace_control_request_pending(false);
    window.set_local_terminal_available(config.native_local_terminal_available);
    window.set_launchpad_greeting(crate::launchpad_query::current_greeting().into());
    window.set_launchpad_recents(ModelRc::from(
        state.borrow().launchpad_recents_model.clone(),
    ));
    window.set_new_tab_recents(ModelRc::from(state.borrow().new_tab_recents_model.clone()));
    browser_clipboard::initialize(window, &state, config.browser_clipboard.as_ref());
    import_export::initialize(window, &state, config.browser_import_export.as_ref());
    sessions::wire(window, &state);
    // Build the launchpad & Settings shortcuts snapshots after `sessions::wire`
    // so pane capability flags are guaranteed finalized first. Browser/WASM
    // stays strictly read-only defaults (`shortcuts-editable == false`).
    let default_keymap = cm_core::Keymap::default();
    window.set_shortcuts_editable(false);
    window.set_any_shortcut_modified(false);
    window.set_launchpad_shortcuts(ModelRc::from(Rc::new(VecModel::from(
        crate::shortcuts::home_shortcut_items_for_keymap(
            &default_keymap,
            window.get_pane_detach_available(),
            window.get_pane_broadcast_available(),
        ),
    ))));
    window.set_shortcut_items(ModelRc::from(Rc::new(VecModel::from(
        crate::shortcuts::settings_shortcut_items(
            &default_keymap,
            "",
            window.get_pane_detach_available(),
            window.get_pane_broadcast_available(),
            None,
        ),
    ))));
    palette::wire(window, &state);
    workspace::wire_refresh(window, &state);
    workspace::wire_workspace(window, &state);
    recovery::wire_recovery(window, &state);
    preferences::wire_preferences(window, &state);

    let bootstrap_id = config
        .application
        .submit(AppCommand::Bootstrap)
        .map_err(UiAttachError::BootstrapSubmit)?;
    state
        .borrow_mut()
        .pending
        .insert(bootstrap_id, PendingUiAction::Bootstrap);

    Ok(ApplicationUiController {
        _config: config,
        state,
        _ui: window.as_weak(),
        _toast_model: toast_model,
        preferences_observer: None,
        bootstrap_request: Some(bootstrap_id),
        bootstrap_completed: false,
        first_poll_started: false,
    })
}

pub(super) fn submit(
    ui: &AppWindow,
    state: &SharedUiState,
    command: AppCommand,
    action: PendingUiAction,
) -> Option<RequestId> {
    if state.borrow().pending.len() >= MAX_ACCEPTED {
        push_toast(ui, state, "Too many application requests are pending.");
        return None;
    }
    if matches!(command, AppCommand::Mutate { .. })
        && state.borrow().control != Some(ApplicationControl::ControlledByThisApplication)
    {
        push_toast(
            ui,
            state,
            "This workspace is read-only in the current browser.",
        );
        return None;
    }
    // `submit` is called through the attached state. The port handle is stored
    // in the state table's caller closure through the AppWindow attachment.
    let application = state.borrow().application.clone();
    match application.submit(command) {
        Ok(request_id) => {
            if let PendingUiAction::MoveOrderedItem {
                plan_generation,
                step_index,
            } = &action
            {
                let mut current = state.borrow_mut();
                if let Some(plan) = current.ordering_plan.as_mut()
                    && plan.generation == *plan_generation
                    && plan.next_index == *step_index
                {
                    plan.next_index = step_index.saturating_add(1);
                }
            }
            if let PendingUiAction::Mutation {
                editor: Some(ticket),
            } = &action
                && let Some(active) = state.borrow_mut().editor_mut(ticket.kind).as_mut()
                && active.instance == ticket.instance
            {
                active.pending = Some(request_id);
                set_editor_pending(ui, ticket.kind, true);
            }
            state.borrow_mut().pending.insert(request_id, action);
            Some(request_id)
        }
        Err(error) => {
            push_toast(ui, state, &format!("Request was not submitted: {error:?}"));
            None
        }
    }
}

pub(super) fn set_editor_pending(ui: &AppWindow, kind: state::EditorKind, pending: bool) {
    match kind {
        state::EditorKind::Profile => ui.set_profile_save_pending(pending),
        state::EditorKind::Group => ui.set_group_save_pending(pending),
        state::EditorKind::Credential => ui.set_cred_save_pending(pending),
        state::EditorKind::CredentialFolder => ui.set_cred_folder_save_pending(pending),
    }
}

pub(super) fn set_editor_error(ui: &AppWindow, kind: state::EditorKind, message: &str) {
    let message = SharedString::from(message);
    match kind {
        state::EditorKind::Profile => {
            if message.is_empty() {
                ui.set_profile_ssh_keepalive_error(SharedString::default());
                ui.set_profile_ssh_startup_command_error(SharedString::default());
            }
            ui.set_profile_save_error(message);
        }
        state::EditorKind::Group => ui.set_group_save_error(message),
        state::EditorKind::Credential => ui.set_cred_save_error(message),
        state::EditorKind::CredentialFolder => ui.set_cred_folder_save_error(message),
    }
}

pub(super) fn push_toast(ui: &AppWindow, state: &SharedUiState, message: &str) {
    push_toast_with_kind(ui, state, message, 3);
}

pub(super) fn push_warning_toast(ui: &AppWindow, state: &SharedUiState, message: &str) {
    push_toast_with_kind(ui, state, message, 2);
}

fn push_toast_with_kind(ui: &AppWindow, state: &SharedUiState, message: &str, kind: i32) {
    let (model, id) = {
        let mut state = state.borrow_mut();
        let id = state.toast_next_id;
        state.toast_next_id = state.toast_next_id.saturating_add(1);
        (state.toast_model.clone(), id)
    };
    model.push(ToastEntry {
        id,
        message: message.into(),
        kind,
    });
    ui.set_toasts(ModelRc::from(model));
}

fn wire_toast_dismissed(ui: &AppWindow, toast_model: &Rc<VecModel<ToastEntry>>) {
    let toast_model = toast_model.clone();
    ui.on_toast_dismissed(move |id| {
        let index = (0..toast_model.row_count()).find(|&index| {
            toast_model
                .row_data(index)
                .is_some_and(|toast| toast.id == id)
        });
        if let Some(index) = index {
            toast_model.remove(index);
        }
    });
}

impl ApplicationUiController {
    /// Stop presenting surfaces from the previous gateway connection while
    /// retaining the window, session identities, titles, and pane layout.
    pub fn suspend_for_reconnect(&mut self) {
        sessions::suspend_for_reconnect(&self._ui, &self.state);
        let mut state = self.state.borrow_mut();
        state
            .pending
            .retain(|_, action| !matches!(action, PendingUiAction::Bootstrap));
        self.bootstrap_request = None;
        self.bootstrap_completed = false;
        state.bootstrap_completed_request = None;
    }

    /// Request an authoritative roster after the replacement workspace
    /// snapshot has been admitted by the browser transport.
    pub fn request_bootstrap(&mut self) -> Result<(), SubmitError> {
        let request = self._config.application.submit(AppCommand::Bootstrap)?;
        {
            let mut state = self.state.borrow_mut();
            state.pending.insert(request, PendingUiAction::Bootstrap);
            state.bootstrap_completed_request = None;
        }
        self.bootstrap_request = Some(request);
        self.bootstrap_completed = false;
        Ok(())
    }

    /// Register one observer for authoritative common preference installs.
    /// Registration is closed when the first poll begins so bootstrap results
    /// cannot be applied before native projection is ready.
    pub fn observe_preferences(
        &mut self,
        observer: Rc<dyn Fn(&GatewayPreferences)>,
    ) -> Result<(), UiAttachError> {
        if self.first_poll_started {
            return Err(UiAttachError::PreferencesObserverRegistrationClosed);
        }
        self.preferences_observer = Some(observer);
        Ok(())
    }

    /// Apply at most 64 queued C1 events. The owning root calls this from its
    /// UI timer; the common controller does not create or retain a timer.
    pub fn poll(&mut self) {
        self.first_poll_started = true;
        events::drain_events_with_observer(
            self._config.application.as_ref(),
            &self.state,
            &self._ui,
            self.preferences_observer.as_deref(),
        );
        if let Some(request) = self.bootstrap_request {
            let state = self.state.borrow();
            if !state.pending.contains_key(&request) {
                self.bootstrap_request = None;
                if state.bootstrap_completed_request == Some(request) {
                    let bootstrap_sessions =
                        state.bootstrap.as_ref().map(|value| value.sessions.clone());
                    drop(state);
                    if let (Some(ui), Some(bootstrap)) = (self._ui.upgrade(), bootstrap_sessions) {
                        sessions::reconcile_bootstrap_roster(&ui, &self.state, &bootstrap);
                        self.bootstrap_completed = true;
                    }
                }
            }
        }
        if let Some(ui) = self._ui.upgrade() {
            events::consume_browser_import_refresh(&ui, &self.state);
            browser_clipboard::refresh(&ui, &self.state);
            import_export::refresh_support(&ui, &self.state);
        }
        if let Some(ui) = self._ui.upgrade() {
            sessions::expire_challenge(&ui, &self.state);
            sessions::expire_terminal_search(&ui, &self.state);
        }
    }

    /// Current revision, useful to diagnostics and focused controller tests.
    pub fn workspace_revision(&self) -> Option<cm_core::application::WorkspaceRevision> {
        self.state.borrow().revision
    }

    /// True only after this controller's current Bootstrap request completed
    /// successfully and the resulting roster was reconciled.
    pub fn bootstrap_completed(&self) -> bool {
        self.bootstrap_completed
    }

    pub fn pending_requests(&self) -> usize {
        self.state.borrow().pending.len()
    }
}

#[cfg(test)]
mod tests {
    use std::{cell::RefCell, rc::Rc};

    use cm_core::application::{
        AppCommand, AppEvent, AppNotification, Application, ApplicationMailbox, RequestId,
        ResultClass, SubmitError,
    };

    use super::*;

    #[derive(Default)]
    struct TestApplication(RefCell<ApplicationMailbox>);

    impl Application for TestApplication {
        fn submit(&self, command: AppCommand) -> Result<RequestId, SubmitError> {
            let result_class = if matches!(
                command,
                AppCommand::Bootstrap | AppCommand::ListWorkspace | AppCommand::QueryOutcome { .. }
            ) {
                ResultClass::Workspace
            } else {
                ResultClass::Standard
            };
            let mut mailbox = self.0.borrow_mut();
            let id = mailbox.accept(command)?;
            mailbox.reserve_result(id, result_class)?;
            Ok(id)
        }

        fn try_recv(&self) -> Option<AppEvent> {
            self.0.borrow_mut().try_recv()
        }
    }

    fn attach_for_test() -> (Rc<TestApplication>, AppWindow, ApplicationUiController) {
        i_slint_backend_testing::init_no_event_loop();
        let app = Rc::new(TestApplication::default());
        let window = AppWindow::new().expect("AppWindow::new");
        let controller = attach_application_ui(
            &window,
            CommonApplicationUiConfig {
                application: app.clone(),
                native_local_terminal_available: true,
                terminal_presentation_observer: Rc::new(state::NoopTerminalPresentationObserver),
                rdp_presentation_observer: Rc::new(NoopRdpPresentationObserver),
                rdp_geometry_observer: None,
                browser_clipboard: None,
                browser_import_export: None,
                stream_staging_budget: StreamStagingBudget::with_limit(1024 * 1024),
                build_identity: BuildIdentity::default(),
            },
        )
        .expect("application bootstrap is accepted");
        (app, window, controller)
    }

    #[test]
    fn browser_application_ui_keeps_layouts_available_false() {
        let (_app, window, _controller) = attach_for_test();
        assert!(
            !window.get_layouts_available(),
            "browser WASM / application_ui must keep layouts-available false"
        );
    }

    #[test]
    fn poll_is_explicit_bounded_and_closes_observer_registration() {
        let (app, _window, mut controller) = attach_for_test();
        let observed = Rc::new(RefCell::new(Vec::new()));
        let observed_values = observed.clone();
        controller
            .observe_preferences(Rc::new(move |value| {
                observed_values.borrow_mut().push(value.clone());
            }))
            .unwrap();

        for _ in 0..65 {
            app.0
                .borrow_mut()
                .enqueue_notification(AppNotification::ApplicationFailure {
                    reason: cm_core::application::ApplicationFailureKind::ServiceStopping,
                })
                .unwrap();
        }
        // The attached controller has no private timer that consumes queued
        // events behind the root's back.
        assert_eq!(controller.state.borrow().toast_next_id, 1);
        assert_eq!(controller.pending_requests(), 1); // Bootstrap remains pending.
        assert!(observed.borrow().is_empty());

        controller.poll();
        assert_eq!(controller.state.borrow().toast_next_id, 65);
        assert_eq!(controller.pending_requests(), 1);
        assert_eq!(
            controller.observe_preferences(Rc::new(|_| {})),
            Err(UiAttachError::PreferencesObserverRegistrationClosed)
        );

        controller.poll();
        assert_eq!(controller.state.borrow().toast_next_id, 66);
    }

    #[test]
    fn shared_panel_navigation_and_sidebar_controls_are_wired() {
        let (_app, window, _controller) = attach_for_test();
        assert_eq!(window.get_active_panel(), 0);
        assert!(!window.get_settings_page_open());

        window.invoke_select_panel(1);
        assert_eq!(window.get_active_panel(), 1);
        assert!(!window.get_settings_page_open());

        // Legacy panel index 2 opens the full-page Settings overlay without
        // mutating the side panel's active Connections/Credentials index.
        window.invoke_select_panel(2);
        assert_eq!(window.get_active_panel(), 1);
        assert!(window.get_settings_page_open());

        // Search filter is wired in browser mode and gates native-only rows.
        window.invoke_settings_search_edited("padding".into());
        assert!(window.get_settings_filter().row_density);
        assert!(window.get_settings_filter().any_match);
        window.invoke_settings_search_edited("host key".into());
        assert!(!window.get_settings_filter().any_match);
        window.invoke_settings_search_edited("detach".into());
        assert!(!window.get_settings_filter().any_match);
        window.invoke_settings_search_edited("broadcast".into());
        assert!(!window.get_settings_filter().any_match);

        window.invoke_toggle_settings_page();
        assert!(!window.get_settings_page_open());

        window.invoke_select_panel(3);
        assert_eq!(window.get_active_panel(), 1);

        assert!(!window.get_sidebar_collapsed());
        window.invoke_toggle_sidebar();
        assert!(window.get_sidebar_collapsed());
    }

    #[test]
    fn browser_launchpad_shortcuts_exclude_native_only_entries() {
        let (_app, window, _controller) = attach_for_test();
        assert!(!window.get_pane_detach_available());
        assert!(!window.get_pane_broadcast_available());

        let shortcuts = window.get_launchpad_shortcuts();
        let expected = crate::shortcuts::home_shortcut_items_for_capabilities(false, false);
        assert_eq!(shortcuts.row_count(), expected.len());
        assert_eq!(shortcuts.row_count(), 10);

        let labels: Vec<String> = (0..shortcuts.row_count())
            .map(|i| {
                shortcuts
                    .row_data(i)
                    .expect("shortcut row")
                    .label
                    .to_string()
            })
            .collect();
        assert!(!labels.iter().any(|l| l == "Detach pane"));
        assert!(!labels.iter().any(|l| l == "Broadcast input"));
    }

    #[test]
    fn browser_shortcuts_are_read_only_and_dispatch_default_keymap() {
        let (_app, window, _controller) = attach_for_test();
        assert!(
            !window.get_shortcuts_editable(),
            "browser/WASM composition must keep shortcuts-editable == false"
        );
        assert!(!window.get_any_shortcut_modified());
        assert_eq!(
            window.get_shortcut_items().row_count(),
            cm_core::ShortcutId::COUNT
        );
        // Detach/Broadcast remain hidden in capability-gated browser mode.
        assert!(!window.get_pane_detach_available());
        assert!(!window.get_pane_broadcast_available());
        let cs = crate::input::MOD_CTRL | crate::input::MOD_SHIFT;
        assert!(!window.invoke_global_shortcut_pressed("d".into(), 0, cs));
        assert!(!window.invoke_global_shortcut_pressed("b".into(), 0, cs));

        // Default Ctrl+, toggles Settings via dynamic Keymap::default() and arms release latch.
        assert!(!window.get_settings_page_open());
        assert!(window.invoke_global_shortcut_pressed(",".into(), 0, crate::input::MOD_CTRL));
        assert!(window.get_settings_page_open());
        assert!(window.invoke_global_shortcut_released(",".into(), 0, crate::input::MOD_CTRL));
        assert!(window.invoke_global_shortcut_released("".into(), 29, 0));
        // Subsequent release passes through.
        assert!(!window.invoke_global_shortcut_released(",".into(), 0, 0));

        // Default Ctrl+K opens CommandPalette with non-editable shortcut rows (`shortcut_id == -1`).
        assert!(window.invoke_global_shortcut_pressed("k".into(), 0, crate::input::MOD_CTRL));
        assert!(window.get_palette_open());
        let pal_actions = window.get_palette_actions();
        assert!(pal_actions.row_count() > 0);
        for i in 0..pal_actions.row_count() {
            let act = pal_actions.row_data(i).unwrap();
            assert_eq!(
                act.shortcut_id, -1,
                "browser palette actions must never expose inline shortcut recording"
            );
        }
    }

    #[test]
    fn toast_dismiss_callback_removes_only_the_matching_entry() {
        let (_app, window, controller) = attach_for_test();
        push_toast(&window, &controller.state, "first");
        push_toast(&window, &controller.state, "second");

        let model = controller.state.borrow().toast_model.clone();
        let first_id = model.row_data(0).expect("first toast").id;
        let second_id = model.row_data(1).expect("second toast").id;
        window.invoke_toast_dismissed(first_id);

        assert_eq!(model.row_count(), 1);
        assert_eq!(model.row_data(0).expect("remaining toast").id, second_id);
    }
}
