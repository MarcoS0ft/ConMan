//! User-initiated close confirmation.
//!
//! This module is deliberately a coordinator, not a second close engine.
//! [`tabs::close_tab`], [`panes::do_close_pane`], and
//! [`sessions::disconnect_tab`] remain unconditional executors. Only UI
//! requests enter here; detach and session-driven termination keep using the
//! executors directly.

use cm_core::{SettingKey, SettingsService};
use cm_session::SessionStatus;
use slint::{CloseRequestResponse, ComponentHandle, Model};

use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CloseAction {
    CloseHome,
    CloseTab,
    CloseTabs,
    DisconnectTab,
    ClosePane,
    UpdateRestart,
    Quit,
}

const MODAL_KEY_ESCAPE: i32 = 1;
const MODAL_KEY_TAB_FORWARD: i32 = 2;
const MODAL_KEY_TAB_BACKWARD: i32 = 3;
const MODAL_KEY_ACTIVATE: i32 = 4;
const MODAL_CONTROL_COUNT: i32 = 3;

/// A stable close target retained while the confirmation dialog is open.
///
/// Tab indices and pane ids can shift while an asynchronous session finishes,
/// so the pending intent retains the process-local tab number and endpoint id
/// instead. They are resolved back to the current index only on Confirm.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct CloseIntent {
    action: CloseAction,
    tab_num: Option<u32>,
    tab_nums: Vec<u32>,
    endpoint_id: Option<cm_core::SessionEndpointId>,
}

impl CloseIntent {
    fn quit() -> Self {
        Self {
            action: CloseAction::Quit,
            tab_num: None,
            tab_nums: Vec::new(),
            endpoint_id: None,
        }
    }
}

fn is_active(status: SessionStatus) -> bool {
    matches!(status, SessionStatus::Connecting | SessionStatus::Connected)
}

fn tab_active_count(tab: &Tab) -> usize {
    if tab.is_empty {
        return 0;
    }
    tab.panes_iter()
        .filter(|pane| is_active(pane.session.status()))
        .count()
}

fn total_active_count(state: &State) -> usize {
    state.tabs.iter().map(tab_active_count).sum::<usize>()
        + state
            .detached
            .iter()
            .filter(|entry| is_active(entry.session.status()))
            .count()
}

fn pane_active(tab: &Tab, endpoint_id: cm_core::SessionEndpointId) -> bool {
    tab.panes_iter()
        .find(|pane| pane.endpoint_id == endpoint_id)
        .is_some_and(|pane| is_active(pane.session.status()))
}

fn plural_connections(count: usize) -> &'static str {
    if count == 1 {
        "connection"
    } else {
        "connections"
    }
}

fn plural_shells(count: usize) -> &'static str {
    if count == 1 { "shell" } else { "shells" }
}

fn tab_all_local(tab: &Tab) -> bool {
    tab.panes_iter().all(|pane| !pane.is_remote)
}

fn show_confirmation(
    state: &Rc<RefCell<State>>,
    ui: &AppWindow,
    intent: CloseIntent,
    title: &str,
    message: String,
    action_label: &str,
    allow_dont_ask: bool,
) {
    let mut st = state.borrow_mut();
    // A modal close decision is atomic. Do not silently replace its stable
    // target if a second close affordance is activated underneath the scrim.
    if st.pending_close.is_some() {
        return;
    }
    st.pending_close = Some(intent);
    drop(st);

    ui.set_close_confirm_title(title.into());
    ui.set_close_confirm_message(message.into());
    ui.set_close_confirm_action_label(action_label.into());
    ui.set_close_confirm_dont_ask(false);
    ui.set_close_confirm_allow_dont_ask(allow_dont_ask);
    // A modifier may already be down in an RDP destination when the user
    // opens this modal with the mouse. Balance it before the modal starts
    // owning keyboard input; subsequent modal-time presses are swallowed by
    // the paired guards below.
    ui.invoke_rdp_release_keys();
    ui.invoke_dismiss_tab_list();
    ui.invoke_dismiss_session_actions();
    // Cancel is the safe initial action. Reset through a sentinel so opening
    // consecutive dialogs still runs the Slint focus transfer.
    ui.set_close_confirm_focus_index(-1);
    ui.set_close_confirm_open(true);
    ui.set_close_confirm_focus_index(1);
}

fn refresh_key_guard(state: &State, ui: &AppWindow) {
    ui.set_close_confirm_key_guard_active(
        !state.close_modal_global_keys.is_empty() || !state.close_modal_rdp_keys.is_empty(),
    );
}

/// Terminal callbacks have only a key-down phase. The global Slint capture
/// handles real physical down/up pairing; this function protects direct
/// callback/automation entry points and keeps Escape behavior identical.
pub(super) fn guard_terminal_key(
    _state: &Rc<RefCell<State>>,
    ui: &AppWindow,
    special: i32,
) -> bool {
    if !ui.get_close_confirm_open() {
        return false;
    }
    if special == 4 {
        ui.invoke_close_confirm_cancel();
    }
    true
}

pub(super) fn guard_rdp_key_down(
    state: &Rc<RefCell<State>>,
    ui: &AppWindow,
    text: &str,
    special: i32,
) -> bool {
    if !ui.get_close_confirm_open() {
        return false;
    }
    {
        let mut st = state.borrow_mut();
        st.close_modal_rdp_keys.insert((text.to_owned(), special));
        refresh_key_guard(&st, ui);
    }
    if special == 4 {
        ui.invoke_close_confirm_cancel();
    }
    true
}

pub(super) fn guard_rdp_key_up(
    state: &Rc<RefCell<State>>,
    ui: &AppWindow,
    text: &str,
    special: i32,
) -> bool {
    let mut st = state.borrow_mut();
    let paired_modal_press = st.close_modal_rdp_keys.remove(&(text.to_owned(), special));
    let modal_open = ui.get_close_confirm_open();
    refresh_key_guard(&st, ui);
    paired_modal_press || modal_open
}

pub(super) fn request_tab_close(
    state: &Rc<RefCell<State>>,
    tab_model: &Rc<VecModel<TabItem>>,
    ui: &AppWindow,
    idx: usize,
) {
    let target = {
        let st = state.borrow();
        let Some(tab) = st.tabs.get(idx) else { return };
        (
            tab.num,
            tab.is_empty,
            tab_active_count(tab),
            st.confirm_close_active_tab,
            tab_all_local(tab),
        )
    };
    if target.1 {
        show_confirmation(
            state,
            ui,
            CloseIntent {
                action: CloseAction::CloseHome,
                tab_num: Some(target.0),
                tab_nums: Vec::new(),
                endpoint_id: None,
            },
            "Close Home tab?",
            "Close the Home tab? It will return automatically when no other tabs remain."
                .to_owned(),
            "Close Home",
            false,
        );
        return;
    }
    if target.2 == 0 || !target.3 {
        tabs::close_tab(state, tab_model, ui, idx);
        return;
    }
    let label = tab_model
        .row_data(idx)
        .map(|item| item.title.to_string())
        .unwrap_or_else(|| "this tab".to_owned());
    let message = if target.4 {
        format!(
            "\"{label}\" has {} running {}. Closing the tab will terminate {}.",
            target.2,
            plural_shells(target.2),
            if target.2 == 1 { "it" } else { "them" }
        )
    } else {
        format!(
            "\"{label}\" has {} active {}. Closing the tab will disconnect {}.",
            target.2,
            plural_connections(target.2),
            if target.2 == 1 { "it" } else { "them" }
        )
    };
    show_confirmation(
        state,
        ui,
        CloseIntent {
            action: CloseAction::CloseTab,
            tab_num: Some(target.0),
            tab_nums: Vec::new(),
            endpoint_id: None,
        },
        "Close active connection?",
        message,
        "Close tab",
        true,
    );
}

pub(super) fn request_close_other_tabs(
    state: &Rc<RefCell<State>>,
    tab_model: &Rc<VecModel<TabItem>>,
    ui: &AppWindow,
    anchor_idx: usize,
) {
    let target_nums: Vec<u32> = {
        let st = state.borrow();
        if anchor_idx >= st.tabs.len() {
            return;
        }
        st.tabs
            .iter()
            .enumerate()
            .filter(|(idx, tab)| *idx != anchor_idx && !tab.is_empty)
            .map(|(_, tab)| tab.num)
            .collect()
    };
    request_close_tabs(state, tab_model, ui, target_nums);
}

pub(super) fn request_close_tabs_to_right(
    state: &Rc<RefCell<State>>,
    tab_model: &Rc<VecModel<TabItem>>,
    ui: &AppWindow,
    anchor_idx: usize,
) {
    let target_nums: Vec<u32> = {
        let st = state.borrow();
        if anchor_idx >= st.tabs.len() {
            return;
        }
        st.tabs
            .iter()
            .enumerate()
            .filter(|(idx, tab)| *idx > anchor_idx && !tab.is_empty)
            .map(|(_, tab)| tab.num)
            .collect()
    };
    request_close_tabs(state, tab_model, ui, target_nums);
}

fn request_close_tabs(
    state: &Rc<RefCell<State>>,
    tab_model: &Rc<VecModel<TabItem>>,
    ui: &AppWindow,
    target_nums: Vec<u32>,
) {
    if target_nums.is_empty() {
        return;
    }
    let (tab_count, active_count, confirm) = {
        let st = state.borrow();
        let mut count = 0usize;
        let mut active = 0usize;
        for tab in &st.tabs {
            if !tab.is_empty && target_nums.contains(&tab.num) {
                count += 1;
                active += tab_active_count(tab);
            }
        }
        (count, active, st.confirm_close_active_tab)
    };
    if tab_count == 0 {
        return;
    }
    if active_count == 0 || !confirm {
        tabs::close_tabs_by_num(state, tab_model, ui, &target_nums);
        return;
    }
    let title = if tab_count == 1 {
        "Close 1 tab?".to_owned()
    } else {
        format!("Close {tab_count} tabs?")
    };
    let message = format!(
        "{active_count} active {} will be disconnected.",
        plural_connections(active_count)
    );
    let action_label = if tab_count == 1 {
        "Close tab"
    } else {
        "Close tabs"
    };
    show_confirmation(
        state,
        ui,
        CloseIntent {
            action: CloseAction::CloseTabs,
            tab_num: None,
            tab_nums: target_nums,
            endpoint_id: None,
        },
        &title,
        message,
        action_label,
        true,
    );
}

pub(super) fn request_tab_disconnect(
    state: &Rc<RefCell<State>>,
    tab_model: &Rc<VecModel<TabItem>>,
    ui: &AppWindow,
    idx: usize,
) {
    let target = {
        let st = state.borrow();
        let Some(tab) = st.tabs.get(idx) else { return };
        (
            tab.num,
            tab.is_empty,
            tab_active_count(tab),
            st.confirm_close_active_tab,
        )
    };
    if target.1 {
        return;
    }
    if target.2 == 0 || !target.3 {
        sessions::disconnect_tab(state, tab_model, ui, idx);
        return;
    }
    let label = tab_model
        .row_data(idx)
        .map(|item| item.title.to_string())
        .unwrap_or_else(|| "this tab".to_owned());
    show_confirmation(
        state,
        ui,
        CloseIntent {
            action: CloseAction::DisconnectTab,
            tab_num: Some(target.0),
            tab_nums: Vec::new(),
            endpoint_id: None,
        },
        "Disconnect active connection?",
        format!(
            "\"{label}\" has {} active {}. Disconnect {} now?",
            target.2,
            plural_connections(target.2),
            if target.2 == 1 { "it" } else { "them" }
        ),
        "Disconnect",
        true,
    );
}

pub(super) fn request_pane_close(
    state: &Rc<RefCell<State>>,
    tab_model: &Rc<VecModel<TabItem>>,
    ui: &AppWindow,
    pane_id: usize,
) {
    let active_tab = state.borrow().active;
    if state
        .borrow()
        .tabs
        .get(active_tab)
        .is_some_and(|tab| tab.pane_group.count() <= 1)
    {
        // Ctrl+Shift+W and the palette's Close pane action remain useful in
        // an unsplit tab: its only pane is the tab's session, so closing it is
        // exactly the tab-close intent (and uses the tab confirmation copy).
        request_tab_close(state, tab_model, ui, active_tab);
        return;
    }
    let target = {
        let st = state.borrow();
        let Some(tab) = st.tabs.get(st.active) else {
            return;
        };
        let pane_info = tab.pane(pane_id).map(|pane| {
            let title = if !pane.title.is_empty() {
                pane.title.clone()
            } else {
                pane.identity.clone()
            };
            (pane.endpoint_id, pane.is_remote, title)
        });
        let Some((endpoint_id, is_remote, pane_title)) = pane_info else {
            return;
        };
        (
            tab.num,
            endpoint_id,
            pane_active(tab, endpoint_id),
            st.confirm_close_active_tab,
            is_remote,
            pane_title,
        )
    };
    if !target.2 || !target.3 {
        panes::do_close_pane(state, tab_model, ui, pane_id, false);
        return;
    }
    let message = if target.4 {
        format!("\"{}\" will be disconnected.", target.5)
    } else {
        format!("The shell in \"{}\" will be terminated.", target.5)
    };
    show_confirmation(
        state,
        ui,
        CloseIntent {
            action: CloseAction::ClosePane,
            tab_num: Some(target.0),
            tab_nums: Vec::new(),
            endpoint_id: Some(target.1),
        },
        "Close this pane?",
        message,
        "Close pane",
        true,
    );
}

/// Request the only destructive update action.  A staged update remains
/// untouched if the user cancels the modal; after confirmation all primary,
/// split, and detached sessions receive their ordinary shutdown request and
/// the backend handoff waits for a bounded graceful-drain window.
pub(super) fn request_update_restart(state: &Rc<RefCell<State>>, ui: &AppWindow) {
    let (ready, active) = {
        let st = state.borrow();
        (
            st.update_snapshot.as_ref().is_some_and(|snapshot| {
                matches!(
                    snapshot.state,
                    cm_update::UpdateState::Ready {
                        action: cm_update::CompletionAction::RestartToApply,
                        ..
                    }
                )
            }),
            total_active_count(&st),
        )
    };
    if !ready {
        return;
    }
    if active > 0 {
        show_confirmation(
            state,
            ui,
            CloseIntent {
                action: CloseAction::UpdateRestart,
                tab_num: None,
                tab_nums: Vec::new(),
                endpoint_id: None,
            },
            "Restart to complete update?",
            format!(
                "Connection Manager has {active} active {}. Restarting will disconnect {} before applying the update.",
                plural_connections(active),
                if active == 1 { "it" } else { "them" }
            ),
            "Restart and update",
            false,
        );
    } else {
        begin_update_shutdown(state, ui);
    }
}

fn begin_update_shutdown(state: &Rc<RefCell<State>>, ui: &AppWindow) {
    let mut st = state.borrow_mut();
    if st.update_restart_deadline.is_some() {
        return;
    }
    for tab in &st.tabs {
        for pane in tab.panes_iter() {
            pane.session.shutdown();
        }
    }
    for entry in &st.detached {
        entry.session.shutdown();
    }
    st.update_restart_deadline =
        Some(std::time::Instant::now() + std::time::Duration::from_secs(5));
    st.wake_redraw();
    ui.set_update_status("Closing active sessions before restart".into());
}

/// Called from the normal redraw tick while the update restart close action
/// is draining sessions. This function never exits the process itself; the
/// platform backend owns the eventual handoff/relaunch.
pub(super) fn tick_update_completion(st: &mut State, ui: &AppWindow) {
    let Some(deadline) = st.update_restart_deadline else {
        return;
    };
    if total_active_count(st) != 0 && std::time::Instant::now() < deadline {
        return;
    }
    st.update_restart_deadline = None;
    let Some(handle) = st.update.as_ref() else {
        return;
    };
    if let Err(error) = handle.try_submit(cm_update::UpdateCommand::BeginCompletion) {
        tracing::warn!(%error, "could not begin update completion after session drain");
        ui.set_update_status("Could not restart to complete update".into());
    } else {
        st.arm_update_poll(super::UPDATE_COMPLETION_POLL_WINDOW);
        st.wake_redraw();
    }
}

fn request_quit(state: &Rc<RefCell<State>>, ui: &AppWindow) -> CloseRequestResponse {
    let (active, confirm, confirmed) = {
        let st = state.borrow();
        (
            total_active_count(&st),
            st.confirm_quit_active_connections,
            st.quit_confirmed,
        )
    };
    if confirmed || active == 0 || !confirm {
        return CloseRequestResponse::HideWindow;
    }
    show_confirmation(
        state,
        ui,
        CloseIntent::quit(),
        "Quit with active connections?",
        format!(
            "Connection Manager has {active} active {}. Quitting will disconnect {}.",
            plural_connections(active),
            if active == 1 { "it" } else { "them" }
        ),
        "Quit",
        true,
    );
    CloseRequestResponse::KeepWindowShown
}

pub(super) fn wire_close_confirmation(ctx: &Ctx) {
    ctx.ui.on_close_confirm_key_down({
        let state = ctx.state.clone();
        let weak = ctx.ui.as_weak();
        move |text, command| {
            let Some(ui) = weak.upgrade() else { return };
            let modal_open = ui.get_close_confirm_open();
            {
                let mut st = state.borrow_mut();
                st.close_modal_global_keys.insert(text.to_string());
                refresh_key_guard(&st, &ui);
            }
            if !modal_open {
                return;
            }
            match command {
                MODAL_KEY_ESCAPE => ui.invoke_close_confirm_cancel(),
                MODAL_KEY_TAB_FORWARD | MODAL_KEY_TAB_BACKWARD => {
                    let current = ui.get_close_confirm_focus_index();
                    let next = if ui.get_close_confirm_allow_dont_ask() {
                        let delta = if command == MODAL_KEY_TAB_FORWARD {
                            1
                        } else {
                            -1
                        };
                        (current + delta).rem_euclid(MODAL_CONTROL_COUNT)
                    } else if current == 1 {
                        2
                    } else {
                        1
                    };
                    ui.set_close_confirm_focus_index(next);
                }
                MODAL_KEY_ACTIVATE => match ui.get_close_confirm_focus_index() {
                    0 if ui.get_close_confirm_allow_dont_ask() => {
                        ui.set_close_confirm_dont_ask(!ui.get_close_confirm_dont_ask());
                    }
                    1 => ui.invoke_close_confirm_cancel(),
                    2 => ui.invoke_close_confirm_accept(),
                    _ => {}
                },
                _ => {}
            }
        }
    });

    ctx.ui.on_close_confirm_key_up({
        let state = ctx.state.clone();
        let weak = ctx.ui.as_weak();
        move |text| {
            let Some(ui) = weak.upgrade() else { return };
            let mut st = state.borrow_mut();
            st.close_modal_global_keys.remove(text.as_str());
            refresh_key_guard(&st, &ui);
        }
    });

    ctx.ui.on_close_confirm_cancel({
        let state = ctx.state.clone();
        let weak = ctx.ui.as_weak();
        move || {
            state.borrow_mut().pending_close = None;
            if let Some(ui) = weak.upgrade() {
                ui.set_close_confirm_dont_ask(false);
                ui.set_close_confirm_open(false);
            }
        }
    });

    ctx.ui.on_close_confirm_accept({
        let state = ctx.state.clone();
        let config_store = ctx.config_store.clone();
        let tab_model = ctx.tab_model.clone();
        let weak = ctx.ui.as_weak();
        move || {
            let Some(ui) = weak.upgrade() else { return };
            let intent = state.borrow_mut().pending_close.take();
            ui.set_close_confirm_open(false);
            let Some(intent) = intent else { return };

            // Construct only the narrow handles the synchronous continuation
            // needs; callback registration has already completed.
            let preference = (ui.get_close_confirm_allow_dont_ask()
                && ui.get_close_confirm_dont_ask())
            .then_some(match intent.action {
                CloseAction::Quit => Some((SettingKey::ConfirmQuitActiveConnections, true)),
                CloseAction::CloseTab
                | CloseAction::CloseTabs
                | CloseAction::DisconnectTab
                | CloseAction::ClosePane => Some((SettingKey::ConfirmCloseActiveTab, false)),
                CloseAction::CloseHome => None,
                CloseAction::UpdateRestart => None,
            })
            .flatten();
            if let Some((key, is_quit)) = preference {
                {
                    let mut st = state.borrow_mut();
                    if is_quit {
                        st.confirm_quit_active_connections = false;
                    } else {
                        st.confirm_close_active_tab = false;
                    }
                }
                if is_quit {
                    ui.set_settings_confirm_quit_active_connections(false);
                } else {
                    ui.set_settings_confirm_close_active_tab(false);
                }
                if let Err(error) =
                    SettingsService::new(config_store.as_ref()).set_bool(key, false)
                {
                    tracing::warn!(%error, key = key.as_str(), "failed to persist close-confirmation preference");
                }
            }

            match intent.action {
                CloseAction::CloseHome | CloseAction::CloseTab | CloseAction::DisconnectTab => {
                    let Some(tab_num) = intent.tab_num else { return };
                    let idx = state
                        .borrow()
                        .tabs
                        .iter()
                        .position(|tab| tab.num == tab_num);
                    let Some(idx) = idx else { return };
                    if matches!(intent.action, CloseAction::CloseHome | CloseAction::CloseTab) {
                        tabs::close_tab(&state, &tab_model, &ui, idx);
                    } else {
                        tabs::select_tab(&state, &ui, idx as i32);
                        sessions::disconnect_tab(&state, &tab_model, &ui, idx);
                    }
                }
                CloseAction::CloseTabs => {
                    tabs::close_tabs_by_num(&state, &tab_model, &ui, &intent.tab_nums);
                }
                CloseAction::ClosePane => {
                    let (Some(tab_num), Some(endpoint_id)) =
                        (intent.tab_num, intent.endpoint_id)
                    else {
                        return;
                    };
                    let target = {
                        let st = state.borrow();
                        let Some(tab_idx) = st.tabs.iter().position(|tab| tab.num == tab_num) else {
                            return;
                        };
                        let tab = &st.tabs[tab_idx];
                        let pane_id = tab
                            .panes_iter()
                            .position(|pane| pane.endpoint_id == endpoint_id);
                        pane_id.map(|pane_id| (tab_idx, pane_id))
                    };
                    let Some((tab_idx, pane_id)) = target else { return };
                    tabs::select_tab(&state, &ui, tab_idx as i32);
                    panes::do_close_pane(&state, &tab_model, &ui, pane_id, false);
                }
                CloseAction::UpdateRestart => begin_update_shutdown(&state, &ui),
                CloseAction::Quit => {
                    state.borrow_mut().quit_confirmed = true;
                    if let Err(error) = ui.window().hide() {
                        tracing::warn!(%error, "failed to close application window");
                    }
                }
            }
        }
    });

    ctx.ui.window().on_close_requested({
        let state = ctx.state.clone();
        let weak = ctx.ui.as_weak();
        move || {
            let Some(ui) = weak.upgrade() else {
                return CloseRequestResponse::HideWindow;
            };
            request_quit(&state, &ui)
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_connecting_and_connected_are_active() {
        assert!(is_active(SessionStatus::Connecting));
        assert!(is_active(SessionStatus::Connected));
        assert!(!is_active(SessionStatus::Disconnected));
        assert!(!is_active(SessionStatus::Exited(cm_core::ExitStatus {
            code: 0,
            success: true,
        })));
        assert!(!is_active(SessionStatus::Failed("network".to_owned())));
    }

    #[test]
    fn intent_targets_are_stable_identities() {
        let intent = CloseIntent {
            action: CloseAction::ClosePane,
            tab_num: Some(42),
            tab_nums: Vec::new(),
            endpoint_id: Some(cm_core::SessionEndpointId(7)),
        };
        assert_eq!(intent.tab_num, Some(42));
        assert_eq!(intent.endpoint_id, Some(cm_core::SessionEndpointId(7)));
    }

    struct StubConfigStore;
    impl cm_core::AppConfigStore for StubConfigStore {
        fn get_value(&self, _key: &str) -> Result<Option<String>, cm_core::AppConfigError> {
            Ok(None)
        }
        fn set_value(&self, _key: &str, _value: &str) -> Result<(), cm_core::AppConfigError> {
            Ok(())
        }
        fn set_values(&self, _values: &[(&str, &str)]) -> Result<(), cm_core::AppConfigError> {
            Ok(())
        }
        fn document_text(&self) -> Result<String, cm_core::AppConfigError> {
            Ok(String::new())
        }
        fn replace_document(&self, _document: &str) -> Result<(), cm_core::AppConfigError> {
            Ok(())
        }
    }

    struct StubSecrets;
    impl cm_core::CredentialStore for StubSecrets {
        fn store(
            &self,
            _id: &cm_core::CredentialRef,
            _secret: &cm_core::Secret,
        ) -> Result<(), cm_core::CredentialError> {
            Ok(())
        }
        fn get(
            &self,
            _id: &cm_core::CredentialRef,
        ) -> Result<Option<cm_core::Secret>, cm_core::CredentialError> {
            Ok(None)
        }
        fn delete(&self, _id: &cm_core::CredentialRef) -> Result<(), cm_core::CredentialError> {
            Ok(())
        }
    }

    struct StubProvider;
    impl cm_core::SessionProvider for StubProvider {
        fn spawn_local(
            &self,
            _settings: &cm_core::LocalSettings,
            _size: TerminalSize,
            _options: cm_core::TerminalOptions,
        ) -> Result<Box<dyn Session>, cm_core::SessionSetupError> {
            Err(cm_core::SessionSetupError::new("unused"))
        }
        fn connect_ssh(
            &self,
            _settings: &cm_core::SshSettings,
            _target: cm_core::SessionNetworkTarget,
            _auth: cm_core::ssh::SshAuthInput,
            _verifier: Arc<dyn cm_core::ssh::HostKeyVerifier>,
            _size: TerminalSize,
            _options: cm_core::TerminalOptions,
        ) -> Result<Box<dyn Session>, cm_core::SessionSetupError> {
            Err(cm_core::SessionSetupError::new("unused"))
        }
        fn connect_rdp(
            &self,
            _settings: &cm_core::RdpSettings,
            _target: cm_core::SessionNetworkTarget,
            _auth: cm_core::rdp::RdpAuthInput,
            _verifier: Arc<dyn cm_core::rdp::CertVerifier>,
            _endpoint_id: cm_core::SessionEndpointId,
        ) -> Result<Box<dyn Session>, cm_core::SessionSetupError> {
            Err(cm_core::SessionSetupError::new("unused"))
        }
        fn connect_telnet(
            &self,
            _settings: &cm_core::TelnetSettings,
            _target: cm_core::SessionNetworkTarget,
            _size: TerminalSize,
            _options: cm_core::TerminalOptions,
        ) -> Result<Box<dyn Session>, cm_core::SessionSetupError> {
            Err(cm_core::SessionSetupError::new("unused"))
        }
    }

    struct StubUpdateBackend;
    impl cm_update::UpdateBackend for StubUpdateBackend {
        fn capabilities(&self) -> cm_update::BackendCapabilities {
            cm_update::BackendCapabilities {
                can_download: true,
                can_install: true,
                completion: cm_update::CompletionAction::RestartToApply,
            }
        }
        fn submit(
            &mut self,
            _command: cm_update::BackendCommand,
        ) -> Result<(), cm_update::UpdateError> {
            Ok(())
        }
        fn drain_events(&mut self) -> Vec<cm_update::BackendEvent> {
            Vec::new()
        }
        fn shutdown(&mut self, _deadline: std::time::Instant) {}
    }

    #[test]
    fn tick_update_completion_arms_update_poll_window_and_wakes_redraw() {
        i_slint_backend_testing::init_no_event_loop();
        let controller = cm_update::UpdateController::new(
            StubUpdateBackend,
            cm_update::CurrentBuild {
                version: "0.1.0".parse().expect("semver"),
                commit: Some([1; 20]),
                revision: Some(1),
                dirty: false,
                platform: cm_update::Platform::Linux,
                architecture: cm_update::Architecture::X86_64,
                install: cm_update::InstallContext::Package,
            },
            "0.1.0".parse().expect("semver"),
            cm_update::UpdatePreferences {
                auto_check: false,
                auto_download: false,
                channel: Some(cm_core::UpdateChannel::Stable),
            },
        );
        let ready_snapshot = controller.snapshot();
        let (handle, _worker) = cm_update::UpdateWorker::spawn(controller);
        let db = Arc::new(cm_storage::SqliteRepository::open_in_memory().expect("in-memory db"));
        let (ui, ctx, redraw) = super::super::build_for_test(crate::AppConfig {
            repo: db.clone(),
            import_repo: db.clone(),
            config_store: Arc::new(StubConfigStore),
            preloaded_settings: None,
            config_path: std::path::PathBuf::from("test-conman.ini"),
            app_state: db,
            build_identity: crate::BuildIdentity::default(),
            secrets: Arc::new(StubSecrets),
            session_provider: Arc::new(StubProvider),
            secure_clipboard_root: None,
            activation_rx: None,
            first_launch: false,
            agent_mode: None,
            update: Some(handle),
        });

        let mut st = ctx.state.borrow_mut();
        st.update_auto_started = true;
        st.update_snapshot = Some(ready_snapshot);
        st.update_poll_until = None;
        // Baseline: with no live sessions and no restart deadline, Home is hibernatable.
        assert_eq!(st.redraw_idle_eligibility(), (false, true));

        // Arm the drain deadline and let `tick_update_completion` submit `BeginCompletion`.
        st.update_restart_deadline =
            Some(std::time::Instant::now() + std::time::Duration::from_secs(5));
        tick_update_completion(&mut st, &ui);

        assert!(
            st.update_restart_deadline.is_none(),
            "drain deadline must clear once all sessions have drained"
        );
        assert!(
            st.update_poll_until.is_some(),
            "BeginCompletion submission must arm update_poll_until"
        );
        assert_eq!(
            st.redraw_idle_eligibility(),
            (false, false),
            "update_in_flight must stay armed after BeginCompletion submission"
        );
        assert!(
            redraw.running(),
            "BeginCompletion submission must wake RedrawScheduler"
        );
    }
}
