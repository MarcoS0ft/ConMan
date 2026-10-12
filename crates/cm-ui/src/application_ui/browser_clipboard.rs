use std::rc::Rc;

use cm_core::application::{ApplicationControl, Capability};
use slint::{ComponentHandle, SharedString};

use super::{
    BrowserClipboardGesturePort, BrowserClipboardSessionKey, BrowserClipboardStatus,
    BrowserClipboardUiObserver, BrowserClipboardUiState, SharedUiState,
};

struct UiObserver {
    ui: slint::Weak<crate::AppWindow>,
    state: std::rc::Weak<std::cell::RefCell<super::state::UiState>>,
}

impl BrowserClipboardUiObserver for UiObserver {
    fn changed(&self, clipboard_state: BrowserClipboardUiState) {
        let (Some(ui), Some(shared)) = (self.ui.upgrade(), self.state.upgrade()) else {
            return;
        };
        if super::sessions::active_clipboard_key(&shared) != Some(clipboard_state.key) {
            return;
        }
        let terminal_target =
            super::sessions::connected_rdp_clipboard_key(&shared) != Some(clipboard_state.key);
        shared.borrow_mut().browser_clipboard_state = Some(clipboard_state);
        if terminal_target
            && let Some(status) = clipboard_state.status
            && status != BrowserClipboardStatus::CopySucceeded
        {
            super::push_toast(&ui, &shared, status_message(status));
        }
        refresh(&ui, &shared);
    }
}

pub(super) fn initialize(
    ui: &crate::AppWindow,
    shared: &SharedUiState,
    port: Option<&Rc<dyn BrowserClipboardGesturePort>>,
) {
    ui.set_rdp_clipboard_paste_available(false);
    ui.set_rdp_clipboard_copy_available(false);
    ui.set_rdp_clipboard_status(SharedString::default());
    if let Some(port) = port {
        port.set_observer(Rc::new(UiObserver {
            ui: ui.as_weak(),
            state: Rc::downgrade(shared),
        }));
    }
    wire_actions(ui, shared);
    refresh(ui, shared);
}

fn wire_actions(ui: &crate::AppWindow, shared: &SharedUiState) {
    ui.on_session_rdp_clipboard_paste({
        let weak = ui.as_weak();
        let shared = shared.clone();
        move || {
            let Some(ui) = weak.upgrade() else { return };
            let Some(key) = eligible_key(&shared) else {
                return;
            };
            let port = shared.borrow().browser_clipboard.clone();
            if let Some(port) = port {
                // This is deliberately invoked directly by the Slint callback
                // so the browser adapter starts readText in this user gesture.
                port.paste_from_user_activation(key);
            }
            ui.invoke_focus_active_session();
            refresh(&ui, &shared);
        }
    });
    ui.on_session_rdp_clipboard_copy({
        let weak = ui.as_weak();
        let shared = shared.clone();
        move || {
            let Some(ui) = weak.upgrade() else { return };
            let Some(key) = eligible_key(&shared) else {
                return;
            };
            let available = shared
                .borrow()
                .browser_clipboard_state
                .is_some_and(|state| state.key == key && state.copy_available);
            if !available {
                return;
            }
            let port = shared.borrow().browser_clipboard.clone();
            if let Some(port) = port {
                // This is deliberately invoked directly by the Slint callback
                // so writeText begins before the trusted gesture returns.
                port.copy_from_user_activation(key);
            }
            ui.invoke_focus_active_session();
            refresh(&ui, &shared);
        }
    });
}

/// Begin a terminal clipboard read from a trusted terminal Paste gesture.
/// The caller supplies the exact session key selected by the current UI focus;
/// checking it again here closes the gap between key dispatch and clipboard
/// access.
pub(super) fn paste_terminal_from_user_activation(
    ui: &crate::AppWindow,
    shared: &SharedUiState,
    key: BrowserClipboardSessionKey,
) {
    if eligible_terminal_key(shared) != Some(key) {
        return;
    }
    let port = shared.borrow().browser_clipboard.clone();
    if let Some(port) = port {
        port.paste_terminal_from_user_activation(key);
    }
    ui.invoke_focus_active_session();
    refresh(ui, shared);
}

fn eligible_key(shared: &SharedUiState) -> Option<BrowserClipboardSessionKey> {
    if !clipboard_authority_available(shared) {
        return None;
    }
    super::sessions::connected_rdp_clipboard_key(shared)
}

fn eligible_terminal_key(shared: &SharedUiState) -> Option<BrowserClipboardSessionKey> {
    if !clipboard_authority_available(shared) {
        return None;
    }
    super::sessions::terminal_actions_clipboard_key(shared)
}

pub(super) fn terminal_paste_available(
    shared: &SharedUiState,
    key: BrowserClipboardSessionKey,
) -> bool {
    eligible_terminal_key(shared) == Some(key)
}

fn clipboard_authority_available(shared: &SharedUiState) -> bool {
    let state = shared.borrow();
    state.browser_clipboard.is_some()
        && !state.authority_latched_closed
        && state.control == Some(ApplicationControl::ControlledByThisApplication)
        && state
            .bootstrap
            .as_ref()
            .is_some_and(|bootstrap| bootstrap.capabilities.contains(&Capability::TextClipboard))
}

pub(super) fn refresh(ui: &crate::AppWindow, shared: &SharedUiState) {
    let target = if clipboard_authority_available(shared) {
        super::sessions::active_clipboard_key(shared)
    } else {
        None
    };
    let rdp_target = eligible_key(shared);
    let (port, previous, current_state) = {
        let mut state = shared.borrow_mut();
        let previous = state.browser_clipboard_bound_key;
        if previous != target {
            state.browser_clipboard_state = None;
            state.browser_clipboard_bound_key = target;
        }
        (
            state.browser_clipboard.clone(),
            previous.filter(|key| Some(*key) != target),
            state.browser_clipboard_state,
        )
    };
    if let (Some(port), Some(previous)) = (port, previous) {
        port.revoke(previous);
    }

    let copy_available = rdp_target.is_some_and(|key| {
        current_state.is_some_and(|state| state.key == key && state.copy_available)
    });
    let status_key = super::sessions::active_clipboard_key(shared);
    let status = status_key
        .and_then(|key| current_state.filter(|state| state.key == key))
        .and_then(|state| state.status)
        .map(status_message)
        .unwrap_or_default();
    ui.set_rdp_clipboard_paste_available(rdp_target.is_some());
    ui.set_rdp_clipboard_copy_available(copy_available);
    ui.set_rdp_clipboard_status(status.into());
}

pub(super) fn retire(
    ui: &crate::AppWindow,
    shared: &SharedUiState,
    key: BrowserClipboardSessionKey,
) {
    let (port, should_revoke) = {
        let mut state = shared.borrow_mut();
        let should_revoke = state.browser_clipboard_bound_key == Some(key);
        if should_revoke {
            state.browser_clipboard_bound_key = None;
            state.browser_clipboard_state = None;
        }
        (state.browser_clipboard.clone(), should_revoke)
    };
    if should_revoke && let Some(port) = port {
        port.revoke(key);
    }
    refresh(ui, shared);
}

fn status_message(status: BrowserClipboardStatus) -> &'static str {
    match status {
        BrowserClipboardStatus::PermissionDenied => "Clipboard permission was not granted.",
        BrowserClipboardStatus::Unavailable => "Browser clipboard is unavailable.",
        BrowserClipboardStatus::OperationFailed => "Clipboard operation failed.",
        BrowserClipboardStatus::PasteAccepted => "Text paste accepted.",
        BrowserClipboardStatus::CopySucceeded => "Text copied.",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clipboard_status_is_generic_and_contains_no_payload() {
        assert_eq!(
            status_message(BrowserClipboardStatus::OperationFailed),
            "Clipboard operation failed."
        );
        assert_eq!(
            status_message(BrowserClipboardStatus::PasteAccepted),
            "Text paste accepted."
        );
    }
}
