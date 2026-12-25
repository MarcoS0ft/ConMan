//! Pure, WASM-safe search filtering and overlay-close focus restoration for
//! `SessionActionsMenu` (`…`) and `TabListMenu` (`All tabs`).
//!
//! Slint 1.17 markup has no substring-match primitive, so both native
//! (`controller`) and browser/WASM (`application_ui`) call these stateless
//! helpers directly against `AppWindow` properties without borrowing any
//! controller `RefCell`.

use std::rc::Rc;

#[cfg(test)]
use cm_core::Keymap;
use cm_core::ShortcutId;
use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel};

use crate::{AppWindow, SessionActionEntry, TabItem, TabListEntry};

/// Stable action identifiers matching `SessionActionsMenu` dispatch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(i32)]
pub(crate) enum SessionActionId {
    CopySelection = 0,
    CopyVisible = 1,
    CopyAll = 2,
    Paste = 3,
    Find = 4,
    RdpCtrlAltDelete = 5,
    RdpWindowsKey = 6,
    RdpAltTab = 7,
    RdpReleaseModifiers = 8,
    RdpClipboardPaste = 9,
    RdpClipboardCopy = 10,
    SplitPane = 11,
    SplitRight = 12,
    SplitDown = 13,
    SplitRightWith = 14,
    SplitDownWith = 15,
    TogglePaneZoom = 16,
    EqualizePanes = 17,
    SwapWithNextPane = 18,
    MovePaneToNewTab = 19,
    MovePaneToTab = 20,
    ClosePane = 21,
    DetachSession = 22,
    ToggleBroadcast = 23,
}

/// Capability and state snapshot controlling which actions appear in
/// `SessionActionsMenu`. Hidden actions are never matched when searching.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct SessionActionCapabilities {
    pub(crate) terminal: bool,
    pub(crate) rdp: bool,
    pub(crate) has_selection: bool,
    pub(crate) terminal_copy_all_available: bool,
    pub(crate) terminal_paste_available: bool,
    pub(crate) rdp_clipboard_paste_available: bool,
    pub(crate) rdp_clipboard_copy_available: bool,
    pub(crate) pane_split_available: bool,
    pub(crate) pane_manip_available: bool,
    pub(crate) pane_move_available: bool,
    pub(crate) can_split: bool,
    pub(crate) has_multiple_panes: bool,
    pub(crate) pane_zoomed: bool,
    pub(crate) has_move_target_tabs: bool,
    pub(crate) pane_detach_available: bool,
    pub(crate) pane_broadcast_available: bool,
    pub(crate) broadcast_active: bool,
}

impl SessionActionCapabilities {
    /// Snapshot the current capability/state flags straight from `AppWindow`.
    #[must_use]
    pub(crate) fn from_ui(ui: &AppWindow) -> Self {
        Self {
            terminal: ui.get_session_actions_terminal(),
            rdp: ui.get_session_actions_rdp(),
            has_selection: ui.get_session_actions_has_selection(),
            terminal_copy_all_available: ui.get_session_copy_all_available(),
            terminal_paste_available: ui.get_session_terminal_paste_available(),
            rdp_clipboard_paste_available: ui.get_rdp_clipboard_paste_available(),
            rdp_clipboard_copy_available: ui.get_rdp_clipboard_copy_available(),
            pane_split_available: ui.get_pane_split_available(),
            pane_manip_available: ui.get_pane_manip_available(),
            pane_move_available: ui.get_pane_move_available(),
            can_split: ui.get_can_split_active_tab(),
            has_multiple_panes: ui.get_split_surface_active(),
            pane_zoomed: ui.get_pane_zoomed(),
            has_move_target_tabs: ui.get_has_move_target_tabs(),
            pane_detach_available: ui.get_pane_detach_available(),
            pane_broadcast_available: ui.get_pane_broadcast_available(),
            broadcast_active: ui.get_broadcast_active(),
        }
    }
}

/// Result of filtering `SessionActionsMenu` entries.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct FilteredSessionActions {
    pub(crate) entries: Vec<SessionActionEntry>,
    pub(crate) has_section_divider: bool,
}

struct ActionSpec {
    id: SessionActionId,
    label: &'static str,
    shortcut: String,
    enabled: bool,
    is_pane_section: bool,
}

fn tokenize(query: &str) -> Vec<String> {
    query.split_whitespace().map(str::to_lowercase).collect()
}

fn matches_tokens(tokens: &[String], haystacks: &[&str]) -> bool {
    tokens.is_empty()
        || tokens.iter().all(|tok| {
            haystacks
                .iter()
                .any(|h| h.to_lowercase().contains(tok.as_str()))
        })
}

/// Build and filter the visible `SessionActionsMenu` rows for `query` and `caps`
/// using the default [`Keymap`].
#[cfg(test)]
#[must_use]
pub(crate) fn filter_session_actions(
    query: &str,
    caps: &SessionActionCapabilities,
) -> FilteredSessionActions {
    filter_session_actions_for_keymap(query, caps, &Keymap::default())
}

/// Build and filter the visible `SessionActionsMenu` rows for `query`, `caps`,
/// and the active runtime [`Keymap`].
#[cfg(test)]
#[must_use]
pub(crate) fn filter_session_actions_for_keymap(
    query: &str,
    caps: &SessionActionCapabilities,
    keymap: &Keymap,
) -> FilteredSessionActions {
    filter_session_actions_with_lookup(query, caps, |id| {
        crate::shortcuts::shortcut_keys_for(keymap, id)
    })
}

fn filter_session_actions_with_lookup<F>(
    query: &str,
    caps: &SessionActionCapabilities,
    mut shortcut_for: F,
) -> FilteredSessionActions
where
    F: FnMut(ShortcutId) -> String,
{
    let tokens = tokenize(query);
    let mut specs = Vec::with_capacity(24);

    if caps.terminal {
        specs.push(ActionSpec {
            id: SessionActionId::CopySelection,
            label: "Copy Selection",
            shortcut: shortcut_for(ShortcutId::CopySelection),
            enabled: caps.has_selection,
            is_pane_section: false,
        });
        specs.push(ActionSpec {
            id: SessionActionId::CopyVisible,
            label: "Copy Visible Screen",
            shortcut: String::new(),
            enabled: true,
            is_pane_section: false,
        });
        if caps.terminal_copy_all_available {
            specs.push(ActionSpec {
                id: SessionActionId::CopyAll,
                label: "Copy All Scrollback",
                shortcut: String::new(),
                enabled: true,
                is_pane_section: false,
            });
        }
        if caps.terminal_paste_available {
            specs.push(ActionSpec {
                id: SessionActionId::Paste,
                label: "Paste",
                shortcut: shortcut_for(ShortcutId::Paste),
                enabled: true,
                is_pane_section: false,
            });
        }
        specs.push(ActionSpec {
            id: SessionActionId::Find,
            label: "Find",
            shortcut: shortcut_for(ShortcutId::FindInTerminal),
            enabled: true,
            is_pane_section: false,
        });
    }

    if caps.rdp {
        specs.push(ActionSpec {
            id: SessionActionId::RdpCtrlAltDelete,
            label: "Send Ctrl+Alt+Delete",
            shortcut: String::new(),
            enabled: true,
            is_pane_section: false,
        });
        specs.push(ActionSpec {
            id: SessionActionId::RdpWindowsKey,
            label: "Send Windows/Super",
            shortcut: String::new(),
            enabled: true,
            is_pane_section: false,
        });
        specs.push(ActionSpec {
            id: SessionActionId::RdpAltTab,
            label: "Send Alt+Tab",
            shortcut: String::new(),
            enabled: true,
            is_pane_section: false,
        });
        specs.push(ActionSpec {
            id: SessionActionId::RdpReleaseModifiers,
            label: "Release Modifiers",
            shortcut: String::new(),
            enabled: true,
            is_pane_section: false,
        });
        specs.push(ActionSpec {
            id: SessionActionId::RdpClipboardPaste,
            label: "Paste text",
            shortcut: String::new(),
            enabled: caps.rdp_clipboard_paste_available,
            is_pane_section: false,
        });
        specs.push(ActionSpec {
            id: SessionActionId::RdpClipboardCopy,
            label: "Copy offered text",
            shortcut: String::new(),
            enabled: caps.rdp_clipboard_copy_available,
            is_pane_section: false,
        });
    }

    if caps.pane_split_available {
        specs.push(ActionSpec {
            id: SessionActionId::SplitPane,
            label: "Split pane",
            shortcut: String::new(),
            enabled: caps.can_split,
            is_pane_section: true,
        });
        specs.push(ActionSpec {
            id: SessionActionId::SplitRight,
            label: "Split right",
            shortcut: shortcut_for(ShortcutId::SplitRight),
            enabled: caps.can_split,
            is_pane_section: true,
        });
        specs.push(ActionSpec {
            id: SessionActionId::SplitDown,
            label: "Split down",
            shortcut: shortcut_for(ShortcutId::SplitDown),
            enabled: caps.can_split,
            is_pane_section: true,
        });
        specs.push(ActionSpec {
            id: SessionActionId::SplitRightWith,
            label: "Split right with\u{2026}",
            shortcut: String::new(),
            enabled: caps.can_split,
            is_pane_section: true,
        });
        specs.push(ActionSpec {
            id: SessionActionId::SplitDownWith,
            label: "Split down with\u{2026}",
            shortcut: String::new(),
            enabled: caps.can_split,
            is_pane_section: true,
        });
    }

    if caps.pane_manip_available && caps.has_multiple_panes {
        specs.push(ActionSpec {
            id: SessionActionId::TogglePaneZoom,
            label: if caps.pane_zoomed {
                "Restore panes"
            } else {
                "Zoom pane"
            },
            shortcut: shortcut_for(ShortcutId::ZoomPane),
            enabled: true,
            is_pane_section: true,
        });
        specs.push(ActionSpec {
            id: SessionActionId::EqualizePanes,
            label: "Equalize panes",
            shortcut: String::new(),
            enabled: true,
            is_pane_section: true,
        });
        specs.push(ActionSpec {
            id: SessionActionId::SwapWithNextPane,
            label: "Swap with next pane",
            shortcut: String::new(),
            enabled: true,
            is_pane_section: true,
        });
    }

    if caps.pane_move_available && caps.has_multiple_panes {
        specs.push(ActionSpec {
            id: SessionActionId::MovePaneToNewTab,
            label: "Move pane to new tab",
            shortcut: String::new(),
            enabled: true,
            is_pane_section: true,
        });
        if caps.has_move_target_tabs {
            specs.push(ActionSpec {
                id: SessionActionId::MovePaneToTab,
                label: "Move pane to tab\u{2026}",
                shortcut: String::new(),
                enabled: true,
                is_pane_section: true,
            });
        }
    }

    if caps.has_multiple_panes {
        specs.push(ActionSpec {
            id: SessionActionId::ClosePane,
            label: "Close pane",
            shortcut: shortcut_for(ShortcutId::ClosePane),
            enabled: true,
            is_pane_section: true,
        });
    }

    if caps.pane_detach_available {
        specs.push(ActionSpec {
            id: SessionActionId::DetachSession,
            label: "Detach session",
            shortcut: shortcut_for(ShortcutId::DetachPane),
            enabled: true,
            is_pane_section: true,
        });
    }

    if caps.pane_broadcast_available {
        specs.push(ActionSpec {
            id: SessionActionId::ToggleBroadcast,
            label: if caps.broadcast_active {
                "Stop broadcast"
            } else {
                "Broadcast input"
            },
            shortcut: shortcut_for(ShortcutId::BroadcastInput),
            enabled: true,
            is_pane_section: true,
        });
    }

    let mut entries = Vec::with_capacity(specs.len());
    let mut saw_session = false;
    let mut inserted_divider = false;

    for spec in specs {
        if !matches_tokens(&tokens, &[spec.label, spec.shortcut.as_str()]) {
            continue;
        }
        let divider_before = if spec.is_pane_section {
            if saw_session && !inserted_divider {
                inserted_divider = true;
                true
            } else {
                false
            }
        } else {
            saw_session = true;
            false
        };
        entries.push(SessionActionEntry {
            id: spec.id as i32,
            label: SharedString::from(spec.label),
            shortcut: SharedString::from(spec.shortcut),
            enabled: spec.enabled,
            divider_before,
        });
    }

    FilteredSessionActions {
        entries,
        has_section_divider: inserted_divider,
    }
}

/// Filter `TabItem` rows for `TabListMenu`, preserving each tab's **original**
/// index in `tab_idx` so duplicate titles and filtered selections remain exact.
#[must_use]
pub(crate) fn filter_tab_list_entries(
    query: &str,
    tabs: &[TabItem],
    active_tab: i32,
) -> Vec<TabListEntry> {
    let tokens = tokenize(query);
    tabs.iter()
        .enumerate()
        .filter(|(_, tab)| matches_tokens(&tokens, &[tab.title.as_str()]))
        .map(|(idx, tab)| TabListEntry {
            tab_idx: i32::try_from(idx).unwrap_or(i32::MAX),
            title: tab.title.clone(),
            status: tab.status.clone(),
            pane_count: tab.pane_count,
            is_home: tab.is_home,
            color_label: tab.color_label,
            is_active: i32::try_from(idx).ok() == Some(active_tab),
        })
        .collect()
}

/// Recompute and push filtered `SessionActionsMenu` entries from current
/// `AppWindow` properties (reading live shortcut strings from `shortcut-items`
/// so no controller `RefCell` borrow is needed).
pub(crate) fn refresh_session_actions(ui: &AppWindow) {
    let query = ui.get_session_actions_query();
    let caps = SessionActionCapabilities::from_ui(ui);
    let shortcut_items = ui.get_shortcut_items();
    let filtered = filter_session_actions_with_lookup(query.as_str(), &caps, |id| {
        if let Some(item) = shortcut_items.row_data(id.index()) {
            if item.is_unbound {
                String::new()
            } else {
                item.keys.to_string()
            }
        } else {
            crate::shortcuts::shortcut_keys(id).to_owned()
        }
    });
    let count = i32::try_from(filtered.entries.len()).unwrap_or(0);
    ui.set_session_actions_has_divider(filtered.has_section_divider);
    ui.set_session_actions_entries(ModelRc::from(Rc::new(VecModel::from(filtered.entries))));
    let selected = ui.get_session_actions_selected();
    if count == 0 || selected < 0 {
        ui.set_session_actions_selected(0);
    } else if selected >= count {
        ui.set_session_actions_selected(count - 1);
    }
}

/// Recompute and push filtered `TabListMenu` entries from current `AppWindow`
/// `tabs` and `active-tab` properties.
pub(crate) fn refresh_tab_list(ui: &AppWindow) {
    let query = ui.get_tab_list_query();
    let tabs_model = ui.get_tabs();
    let tabs: Vec<TabItem> = (0..tabs_model.row_count())
        .filter_map(|i| tabs_model.row_data(i))
        .collect();
    let filtered = filter_tab_list_entries(query.as_str(), &tabs, ui.get_active_tab());
    let count = i32::try_from(filtered.len()).unwrap_or(0);
    ui.set_tab_list_entries(ModelRc::from(Rc::new(VecModel::from(filtered))));
    let selected = ui.get_tab_list_selected();
    if count == 0 || selected < 0 {
        ui.set_tab_list_selected(0);
    } else if selected >= count {
        ui.set_tab_list_selected(count - 1);
    }
}

/// Restore focus after closing `SessionActionsMenu` or `TabListMenu`, matching
/// `CommandPalette`'s `wire_palette_closed` contract (including keeping
/// `TerminalSurface` focused when the `Find` overlay is open).
fn defer_restore_focus_after_overlay_close(ui: &AppWindow) {
    let weak = ui.as_weak();
    let editable_rev = ui.get_editable_focus_revision();
    slint::Timer::single_shot(std::time::Duration::ZERO, move || {
        let Some(ui) = weak.upgrade() else { return };
        if ui.get_palette_open()
            || ui.get_session_actions_open()
            || ui.get_tab_list_open()
            || ui.get_close_confirm_open()
            || ui.get_tab_rename_open()
            || ui.get_blocking_modal_open()
            || ui.get_broadcast_target_open()
            || (ui.get_editable_focus_active() && ui.get_editable_focus_revision() != editable_rev)
        {
            return;
        }
        if ui.get_settings_page_open() {
            ui.set_settings_open_revision(ui.get_settings_open_revision().wrapping_add(1));
        } else if !ui.get_launchpad_open() {
            ui.invoke_focus_active_session();
        }
    });
}

/// Wire the stateless filter/refresh/close callbacks for both
/// `SessionActionsMenu` and `TabListMenu` on `ui`.
///
/// Called identically by native (`controller`) and browser/WASM
/// (`application_ui`) so both hosts share one implementation.
pub(crate) fn wire_searchable_overlays(ui: &AppWindow) {
    ui.on_session_actions_refresh({
        let weak = ui.as_weak();
        move || {
            if let Some(ui) = weak.upgrade() {
                refresh_session_actions(&ui);
            }
        }
    });
    ui.on_session_actions_edited({
        let weak = ui.as_weak();
        move |_query| {
            if let Some(ui) = weak.upgrade() {
                ui.set_session_actions_selected(0);
                refresh_session_actions(&ui);
            }
        }
    });
    ui.on_session_actions_closed({
        let weak = ui.as_weak();
        move || {
            if let Some(ui) = weak.upgrade() {
                defer_restore_focus_after_overlay_close(&ui);
            }
        }
    });

    ui.on_tab_list_refresh({
        let weak = ui.as_weak();
        move || {
            if let Some(ui) = weak.upgrade() {
                refresh_tab_list(&ui);
            }
        }
    });
    ui.on_tab_list_edited({
        let weak = ui.as_weak();
        move |_query| {
            if let Some(ui) = weak.upgrade() {
                ui.set_tab_list_selected(0);
                refresh_tab_list(&ui);
            }
        }
    });
    ui.on_tab_list_closed({
        let weak = ui.as_weak();
        move || {
            if let Some(ui) = weak.upgrade() {
                defer_restore_focus_after_overlay_close(&ui);
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn full_terminal_caps() -> SessionActionCapabilities {
        SessionActionCapabilities {
            terminal: true,
            rdp: false,
            has_selection: true,
            terminal_copy_all_available: true,
            terminal_paste_available: true,
            pane_split_available: true,
            pane_manip_available: true,
            pane_move_available: true,
            can_split: true,
            has_multiple_panes: true,
            pane_zoomed: false,
            has_move_target_tabs: true,
            pane_detach_available: true,
            pane_broadcast_available: true,
            broadcast_active: false,
            ..SessionActionCapabilities::default()
        }
    }

    fn full_rdp_caps() -> SessionActionCapabilities {
        SessionActionCapabilities {
            terminal: false,
            rdp: true,
            rdp_clipboard_paste_available: true,
            rdp_clipboard_copy_available: true,
            pane_split_available: true,
            pane_manip_available: true,
            pane_move_available: true,
            can_split: true,
            has_multiple_panes: true,
            has_move_target_tabs: true,
            pane_detach_available: true,
            pane_broadcast_available: true,
            ..SessionActionCapabilities::default()
        }
    }

    #[test]
    fn session_actions_empty_query_preserves_all_visible_actions_and_divider() {
        let caps = full_terminal_caps();
        let res = filter_session_actions("", &caps);
        assert_eq!(res.entries.len(), 18);
        assert!(res.has_section_divider);
        let dividers: Vec<_> = res
            .entries
            .iter()
            .filter(|e| e.divider_before)
            .map(|e| e.label.as_str())
            .collect();
        assert_eq!(dividers, vec!["Split pane"]);
    }

    #[test]
    fn session_actions_rdp_alt_filter_omits_hidden_actions_and_divider() {
        let caps = full_rdp_caps();
        let res = filter_session_actions("ALT", &caps);
        let labels: Vec<_> = res.entries.iter().map(|e| e.label.as_str()).collect();
        assert_eq!(labels, vec!["Send Ctrl+Alt+Delete", "Send Alt+Tab"]);
        assert!(!res.has_section_divider);
        assert!(res.entries.iter().all(|e| !e.divider_before));
    }

    #[test]
    fn session_actions_multi_token_and_shortcut_match() {
        let caps = full_terminal_caps();
        let res = filter_session_actions("right split", &caps);
        let labels: Vec<_> = res.entries.iter().map(|e| e.label.as_str()).collect();
        assert_eq!(labels, vec!["Split right", "Split right with\u{2026}"]);
        assert!(!res.has_section_divider);

        let shortcut = filter_session_actions("ctrl+shift+f", &caps);
        let s_labels: Vec<_> = shortcut.entries.iter().map(|e| e.label.as_str()).collect();
        assert_eq!(s_labels, vec!["Find"]);
    }

    #[test]
    fn session_actions_capability_gates_never_leak_hidden_items() {
        // Simulate browser/WASM capability gates: no Copy All Scrollback,
        // no detach, no broadcast, no split, no move.
        let caps = SessionActionCapabilities {
            terminal: true,
            terminal_copy_all_available: false,
            terminal_paste_available: true,
            pane_split_available: false,
            pane_manip_available: false,
            pane_move_available: false,
            pane_detach_available: false,
            pane_broadcast_available: false,
            has_multiple_panes: true,
            ..SessionActionCapabilities::default()
        };
        assert!(
            filter_session_actions("scrollback", &caps)
                .entries
                .is_empty()
        );
        assert!(filter_session_actions("detach", &caps).entries.is_empty());
        assert!(
            filter_session_actions("broadcast", &caps)
                .entries
                .is_empty()
        );
        assert!(filter_session_actions("split", &caps).entries.is_empty());
        assert!(filter_session_actions("move", &caps).entries.is_empty());
        assert!(filter_session_actions("alt+tab", &caps).entries.is_empty());
        assert!(filter_session_actions("zoom", &caps).entries.is_empty());
        let close = filter_session_actions("close", &caps);
        assert_eq!(close.entries.len(), 1);
        assert_eq!(close.entries[0].label.as_str(), "Close pane");
        assert!(!close.has_section_divider);
    }

    #[test]
    fn session_actions_dynamic_zoom_and_broadcast_labels() {
        let mut caps = full_terminal_caps();
        caps.pane_zoomed = true;
        caps.broadcast_active = true;
        let zoom = filter_session_actions("restore", &caps);
        assert_eq!(zoom.entries.len(), 1);
        assert_eq!(zoom.entries[0].label.as_str(), "Restore panes");
        assert!(filter_session_actions("zoom", &caps).entries.is_empty());

        let stop = filter_session_actions("stop broadcast", &caps);
        assert_eq!(stop.entries.len(), 1);
        assert_eq!(stop.entries[0].label.as_str(), "Stop broadcast");
        assert!(
            filter_session_actions("broadcast input", &caps)
                .entries
                .is_empty()
        );
    }

    #[test]
    fn session_actions_zero_matches_has_no_divider() {
        let res = filter_session_actions("definitely-no-match", &full_terminal_caps());
        assert!(res.entries.is_empty());
        assert!(!res.has_section_divider);
    }

    #[test]
    fn tab_list_filter_preserves_original_indices_and_active_flag() {
        let tabs: Vec<TabItem> = [
            "Home",
            "prod-web-01",
            "staging-db",
            "dup-cluster",
            "dev-box",
            "dup-cluster",
        ]
        .iter()
        .enumerate()
        .map(|(i, title)| TabItem {
            id: i as i32,
            title: SharedString::from(*title),
            is_home: i == 0,
            pane_count: if i == 2 { 3 } else { 1 },
            color_label: if i == 4 { 6 } else { 0 },
            ..Default::default()
        })
        .collect();

        let filtered = filter_tab_list_entries("DUP", &tabs, 5);
        assert_eq!(filtered.len(), 2);
        assert_eq!(filtered[0].tab_idx, 3);
        assert!(!filtered[0].is_active);
        assert_eq!(filtered[1].tab_idx, 5);
        assert!(filtered[1].is_active);

        let multi = filter_tab_list_entries("db staging", &tabs, 0);
        assert_eq!(multi.len(), 1);
        assert_eq!(multi[0].tab_idx, 2);
        assert_eq!(multi[0].pane_count, 3);

        assert!(filter_tab_list_entries("nope", &tabs, 0).is_empty());
    }
}
