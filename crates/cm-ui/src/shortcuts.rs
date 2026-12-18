//! Single source of truth for application keyboard shortcut strings.
//!
//! Both the Command Palette's `shortcut` column and the Home (Launchpad)
//! compact shortcut reference read from [`SHORTCUTS`], so displayed shortcut
//! strings cannot drift between surfaces. Compiled for both native and
//! `wasm32` consumers.

use slint::SharedString;

use crate::ShortcutRefItem;

/// Stable identifier for every application shortcut entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ShortcutId {
    CommandPalette,
    OpenSettings,
    NewTab,
    SplitRight,
    SplitDown,
    MoveFocus,
    ClosePane,
    DetachPane,
    BroadcastInput,
    FindInTerminal,
    SwitchTabs,
    ToggleSidePanel,
    ZoomPane,
    CopySelection,
    Paste,
}

/// One structured shortcut reference entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShortcutEntry {
    pub id: ShortcutId,
    pub label: &'static str,
    pub shortcut: &'static str,
    pub show_on_home: bool,
}

/// Authoritative application shortcut table.
///
/// Every shortcut string here mirrors the real wired bindings in
/// `ui/app.slint` (`global-shortcuts` / `tab-navigation-key`) and
/// `controller/sessions.rs` (`classify_ctrl_shift_shortcut` /
/// `classify_terminal_clipboard_shortcut`), plus `Ctrl+,` for Settings
/// (whose global binding lands in P14.9b).
pub const SHORTCUTS: &[ShortcutEntry] = &[
    ShortcutEntry {
        id: ShortcutId::CommandPalette,
        label: "Command palette",
        shortcut: "Ctrl+K",
        show_on_home: true,
    },
    ShortcutEntry {
        id: ShortcutId::OpenSettings,
        label: "Settings",
        shortcut: "Ctrl+,",
        show_on_home: true,
    },
    ShortcutEntry {
        id: ShortcutId::NewTab,
        label: "New tab",
        shortcut: "Ctrl+Shift+T",
        show_on_home: true,
    },
    ShortcutEntry {
        id: ShortcutId::SplitRight,
        label: "Split right",
        shortcut: "Ctrl+Shift+\\",
        show_on_home: true,
    },
    ShortcutEntry {
        id: ShortcutId::SplitDown,
        label: "Split down",
        shortcut: "Ctrl+Shift+-",
        show_on_home: true,
    },
    ShortcutEntry {
        id: ShortcutId::MoveFocus,
        label: "Move focus",
        shortcut: "Ctrl+Shift+Arrows",
        show_on_home: true,
    },
    ShortcutEntry {
        id: ShortcutId::ClosePane,
        label: "Close pane",
        shortcut: "Ctrl+Shift+W",
        show_on_home: true,
    },
    ShortcutEntry {
        id: ShortcutId::DetachPane,
        label: "Detach pane",
        shortcut: "Ctrl+Shift+D",
        show_on_home: true,
    },
    ShortcutEntry {
        id: ShortcutId::BroadcastInput,
        label: "Broadcast input",
        shortcut: "Ctrl+Shift+B",
        show_on_home: true,
    },
    ShortcutEntry {
        id: ShortcutId::FindInTerminal,
        label: "Find in terminal",
        shortcut: "Ctrl+Shift+F",
        show_on_home: true,
    },
    ShortcutEntry {
        id: ShortcutId::SwitchTabs,
        label: "Switch tabs",
        shortcut: "Ctrl+Tab / Ctrl+1-9",
        show_on_home: true,
    },
    ShortcutEntry {
        id: ShortcutId::ToggleSidePanel,
        label: "Toggle side panel",
        shortcut: "Ctrl+Shift+E",
        show_on_home: true,
    },
    ShortcutEntry {
        id: ShortcutId::ZoomPane,
        label: "Zoom pane",
        shortcut: "Ctrl+Shift+Enter",
        show_on_home: false,
    },
    ShortcutEntry {
        id: ShortcutId::CopySelection,
        label: "Copy selection",
        shortcut: "Ctrl+Shift+C",
        show_on_home: false,
    },
    ShortcutEntry {
        id: ShortcutId::Paste,
        label: "Paste",
        shortcut: "Ctrl+Shift+V",
        show_on_home: false,
    },
];

/// Look up the display shortcut string for `id` directly from [`SHORTCUTS`].
#[must_use]
pub const fn shortcut_keys(id: ShortcutId) -> &'static str {
    let mut i = 0;
    while i < SHORTCUTS.len() {
        if SHORTCUTS[i].id as usize == id as usize {
            return SHORTCUTS[i].shortcut;
        }
        i += 1;
    }
    ""
}

/// Build the Home (Launchpad) shortcut reference rows from [`SHORTCUTS`].
#[must_use]
pub fn home_shortcut_items() -> Vec<ShortcutRefItem> {
    SHORTCUTS
        .iter()
        .filter(|entry| entry.show_on_home)
        .map(|entry| ShortcutRefItem {
            label: SharedString::from(entry.label),
            shortcut: SharedString::from(entry.shortcut),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn shortcuts_table_is_complete_unique_and_non_empty() {
        let mut seen_ids = HashSet::new();
        let mut seen_keys = HashSet::new();
        for entry in SHORTCUTS {
            assert!(
                seen_ids.insert(entry.id),
                "duplicate shortcut id {:?}",
                entry.id
            );
            assert!(!entry.label.is_empty(), "empty label for {:?}", entry.id);
            assert!(
                !entry.shortcut.is_empty(),
                "empty shortcut for {:?}",
                entry.id
            );
            assert!(
                seen_keys.insert(entry.shortcut),
                "duplicate shortcut string {:?}",
                entry.shortcut
            );
            assert_eq!(shortcut_keys(entry.id), entry.shortcut);
        }

        let all_ids = [
            ShortcutId::CommandPalette,
            ShortcutId::OpenSettings,
            ShortcutId::NewTab,
            ShortcutId::SplitRight,
            ShortcutId::SplitDown,
            ShortcutId::MoveFocus,
            ShortcutId::ClosePane,
            ShortcutId::DetachPane,
            ShortcutId::BroadcastInput,
            ShortcutId::FindInTerminal,
            ShortcutId::SwitchTabs,
            ShortcutId::ToggleSidePanel,
            ShortcutId::ZoomPane,
            ShortcutId::CopySelection,
            ShortcutId::Paste,
        ];
        assert_eq!(SHORTCUTS.len(), all_ids.len());
        for id in all_ids {
            assert!(seen_ids.contains(&id), "missing id {id:?} from SHORTCUTS");
        }
    }

    #[test]
    fn home_shortcut_items_contains_all_twelve_home_entries() {
        let items = home_shortcut_items();
        assert_eq!(items.len(), 12);
        let pairs: Vec<(&str, &str)> = items
            .iter()
            .map(|item| (item.label.as_str(), item.shortcut.as_str()))
            .collect();
        assert_eq!(
            pairs,
            vec![
                ("Command palette", "Ctrl+K"),
                ("Settings", "Ctrl+,"),
                ("New tab", "Ctrl+Shift+T"),
                ("Split right", "Ctrl+Shift+\\"),
                ("Split down", "Ctrl+Shift+-"),
                ("Move focus", "Ctrl+Shift+Arrows"),
                ("Close pane", "Ctrl+Shift+W"),
                ("Detach pane", "Ctrl+Shift+D"),
                ("Broadcast input", "Ctrl+Shift+B"),
                ("Find in terminal", "Ctrl+Shift+F"),
                ("Switch tabs", "Ctrl+Tab / Ctrl+1-9"),
                ("Toggle side panel", "Ctrl+Shift+E"),
            ]
        );
    }
}
