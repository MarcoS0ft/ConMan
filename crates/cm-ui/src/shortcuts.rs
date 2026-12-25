//! Single source of truth for application keyboard shortcut strings.
//!
//! Both the Command Palette's `shortcut` column and the Home (Launchpad)
//! compact shortcut reference read from [`SHORTCUTS`], so displayed shortcut
//! strings cannot drift between surfaces. Compiled for both native and
//! `wasm32` consumers.

use cm_core::pane::FocusDir;
use slint::SharedString;

use crate::ShortcutRefItem;
use crate::input;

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
    home_shortcut_items_for_capabilities(true, true)
}

/// Build the Home (Launchpad) shortcut reference rows from [`SHORTCUTS`],
/// omitting native-only shortcuts when the active composition does not
/// provide detach or broadcast support.
#[must_use]
pub fn home_shortcut_items_for_capabilities(
    supports_detach: bool,
    supports_broadcast: bool,
) -> Vec<ShortcutRefItem> {
    SHORTCUTS
        .iter()
        .filter(|entry| {
            entry.show_on_home
                && match entry.id {
                    ShortcutId::DetachPane => supports_detach,
                    ShortcutId::BroadcastInput => supports_broadcast,
                    _ => true,
                }
        })
        .map(|entry| ShortcutRefItem {
            label: SharedString::from(entry.label),
            shortcut: SharedString::from(entry.shortcut),
        })
        .collect()
}

/// Reserved `Ctrl+Shift` (and `Ctrl+Shift+Alt`) shortcut layer shared across
/// terminal, RDP, and global/Home focus contexts on both native and browser.
/// `special`/`text` use the same encoding packed by `TerminalSurface` /
/// `RdpSurface` / `global-shortcuts` in `app.slint`. Text-editing chords
/// (`Ctrl+Shift+C/V`) are intentionally excluded and remain terminal-only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CtrlShiftAction {
    /// `Ctrl+Shift+\` or `Ctrl+Shift+|` — horizontal split (side-by-side).
    SplitHorizontal,
    /// `Ctrl+Shift+-` or `Ctrl+Shift+_` — vertical split (top/bottom).
    SplitVertical,
    /// `Ctrl+Shift+B` — toggle input broadcast.
    ToggleBroadcast,
    /// `Ctrl+Shift+W` — close focused pane (or active tab when unsplit).
    ClosePane,
    /// `Ctrl+Shift+D` — detach focused session.
    DetachSession,
    /// `Ctrl+Shift+Arrows` — move pane focus in a screen direction.
    FocusPane(FocusDir),
    /// `Ctrl+Shift+Alt+Arrows` — resize the divider adjacent to the focused pane.
    ResizePane(FocusDir),
    /// `Ctrl+Shift+Enter` — toggle zoom on the focused split pane.
    ToggleZoom,
    /// `Ctrl+Shift+T` — open a new local tab.
    NewTab,
    /// `Ctrl+Shift+E` — toggle the side panel.
    ToggleSidebar,
    /// `Ctrl+Shift+F` — toggle terminal scrollback search.
    ToggleSearch,
    /// Not one of the reserved layer's shortcuts.
    None,
}

/// Classify a `Ctrl+Shift` chord from Slint's packed `(special, text)` tuple.
#[must_use]
pub(crate) fn classify_ctrl_shift_shortcut(special: i32, text: &str) -> CtrlShiftAction {
    match (special, text) {
        (0, "\\" | "|") => CtrlShiftAction::SplitHorizontal,
        (0, "-" | "_") => CtrlShiftAction::SplitVertical,
        (0, "b" | "B") => CtrlShiftAction::ToggleBroadcast,
        (0, "w" | "W") => CtrlShiftAction::ClosePane,
        (0, "d" | "D") => CtrlShiftAction::DetachSession,
        (5, _) => CtrlShiftAction::FocusPane(FocusDir::Up),
        (6, _) => CtrlShiftAction::FocusPane(FocusDir::Down),
        (7, _) => CtrlShiftAction::FocusPane(FocusDir::Left),
        (8, _) => CtrlShiftAction::FocusPane(FocusDir::Right),
        (1, _) => CtrlShiftAction::ToggleZoom,
        (0, "t" | "T") => CtrlShiftAction::NewTab,
        (0, "e" | "E") => CtrlShiftAction::ToggleSidebar,
        (0, "f" | "F") => CtrlShiftAction::ToggleSearch,
        _ => CtrlShiftAction::None,
    }
}

/// Classify a reserved `Ctrl+Shift` or `Ctrl+Shift+Alt` chord from Slint's
/// packed `(special, text, mods)` tuple.
#[must_use]
pub(crate) fn classify_reserved_shortcut(special: i32, text: &str, mods: i32) -> CtrlShiftAction {
    const ALL_MODS: i32 = input::MOD_CTRL | input::MOD_SHIFT | input::MOD_ALT | input::MOD_META;
    match mods & ALL_MODS {
        m if m == (input::MOD_CTRL | input::MOD_SHIFT) => {
            classify_ctrl_shift_shortcut(special, text)
        }
        m if m == (input::MOD_CTRL | input::MOD_SHIFT | input::MOD_ALT) => match special {
            5 => CtrlShiftAction::ResizePane(FocusDir::Up),
            6 => CtrlShiftAction::ResizePane(FocusDir::Down),
            7 => CtrlShiftAction::ResizePane(FocusDir::Left),
            8 => CtrlShiftAction::ResizePane(FocusDir::Right),
            _ => CtrlShiftAction::None,
        },
        _ => CtrlShiftAction::None,
    }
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

    #[test]
    fn home_shortcut_items_for_capabilities_filters_native_only_entries() {
        let browser = home_shortcut_items_for_capabilities(false, false);
        let browser_labels: Vec<&str> = browser.iter().map(|i| i.label.as_str()).collect();
        assert_eq!(browser_labels.len(), 10);
        assert!(!browser_labels.contains(&"Detach pane"));
        assert!(!browser_labels.contains(&"Broadcast input"));
        assert_eq!(
            browser_labels,
            vec![
                "Command palette",
                "Settings",
                "New tab",
                "Split right",
                "Split down",
                "Move focus",
                "Close pane",
                "Find in terminal",
                "Switch tabs",
                "Toggle side panel",
            ]
        );

        let detach_only: Vec<String> = home_shortcut_items_for_capabilities(true, false)
            .into_iter()
            .map(|i| i.label.to_string())
            .collect();
        assert_eq!(detach_only.len(), 11);
        assert!(detach_only.iter().any(|l| l == "Detach pane"));
        assert!(!detach_only.iter().any(|l| l == "Broadcast input"));

        let broadcast_only: Vec<String> = home_shortcut_items_for_capabilities(false, true)
            .into_iter()
            .map(|i| i.label.to_string())
            .collect();
        assert_eq!(broadcast_only.len(), 11);
        assert!(!broadcast_only.iter().any(|l| l == "Detach pane"));
        assert!(broadcast_only.iter().any(|l| l == "Broadcast input"));
    }

    #[test]
    fn ctrl_shift_t_is_new_tab() {
        assert_eq!(
            classify_ctrl_shift_shortcut(0, "t"),
            CtrlShiftAction::NewTab
        );
        assert_eq!(
            classify_ctrl_shift_shortcut(0, "T"),
            CtrlShiftAction::NewTab
        );
    }

    #[test]
    fn ctrl_shift_e_is_toggle_sidebar() {
        assert_eq!(
            classify_ctrl_shift_shortcut(0, "e"),
            CtrlShiftAction::ToggleSidebar
        );
        assert_eq!(
            classify_ctrl_shift_shortcut(0, "E"),
            CtrlShiftAction::ToggleSidebar
        );
    }

    #[test]
    fn tab_and_digits_are_not_terminal_ctrl_shift_shortcuts() {
        assert_eq!(classify_ctrl_shift_shortcut(2, ""), CtrlShiftAction::None);
        for digit in '0'..='9' {
            assert_eq!(
                classify_ctrl_shift_shortcut(0, &digit.to_string()),
                CtrlShiftAction::None
            );
        }
    }

    #[test]
    fn ctrl_shift_reserved_layer_classifies_all_chords() {
        for text in ["\\", "|"] {
            assert_eq!(
                classify_ctrl_shift_shortcut(0, text),
                CtrlShiftAction::SplitHorizontal
            );
        }
        for text in ["-", "_"] {
            assert_eq!(
                classify_ctrl_shift_shortcut(0, text),
                CtrlShiftAction::SplitVertical
            );
        }
        for text in ["b", "B"] {
            assert_eq!(
                classify_ctrl_shift_shortcut(0, text),
                CtrlShiftAction::ToggleBroadcast
            );
        }
        for text in ["w", "W"] {
            assert_eq!(
                classify_ctrl_shift_shortcut(0, text),
                CtrlShiftAction::ClosePane
            );
        }
        for text in ["d", "D"] {
            assert_eq!(
                classify_ctrl_shift_shortcut(0, text),
                CtrlShiftAction::DetachSession
            );
        }
        assert_eq!(
            classify_ctrl_shift_shortcut(5, ""),
            CtrlShiftAction::FocusPane(FocusDir::Up)
        );
        assert_eq!(
            classify_ctrl_shift_shortcut(6, ""),
            CtrlShiftAction::FocusPane(FocusDir::Down)
        );
        assert_eq!(
            classify_ctrl_shift_shortcut(7, ""),
            CtrlShiftAction::FocusPane(FocusDir::Left)
        );
        assert_eq!(
            classify_ctrl_shift_shortcut(8, ""),
            CtrlShiftAction::FocusPane(FocusDir::Right)
        );
        for text in ["f", "F"] {
            assert_eq!(
                classify_ctrl_shift_shortcut(0, text),
                CtrlShiftAction::ToggleSearch
            );
        }
        assert_eq!(
            classify_ctrl_shift_shortcut(1, ""),
            CtrlShiftAction::ToggleZoom
        );
    }

    #[test]
    fn reserved_shortcut_layer_classifies_ctrl_shift_alt_arrows_and_zoom() {
        let cs = input::MOD_CTRL | input::MOD_SHIFT;
        let csa = input::MOD_CTRL | input::MOD_SHIFT | input::MOD_ALT;
        assert_eq!(
            classify_reserved_shortcut(1, "", cs),
            CtrlShiftAction::ToggleZoom
        );
        assert_eq!(
            classify_reserved_shortcut(5, "", csa),
            CtrlShiftAction::ResizePane(FocusDir::Up)
        );
        assert_eq!(
            classify_reserved_shortcut(6, "", csa),
            CtrlShiftAction::ResizePane(FocusDir::Down)
        );
        assert_eq!(
            classify_reserved_shortcut(7, "", csa),
            CtrlShiftAction::ResizePane(FocusDir::Left)
        );
        assert_eq!(
            classify_reserved_shortcut(8, "", csa),
            CtrlShiftAction::ResizePane(FocusDir::Right)
        );
        // Plain Ctrl+Alt+Arrows and Ctrl+Shift+Alt+letter must stay unclassified.
        assert_eq!(
            classify_reserved_shortcut(5, "", input::MOD_CTRL | input::MOD_ALT),
            CtrlShiftAction::None
        );
        assert_eq!(
            classify_reserved_shortcut(0, "a", csa),
            CtrlShiftAction::None
        );
        assert_eq!(
            classify_reserved_shortcut(1, "", csa),
            CtrlShiftAction::None
        );
        // Enter and Arrow specials all carry PS/2 scancodes for RDP key-up suppression.
        for special in [1, 5, 6, 7, 8] {
            assert!(
                input::char_to_ps2_scancode("", special).is_some(),
                "special {special} must have a PS/2 scancode for RDP suppression"
            );
        }
    }

    #[test]
    fn ctrl_shift_clipboard_and_unrelated_keys_stay_out_of_global_layer() {
        // Text-editing chords (Ctrl+Shift+C/V) stay terminal-only.
        for text in ["c", "C", "v", "V", "z", "Z"] {
            assert_eq!(classify_ctrl_shift_shortcut(0, text), CtrlShiftAction::None);
        }
        // Slint modifier tokens must never match any shortcut.
        for token in '\u{f}'..='\u{18}' {
            assert_eq!(
                classify_ctrl_shift_shortcut(0, &token.to_string()),
                CtrlShiftAction::None
            );
        }
        assert_eq!(classify_ctrl_shift_shortcut(9, ""), CtrlShiftAction::None);
    }
}
