//! Single source of truth for application keyboard shortcuts, dynamic
//! `Keymap`-backed UI projections, and the chord-agnostic global release latch.
//!
//! Delegates shortcut identities, chords, validation, and conflict rules to
//! `cm_core::keymap`, and projects active bindings onto Home (`launchpad-shortcuts`),
//! Settings (`SettingsShortcutItem`), Command Palette, `SessionActionsMenu`,
//! and hover tooltips. Compiled for both native and `wasm32` consumers.

use std::collections::BTreeSet;

pub use cm_core::{
    KeyChord, KeyToken, Keymap, ModifierFlags, ShortcutId, ShortcutScope, ShortcutValidationError,
    validate_safe_chord,
};
use slint::SharedString;

use crate::input;
use crate::{SettingsShortcutItem, ShortcutRefItem};

/// Built-in default shortcut string for `id`.
///
/// Matches `id.default_chord().to_string()` verbatim (enforced by unit tests)
/// while keeping a zero-allocation `const fn` signature for callers and tests.
#[must_use]
pub const fn shortcut_keys(id: ShortcutId) -> &'static str {
    match id {
        ShortcutId::CommandPalette => "Ctrl+K",
        ShortcutId::OpenSettings => "Ctrl+,",
        ShortcutId::NextTab => "Ctrl+Tab",
        ShortcutId::PrevTab => "Ctrl+Shift+Tab",
        ShortcutId::JumpToHome => "Ctrl+0",
        ShortcutId::NewTab => "Ctrl+Shift+T",
        ShortcutId::ToggleSidePanel => "Ctrl+Shift+E",
        ShortcutId::SplitRight => "Ctrl+Shift+\\",
        ShortcutId::SplitDown => "Ctrl+Shift+-",
        ShortcutId::ClosePane => "Ctrl+Shift+W",
        ShortcutId::DetachPane => "Ctrl+Shift+D",
        ShortcutId::BroadcastInput => "Ctrl+Shift+B",
        ShortcutId::ZoomPane => "Ctrl+Shift+Enter",
        ShortcutId::FocusPaneLeft => "Ctrl+Shift+Left",
        ShortcutId::FocusPaneRight => "Ctrl+Shift+Right",
        ShortcutId::FocusPaneUp => "Ctrl+Shift+Up",
        ShortcutId::FocusPaneDown => "Ctrl+Shift+Down",
        ShortcutId::ResizePaneLeft => "Ctrl+Shift+Alt+Left",
        ShortcutId::ResizePaneRight => "Ctrl+Shift+Alt+Right",
        ShortcutId::ResizePaneUp => "Ctrl+Shift+Alt+Up",
        ShortcutId::ResizePaneDown => "Ctrl+Shift+Alt+Down",
        ShortcutId::FindInTerminal => "Ctrl+Shift+F",
        ShortcutId::CopySelection => "Ctrl+Shift+C",
        ShortcutId::Paste => "Ctrl+Shift+V",
    }
}

/// Active display shortcut string for `id` from `keymap` (`""` when unbound).
#[must_use]
pub fn shortcut_keys_for(keymap: &Keymap, id: ShortcutId) -> String {
    keymap
        .get(id)
        .map_or_else(String::new, |chord| chord.to_string())
}

/// Returns `Some(0..=8)` when `chord` is the fixed, non-rebindable `Ctrl+1`..`Ctrl+9`
/// indexed tab jump family.
#[must_use]
pub(crate) const fn fixed_tab_index_digit(chord: KeyChord) -> Option<usize> {
    if chord.mods.bits() != ModifierFlags::CTRL.bits() {
        return None;
    }
    match chord.key {
        KeyToken::Digit1 => Some(0),
        KeyToken::Digit2 => Some(1),
        KeyToken::Digit3 => Some(2),
        KeyToken::Digit4 => Some(3),
        KeyToken::Digit5 => Some(4),
        KeyToken::Digit6 => Some(5),
        KeyToken::Digit7 => Some(6),
        KeyToken::Digit8 => Some(7),
        KeyToken::Digit9 => Some(8),
        _ => None,
    }
}

/// Build the Home (Launchpad) shortcut reference rows for the default keymap
/// with full desktop capabilities.
#[must_use]
pub fn home_shortcut_items() -> Vec<ShortcutRefItem> {
    home_shortcut_items_for_keymap(&Keymap::default(), true, true)
}

/// Build the Home (Launchpad) shortcut reference rows for the default keymap,
/// omitting native-only shortcuts when the active composition does not provide
/// detach or broadcast support.
#[must_use]
pub fn home_shortcut_items_for_capabilities(
    supports_detach: bool,
    supports_broadcast: bool,
) -> Vec<ShortcutRefItem> {
    home_shortcut_items_for_keymap(&Keymap::default(), supports_detach, supports_broadcast)
}

/// Build the Home (Launchpad) shortcut reference rows from a live `Keymap` and
/// active capability flags.
///
/// Summarizes uniform directional `FocusPane*` bindings as `"{M}+Arrows"` (e.g.
/// `"Ctrl+Shift+Arrows"` by default or `"Ctrl+Alt+Arrows"` if rebound uniformly)
/// and `"Switch tabs"` as `"{NextTab} / Ctrl+1-9"` (or `"Ctrl+1-9"` when
/// `NextTab` is unbound). Omits any optional entry whose binding is `None`.
#[must_use]
pub fn home_shortcut_items_for_keymap(
    keymap: &Keymap,
    supports_detach: bool,
    supports_broadcast: bool,
) -> Vec<ShortcutRefItem> {
    let mut items = Vec::with_capacity(12);
    let push_single = |items: &mut Vec<ShortcutRefItem>, label: &str, id: ShortcutId| {
        if let Some(chord) = keymap.get(id) {
            items.push(ShortcutRefItem {
                label: SharedString::from(label),
                shortcut: SharedString::from(chord.to_string()),
            });
        }
    };

    push_single(&mut items, "Command palette", ShortcutId::CommandPalette);
    push_single(&mut items, "Settings", ShortcutId::OpenSettings);
    push_single(&mut items, "New tab", ShortcutId::NewTab);
    push_single(&mut items, "Split right", ShortcutId::SplitRight);
    push_single(&mut items, "Split down", ShortcutId::SplitDown);

    if let Some(move_focus) = format_home_move_focus(keymap) {
        items.push(ShortcutRefItem {
            label: SharedString::from("Move focus"),
            shortcut: SharedString::from(move_focus),
        });
    }

    push_single(&mut items, "Close pane", ShortcutId::ClosePane);
    if supports_detach {
        push_single(&mut items, "Detach pane", ShortcutId::DetachPane);
    }
    if supports_broadcast {
        push_single(&mut items, "Broadcast input", ShortcutId::BroadcastInput);
    }
    push_single(&mut items, "Find in terminal", ShortcutId::FindInTerminal);

    let switch_tabs = match keymap.get(ShortcutId::NextTab) {
        Some(next_tab) => format!("{next_tab} / Ctrl+1-9"),
        None => "Ctrl+1-9".to_owned(),
    };
    items.push(ShortcutRefItem {
        label: SharedString::from("Switch tabs"),
        shortcut: SharedString::from(switch_tabs),
    });

    push_single(&mut items, "Toggle side panel", ShortcutId::ToggleSidePanel);

    items
}

fn format_home_move_focus(keymap: &Keymap) -> Option<String> {
    let left = keymap.get(ShortcutId::FocusPaneLeft);
    let right = keymap.get(ShortcutId::FocusPaneRight);
    let up = keymap.get(ShortcutId::FocusPaneUp);
    let down = keymap.get(ShortcutId::FocusPaneDown);

    if let (Some(l), Some(r), Some(u), Some(d)) = (left, right, up, down)
        && l.key == KeyToken::Left
        && r.key == KeyToken::Right
        && u.key == KeyToken::Up
        && d.key == KeyToken::Down
        && l.mods == r.mods
        && l.mods == u.mods
        && l.mods == d.mods
    {
        let prefix = format_modifier_prefix(l.mods);
        return Some(format!("{prefix}Arrows"));
    }

    let parts: Vec<String> = [left, right, up, down]
        .into_iter()
        .flatten()
        .map(|chord| chord.to_string())
        .collect();
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(" / "))
    }
}

fn format_modifier_prefix(mods: ModifierFlags) -> String {
    let mut out = String::new();
    if mods.ctrl() {
        out.push_str("Ctrl+");
    }
    if mods.shift() {
        out.push_str("Shift+");
    }
    if mods.alt() {
        out.push_str("Alt+");
    }
    out
}

/// Build the 24-element `SettingsShortcutItem` model indexed by
/// `ShortcutId::index()` for `SettingsPanel`.
#[must_use]
pub fn settings_shortcut_items(
    keymap: &Keymap,
    query: &str,
    detach_available: bool,
    broadcast_available: bool,
    error_for: Option<(ShortcutId, &str)>,
) -> Vec<SettingsShortcutItem> {
    ShortcutId::ALL
        .into_iter()
        .map(|id| {
            let binding = keymap.get(id);
            let keys = binding.map_or_else(|| "Unbound".to_owned(), |c| c.to_string());
            let error_text = error_for
                .filter(|(err_id, _)| *err_id == id)
                .map_or("", |(_, msg)| msg);
            let visible = crate::settings_search::shortcut_row_matches_query(
                id,
                keymap,
                query,
                detach_available,
                broadcast_available,
            );
            SettingsShortcutItem {
                id: id.index() as i32,
                action: SharedString::from(id.label()),
                keys: SharedString::from(keys),
                is_unbound: binding.is_none(),
                is_modified: keymap.is_modified(id),
                is_essential: id.is_essential(),
                visible,
                error_text: SharedString::from(error_text),
            }
        })
        .collect()
}

/// Chord-agnostic release-swallow latch shared by native (`controller`) and
/// browser (`application_ui`) global shortcut capture layers.
///
/// Tracks the physical PS/2 scancode(s) and modifier bitmask of any shortcut
/// consumed at the `global-shortcuts` / `CommandPalette` / overlay capture
/// layer so delayed `KeyReleased` events arriving *after* a 1 ms focus-return
/// timer refocuses `RdpSurface` are swallowed before reaching RDP.
#[derive(Debug, Default, Clone)]
pub(crate) struct GlobalShortcutReleaseLatch {
    swallowed_scancodes: BTreeSet<(u8, bool)>,
    swallowed_modifiers: i32,
    tab_nav_modifier_mask: i32,
    swallow_escape: bool,
}

impl GlobalShortcutReleaseLatch {
    const BINDABLE_MODS: i32 = input::MOD_CTRL | input::MOD_SHIFT | input::MOD_ALT;

    /// Arm release suppression for a consumed shortcut chord.
    pub(crate) fn arm_chord(&mut self, text: &str, special: i32, mods: i32, is_tab_nav: bool) {
        if let Some(scancode) = input::rdp_scancode_for_event(text, special, mods) {
            self.swallowed_scancodes.insert(scancode);
        }
        let bindable = mods & Self::BINDABLE_MODS;
        self.swallowed_modifiers |= bindable;
        if is_tab_nav && bindable != 0 {
            self.tab_nav_modifier_mask |= bindable;
        }
    }

    /// Arm single-shot `Escape` release suppression (e.g. after cancelling
    /// shortcut recording with `Esc`).
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn arm_escape(&mut self) {
        self.swallow_escape = true;
        self.swallowed_scancodes.insert((0x01, false));
    }

    /// Defensively clear stale latches when a fresh unrelated `KeyPressed`
    /// arrives (e.g. when a test or focus loss dropped earlier `KeyReleased`
    /// events — P14.13a rule).
    pub(crate) fn on_fresh_key_pressed(&mut self, text: &str, special: i32, mods: i32) {
        if special != 4 {
            self.swallow_escape = false;
            self.swallowed_scancodes.remove(&(0x01, false));
        }
        if self.tab_nav_modifier_mask != 0
            && (mods & self.tab_nav_modifier_mask) != self.tab_nav_modifier_mask
        {
            self.tab_nav_modifier_mask = 0;
        }
        if input::is_modifier_special(special) {
            let bit = input::modifier_bit_for_special(special);
            if (self.swallowed_modifiers & bit) == 0 && self.tab_nav_modifier_mask == 0 {
                self.swallowed_scancodes.clear();
                self.swallowed_modifiers = 0;
            }
            return;
        }
        let sc = input::rdp_scancode_for_event(text, special, mods);
        let is_same_swallowed_key = sc.is_some_and(|s| self.swallowed_scancodes.contains(&s));
        if !is_same_swallowed_key && self.tab_nav_modifier_mask == 0 {
            self.swallowed_scancodes.clear();
            self.swallowed_modifiers = 0;
        }
    }

    /// Disarm any pending release-swallow entry for a `KeyPressed` that was
    /// NOT consumed at the global capture layer (capture-pair invariant: if
    /// `KeyPressed` propagates to a child surface, its matching `KeyReleased`
    /// must also propagate to that surface rather than being swallowed).
    pub(crate) fn disarm_unconsumed_press(&mut self, text: &str, special: i32, mods: i32) {
        if special == 4 {
            self.swallow_escape = false;
            self.swallowed_scancodes.remove(&(0x01, false));
        }
        if input::is_modifier_special(special) {
            let bit = input::modifier_bit_for_special(special);
            self.swallowed_modifiers &= !bit;
            self.tab_nav_modifier_mask &= !bit;
            return;
        }
        if let Some(scancode) = input::rdp_scancode_for_event(text, special, mods) {
            self.swallowed_scancodes.remove(&scancode);
        }
    }

    /// Returns `true` when `tab_nav_modifier_mask` is still actively held.
    #[must_use]
    pub(crate) const fn is_tab_nav_latched(&self) -> bool {
        self.tab_nav_modifier_mask != 0
    }

    /// Check and consume a `KeyReleased` event. Returns `true` if the release
    /// belongs to a swallowed chord/modifier and must be accepted at the
    /// capture layer instead of reaching a focused surface.
    pub(crate) fn on_key_released(&mut self, text: &str, special: i32, mods: i32) -> bool {
        if self.swallow_escape && special == 4 {
            self.swallow_escape = false;
            self.swallowed_scancodes.remove(&(0x01, false));
            return true;
        }
        if input::is_modifier_special(special) {
            let bit = input::modifier_bit_for_special(special);
            let mut swallowed = false;
            if (self.swallowed_modifiers & bit) != 0 {
                self.swallowed_modifiers &= !bit;
                swallowed = true;
            }
            if (self.tab_nav_modifier_mask & bit) != 0 {
                self.tab_nav_modifier_mask &= !bit;
                swallowed = true;
            }
            if self.tab_nav_modifier_mask != 0 {
                swallowed = true;
            }
            return swallowed;
        }
        if let Some(scancode) = input::rdp_scancode_for_event(text, special, mods)
            && self.swallowed_scancodes.remove(&scancode)
        {
            return true;
        }
        self.tab_nav_modifier_mask != 0
    }

    /// Clear every pending swallow latch.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn clear(&mut self) {
        self.swallowed_scancodes.clear();
        self.swallowed_modifiers = 0;
        self.tab_nav_modifier_mask = 0;
        self.swallow_escape = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_shortcut_keys_match_cm_core_defaults() {
        let defaults = Keymap::default();
        for id in ShortcutId::ALL {
            assert_eq!(
                shortcut_keys(id),
                id.default_chord().to_string(),
                "const shortcut_keys drifted from cm_core default for {id:?}"
            );
            assert_eq!(
                shortcut_keys_for(&defaults, id),
                id.default_chord().to_string()
            );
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
    fn home_shortcut_items_reflects_rebinds_uniform_arrows_and_unbinds() {
        let mut keymap = Keymap::default();
        keymap
            .bind(
                ShortcutId::SplitRight,
                KeyChord::new(ModifierFlags::CTRL | ModifierFlags::SHIFT, KeyToken::R),
            )
            .unwrap();
        // Uniformly rebind FocusPane* to Ctrl+Alt+Arrows.
        let ca = ModifierFlags::CTRL | ModifierFlags::ALT;
        keymap
            .bind(ShortcutId::FocusPaneLeft, KeyChord::new(ca, KeyToken::Left))
            .unwrap();
        keymap
            .bind(
                ShortcutId::FocusPaneRight,
                KeyChord::new(ca, KeyToken::Right),
            )
            .unwrap();
        keymap
            .bind(ShortcutId::FocusPaneUp, KeyChord::new(ca, KeyToken::Up))
            .unwrap();
        keymap
            .bind(ShortcutId::FocusPaneDown, KeyChord::new(ca, KeyToken::Down))
            .unwrap();
        // Unbind NextTab and DetachPane.
        keymap.unbind(ShortcutId::NextTab).unwrap();
        keymap.unbind(ShortcutId::DetachPane).unwrap();

        let items = home_shortcut_items_for_keymap(&keymap, true, true);
        let find = |label: &str| {
            items
                .iter()
                .find(|i| i.label.as_str() == label)
                .map(|i| i.shortcut.to_string())
        };
        assert_eq!(find("Split right").as_deref(), Some("Ctrl+Shift+R"));
        assert_eq!(find("Move focus").as_deref(), Some("Ctrl+Alt+Arrows"));
        assert_eq!(find("Switch tabs").as_deref(), Some("Ctrl+1-9"));
        assert_eq!(find("Detach pane"), None);

        // Unbind all FocusPane* -> Move focus row omitted completely.
        for id in [
            ShortcutId::FocusPaneLeft,
            ShortcutId::FocusPaneRight,
            ShortcutId::FocusPaneUp,
            ShortcutId::FocusPaneDown,
        ] {
            keymap.unbind(id).unwrap();
        }
        let items2 = home_shortcut_items_for_keymap(&keymap, true, true);
        assert!(!items2.iter().any(|i| i.label.as_str() == "Move focus"));
    }

    #[test]
    fn global_release_latch_swallows_rebound_chord_regardless_of_release_order() {
        let mut latch = GlobalShortcutReleaseLatch::default();
        // Simulate Ctrl+Shift+S firing and releasing Ctrl, then Shift, then unshifted 's'.
        latch.arm_chord("S", 0, input::MOD_CTRL | input::MOD_SHIFT, false);
        assert!(latch.on_key_released("", 29, input::MOD_SHIFT)); // LCtrl
        assert!(latch.on_key_released("", 27, 0)); // LShift
        assert!(latch.on_key_released("s", 0, 0)); // 's' (same scancode 0x1F)
        // Subsequent normal releases must pass through.
        assert!(!latch.on_key_released("s", 0, 0));
        assert!(!latch.on_key_released("", 29, 0));

        // Fresh unrelated KeyPressed clears stale latch entries defensively.
        latch.arm_chord("", 24, 0, false); // F10
        latch.on_fresh_key_pressed("a", 0, 0);
        assert!(!latch.on_key_released("", 24, 0));

        // Capture-pair invariant: when an armed key/modifier press is NOT consumed
        // (e.g. after Ctrl+K's releases were handled by CommandPalette outside
        // global-shortcuts), disarming lets its matching KeyReleased propagate.
        latch.arm_chord("k", 0, input::MOD_CTRL, false);
        latch.on_fresh_key_pressed("k", 0, 0);
        latch.disarm_unconsumed_press("k", 0, 0);
        assert!(!latch.on_key_released("k", 0, 0));
        latch.on_fresh_key_pressed("", 29, input::MOD_CTRL);
        latch.disarm_unconsumed_press("", 29, input::MOD_CTRL);
        assert!(!latch.on_key_released("", 29, 0));
    }
}
