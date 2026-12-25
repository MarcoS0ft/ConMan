//! Pure stateless search filtering and section indexing for `SettingsPanel`.
//!
//! Slint 1.17 markup has no substring-match primitive, so both native
//! (`controller::settings_ctl`) and WASM (`application_ui::preferences`) call
//! [`compute_settings_filter`] directly without borrowing any controller
//! `RefCell`, making re-entrancy structurally impossible.

use cm_core::{Keymap, ShortcutId, ShortcutScope};

use crate::SettingsFilterMask;

/// Stable 0-based section indices matching `SettingsPanel` section anchors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(i32)]
pub enum SettingsSection {
    Appearance = 0,
    Terminal = 1,
    Startup = 2,
    Updates = 3,
    Confirmations = 4,
    Security = 5,
    Rendering = 6,
    AgentMode = 7,
    ConfigFile = 8,
    About = 9,
    Shortcuts = 10,
}

fn matches_tokens(tokens: &[String], haystack: &str) -> bool {
    tokens.is_empty() || tokens.iter().all(|tok| haystack.contains(tok.as_str()))
}

/// Returns `true` when the configurable shortcut row `id` is available under
/// the active capability flags and matches `query` (comparing against its
/// section keywords, human action label, and active chord string or `"unbound"`).
#[must_use]
pub fn shortcut_row_matches_query(
    id: ShortcutId,
    keymap: &Keymap,
    query: &str,
    detach_available: bool,
    broadcast_available: bool,
) -> bool {
    let available = match id {
        ShortcutId::DetachPane => detach_available,
        ShortcutId::BroadcastInput => broadcast_available,
        _ => true,
    };
    if !available {
        return false;
    }
    let tokens: Vec<String> = query
        .split_ascii_whitespace()
        .map(str::to_ascii_lowercase)
        .collect();
    if tokens.is_empty() {
        return true;
    }
    let scope_words = match id.scope() {
        ShortcutScope::Global | ShortcutScope::TabNavigation => "global switch tab",
        _ => "app session",
    };
    let binding_str = keymap.get(id).map_or_else(
        || "unbound".to_owned(),
        |c| c.to_string().to_ascii_lowercase(),
    );
    let haystack = format!(
        "keyboard shortcuts keymap hotkeys {scope_words} {} {} {}",
        id.label().to_ascii_lowercase(),
        id.config_key(),
        binding_str
    );
    matches_tokens(&tokens, &haystack)
}

/// Compute the per-row and per-section visibility mask for `SettingsPanel`
/// using the built-in default [`Keymap`].
#[must_use]
pub fn compute_settings_filter(
    query: &str,
    native_settings_available: bool,
    agent_mode_available: bool,
    detach_available: bool,
    broadcast_available: bool,
) -> SettingsFilterMask {
    compute_settings_filter_with_keymap(
        query,
        native_settings_available,
        agent_mode_available,
        detach_available,
        broadcast_available,
        &Keymap::default(),
    )
}

/// Compute the per-row and per-section visibility mask for `SettingsPanel`
/// using the active runtime [`Keymap`] so searching a newly rebound chord
/// (e.g. `"f11"`) finds its shortcut row live.
#[must_use]
pub fn compute_settings_filter_with_keymap(
    query: &str,
    native_settings_available: bool,
    agent_mode_available: bool,
    detach_available: bool,
    broadcast_available: bool,
    keymap: &Keymap,
) -> SettingsFilterMask {
    let tokens: Vec<String> = query
        .split_ascii_whitespace()
        .map(str::to_ascii_lowercase)
        .collect();

    let row_match = |available: bool, haystack: &str| -> bool {
        available && matches_tokens(&tokens, haystack)
    };

    // Appearance
    let row_theme = row_match(
        true,
        "appearance theme follows os by default dark light system color mode colour",
    );
    let row_accent = row_match(
        true,
        "appearance accent color colour presets live os accent swatch highlight",
    );
    let row_density = row_match(
        true,
        "appearance density row height and padding compact cosy spacing",
    );

    // Terminal
    let row_terminal_theme = row_match(
        true,
        "terminal color colour scheme independent from the application theme dark terminal light terminal palette",
    );
    let row_font_family = row_match(
        native_settings_available,
        "terminal font family monospace typeface jetbrains",
    );
    let row_font_size = row_match(true, "terminal font size monospace size pt text scale");
    let row_shell_path = row_match(
        native_settings_available,
        "terminal default shell executable path os default bash zsh pwsh cmd",
    );
    let row_shell_args = row_match(
        native_settings_available,
        "terminal shell arguments args flags parameters",
    );
    let row_shell_cwd = row_match(
        native_settings_available,
        "terminal working directory cwd empty defaults to the user home directory",
    );
    let row_scrollback = row_match(
        true,
        "terminal scrollback limit lines history 64 mib buffer",
    );
    let row_always_scrollbar = row_match(
        true,
        "terminal always show terminal scrollbar keeps a subtle scrollbar visible when history is available fade",
    );
    let row_plain_copy_paste = row_match(
        true,
        "terminal enable ctrl+c ctrl+v aliases copies only when text is selected interrupt clipboard copy paste",
    );
    let row_copy_on_select = row_match(
        true,
        "terminal copy on selection copies when selection finishes clipboard",
    );

    // Startup
    let row_startup_behavior = row_match(
        native_settings_available,
        "startup on launch what to do when conman opens clean start restore last session boot",
    );

    // Updates
    let row_updates_status = row_match(
        native_settings_available,
        "updates software updates check for updates now download restart installer release",
    );
    let row_auto_check_updates = row_match(
        native_settings_available,
        "updates check for updates automatically automatic",
    );
    let row_auto_download_updates = row_match(
        native_settings_available,
        "updates download updates automatically automatic",
    );
    let row_update_channel = row_match(
        native_settings_available,
        "updates release channel stable dev",
    );

    // Confirmations
    let row_confirm_close_tab = row_match(
        true,
        "confirmations confirm closing active sessions ask before closing or disconnecting a tab or pane with an active connection prompt warning",
    );
    let row_confirm_quit = row_match(
        native_settings_available,
        "confirmations confirm quitting with active connections quit exit prompt warning",
    );

    // Security
    let row_auto_accept_ssh = row_match(
        native_settings_available,
        "security auto-accept ssh host keys automatically trust and remember unknown or changed ssh host keys controlled networks tofu fingerprint known_hosts",
    );
    let row_auto_accept_rdp = row_match(
        native_settings_available,
        "security auto-accept rdp certificates automatically trust and remember untrusted invalid-for-host expired or changed rdp certificates controlled networks tls cert",
    );

    // Rendering
    let row_render_backend = row_match(
        native_settings_available,
        "rendering renderer applied on restart auto software hardware detects a working gpu safe fallback accelerated skia opengl wgpu",
    );

    // Agent mode
    let row_agent_mode_enable = row_match(
        agent_mode_available,
        "agent mode automation enable agent mode lets an ai agent connect over mcp loopback only drive this app restart",
    );
    let row_agent_mode_scopes = row_match(
        agent_mode_available,
        "agent mode automation granted scopes read write execute mcp inspect click type open remote sessions broadcast",
    );
    let row_agent_mode_endpoint = row_match(
        agent_mode_available,
        "agent mode automation listening on loopback only endpoint port mcp",
    );

    // Configuration file
    let row_config_actions = row_match(
        native_settings_available,
        "configuration file preferences are stored in an editable conman.ini text file open config reload disk",
    );

    // About
    let row_about = row_match(
        true,
        "about connection manager version build details copy build details diagnostics",
    );

    // Keyboard shortcuts: matches when any capability-available shortcut row
    // (including its live bound chord) or the fixed Ctrl+1-9 reference row matches.
    let row_shortcut_fixed_tabs = row_match(
        true,
        "keyboard shortcuts keymap hotkeys global ctrl+1-9 ctrl 1-9 jump to connection n switch tab",
    );
    let row_shortcuts_app = ShortcutId::ALL
        .into_iter()
        .filter(|id| {
            !matches!(
                id.scope(),
                ShortcutScope::Global | ShortcutScope::TabNavigation
            )
        })
        .any(|id| {
            shortcut_row_matches_query(id, keymap, query, detach_available, broadcast_available)
        });
    let row_shortcuts_global = row_shortcut_fixed_tabs
        || ShortcutId::ALL
            .into_iter()
            .filter(|id| {
                matches!(
                    id.scope(),
                    ShortcutScope::Global | ShortcutScope::TabNavigation
                )
            })
            .any(|id| {
                shortcut_row_matches_query(id, keymap, query, detach_available, broadcast_available)
            });
    let row_shortcuts = row_shortcuts_app || row_shortcuts_global;

    let sec_appearance = row_theme || row_accent || row_density;
    let sec_terminal = row_terminal_theme
        || row_font_family
        || row_font_size
        || row_shell_path
        || row_shell_args
        || row_shell_cwd
        || row_scrollback
        || row_always_scrollbar
        || row_plain_copy_paste
        || row_copy_on_select;
    let sec_startup = row_startup_behavior;
    let sec_updates = row_updates_status
        || row_auto_check_updates
        || row_auto_download_updates
        || row_update_channel;
    let sec_confirmations = row_confirm_close_tab || row_confirm_quit;
    let sec_security = row_auto_accept_ssh || row_auto_accept_rdp;
    let sec_rendering = row_render_backend;
    let sec_agent_mode = row_agent_mode_enable || row_agent_mode_scopes || row_agent_mode_endpoint;
    let sec_config_file = row_config_actions;
    let sec_about = row_about;
    let sec_shortcuts = row_shortcuts;

    let any_match = sec_appearance
        || sec_terminal
        || sec_startup
        || sec_updates
        || sec_confirmations
        || sec_security
        || sec_rendering
        || sec_agent_mode
        || sec_config_file
        || sec_about
        || sec_shortcuts;

    SettingsFilterMask {
        any_match,
        sec_appearance,
        sec_terminal,
        sec_startup,
        sec_updates,
        sec_confirmations,
        sec_security,
        sec_rendering,
        sec_agent_mode,
        sec_config_file,
        sec_about,
        sec_shortcuts,
        row_theme,
        row_accent,
        row_density,
        row_terminal_theme,
        row_font_family,
        row_font_size,
        row_shell_path,
        row_shell_args,
        row_shell_cwd,
        row_scrollback,
        row_always_scrollbar,
        row_plain_copy_paste,
        row_copy_on_select,
        row_startup_behavior,
        row_updates_status,
        row_auto_check_updates,
        row_auto_download_updates,
        row_update_channel,
        row_confirm_close_tab,
        row_confirm_quit,
        row_auto_accept_ssh,
        row_auto_accept_rdp,
        row_render_backend,
        row_agent_mode_enable,
        row_agent_mode_endpoint,
        row_agent_mode_scopes,
        row_config_actions,
        row_about,
        row_shortcuts,
        row_shortcuts_app,
        row_shortcuts_global,
        row_shortcut_fixed_tabs,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_query_matches_all_available_sections_and_rows() {
        let full = compute_settings_filter("", true, true, true, true);
        assert!(full.any_match);
        assert!(full.sec_appearance && full.row_theme && full.row_accent && full.row_density);
        assert!(full.sec_terminal && full.row_font_family && full.row_shell_path);
        assert!(full.sec_startup && full.sec_updates && full.sec_confirmations);
        assert!(full.sec_security && full.sec_rendering && full.sec_agent_mode);
        assert!(full.sec_config_file && full.sec_about && full.sec_shortcuts);

        let browser = compute_settings_filter("   ", false, false, false, false);
        assert!(browser.any_match);
        assert!(browser.sec_appearance && browser.sec_terminal && browser.sec_confirmations);
        assert!(browser.sec_about && browser.sec_shortcuts);
        assert!(!browser.sec_startup && !browser.sec_updates && !browser.sec_security);
        assert!(!browser.sec_rendering && !browser.sec_agent_mode && !browser.sec_config_file);
        assert!(!browser.row_font_family && !browser.row_shell_path && !browser.row_confirm_quit);
    }

    #[test]
    fn multi_token_search_matches_label_and_helper_text() {
        let padding = compute_settings_filter("padding", true, true, true, true);
        assert!(padding.any_match);
        assert!(padding.sec_appearance);
        assert!(padding.row_density);
        assert!(!padding.row_theme);
        assert!(!padding.sec_terminal);

        let host_key = compute_settings_filter("HOST   key", true, true, true, true);
        assert!(host_key.any_match);
        assert!(host_key.sec_security);
        assert!(host_key.row_auto_accept_ssh);
        assert!(!host_key.row_auto_accept_rdp);
        assert!(!host_key.sec_appearance);

        let config = compute_settings_filter("conman.ini", true, true, true, true);
        assert!(config.any_match);
        assert!(config.sec_config_file);
        assert!(config.row_config_actions);
        assert!(!config.sec_terminal);

        let none = compute_settings_filter("zzzz-no-such-setting", true, true, true, true);
        assert!(!none.any_match);
        assert!(!none.sec_appearance && !none.sec_terminal && !none.sec_shortcuts);
    }

    #[test]
    fn capability_gating_prevents_hidden_rows_from_matching() {
        let wasm_host_key = compute_settings_filter("host key", false, false, false, false);
        assert!(!wasm_host_key.any_match);
        assert!(!wasm_host_key.sec_security);

        let no_agent_mcp = compute_settings_filter("mcp", true, false, true, true);
        assert!(!no_agent_mcp.any_match);
        assert!(!no_agent_mcp.sec_agent_mode);

        let with_agent_mcp = compute_settings_filter("mcp", true, true, true, true);
        assert!(with_agent_mcp.any_match);
        assert!(with_agent_mcp.sec_agent_mode);
        assert!(with_agent_mcp.row_agent_mode_enable);
        assert!(with_agent_mcp.row_agent_mode_scopes);
    }

    #[test]
    fn shortcut_detach_and_broadcast_tokens_follow_capability_flags() {
        // Browser: neither detach nor broadcast available -> no matches at all.
        let browser_detach = compute_settings_filter("detach", false, false, false, false);
        assert!(!browser_detach.any_match);
        assert!(!browser_detach.row_shortcuts);

        let browser_broadcast = compute_settings_filter("broadcast", false, false, false, false);
        assert!(!browser_broadcast.any_match);
        assert!(!browser_broadcast.row_shortcuts);

        // Detach only.
        let detach_only_d = compute_settings_filter("detach", false, false, true, false);
        assert!(detach_only_d.any_match && detach_only_d.row_shortcuts);
        let detach_only_b = compute_settings_filter("broadcast", false, false, true, false);
        assert!(!detach_only_b.any_match && !detach_only_b.row_shortcuts);

        // Broadcast only.
        let bc_only_d = compute_settings_filter("detach", false, false, false, true);
        assert!(!bc_only_d.any_match && !bc_only_d.row_shortcuts);
        let bc_only_b = compute_settings_filter("broadcast", false, false, false, true);
        assert!(bc_only_b.any_match && bc_only_b.row_shortcuts);

        // Native: both available.
        let native_d = compute_settings_filter("detach", true, false, true, true);
        assert!(native_d.any_match && native_d.row_shortcuts);
        let native_b = compute_settings_filter("broadcast", true, false, true, true);
        assert!(native_b.any_match && native_b.row_shortcuts);

        // Agent-mode broadcast scope stays independent of shortcut broadcast gating.
        let agent_only_b = compute_settings_filter("broadcast", true, true, false, false);
        assert!(agent_only_b.any_match);
        assert!(agent_only_b.row_agent_mode_scopes);
        assert!(!agent_only_b.row_shortcuts);
    }

    #[test]
    fn shortcut_subheaders_and_fixed_tabs_filter_independently() {
        let mut keymap = Keymap::default();
        keymap
            .bind(
                ShortcutId::ZoomPane,
                cm_core::KeyChord::new(cm_core::ModifierFlags::NONE, cm_core::KeyToken::F11),
            )
            .unwrap();

        let f11 = compute_settings_filter_with_keymap("f11", true, false, true, true, &keymap);
        assert!(f11.sec_shortcuts && f11.row_shortcuts);
        assert!(f11.row_shortcuts_app);
        assert!(!f11.row_shortcuts_global);
        assert!(!f11.row_shortcut_fixed_tabs);

        let split_right =
            compute_settings_filter_with_keymap("split right", true, false, true, true, &keymap);
        assert!(split_right.row_shortcuts_app);
        assert!(!split_right.row_shortcuts_global);
        assert!(!split_right.row_shortcut_fixed_tabs);

        let fixed_tabs =
            compute_settings_filter_with_keymap("ctrl+1-9", true, false, true, true, &keymap);
        assert!(!fixed_tabs.row_shortcuts_app);
        assert!(fixed_tabs.row_shortcuts_global);
        assert!(fixed_tabs.row_shortcut_fixed_tabs);
    }
}
