//! Typed application preferences and machine-local state.
//!
//! User preferences are stored in the editable `conman.ini` document via
//! [`AppConfigStore`]. Machine/runtime state is deliberately separate and is
//! stored via [`AppStateRepository`]. Connection data and credentials do not
//! cross either boundary.

use crate::error::{AppConfigError, LayoutError, RepositoryError};
use crate::ids::ConnectionId;
use crate::keymap::{Keymap, ShortcutId};
use crate::ports::{AppConfigStore, AppStateRepository};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt::{Display, Formatter};
use std::str::FromStr;

pub const DEFAULT_TERMINAL_FONT_FAMILY: &str = "JetBrainsMono Nerd Font Mono";
pub const MIN_FONT_SIZE: i32 = 6;
pub const MAX_FONT_SIZE: i32 = 72;
pub const DEFAULT_SCROLLBACK_LIMIT: usize = 10_000;
/// Maximum configurable terminal history ceiling in lines. Terminal sessions
/// also enforce a separate 64 MiB backing-store ceiling, so content-dense rows
/// may reach the memory ceiling before this line ceiling.
pub const MAX_SCROLLBACK_LIMIT: usize = 32_768;

macro_rules! string_enum {
    ($name:ident { $($variant:ident => $wire:literal),+ $(,)? }) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum $name { $($variant),+ }
        impl $name {
            pub const fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $wire),+ }
            }
        }
        impl Display for $name {
            fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
                f.write_str(self.as_str())
            }
        }
        impl FromStr for $name {
            type Err = &'static str;
            fn from_str(value: &str) -> Result<Self, Self::Err> {
                match value {
                    $($wire => Ok(Self::$variant),)+
                    _ => Err(concat!("unsupported ", stringify!($name), " value")),
                }
            }
        }
    };
}

string_enum!(ThemeMode { System => "system", Dark => "dark", Light => "light" });
string_enum!(AccentColor {
    Blue => "blue", Teal => "teal", Green => "green", Purple => "purple", System => "system"
});
string_enum!(Density { Compact => "compact", Cosy => "cosy" });
string_enum!(TerminalTheme { Dark => "dark", Light => "light" });
string_enum!(StartupBehavior { Clean => "clean", Restore => "restore" });
string_enum!(RendererBackend {
    Auto => "auto", Software => "software", Accelerated => "accelerated"
});
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateChannel {
    Stable,
    Dev,
}

impl UpdateChannel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Stable => "stable",
            Self::Dev => "dev",
        }
    }
}

impl Display for UpdateChannel {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for UpdateChannel {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "stable" => Ok(Self::Stable),
            "dev" => Ok(Self::Dev),
            _ => Err("unsupported UpdateChannel value"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ScopeSet {
    pub read: bool,
    pub write: bool,
    pub execute: bool,
}

impl ScopeSet {
    /// Runtime parsing is resilient. Strict config validation is provided by
    /// [`SettingKey::validate_value`].
    pub fn parse(csv: &str) -> Self {
        let mut scopes = Self::default();
        for token in csv.split(',').map(str::trim) {
            match token {
                "read" => scopes.read = true,
                "write" => scopes.write = true,
                "execute" => scopes.execute = true,
                _ => {}
            }
        }
        scopes
    }

    pub fn format(self) -> String {
        let mut parts = Vec::with_capacity(3);
        if self.read {
            parts.push("read");
        }
        if self.write {
            parts.push("write");
        }
        if self.execute {
            parts.push("execute");
        }
        parts.join(",")
    }

    fn validate(csv: &str) -> Result<(), &'static str> {
        if csv
            .split(',')
            .map(str::trim)
            .all(|token| token.is_empty() || matches!(token, "read" | "write" | "execute"))
        {
            Ok(())
        } else {
            Err("expected a comma-separated subset of read, write, execute")
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AutomationSettings {
    pub enabled: bool,
    pub scopes: ScopeSet,
}

/// Canonical known keys in `conman.ini`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SettingKey {
    Theme,
    AccentColor,
    Density,
    TerminalTheme,
    FontFamily,
    FontSize,
    ScrollbackLimit,
    AlwaysShowScrollbar,
    Command,
    CommandArgs,
    WorkingDirectory,
    Startup,
    RendererBackend,
    PlainCopyPasteShortcuts,
    CopyOnSelect,
    ConfirmCloseActiveTab,
    ConfirmQuitActiveConnections,
    AutoAcceptSshHostKeys,
    AutoAcceptRdpCertificates,
    AutoCheckUpdates,
    AutoDownloadUpdates,
    UpdateChannel,
    AutomationEnabled,
    AutomationScopes,
    Shortcut(ShortcutId),
}

pub const ALL_SETTING_KEYS: &[SettingKey] = &[
    SettingKey::Theme,
    SettingKey::AccentColor,
    SettingKey::Density,
    SettingKey::TerminalTheme,
    SettingKey::FontFamily,
    SettingKey::FontSize,
    SettingKey::ScrollbackLimit,
    SettingKey::AlwaysShowScrollbar,
    SettingKey::Command,
    SettingKey::CommandArgs,
    SettingKey::WorkingDirectory,
    SettingKey::Startup,
    SettingKey::RendererBackend,
    SettingKey::PlainCopyPasteShortcuts,
    SettingKey::CopyOnSelect,
    SettingKey::ConfirmCloseActiveTab,
    SettingKey::ConfirmQuitActiveConnections,
    SettingKey::AutoAcceptSshHostKeys,
    SettingKey::AutoAcceptRdpCertificates,
    SettingKey::AutoCheckUpdates,
    SettingKey::AutoDownloadUpdates,
    SettingKey::UpdateChannel,
    SettingKey::AutomationEnabled,
    SettingKey::AutomationScopes,
    SettingKey::Shortcut(ShortcutId::CommandPalette),
    SettingKey::Shortcut(ShortcutId::OpenSettings),
    SettingKey::Shortcut(ShortcutId::NextTab),
    SettingKey::Shortcut(ShortcutId::PrevTab),
    SettingKey::Shortcut(ShortcutId::JumpToHome),
    SettingKey::Shortcut(ShortcutId::NewTab),
    SettingKey::Shortcut(ShortcutId::ToggleSidePanel),
    SettingKey::Shortcut(ShortcutId::SplitRight),
    SettingKey::Shortcut(ShortcutId::SplitDown),
    SettingKey::Shortcut(ShortcutId::ClosePane),
    SettingKey::Shortcut(ShortcutId::DetachPane),
    SettingKey::Shortcut(ShortcutId::BroadcastInput),
    SettingKey::Shortcut(ShortcutId::ZoomPane),
    SettingKey::Shortcut(ShortcutId::FocusPaneLeft),
    SettingKey::Shortcut(ShortcutId::FocusPaneRight),
    SettingKey::Shortcut(ShortcutId::FocusPaneUp),
    SettingKey::Shortcut(ShortcutId::FocusPaneDown),
    SettingKey::Shortcut(ShortcutId::ResizePaneLeft),
    SettingKey::Shortcut(ShortcutId::ResizePaneRight),
    SettingKey::Shortcut(ShortcutId::ResizePaneUp),
    SettingKey::Shortcut(ShortcutId::ResizePaneDown),
    SettingKey::Shortcut(ShortcutId::FindInTerminal),
    SettingKey::Shortcut(ShortcutId::CopySelection),
    SettingKey::Shortcut(ShortcutId::Paste),
];

impl SettingKey {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Theme => "theme",
            Self::AccentColor => "accent-color",
            Self::Density => "density",
            Self::TerminalTheme => "terminal-theme",
            Self::FontFamily => "font-family",
            Self::FontSize => "font-size",
            Self::ScrollbackLimit => "scrollback-limit",
            Self::AlwaysShowScrollbar => "always-show-scrollbar",
            Self::Command => "command",
            Self::CommandArgs => "command-args",
            Self::WorkingDirectory => "working-directory",
            Self::Startup => "startup",
            Self::RendererBackend => "renderer-backend",
            Self::PlainCopyPasteShortcuts => "plain-copy-paste-shortcuts",
            Self::CopyOnSelect => "copy-on-select",
            Self::ConfirmCloseActiveTab => "confirm-close-active-tab",
            Self::ConfirmQuitActiveConnections => "confirm-quit-active-connections",
            Self::AutoAcceptSshHostKeys => "auto-accept-ssh-host-keys",
            Self::AutoAcceptRdpCertificates => "auto-accept-rdp-certificates",
            Self::AutoCheckUpdates => "auto-check-updates",
            Self::AutoDownloadUpdates => "auto-download-updates",
            Self::UpdateChannel => "update-channel",
            Self::AutomationEnabled => "automation-enabled",
            Self::AutomationScopes => "automation-scopes",
            Self::Shortcut(id) => id.config_key(),
        }
    }

    /// Empty means reset to the built-in default and is valid for every key.
    pub fn validate_value(self, value: &str) -> Result<(), AppConfigError> {
        if value.is_empty() {
            return Ok(());
        }
        let result: Result<(), String> = match self {
            Self::Theme => parse_enum::<ThemeMode>(value),
            Self::AccentColor => parse_enum::<AccentColor>(value),
            Self::Density => parse_enum::<Density>(value),
            Self::TerminalTheme => parse_enum::<TerminalTheme>(value),
            Self::Startup => parse_enum::<StartupBehavior>(value),
            Self::RendererBackend => parse_enum::<RendererBackend>(value),
            Self::FontSize => parse_range(value, MIN_FONT_SIZE as usize, MAX_FONT_SIZE as usize),
            Self::ScrollbackLimit => parse_range(value, 0, MAX_SCROLLBACK_LIMIT),
            Self::AlwaysShowScrollbar
            | Self::PlainCopyPasteShortcuts
            | Self::CopyOnSelect
            | Self::ConfirmCloseActiveTab
            | Self::ConfirmQuitActiveConnections
            | Self::AutoAcceptSshHostKeys
            | Self::AutoAcceptRdpCertificates
            | Self::AutoCheckUpdates
            | Self::AutoDownloadUpdates
            | Self::AutomationEnabled => parse_bool(value),
            Self::UpdateChannel => parse_enum::<UpdateChannel>(value),
            Self::AutomationScopes => ScopeSet::validate(value).map_err(str::to_owned),
            Self::Shortcut(id) => Keymap::parse_binding(id, value)
                .map(|_| ())
                .map_err(|error| error.to_string()),
            Self::FontFamily | Self::Command | Self::CommandArgs | Self::WorkingDirectory => Ok(()),
        };
        result.map_err(|message| AppConfigError::InvalidValue {
            key: self.as_str().to_owned(),
            message,
        })
    }
}

impl FromStr for SettingKey {
    type Err = ();
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        ALL_SETTING_KEYS
            .iter()
            .copied()
            .find(|key| key.as_str() == value)
            .ok_or(())
    }
}

fn parse_enum<T: FromStr>(value: &str) -> Result<(), String>
where
    T::Err: Display,
{
    value
        .parse::<T>()
        .map(|_| ())
        .map_err(|error| error.to_string())
}

fn parse_range(value: &str, min: usize, max: usize) -> Result<(), String> {
    let parsed = value
        .parse::<usize>()
        .map_err(|_| format!("expected an integer from {min} through {max}"))?;
    if (min..=max).contains(&parsed) {
        Ok(())
    } else {
        Err(format!("expected an integer from {min} through {max}"))
    }
}

fn parse_bool(value: &str) -> Result<(), String> {
    match value {
        "true" | "false" => Ok(()),
        _ => Err("expected true or false".to_owned()),
    }
}

/// Complete user-preference snapshot. It contains no machine-local UI state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppSettings {
    pub theme: ThemeMode,
    pub accent_color: AccentColor,
    pub density: Density,
    pub terminal_theme: TerminalTheme,
    pub font_family: String,
    pub font_size: i32,
    pub scrollback_limit: usize,
    pub always_show_scrollbar: bool,
    pub command: String,
    pub command_args: String,
    pub working_directory: String,
    pub startup: StartupBehavior,
    pub renderer_backend: RendererBackend,
    pub plain_copy_paste_shortcuts: bool,
    pub copy_on_select: bool,
    pub confirm_close_active_tab: bool,
    pub confirm_quit_active_connections: bool,
    pub auto_accept_ssh_host_keys: bool,
    pub auto_accept_rdp_certificates: bool,
    pub auto_check_updates: bool,
    pub auto_download_updates: bool,
    /// The raw user selection. `None` means use the channel implied by the
    /// running build, while `Some(Stable)` is an explicit stable selection.
    pub update_channel: Option<UpdateChannel>,
    pub automation: AutomationSettings,
    pub keymap: Keymap,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            theme: ThemeMode::System,
            accent_color: AccentColor::Blue,
            density: Density::Compact,
            terminal_theme: TerminalTheme::Dark,
            font_family: DEFAULT_TERMINAL_FONT_FAMILY.to_owned(),
            font_size: 14,
            scrollback_limit: DEFAULT_SCROLLBACK_LIMIT,
            always_show_scrollbar: true,
            command: String::new(),
            command_args: String::new(),
            working_directory: String::new(),
            startup: StartupBehavior::Clean,
            renderer_backend: RendererBackend::Auto,
            plain_copy_paste_shortcuts: true,
            copy_on_select: false,
            confirm_close_active_tab: true,
            confirm_quit_active_connections: true,
            auto_accept_ssh_host_keys: false,
            auto_accept_rdp_certificates: false,
            auto_check_updates: true,
            auto_download_updates: true,
            update_channel: None,
            automation: AutomationSettings::default(),
            keymap: Keymap::default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettingWarning {
    pub key: SettingKey,
    pub value: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedAppSettings {
    pub settings: AppSettings,
    pub warnings: Vec<SettingWarning>,
}

/// Typed facade over a line-preserving [`AppConfigStore`].
pub struct SettingsService<'a> {
    store: &'a dyn AppConfigStore,
}

impl std::fmt::Debug for SettingsService<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SettingsService").finish_non_exhaustive()
    }
}

impl<'a> SettingsService<'a> {
    pub fn new(store: &'a dyn AppConfigStore) -> Self {
        Self { store }
    }

    pub fn load(&self) -> Result<AppSettings, AppConfigError> {
        Ok(self.load_with_warnings()?.settings)
    }

    /// Invalid hand-edited values fall back independently and are returned as
    /// warnings so the caller can surface them without preventing startup.
    pub fn load_with_warnings(&self) -> Result<LoadedAppSettings, AppConfigError> {
        let mut s = AppSettings::default();
        let mut warnings = Vec::new();
        s.theme = self.read_parsed(SettingKey::Theme, s.theme, &mut warnings)?;
        s.accent_color =
            self.read_parsed(SettingKey::AccentColor, s.accent_color, &mut warnings)?;
        s.density = self.read_parsed(SettingKey::Density, s.density, &mut warnings)?;
        s.terminal_theme =
            self.read_parsed(SettingKey::TerminalTheme, s.terminal_theme, &mut warnings)?;
        s.font_family = self.read_string(SettingKey::FontFamily, &s.font_family)?;
        s.font_size = self.read_i32(
            SettingKey::FontSize,
            s.font_size,
            MIN_FONT_SIZE,
            MAX_FONT_SIZE,
            &mut warnings,
        )?;
        s.scrollback_limit = self.read_usize(
            SettingKey::ScrollbackLimit,
            s.scrollback_limit,
            MAX_SCROLLBACK_LIMIT,
            &mut warnings,
        )?;
        s.always_show_scrollbar = self.read_bool(
            SettingKey::AlwaysShowScrollbar,
            s.always_show_scrollbar,
            &mut warnings,
        )?;
        s.command = self.read_string(SettingKey::Command, &s.command)?;
        s.command_args = self.read_string(SettingKey::CommandArgs, &s.command_args)?;
        s.working_directory =
            self.read_string(SettingKey::WorkingDirectory, &s.working_directory)?;
        s.startup = self.read_parsed(SettingKey::Startup, s.startup, &mut warnings)?;
        s.renderer_backend = self.read_parsed(
            SettingKey::RendererBackend,
            s.renderer_backend,
            &mut warnings,
        )?;
        s.plain_copy_paste_shortcuts = self.read_bool(
            SettingKey::PlainCopyPasteShortcuts,
            s.plain_copy_paste_shortcuts,
            &mut warnings,
        )?;
        s.copy_on_select =
            self.read_bool(SettingKey::CopyOnSelect, s.copy_on_select, &mut warnings)?;
        s.confirm_close_active_tab = self.read_bool(
            SettingKey::ConfirmCloseActiveTab,
            s.confirm_close_active_tab,
            &mut warnings,
        )?;
        s.confirm_quit_active_connections = self.read_bool(
            SettingKey::ConfirmQuitActiveConnections,
            s.confirm_quit_active_connections,
            &mut warnings,
        )?;
        s.auto_accept_ssh_host_keys = self.read_bool(
            SettingKey::AutoAcceptSshHostKeys,
            s.auto_accept_ssh_host_keys,
            &mut warnings,
        )?;
        s.auto_accept_rdp_certificates = self.read_bool(
            SettingKey::AutoAcceptRdpCertificates,
            s.auto_accept_rdp_certificates,
            &mut warnings,
        )?;
        s.auto_check_updates = self.read_bool(
            SettingKey::AutoCheckUpdates,
            s.auto_check_updates,
            &mut warnings,
        )?;
        s.auto_download_updates = self.read_bool(
            SettingKey::AutoDownloadUpdates,
            s.auto_download_updates,
            &mut warnings,
        )?;
        s.update_channel = self.read_optional_parsed(SettingKey::UpdateChannel, &mut warnings)?;
        s.automation.enabled = self.read_bool(
            SettingKey::AutomationEnabled,
            s.automation.enabled,
            &mut warnings,
        )?;
        if let Some(raw) = self.raw(SettingKey::AutomationScopes)? {
            if let Err(message) = ScopeSet::validate(&raw) {
                warnings.push(warning(SettingKey::AutomationScopes, raw, message));
            } else {
                s.automation.scopes = ScopeSet::parse(&raw);
            }
        }
        let mut raw_shortcuts = Vec::with_capacity(ShortcutId::COUNT);
        for id in ShortcutId::ALL {
            raw_shortcuts.push((id, self.raw(SettingKey::Shortcut(id))?));
        }
        let (keymap, keymap_warnings) = Keymap::load_from_overrides(
            raw_shortcuts.iter().map(|(id, raw)| (*id, raw.as_deref())),
        );
        s.keymap = keymap;
        warnings.extend(keymap_warnings.into_iter().map(|item| SettingWarning {
            key: SettingKey::Shortcut(item.id),
            value: item.value,
            message: item.message,
        }));
        Ok(LoadedAppSettings {
            settings: s,
            warnings,
        })
    }

    /// Persist all known preferences as one atomic document update.
    ///
    /// Every value is validated before the store is called. The adapter then
    /// applies the complete batch under its own document mutation boundary, so
    /// neither validation nor I/O failure can expose a partially updated
    /// settings snapshot.
    pub fn save(&self, s: &AppSettings) -> Result<(), AppConfigError> {
        let values = serialize_settings(s);
        for (key, value) in &values {
            key.validate_value(value)?;
        }
        let raw_values = values
            .iter()
            .map(|(key, value)| (key.as_str(), value.as_str()))
            .collect::<Vec<_>>();
        self.store.set_values(&raw_values)
    }

    pub fn set(&self, key: SettingKey, value: &str) -> Result<(), AppConfigError> {
        key.validate_value(value)?;
        self.store.set_value(key.as_str(), value)
    }

    pub fn set_bool(&self, key: SettingKey, value: bool) -> Result<(), AppConfigError> {
        self.set(key, if value { "true" } else { "false" })
    }

    pub fn load_automation(&self) -> Result<AutomationSettings, AppConfigError> {
        Ok(self.load()?.automation)
    }

    fn raw(&self, key: SettingKey) -> Result<Option<String>, AppConfigError> {
        Ok(self
            .store
            .get_value(key.as_str())?
            .filter(|value| !value.is_empty()))
    }
    fn read_string(&self, key: SettingKey, default: &str) -> Result<String, AppConfigError> {
        Ok(self.raw(key)?.unwrap_or_else(|| default.to_owned()))
    }
    fn read_parsed<T: FromStr>(
        &self,
        key: SettingKey,
        default: T,
        warnings: &mut Vec<SettingWarning>,
    ) -> Result<T, AppConfigError>
    where
        T::Err: Display,
    {
        let Some(raw) = self.raw(key)? else {
            return Ok(default);
        };
        match raw.parse() {
            Ok(value) => Ok(value),
            Err(error) => {
                warnings.push(warning(key, raw, &error.to_string()));
                Ok(default)
            }
        }
    }

    fn read_optional_parsed<T: FromStr>(
        &self,
        key: SettingKey,
        warnings: &mut Vec<SettingWarning>,
    ) -> Result<Option<T>, AppConfigError>
    where
        T::Err: Display,
    {
        let Some(raw) = self.raw(key)? else {
            return Ok(None);
        };
        match raw.parse() {
            Ok(value) => Ok(Some(value)),
            Err(error) => {
                warnings.push(warning(key, raw, &error.to_string()));
                Ok(None)
            }
        }
    }

    fn read_bool(
        &self,
        key: SettingKey,
        default: bool,
        warnings: &mut Vec<SettingWarning>,
    ) -> Result<bool, AppConfigError> {
        let Some(raw) = self.raw(key)? else {
            return Ok(default);
        };
        match raw.as_str() {
            "true" => Ok(true),
            "false" => Ok(false),
            _ => {
                warnings.push(warning(key, raw, "expected true or false"));
                Ok(default)
            }
        }
    }
    fn read_i32(
        &self,
        key: SettingKey,
        default: i32,
        min: i32,
        max: i32,
        warnings: &mut Vec<SettingWarning>,
    ) -> Result<i32, AppConfigError> {
        let Some(raw) = self.raw(key)? else {
            return Ok(default);
        };
        match raw.parse::<i32>() {
            Ok(value) if (min..=max).contains(&value) => Ok(value),
            _ => {
                warnings.push(warning(key, raw, "integer is outside the supported range"));
                Ok(default)
            }
        }
    }
    fn read_usize(
        &self,
        key: SettingKey,
        default: usize,
        max: usize,
        warnings: &mut Vec<SettingWarning>,
    ) -> Result<usize, AppConfigError> {
        let Some(raw) = self.raw(key)? else {
            return Ok(default);
        };
        match raw.parse::<usize>() {
            Ok(value) if value <= max => Ok(value),
            _ => {
                warnings.push(warning(key, raw, "integer is outside the supported range"));
                Ok(default)
            }
        }
    }
}

fn serialize_settings(settings: &AppSettings) -> Vec<(SettingKey, String)> {
    let mut values = vec![
        (SettingKey::Theme, settings.theme.to_string()),
        (SettingKey::AccentColor, settings.accent_color.to_string()),
        (SettingKey::Density, settings.density.to_string()),
        (
            SettingKey::TerminalTheme,
            settings.terminal_theme.to_string(),
        ),
        (SettingKey::FontFamily, settings.font_family.clone()),
        (SettingKey::FontSize, settings.font_size.to_string()),
        (
            SettingKey::ScrollbackLimit,
            settings.scrollback_limit.to_string(),
        ),
        (
            SettingKey::AlwaysShowScrollbar,
            bool_wire(settings.always_show_scrollbar).to_owned(),
        ),
        (SettingKey::Command, settings.command.clone()),
        (SettingKey::CommandArgs, settings.command_args.clone()),
        (
            SettingKey::WorkingDirectory,
            settings.working_directory.clone(),
        ),
        (SettingKey::Startup, settings.startup.to_string()),
        (
            SettingKey::RendererBackend,
            settings.renderer_backend.to_string(),
        ),
        (
            SettingKey::PlainCopyPasteShortcuts,
            bool_wire(settings.plain_copy_paste_shortcuts).to_owned(),
        ),
        (
            SettingKey::CopyOnSelect,
            bool_wire(settings.copy_on_select).to_owned(),
        ),
        (
            SettingKey::ConfirmCloseActiveTab,
            bool_wire(settings.confirm_close_active_tab).to_owned(),
        ),
        (
            SettingKey::ConfirmQuitActiveConnections,
            bool_wire(settings.confirm_quit_active_connections).to_owned(),
        ),
        (
            SettingKey::AutoAcceptSshHostKeys,
            bool_wire(settings.auto_accept_ssh_host_keys).to_owned(),
        ),
        (
            SettingKey::AutoAcceptRdpCertificates,
            bool_wire(settings.auto_accept_rdp_certificates).to_owned(),
        ),
        (
            SettingKey::AutoCheckUpdates,
            bool_wire(settings.auto_check_updates).to_owned(),
        ),
        (
            SettingKey::AutoDownloadUpdates,
            bool_wire(settings.auto_download_updates).to_owned(),
        ),
        (
            SettingKey::UpdateChannel,
            settings
                .update_channel
                .map_or_else(String::new, |value| value.to_string()),
        ),
        (
            SettingKey::AutomationEnabled,
            bool_wire(settings.automation.enabled).to_owned(),
        ),
        (
            SettingKey::AutomationScopes,
            settings.automation.scopes.format(),
        ),
    ];
    for id in ShortcutId::ALL {
        values.push((
            SettingKey::Shortcut(id),
            settings.keymap.to_config_value(id),
        ));
    }
    values
}

fn warning(key: SettingKey, value: String, message: &str) -> SettingWarning {
    SettingWarning {
        key,
        value,
        message: message.to_owned(),
    }
}

// Machine-local keys are intentionally unrelated to public config keys.
pub const STATE_ACTIVE_PANEL: &str = "ui.active-panel";
pub const STATE_SIDEBAR_COLLAPSED: &str = "ui.sidebar-collapsed";
pub const STATE_SIDE_PANEL_WIDTH: &str = "ui.side-panel-width";
pub const STATE_FIRST_RUN_SEEDED: &str = "app.first-run-seeded";
pub const STATE_SESSION_TABS: &str = "session.tabs";
pub const STATE_SESSION_TABS_V2: &str = "session.tabs.v2";
pub const STATE_NAMED_LAYOUTS: &str = "layouts";
pub const STATE_RENDERER_PROBE_CACHE: &str = "render.probe-cache";

/// Maximum number of leaf panes permitted in a persisted layout tree.
pub const MAX_LAYOUT_PANES: usize = 6;
/// Maximum node depth permitted in a persisted layout tree (root `Leaf` = 1;
/// a 6-pane linear chain of 5 splits has depth 6).
pub const MAX_LAYOUT_DEPTH: usize = 6;
/// Minimum clamped split ratio for persisted pane trees.
pub const MIN_LAYOUT_SPLIT_RATIO: f32 = 0.15;
/// Maximum clamped split ratio for persisted pane trees.
pub const MAX_LAYOUT_SPLIT_RATIO: f32 = 0.85;
/// Maximum number of machine-local named layouts stored under [`STATE_NAMED_LAYOUTS`].
pub const MAX_NAMED_LAYOUTS: usize = 50;
/// Minimum trimmed character count for a named layout.
pub const NAMED_LAYOUT_NAME_MIN_CHARS: usize = 1;
/// Maximum trimmed character count for a named layout.
pub const NAMED_LAYOUT_NAME_MAX_CHARS: usize = 64;
/// Defensive upper bound on restored tabs in a [`SessionTabSnapshotV2`].
pub const MAX_SESSION_TABS: usize = 128;

/// Defensive byte ceiling for untrusted layout JSON payloads read from `app_state`.
const MAX_LAYOUT_STATE_JSON_BYTES: usize = 512 * 1024;
/// Hard node-visit ceiling for [`PaneTreeSnapshot::validate`] (a valid 6-leaf
/// full binary tree has at most 11 nodes).
const MAX_VALIDATE_STEPS: usize = 64;
/// Hard node-visit ceiling for bounded fallback leaf search on rejected trees.
const MAX_FALLBACK_SCAN_STEPS: usize = 1024;
/// Hard entry-scan ceiling when sanitizing stored `"layouts"` arrays.
const MAX_STORED_LAYOUT_SCAN: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppState {
    pub active_panel: i32,
    pub sidebar_collapsed: bool,
    pub side_panel_width: i32,
}

impl Default for AppState {
    fn default() -> Self {
        Self {
            active_panel: 0,
            sidebar_collapsed: false,
            side_panel_width: 252,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SessionTabEntry {
    Local,
    Connection(ConnectionId),
}

impl SessionTabEntry {
    /// Returns `true` when this entry can legally be restored (a local shell or
    /// a persisted positive [`ConnectionId`]).
    #[must_use]
    pub const fn is_valid(&self) -> bool {
        match self {
            Self::Local => true,
            Self::Connection(id) => id.get() > 0,
        }
    }

    /// Validates this entry, rejecting unsaved (`0`) or negative connection ids.
    pub fn validate(&self) -> Result<(), LayoutError> {
        match self {
            Self::Local => Ok(()),
            Self::Connection(id) if id.get() > 0 => Ok(()),
            Self::Connection(id) => Err(LayoutError::InvalidConnectionId(id.get())),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct SessionTabSnapshot {
    pub tabs: Vec<SessionTabEntry>,
    pub active: usize,
}

/// Split orientation for a [`PaneTreeSnapshot::Split`] node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SplitDir {
    /// Side-by-side split (first = left, second = right).
    Right,
    /// Stacked split (first = top, second = bottom).
    Down,
}

/// Neutral, serializable binary split tree describing a tab's pane arrangement.
///
/// Independent of `cm-session` so persistence stays in `cm-core`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum PaneTreeSnapshot {
    Leaf(SessionTabEntry),
    Split {
        dir: SplitDir,
        ratio: f32,
        first: Box<PaneTreeSnapshot>,
        second: Box<PaneTreeSnapshot>,
    },
}

impl PaneTreeSnapshot {
    /// Validates structural invariants without mutating the tree:
    /// - node depth `<= MAX_LAYOUT_DEPTH` (root `Leaf` has depth 1; a 6-pane
    ///   linear chain of 5 splits has depth 6),
    /// - leaf count in `1..=MAX_LAYOUT_PANES`,
    /// - every split `ratio` is finite (`ratio.is_finite()`),
    /// - every `SessionTabEntry::Connection(id)` has a positive persisted id.
    ///
    /// Finite ratios outside `MIN_LAYOUT_SPLIT_RATIO..=MAX_LAYOUT_SPLIT_RATIO`
    /// pass validation and are clamped by [`Self::sanitize`] /
    /// [`TabLayoutSnapshot::sanitize`].
    pub fn validate(&self) -> Result<(), LayoutError> {
        self.validate_and_count_leaves().map(|_| ())
    }

    fn validate_and_count_leaves(&self) -> Result<usize, LayoutError> {
        let mut stack: Vec<(&Self, usize)> = Vec::with_capacity(MAX_LAYOUT_DEPTH + 1);
        stack.push((self, 1));
        let mut leaves: usize = 0;

        for _ in 0..MAX_VALIDATE_STEPS {
            let Some((node, depth)) = stack.pop() else {
                break;
            };
            if depth > MAX_LAYOUT_DEPTH {
                return Err(LayoutError::DepthExceeded {
                    max: MAX_LAYOUT_DEPTH,
                });
            }
            match node {
                Self::Leaf(entry) => {
                    entry.validate()?;
                    leaves += 1;
                    if leaves > MAX_LAYOUT_PANES {
                        return Err(LayoutError::TooManyPanes {
                            max: MAX_LAYOUT_PANES,
                        });
                    }
                }
                Self::Split {
                    ratio,
                    first,
                    second,
                    ..
                } => {
                    if !ratio.is_finite() {
                        return Err(LayoutError::NonFiniteRatio);
                    }
                    let next_depth = depth + 1;
                    if next_depth > MAX_LAYOUT_DEPTH {
                        return Err(LayoutError::DepthExceeded {
                            max: MAX_LAYOUT_DEPTH,
                        });
                    }
                    // Push `second` then `first` for deterministic left-to-right pre-order.
                    stack.push((second.as_ref(), next_depth));
                    stack.push((first.as_ref(), next_depth));
                }
            }
        }

        if !stack.is_empty() || leaves == 0 {
            return Err(LayoutError::TooManyPanes {
                max: MAX_LAYOUT_PANES,
            });
        }
        Ok(leaves)
    }

    /// Bounded iterative pre-order search for the first valid [`SessionTabEntry`].
    #[must_use]
    pub fn first_valid_leaf(&self) -> Option<SessionTabEntry> {
        let mut stack: Vec<&Self> = Vec::with_capacity(MAX_LAYOUT_DEPTH + 1);
        stack.push(self);

        for _ in 0..MAX_FALLBACK_SCAN_STEPS {
            let Some(node) = stack.pop() else {
                break;
            };
            match node {
                Self::Leaf(entry) => {
                    if entry.is_valid() {
                        return Some(entry.clone());
                    }
                }
                Self::Split { first, second, .. } => {
                    stack.push(second.as_ref());
                    stack.push(first.as_ref());
                }
            }
        }
        None
    }

    /// Defensively sanitizes the pane tree per Memo P14.12 §2:
    /// - Valid trees preserve structure with every split ratio clamped into
    ///   `MIN_LAYOUT_SPLIT_RATIO..=MAX_LAYOUT_SPLIT_RATIO`.
    /// - Rejected trees fall back to their first valid leaf as a single pane.
    /// - Returns `None` if no valid leaf is found within bounded traversal.
    #[must_use]
    pub fn sanitize(&self) -> Option<Self> {
        if self.validate_and_count_leaves().is_ok()
            && let Some(clamped) = self.clone_clamped_validated()
        {
            return Some(clamped);
        }
        self.first_valid_leaf().map(Self::Leaf)
    }

    /// Iterative post-order copy of an already-validated tree with split ratios
    /// clamped into `MIN_LAYOUT_SPLIT_RATIO..=MAX_LAYOUT_SPLIT_RATIO`.
    fn clone_clamped_validated(&self) -> Option<Self> {
        enum Frame<'a> {
            Visit(&'a PaneTreeSnapshot),
            BuildSplit { dir: SplitDir, ratio: f32 },
        }

        let mut work: Vec<Frame<'_>> = Vec::with_capacity(MAX_LAYOUT_PANES * 2);
        let mut built: Vec<Self> = Vec::with_capacity(MAX_LAYOUT_PANES);
        work.push(Frame::Visit(self));

        for _ in 0..(MAX_VALIDATE_STEPS * 2) {
            let Some(frame) = work.pop() else {
                break;
            };
            match frame {
                Frame::Visit(Self::Leaf(entry)) => {
                    built.push(Self::Leaf(entry.clone()));
                }
                Frame::Visit(Self::Split {
                    dir,
                    ratio,
                    first,
                    second,
                }) => {
                    work.push(Frame::BuildSplit {
                        dir: *dir,
                        ratio: ratio.clamp(MIN_LAYOUT_SPLIT_RATIO, MAX_LAYOUT_SPLIT_RATIO),
                    });
                    work.push(Frame::Visit(second.as_ref()));
                    work.push(Frame::Visit(first.as_ref()));
                }
                Frame::BuildSplit { dir, ratio } => {
                    let second = Box::new(built.pop()?);
                    let first = Box::new(built.pop()?);
                    built.push(Self::Split {
                        dir,
                        ratio,
                        first,
                        second,
                    });
                }
            }
        }

        if work.is_empty() && built.len() == 1 {
            built.pop()
        } else {
            None
        }
    }
}

/// Serializable layout snapshot of a single tab (pane tree + focused leaf index).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TabLayoutSnapshot {
    pub panes: PaneTreeSnapshot,
    pub focused: usize,
}

impl TabLayoutSnapshot {
    /// Validates the pane tree and verifies `focused` is within `0..leaf_count`.
    pub fn validate(&self) -> Result<(), LayoutError> {
        let leaf_count = self.panes.validate_and_count_leaves()?;
        if self.focused >= leaf_count {
            return Err(LayoutError::FocusedOutOfRange {
                focused: self.focused,
                pane_count: leaf_count,
            });
        }
        Ok(())
    }

    /// Defensively sanitizes the tab layout:
    /// - Valid pane trees have finite ratios clamped into
    ///   `MIN_LAYOUT_SPLIT_RATIO..=MAX_LAYOUT_SPLIT_RATIO` and `focused`
    ///   clamped into `0..leaf_count`.
    /// - Rejected pane trees fall back to their first valid leaf as a
    ///   single-pane tab with `focused = 0`.
    /// - Returns `None` if no valid leaf exists.
    #[must_use]
    pub fn sanitize(&self) -> Option<Self> {
        if let Ok(leaf_count) = self.panes.validate_and_count_leaves()
            && let Some(panes) = self.panes.clone_clamped_validated()
        {
            let focused = self.focused.min(leaf_count.saturating_sub(1));
            return Some(Self { panes, focused });
        }
        self.panes.first_valid_leaf().map(|entry| Self {
            panes: PaneTreeSnapshot::Leaf(entry),
            focused: 0,
        })
    }
}

/// V2 session-restore snapshot capturing each open tab's split pane tree.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct SessionTabSnapshotV2 {
    pub tabs: Vec<TabLayoutSnapshot>,
    pub active: usize,
}

impl SessionTabSnapshotV2 {
    /// Validates tab count, every tab layout, and that `active` is in bounds
    /// (`0` when empty, `0..tabs.len()` otherwise).
    pub fn validate(&self) -> Result<(), LayoutError> {
        if self.tabs.len() > MAX_SESSION_TABS {
            return Err(LayoutError::TooManyTabs {
                max: MAX_SESSION_TABS,
            });
        }
        for tab in &self.tabs {
            tab.validate()?;
        }
        if self.tabs.is_empty() {
            if self.active != 0 {
                return Err(LayoutError::ActiveTabOutOfRange {
                    active: self.active,
                    tab_count: 0,
                });
            }
        } else if self.active >= self.tabs.len() {
            return Err(LayoutError::ActiveTabOutOfRange {
                active: self.active,
                tab_count: self.tabs.len(),
            });
        }
        Ok(())
    }

    /// Defensively sanitizes every tab, drops tabs with no valid leaf, caps
    /// tab count at [`MAX_SESSION_TABS`], and clamps `active` into
    /// `0..tabs.len()` (or `0` when empty).
    #[must_use]
    pub fn sanitize(&self) -> Self {
        let mut tabs = Vec::with_capacity(self.tabs.len().min(MAX_SESSION_TABS));
        for tab in self.tabs.iter().take(MAX_SESSION_TABS) {
            if let Some(sanitized) = tab.sanitize() {
                tabs.push(sanitized);
            }
        }
        let active = if tabs.is_empty() {
            0
        } else {
            self.active.min(tabs.len() - 1)
        };
        Self { tabs, active }
    }
}

/// Validates and trims a named layout identifier.
///
/// Trims leading/trailing whitespace, requires `1..=64` Unicode scalar values,
/// and rejects any control character or Unicode line/paragraph separator
/// (`\u{2028}`, `\u{2029}`).
pub fn validate_layout_name(raw: &str) -> Result<String, LayoutError> {
    let trimmed = raw.trim();
    let char_count = trimmed.chars().count();
    if char_count < NAMED_LAYOUT_NAME_MIN_CHARS {
        return Err(LayoutError::EmptyName);
    }
    if raw
        .chars()
        .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
    {
        return Err(LayoutError::InvalidNameChars);
    }
    if char_count > NAMED_LAYOUT_NAME_MAX_CHARS {
        return Err(LayoutError::NameTooLong {
            len: char_count,
            max: NAMED_LAYOUT_NAME_MAX_CHARS,
        });
    }
    Ok(trimmed.to_owned())
}

/// Machine-local saved tab layout stored under [`STATE_NAMED_LAYOUTS`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NamedLayout {
    pub name: String,
    pub tab: TabLayoutSnapshot,
}

impl NamedLayout {
    /// Validates the trimmed layout name and tab layout invariants.
    pub fn validate(&self) -> Result<(), LayoutError> {
        validate_layout_name(&self.name)?;
        self.tab.validate()?;
        Ok(())
    }

    /// Validates the layout and returns a normalized copy with trimmed name and
    /// split ratios clamped into `MIN_LAYOUT_SPLIT_RATIO..=MAX_LAYOUT_SPLIT_RATIO`.
    pub fn normalized(&self) -> Result<Self, LayoutError> {
        let name = validate_layout_name(&self.name)?;
        let leaf_count = self.tab.panes.validate_and_count_leaves()?;
        if self.tab.focused >= leaf_count {
            return Err(LayoutError::FocusedOutOfRange {
                focused: self.tab.focused,
                pane_count: leaf_count,
            });
        }
        let panes = self
            .tab
            .panes
            .clone_clamped_validated()
            .ok_or(LayoutError::TooManyPanes {
                max: MAX_LAYOUT_PANES,
            })?;
        Ok(Self {
            name,
            tab: TabLayoutSnapshot {
                panes,
                focused: self.tab.focused,
            },
        })
    }
}

pub struct AppStateService<'a> {
    repo: &'a dyn AppStateRepository,
}

impl std::fmt::Debug for AppStateService<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppStateService").finish_non_exhaustive()
    }
}

impl<'a> AppStateService<'a> {
    pub fn new(repo: &'a dyn AppStateRepository) -> Self {
        Self { repo }
    }
    pub fn load(&self) -> Result<AppState, RepositoryError> {
        let d = AppState::default();
        Ok(AppState {
            active_panel: self.read_i32(STATE_ACTIVE_PANEL, d.active_panel)?,
            sidebar_collapsed: self.read_bool(STATE_SIDEBAR_COLLAPSED, d.sidebar_collapsed)?,
            side_panel_width: self.read_i32(STATE_SIDE_PANEL_WIDTH, d.side_panel_width)?,
        })
    }
    pub fn save_active_panel(&self, value: i32) -> Result<(), RepositoryError> {
        self.repo.set_state(STATE_ACTIVE_PANEL, &value.to_string())
    }
    pub fn save_sidebar_collapsed(&self, value: bool) -> Result<(), RepositoryError> {
        self.repo
            .set_state(STATE_SIDEBAR_COLLAPSED, bool_wire(value))
    }
    pub fn save_side_panel_width(&self, value: i32) -> Result<(), RepositoryError> {
        self.repo
            .set_state(STATE_SIDE_PANEL_WIDTH, &value.to_string())
    }
    pub fn load_first_run_seeded(&self) -> Result<bool, RepositoryError> {
        self.read_bool(STATE_FIRST_RUN_SEEDED, false)
    }
    pub fn save_first_run_seeded(&self) -> Result<(), RepositoryError> {
        self.repo.set_state(STATE_FIRST_RUN_SEEDED, "true")
    }
    pub fn save_session_tabs(&self, snapshot: &SessionTabSnapshot) -> Result<(), RepositoryError> {
        let json = serde_json::to_string(snapshot)
            .map_err(|error| RepositoryError::Backend(error.to_string()))?;
        self.repo.set_state(STATE_SESSION_TABS, &json)
    }
    pub fn load_session_tabs(&self) -> Result<Option<SessionTabSnapshot>, RepositoryError> {
        let Some(raw) = self.repo.get_state(STATE_SESSION_TABS)? else {
            return Ok(None);
        };
        Ok(serde_json::from_str::<SessionTabSnapshot>(&raw)
            .ok()
            .filter(|snapshot| !snapshot.tabs.is_empty()))
    }
    /// Sanitizes and persists the V2 session-tab layout snapshot under
    /// [`STATE_SESSION_TABS_V2`] only (never writes legacy [`STATE_SESSION_TABS`]).
    pub fn save_session_tabs_v2(
        &self,
        snapshot: &SessionTabSnapshotV2,
    ) -> Result<(), RepositoryError> {
        let sanitized = snapshot.sanitize();
        let json = serde_json::to_string(&sanitized)
            .map_err(|error| RepositoryError::Backend(error.to_string()))?;
        self.repo.set_state(STATE_SESSION_TABS_V2, &json)
    }
    /// Loads the V2 session-tab layout snapshot defensively.
    ///
    /// Reads [`STATE_SESSION_TABS_V2`] first; if present, sanitizes per Memo
    /// P14.12 §2 and returns `None` when empty or corrupt. When
    /// [`STATE_SESSION_TABS_V2`] is absent, performs a one-time fallback read
    /// of legacy [`STATE_SESSION_TABS`], upgrading each entry into a
    /// single-leaf [`TabLayoutSnapshot`].
    pub fn load_session_tabs_v2(&self) -> Result<Option<SessionTabSnapshotV2>, RepositoryError> {
        if let Some(raw) = self.repo.get_state(STATE_SESSION_TABS_V2)? {
            if raw.len() > MAX_LAYOUT_STATE_JSON_BYTES {
                return Ok(None);
            }
            let Ok(parsed) = serde_json::from_str::<SessionTabSnapshotV2>(&raw) else {
                return Ok(None);
            };
            let sanitized = parsed.sanitize();
            return Ok((!sanitized.tabs.is_empty()).then_some(sanitized));
        }

        let Some(raw_v1) = self.repo.get_state(STATE_SESSION_TABS)? else {
            return Ok(None);
        };
        if raw_v1.len() > MAX_LAYOUT_STATE_JSON_BYTES {
            return Ok(None);
        }
        let Ok(v1) = serde_json::from_str::<SessionTabSnapshot>(&raw_v1) else {
            return Ok(None);
        };
        let upgraded = SessionTabSnapshotV2 {
            tabs: v1
                .tabs
                .into_iter()
                .take(MAX_SESSION_TABS)
                .map(|entry| TabLayoutSnapshot {
                    panes: PaneTreeSnapshot::Leaf(entry),
                    focused: 0,
                })
                .collect(),
            active: v1.active,
        }
        .sanitize();
        Ok((!upgraded.tabs.is_empty()).then_some(upgraded))
    }
    /// Loads all saved named layouts from [`STATE_NAMED_LAYOUTS`] defensively.
    ///
    /// Corrupt or oversized JSON returns an empty list. Valid arrays are
    /// sanitized per entry, deduplicated by trimmed name, and capped at
    /// [`MAX_NAMED_LAYOUTS`].
    pub fn list_named_layouts(&self) -> Result<Vec<NamedLayout>, RepositoryError> {
        let Some(raw) = self.repo.get_state(STATE_NAMED_LAYOUTS)? else {
            return Ok(Vec::new());
        };
        if raw.len() > MAX_LAYOUT_STATE_JSON_BYTES {
            return Ok(Vec::new());
        }
        let Ok(parsed) = serde_json::from_str::<Vec<NamedLayout>>(&raw) else {
            return Ok(Vec::new());
        };

        let mut seen = HashSet::with_capacity(parsed.len().min(MAX_NAMED_LAYOUTS));
        let mut out = Vec::with_capacity(parsed.len().min(MAX_NAMED_LAYOUTS));
        for entry in parsed.into_iter().take(MAX_STORED_LAYOUT_SCAN) {
            if out.len() >= MAX_NAMED_LAYOUTS {
                break;
            }
            let Ok(name) = validate_layout_name(&entry.name) else {
                continue;
            };
            if !seen.insert(name.clone()) {
                continue;
            }
            if let Some(tab) = entry.tab.sanitize() {
                out.push(NamedLayout { name, tab });
            }
        }
        Ok(out)
    }
    /// Validates and saves a named layout under [`STATE_NAMED_LAYOUTS`].
    ///
    /// When a layout with the same trimmed name already exists, returns
    /// [`LayoutError::DuplicateName`] if `overwrite == false`, or replaces it
    /// in place if `overwrite == true`. Refuses adding a new layout once
    /// [`MAX_NAMED_LAYOUTS`] are stored with [`LayoutError::LimitReached`].
    pub fn save_named_layout(
        &self,
        layout: NamedLayout,
        overwrite: bool,
    ) -> Result<(), LayoutError> {
        let normalized = layout.normalized()?;
        let mut layouts = self.list_named_layouts()?;
        if let Some(existing) = layouts.iter_mut().find(|item| item.name == normalized.name) {
            if !overwrite {
                return Err(LayoutError::DuplicateName(normalized.name));
            }
            *existing = normalized;
        } else {
            if layouts.len() >= MAX_NAMED_LAYOUTS {
                return Err(LayoutError::LimitReached {
                    max: MAX_NAMED_LAYOUTS,
                });
            }
            layouts.push(normalized);
        }
        self.write_named_layouts(&layouts)?;
        Ok(())
    }
    /// Renames an existing saved layout in place after validating `new_name`.
    ///
    /// Returns [`LayoutError::NotFound`] when `old_name` does not exist and
    /// [`LayoutError::DuplicateName`] when `new_name` collides with another
    /// saved layout.
    pub fn rename_named_layout(&self, old_name: &str, new_name: &str) -> Result<(), LayoutError> {
        let new_trimmed = validate_layout_name(new_name)?;
        let old_trimmed = old_name.trim();
        let mut layouts = self.list_named_layouts()?;
        let Some(idx) = layouts.iter().position(|item| item.name == old_trimmed) else {
            return Err(LayoutError::NotFound(old_trimmed.to_owned()));
        };
        if layouts
            .iter()
            .enumerate()
            .any(|(i, item)| i != idx && item.name == new_trimmed)
        {
            return Err(LayoutError::DuplicateName(new_trimmed));
        }
        layouts[idx].name = new_trimmed;
        self.write_named_layouts(&layouts)?;
        Ok(())
    }
    /// Deletes the saved layout with trimmed name `name`.
    ///
    /// Returns `Ok(true)` if an entry was removed, or `Ok(false)` when no
    /// matching layout existed.
    pub fn delete_named_layout(&self, name: &str) -> Result<bool, LayoutError> {
        let trimmed = name.trim();
        let mut layouts = self.list_named_layouts()?;
        let Some(idx) = layouts.iter().position(|item| item.name == trimmed) else {
            return Ok(false);
        };
        layouts.remove(idx);
        self.write_named_layouts(&layouts)?;
        Ok(true)
    }
    fn write_named_layouts(&self, layouts: &[NamedLayout]) -> Result<(), RepositoryError> {
        let json = serde_json::to_string(layouts)
            .map_err(|error| RepositoryError::Backend(error.to_string()))?;
        self.repo.set_state(STATE_NAMED_LAYOUTS, &json)
    }
    pub fn load_renderer_probe_cache(&self) -> Result<Option<RendererBackend>, RepositoryError> {
        Ok(self
            .repo
            .get_state(STATE_RENDERER_PROBE_CACHE)?
            .and_then(|raw| raw.parse().ok())
            .filter(|value| *value != RendererBackend::Auto))
    }
    pub fn save_renderer_probe_cache(
        &self,
        backend: RendererBackend,
    ) -> Result<(), RepositoryError> {
        if backend == RendererBackend::Auto {
            self.clear_renderer_probe_cache()
        } else {
            self.repo
                .set_state(STATE_RENDERER_PROBE_CACHE, backend.as_str())
        }
    }
    pub fn clear_renderer_probe_cache(&self) -> Result<(), RepositoryError> {
        self.repo.delete_state(STATE_RENDERER_PROBE_CACHE)
    }
    fn read_i32(&self, key: &str, default: i32) -> Result<i32, RepositoryError> {
        Ok(self
            .repo
            .get_state(key)?
            .and_then(|raw| raw.parse().ok())
            .unwrap_or(default))
    }
    fn read_bool(&self, key: &str, default: bool) -> Result<bool, RepositoryError> {
        Ok(self
            .repo
            .get_state(key)?
            .and_then(|raw| match raw.as_str() {
                "true" => Some(true),
                "false" => Some(false),
                _ => None,
            })
            .unwrap_or(default))
    }
}

fn bool_wire(value: bool) -> &'static str {
    if value { "true" } else { "false" }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::Mutex;

    #[derive(Default)]
    struct MemoryConfig(Mutex<HashMap<String, String>>);
    impl AppConfigStore for MemoryConfig {
        fn get_value(&self, key: &str) -> Result<Option<String>, AppConfigError> {
            Ok(self.0.lock().unwrap().get(key).cloned())
        }
        fn set_value(&self, key: &str, value: &str) -> Result<(), AppConfigError> {
            self.0.lock().unwrap().insert(key.into(), value.into());
            Ok(())
        }
        fn set_values(&self, values: &[(&str, &str)]) -> Result<(), AppConfigError> {
            let mut stored = self.0.lock().unwrap();
            for (key, value) in values {
                stored.insert((*key).to_owned(), (*value).to_owned());
            }
            Ok(())
        }
        fn document_text(&self) -> Result<String, AppConfigError> {
            Ok(String::new())
        }
        fn replace_document(&self, _document: &str) -> Result<(), AppConfigError> {
            Ok(())
        }
    }

    #[derive(Default)]
    struct MemoryState(Mutex<HashMap<String, String>>);
    impl AppStateRepository for MemoryState {
        fn get_state(&self, key: &str) -> Result<Option<String>, RepositoryError> {
            Ok(self.0.lock().unwrap().get(key).cloned())
        }
        fn set_state(&self, key: &str, value: &str) -> Result<(), RepositoryError> {
            self.0.lock().unwrap().insert(key.into(), value.into());
            Ok(())
        }
        fn delete_state(&self, key: &str) -> Result<(), RepositoryError> {
            self.0.lock().unwrap().remove(key);
            Ok(())
        }
    }

    #[test]
    fn product_defaults_are_pinned() {
        let settings = AppSettings::default();
        assert_eq!(settings.theme, ThemeMode::System);
        assert_eq!(settings.accent_color, AccentColor::Blue);
        assert_eq!(settings.density, Density::Compact);
        assert_eq!(settings.terminal_theme, TerminalTheme::Dark);
        assert_eq!(settings.font_size, 14);
        assert_eq!(settings.scrollback_limit, 10_000);
        assert!(settings.always_show_scrollbar);
        assert!(settings.plain_copy_paste_shortcuts);
        assert!(!settings.copy_on_select);
        assert!(settings.confirm_close_active_tab);
        assert!(settings.confirm_quit_active_connections);
        assert!(!settings.auto_accept_ssh_host_keys);
        assert!(!settings.auto_accept_rdp_certificates);
        assert!(settings.auto_check_updates);
        assert!(settings.auto_download_updates);
        assert_eq!(settings.update_channel, None);
        assert_eq!(settings.renderer_backend, RendererBackend::Auto);
        assert_eq!(settings.automation, AutomationSettings::default());
    }

    #[test]
    fn all_settings_round_trip_in_canonical_form() {
        let store = MemoryConfig::default();
        let service = SettingsService::new(&store);
        let mut keymap = Keymap::default();
        keymap
            .swap(ShortcutId::SplitRight, ShortcutId::SplitDown)
            .unwrap();
        keymap
            .bind(ShortcutId::ZoomPane, "F11".parse().unwrap())
            .unwrap();
        keymap.unbind(ShortcutId::DetachPane).unwrap();
        let expected = AppSettings {
            theme: ThemeMode::Dark,
            accent_color: AccentColor::Purple,
            density: Density::Cosy,
            terminal_theme: TerminalTheme::Light,
            font_family: "Cascadia Mono".into(),
            font_size: 21,
            scrollback_limit: 32_000,
            always_show_scrollbar: false,
            command: "pwsh.exe".into(),
            command_args: "-NoLogo".into(),
            working_directory: "C:\\work".into(),
            startup: StartupBehavior::Restore,
            renderer_backend: RendererBackend::Software,
            plain_copy_paste_shortcuts: false,
            copy_on_select: true,
            confirm_close_active_tab: false,
            confirm_quit_active_connections: false,
            auto_accept_ssh_host_keys: true,
            auto_accept_rdp_certificates: true,
            auto_check_updates: false,
            auto_download_updates: false,
            update_channel: Some(UpdateChannel::Dev),
            automation: AutomationSettings {
                enabled: true,
                scopes: ScopeSet {
                    read: true,
                    write: false,
                    execute: true,
                },
            },
            keymap,
        };
        service.save(&expected).unwrap();
        let loaded = service.load_with_warnings().unwrap();
        assert!(
            loaded.warnings.is_empty(),
            "warnings: {:?}",
            loaded.warnings
        );
        assert_eq!(loaded.settings, expected);
        assert_eq!(store.0.lock().unwrap()["automation-scopes"], "read,execute");
        assert_eq!(
            store.0.lock().unwrap()["shortcut-split-right"],
            "Ctrl+Shift+-"
        );
        assert_eq!(
            store.0.lock().unwrap()["shortcut-split-down"],
            "Ctrl+Shift+\\"
        );
        assert_eq!(store.0.lock().unwrap()["shortcut-zoom-pane"], "F11");
        assert_eq!(store.0.lock().unwrap()["shortcut-detach-pane"], "none");
    }

    #[test]
    fn shortcuts_two_pass_swap_and_conflict_warnings_through_settings_service() {
        let store = MemoryConfig::default();
        store
            .set_value("shortcut-split-right", "Ctrl+Shift+-")
            .unwrap();
        store
            .set_value("shortcut-split-down", "Ctrl+Shift+\\")
            .unwrap();
        let loaded = SettingsService::new(&store).load_with_warnings().unwrap();
        assert!(
            loaded.warnings.is_empty(),
            "warnings: {:?}",
            loaded.warnings
        );
        assert_eq!(
            loaded.settings.keymap.get(ShortcutId::SplitRight),
            Some("Ctrl+Shift+-".parse().unwrap())
        );
        assert_eq!(
            loaded.settings.keymap.get(ShortcutId::SplitDown),
            Some("Ctrl+Shift+\\".parse().unwrap())
        );

        // Now introduce a conflict + blocked chord + illegal unbind.
        store
            .set_value("shortcut-zoom-pane", "Ctrl+Shift+-")
            .unwrap();
        store.set_value("shortcut-paste", "Ctrl+C").unwrap();
        store.set_value("shortcut-command-palette", "none").unwrap();
        let loaded = SettingsService::new(&store).load_with_warnings().unwrap();
        assert_eq!(loaded.warnings.len(), 3);
        assert!(
            loaded
                .warnings
                .iter()
                .any(|w| w.key == SettingKey::Shortcut(ShortcutId::ZoomPane)
                    && w.message.contains("Split right"))
        );
        assert!(
            loaded
                .warnings
                .iter()
                .any(|w| w.key == SettingKey::Shortcut(ShortcutId::Paste))
        );
        assert!(
            loaded
                .warnings
                .iter()
                .any(|w| w.key == SettingKey::Shortcut(ShortcutId::CommandPalette))
        );
        assert_eq!(
            loaded.settings.keymap.get(ShortcutId::CommandPalette),
            Some(ShortcutId::CommandPalette.default_chord())
        );
        assert_eq!(
            loaded.settings.keymap.get(ShortcutId::ZoomPane),
            Some(ShortcutId::ZoomPane.default_chord())
        );
        assert_eq!(
            loaded.settings.keymap.get(ShortcutId::Paste),
            Some(ShortcutId::Paste.default_chord())
        );

        // Lower-index A claiming B's default while B explicitly repeats its own
        // default keeps B bound and warns on A (both non-essential and essential).
        let own_store = MemoryConfig::default();
        own_store
            .set_value("shortcut-split-right", "Ctrl+Shift+-")
            .unwrap();
        own_store
            .set_value("shortcut-split-down", "Ctrl+Shift+-")
            .unwrap();
        own_store
            .set_value("shortcut-command-palette", "Ctrl+,")
            .unwrap();
        own_store
            .set_value("shortcut-open-settings", "Ctrl+,")
            .unwrap();
        let own_loaded = SettingsService::new(&own_store)
            .load_with_warnings()
            .unwrap();
        assert_eq!(own_loaded.warnings.len(), 2);
        assert!(
            own_loaded
                .warnings
                .iter()
                .any(|w| w.key == SettingKey::Shortcut(ShortcutId::SplitRight)
                    && w.message.contains("shortcut-split-down"))
        );
        assert!(own_loaded.warnings.iter().any(|w| w.key
            == SettingKey::Shortcut(ShortcutId::CommandPalette)
            && w.message.contains("shortcut-open-settings")));
        assert_eq!(
            own_loaded.settings.keymap.get(ShortcutId::SplitDown),
            Some("Ctrl+Shift+-".parse().unwrap())
        );
        assert_eq!(
            own_loaded.settings.keymap.get(ShortcutId::SplitRight),
            Some(ShortcutId::SplitRight.default_chord())
        );
        assert_eq!(
            own_loaded.settings.keymap.get(ShortcutId::OpenSettings),
            Some("Ctrl+,".parse().unwrap())
        );
        assert_eq!(
            own_loaded.settings.keymap.get(ShortcutId::CommandPalette),
            Some(ShortcutId::CommandPalette.default_chord())
        );
    }

    #[test]
    fn failed_bulk_save_leaves_the_original_snapshot_untouched() {
        struct FailingBatchStore {
            values: Mutex<HashMap<String, String>>,
            single_writes: Mutex<usize>,
            batch_writes: Mutex<usize>,
        }
        impl AppConfigStore for FailingBatchStore {
            fn get_value(&self, key: &str) -> Result<Option<String>, AppConfigError> {
                Ok(self.values.lock().unwrap().get(key).cloned())
            }
            fn set_value(&self, _key: &str, _value: &str) -> Result<(), AppConfigError> {
                *self.single_writes.lock().unwrap() += 1;
                unreachable!("bulk save must not degrade into individual writes")
            }
            fn set_values(&self, _values: &[(&str, &str)]) -> Result<(), AppConfigError> {
                *self.batch_writes.lock().unwrap() += 1;
                Err(AppConfigError::Backend(
                    "injected atomic-write failure".into(),
                ))
            }
            fn document_text(&self) -> Result<String, AppConfigError> {
                Ok(String::new())
            }
            fn replace_document(&self, _document: &str) -> Result<(), AppConfigError> {
                unreachable!("typed bulk save uses the atomic batch operation")
            }
        }

        let store = FailingBatchStore {
            values: Mutex::new(HashMap::from([
                ("theme".to_owned(), "light".to_owned()),
                ("font-size".to_owned(), "17".to_owned()),
                ("future-setting".to_owned(), "preserved".to_owned()),
            ])),
            single_writes: Mutex::new(0),
            batch_writes: Mutex::new(0),
        };
        let before = store.values.lock().unwrap().clone();
        let changed = AppSettings {
            theme: ThemeMode::Dark,
            font_size: 24,
            ..AppSettings::default()
        };

        assert!(SettingsService::new(&store).save(&changed).is_err());
        assert_eq!(*store.single_writes.lock().unwrap(), 0);
        assert_eq!(*store.batch_writes.lock().unwrap(), 1);
        assert_eq!(*store.values.lock().unwrap(), before);
    }

    #[test]
    fn invalid_bulk_snapshot_is_rejected_before_the_store_is_called() {
        struct PanicStore;
        impl AppConfigStore for PanicStore {
            fn get_value(&self, _key: &str) -> Result<Option<String>, AppConfigError> {
                unreachable!()
            }
            fn set_value(&self, _key: &str, _value: &str) -> Result<(), AppConfigError> {
                unreachable!()
            }
            fn set_values(&self, _values: &[(&str, &str)]) -> Result<(), AppConfigError> {
                unreachable!("validation must finish before touching the store")
            }
            fn document_text(&self) -> Result<String, AppConfigError> {
                unreachable!()
            }
            fn replace_document(&self, _document: &str) -> Result<(), AppConfigError> {
                unreachable!()
            }
        }
        let invalid = AppSettings {
            scrollback_limit: MAX_SCROLLBACK_LIMIT + 1,
            ..AppSettings::default()
        };
        assert!(SettingsService::new(&PanicStore).save(&invalid).is_err());
    }

    #[test]
    fn empty_values_reset_and_invalid_values_warn_per_key() {
        let store = MemoryConfig::default();
        for (key, value) in [
            ("theme", "sepia"),
            ("font-size", "999"),
            ("scrollback-limit", "many"),
            ("copy-on-select", "yes"),
            ("automation-scopes", "read,root"),
        ] {
            store.set_value(key, value).unwrap();
        }
        store.set_value("font-family", "").unwrap();
        let loaded = SettingsService::new(&store).load_with_warnings().unwrap();
        assert_eq!(loaded.settings, AppSettings::default());
        assert_eq!(loaded.warnings.len(), 5);
        assert!(
            loaded
                .warnings
                .iter()
                .any(|warning| warning.key == SettingKey::Theme)
        );
    }

    #[test]
    fn strict_validation_is_case_sensitive_and_checks_ranges() {
        assert_eq!(ALL_SETTING_KEYS.len(), 48);
        for key in ALL_SETTING_KEYS {
            key.validate_value("").unwrap();
        }
        assert!(
            SettingKey::Shortcut(ShortcutId::CommandPalette)
                .validate_value("none")
                .is_err()
        );
        assert!(
            SettingKey::Shortcut(ShortcutId::OpenSettings)
                .validate_value("none")
                .is_err()
        );
        SettingKey::Shortcut(ShortcutId::DetachPane)
            .validate_value("none")
            .unwrap();
        assert_eq!(
            "shortcut-split-right".parse(),
            Ok(SettingKey::Shortcut(ShortcutId::SplitRight))
        );
        SettingKey::ScrollbackLimit.validate_value("0").unwrap();
        SettingKey::ScrollbackLimit.validate_value("32768").unwrap();
        assert!(SettingKey::ScrollbackLimit.validate_value("32769").is_err());
        assert!(
            SettingKey::ScrollbackLimit
                .validate_value("1000000")
                .is_err()
        );
        assert!(SettingKey::FontSize.validate_value("5").is_err());
        assert!(SettingKey::Theme.validate_value("Dark").is_err());
        assert!(SettingKey::CopyOnSelect.validate_value("1").is_err());
        assert!(
            SettingKey::AutoAcceptSshHostKeys
                .validate_value("yes")
                .is_err()
        );
        assert!(
            SettingKey::AutoAcceptRdpCertificates
                .validate_value("1")
                .is_err()
        );
        assert!(
            SettingKey::AutomationScopes
                .validate_value("read,admin")
                .is_err()
        );
        assert_eq!("renderer-backend".parse(), Ok(SettingKey::RendererBackend));
        assert!("Renderer-Backend".parse::<SettingKey>().is_err());
    }

    #[test]
    fn configuration_reference_documents_every_setting_key() {
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/configuration.md");
        let reference = std::fs::read_to_string(&path)
            .unwrap_or_else(|error| panic!("could not read {}: {error}", path.display()));

        for key in ALL_SETTING_KEYS {
            let documented = format!("| `{}` |", key.as_str());
            assert!(
                reference.contains(&documented),
                "configuration reference is missing {documented}"
            );
        }
    }

    #[test]
    fn scope_format_is_stable_and_parse_is_runtime_resilient() {
        let scopes = ScopeSet {
            read: true,
            write: false,
            execute: true,
        };
        assert_eq!(scopes.format(), "read,execute");
        assert_eq!(ScopeSet::parse("read,junk,execute"), scopes);
    }

    #[test]
    fn ports_are_object_safe() {
        let config: Box<dyn AppConfigStore> = Box::new(MemoryConfig::default());
        let state: Box<dyn AppStateRepository> = Box::new(MemoryState::default());
        assert!(config.get_value("theme").unwrap().is_none());
        assert!(state.get_state(STATE_ACTIVE_PANEL).unwrap().is_none());
    }

    #[test]
    fn machine_state_round_trips_and_is_defensively_loaded() {
        let repo = MemoryState::default();
        let service = AppStateService::new(&repo);
        service.save_active_panel(2).unwrap();
        service.save_sidebar_collapsed(true).unwrap();
        service.save_side_panel_width(340).unwrap();
        assert_eq!(
            service.load().unwrap(),
            AppState {
                active_panel: 2,
                sidebar_collapsed: true,
                side_panel_width: 340,
            }
        );
        repo.set_state(STATE_ACTIVE_PANEL, "broken").unwrap();
        assert_eq!(service.load().unwrap().active_panel, 0);
    }

    #[test]
    fn first_run_tabs_and_renderer_cache_are_machine_state() {
        let repo = MemoryState::default();
        let service = AppStateService::new(&repo);
        assert!(!service.load_first_run_seeded().unwrap());
        service.save_first_run_seeded().unwrap();
        assert!(service.load_first_run_seeded().unwrap());
        let snapshot = SessionTabSnapshot {
            tabs: vec![
                SessionTabEntry::Connection(ConnectionId::new(7)),
                SessionTabEntry::Local,
            ],
            active: 1,
        };
        service.save_session_tabs(&snapshot).unwrap();
        assert_eq!(service.load_session_tabs().unwrap(), Some(snapshot));
        service
            .save_renderer_probe_cache(RendererBackend::Software)
            .unwrap();
        assert_eq!(
            service.load_renderer_probe_cache().unwrap(),
            Some(RendererBackend::Software)
        );
        service
            .save_renderer_probe_cache(RendererBackend::Auto)
            .unwrap();
        assert_eq!(service.load_renderer_probe_cache().unwrap(), None);
    }

    fn leaf_local() -> PaneTreeSnapshot {
        PaneTreeSnapshot::Leaf(SessionTabEntry::Local)
    }

    fn leaf_conn(id: i64) -> PaneTreeSnapshot {
        PaneTreeSnapshot::Leaf(SessionTabEntry::Connection(ConnectionId::new(id)))
    }

    fn split(
        dir: SplitDir,
        ratio: f32,
        first: PaneTreeSnapshot,
        second: PaneTreeSnapshot,
    ) -> PaneTreeSnapshot {
        PaneTreeSnapshot::Split {
            dir,
            ratio,
            first: Box::new(first),
            second: Box::new(second),
        }
    }

    /// Builds a left-leaning linear chain with `splits` split nodes (`splits + 1`
    /// leaves, node depth `splits + 1`).
    fn linear_chain(splits: usize) -> PaneTreeSnapshot {
        let mut tree = leaf_conn(1);
        for i in 0..splits {
            let dir = if i % 2 == 0 {
                SplitDir::Right
            } else {
                SplitDir::Down
            };
            tree = split(dir, 0.5, tree, leaf_conn((i + 2) as i64));
        }
        tree
    }

    #[test]
    fn layout_empty_snapshot_validates_sanitizes_and_loads_as_none() {
        let empty = SessionTabSnapshotV2::default();
        assert!(empty.validate().is_ok());
        assert_eq!(empty.sanitize(), empty);

        let nonzero_active = SessionTabSnapshotV2 {
            tabs: vec![],
            active: 3,
        };
        assert!(matches!(
            nonzero_active.validate(),
            Err(LayoutError::ActiveTabOutOfRange {
                active: 3,
                tab_count: 0
            })
        ));
        assert_eq!(nonzero_active.sanitize(), empty);

        let repo = MemoryState::default();
        let service = AppStateService::new(&repo);
        service.save_session_tabs_v2(&empty).unwrap();
        assert_eq!(service.load_session_tabs_v2().unwrap(), None);
    }

    #[test]
    fn layout_maximal_six_leaf_trees_validate_and_round_trip() {
        // Balanced 6-leaf tree (depth 4 <= 6).
        let balanced = split(
            SplitDir::Right,
            0.4,
            split(
                SplitDir::Down,
                0.3,
                leaf_local(),
                split(SplitDir::Right, 0.5, leaf_conn(1), leaf_conn(2)),
            ),
            split(
                SplitDir::Down,
                0.7,
                leaf_conn(3),
                split(SplitDir::Right, 0.5, leaf_conn(4), leaf_conn(5)),
            ),
        );
        assert!(balanced.validate().is_ok());
        let balanced_tab = TabLayoutSnapshot {
            panes: balanced.clone(),
            focused: 5,
        };
        assert!(balanced_tab.validate().is_ok());
        assert_eq!(balanced_tab.sanitize(), Some(balanced_tab.clone()));

        // Maximally unbalanced 6-leaf linear chain (5 splits, node depth 6 == MAX_LAYOUT_DEPTH).
        let chain = linear_chain(5);
        assert!(chain.validate().is_ok());
        let chain_tab = TabLayoutSnapshot {
            panes: chain,
            focused: 5,
        };
        assert!(chain_tab.validate().is_ok());

        let snapshot = SessionTabSnapshotV2 {
            tabs: vec![balanced_tab, chain_tab],
            active: 1,
        };
        let repo = MemoryState::default();
        let service = AppStateService::new(&repo);
        service.save_session_tabs_v2(&snapshot).unwrap();
        assert_eq!(service.load_session_tabs_v2().unwrap(), Some(snapshot));
    }

    #[test]
    fn layout_over_limit_seven_leaves_rejects_and_falls_back_to_first_valid_leaf() {
        // Balanced 7-leaf tree (depth 4 <= 6, leaves 7 > 6).
        let seven = split(
            SplitDir::Right,
            0.5,
            split(
                SplitDir::Down,
                0.5,
                split(SplitDir::Right, 0.5, leaf_conn(11), leaf_conn(12)),
                split(SplitDir::Right, 0.5, leaf_conn(13), leaf_conn(14)),
            ),
            split(
                SplitDir::Down,
                0.5,
                split(SplitDir::Right, 0.5, leaf_conn(15), leaf_conn(16)),
                leaf_conn(17),
            ),
        );
        assert!(matches!(
            seven.validate(),
            Err(LayoutError::TooManyPanes {
                max: MAX_LAYOUT_PANES
            })
        ));
        let tab = TabLayoutSnapshot {
            panes: seven,
            focused: 4,
        };
        assert_eq!(
            tab.sanitize(),
            Some(TabLayoutSnapshot {
                panes: leaf_conn(11),
                focused: 0,
            })
        );
    }

    #[test]
    fn layout_deep_degenerate_tree_and_40_deep_json_never_overflow_stack() {
        // 6 splits = 7 leaves, node depth 7 > MAX_LAYOUT_DEPTH.
        let depth_seven = linear_chain(6);
        assert!(matches!(
            depth_seven.validate(),
            Err(LayoutError::DepthExceeded {
                max: MAX_LAYOUT_DEPTH
            })
        ));
        assert_eq!(depth_seven.sanitize(), Some(leaf_conn(1)));

        // 40-deep JSON (both left-leaning and right-leaning) parses and falls
        // back to its first valid leaf cleanly without stack overflow.
        let deep_left = linear_chain(40);
        let deep_left_json = serde_json::to_string(&SessionTabSnapshotV2 {
            tabs: vec![TabLayoutSnapshot {
                panes: deep_left,
                focused: 12,
            }],
            active: 0,
        })
        .unwrap();

        let repo = MemoryState::default();
        let service = AppStateService::new(&repo);
        repo.set_state(STATE_SESSION_TABS_V2, &deep_left_json)
            .unwrap();
        assert_eq!(
            service.load_session_tabs_v2().unwrap(),
            Some(SessionTabSnapshotV2 {
                tabs: vec![TabLayoutSnapshot {
                    panes: leaf_conn(1),
                    focused: 0,
                }],
                active: 0,
            })
        );

        // Beyond serde_json's recursion limit (200 splits): fails soft to None.
        let mut extreme_json = String::from(r#"{"tabs":[{"panes":"#);
        for _ in 0..200 {
            extreme_json.push_str(r#"{"Split":{"dir":"Right","ratio":0.5,"first":"#);
        }
        extreme_json.push_str(r#"{"Leaf":"Local"}"#);
        for _ in 0..200 {
            extreme_json.push_str(r#","second":{"Leaf":"Local"}}}"#);
        }
        extreme_json.push_str(r#","focused":0}],"active":0}"#);
        repo.set_state(STATE_SESSION_TABS_V2, &extreme_json)
            .unwrap();
        assert_eq!(service.load_session_tabs_v2().unwrap(), None);
    }

    #[test]
    fn layout_non_finite_ratios_rejected_and_finite_out_of_range_clamped() {
        for bad_ratio in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
            let tree = split(SplitDir::Right, bad_ratio, leaf_conn(9), leaf_local());
            assert!(matches!(tree.validate(), Err(LayoutError::NonFiniteRatio)));
            let tab = TabLayoutSnapshot {
                panes: tree,
                focused: 1,
            };
            assert!(matches!(tab.validate(), Err(LayoutError::NonFiniteRatio)));
            assert_eq!(
                tab.sanitize(),
                Some(TabLayoutSnapshot {
                    panes: leaf_conn(9),
                    focused: 0,
                })
            );
        }

        // Finite out-of-range ratios are clamped while preserving tree shape.
        let out_of_range = split(
            SplitDir::Right,
            0.01,
            leaf_local(),
            split(
                SplitDir::Down,
                0.99,
                leaf_conn(2),
                split(SplitDir::Right, -3.5, leaf_conn(3), leaf_conn(4)),
            ),
        );
        assert!(out_of_range.validate().is_ok());
        let expected = split(
            SplitDir::Right,
            MIN_LAYOUT_SPLIT_RATIO,
            leaf_local(),
            split(
                SplitDir::Down,
                MAX_LAYOUT_SPLIT_RATIO,
                leaf_conn(2),
                split(
                    SplitDir::Right,
                    MIN_LAYOUT_SPLIT_RATIO,
                    leaf_conn(3),
                    leaf_conn(4),
                ),
            ),
        );
        assert_eq!(out_of_range.sanitize(), Some(expected));
    }

    #[test]
    fn layout_invalid_connection_ids_and_focused_clamping() {
        // Tree with only invalid connection ids is dropped entirely.
        let all_invalid = split(SplitDir::Right, 0.5, leaf_conn(0), leaf_conn(-5));
        assert!(matches!(
            all_invalid.validate(),
            Err(LayoutError::InvalidConnectionId(0))
        ));
        assert_eq!(all_invalid.sanitize(), None);

        // Rejected tree with invalid first leaf falls back to first *valid* leaf.
        let first_invalid = split(SplitDir::Right, f32::NAN, leaf_conn(0), leaf_conn(42));
        assert_eq!(first_invalid.sanitize(), Some(leaf_conn(42)));

        // Valid tree with out-of-range `focused` fails validate, clamps in sanitize.
        let valid_two = split(SplitDir::Down, 0.4, leaf_local(), leaf_conn(5));
        let tab = TabLayoutSnapshot {
            panes: valid_two.clone(),
            focused: 99,
        };
        assert!(matches!(
            tab.validate(),
            Err(LayoutError::FocusedOutOfRange {
                focused: 99,
                pane_count: 2
            })
        ));
        assert_eq!(
            tab.sanitize(),
            Some(TabLayoutSnapshot {
                panes: valid_two,
                focused: 1,
            })
        );

        // Snapshot drops tabs with no valid leaf and clamps `active`.
        let snap = SessionTabSnapshotV2 {
            tabs: vec![
                TabLayoutSnapshot {
                    panes: leaf_conn(0),
                    focused: 0,
                },
                TabLayoutSnapshot {
                    panes: leaf_local(),
                    focused: 5,
                },
            ],
            active: 99,
        };
        assert_eq!(
            snap.sanitize(),
            SessionTabSnapshotV2 {
                tabs: vec![TabLayoutSnapshot {
                    panes: leaf_local(),
                    focused: 0,
                }],
                active: 0,
            }
        );
    }

    #[test]
    fn layout_serde_rejects_unknown_variants_and_fields() {
        let cases = [
            // Unknown PaneTreeSnapshot variant
            r#"{"tabs":[{"panes":{"Unknown":"Local"},"focused":0}],"active":0}"#,
            // Unknown SplitDir variant
            r#"{"tabs":[{"panes":{"Split":{"dir":"Single","ratio":0.5,"first":{"Leaf":"Local"},"second":{"Leaf":"Local"}}},"focused":0}],"active":0}"#,
            // Unknown SessionTabEntry variant
            r#"{"tabs":[{"panes":{"Leaf":"QuickConnect"},"focused":0}],"active":0}"#,
            // Unknown field on Split
            r#"{"tabs":[{"panes":{"Split":{"dir":"Right","ratio":0.5,"first":{"Leaf":"Local"},"second":{"Leaf":"Local"},"manual":true}},"focused":0}],"active":0}"#,
            // Unknown field on TabLayoutSnapshot
            r#"{"tabs":[{"panes":{"Leaf":"Local"},"focused":0,"extra":1}],"active":0}"#,
            // Unknown field on SessionTabSnapshotV2
            r#"{"tabs":[{"panes":{"Leaf":"Local"},"focused":0}],"active":0,"extra":1}"#,
        ];

        let repo = MemoryState::default();
        let service = AppStateService::new(&repo);
        for raw in cases {
            assert!(
                serde_json::from_str::<SessionTabSnapshotV2>(raw).is_err(),
                "expected serde rejection for {raw}"
            );
            repo.set_state(STATE_SESSION_TABS_V2, raw).unwrap();
            assert_eq!(service.load_session_tabs_v2().unwrap(), None);
        }

        // Unknown field on NamedLayout
        let bad_named = r#"[{"name":"ok","tab":{"panes":{"Leaf":"Local"},"focused":0},"extra":1}]"#;
        assert!(serde_json::from_str::<Vec<NamedLayout>>(bad_named).is_err());
        repo.set_state(STATE_NAMED_LAYOUTS, bad_named).unwrap();
        assert!(service.list_named_layouts().unwrap().is_empty());
    }

    #[test]
    fn session_tabs_v2_falls_back_to_legacy_v1_once_and_never_writes_v1() {
        let repo = MemoryState::default();
        let service = AppStateService::new(&repo);

        // Absent both keys -> None.
        assert_eq!(service.load_session_tabs_v2().unwrap(), None);

        // Populate legacy V1 key with out-of-range active index.
        let v1 = SessionTabSnapshot {
            tabs: vec![
                SessionTabEntry::Connection(ConnectionId::new(7)),
                SessionTabEntry::Local,
            ],
            active: 9,
        };
        service.save_session_tabs(&v1).unwrap();
        let v1_raw_before = repo.get_state(STATE_SESSION_TABS).unwrap().unwrap();

        // V2 absent -> fallback reads and upgrades V1 with active clamped.
        assert_eq!(
            service.load_session_tabs_v2().unwrap(),
            Some(SessionTabSnapshotV2 {
                tabs: vec![
                    TabLayoutSnapshot {
                        panes: leaf_conn(7),
                        focused: 0,
                    },
                    TabLayoutSnapshot {
                        panes: leaf_local(),
                        focused: 0,
                    },
                ],
                active: 1,
            })
        );

        // Saving V2 takes precedence and leaves legacy V1 untouched.
        let v2 = SessionTabSnapshotV2 {
            tabs: vec![TabLayoutSnapshot {
                panes: split(SplitDir::Right, 0.35, leaf_local(), leaf_conn(3)),
                focused: 1,
            }],
            active: 0,
        };
        service.save_session_tabs_v2(&v2).unwrap();
        assert_eq!(service.load_session_tabs_v2().unwrap(), Some(v2));
        assert_eq!(
            repo.get_state(STATE_SESSION_TABS).unwrap().as_deref(),
            Some(v1_raw_before.as_str())
        );

        // Saving an empty V2 snapshot yields None (does not resurrect stale V1).
        service
            .save_session_tabs_v2(&SessionTabSnapshotV2::default())
            .unwrap();
        assert_eq!(service.load_session_tabs_v2().unwrap(), None);

        // Corrupt V2 JSON yields None cleanly (does not panic or fall back to stale V1).
        repo.set_state(STATE_SESSION_TABS_V2, "{not-json").unwrap();
        assert_eq!(service.load_session_tabs_v2().unwrap(), None);

        // Oversized payloads in V2, legacy V1, and layouts are rejected before JSON parse.
        let oversized = " ".repeat(MAX_LAYOUT_STATE_JSON_BYTES + 1);
        repo.set_state(STATE_SESSION_TABS_V2, &oversized).unwrap();
        assert_eq!(service.load_session_tabs_v2().unwrap(), None);
        repo.delete_state(STATE_SESSION_TABS_V2).unwrap();
        repo.set_state(STATE_SESSION_TABS, &oversized).unwrap();
        assert_eq!(service.load_session_tabs_v2().unwrap(), None);
        repo.set_state(STATE_NAMED_LAYOUTS, &oversized).unwrap();
        assert!(service.list_named_layouts().unwrap().is_empty());

        // Tab count above MAX_SESSION_TABS fails validate and is capped by sanitize.
        let too_many_tabs = SessionTabSnapshotV2 {
            tabs: (0..=MAX_SESSION_TABS)
                .map(|_| TabLayoutSnapshot {
                    panes: leaf_local(),
                    focused: 0,
                })
                .collect(),
            active: MAX_SESSION_TABS,
        };
        assert!(matches!(
            too_many_tabs.validate(),
            Err(LayoutError::TooManyTabs {
                max: MAX_SESSION_TABS
            })
        ));
        let capped = too_many_tabs.sanitize();
        assert_eq!(capped.tabs.len(), MAX_SESSION_TABS);
        assert_eq!(capped.active, MAX_SESSION_TABS - 1);
    }

    #[test]
    fn named_layout_name_validation_trims_and_enforces_boundaries() {
        assert!(matches!(
            validate_layout_name(""),
            Err(LayoutError::EmptyName)
        ));
        assert!(matches!(
            validate_layout_name("    "),
            Err(LayoutError::EmptyName)
        ));
        assert!(matches!(
            validate_layout_name("\t\n"),
            Err(LayoutError::EmptyName)
        ));
        assert_eq!(validate_layout_name("a").unwrap(), "a");
        assert_eq!(validate_layout_name("  Work Grid  ").unwrap(), "Work Grid");

        let exact_64 = "a".repeat(NAMED_LAYOUT_NAME_MAX_CHARS);
        assert_eq!(validate_layout_name(&exact_64).unwrap(), exact_64);
        let padded_64 = format!("  {exact_64}  ");
        assert_eq!(validate_layout_name(&padded_64).unwrap(), exact_64);
        let unicode_64 = "é".repeat(NAMED_LAYOUT_NAME_MAX_CHARS);
        assert_eq!(validate_layout_name(&unicode_64).unwrap(), unicode_64);

        let too_long = "a".repeat(NAMED_LAYOUT_NAME_MAX_CHARS + 1);
        assert!(matches!(
            validate_layout_name(&too_long),
            Err(LayoutError::NameTooLong {
                len: 65,
                max: NAMED_LAYOUT_NAME_MAX_CHARS
            })
        ));

        for bad in [
            "bad\nname",
            "bad\rname",
            "bad\tname",
            "bad\0name",
            "bad\u{007f}name",
            "trailing\n",
            "line\u{2028}sep",
            "para\u{2029}sep",
        ] {
            assert!(
                matches!(
                    validate_layout_name(bad),
                    Err(LayoutError::InvalidNameChars)
                ),
                "expected InvalidNameChars for {bad:?}"
            );
        }
    }

    #[test]
    fn named_layouts_crud_duplicates_overwrite_rename_delete_and_limit() {
        let repo = MemoryState::default();
        let service = AppStateService::new(&repo);

        let tab_a = TabLayoutSnapshot {
            panes: split(SplitDir::Right, 0.05, leaf_local(), leaf_conn(1)),
            focused: 1,
        };
        let tab_b = TabLayoutSnapshot {
            panes: leaf_conn(2),
            focused: 0,
        };

        // Save trims name and clamps finite ratios.
        service
            .save_named_layout(
                NamedLayout {
                    name: "  Alpha  ".into(),
                    tab: tab_a.clone(),
                },
                false,
            )
            .unwrap();
        let list = service.list_named_layouts().unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].name, "Alpha");
        assert_eq!(
            list[0].tab,
            TabLayoutSnapshot {
                panes: split(
                    SplitDir::Right,
                    MIN_LAYOUT_SPLIT_RATIO,
                    leaf_local(),
                    leaf_conn(1)
                ),
                focused: 1,
            }
        );

        // Duplicate refused when overwrite == false (even with surrounding spaces).
        assert!(matches!(
            service.save_named_layout(
                NamedLayout {
                    name: " Alpha ".into(),
                    tab: tab_b.clone(),
                },
                false,
            ),
            Err(LayoutError::DuplicateName(name)) if name == "Alpha"
        ));

        // Overwrite replaces in place when overwrite == true.
        service
            .save_named_layout(
                NamedLayout {
                    name: "Alpha".into(),
                    tab: tab_b.clone(),
                },
                true,
            )
            .unwrap();
        let list = service.list_named_layouts().unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].tab, tab_b);

        // Invalid tree rejected on save.
        assert!(matches!(
            service.save_named_layout(
                NamedLayout {
                    name: "BadTree".into(),
                    tab: TabLayoutSnapshot {
                        panes: split(SplitDir::Right, f32::NAN, leaf_local(), leaf_conn(1)),
                        focused: 0,
                    },
                },
                false,
            ),
            Err(LayoutError::NonFiniteRatio)
        ));

        // Add Beta, then test rename success, self-rename, collision, and missing.
        service
            .save_named_layout(
                NamedLayout {
                    name: "Beta".into(),
                    tab: TabLayoutSnapshot {
                        panes: leaf_local(),
                        focused: 0,
                    },
                },
                false,
            )
            .unwrap();

        assert!(matches!(
            service.rename_named_layout("Missing", "Gamma"),
            Err(LayoutError::NotFound(name)) if name == "Missing"
        ));
        assert!(matches!(
            service.rename_named_layout("Alpha", "Beta"),
            Err(LayoutError::DuplicateName(name)) if name == "Beta"
        ));
        assert!(matches!(
            service.rename_named_layout("Alpha", "bad\nname"),
            Err(LayoutError::InvalidNameChars)
        ));
        service.rename_named_layout("Alpha", "  Alpha  ").unwrap();
        service.rename_named_layout("Alpha", "  Gamma  ").unwrap();
        let names: Vec<String> = service
            .list_named_layouts()
            .unwrap()
            .into_iter()
            .map(|l| l.name)
            .collect();
        assert_eq!(names, vec!["Gamma", "Beta"]);

        // Delete existing vs missing.
        assert!(service.delete_named_layout("Gamma").unwrap());
        assert!(!service.delete_named_layout("Gamma").unwrap());
        assert_eq!(service.list_named_layouts().unwrap().len(), 1);

        // Fill up to MAX_NAMED_LAYOUTS (50); 51st refused; overwrite existing still works.
        for i in 1..MAX_NAMED_LAYOUTS {
            service
                .save_named_layout(
                    NamedLayout {
                        name: format!("Layout-{i:02}"),
                        tab: tab_b.clone(),
                    },
                    false,
                )
                .unwrap();
        }
        assert_eq!(
            service.list_named_layouts().unwrap().len(),
            MAX_NAMED_LAYOUTS
        );

        assert!(matches!(
            service.save_named_layout(
                NamedLayout {
                    name: "Layout-51".into(),
                    tab: tab_b.clone(),
                },
                false,
            ),
            Err(LayoutError::LimitReached {
                max: MAX_NAMED_LAYOUTS
            })
        ));

        // Overwriting an existing entry at the 50-layout cap succeeds.
        service
            .save_named_layout(
                NamedLayout {
                    name: "Beta".into(),
                    tab: tab_b.clone(),
                },
                true,
            )
            .unwrap();
        assert_eq!(
            service.list_named_layouts().unwrap().len(),
            MAX_NAMED_LAYOUTS
        );

        // Corrupt JSON yields empty list cleanly.
        repo.set_state(STATE_NAMED_LAYOUTS, "not valid json")
            .unwrap();
        assert!(service.list_named_layouts().unwrap().is_empty());

        // Tampered JSON with duplicates, bad names, and an over-limit tree is
        // sanitized defensively without panicking.
        let tampered = serde_json::to_string(&vec![
            NamedLayout {
                name: "  Dup  ".into(),
                tab: TabLayoutSnapshot {
                    panes: linear_chain(7),
                    focused: 5,
                },
            },
            NamedLayout {
                name: "Dup".into(),
                tab: tab_b.clone(),
            },
            NamedLayout {
                name: "   ".into(),
                tab: tab_b,
            },
        ])
        .unwrap();
        repo.set_state(STATE_NAMED_LAYOUTS, &tampered).unwrap();
        let sanitized = service.list_named_layouts().unwrap();
        assert_eq!(sanitized.len(), 1);
        assert_eq!(sanitized[0].name, "Dup");
        assert_eq!(
            sanitized[0].tab,
            TabLayoutSnapshot {
                panes: leaf_conn(1),
                focused: 0,
            }
        );

        // Tampered JSON containing more than MAX_NAMED_LAYOUTS entries is capped.
        let excess: Vec<NamedLayout> = (0..(MAX_NAMED_LAYOUTS + 10))
            .map(|i| NamedLayout {
                name: format!("Tampered-{i:02}"),
                tab: TabLayoutSnapshot {
                    panes: leaf_local(),
                    focused: 0,
                },
            })
            .collect();
        repo.set_state(
            STATE_NAMED_LAYOUTS,
            &serde_json::to_string(&excess).unwrap(),
        )
        .unwrap();
        assert_eq!(
            service.list_named_layouts().unwrap().len(),
            MAX_NAMED_LAYOUTS
        );
    }
}
