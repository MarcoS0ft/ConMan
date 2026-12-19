use serde::{Deserialize, Serialize};

use crate::credential::CredentialRef;
use crate::error::DomainError;
use crate::kind::ConnectionKind;

/// Kind-specific connection settings. Exactly one variant per
/// [`ConnectionKind`]; the variant must agree with the connection's declared
/// kind (enforced by [`crate::Connection::new`] / [`crate::Connection::validate`]).
///
/// Serialized externally tagged with stable lowercase tags (`"rdp"`, `"ssh"`,
/// `"telnet"`, `"local"`) to mirror [`ConnectionKind`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionSettings {
    Rdp(RdpSettings),
    Ssh(SshSettings),
    Telnet(TelnetSettings),
    Local(LocalSettings),
}

impl ConnectionSettings {
    /// The [`ConnectionKind`] implied by this settings variant.
    pub fn kind(&self) -> ConnectionKind {
        match self {
            ConnectionSettings::Rdp(_) => ConnectionKind::Rdp,
            ConnectionSettings::Ssh(_) => ConnectionKind::Ssh,
            ConnectionSettings::Telnet(_) => ConnectionKind::Telnet,
            ConnectionSettings::Local(_) => ConnectionKind::LocalTerminal,
        }
    }
}

/// RDP connection settings, including resolution and color depth.
///
/// `username` is the Windows/xrdp login name; if `None`, the server shows a
/// graphical login screen (TLS-only security). `domain` may be omitted for
/// workgroup machines. Resolution defaults to 1280 × 720; color depth to 32.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RdpSettings {
    pub host: String,
    pub port: u16,
    pub domain: Option<String>,
    pub username: Option<String>,
    /// Requested desktop width in pixels.
    #[serde(default = "RdpSettings::default_width")]
    pub width: u16,
    /// Requested desktop height in pixels.
    #[serde(default = "RdpSettings::default_height")]
    pub height: u16,
    /// Colour depth in bits per pixel (32 recommended).
    #[serde(default = "RdpSettings::default_color_depth")]
    pub color_depth: u32,
}

impl RdpSettings {
    /// Default RDP port.
    pub const DEFAULT_PORT: u16 = 3389;
    /// Default desktop width used when not specified.
    pub const DEFAULT_WIDTH: u16 = 1280;
    /// Default desktop height used when not specified.
    pub const DEFAULT_HEIGHT: u16 = 720;

    fn default_width() -> u16 {
        Self::DEFAULT_WIDTH
    }

    fn default_height() -> u16 {
        Self::DEFAULT_HEIGHT
    }

    fn default_color_depth() -> u32 {
        32
    }
}

impl Default for RdpSettings {
    fn default() -> Self {
        Self {
            host: String::new(),
            port: Self::DEFAULT_PORT,
            domain: None,
            username: None,
            width: Self::DEFAULT_WIDTH,
            height: Self::DEFAULT_HEIGHT,
            color_depth: 32,
        }
    }
}

/// SSH connection settings (host-key policy lives in the session layer).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshSettings {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub auth_method: SshAuthMethod,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keepalive_secs: Option<u16>,
    #[serde(
        default,
        deserialize_with = "deserialize_optional_startup_command",
        skip_serializing_if = "is_none_or_empty"
    )]
    pub startup_command: Option<String>,
}

fn deserialize_optional_startup_command<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(SshSettings::normalize_startup_command(
        Option::<String>::deserialize(deserializer)?,
    ))
}

fn is_none_or_empty(value: &Option<String>) -> bool {
    value.as_deref().is_none_or(str::is_empty)
}

impl SshSettings {
    /// Default SSH port.
    pub const DEFAULT_PORT: u16 = 22;
    /// Minimum allowed SSH keepalive interval in seconds.
    pub const KEEPALIVE_MIN_SECS: u16 = 10;
    /// Maximum allowed SSH keepalive interval in seconds.
    pub const KEEPALIVE_MAX_SECS: u16 = 3600;
    /// Maximum allowed SSH startup command length in UTF-8 bytes.
    pub const STARTUP_COMMAND_MAX_BYTES: usize = 1024;

    /// Construct SSH settings with default (unset) optional fields.
    #[must_use]
    pub fn new(
        host: impl Into<String>,
        port: u16,
        username: impl Into<String>,
        auth_method: SshAuthMethod,
    ) -> Self {
        Self {
            host: host.into(),
            port,
            username: username.into(),
            auth_method,
            keepalive_secs: None,
            startup_command: None,
        }
    }

    /// Sets the optional keepalive interval in seconds.
    #[must_use]
    pub fn with_keepalive_secs(mut self, keepalive_secs: Option<u16>) -> Self {
        self.keepalive_secs = keepalive_secs;
        self
    }

    /// Sets the optional startup command, normalizing an empty string to `None`.
    #[must_use]
    pub fn with_startup_command(mut self, startup_command: Option<String>) -> Self {
        self.startup_command = Self::normalize_startup_command(startup_command);
        self
    }

    /// Normalizes an optional startup command: `Some("")` becomes `None`.
    #[must_use]
    pub fn normalize_startup_command(startup_command: Option<String>) -> Option<String> {
        startup_command.filter(|cmd| !cmd.is_empty())
    }

    /// Validates an optional keepalive interval against
    /// [`Self::KEEPALIVE_MIN_SECS`]..=[`Self::KEEPALIVE_MAX_SECS`].
    pub fn validate_keepalive_secs(keepalive_secs: Option<u16>) -> Result<(), DomainError> {
        if let Some(value) = keepalive_secs
            && !(Self::KEEPALIVE_MIN_SECS..=Self::KEEPALIVE_MAX_SECS).contains(&value)
        {
            return Err(DomainError::SshKeepaliveOutOfRange {
                value,
                min: Self::KEEPALIVE_MIN_SECS,
                max: Self::KEEPALIVE_MAX_SECS,
            });
        }
        Ok(())
    }

    /// Validates an optional startup command: single line, no control
    /// characters, and at most [`Self::STARTUP_COMMAND_MAX_BYTES`] bytes.
    /// Empty string is accepted and normalizes to `None`.
    pub fn validate_startup_command(startup_command: Option<&str>) -> Result<(), DomainError> {
        if let Some(cmd) = startup_command {
            if cmd.len() > Self::STARTUP_COMMAND_MAX_BYTES {
                return Err(DomainError::SshStartupCommandTooLong {
                    len: cmd.len(),
                    max: Self::STARTUP_COMMAND_MAX_BYTES,
                });
            }
            if cmd
                .chars()
                .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
            {
                return Err(DomainError::SshStartupCommandInvalidChars);
            }
        }
        Ok(())
    }

    /// Validates all SSH-specific fields.
    pub fn validate(&self) -> Result<(), DomainError> {
        Self::validate_keepalive_secs(self.keepalive_secs)?;
        Self::validate_startup_command(self.startup_command.as_deref())?;
        Ok(())
    }

    /// Normalizes optional fields in place (currently `Some("")` -> `None` for
    /// `startup_command`).
    pub fn normalize(&mut self) {
        self.startup_command = Self::normalize_startup_command(self.startup_command.take());
    }

    /// Fail-soft sanitization for values loaded from SQLite storage:
    /// out-of-range `keepalive_secs` loads as `None`, and empty
    /// `startup_command` normalizes to `None`.
    pub fn sanitize_from_storage(&mut self) {
        if Self::validate_keepalive_secs(self.keepalive_secs).is_err() {
            self.keepalive_secs = None;
        }
        self.normalize();
    }
}

/// Telnet endpoint settings. Authentication is performed interactively by
/// the remote application; credentials are deliberately not part of this
/// transport configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelnetSettings {
    pub host: String,
    pub port: u16,
}

impl TelnetSettings {
    /// Default Telnet port.
    pub const DEFAULT_PORT: u16 = 23;
}

/// How an SSH session authenticates.
///
/// Internally tagged on the `method` field — a wire/format contract for JSON import/export.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "method", rename_all = "snake_case")]
pub enum SshAuthMethod {
    Password,
    PublicKey { key_ref: CredentialRef },
    Agent,
    KeyboardInteractive,
}

/// Local-terminal settings. `program == None` means the OS default shell.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct LocalSettings {
    pub program: Option<String>,
    pub args: Vec<String>,
    pub working_dir: Option<String>,
    pub env: Vec<(String, String)>,
}
