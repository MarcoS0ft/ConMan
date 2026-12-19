use crate::kind::ConnectionKind;

/// Errors from a [`crate::ConnectionRepository`].
///
/// `Backend` carries an adapter-specific message; adapters must ensure no
/// secrets ever reach it.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum RepositoryError {
    #[error("entity not found")]
    NotFound,
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("storage backend error: {0}")]
    Backend(String),
}

/// Errors raised while reading, validating, or atomically replacing the
/// user-editable application configuration document.
///
/// Adapter messages must contain paths and diagnostics only; configuration
/// values can include commands and automation policy and should not be echoed
/// indiscriminately by lower layers.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum AppConfigError {
    #[error("configuration backend error: {0}")]
    Backend(String),
    #[error("configuration syntax error on line {line}: {message}")]
    Syntax { line: usize, message: String },
    #[error("invalid value for `{key}`: {message}")]
    InvalidValue { key: String, message: String },
}

/// Errors from a [`crate::CredentialStore`].
///
/// `Backend` carries an adapter-specific message; it must never contain the
/// secret material itself.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CredentialError {
    #[error("credential not found")]
    NotFound,
    #[error("credential requires reconciliation")]
    Degraded,
    #[error("keychain backend error: {0}")]
    Backend(String),
}

/// Domain-validation errors for in-memory invariants.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum DomainError {
    #[error("connection settings variant ({found:?}) does not match declared kind ({expected:?})")]
    SettingsKindMismatch {
        expected: ConnectionKind,
        found: ConnectionKind,
    },
    #[error("Telnet host must not be empty or whitespace")]
    TelnetHostEmpty,
    #[error("Telnet connections must use CredentialSource::Prompt")]
    TelnetCredentialSourceMustPrompt,
    #[error("SSH keepalive interval ({value}s) must be between {min} and {max} seconds")]
    SshKeepaliveOutOfRange { value: u16, min: u16, max: u16 },
    #[error("SSH startup command exceeds maximum length of {max} bytes ({len} bytes)")]
    SshStartupCommandTooLong { len: usize, max: usize },
    #[error("SSH startup command must be a single line without control characters")]
    SshStartupCommandInvalidChars,
}

/// Validation and persistence errors for pane layout snapshots and named
/// layouts.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum LayoutError {
    #[error("layout has more than {max} panes")]
    TooManyPanes { max: usize },
    #[error("layout nesting depth exceeds {max}")]
    DepthExceeded { max: usize },
    #[error("layout split ratio must be finite")]
    NonFiniteRatio,
    #[error("layout contains an invalid connection id ({0})")]
    InvalidConnectionId(i64),
    #[error("focused pane index ({focused}) is out of range for {pane_count} panes")]
    FocusedOutOfRange { focused: usize, pane_count: usize },
    #[error("session snapshot has more than {max} tabs")]
    TooManyTabs { max: usize },
    #[error("active tab index ({active}) is out of range for {tab_count} tabs")]
    ActiveTabOutOfRange { active: usize, tab_count: usize },
    #[error("layout name must not be empty or whitespace")]
    EmptyName,
    #[error("layout name exceeds maximum length of {max} characters ({len} characters)")]
    NameTooLong { len: usize, max: usize },
    #[error("layout name must not contain control characters or line separators")]
    InvalidNameChars,
    #[error("a saved layout named `{0}` already exists")]
    DuplicateName(String),
    #[error("saved layout `{0}` was not found")]
    NotFound(String),
    #[error("maximum number of saved layouts ({max}) reached")]
    LimitReached { max: usize },
    #[error(transparent)]
    Repository(#[from] RepositoryError),
}
