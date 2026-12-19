use serde::{Deserialize, Serialize};

use crate::{
    CanonicalUuid, DecimalI64, DecimalU64, RequiredNullable, deserialize_required_nullable,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandEnvelope {
    pub request_id: CanonicalUuid,
    pub gateway_epoch: CanonicalUuid,
    pub lease_generation: DecimalU64,
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub session_id: RequiredNullable<CanonicalUuid>,
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub session_generation: RequiredNullable<DecimalU64>,
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub expected_revision: RequiredNullable<DecimalU64>,
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub idempotency_id: RequiredNullable<CanonicalUuid>,
    pub command: CommandDto,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum CommandDto {
    Bootstrap {},
    ListWorkspace {},
    QueryOutcome {
        idempotency_id: CanonicalUuid,
    },
    RequestControl {},
    Mutate {
        operation: WorkspaceMutationDto,
    },
    ImportPreview {
        format: ImportFormatDto,
        filename: String,
        transfer_id: CanonicalUuid,
    },
    ExportSecretFree {},
    OpenSession {
        target: SessionTargetDto,
        size: TerminalSizeDto,
    },
    CloseSession {},
    DetachSession {},
    AttachSession {},
    SessionInput {
        input: SessionInputDto,
    },
    ResizeSession {
        cols: u16,
        rows: u16,
    },
    ResizeRdpSession {
        width: u32,
        height: u32,
    },
    ResyncRdpFrame {
        frame_epoch: DecimalU64,
        frame_sequence: DecimalU64,
        reason: RdpResyncReasonDto,
    },
    SetViewport {
        offset: u32,
    },
    StartTerminalSearch {
        search_id: CanonicalUuid,
        query: String,
        direction: SearchDirectionDto,
        from: SearchCursorDto,
    },
    ContinueTerminalSearch {
        search_id: CanonicalUuid,
        from: SearchCursorDto,
    },
    CancelTerminalSearch {
        search_id: CanonicalUuid,
    },
    ClipboardPasteText {
        transfer_id: CanonicalUuid,
    },
    RespondChallenge {
        challenge_id: CanonicalUuid,
        response: ChallengeResponseDto,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum WorkspaceMutationDto {
    UpsertConnection {
        value: ConnectionDto,
        secret_intent: InlineSecretIntentDto,
    },
    DeleteConnection {
        id: DecimalI64,
    },
    MoveConnection {
        id: DecimalI64,
        #[serde(deserialize_with = "deserialize_required_nullable")]
        group_id: RequiredNullable<DecimalI64>,
        sort: DecimalI64,
    },
    UpsertGroup {
        value: GroupDto,
    },
    DeleteGroup {
        id: DecimalI64,
    },
    MoveGroup {
        id: DecimalI64,
        #[serde(deserialize_with = "deserialize_required_nullable")]
        parent_id: RequiredNullable<DecimalI64>,
        sort: DecimalI64,
    },
    UpsertCredential {
        value: CredentialDto,
        secret_intent: CredentialSecretIntentDto,
    },
    DeleteCredential {
        id: DecimalI64,
    },
    UpsertCredentialFolder {
        value: CredentialFolderDto,
    },
    DeleteCredentialFolder {
        id: DecimalI64,
    },
    MoveCredentialFolder {
        id: DecimalI64,
        #[serde(deserialize_with = "deserialize_required_nullable")]
        parent_id: RequiredNullable<DecimalI64>,
        sort: DecimalI64,
    },
    SetPreferences {
        value: GatewayPreferencesDto,
    },
    ImportCommit {
        preview_id: CanonicalUuid,
        preview_revision: DecimalU64,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImportFormatDto {
    ConManJson,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionKindDto {
    Rdp,
    Ssh,
    Telnet,
    Local,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialKindDto {
    Password,
    SshKey,
    SshKeyWithPassphrase,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImportWarningCodeDto {
    UnsupportedCredential,
    InvalidEntry,
    DuplicateEntry,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SearchDirectionDto {
    Forward,
    Backward,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RdpResyncReasonDto {
    BaselineMismatch,
    DecodeFailure,
    PresentationTimeout,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TerminalSizeDto {
    pub rows: u16,
    pub cols: u16,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SearchCursorDto {
    pub absolute_line: DecimalU64,
    pub column: u16,
    pub owner_content_revision: DecimalU64,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyModifiersDto {
    pub ctrl: bool,
    pub alt: bool,
    pub shift: bool,
    pub sup: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum KeyDto {
    Char { value: char },
    Enter {},
    Tab {},
    Backspace {},
    Escape {},
    Up {},
    Down {},
    Left {},
    Right {},
    Home {},
    End {},
    PageUp {},
    PageDown {},
    Insert {},
    Delete {},
    F { value: u8 },
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyEventDto {
    pub key: KeyDto,
    pub mods: KeyModifiersDto,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MouseButtonDto {
    Left,
    Middle,
    Right,
    ScrollUp,
    ScrollDown,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MouseActionDto {
    Press,
    Release,
    Move,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MouseEventDto {
    pub button: MouseButtonDto,
    pub action: MouseActionDto,
    pub row: u16,
    pub col: u16,
    pub mods: KeyModifiersDto,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum RdpInputEventDto {
    KeyDown {
        scancode: u8,
        extended: bool,
    },
    KeyUp {
        scancode: u8,
        extended: bool,
    },
    MouseMove {
        x: u16,
        y: u16,
    },
    MouseDown {
        button: RdpMouseButtonDto,
        x: u16,
        y: u16,
    },
    MouseUp {
        button: RdpMouseButtonDto,
        x: u16,
        y: u16,
    },
    Scroll {
        delta: i16,
        vertical: bool,
        x: u16,
        y: u16,
    },
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RdpMouseButtonDto {
    Left,
    Middle,
    Right,
    X1,
    X2,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum RdpClipboardCommandDto {
    SetActive {
        active: bool,
    },
    PublishLocal {
        revision: DecimalU64,
        snapshot: RdpClipboardSnapshotDto,
    },
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum RdpClipboardSnapshotDto {
    Empty {},
    Text { transfer_id: CanonicalUuid },
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
#[allow(clippy::large_enum_variant)] // Preserve the direct typed DTO shape; wire size is independently capped.
pub enum SessionTargetDto {
    Saved {
        connection_id: DecimalI64,
    },
    QuickConnect {
        target: QuickConnectTargetDto,
        auth: QuickConnectAuthDto,
    },
    GatewayTerminal {},
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum QuickConnectTargetDto {
    Ssh {
        host: String,
        port: u16,
        username: String,
    },
    Rdp {
        host: String,
        port: u16,
        username: String,
        #[serde(deserialize_with = "deserialize_required_nullable")]
        domain: RequiredNullable<String>,
        width: u16,
        height: u16,
        color_depth: u32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum QuickConnectAuthDto {
    SshPassword { transfer_id: CanonicalUuid },
    RdpPassword { transfer_id: CanonicalUuid },
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum SessionInputDto {
    Key { event: KeyEventDto },
    Mouse { event: MouseEventDto },
    Paste { transfer_id: CanonicalUuid },
    Scroll { offset: u32 },
    Rdp { events: Vec<RdpInputEventDto> },
    RdpClipboard { command: RdpClipboardCommandDto },
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum ChallengeResponseDto {
    AcceptSshHostKey {},
    RejectSshHostKey {},
    AcceptRdpCertificate {},
    RejectRdpCertificate {},
    Password {
        transfer_id: CanonicalUuid,
    },
    PrivateKey {
        key_transfer_id: CanonicalUuid,
        #[serde(deserialize_with = "deserialize_required_nullable")]
        passphrase_transfer_id: RequiredNullable<CanonicalUuid>,
    },
    KeyboardInteractive {
        transfer_ids: Vec<CanonicalUuid>,
    },
    Cancel {},
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum InlineSecretIntentDto {
    Keep {},
    Replace { transfer_id: CanonicalUuid },
    Clear {},
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum SecretChangeDto {
    Keep {},
    Replace { transfer_id: CanonicalUuid },
    Clear {},
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialSecretIntentDto {
    pub password: SecretChangeDto,
    pub ssh_key: SecretChangeDto,
    pub ssh_passphrase: SecretChangeDto,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ColorLabelDto {
    Red,
    Orange,
    Yellow,
    Green,
    Teal,
    Blue,
    Purple,
    Gray,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectionDto {
    pub id: DecimalI64,
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub group_id: RequiredNullable<DecimalI64>,
    pub name: String,
    pub kind: ConnectionKindDto,
    pub settings: ConnectionSettingsDto,
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub credential_source: RequiredNullable<CredentialSourceDto>,
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub color: RequiredNullable<ColorLabelDto>,
    pub sort: DecimalI64,
    pub created_at: DecimalI64,
    pub updated_at: DecimalI64,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupDto {
    pub id: DecimalI64,
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub parent_id: RequiredNullable<DecimalI64>,
    pub name: String,
    pub sort: DecimalI64,
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub default_credential: RequiredNullable<DecimalI64>,
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub color: RequiredNullable<ColorLabelDto>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialDto {
    pub id: DecimalI64,
    pub name: String,
    pub kind: CredentialKindDto,
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub folder_id: RequiredNullable<DecimalI64>,
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub username: RequiredNullable<String>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialFolderDto {
    pub id: DecimalI64,
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub parent_id: RequiredNullable<DecimalI64>,
    pub name: String,
    pub sort: DecimalI64,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "type",
    content = "value",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum ConnectionSettingsDto {
    Rdp(RdpSettingsDto),
    Ssh(SshSettingsDto),
    Telnet(TelnetSettingsDto),
    Local(LocalSettingsDto),
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalSettingsDto {}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RdpSettingsDto {
    pub host: String,
    pub port: u16,
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub domain: RequiredNullable<String>,
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub username: RequiredNullable<String>,
    pub width: u16,
    pub height: u16,
    pub color_depth: u32,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SshSettingsDto {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub auth_method: SshAuthMethodDto,
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub keepalive_secs: RequiredNullable<u16>,
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub startup_command: RequiredNullable<String>,
}

impl SshSettingsDto {
    /// Minimum allowed SSH keepalive interval in seconds.
    pub const KEEPALIVE_MIN_SECS: u16 = 10;
    /// Maximum allowed SSH keepalive interval in seconds.
    pub const KEEPALIVE_MAX_SECS: u16 = 3600;
    /// Maximum allowed SSH startup command length in UTF-8 bytes.
    pub const STARTUP_COMMAND_MAX_BYTES: usize = 1024;
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "method", rename_all = "snake_case", deny_unknown_fields)]
pub enum SshAuthMethodDto {
    Password {},
    PublicKey { key_ref: CredentialRefDto },
    Agent {},
    KeyboardInteractive {},
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretOwnerDto {
    Connection,
    Credential,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretPurposeDto {
    Password,
    SshKey,
    SshPassphrase,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialRefDto {
    pub owner: SecretOwnerDto,
    pub entity_id: DecimalI64,
    pub purpose: SecretPurposeDto,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelnetSettingsDto {
    pub host: String,
    pub port: u16,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "value",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum CredentialSourceDto {
    Object(DecimalI64),
    Inline(InlineCredentialDto),
    Prompt,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InlineCredentialDto {
    pub username: String,
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub domain: RequiredNullable<String>,
    pub has_secret: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayPreferencesDto {
    pub theme: ThemeModeDto,
    pub accent_color: AccentColorDto,
    pub density: DensityDto,
    pub terminal_theme: TerminalThemeDto,
    pub bundled_font: BundledFontDto,
    pub font_size: u8,
    pub scrollback_limit: u32,
    pub always_show_scrollbar: bool,
    pub plain_copy_paste_shortcuts: bool,
    pub copy_on_select: bool,
    pub confirm_close_active_tab: bool,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThemeModeDto {
    System,
    Dark,
    Light,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccentColorDto {
    Blue,
    Teal,
    Green,
    Purple,
    System,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DensityDto {
    Compact,
    Cosy,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TerminalThemeDto {
    Dark,
    Light,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BundledFontDto {
    JetBrainsMonoNerdFontMono,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImportWarningCodeValue {
    UnsupportedCredential,
    InvalidEntry,
    DuplicateEntry,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EffectiveLimitsDto {
    pub max_sessions: u8,
    pub max_rdp_sessions: u8,
    pub max_rdp_width: u16,
    pub max_rdp_height: u16,
    pub max_rdp_aggregate_pixels: DecimalU64,
    pub max_terminal_cols: u16,
    pub max_terminal_rows: u16,
    pub max_terminal_history_bytes: DecimalU64,
    pub max_import_bytes: DecimalU64,
    pub max_clipboard_bytes: u32,
    pub max_secret_bytes: u32,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImportWarningCodeValueDto {
    UnsupportedCredential,
    InvalidEntry,
    DuplicateEntry,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SearchDirectionValueDto {
    Forward,
    Backward,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportCountsDto {
    pub connections: u32,
    pub groups: u32,
    pub credentials: u32,
    pub credential_folders: u32,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportWarningDto {
    pub code: ImportWarningCodeDto,
    pub count: u32,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportPreviewDto {
    pub preview_id: CanonicalUuid,
    pub revision: DecimalU64,
    pub format: ImportFormatDto,
    pub profile_counts: ImportCountsDto,
    pub warnings: Vec<ImportWarningDto>,
    pub contains_secrets: bool,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportStatsDto {
    pub counts: ImportCountsDto,
    pub secrets_imported: u32,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum SearchOutcomeDto {
    Page {
        matches: Vec<SearchMatchDto>,
        #[serde(deserialize_with = "deserialize_required_nullable")]
        next_cursor: RequiredNullable<SearchCursorDto>,
        truncated: bool,
    },
    StaleSurface {
        current_owner_content_revision: DecimalU64,
    },
    SearchExpired {},
    InvalidStream {},
    ResourceLimit {},
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SearchMatchDto {
    pub absolute_line: DecimalU64,
    pub start_col: u16,
    pub end_col: u16,
}

impl CommandEnvelope {
    pub fn validate(&self) -> Result<(), crate::ProtocolError> {
        use CommandDto as C;
        let session_scope = self.session_id.0.is_some() && self.session_generation.0.is_some();
        if self.session_id.0.is_some() != self.session_generation.0.is_some() {
            return Err(crate::ProtocolError::InvalidRequest);
        }
        let (needs_session, needs_revision, needs_idempotency) = match &self.command {
            C::Bootstrap {}
            | C::ListWorkspace {}
            | C::QueryOutcome { .. }
            | C::RequestControl {}
            | C::ImportPreview { .. }
            | C::ExportSecretFree {}
            | C::OpenSession { .. } => (false, false, false),
            C::Mutate { .. } => (false, true, true),
            C::CloseSession {}
            | C::DetachSession {}
            | C::AttachSession {}
            | C::SessionInput { .. }
            | C::ResizeSession { .. }
            | C::ResizeRdpSession { .. }
            | C::ResyncRdpFrame { .. }
            | C::SetViewport { .. }
            | C::StartTerminalSearch { .. }
            | C::ContinueTerminalSearch { .. }
            | C::CancelTerminalSearch { .. }
            | C::ClipboardPasteText { .. }
            | C::RespondChallenge { .. } => (true, false, false),
        };
        if needs_session != session_scope
            || needs_revision != self.expected_revision.0.is_some()
            || needs_idempotency != self.idempotency_id.0.is_some()
        {
            return Err(crate::ProtocolError::InvalidRequest);
        }
        if let C::QueryOutcome { idempotency_id } = &self.command {
            if self.idempotency_id.0.is_some() || self.expected_revision.0.is_some() {
                return Err(crate::ProtocolError::InvalidRequest);
            }
            if idempotency_id == &self.request_id {
                return Err(crate::ProtocolError::InvalidRequest);
            }
        }
        if matches!(&self.command, C::Mutate { .. })
            && self.idempotency_id.0.as_ref() == Some(&self.request_id)
        {
            return Err(crate::ProtocolError::InvalidRequest);
        }
        validate_command(&self.command)
    }
}

fn check_string(value: &str, max: usize) -> Result<(), crate::ProtocolError> {
    if value.len() > max {
        Err(crate::ProtocolError::ResourceLimit)
    } else {
        Ok(())
    }
}
fn check_array<T>(values: &[T], max: usize) -> Result<(), crate::ProtocolError> {
    if values.len() > max {
        Err(crate::ProtocolError::ResourceLimit)
    } else {
        Ok(())
    }
}

fn validate_command(command: &CommandDto) -> Result<(), crate::ProtocolError> {
    use CommandDto as C;
    match command {
        C::Mutate { operation } => validate_mutation(operation),
        C::ImportPreview { filename, .. } => check_string(filename, 255),
        C::OpenSession {
            target: SessionTargetDto::QuickConnect { target, auth },
            ..
        } => validate_quick_connect(target, auth),
        C::SessionInput { input, .. } => validate_session_input(input),
        C::StartTerminalSearch { query, from, .. } => {
            if query.is_empty() || from.owner_content_revision.0 == 0 {
                return Err(crate::ProtocolError::InvalidRequest);
            }
            check_string(query, crate::MAX_SEARCH_QUERY_BYTES)
        }
        C::ContinueTerminalSearch { from, .. } => {
            if from.owner_content_revision.0 == 0 {
                Err(crate::ProtocolError::InvalidRequest)
            } else {
                Ok(())
            }
        }
        C::ResyncRdpFrame {
            frame_epoch,
            frame_sequence,
            ..
        } => {
            if frame_epoch.0 == 0 || frame_sequence.0 == 0 {
                Err(crate::ProtocolError::InvalidRequest)
            } else {
                Ok(())
            }
        }
        C::ResizeRdpSession { width, height } => validate_rdp_dimensions(*width, *height),
        C::RespondChallenge {
            response: ChallengeResponseDto::KeyboardInteractive { transfer_ids },
            ..
        } => check_array(transfer_ids, 32),
        _ => Ok(()),
    }
}

fn validate_quick_connect(
    target: &QuickConnectTargetDto,
    auth: &QuickConnectAuthDto,
) -> Result<(), crate::ProtocolError> {
    let paired = matches!(
        (target, auth),
        (
            QuickConnectTargetDto::Ssh { .. },
            QuickConnectAuthDto::SshPassword { .. }
        ) | (
            QuickConnectTargetDto::Rdp { .. },
            QuickConnectAuthDto::RdpPassword { .. }
        )
    );
    if !paired {
        return Err(crate::ProtocolError::InvalidRequest);
    }
    match target {
        QuickConnectTargetDto::Ssh {
            host,
            port,
            username,
        } => {
            check_string(host, 253)?;
            check_string(username, 256)?;
            if host.is_empty() || *port == 0 {
                return Err(crate::ProtocolError::InvalidRequest);
            }
        }
        QuickConnectTargetDto::Rdp {
            host,
            port,
            username,
            domain,
            width,
            height,
            ..
        } => {
            check_string(host, 253)?;
            check_string(username, 256)?;
            if let Some(domain) = &domain.0 {
                check_string(domain, 256)?;
            }
            if host.is_empty() || *port == 0 {
                return Err(crate::ProtocolError::InvalidRequest);
            }
            validate_rdp_dimensions(u32::from(*width), u32::from(*height))?;
        }
    }
    Ok(())
}

pub(crate) fn validate_rdp_dimensions(width: u32, height: u32) -> Result<(), crate::ProtocolError> {
    let rgba_bytes = u64::from(width)
        .checked_mul(u64::from(height))
        .and_then(|pixels| pixels.checked_mul(4));
    if width == 0
        || height == 0
        || width > u32::from(crate::rdp::MAX_RDP_WIDTH)
        || height > u32::from(crate::rdp::MAX_RDP_HEIGHT)
        || rgba_bytes.is_none_or(|bytes| {
            bytes > u64::from(crate::rdp::MAX_RDP_WIDTH) * u64::from(crate::rdp::MAX_RDP_HEIGHT) * 4
        })
    {
        Err(crate::ProtocolError::ResourceLimit)
    } else {
        Ok(())
    }
}

fn validate_mutation(value: &WorkspaceMutationDto) -> Result<(), crate::ProtocolError> {
    match value {
        WorkspaceMutationDto::UpsertConnection {
            value,
            secret_intent,
        } => {
            validate_connection(value)?;
            let inline_source = matches!(
                &value.credential_source.0,
                Some(CredentialSourceDto::Inline(_))
            );
            let secret_intent_valid = match secret_intent {
                InlineSecretIntentDto::Keep {} => true,
                // Preserve the frozen inline-secret contract and additionally
                // allow Clear for a genuinely source-less profile creation.
                InlineSecretIntentDto::Clear {} => {
                    inline_source || value.credential_source.0.is_none()
                }
                InlineSecretIntentDto::Replace { .. } => inline_source,
            };
            if !secret_intent_valid {
                return Err(crate::ProtocolError::InvalidRequest);
            }
            Ok(())
        }
        WorkspaceMutationDto::UpsertGroup { value } => check_string(&value.name, 256),
        WorkspaceMutationDto::UpsertCredential {
            value,
            secret_intent,
        } => {
            check_string(&value.name, 256)?;
            if let Some(username) = &value.username.0 {
                check_string(username, 256)?;
            }
            validate_credential_secret_intent(value.kind, secret_intent)
        }
        WorkspaceMutationDto::UpsertCredentialFolder { value } => check_string(&value.name, 256),
        WorkspaceMutationDto::SetPreferences { .. } => Ok(()),
        _ => Ok(()),
    }
}

fn validate_credential_secret_intent(
    kind: CredentialKindDto,
    intent: &CredentialSecretIntentDto,
) -> Result<(), crate::ProtocolError> {
    let is_clear = |change: &SecretChangeDto| matches!(change, SecretChangeDto::Clear {});
    let replacement = |change: &SecretChangeDto| match change {
        SecretChangeDto::Replace { transfer_id } => Some(transfer_id.clone()),
        SecretChangeDto::Keep {} | SecretChangeDto::Clear {} => None,
    };

    let (first_transfer, second_transfer) = match kind {
        CredentialKindDto::Password => {
            if !is_clear(&intent.ssh_key) || !is_clear(&intent.ssh_passphrase) {
                return Err(crate::ProtocolError::InvalidRequest);
            }
            (replacement(&intent.password), None)
        }
        CredentialKindDto::SshKey => {
            if !is_clear(&intent.password) || !is_clear(&intent.ssh_passphrase) {
                return Err(crate::ProtocolError::InvalidRequest);
            }
            (replacement(&intent.ssh_key), None)
        }
        CredentialKindDto::SshKeyWithPassphrase => {
            if !is_clear(&intent.password) {
                return Err(crate::ProtocolError::InvalidRequest);
            }
            (
                replacement(&intent.ssh_key),
                replacement(&intent.ssh_passphrase),
            )
        }
    };
    if first_transfer.is_some() && first_transfer == second_transfer {
        return Err(crate::ProtocolError::InvalidRequest);
    }
    Ok(())
}

pub(crate) fn validate_connection(value: &ConnectionDto) -> Result<(), crate::ProtocolError> {
    check_string(&value.name, 256)?;
    let kind_matches = matches!(
        (&value.kind, &value.settings),
        (ConnectionKindDto::Rdp, ConnectionSettingsDto::Rdp(_))
            | (ConnectionKindDto::Ssh, ConnectionSettingsDto::Ssh(_))
            | (ConnectionKindDto::Telnet, ConnectionSettingsDto::Telnet(_))
            | (ConnectionKindDto::Local, ConnectionSettingsDto::Local(_))
    );
    if !kind_matches {
        return Err(crate::ProtocolError::InvalidRequest);
    }
    match &value.settings {
        ConnectionSettingsDto::Rdp(settings) => {
            check_string(&settings.host, 253)?;
            if let Some(domain) = &settings.domain.0 {
                check_string(domain, 256)?;
            }
            if let Some(username) = &settings.username.0 {
                check_string(username, 256)?;
            }
        }
        ConnectionSettingsDto::Ssh(settings) => {
            check_string(&settings.host, 253)?;
            check_string(&settings.username, 256)?;
            if let SshAuthMethodDto::PublicKey { key_ref } = &settings.auth_method
                && key_ref.purpose != SecretPurposeDto::SshKey
            {
                return Err(crate::ProtocolError::InvalidRequest);
            }
            if let Some(keepalive_secs) = settings.keepalive_secs.0
                && !(SshSettingsDto::KEEPALIVE_MIN_SECS..=SshSettingsDto::KEEPALIVE_MAX_SECS)
                    .contains(&keepalive_secs)
            {
                return Err(crate::ProtocolError::InvalidRequest);
            }
            if let Some(startup_command) = &settings.startup_command.0 {
                check_string(startup_command, SshSettingsDto::STARTUP_COMMAND_MAX_BYTES)?;
                if startup_command
                    .chars()
                    .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
                {
                    return Err(crate::ProtocolError::InvalidRequest);
                }
            }
        }
        ConnectionSettingsDto::Telnet(settings) => check_string(&settings.host, 253)?,
        ConnectionSettingsDto::Local(_) => {}
    }
    if let Some(CredentialSourceDto::Inline(inline)) = &value.credential_source.0 {
        check_string(&inline.username, 256)?;
        if let Some(domain) = &inline.domain.0 {
            check_string(domain, 256)?;
        }
    }
    Ok(())
}

fn validate_session_input(value: &SessionInputDto) -> Result<(), crate::ProtocolError> {
    match value {
        SessionInputDto::Rdp { events } => check_array(events, 512),
        SessionInputDto::Key { event } => {
            if matches!(&event.key, KeyDto::F { value } if !(1..=24).contains(value)) {
                return Err(crate::ProtocolError::InvalidRequest);
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ssh_connection(source: Option<CredentialSourceDto>) -> ConnectionDto {
        ConnectionDto {
            id: DecimalI64(0),
            group_id: RequiredNullable(None),
            name: "SSH profile".to_owned(),
            kind: ConnectionKindDto::Ssh,
            settings: ConnectionSettingsDto::Ssh(SshSettingsDto {
                host: "example.invalid".to_owned(),
                port: 22,
                username: "operator".to_owned(),
                auth_method: SshAuthMethodDto::Agent {},
                keepalive_secs: RequiredNullable(None),
                startup_command: RequiredNullable(None),
            }),
            credential_source: RequiredNullable(source),
            color: RequiredNullable(None),
            sort: DecimalI64(0),
            created_at: DecimalI64(0),
            updated_at: DecimalI64(0),
        }
    }

    fn validate(
        source: Option<CredentialSourceDto>,
        intent: InlineSecretIntentDto,
    ) -> Result<(), crate::ProtocolError> {
        validate_mutation(&WorkspaceMutationDto::UpsertConnection {
            value: ssh_connection(source),
            secret_intent: intent,
        })
    }

    fn credential_intent(
        kind: CredentialKindDto,
        password: SecretChangeDto,
        ssh_key: SecretChangeDto,
        ssh_passphrase: SecretChangeDto,
    ) -> Result<(), crate::ProtocolError> {
        validate_mutation(&WorkspaceMutationDto::UpsertCredential {
            value: CredentialDto {
                id: DecimalI64(0),
                name: "Credential".to_owned(),
                kind,
                folder_id: RequiredNullable(None),
                username: RequiredNullable(Some("operator".to_owned())),
            },
            secret_intent: CredentialSecretIntentDto {
                password,
                ssh_key,
                ssh_passphrase,
            },
        })
    }

    fn clear() -> SecretChangeDto {
        SecretChangeDto::Clear {}
    }

    fn keep() -> SecretChangeDto {
        SecretChangeDto::Keep {}
    }

    fn replace(id: u128) -> SecretChangeDto {
        SecretChangeDto::Replace {
            transfer_id: CanonicalUuid(uuid::Uuid::from_u128(id)),
        }
    }

    #[test]
    fn credential_secret_intent_requires_unused_purposes_to_be_clear() {
        assert_eq!(
            credential_intent(CredentialKindDto::Password, replace(1), clear(), clear(),),
            Ok(())
        );
        assert_eq!(
            credential_intent(CredentialKindDto::Password, keep(), keep(), clear(),),
            Err(crate::ProtocolError::InvalidRequest)
        );
        assert_eq!(
            credential_intent(CredentialKindDto::Password, replace(1), replace(2), clear(),),
            Err(crate::ProtocolError::InvalidRequest)
        );
        assert_eq!(
            credential_intent(CredentialKindDto::SshKey, clear(), replace(2), clear(),),
            Ok(())
        );
    }

    #[test]
    fn credential_secret_intent_requires_unique_supported_transfer_ids() {
        assert_eq!(
            credential_intent(
                CredentialKindDto::SshKeyWithPassphrase,
                clear(),
                replace(3),
                replace(4),
            ),
            Ok(())
        );
        assert_eq!(
            credential_intent(
                CredentialKindDto::SshKeyWithPassphrase,
                clear(),
                replace(3),
                replace(3),
            ),
            Err(crate::ProtocolError::InvalidRequest)
        );
        assert_eq!(
            credential_intent(
                CredentialKindDto::SshKeyWithPassphrase,
                keep(),
                clear(),
                replace(4),
            ),
            Err(crate::ProtocolError::InvalidRequest)
        );
    }

    #[test]
    fn inline_secret_shapes_keep_contract_and_allow_source_less_clear() {
        let inline = || {
            CredentialSourceDto::Inline(InlineCredentialDto {
                username: "operator".to_owned(),
                domain: RequiredNullable(None),
                has_secret: true,
            })
        };
        let replace = || InlineSecretIntentDto::Replace {
            transfer_id: CanonicalUuid(uuid::Uuid::from_u128(1)),
        };

        assert!(validate(None, InlineSecretIntentDto::Keep {}).is_ok());
        assert!(validate(None, InlineSecretIntentDto::Clear {}).is_ok());
        assert!(validate(Some(inline()), InlineSecretIntentDto::Clear {}).is_ok());
        assert!(validate(Some(inline()), replace()).is_ok());
        assert_eq!(
            validate(None, replace()),
            Err(crate::ProtocolError::InvalidRequest)
        );
        for source in [
            CredentialSourceDto::Object(DecimalI64(3)),
            CredentialSourceDto::Prompt,
        ] {
            assert!(validate(Some(source.clone()), InlineSecretIntentDto::Keep {}).is_ok());
            assert_eq!(
                validate(Some(source), InlineSecretIntentDto::Clear {}),
                Err(crate::ProtocolError::InvalidRequest)
            );
        }
    }

    #[test]
    fn rdp_resync_is_session_scoped_and_requires_nonzero_stream_position() {
        let uuid = CanonicalUuid(uuid::Uuid::from_u128(1));
        let envelope =
            |session_id, session_generation, frame_epoch, frame_sequence| CommandEnvelope {
                request_id: CanonicalUuid(uuid::Uuid::from_u128(2)),
                gateway_epoch: uuid.clone(),
                lease_generation: DecimalU64(3),
                session_id: RequiredNullable(session_id),
                session_generation: RequiredNullable(session_generation),
                expected_revision: RequiredNullable(None),
                idempotency_id: RequiredNullable(None),
                command: CommandDto::ResyncRdpFrame {
                    frame_epoch: DecimalU64(frame_epoch),
                    frame_sequence: DecimalU64(frame_sequence),
                    reason: RdpResyncReasonDto::BaselineMismatch,
                },
            };
        assert!(
            envelope(Some(uuid.clone()), Some(DecimalU64(4)), 1, 2)
                .validate()
                .is_ok()
        );
        assert_eq!(
            envelope(Some(uuid.clone()), Some(DecimalU64(4)), 0, 2).validate(),
            Err(crate::ProtocolError::InvalidRequest)
        );
        assert_eq!(
            envelope(None, None, 1, 2).validate(),
            Err(crate::ProtocolError::InvalidRequest)
        );
    }

    #[test]
    fn quick_connect_requires_closed_matching_target_and_password_auth() {
        let ssh = QuickConnectTargetDto::Ssh {
            host: "host.invalid".into(),
            port: 22,
            username: "operator".into(),
        };
        let ssh_auth = QuickConnectAuthDto::SshPassword {
            transfer_id: CanonicalUuid(uuid::Uuid::from_u128(9)),
        };
        assert_eq!(validate_quick_connect(&ssh, &ssh_auth), Ok(()));
        assert_eq!(
            validate_quick_connect(
                &ssh,
                &QuickConnectAuthDto::RdpPassword {
                    transfer_id: CanonicalUuid(uuid::Uuid::from_u128(9)),
                }
            ),
            Err(crate::ProtocolError::InvalidRequest)
        );
        assert_eq!(
            validate_quick_connect(
                &QuickConnectTargetDto::Ssh {
                    host: String::new(),
                    port: 22,
                    username: "operator".into(),
                },
                &ssh_auth,
            ),
            Err(crate::ProtocolError::InvalidRequest)
        );
        assert!(serde_json::from_str::<QuickConnectTargetDto>(
            r#"{"type":"ssh","host":"host.invalid","port":22,"username":"operator","name":"persisted"}"#
        )
        .is_err());
    }

    #[test]
    fn rdp_pixel_resize_is_session_scoped_and_uses_bounded_pixel_dimensions() {
        let gateway_epoch = CanonicalUuid(uuid::Uuid::from_u128(1));
        let envelope = |session_id, session_generation, width, height| CommandEnvelope {
            request_id: CanonicalUuid(uuid::Uuid::from_u128(2)),
            gateway_epoch: gateway_epoch.clone(),
            lease_generation: DecimalU64(3),
            session_id: RequiredNullable(session_id),
            session_generation: RequiredNullable(session_generation),
            expected_revision: RequiredNullable(None),
            idempotency_id: RequiredNullable(None),
            command: CommandDto::ResizeRdpSession { width, height },
        };
        let session_id = CanonicalUuid(uuid::Uuid::from_u128(4));

        let valid = envelope(Some(session_id.clone()), Some(DecimalU64(5)), 1920, 1080);
        valid
            .validate()
            .expect("maximum browser RDP pixels are valid");
        assert!(crate::command_requires_owner(&valid.command));
        let encoded = crate::serialize_control(&valid).unwrap();
        assert_eq!(crate::parse_command(&encoded).unwrap(), valid);

        assert_eq!(
            envelope(None, None, 1920, 1080).validate(),
            Err(crate::ProtocolError::InvalidRequest)
        );
        assert_eq!(
            envelope(Some(session_id.clone()), Some(DecimalU64(5)), 0, 1).validate(),
            Err(crate::ProtocolError::ResourceLimit)
        );
        assert_eq!(
            envelope(Some(session_id.clone()), Some(DecimalU64(5)), 1921, 1080).validate(),
            Err(crate::ProtocolError::ResourceLimit)
        );
        assert_eq!(
            envelope(Some(session_id), Some(DecimalU64(5)), 1920, 1081).validate(),
            Err(crate::ProtocolError::ResourceLimit)
        );
    }
}
