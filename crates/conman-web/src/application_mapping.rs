//! Exact conversions between the frozen wire DTOs and the neutral C1 model.
//!
//! Conversions are explicit where the wire contract intentionally differs
//! from the native model (notably integer IDs and Local settings).

use cm_core::application::{ApplicationControl, BundledFont};
use cm_core::{
    AccentColor, ApplicationSessionStatus, BootstrapDto, Capability, ColorLabel, Connection,
    ConnectionId, ConnectionKind, ConnectionSettings, Credential, CredentialFolder,
    CredentialFolderId, CredentialId, CredentialKind, CredentialPurpose, CredentialRef,
    CredentialSource, Density, EffectiveLimits, ExitStatus, GatewayPreferences, Group, GroupId,
    LocalSettings, MAX_WORKSPACE_RECOVERY_REFS, RdpSettings, SecretRefId, SessionDto,
    SessionFailureKind, SessionId, SshAuthMethod, SshSettings, TelnetSettings, TerminalTheme,
    ThemeMode, WorkspaceDto, WorkspaceRevision,
};
use cm_web_protocol::{
    AccentColorDto, BootstrapResultDto, BundledFontDto, CapabilityDto, ColorLabelDto,
    ConnectionDto, ConnectionKindDto, ConnectionSettingsDto, ControlStateDto, CredentialDto,
    CredentialFolderDto, CredentialKindDto, CredentialRefDto, CredentialSourceDto, DensityDto,
    EffectiveLimitsDto, GatewayPreferencesDto, GroupDto, SessionDto as WireSession,
    SessionFailureKindDto, SessionKindDto, SessionStatusDto, SshAuthMethodDto, TerminalThemeDto,
    ThemeModeDto, WorkspaceDto as WireWorkspace, WorkspaceSnapshotPayload,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MappingError {
    UnsupportedGatewayTerminalSession,
    InvalidConnection,
}

pub(crate) fn bootstrap(
    source: &BootstrapResultDto,
    snapshot: WorkspaceSnapshotPayload,
    session_ids: &mut Vec<(cm_web_protocol::CanonicalUuid, SessionId)>,
) -> Result<BootstrapDto, MappingError> {
    if snapshot.workspace.revision != source.workspace_revision {
        return Err(MappingError::InvalidConnection);
    }
    let workspace = workspace(snapshot.workspace)?;
    let mut sessions = Vec::with_capacity(source.sessions.len());
    for (index, session) in source.sessions.iter().enumerate() {
        let id = SessionId(u64::try_from(index + 1).map_err(|_| MappingError::InvalidConnection)?);
        session_ids.push((session.id.clone(), id));
        sessions.push(session_dto(session, id)?);
    }
    Ok(BootstrapDto {
        workspace_revision: WorkspaceRevision(source.workspace_revision.0),
        control: control(source.control_state),
        capabilities: source
            .capabilities
            .iter()
            .copied()
            .map(capability)
            .collect(),
        workspace,
        preferences: preferences(&source.preferences),
        sessions,
        limits: limits(&source.limits),
    })
}

pub(crate) fn workspace(source: WireWorkspace) -> Result<WorkspaceDto, MappingError> {
    if source.recovery_required.len() > MAX_WORKSPACE_RECOVERY_REFS
        || source
            .recovery_required
            .iter()
            .any(|reference| reference.entity_id.0 <= 0)
    {
        return Err(MappingError::InvalidConnection);
    }
    Ok(WorkspaceDto {
        revision: WorkspaceRevision(source.revision.0),
        connections: source
            .connections
            .into_iter()
            .map(connection)
            .collect::<Result<_, _>>()?,
        groups: source.groups.into_iter().map(group).collect(),
        credentials: source.credentials.into_iter().map(credential).collect(),
        credential_folders: source.credential_folders.into_iter().map(folder).collect(),
        recovery_required: source
            .recovery_required
            .into_iter()
            .map(crate::browser_application::secret_ref_id)
            .collect::<Vec<SecretRefId>>()
            .into_boxed_slice(),
    })
}

pub(crate) fn preferences(source: &GatewayPreferencesDto) -> GatewayPreferences {
    GatewayPreferences {
        theme: match source.theme {
            ThemeModeDto::System => ThemeMode::System,
            ThemeModeDto::Dark => ThemeMode::Dark,
            ThemeModeDto::Light => ThemeMode::Light,
        },
        accent_color: match source.accent_color {
            AccentColorDto::Blue => AccentColor::Blue,
            AccentColorDto::Teal => AccentColor::Teal,
            AccentColorDto::Green => AccentColor::Green,
            AccentColorDto::Purple => AccentColor::Purple,
            AccentColorDto::System => AccentColor::System,
        },
        density: match source.density {
            DensityDto::Compact => Density::Compact,
            DensityDto::Cosy => Density::Cosy,
        },
        terminal_theme: match source.terminal_theme {
            TerminalThemeDto::Dark => TerminalTheme::Dark,
            TerminalThemeDto::Light => TerminalTheme::Light,
        },
        bundled_font: match source.bundled_font {
            BundledFontDto::JetBrainsMonoNerdFontMono => BundledFont::JetBrainsMonoNerdFontMono,
        },
        font_size: source.font_size,
        scrollback_limit: source.scrollback_limit,
        always_show_scrollbar: source.always_show_scrollbar,
        plain_copy_paste_shortcuts: source.plain_copy_paste_shortcuts,
        copy_on_select: source.copy_on_select,
        confirm_close_active_tab: source.confirm_close_active_tab,
    }
}

pub(crate) fn preferences_dto(source: GatewayPreferences) -> GatewayPreferencesDto {
    GatewayPreferencesDto {
        theme: match source.theme {
            ThemeMode::System => ThemeModeDto::System,
            ThemeMode::Dark => ThemeModeDto::Dark,
            ThemeMode::Light => ThemeModeDto::Light,
        },
        accent_color: match source.accent_color {
            AccentColor::Blue => AccentColorDto::Blue,
            AccentColor::Teal => AccentColorDto::Teal,
            AccentColor::Green => AccentColorDto::Green,
            AccentColor::Purple => AccentColorDto::Purple,
            AccentColor::System => AccentColorDto::System,
        },
        density: match source.density {
            Density::Compact => DensityDto::Compact,
            Density::Cosy => DensityDto::Cosy,
        },
        terminal_theme: match source.terminal_theme {
            TerminalTheme::Dark => TerminalThemeDto::Dark,
            TerminalTheme::Light => TerminalThemeDto::Light,
        },
        bundled_font: match source.bundled_font {
            BundledFont::JetBrainsMonoNerdFontMono => BundledFontDto::JetBrainsMonoNerdFontMono,
        },
        font_size: source.font_size,
        scrollback_limit: source.scrollback_limit,
        always_show_scrollbar: source.always_show_scrollbar,
        plain_copy_paste_shortcuts: source.plain_copy_paste_shortcuts,
        copy_on_select: source.copy_on_select,
        confirm_close_active_tab: source.confirm_close_active_tab,
    }
}

pub(crate) fn control(source: ControlStateDto) -> ApplicationControl {
    match source {
        ControlStateDto::Available => ApplicationControl::Available,
        ControlStateDto::ControlledByThisBrowser => ApplicationControl::ControlledByThisApplication,
        ControlStateDto::ReadOnlyOtherBrowser => ApplicationControl::ReadOnlyOtherApplication,
    }
}

fn limits(source: &EffectiveLimitsDto) -> EffectiveLimits {
    EffectiveLimits {
        max_sessions: source.max_sessions,
        max_rdp_sessions: source.max_rdp_sessions,
        max_rdp_width: source.max_rdp_width,
        max_rdp_height: source.max_rdp_height,
        max_rdp_aggregate_pixels: source.max_rdp_aggregate_pixels.0,
        max_terminal_cols: source.max_terminal_cols,
        max_terminal_rows: source.max_terminal_rows,
        max_terminal_history_bytes: source.max_terminal_history_bytes.0,
        max_import_bytes: source.max_import_bytes.0,
        max_clipboard_bytes: source.max_clipboard_bytes,
        max_secret_bytes: source.max_secret_bytes,
    }
}

pub(crate) fn capability(source: CapabilityDto) -> Capability {
    match source {
        CapabilityDto::Ssh => Capability::Ssh,
        CapabilityDto::Telnet => Capability::Telnet,
        CapabilityDto::Rdp => Capability::Rdp,
        CapabilityDto::RdpResize => Capability::RdpResize,
        CapabilityDto::QuickConnectPassword => Capability::QuickConnectPassword,
        CapabilityDto::GatewayTerminal => Capability::GatewayTerminal,
        CapabilityDto::SavedCredentials => Capability::SavedCredentials,
        CapabilityDto::Import => Capability::Import,
        CapabilityDto::Export => Capability::Export,
        CapabilityDto::TextClipboard => Capability::TextClipboard,
        CapabilityDto::Search => Capability::Search,
        CapabilityDto::ControlTransfer => Capability::ControlTransfer,
        CapabilityDto::SecretStore => Capability::SecretStore,
    }
}

pub(crate) fn session_dto(source: &WireSession, id: SessionId) -> Result<SessionDto, MappingError> {
    let kind = match source.kind {
        SessionKindDto::Rdp => ConnectionKind::Rdp,
        SessionKindDto::Ssh => ConnectionKind::Ssh,
        SessionKindDto::Telnet => ConnectionKind::Telnet,
        SessionKindDto::GatewayTerminal => {
            return Err(MappingError::UnsupportedGatewayTerminalSession);
        }
    };
    let status = session_status(source.status.clone());
    Ok(SessionDto {
        id,
        generation: source.generation.0,
        kind,
        status,
        saved_connection_id: source
            .saved_connection_id
            .0
            .map(|id| cm_core::ConnectionId::new(id.0)),
        rdp_resize_ready: source.rdp_resize_ready,
    })
}

pub(crate) fn session_status(source: SessionStatusDto) -> ApplicationSessionStatus {
    match source {
        SessionStatusDto::Connecting {} => ApplicationSessionStatus::Connecting,
        SessionStatusDto::Connected {} => ApplicationSessionStatus::Connected,
        SessionStatusDto::Disconnected {} => ApplicationSessionStatus::Disconnected,
        SessionStatusDto::Exited { success, code } => {
            ApplicationSessionStatus::Exited(ExitStatus { success, code })
        }
        SessionStatusDto::Failed { reason } => {
            ApplicationSessionStatus::Failed(session_failure(reason))
        }
    }
}

pub(crate) fn session_failure(source: SessionFailureKindDto) -> SessionFailureKind {
    match source {
        SessionFailureKindDto::Setup => SessionFailureKind::Setup,
        SessionFailureKindDto::Authentication => SessionFailureKind::Authentication,
        SessionFailureKindDto::TrustRejected => SessionFailureKind::TrustRejected,
        SessionFailureKindDto::DestinationDenied => SessionFailureKind::DestinationDenied,
        SessionFailureKindDto::Timeout => SessionFailureKind::Timeout,
        SessionFailureKindDto::Disconnected => SessionFailureKind::Disconnected,
        SessionFailureKindDto::ResourceLimit => SessionFailureKind::ResourceLimit,
        SessionFailureKindDto::Cancelled => SessionFailureKind::Cancelled,
    }
}

pub(crate) fn challenge_kind(source: cm_web_protocol::ChallengeKindDto) -> cm_core::ChallengeKind {
    use cm_web_protocol::ChallengeKindDto as W;
    match source {
        W::SshHost {
            host,
            fingerprint,
            changed,
        } => cm_core::ChallengeKind::SshHost {
            host,
            fingerprint,
            changed,
        },
        W::RdpCertificate {
            host,
            fingerprint,
            changed,
        } => cm_core::ChallengeKind::RdpCertificate {
            host,
            fingerprint,
            changed,
        },
        W::Password {} => cm_core::ChallengeKind::Password,
        W::PrivateKey {} => cm_core::ChallengeKind::PrivateKey,
        W::KeyboardInteractive { prompts } => cm_core::ChallengeKind::KeyboardInteractive(prompts),
    }
}

fn color_label_from_wire(source: ColorLabelDto) -> ColorLabel {
    match source {
        ColorLabelDto::Red => ColorLabel::Red,
        ColorLabelDto::Orange => ColorLabel::Orange,
        ColorLabelDto::Yellow => ColorLabel::Yellow,
        ColorLabelDto::Green => ColorLabel::Green,
        ColorLabelDto::Teal => ColorLabel::Teal,
        ColorLabelDto::Blue => ColorLabel::Blue,
        ColorLabelDto::Purple => ColorLabel::Purple,
        ColorLabelDto::Gray => ColorLabel::Gray,
    }
}

pub(crate) fn color_label_to_wire(source: ColorLabel) -> ColorLabelDto {
    match source {
        ColorLabel::Red => ColorLabelDto::Red,
        ColorLabel::Orange => ColorLabelDto::Orange,
        ColorLabel::Yellow => ColorLabelDto::Yellow,
        ColorLabel::Green => ColorLabelDto::Green,
        ColorLabel::Teal => ColorLabelDto::Teal,
        ColorLabel::Blue => ColorLabelDto::Blue,
        ColorLabel::Purple => ColorLabelDto::Purple,
        ColorLabel::Gray => ColorLabelDto::Gray,
    }
}

pub(crate) fn group(source: GroupDto) -> Group {
    Group {
        id: GroupId::new(source.id.0),
        parent_id: source.parent_id.0.map(|id| GroupId::new(id.0)),
        name: source.name,
        sort: source.sort.0,
        default_credential: source
            .default_credential
            .0
            .map(|id| CredentialId::new(id.0)),
        color: source.color.0.map(color_label_from_wire),
    }
}

pub(crate) fn to_group_dto(source: Group) -> GroupDto {
    GroupDto {
        id: cm_web_protocol::DecimalI64(source.id.get()),
        parent_id: cm_web_protocol::RequiredNullable(
            source
                .parent_id
                .map(|id| cm_web_protocol::DecimalI64(id.get())),
        ),
        name: source.name,
        sort: cm_web_protocol::DecimalI64(source.sort),
        default_credential: cm_web_protocol::RequiredNullable(
            source
                .default_credential
                .map(|id| cm_web_protocol::DecimalI64(id.get())),
        ),
        color: cm_web_protocol::RequiredNullable(source.color.map(color_label_to_wire)),
    }
}

fn credential(source: CredentialDto) -> Credential {
    Credential {
        id: CredentialId::new(source.id.0),
        name: source.name,
        kind: match source.kind {
            CredentialKindDto::Password => CredentialKind::Password,
            CredentialKindDto::SshKey => CredentialKind::SshKey,
            CredentialKindDto::SshKeyWithPassphrase => CredentialKind::SshKeyWithPassphrase,
        },
        folder_id: source.folder_id.0.map(|id| CredentialFolderId::new(id.0)),
        username: source.username.0,
    }
}

fn folder(source: CredentialFolderDto) -> CredentialFolder {
    CredentialFolder {
        id: CredentialFolderId::new(source.id.0),
        parent_id: source.parent_id.0.map(|id| CredentialFolderId::new(id.0)),
        name: source.name,
        sort: source.sort.0,
    }
}

pub(crate) fn connection(source: ConnectionDto) -> Result<Connection, MappingError> {
    let kind = match source.kind {
        ConnectionKindDto::Rdp => ConnectionKind::Rdp,
        ConnectionKindDto::Ssh => ConnectionKind::Ssh,
        ConnectionKindDto::Telnet => ConnectionKind::Telnet,
        ConnectionKindDto::Local => ConnectionKind::LocalTerminal,
    };
    let settings = match source.settings {
        ConnectionSettingsDto::Rdp(value) => ConnectionSettings::Rdp(RdpSettings {
            host: value.host,
            port: value.port,
            domain: value.domain.0,
            username: value.username.0,
            width: value.width,
            height: value.height,
            color_depth: value.color_depth,
        }),
        ConnectionSettingsDto::Ssh(value) => ConnectionSettings::Ssh(
            SshSettings::new(
                value.host,
                value.port,
                value.username,
                ssh_auth(value.auth_method),
            )
            .with_keepalive_secs(value.keepalive_secs.0)
            .with_startup_command(value.startup_command.0),
        ),
        ConnectionSettingsDto::Telnet(value) => ConnectionSettings::Telnet(TelnetSettings {
            host: value.host,
            port: value.port,
        }),
        // Program, arguments, working directory and environment are
        // host-private. WIRE deliberately carries no values for them.
        ConnectionSettingsDto::Local(_) => ConnectionSettings::Local(LocalSettings::default()),
    };
    let credential_source = source.credential_source.0.map(|value| match value {
        CredentialSourceDto::Object(id) => CredentialSource::Object(CredentialId::new(id.0)),
        CredentialSourceDto::Inline(value) => CredentialSource::Inline {
            username: value.username,
            domain: value.domain.0,
            has_secret: value.has_secret,
        },
        CredentialSourceDto::Prompt => CredentialSource::Prompt,
    });
    let color = source.color.0.map(color_label_from_wire);
    Connection::new(
        ConnectionId::new(source.id.0),
        source.group_id.0.map(|id| GroupId::new(id.0)),
        source.name,
        kind,
        settings,
        credential_source,
        source.sort.0,
        source.created_at.0,
        source.updated_at.0,
    )
    .map(|connection| connection.with_color(color))
    .map_err(|_| MappingError::InvalidConnection)
}

fn ssh_auth(source: SshAuthMethodDto) -> SshAuthMethod {
    match source {
        SshAuthMethodDto::Password {} => SshAuthMethod::Password,
        SshAuthMethodDto::Agent {} => SshAuthMethod::Agent,
        SshAuthMethodDto::KeyboardInteractive {} => SshAuthMethod::KeyboardInteractive,
        SshAuthMethodDto::PublicKey { key_ref } => SshAuthMethod::PublicKey {
            key_ref: credential_ref(key_ref),
        },
    }
}

fn credential_ref(source: CredentialRefDto) -> CredentialRef {
    let id = source.entity_id.0;
    let purpose = match source.purpose {
        cm_web_protocol::SecretPurposeDto::Password => CredentialPurpose::Password,
        cm_web_protocol::SecretPurposeDto::SshKey => CredentialPurpose::SshKey,
        cm_web_protocol::SecretPurposeDto::SshPassphrase => CredentialPurpose::SshPassphrase,
    };
    match source.owner {
        cm_web_protocol::SecretOwnerDto::Connection => {
            CredentialRef::for_connection(ConnectionId::new(id), purpose)
        }
        cm_web_protocol::SecretOwnerDto::Credential => {
            CredentialRef::new(CredentialId::new(id), purpose)
        }
    }
}

pub(crate) fn to_connection_dto(source: Connection) -> Result<ConnectionDto, MappingError> {
    use cm_web_protocol::{
        ConnectionKindDto as Kind, ConnectionSettingsDto as Settings, CredentialSourceDto,
        InlineCredentialDto, LocalSettingsDto, RdpSettingsDto as Rdp, SshAuthMethodDto as Auth,
        SshSettingsDto as Ssh, TelnetSettingsDto as Telnet,
    };
    let kind = match source.kind {
        ConnectionKind::Rdp => Kind::Rdp,
        ConnectionKind::Ssh => Kind::Ssh,
        ConnectionKind::Telnet => Kind::Telnet,
        ConnectionKind::LocalTerminal => Kind::Local,
    };
    let settings = match source.settings {
        ConnectionSettings::Rdp(value) => Settings::Rdp(Rdp {
            host: value.host,
            port: value.port,
            domain: cm_web_protocol::RequiredNullable(value.domain),
            username: cm_web_protocol::RequiredNullable(value.username),
            width: value.width,
            height: value.height,
            color_depth: value.color_depth,
        }),
        ConnectionSettings::Ssh(mut value) => {
            value.normalize();
            value
                .validate()
                .map_err(|_| MappingError::InvalidConnection)?;
            Settings::Ssh(Ssh {
                host: value.host,
                port: value.port,
                username: value.username,
                auth_method: match value.auth_method {
                    SshAuthMethod::Password => Auth::Password {},
                    SshAuthMethod::Agent => Auth::Agent {},
                    SshAuthMethod::KeyboardInteractive => Auth::KeyboardInteractive {},
                    SshAuthMethod::PublicKey { key_ref } => {
                        let account = key_ref.account();
                        let (owner, id) = if let Some(rest) = account.strip_prefix("cred:") {
                            (cm_web_protocol::SecretOwnerDto::Credential, rest)
                        } else if let Some(rest) = account.strip_prefix("conn:") {
                            (cm_web_protocol::SecretOwnerDto::Connection, rest)
                        } else {
                            return Err(MappingError::InvalidConnection);
                        };
                        let (id, suffix) =
                            id.split_once(':').ok_or(MappingError::InvalidConnection)?;
                        let id = id.parse().map_err(|_| MappingError::InvalidConnection)?;
                        if suffix != "ssh-key" {
                            return Err(MappingError::InvalidConnection);
                        }
                        Auth::PublicKey {
                            key_ref: CredentialRefDto {
                                owner,
                                entity_id: cm_web_protocol::DecimalI64(id),
                                purpose: cm_web_protocol::SecretPurposeDto::SshKey,
                            },
                        }
                    }
                },
                keepalive_secs: cm_web_protocol::RequiredNullable(value.keepalive_secs),
                startup_command: cm_web_protocol::RequiredNullable(value.startup_command),
            })
        }
        ConnectionSettings::Telnet(value) => Settings::Telnet(Telnet {
            host: value.host,
            port: value.port,
        }),
        ConnectionSettings::Local(_) => Settings::Local(LocalSettingsDto {}),
    };
    let credential_source = source.credential_source.map(|value| match value {
        CredentialSource::Object(id) => {
            CredentialSourceDto::Object(cm_web_protocol::DecimalI64(id.get()))
        }
        CredentialSource::Inline {
            username,
            domain,
            has_secret,
        } => CredentialSourceDto::Inline(InlineCredentialDto {
            username,
            domain: cm_web_protocol::RequiredNullable(domain),
            has_secret,
        }),
        CredentialSource::Prompt => CredentialSourceDto::Prompt,
    });
    Ok(ConnectionDto {
        id: cm_web_protocol::DecimalI64(source.id.get()),
        group_id: cm_web_protocol::RequiredNullable(
            source
                .group_id
                .map(|id| cm_web_protocol::DecimalI64(id.get())),
        ),
        name: source.name,
        kind,
        settings,
        credential_source: cm_web_protocol::RequiredNullable(credential_source),
        color: cm_web_protocol::RequiredNullable(source.color.map(color_label_to_wire)),
        sort: cm_web_protocol::DecimalI64(source.sort),
        created_at: cm_web_protocol::DecimalI64(source.created_at),
        updated_at: cm_web_protocol::DecimalI64(source.updated_at),
    })
}

pub(crate) fn wire_workspace_to_c1(source: WireWorkspace) -> Result<WorkspaceDto, MappingError> {
    workspace(source)
}

#[cfg(test)]
mod tests {
    use super::{MappingError, capability, session_dto, workspace};
    use cm_web_protocol::{
        CapabilityDto, CredentialRefDto, DecimalI64, DecimalU64, RequiredNullable, SecretOwnerDto,
        SecretPurposeDto, SessionDto as WireSession, SessionKindDto, SessionStatusDto,
        WorkspaceDto as WireWorkspace,
    };

    fn recovery_ref(id: i64) -> CredentialRefDto {
        CredentialRefDto {
            owner: SecretOwnerDto::Connection,
            entity_id: DecimalI64(id),
            purpose: SecretPurposeDto::Password,
        }
    }

    #[test]
    fn quick_connect_password_capability_maps_from_bootstrap() {
        assert_eq!(
            capability(CapabilityDto::QuickConnectPassword),
            cm_core::application::Capability::QuickConnectPassword,
        );
    }

    #[test]
    fn session_mapping_preserves_saved_connection_reference() {
        let session = WireSession {
            id: serde_json::from_str("\"00000000-0000-4000-8000-000000000001\"").unwrap(),
            generation: DecimalU64(2),
            kind: SessionKindDto::Ssh,
            status: SessionStatusDto::Connected {},
            saved_connection_id: RequiredNullable(Some(DecimalI64(37))),
            rdp_resize_ready: false,
        };
        let mapped = session_dto(&session, cm_core::SessionId(9)).unwrap();
        assert_eq!(
            mapped.saved_connection_id,
            Some(cm_core::ConnectionId::new(37))
        );
    }

    fn empty_workspace(recovery_required: Vec<CredentialRefDto>) -> WireWorkspace {
        WireWorkspace {
            revision: DecimalU64(1),
            connections: Vec::new(),
            groups: Vec::new(),
            credentials: Vec::new(),
            credential_folders: Vec::new(),
            recovery_required,
        }
    }

    #[test]
    fn workspace_mapping_keeps_every_recovery_reference_at_the_full_cap() {
        let mapped = workspace(empty_workspace(
            (1..=cm_core::MAX_WORKSPACE_RECOVERY_REFS)
                .map(|id| recovery_ref(id as i64))
                .collect(),
        ))
        .unwrap();
        assert_eq!(
            mapped.recovery_required.len(),
            cm_core::MAX_WORKSPACE_RECOVERY_REFS
        );
        assert_eq!(
            mapped.recovery_required[0],
            cm_core::SecretRefId::Connection {
                id: cm_core::ConnectionId::new(1),
                purpose: cm_core::CredentialPurpose::Password,
            }
        );
        assert_eq!(
            mapped.recovery_required[cm_core::MAX_WORKSPACE_RECOVERY_REFS - 1],
            cm_core::SecretRefId::Connection {
                id: cm_core::ConnectionId::new(cm_core::MAX_WORKSPACE_RECOVERY_REFS as i64),
                purpose: cm_core::CredentialPurpose::Password,
            }
        );
        assert!(
            mapped
                .recovery_required
                .iter()
                .enumerate()
                .all(|(index, reference)| {
                    *reference
                        == cm_core::SecretRefId::Connection {
                            id: cm_core::ConnectionId::new(index as i64 + 1),
                            purpose: cm_core::CredentialPurpose::Password,
                        }
                })
        );
    }

    #[test]
    fn workspace_mapping_rejects_oversized_or_malformed_recovery_references() {
        assert_eq!(
            workspace(empty_workspace(
                (1..=cm_core::MAX_WORKSPACE_RECOVERY_REFS + 1)
                    .map(|id| recovery_ref(id as i64))
                    .collect(),
            )),
            Err(MappingError::InvalidConnection)
        );
        for malformed in [0, -1] {
            assert_eq!(
                workspace(empty_workspace(vec![recovery_ref(malformed)])),
                Err(MappingError::InvalidConnection)
            );
        }
    }

    #[test]
    fn workspace_mapping_preserves_supported_owner_and_purpose_pairs() {
        let references = [
            (SecretOwnerDto::Credential, SecretPurposeDto::Password),
            (SecretOwnerDto::Credential, SecretPurposeDto::SshKey),
            (SecretOwnerDto::Credential, SecretPurposeDto::SshPassphrase),
            (SecretOwnerDto::Connection, SecretPurposeDto::Password),
        ];
        let mapped = workspace(empty_workspace(
            references
                .iter()
                .enumerate()
                .map(|(index, (owner, purpose))| CredentialRefDto {
                    owner: *owner,
                    entity_id: DecimalI64(index as i64 + 1),
                    purpose: *purpose,
                })
                .collect(),
        ))
        .unwrap();
        assert_eq!(
            mapped.recovery_required.as_ref(),
            [
                cm_core::SecretRefId::Credential {
                    id: cm_core::CredentialId::new(1),
                    purpose: cm_core::CredentialPurpose::Password,
                },
                cm_core::SecretRefId::Credential {
                    id: cm_core::CredentialId::new(2),
                    purpose: cm_core::CredentialPurpose::SshKey,
                },
                cm_core::SecretRefId::Credential {
                    id: cm_core::CredentialId::new(3),
                    purpose: cm_core::CredentialPurpose::SshPassphrase,
                },
                cm_core::SecretRefId::Connection {
                    id: cm_core::ConnectionId::new(4),
                    purpose: cm_core::CredentialPurpose::Password,
                },
            ]
        );
    }

    #[test]
    fn connection_and_group_color_round_trip_through_browser_mapping() {
        use super::{connection, group, to_connection_dto, to_group_dto};
        use cm_core::{
            ColorLabel, Connection, ConnectionId, ConnectionKind, ConnectionSettings, Group,
            GroupId, LocalSettings,
        };

        for color in [None]
            .into_iter()
            .chain(ColorLabel::ALL.into_iter().map(Some))
        {
            let core_group = Group {
                id: GroupId::new(10),
                parent_id: None,
                name: "Prod".to_owned(),
                sort: 0,
                default_credential: None,
                color,
            };
            let wire_group = to_group_dto(core_group.clone());
            assert_eq!(group(wire_group.clone()), core_group);

            let core_conn = Connection::new(
                ConnectionId::new(20),
                Some(GroupId::new(10)),
                "App".to_owned(),
                ConnectionKind::LocalTerminal,
                ConnectionSettings::Local(LocalSettings::default()),
                None,
                1,
                100,
                200,
            )
            .unwrap()
            .with_color(color);
            let wire_conn = to_connection_dto(core_conn.clone()).unwrap();
            assert_eq!(connection(wire_conn.clone()).unwrap(), core_conn);

            let mapped_ws = workspace(WireWorkspace {
                revision: DecimalU64(3),
                connections: vec![wire_conn],
                groups: vec![wire_group],
                credentials: Vec::new(),
                credential_folders: Vec::new(),
                recovery_required: Vec::new(),
            })
            .unwrap();
            assert_eq!(mapped_ws.groups[0].color, color);
            assert_eq!(mapped_ws.connections[0].color, color);
        }
    }

    #[test]
    fn ssh_options_round_trip_normalize_and_validate_in_browser_mapping() {
        use super::{connection, to_connection_dto};
        use cm_core::{
            Connection, ConnectionId, ConnectionKind, ConnectionSettings, SshAuthMethod,
            SshSettings,
        };
        use cm_web_protocol::{
            ConnectionDto, ConnectionKindDto, ConnectionSettingsDto, RequiredNullable,
            SshAuthMethodDto, SshSettingsDto,
        };

        let max_cmd = "b".repeat(SshSettings::STARTUP_COMMAND_MAX_BYTES);
        for (ka, cmd) in [
            (None, None),
            (
                Some(SshSettings::KEEPALIVE_MIN_SECS),
                Some("tmux attach".to_owned()),
            ),
            (Some(SshSettings::KEEPALIVE_MAX_SECS), Some(max_cmd.clone())),
        ] {
            let core_conn = Connection::new(
                ConnectionId::new(10),
                None,
                "ssh-web".to_owned(),
                ConnectionKind::Ssh,
                ConnectionSettings::Ssh(
                    SshSettings::new("ssh.example", 22, "ops", SshAuthMethod::Agent)
                        .with_keepalive_secs(ka)
                        .with_startup_command(cmd.clone()),
                ),
                None,
                0,
                1,
                2,
            )
            .unwrap();
            let wire = to_connection_dto(core_conn.clone()).unwrap();
            let ConnectionSettingsDto::Ssh(wire_ssh) = &wire.settings else {
                panic!("expected wire ssh");
            };
            assert_eq!(wire_ssh.keepalive_secs, RequiredNullable(ka));
            assert_eq!(wire_ssh.startup_command, RequiredNullable(cmd.clone()));
            assert_eq!(connection(wire).unwrap(), core_conn);
        }

        let make_wire =
            |keepalive_secs: Option<u16>, startup_command: Option<String>| ConnectionDto {
                id: DecimalI64(11),
                group_id: RequiredNullable(None),
                name: "ssh-wire".to_owned(),
                kind: ConnectionKindDto::Ssh,
                settings: ConnectionSettingsDto::Ssh(SshSettingsDto {
                    host: "ssh.example".to_owned(),
                    port: 22,
                    username: "ops".to_owned(),
                    auth_method: SshAuthMethodDto::Agent {},
                    keepalive_secs: RequiredNullable(keepalive_secs),
                    startup_command: RequiredNullable(startup_command),
                }),
                credential_source: RequiredNullable(None),
                color: RequiredNullable(None),
                sort: DecimalI64(0),
                created_at: DecimalI64(0),
                updated_at: DecimalI64(0),
            };

        // Empty startup_command normalizes to None on wire -> domain.
        let normalized = connection(make_wire(Some(60), Some(String::new()))).unwrap();
        let ConnectionSettings::Ssh(norm_ssh) = &normalized.settings else {
            panic!("expected ssh");
        };
        assert_eq!(norm_ssh.keepalive_secs, Some(60));
        assert_eq!(norm_ssh.startup_command, None);

        // Out-of-range keepalive rejected in both directions.
        for bad_ka in [0_u16, 9, 3601] {
            assert_eq!(
                connection(make_wire(Some(bad_ka), None)),
                Err(MappingError::InvalidConnection)
            );
            let mut bad_core = Connection::new(
                ConnectionId::new(12),
                None,
                "bad".to_owned(),
                ConnectionKind::Ssh,
                ConnectionSettings::Ssh(SshSettings::new(
                    "ssh.example",
                    22,
                    "ops",
                    SshAuthMethod::Agent,
                )),
                None,
                0,
                0,
                0,
            )
            .unwrap();
            if let ConnectionSettings::Ssh(ssh) = &mut bad_core.settings {
                ssh.keepalive_secs = Some(bad_ka);
            }
            assert_eq!(
                to_connection_dto(bad_core),
                Err(MappingError::InvalidConnection)
            );
        }

        // Over-limit and control/line-separator startup_command rejected in both directions.
        let over_cmd = "a".repeat(SshSettings::STARTUP_COMMAND_MAX_BYTES + 1);
        for bad_cmd in [
            over_cmd.as_str(),
            "a\nb",
            "a\rb",
            "a\0b",
            "a\tb",
            "a\x1bb",
            "a\u{2028}b",
            "a\u{2029}b",
        ] {
            assert_eq!(
                connection(make_wire(Some(30), Some(bad_cmd.to_owned()))),
                Err(MappingError::InvalidConnection),
                "expected InvalidConnection from wire for {bad_cmd:?}"
            );
            let mut bad_core = Connection::new(
                ConnectionId::new(13),
                None,
                "bad".to_owned(),
                ConnectionKind::Ssh,
                ConnectionSettings::Ssh(SshSettings::new(
                    "ssh.example",
                    22,
                    "ops",
                    SshAuthMethod::Agent,
                )),
                None,
                0,
                0,
                0,
            )
            .unwrap();
            if let ConnectionSettings::Ssh(ssh) = &mut bad_core.settings {
                ssh.startup_command = Some(bad_cmd.to_owned());
            }
            assert_eq!(
                to_connection_dto(bad_core),
                Err(MappingError::InvalidConnection),
                "expected InvalidConnection to wire for {bad_cmd:?}"
            );
        }
    }
}
