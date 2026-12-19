//! Typed conversions at the WIRE2/Core boundary.
//!
//! The adapter owns no session, transfer, authentication, or idempotency state.
//! It only carries caller-owned identities through and converts bounded DTOs.

use std::io::{self, Write};
use std::num::NonZeroU64;

use crate::session_registry::{ResolvedSession, SessionAlias};
use cm_core::application::{
    AppCommand, AppError, AppField, AppResult, ApplicationControl, ApplicationSessionStatus,
    BundledFont, Capability, ChallengeId, ChallengeKind, ChallengeResponse, CredentialSecretIntent,
    GatewayPreferences, InlineSecretIntent, LocalSettingsIntent, MutationOutcome, MutationResult,
    QuickConnectAuth, QuickConnectSettings, SecretChange, SecretRefId, SessionTarget,
    UnknownOutcomeReason, WorkspaceDto, WorkspaceMutation, WorkspaceRevision,
};
use cm_core::{
    AccentColor, ColorLabel, Connection, ConnectionId, ConnectionKind, ConnectionSettings,
    Credential, CredentialFolder, CredentialFolderId, CredentialId, CredentialKind,
    CredentialPurpose, CredentialRef, CredentialSource, Density, Group, GroupId, Key as CoreKey,
    KeyEvent as CoreKeyEvent, KeyModifiers as CoreKeyModifiers, LocalSettings,
    MAX_WORKSPACE_RECOVERY_REFS, MouseAction as CoreMouseAction, MouseButton as CoreMouseButton,
    MouseEvent as CoreMouseEvent, RdpInputEvent as CoreRdpInputEvent,
    RdpMouseButton as CoreRdpMouseButton, RdpSettings, Secret, SessionInput as CoreSessionInput,
    SshAuthMethod, SshSettings, TelnetSettings, TerminalSize, TerminalTheme, ThemeMode,
};
use cm_web_protocol::{
    AccentColorDto, AppFieldDto, AuthenticatedDto, BootstrapResultDto, BuildId, BundledFontDto,
    CanonicalUuid, CapabilityDto, ColorLabelDto, CommandDto, CommandEnvelope, ConnectionDto,
    ConnectionKindDto, ConnectionSettingsDto, ControlStateDto, CredentialDto, CredentialFolderDto,
    CredentialKindDto, CredentialRefDto, CredentialSecretIntentDto, CredentialSourceDto,
    DecimalI64, DecimalU64, DensityDto, ErrorDetailsDto, ErrorDto, GatewayPreferencesDto, GroupDto,
    InlineCredentialDto, InlineSecretIntentDto, LocalSettingsDto, MutationOutcomeDto,
    MutationResultDto, ProtocolError, QuickConnectAuthDto, QuickConnectTargetDto, RequiredNullable,
    ResultDto, SecretChangeDto, SecretOwnerDto, SecretPurposeDto, SshAuthMethodDto, SshSettingsDto,
    TerminalThemeDto, ThemeModeDto, WireErrorCode, WorkspaceDto as WireWorkspaceDto,
    WorkspaceSnapshotPayload, validate_command_authority,
};
use uuid::Uuid;

const MAX_WORKSPACE_TRANSFER_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug)]
pub(crate) struct CommandContext {
    pub expected_epoch: CanonicalUuid,
    pub current_lease_generation: u64,
    pub control_state: ControlStateDto,
    pub socket_instance: u64,
    pub auth_session_id: Uuid,
    /// Resolved by HTTP after exact owner/session/generation validation.
    pub resolved_session: Option<ResolvedSession>,
    /// Resolved from the owner/session-scoped challenge alias registry.
    pub challenge_id: Option<ChallengeId>,
    /// Resolved by the actor's idempotency registry. Required only for QueryOutcome.
    pub query_request_id: Option<cm_core::RequestId>,
}

#[derive(Debug)]
pub(crate) struct MappedCommand {
    pub envelope: CommandEnvelope,
    pub command: AppCommand,
    pub socket_instance: u64,
    pub auth_session_id: Uuid,
    pub query_outcome_not_retained: bool,
}

pub(crate) struct QuickConnectUploadRequest {
    pub target: QuickConnectSettings,
    pub transfer_id: CanonicalUuid,
    pub consumer: cm_web_protocol::TransferConsumer,
}

impl std::fmt::Debug for QuickConnectUploadRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("QuickConnectUploadRequest([target and transfer redacted])")
    }
}

/// Validate and extract only the closed target and transfer purpose needed to
/// reserve the real service slot before announcing SecretUploadReady.
pub(crate) fn quick_connect_upload_request(
    envelope: &CommandEnvelope,
    context: &CommandContext,
) -> Result<QuickConnectUploadRequest, MappingError> {
    envelope.validate().map_err(MappingError::Protocol)?;
    validate_command_authority(
        envelope,
        &context.expected_epoch,
        context.current_lease_generation,
        context.control_state == ControlStateDto::ControlledByThisBrowser,
    )
    .map_err(MappingError::Protocol)?;
    let (target, auth) = match &envelope.command {
        CommandDto::OpenSession {
            target: cm_web_protocol::SessionTargetDto::QuickConnect { target, auth },
            ..
        } => (target, auth),
        _ => return Err(MappingError::Protocol(ProtocolError::InvalidRequest)),
    };
    let (target, transfer_id, consumer) = match (target, auth) {
        (
            QuickConnectTargetDto::Ssh {
                host,
                port,
                username,
            },
            QuickConnectAuthDto::SshPassword { transfer_id },
        ) => (
            QuickConnectSettings::Ssh {
                host: host.clone(),
                port: *port,
                username: username.clone(),
            },
            transfer_id.clone(),
            cm_web_protocol::TransferConsumer::QuickConnectSshPassword,
        ),
        (
            QuickConnectTargetDto::Rdp {
                host,
                port,
                username,
                domain,
                width,
                height,
                color_depth,
            },
            QuickConnectAuthDto::RdpPassword { transfer_id },
        ) => (
            QuickConnectSettings::Rdp {
                host: host.clone(),
                port: *port,
                username: username.clone(),
                domain: domain.0.clone(),
                width: *width,
                height: *height,
                color_depth: *color_depth,
            },
            transfer_id.clone(),
            cm_web_protocol::TransferConsumer::QuickConnectRdpPassword,
        ),
        _ => return Err(MappingError::Protocol(ProtocolError::InvalidRequest)),
    };
    Ok(QuickConnectUploadRequest {
        target,
        transfer_id,
        consumer,
    })
}

/// Construct the secret-bearing C1 command only after the exact WIRE2 upload
/// has been checked against its one-shot permit.
pub(crate) fn map_quick_connect_command(
    envelope: CommandEnvelope,
    context: CommandContext,
    password: Secret,
) -> Result<MappedCommand, MappingError> {
    let request = quick_connect_upload_request(&envelope, &context)?;
    let auth = match request.consumer {
        cm_web_protocol::TransferConsumer::QuickConnectSshPassword => {
            QuickConnectAuth::SshPassword(password)
        }
        cm_web_protocol::TransferConsumer::QuickConnectRdpPassword => {
            QuickConnectAuth::RdpPassword(password)
        }
        _ => return Err(MappingError::InternalContract),
    };
    let (rows, cols) = match &envelope.command {
        CommandDto::OpenSession { size, .. } => (size.rows, size.cols),
        _ => return Err(MappingError::Protocol(ProtocolError::InvalidRequest)),
    };
    Ok(MappedCommand {
        envelope,
        command: AppCommand::OpenSession {
            target: SessionTarget::QuickConnect {
                target: request.target,
                auth,
            },
            size: TerminalSize { rows, cols },
        },
        socket_instance: context.socket_instance,
        auth_session_id: context.auth_session_id,
        query_outcome_not_retained: false,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum MappingError {
    Protocol(ProtocolError),
    Application(AppError),
    InternalContract,
}

impl From<ProtocolError> for MappingError {
    fn from(value: ProtocolError) -> Self {
        Self::Protocol(value)
    }
}

pub(crate) fn map_command(
    envelope: CommandEnvelope,
    context: CommandContext,
) -> Result<MappedCommand, MappingError> {
    map_command_inner(envelope, context, None)
}

/// Map only the payload half of a terminal paste after HTTP validates and
/// consumes its exact WIRE2 `TerminalPaste` upload.
pub(crate) fn map_terminal_paste_input(
    value: cm_web_protocol::SessionInputDto,
    session: ResolvedSession,
    bytes: Vec<u8>,
) -> Result<CoreSessionInput, MappingError> {
    if !matches!(
        session.kind,
        cm_core::ConnectionKind::Ssh
            | cm_core::ConnectionKind::Telnet
            | cm_core::ConnectionKind::LocalTerminal
    ) || !matches!(value, cm_web_protocol::SessionInputDto::Paste { .. })
    {
        return Err(MappingError::Protocol(ProtocolError::InvalidRequest));
    }
    Ok(CoreSessionInput::Paste(bytes))
}

/// Map ExportSecretFree only after the owning socket's bootstrap advertised
/// the Export capability. The default mapper remains closed to this command.
pub(crate) fn map_export_secret_free_command(
    envelope: CommandEnvelope,
    context: CommandContext,
) -> Result<MappedCommand, MappingError> {
    envelope.validate().map_err(MappingError::Protocol)?;
    validate_command_authority(
        &envelope,
        &context.expected_epoch,
        context.current_lease_generation,
        context.control_state == ControlStateDto::ControlledByThisBrowser,
    )
    .map_err(MappingError::Protocol)?;
    if !matches!(&envelope.command, CommandDto::ExportSecretFree {}) {
        return Err(MappingError::Protocol(ProtocolError::InvalidRequest));
    }
    Ok(MappedCommand {
        envelope,
        command: AppCommand::ExportSecretFree,
        socket_instance: context.socket_instance,
        auth_session_id: context.auth_session_id,
        query_outcome_not_retained: false,
    })
}

/// Construct an import commit only from a socket-local preview alias that
/// HTTP already resolved against the current owner and workspace revision.
pub(crate) fn map_import_commit_command(
    envelope: CommandEnvelope,
    context: CommandContext,
    expected_wire_preview_id: &CanonicalUuid,
    preview_id: cm_core::application::PreviewId,
) -> Result<MappedCommand, MappingError> {
    envelope.validate().map_err(MappingError::Protocol)?;
    validate_command_authority(
        &envelope,
        &context.expected_epoch,
        context.current_lease_generation,
        context.control_state == ControlStateDto::ControlledByThisBrowser,
    )
    .map_err(MappingError::Protocol)?;
    let (wire_preview_id, preview_revision) = match &envelope.command {
        CommandDto::Mutate {
            operation:
                cm_web_protocol::WorkspaceMutationDto::ImportCommit {
                    preview_id,
                    preview_revision,
                },
        } => (preview_id, preview_revision),
        _ => return Err(MappingError::Protocol(ProtocolError::InvalidRequest)),
    };
    if context.resolved_session.is_some() || wire_preview_id != expected_wire_preview_id {
        return Err(MappingError::Protocol(ProtocolError::InvalidRequest));
    }
    let expected_revision = envelope
        .expected_revision
        .0
        .ok_or(MappingError::Protocol(ProtocolError::InvalidRequest))?;
    if envelope.idempotency_id.0.is_none() {
        return Err(MappingError::Protocol(ProtocolError::InvalidRequest));
    }
    let preview_revision = preview_revision.0;
    Ok(MappedCommand {
        envelope,
        command: AppCommand::Mutate {
            meta: cm_core::MutationMeta {
                expected_revision: WorkspaceRevision(expected_revision.0),
            },
            operation: WorkspaceMutation::ImportCommit {
                preview_id,
                preview_revision,
            },
        },
        socket_instance: context.socket_instance,
        auth_session_id: context.auth_session_id,
        query_outcome_not_retained: false,
    })
}

/// Map an exact, request-bound saved credential-secret upload after WIRE2
/// validation has moved its bytes into a zeroizing Core owner.
pub(crate) fn map_credential_secret_upload_command(
    envelope: CommandEnvelope,
    context: CommandContext,
    secret: cm_core::Secret,
) -> Result<MappedCommand, MappingError> {
    if crate::secret_upload::credential_secret_transfer(&envelope).is_none() {
        return Err(MappingError::Protocol(ProtocolError::InvalidRequest));
    }
    map_command_inner(envelope, context, Some(secret))
}

fn map_command_inner(
    envelope: CommandEnvelope,
    context: CommandContext,
    mut uploaded_secret: Option<cm_core::Secret>,
) -> Result<MappedCommand, MappingError> {
    envelope.validate().map_err(MappingError::Protocol)?;
    validate_command_authority(
        &envelope,
        &context.expected_epoch,
        context.current_lease_generation,
        context.control_state == ControlStateDto::ControlledByThisBrowser,
    )
    .map_err(MappingError::Protocol)?;

    let expected_revision = envelope
        .expected_revision
        .0
        .map(|revision| WorkspaceRevision(revision.0));
    let mut query_outcome_not_retained = false;
    let command = match envelope.command.clone() {
        CommandDto::Bootstrap {} => AppCommand::Bootstrap,
        CommandDto::ListWorkspace {} => AppCommand::ListWorkspace,
        CommandDto::QueryOutcome { .. } => match context.query_request_id {
            Some(original_request_id) => AppCommand::QueryOutcome {
                original_request_id,
            },
            None => {
                query_outcome_not_retained = true;
                AppCommand::ListWorkspace
            }
        },
        CommandDto::RequestControl {} => AppCommand::RequestControl,
        // This gateway-local operation is intercepted by HTTP and admitted
        // through the bridge owner. It must never become a Core command.
        CommandDto::ResyncRdpFrame { .. } => return Err(MappingError::InternalContract),
        CommandDto::Mutate { operation } => AppCommand::Mutate {
            meta: cm_core::MutationMeta {
                expected_revision: expected_revision
                    .ok_or(MappingError::Protocol(ProtocolError::InvalidRequest))?,
            },
            operation: map_mutation(operation, uploaded_secret.take())?,
        },
        CommandDto::ImportPreview { .. } => {
            return Err(unavailable(Capability::Import));
        }
        CommandDto::ExportSecretFree {} => return Err(unavailable(Capability::Export)),
        CommandDto::StartTerminalSearch {
            search_id,
            query,
            direction,
            from,
        } => {
            let session = require_session(context.resolved_session)?;
            AppCommand::StartTerminalSearch {
                session_id: session.core_id,
                session_generation: session.generation,
                search_id: cm_core::TerminalSearchId(*search_id.as_bytes()),
                query,
                direction: match direction {
                    cm_web_protocol::SearchDirectionDto::Forward => {
                        cm_core::TerminalSearchDirection::Forward
                    }
                    cm_web_protocol::SearchDirectionDto::Backward => {
                        cm_core::TerminalSearchDirection::Backward
                    }
                },
                from: map_search_cursor(from)?,
            }
        }
        CommandDto::ContinueTerminalSearch { search_id, from } => {
            let session = require_session(context.resolved_session)?;
            AppCommand::ContinueTerminalSearch {
                session_id: session.core_id,
                session_generation: session.generation,
                search_id: cm_core::TerminalSearchId(*search_id.as_bytes()),
                from: map_search_cursor(from)?,
            }
        }
        CommandDto::CancelTerminalSearch { search_id } => {
            let session = require_session(context.resolved_session)?;
            AppCommand::CancelTerminalSearch {
                session_id: session.core_id,
                session_generation: session.generation,
                search_id: cm_core::TerminalSearchId(*search_id.as_bytes()),
            }
        }
        CommandDto::ClipboardPasteText { .. } => {
            return Err(unavailable(Capability::TextClipboard));
        }
        CommandDto::RespondChallenge { response, .. } => {
            let session = require_session(context.resolved_session)?;
            let challenge_id = context
                .challenge_id
                .ok_or(MappingError::Protocol(ProtocolError::InvalidRequest))?;
            let response = match response {
                cm_web_protocol::ChallengeResponseDto::AcceptSshHostKey {} => {
                    ChallengeResponse::AcceptSshHostKey
                }
                cm_web_protocol::ChallengeResponseDto::RejectSshHostKey {} => {
                    ChallengeResponse::RejectSshHostKey
                }
                cm_web_protocol::ChallengeResponseDto::AcceptRdpCertificate {} => {
                    ChallengeResponse::AcceptRdpCertificate
                }
                cm_web_protocol::ChallengeResponseDto::RejectRdpCertificate {} => {
                    ChallengeResponse::RejectRdpCertificate
                }
                cm_web_protocol::ChallengeResponseDto::Cancel {} => ChallengeResponse::Cancel,
                cm_web_protocol::ChallengeResponseDto::Password { .. }
                | cm_web_protocol::ChallengeResponseDto::PrivateKey { .. } => {
                    return Err(unavailable(Capability::SecretStore));
                }
                cm_web_protocol::ChallengeResponseDto::KeyboardInteractive { transfer_ids }
                    if transfer_ids.is_empty() =>
                {
                    ChallengeResponse::KeyboardInteractive(Vec::new())
                }
                cm_web_protocol::ChallengeResponseDto::KeyboardInteractive { .. } => {
                    return Err(unavailable(Capability::SecretStore));
                }
            };
            AppCommand::RespondChallenge {
                session_id: session.core_id,
                session_generation: session.generation,
                challenge_id,
                response,
            }
        }
        CommandDto::OpenSession { target, size } => {
            let target = match target {
                cm_web_protocol::SessionTargetDto::Saved { connection_id } => {
                    SessionTarget::Saved(ConnectionId::new(connection_id.0))
                }
                cm_web_protocol::SessionTargetDto::GatewayTerminal {} => {
                    return Err(unavailable(Capability::GatewayTerminal));
                }
                cm_web_protocol::SessionTargetDto::QuickConnect { .. } => {
                    return Err(MappingError::Protocol(ProtocolError::InvalidRequest));
                }
            };
            AppCommand::OpenSession {
                target,
                size: TerminalSize {
                    rows: size.rows,
                    cols: size.cols,
                },
            }
        }
        CommandDto::CloseSession {} => {
            let session = require_session(context.resolved_session)?;
            AppCommand::CloseSession {
                session_id: session.core_id,
                session_generation: session.generation,
            }
        }
        CommandDto::SessionInput { input } => {
            let session = require_session(context.resolved_session)?;
            AppCommand::SessionInput {
                session_id: session.core_id,
                session_generation: session.generation,
                input: map_session_input(input)?,
            }
        }
        CommandDto::ResizeSession { cols, rows } => {
            let session = require_session(context.resolved_session)?;
            AppCommand::ResizeSession {
                session_id: session.core_id,
                session_generation: session.generation,
                cols,
                rows,
            }
        }
        CommandDto::ResizeRdpSession { width, height } => {
            let session = require_session(context.resolved_session)?;
            AppCommand::ResizeRdpSession {
                session_id: session.core_id,
                session_generation: session.generation,
                width,
                height,
            }
        }
        CommandDto::SetViewport { offset } => {
            let session = require_session(context.resolved_session)?;
            AppCommand::SetViewport {
                session_id: session.core_id,
                session_generation: session.generation,
                offset,
            }
        }
        CommandDto::DetachSession {} => {
            let session = require_session(context.resolved_session)?;
            AppCommand::DetachSession {
                session_id: session.core_id,
                session_generation: session.generation,
            }
        }
        CommandDto::AttachSession {} => {
            let session = require_session(context.resolved_session)?;
            AppCommand::AttachSession {
                session_id: session.core_id,
                session_generation: session.generation,
            }
        }
    };

    Ok(MappedCommand {
        envelope,
        command,
        socket_instance: context.socket_instance,
        auth_session_id: context.auth_session_id,
        query_outcome_not_retained,
    })
}

fn map_search_cursor(
    cursor: cm_web_protocol::SearchCursorDto,
) -> Result<cm_core::TerminalSearchCursor, MappingError> {
    let revision = NonZeroU64::new(cursor.owner_content_revision.0)
        .ok_or(MappingError::Protocol(ProtocolError::InvalidRequest))?;
    Ok(cm_core::TerminalSearchCursor {
        absolute_line: cursor.absolute_line.0,
        column: cursor.column,
        owner_content_revision: cm_core::TerminalContentRevision::new(revision),
    })
}

fn require_session(session: Option<ResolvedSession>) -> Result<ResolvedSession, MappingError> {
    session.ok_or(MappingError::Protocol(ProtocolError::InvalidRequest))
}

fn map_session_input(
    value: cm_web_protocol::SessionInputDto,
) -> Result<CoreSessionInput, MappingError> {
    use cm_web_protocol::SessionInputDto as I;
    Ok(match value {
        I::Key { event } => CoreSessionInput::Key(CoreKeyEvent {
            key: match event.key {
                cm_web_protocol::KeyDto::Char { value } => CoreKey::Char(value),
                cm_web_protocol::KeyDto::Enter {} => CoreKey::Enter,
                cm_web_protocol::KeyDto::Tab {} => CoreKey::Tab,
                cm_web_protocol::KeyDto::Backspace {} => CoreKey::Backspace,
                cm_web_protocol::KeyDto::Escape {} => CoreKey::Escape,
                cm_web_protocol::KeyDto::Up {} => CoreKey::Up,
                cm_web_protocol::KeyDto::Down {} => CoreKey::Down,
                cm_web_protocol::KeyDto::Left {} => CoreKey::Left,
                cm_web_protocol::KeyDto::Right {} => CoreKey::Right,
                cm_web_protocol::KeyDto::Home {} => CoreKey::Home,
                cm_web_protocol::KeyDto::End {} => CoreKey::End,
                cm_web_protocol::KeyDto::PageUp {} => CoreKey::PageUp,
                cm_web_protocol::KeyDto::PageDown {} => CoreKey::PageDown,
                cm_web_protocol::KeyDto::Insert {} => CoreKey::Insert,
                cm_web_protocol::KeyDto::Delete {} => CoreKey::Delete,
                cm_web_protocol::KeyDto::F { value } => CoreKey::F(value),
            },
            mods: CoreKeyModifiers {
                ctrl: event.mods.ctrl,
                alt: event.mods.alt,
                shift: event.mods.shift,
                sup: event.mods.sup,
            },
        }),
        I::Mouse { event } => CoreSessionInput::Mouse(CoreMouseEvent {
            button: match event.button {
                cm_web_protocol::MouseButtonDto::Left => CoreMouseButton::Left,
                cm_web_protocol::MouseButtonDto::Middle => CoreMouseButton::Middle,
                cm_web_protocol::MouseButtonDto::Right => CoreMouseButton::Right,
                cm_web_protocol::MouseButtonDto::ScrollUp => CoreMouseButton::ScrollUp,
                cm_web_protocol::MouseButtonDto::ScrollDown => CoreMouseButton::ScrollDown,
            },
            action: match event.action {
                cm_web_protocol::MouseActionDto::Press => CoreMouseAction::Press,
                cm_web_protocol::MouseActionDto::Release => CoreMouseAction::Release,
                cm_web_protocol::MouseActionDto::Move => CoreMouseAction::Move,
            },
            row: event.row,
            col: event.col,
            mods: CoreKeyModifiers {
                ctrl: event.mods.ctrl,
                alt: event.mods.alt,
                shift: event.mods.shift,
                sup: event.mods.sup,
            },
        }),
        I::Scroll { offset } => CoreSessionInput::Scroll(offset),
        I::Paste { .. } => return Err(unavailable(Capability::TextClipboard)),
        I::Rdp { events } => CoreSessionInput::Rdp(events.into_iter().map(map_rdp_input).collect()),
        I::RdpClipboard { .. } => return Err(unavailable(Capability::TextClipboard)),
    })
}

fn map_rdp_input(event: cm_web_protocol::RdpInputEventDto) -> CoreRdpInputEvent {
    use cm_web_protocol::RdpInputEventDto as E;
    match event {
        E::KeyDown { scancode, extended } => CoreRdpInputEvent::KeyDown { scancode, extended },
        E::KeyUp { scancode, extended } => CoreRdpInputEvent::KeyUp { scancode, extended },
        E::MouseMove { x, y } => CoreRdpInputEvent::MouseMove { x, y },
        E::MouseDown { button, x, y } => CoreRdpInputEvent::MouseDown {
            button: map_rdp_mouse_button(button),
            x,
            y,
        },
        E::MouseUp { button, x, y } => CoreRdpInputEvent::MouseUp {
            button: map_rdp_mouse_button(button),
            x,
            y,
        },
        E::Scroll {
            delta,
            vertical,
            x,
            y,
        } => CoreRdpInputEvent::Scroll {
            delta,
            vertical,
            x,
            y,
        },
    }
}

fn map_rdp_mouse_button(button: cm_web_protocol::RdpMouseButtonDto) -> CoreRdpMouseButton {
    match button {
        cm_web_protocol::RdpMouseButtonDto::Left => CoreRdpMouseButton::Left,
        cm_web_protocol::RdpMouseButtonDto::Middle => CoreRdpMouseButton::Middle,
        cm_web_protocol::RdpMouseButtonDto::Right => CoreRdpMouseButton::Right,
        cm_web_protocol::RdpMouseButtonDto::X1 => CoreRdpMouseButton::X1,
        cm_web_protocol::RdpMouseButtonDto::X2 => CoreRdpMouseButton::X2,
    }
}

fn map_mutation(
    value: cm_web_protocol::WorkspaceMutationDto,
    uploaded_secret: Option<cm_core::Secret>,
) -> Result<WorkspaceMutation, MappingError> {
    use cm_web_protocol::WorkspaceMutationDto as W;
    Ok(match value {
        W::UpsertConnection {
            value,
            secret_intent,
        } => {
            let source_less = value.credential_source.0.is_none();
            let value = map_connection(value)?;
            WorkspaceMutation::UpsertConnection {
                local_settings_intent: if value.kind == ConnectionKind::LocalTerminal {
                    LocalSettingsIntent::Preserve
                } else {
                    LocalSettingsIntent::Replace
                },
                value,
                secret_intent: match secret_intent {
                    InlineSecretIntentDto::Keep {} => InlineSecretIntent::Keep,
                    InlineSecretIntentDto::Clear {} if source_less => InlineSecretIntent::Clear,
                    InlineSecretIntentDto::Replace { .. } | InlineSecretIntentDto::Clear {} => {
                        return Err(unavailable(Capability::SecretStore));
                    }
                },
            }
        }
        W::DeleteConnection { id } => WorkspaceMutation::DeleteConnection {
            id: ConnectionId::new(id.0),
        },
        W::MoveConnection { id, group_id, sort } => WorkspaceMutation::MoveConnection {
            id: ConnectionId::new(id.0),
            group_id: group_id.0.map(|id| GroupId::new(id.0)),
            sort: sort.0,
        },
        W::UpsertGroup { value } => WorkspaceMutation::UpsertGroup {
            value: map_group(value),
        },
        W::DeleteGroup { id } => WorkspaceMutation::DeleteGroup {
            id: GroupId::new(id.0),
        },
        W::MoveGroup {
            id,
            parent_id,
            sort,
        } => WorkspaceMutation::MoveGroup {
            id: GroupId::new(id.0),
            parent_id: parent_id.0.map(|id| GroupId::new(id.0)),
            sort: sort.0,
        },
        W::UpsertCredential {
            value,
            secret_intent,
        } => {
            let kind = value.kind;
            WorkspaceMutation::UpsertCredential {
                value: map_credential(value),
                secret_intent: map_credential_secret_intent(secret_intent, kind, uploaded_secret)?,
            }
        }
        W::DeleteCredential { id } => WorkspaceMutation::DeleteCredential {
            id: CredentialId::new(id.0),
        },
        W::UpsertCredentialFolder { value } => WorkspaceMutation::UpsertCredentialFolder {
            value: map_credential_folder(value),
        },
        W::DeleteCredentialFolder { id } => WorkspaceMutation::DeleteCredentialFolder {
            id: CredentialFolderId::new(id.0),
        },
        W::MoveCredentialFolder {
            id,
            parent_id,
            sort,
        } => WorkspaceMutation::MoveCredentialFolder {
            id: CredentialFolderId::new(id.0),
            parent_id: parent_id.0.map(|id| CredentialFolderId::new(id.0)),
            sort: sort.0,
        },
        W::SetPreferences { value } => WorkspaceMutation::SetPreferences {
            value: map_preferences(value),
        },
        W::ImportCommit { .. } => return Err(unavailable(Capability::Import)),
    })
}

fn map_connection(value: ConnectionDto) -> Result<Connection, MappingError> {
    let settings = match value.settings {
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
                match value.auth_method {
                    SshAuthMethodDto::Password {} => SshAuthMethod::Password,
                    SshAuthMethodDto::Agent {} => SshAuthMethod::Agent,
                    SshAuthMethodDto::KeyboardInteractive {} => SshAuthMethod::KeyboardInteractive,
                    SshAuthMethodDto::PublicKey { key_ref } => SshAuthMethod::PublicKey {
                        key_ref: map_credential_ref(key_ref)?,
                    },
                },
            )
            .with_keepalive_secs(value.keepalive_secs.0)
            .with_startup_command(value.startup_command.0),
        ),
        ConnectionSettingsDto::Telnet(value) => ConnectionSettings::Telnet(TelnetSettings {
            host: value.host,
            port: value.port,
        }),
        ConnectionSettingsDto::Local(_) => ConnectionSettings::Local(LocalSettings::default()),
    };
    let kind = connection_kind_from_wire(value.kind);
    let source = value
        .credential_source
        .0
        .map(map_credential_source)
        .transpose()?;
    let color = value.color.0.map(color_label_from_wire);
    Connection::new(
        ConnectionId::new(value.id.0),
        value.group_id.0.map(|id| GroupId::new(id.0)),
        value.name,
        kind,
        settings,
        source,
        value.sort.0,
        value.created_at.0,
        value.updated_at.0,
    )
    .map(|connection| connection.with_color(color))
    .map_err(|_| {
        MappingError::Application(AppError::Validation {
            field: AppField::Settings,
        })
    })
}

fn color_label_from_wire(value: ColorLabelDto) -> ColorLabel {
    match value {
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

fn color_label_to_wire(value: ColorLabel) -> ColorLabelDto {
    match value {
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

fn map_credential_source(value: CredentialSourceDto) -> Result<CredentialSource, MappingError> {
    Ok(match value {
        CredentialSourceDto::Object(id) => CredentialSource::Object(CredentialId::new(id.0)),
        CredentialSourceDto::Prompt => CredentialSource::Prompt,
        CredentialSourceDto::Inline(value) => CredentialSource::Inline {
            username: value.username,
            domain: value.domain.0,
            has_secret: value.has_secret,
        },
    })
}

fn map_credential_ref(value: CredentialRefDto) -> Result<CredentialRef, MappingError> {
    if value.purpose != SecretPurposeDto::SshKey {
        return Err(MappingError::Application(AppError::Validation {
            field: AppField::Credential,
        }));
    }
    let purpose = match value.purpose {
        SecretPurposeDto::Password => CredentialPurpose::Password,
        SecretPurposeDto::SshKey => CredentialPurpose::SshKey,
        SecretPurposeDto::SshPassphrase => CredentialPurpose::SshPassphrase,
    };
    Ok(match value.owner {
        SecretOwnerDto::Connection => {
            CredentialRef::for_connection(ConnectionId::new(value.entity_id.0), purpose)
        }
        SecretOwnerDto::Credential => {
            CredentialRef::new(CredentialId::new(value.entity_id.0), purpose)
        }
    })
}

fn map_group(value: GroupDto) -> Group {
    Group {
        id: GroupId::new(value.id.0),
        parent_id: value.parent_id.0.map(|id| GroupId::new(id.0)),
        name: value.name,
        sort: value.sort.0,
        default_credential: value.default_credential.0.map(|id| CredentialId::new(id.0)),
        color: value.color.0.map(color_label_from_wire),
    }
}

fn map_credential(value: CredentialDto) -> Credential {
    Credential {
        id: CredentialId::new(value.id.0),
        name: value.name,
        kind: match value.kind {
            CredentialKindDto::Password => CredentialKind::Password,
            CredentialKindDto::SshKey => CredentialKind::SshKey,
            CredentialKindDto::SshKeyWithPassphrase => CredentialKind::SshKeyWithPassphrase,
        },
        folder_id: value.folder_id.0.map(|id| CredentialFolderId::new(id.0)),
        username: value.username.0,
    }
}

fn map_credential_folder(value: CredentialFolderDto) -> CredentialFolder {
    CredentialFolder {
        id: CredentialFolderId::new(value.id.0),
        parent_id: value.parent_id.0.map(|id| CredentialFolderId::new(id.0)),
        name: value.name,
        sort: value.sort.0,
    }
}

fn map_secret_change(
    value: SecretChangeDto,
    uploaded_secret: Option<cm_core::Secret>,
) -> Result<SecretChange, MappingError> {
    match value {
        SecretChangeDto::Keep {} if uploaded_secret.is_none() => Ok(SecretChange::Keep),
        SecretChangeDto::Clear {} if uploaded_secret.is_none() => Ok(SecretChange::Clear),
        SecretChangeDto::Replace { .. } => uploaded_secret
            .map(SecretChange::Replace)
            .ok_or_else(|| unavailable(Capability::SecretStore)),
        SecretChangeDto::Keep {} | SecretChangeDto::Clear {} => {
            Err(MappingError::Protocol(ProtocolError::InvalidRequest))
        }
    }
}

fn map_credential_secret_intent(
    value: CredentialSecretIntentDto,
    kind: CredentialKindDto,
    uploaded_secret: Option<cm_core::Secret>,
) -> Result<CredentialSecretIntent, MappingError> {
    let (password_upload, key_upload) = match kind {
        CredentialKindDto::Password => (uploaded_secret, None),
        CredentialKindDto::SshKey => (None, uploaded_secret),
        CredentialKindDto::SshKeyWithPassphrase => {
            return Err(unavailable(Capability::SecretStore));
        }
    };
    Ok(CredentialSecretIntent {
        password: map_secret_change(value.password, password_upload)?,
        ssh_key: map_secret_change(value.ssh_key, key_upload)?,
        ssh_passphrase: map_secret_change(value.ssh_passphrase, None)?,
    })
}

fn map_preferences(value: GatewayPreferencesDto) -> GatewayPreferences {
    GatewayPreferences {
        theme: match value.theme {
            ThemeModeDto::System => ThemeMode::System,
            ThemeModeDto::Dark => ThemeMode::Dark,
            ThemeModeDto::Light => ThemeMode::Light,
        },
        accent_color: match value.accent_color {
            AccentColorDto::Blue => AccentColor::Blue,
            AccentColorDto::Teal => AccentColor::Teal,
            AccentColorDto::Green => AccentColor::Green,
            AccentColorDto::Purple => AccentColor::Purple,
            AccentColorDto::System => AccentColor::System,
        },
        density: match value.density {
            DensityDto::Compact => Density::Compact,
            DensityDto::Cosy => Density::Cosy,
        },
        terminal_theme: match value.terminal_theme {
            TerminalThemeDto::Dark => TerminalTheme::Dark,
            TerminalThemeDto::Light => TerminalTheme::Light,
        },
        bundled_font: match value.bundled_font {
            BundledFontDto::JetBrainsMonoNerdFontMono => BundledFont::JetBrainsMonoNerdFontMono,
        },
        font_size: value.font_size,
        scrollback_limit: value.scrollback_limit,
        always_show_scrollbar: value.always_show_scrollbar,
        plain_copy_paste_shortcuts: value.plain_copy_paste_shortcuts,
        copy_on_select: value.copy_on_select,
        confirm_close_active_tab: value.confirm_close_active_tab,
    }
}

fn unavailable(capability: Capability) -> MappingError {
    MappingError::Application(AppError::CapabilityUnavailable { capability })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ResultDelivery {
    Reply,
    InitialAuthentication,
    UnknownOutcomeLookup,
}

#[derive(Debug)]
pub(crate) struct ResultContext {
    pub build_id: BuildId,
    pub gateway_epoch: CanonicalUuid,
    pub lease_generation: u64,
    pub control_state: ControlStateDto,
    /// Generated by the live TransferRegistry owner; required for a real workspace payload.
    pub transfer_id: Option<CanonicalUuid>,
    pub delivery: ResultDelivery,
    pub session_wire_id: Option<CanonicalUuid>,
    /// Exact owner bindings from SessionRegistry. Bootstrap projects only these
    /// aliases after matching each one to the native snapshot by ID, generation,
    /// and kind.
    pub session_aliases: Vec<SessionAlias>,
    pub original_request_id: CanonicalUuid,
}

#[derive(Debug)]
pub(crate) enum MappedResult {
    Inline(ResultDto),
    WorkspaceTransfer {
        result: ResultDto,
        transfer_id: CanonicalUuid,
        payload: Vec<u8>,
    },
    ExportTransfer {
        result: ResultDto,
        transfer_id: CanonicalUuid,
        payload: Vec<u8>,
    },
    AuthenticatedBootstrap {
        value: AuthenticatedDto,
        transfer_id: CanonicalUuid,
        payload: Vec<u8>,
    },
}

pub(crate) fn map_result(
    result: AppResult,
    context: ResultContext,
) -> Result<MappedResult, MappingError> {
    use AppResult as A;
    if context.delivery == ResultDelivery::UnknownOutcomeLookup
        && !matches!(&result, A::Workspace(_))
    {
        return Err(MappingError::InternalContract);
    }
    Ok(match result {
        A::Bootstrap(value) => {
            let transfer_id = context.transfer_id.ok_or(MappingError::InternalContract)?;
            // A gateway-local browser lease may only project control when the
            // underlying native application is still owned by this process.
            // Do not let socket-local authority conceal a C1 ownership change.
            if value.control != ApplicationControl::ControlledByThisApplication
                || value.workspace.revision != value.workspace_revision
            {
                return Err(MappingError::InternalContract);
            }
            let sessions = project_sessions(&value.sessions, &context.session_aliases)?;
            let revision = value.workspace_revision.0;
            let payload = serialize_workspace(value.workspace)?;
            let mut capabilities: Vec<_> =
                value.capabilities.into_iter().map(map_capability).collect();
            if context.delivery == ResultDelivery::InitialAuthentication
                && !capabilities.contains(&CapabilityDto::ControlTransfer)
            {
                capabilities.push(CapabilityDto::ControlTransfer);
            }
            let bootstrap = BootstrapResultDto {
                build_id: context.build_id,
                schema: cm_web_protocol::SCHEMA_VERSION,
                gateway_epoch: context.gateway_epoch,
                lease_generation: DecimalU64(context.lease_generation),
                workspace_revision: DecimalU64(revision),
                capabilities,
                workspace_transfer_id: transfer_id.clone(),
                preferences: map_preferences_to_wire(value.preferences),
                sessions,
                limits: map_limits(value.limits),
                control_state: context.control_state,
            };
            match context.delivery {
                ResultDelivery::InitialAuthentication => MappedResult::AuthenticatedBootstrap {
                    value: AuthenticatedDto { bootstrap },
                    transfer_id,
                    payload,
                },
                ResultDelivery::Reply => MappedResult::WorkspaceTransfer {
                    result: ResultDto::Bootstrap { value: bootstrap },
                    transfer_id,
                    payload,
                },
                ResultDelivery::UnknownOutcomeLookup => {
                    return Err(MappingError::InternalContract);
                }
            }
        }
        A::Workspace(value) => {
            if context.delivery == ResultDelivery::InitialAuthentication {
                return Err(MappingError::InternalContract);
            }
            if context.delivery == ResultDelivery::UnknownOutcomeLookup {
                let revision = value.revision.0;
                return Ok(MappedResult::Inline(ResultDto::MutationOutcome {
                    value: MutationOutcomeDto::Unknown {
                        current_revision: DecimalU64(revision),
                        reason: cm_web_protocol::UnknownOutcomeReasonDto::NotRetained,
                    },
                }));
            }
            let transfer_id = context.transfer_id.ok_or(MappingError::InternalContract)?;
            let revision = value.revision.0;
            let payload = serialize_workspace(value)?;
            MappedResult::WorkspaceTransfer {
                result: ResultDto::Workspace {
                    transfer_id: transfer_id.clone(),
                    revision: DecimalU64(revision),
                },
                transfer_id,
                payload,
            }
        }
        A::MutationCommitted { revision, result } => {
            if context.delivery == ResultDelivery::InitialAuthentication {
                return Err(MappingError::InternalContract);
            }
            MappedResult::Inline(ResultDto::MutationCommitted {
                revision: DecimalU64(revision.0),
                result: map_mutation_result(result)?,
            })
        }
        A::MutationOutcome(value) => {
            if context.delivery == ResultDelivery::InitialAuthentication {
                return Err(MappingError::InternalContract);
            }
            MappedResult::Inline(ResultDto::MutationOutcome {
                value: map_mutation_outcome(value, context.original_request_id)?,
            })
        }
        A::ControlTransferRequested => MappedResult::Inline(ResultDto::ControlTransferRequested {}),
        A::ImportPreview(value) => {
            if context.delivery != ResultDelivery::Reply {
                return Err(unavailable(Capability::Import));
            }
            let preview_id = context.transfer_id.ok_or(MappingError::InternalContract)?;
            MappedResult::Inline(ResultDto::ImportPreview {
                value: cm_web_protocol::command::ImportPreviewDto {
                    preview_id,
                    revision: DecimalU64(value.revision),
                    format: match value.format {
                        cm_core::application::ImportFormat::ConManJson => {
                            cm_web_protocol::ImportFormatDto::ConManJson
                        }
                    },
                    profile_counts: cm_web_protocol::command::ImportCountsDto {
                        connections: value.profile_counts.connections,
                        groups: value.profile_counts.groups,
                        credentials: value.profile_counts.credentials,
                        credential_folders: value.profile_counts.credential_folders,
                    },
                    warnings: value
                        .warnings
                        .into_iter()
                        .map(|warning| cm_web_protocol::command::ImportWarningDto {
                            code: match warning.code {
                                cm_core::application::ImportWarningCode::UnsupportedCredential => {
                                    cm_web_protocol::ImportWarningCodeDto::UnsupportedCredential
                                }
                                cm_core::application::ImportWarningCode::InvalidEntry => {
                                    cm_web_protocol::ImportWarningCodeDto::InvalidEntry
                                }
                                cm_core::application::ImportWarningCode::DuplicateEntry => {
                                    cm_web_protocol::ImportWarningCodeDto::DuplicateEntry
                                }
                            },
                            count: warning.count,
                        })
                        .collect(),
                    contains_secrets: value.contains_secrets,
                },
            })
        }
        A::Export(value) => {
            if context.delivery != ResultDelivery::Reply
                || value.bytes.len() > cm_web_protocol::MAX_IMPORT_BYTES
            {
                return Err(unavailable(Capability::Export));
            }
            let transfer_id = context.transfer_id.ok_or(MappingError::InternalContract)?;
            MappedResult::ExportTransfer {
                result: ResultDto::Export {
                    filename: value.filename,
                    content_type: value.content_type,
                    transfer_id: transfer_id.clone(),
                },
                transfer_id,
                payload: value.bytes,
            }
        }
        A::SessionOpened(value) => {
            if context.delivery == ResultDelivery::InitialAuthentication {
                return Err(MappingError::InternalContract);
            }
            let id = context
                .session_wire_id
                .ok_or(MappingError::InternalContract)?;
            MappedResult::Inline(ResultDto::SessionOpened {
                value: session_to_wire(value, id),
            })
        }
        A::SessionClosed => MappedResult::Inline(ResultDto::SessionClosed {}),
        A::SessionInputAccepted { sequence } => {
            MappedResult::Inline(ResultDto::SessionInputAccepted {
                sequence: DecimalU64(sequence),
            })
        }
        A::SessionResized { cols, rows } => {
            MappedResult::Inline(ResultDto::SessionResized { cols, rows })
        }
        A::RdpResizeAccepted { width, height } => {
            MappedResult::Inline(ResultDto::RdpResizeAccepted { width, height })
        }
        A::ViewportSet => MappedResult::Inline(ResultDto::ViewportSet {}),
        A::TerminalSearch(cm_core::TerminalSearchReply::Cancelled { search_id }) => {
            MappedResult::Inline(ResultDto::TerminalSearchCancelled {
                search_id: CanonicalUuid(Uuid::from_bytes(search_id.0)),
            })
        }
        A::TerminalSearch(cm_core::TerminalSearchReply::Result {
            search_id,
            owner_content_revision,
            outcome,
        }) => {
            use cm_core::TerminalSearchOutcome as O;
            let outcome = match outcome {
                O::Page {
                    matches,
                    next_cursor,
                    truncated,
                } => cm_web_protocol::SearchOutcomeDto::Page {
                    matches: matches
                        .into_iter()
                        .map(|item| cm_web_protocol::SearchMatchDto {
                            absolute_line: DecimalU64(item.absolute_line),
                            start_col: item.start_column,
                            end_col: item.end_column,
                        })
                        .collect(),
                    next_cursor: RequiredNullable(next_cursor.map(search_cursor_to_wire)),
                    truncated,
                },
                O::StaleSurface {
                    current_owner_content_revision,
                } => cm_web_protocol::SearchOutcomeDto::StaleSurface {
                    current_owner_content_revision: DecimalU64(
                        current_owner_content_revision.get(),
                    ),
                },
                O::SearchExpired => cm_web_protocol::SearchOutcomeDto::SearchExpired {},
                O::InvalidStream => cm_web_protocol::SearchOutcomeDto::InvalidStream {},
                O::ResourceLimit => cm_web_protocol::SearchOutcomeDto::ResourceLimit {},
                O::NotTerminal => {
                    return Err(MappingError::Protocol(ProtocolError::InvalidRequest));
                }
            };
            MappedResult::Inline(ResultDto::TerminalSearch {
                search_id: CanonicalUuid(Uuid::from_bytes(search_id.0)),
                owner_content_revision: DecimalU64(owner_content_revision.get()),
                outcome,
            })
        }
        A::TerminalSearch(cm_core::TerminalSearchReply::Rejected { outcome, .. }) => {
            return Err(match outcome {
                cm_core::TerminalSearchOutcome::NotTerminal => {
                    MappingError::Protocol(ProtocolError::InvalidRequest)
                }
                _ => MappingError::InternalContract,
            });
        }
        A::SessionAttached(value) => {
            let id = context
                .session_wire_id
                .ok_or(MappingError::InternalContract)?;
            MappedResult::Inline(ResultDto::SessionAttached {
                value: session_to_wire(value, id),
            })
        }
        A::SessionDetached => MappedResult::Inline(ResultDto::SessionDetached {}),
        A::ClipboardAccepted { sequence } => MappedResult::Inline(ResultDto::ClipboardAccepted {
            sequence: DecimalU64(sequence),
        }),
        A::ChallengeResponded => MappedResult::Inline(ResultDto::ChallengeResponded {}),
    })
}

fn session_to_wire(
    value: cm_core::application::SessionDto,
    id: CanonicalUuid,
) -> cm_web_protocol::SessionDto {
    cm_web_protocol::SessionDto {
        id,
        generation: DecimalU64(value.generation),
        kind: match value.kind {
            ConnectionKind::Rdp => cm_web_protocol::SessionKindDto::Rdp,
            ConnectionKind::Ssh => cm_web_protocol::SessionKindDto::Ssh,
            ConnectionKind::Telnet => cm_web_protocol::SessionKindDto::Telnet,
            ConnectionKind::LocalTerminal => cm_web_protocol::SessionKindDto::GatewayTerminal,
        },
        status: session_status_to_wire(value.status),
        saved_connection_id: cm_web_protocol::RequiredNullable(
            value.saved_connection_id.map(|id| DecimalI64(id.get())),
        ),
        rdp_resize_ready: value.rdp_resize_ready,
    }
}

fn project_sessions(
    native: &[cm_core::application::SessionDto],
    aliases: &[SessionAlias],
) -> Result<Vec<cm_web_protocol::SessionDto>, MappingError> {
    if aliases.len() > crate::session_registry::MAX_LIVE_SESSION_BINDINGS {
        return Err(MappingError::InternalContract);
    }
    let mut projected = Vec::with_capacity(aliases.len());
    for (index, alias) in aliases.iter().enumerate() {
        if aliases[..index].iter().any(|prior| {
            prior.wire_id == alias.wire_id
                || (prior.core_id == alias.core_id && prior.generation == alias.generation)
        }) {
            return Err(MappingError::InternalContract);
        }
        let mut matches = native.iter().filter(|session| {
            session.id == alias.core_id && session.generation == alias.generation
        });
        let session = matches.next().ok_or(MappingError::InternalContract)?;
        if matches.next().is_some() || session.kind != alias.kind {
            return Err(MappingError::InternalContract);
        }
        projected.push(session_to_wire(
            session.clone(),
            CanonicalUuid(alias.wire_id),
        ));
    }
    Ok(projected)
}

fn search_cursor_to_wire(
    cursor: cm_core::TerminalSearchCursor,
) -> cm_web_protocol::SearchCursorDto {
    cm_web_protocol::SearchCursorDto {
        absolute_line: DecimalU64(cursor.absolute_line),
        column: cursor.column,
        owner_content_revision: DecimalU64(cursor.owner_content_revision.get()),
    }
}

pub(crate) fn map_notification(
    delivery: &cm_core::application::NotificationDelivery,
    identity: &crate::application_bridge::NotificationIdentity,
) -> Option<cm_web_protocol::NotificationDto> {
    use crate::application_bridge::NotificationIdentity as I;
    use cm_core::application::AppNotification as N;
    let notification = match (delivery.notification(), identity) {
        (
            N::SessionChanged {
                status,
                session_generation,
                ..
            },
            I::Session { session_id },
        ) => cm_web_protocol::NotificationDto::SessionChanged {
            session_id: session_id.clone(),
            session_generation: DecimalU64(*session_generation),
            status: session_status_to_wire(*status),
        },
        (
            N::SurfaceResyncRequired {
                session_generation, ..
            },
            I::Session { session_id },
        ) => cm_web_protocol::NotificationDto::SurfaceResyncRequired {
            session_id: session_id.clone(),
            session_generation: DecimalU64(*session_generation),
        },
        (
            N::ChallengeIssued { challenge },
            I::Challenge {
                session_id,
                challenge_id,
            },
        ) => cm_web_protocol::NotificationDto::ChallengeIssued {
            challenge: cm_web_protocol::ChallengeDto {
                challenge_id: challenge_id.clone(),
                session_id: session_id.clone(),
                session_generation: DecimalU64(challenge.session_generation),
                remaining_ms: challenge.remaining_ms,
                kind: match &challenge.kind {
                    ChallengeKind::SshHost {
                        host,
                        fingerprint,
                        changed,
                    } => cm_web_protocol::ChallengeKindDto::SshHost {
                        host: host.clone(),
                        fingerprint: fingerprint.clone(),
                        changed: *changed,
                    },
                    ChallengeKind::RdpCertificate {
                        host,
                        fingerprint,
                        changed,
                    } => cm_web_protocol::ChallengeKindDto::RdpCertificate {
                        host: host.clone(),
                        fingerprint: fingerprint.clone(),
                        changed: *changed,
                    },
                    ChallengeKind::Password => cm_web_protocol::ChallengeKindDto::Password {},
                    ChallengeKind::PrivateKey => cm_web_protocol::ChallengeKindDto::PrivateKey {},
                    ChallengeKind::KeyboardInteractive(prompts) => {
                        cm_web_protocol::ChallengeKindDto::KeyboardInteractive {
                            prompts: prompts.clone(),
                        }
                    }
                },
            },
        },
        (
            N::ChallengeCancelled {
                session_generation, ..
            },
            I::Challenge {
                session_id,
                challenge_id,
            },
        ) => cm_web_protocol::NotificationDto::ChallengeCancelled {
            session_id: session_id.clone(),
            session_generation: DecimalU64(*session_generation),
            challenge_id: challenge_id.clone(),
        },
        (
            N::SessionFailed {
                session_generation,
                reason,
                ..
            },
            I::Session { session_id },
        ) => cm_web_protocol::NotificationDto::SessionFailed {
            session_id: session_id.clone(),
            session_generation: DecimalU64(*session_generation),
            reason: map_session_failure(*reason),
        },
        (
            N::RdpResizeReady {
                session_generation, ..
            },
            I::Session { session_id },
        ) => cm_web_protocol::NotificationDto::RdpResizeReady {
            session_id: session_id.clone(),
            session_generation: DecimalU64(*session_generation),
        },
        (N::ApplicationFailure { reason }, I::None) => {
            cm_web_protocol::NotificationDto::ApplicationFailure {
                reason: match reason {
                    cm_core::application::ApplicationFailureKind::NotificationOverflow => {
                        cm_web_protocol::ApplicationFailureKindDto::NotificationOverflow
                    }
                    cm_core::application::ApplicationFailureKind::ServiceStopping => {
                        cm_web_protocol::ApplicationFailureKindDto::ServiceStopping
                    }
                },
            }
        }
        (N::ControlChanged { control }, I::None) => {
            cm_web_protocol::NotificationDto::ControlChanged {
                control: match control {
                    ApplicationControl::Available => ControlStateDto::Available,
                    ApplicationControl::ControlledByThisApplication => {
                        ControlStateDto::ControlledByThisBrowser
                    }
                    ApplicationControl::ReadOnlyOtherApplication => {
                        ControlStateDto::ReadOnlyOtherBrowser
                    }
                },
            }
        }
        // Terminal snapshots, remote frames, and clipboard payloads require
        // their own WIRE2 transfer consumer and remain outside this lane.
        _ => return None,
    };
    cm_web_protocol::validate_notification(&notification).ok()?;
    Some(notification)
}

pub(crate) fn map_secret_upload_ready(
    request_id: CanonicalUuid,
    transfer_id: CanonicalUuid,
    kind: cm_web_protocol::TransferKindDto,
) -> Option<cm_web_protocol::NotificationDto> {
    let notification = cm_web_protocol::NotificationDto::SecretUploadReady {
        request_id,
        transfer_id,
        kind,
    };
    cm_web_protocol::validate_notification(&notification)
        .ok()
        .map(|()| notification)
}

fn session_status_to_wire(value: ApplicationSessionStatus) -> cm_web_protocol::SessionStatusDto {
    match value {
        ApplicationSessionStatus::Connecting => cm_web_protocol::SessionStatusDto::Connecting {},
        ApplicationSessionStatus::Connected => cm_web_protocol::SessionStatusDto::Connected {},
        ApplicationSessionStatus::Disconnected => {
            cm_web_protocol::SessionStatusDto::Disconnected {}
        }
        ApplicationSessionStatus::Exited(status) => cm_web_protocol::SessionStatusDto::Exited {
            success: status.success,
            code: status.code,
        },
        ApplicationSessionStatus::Failed(reason) => cm_web_protocol::SessionStatusDto::Failed {
            reason: map_session_failure(reason),
        },
    }
}

fn serialize_workspace(value: WorkspaceDto) -> Result<Vec<u8>, MappingError> {
    if value.recovery_required.len() > MAX_WORKSPACE_RECOVERY_REFS {
        return Err(MappingError::Application(AppError::ResourceLimit));
    }
    let wire = WireWorkspaceDto {
        revision: DecimalU64(value.revision.0),
        connections: value
            .connections
            .into_iter()
            .map(map_connection_to_wire)
            .collect::<Result<_, _>>()?,
        groups: value.groups.into_iter().map(map_group_to_wire).collect(),
        credentials: value
            .credentials
            .into_iter()
            .map(map_credential_to_wire)
            .collect(),
        credential_folders: value
            .credential_folders
            .into_iter()
            .map(map_credential_folder_to_wire)
            .collect(),
        recovery_required: value
            .recovery_required
            .into_vec()
            .into_iter()
            .map(secret_ref_to_wire)
            .collect(),
    };
    let mut writer = BoundedVecWriter::new(MAX_WORKSPACE_TRANSFER_BYTES);
    serde_json::to_writer(&mut writer, &WorkspaceSnapshotPayload { workspace: wire })
        .map_err(|_| MappingError::Application(AppError::ResourceLimit))?;
    Ok(writer.bytes)
}

struct BoundedVecWriter {
    bytes: Vec<u8>,
    limit: usize,
}

impl BoundedVecWriter {
    fn new(limit: usize) -> Self {
        Self {
            bytes: Vec::new(),
            limit,
        }
    }
}

impl Write for BoundedVecWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let new_len = self
            .bytes
            .len()
            .checked_add(bytes.len())
            .ok_or_else(resource_error)?;
        if new_len > self.limit {
            return Err(resource_error());
        }
        self.bytes
            .try_reserve_exact(bytes.len())
            .map_err(|_| resource_error())?;
        if self.bytes.capacity() > self.limit {
            return Err(resource_error());
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn resource_error() -> io::Error {
    io::Error::other("bounded workspace serialization failed")
}

fn map_connection_to_wire(value: Connection) -> Result<ConnectionDto, MappingError> {
    let settings = match value.settings {
        ConnectionSettings::Rdp(value) => {
            ConnectionSettingsDto::Rdp(cm_web_protocol::RdpSettingsDto {
                host: value.host,
                port: value.port,
                domain: RequiredNullable(value.domain),
                username: RequiredNullable(value.username),
                width: value.width,
                height: value.height,
                color_depth: value.color_depth,
            })
        }
        ConnectionSettings::Ssh(mut value) => {
            value.normalize();
            value.validate().map_err(|_| {
                MappingError::Application(AppError::Validation {
                    field: AppField::Settings,
                })
            })?;
            ConnectionSettingsDto::Ssh(SshSettingsDto {
                host: value.host,
                port: value.port,
                username: value.username,
                auth_method: match value.auth_method {
                    SshAuthMethod::Password => SshAuthMethodDto::Password {},
                    SshAuthMethod::Agent => SshAuthMethodDto::Agent {},
                    SshAuthMethod::KeyboardInteractive => SshAuthMethodDto::KeyboardInteractive {},
                    SshAuthMethod::PublicKey { key_ref } => SshAuthMethodDto::PublicKey {
                        key_ref: credential_ref_to_wire(&key_ref)?,
                    },
                },
                keepalive_secs: RequiredNullable(value.keepalive_secs),
                startup_command: RequiredNullable(value.startup_command),
            })
        }
        ConnectionSettings::Telnet(value) => {
            ConnectionSettingsDto::Telnet(cm_web_protocol::TelnetSettingsDto {
                host: value.host,
                port: value.port,
            })
        }
        ConnectionSettings::Local(_) => ConnectionSettingsDto::Local(LocalSettingsDto {}),
    };
    Ok(ConnectionDto {
        id: DecimalI64(value.id.get()),
        group_id: RequiredNullable(value.group_id.map(|id| DecimalI64(id.get()))),
        name: value.name,
        kind: connection_kind_to_wire(value.kind),
        settings,
        credential_source: RequiredNullable(value.credential_source.map(credential_source_to_wire)),
        color: RequiredNullable(value.color.map(color_label_to_wire)),
        sort: DecimalI64(value.sort),
        created_at: DecimalI64(value.created_at),
        updated_at: DecimalI64(value.updated_at),
    })
}

fn credential_source_to_wire(value: CredentialSource) -> CredentialSourceDto {
    match value {
        CredentialSource::Object(id) => CredentialSourceDto::Object(DecimalI64(id.get())),
        CredentialSource::Prompt => CredentialSourceDto::Prompt,
        CredentialSource::Inline {
            username,
            domain,
            has_secret,
        } => CredentialSourceDto::Inline(InlineCredentialDto {
            username,
            domain: RequiredNullable(domain),
            has_secret,
        }),
    }
}

fn credential_ref_to_wire(value: &CredentialRef) -> Result<CredentialRefDto, MappingError> {
    if value.service() != CredentialRef::SERVICE {
        return Err(MappingError::InternalContract);
    }
    let mut parts = value.account().split(':');
    let owner = parts.next().ok_or(MappingError::InternalContract)?;
    let raw_id = parts.next().ok_or(MappingError::InternalContract)?;
    let raw_purpose = parts.next().ok_or(MappingError::InternalContract)?;
    if parts.next().is_some() {
        return Err(MappingError::InternalContract);
    }
    let entity_id = raw_id
        .parse::<i64>()
        .map_err(|_| MappingError::InternalContract)?;
    let owner = match owner {
        "conn" => SecretOwnerDto::Connection,
        "cred" => SecretOwnerDto::Credential,
        _ => return Err(MappingError::InternalContract),
    };
    let purpose = match raw_purpose {
        "password" => SecretPurposeDto::Password,
        "ssh-key" => SecretPurposeDto::SshKey,
        "ssh-passphrase" => SecretPurposeDto::SshPassphrase,
        _ => return Err(MappingError::InternalContract),
    };
    Ok(CredentialRefDto {
        owner,
        entity_id: DecimalI64(entity_id),
        purpose,
    })
}

fn map_group_to_wire(value: Group) -> GroupDto {
    GroupDto {
        id: DecimalI64(value.id.get()),
        parent_id: RequiredNullable(value.parent_id.map(|id| DecimalI64(id.get()))),
        name: value.name,
        sort: DecimalI64(value.sort),
        default_credential: RequiredNullable(
            value.default_credential.map(|id| DecimalI64(id.get())),
        ),
        color: RequiredNullable(value.color.map(color_label_to_wire)),
    }
}

fn map_credential_to_wire(value: Credential) -> CredentialDto {
    CredentialDto {
        id: DecimalI64(value.id.get()),
        name: value.name,
        kind: match value.kind {
            CredentialKind::Password => CredentialKindDto::Password,
            CredentialKind::SshKey => CredentialKindDto::SshKey,
            CredentialKind::SshKeyWithPassphrase => CredentialKindDto::SshKeyWithPassphrase,
        },
        folder_id: RequiredNullable(value.folder_id.map(|id| DecimalI64(id.get()))),
        username: RequiredNullable(value.username),
    }
}

fn map_credential_folder_to_wire(value: CredentialFolder) -> CredentialFolderDto {
    CredentialFolderDto {
        id: DecimalI64(value.id.get()),
        parent_id: RequiredNullable(value.parent_id.map(|id| DecimalI64(id.get()))),
        name: value.name,
        sort: DecimalI64(value.sort),
    }
}

fn map_preferences_to_wire(value: GatewayPreferences) -> GatewayPreferencesDto {
    GatewayPreferencesDto {
        theme: match value.theme {
            ThemeMode::System => ThemeModeDto::System,
            ThemeMode::Dark => ThemeModeDto::Dark,
            ThemeMode::Light => ThemeModeDto::Light,
        },
        accent_color: match value.accent_color {
            AccentColor::Blue => AccentColorDto::Blue,
            AccentColor::Teal => AccentColorDto::Teal,
            AccentColor::Green => AccentColorDto::Green,
            AccentColor::Purple => AccentColorDto::Purple,
            AccentColor::System => AccentColorDto::System,
        },
        density: match value.density {
            Density::Compact => DensityDto::Compact,
            Density::Cosy => DensityDto::Cosy,
        },
        terminal_theme: match value.terminal_theme {
            TerminalTheme::Dark => TerminalThemeDto::Dark,
            TerminalTheme::Light => TerminalThemeDto::Light,
        },
        bundled_font: match value.bundled_font {
            BundledFont::JetBrainsMonoNerdFontMono => BundledFontDto::JetBrainsMonoNerdFontMono,
        },
        font_size: value.font_size,
        scrollback_limit: value.scrollback_limit,
        always_show_scrollbar: value.always_show_scrollbar,
        plain_copy_paste_shortcuts: value.plain_copy_paste_shortcuts,
        copy_on_select: value.copy_on_select,
        confirm_close_active_tab: value.confirm_close_active_tab,
    }
}

fn map_mutation_result(value: MutationResult) -> Result<MutationResultDto, MappingError> {
    Ok(match value {
        MutationResult::ConnectionId(id) => MutationResultDto::ConnectionId {
            id: DecimalI64(id.get()),
        },
        MutationResult::GroupId(id) => MutationResultDto::GroupId {
            id: DecimalI64(id.get()),
        },
        MutationResult::CredentialId(id) => MutationResultDto::CredentialId {
            id: DecimalI64(id.get()),
        },
        MutationResult::CredentialFolderId(id) => MutationResultDto::CredentialFolderId {
            id: DecimalI64(id.get()),
        },
        MutationResult::Deleted => MutationResultDto::Deleted {},
        MutationResult::Preferences(value) => MutationResultDto::Preferences {
            value: map_preferences_to_wire(value),
        },
        MutationResult::ImportCommitted(value) => MutationResultDto::ImportCommitted {
            value: cm_web_protocol::command::ImportStatsDto {
                counts: cm_web_protocol::command::ImportCountsDto {
                    connections: value.counts.connections,
                    groups: value.counts.groups,
                    credentials: value.counts.credentials,
                    credential_folders: value.counts.credential_folders,
                },
                secrets_imported: value.secrets_imported,
            },
        },
    })
}

fn map_mutation_outcome(
    value: MutationOutcome,
    original_request_id: CanonicalUuid,
) -> Result<MutationOutcomeDto, MappingError> {
    Ok(match value {
        MutationOutcome::Committed { revision, result } => MutationOutcomeDto::Committed {
            revision: DecimalU64(revision.0),
            result: map_mutation_result(result)?,
        },
        MutationOutcome::Failed {
            current_revision,
            error,
        } => MutationOutcomeDto::Failed {
            current_revision: DecimalU64(current_revision.0),
            error: map_error(error, original_request_id),
        },
        MutationOutcome::InProgress => MutationOutcomeDto::InProgress {},
        MutationOutcome::Unknown {
            current_revision,
            reason,
        } => MutationOutcomeDto::Unknown {
            current_revision: DecimalU64(current_revision.0),
            reason: match reason {
                UnknownOutcomeReason::CacheExpired => {
                    cm_web_protocol::UnknownOutcomeReasonDto::CacheExpired
                }
                UnknownOutcomeReason::GatewayEpochChanged => {
                    cm_web_protocol::UnknownOutcomeReasonDto::GatewayEpochChanged
                }
                UnknownOutcomeReason::NotRetained => {
                    cm_web_protocol::UnknownOutcomeReasonDto::NotRetained
                }
            },
        },
    })
}

pub(crate) fn map_error(error: AppError, original_request_id: CanonicalUuid) -> ErrorDto {
    let (code, message, details) = match error {
        AppError::ResourceLimit => (
            WireErrorCode::ResourceLimit,
            "resource limit exceeded",
            None,
        ),
        AppError::RevisionConflict { current_revision } => (
            WireErrorCode::RevisionConflict,
            "workspace revision changed",
            Some(ErrorDetailsDto::RevisionConflict {
                current_revision: DecimalU64(current_revision.0),
            }),
        ),
        AppError::NotFound => (
            WireErrorCode::NotFound,
            "requested resource was not found",
            None,
        ),
        AppError::PreviewExpired => (
            WireErrorCode::PreviewExpired,
            "import preview expired",
            None,
        ),
        AppError::Validation { field } => (
            WireErrorCode::ValidationFailed,
            "one or more fields are invalid",
            Some(ErrorDetailsDto::Validation {
                field: map_app_field(field),
            }),
        ),
        AppError::CapabilityUnavailable { capability } => (
            WireErrorCode::CapabilityUnavailable,
            "requested capability is unavailable",
            Some(ErrorDetailsDto::CapabilityUnavailable {
                capability: map_capability(capability),
            }),
        ),
        AppError::NotController => (
            WireErrorCode::LeaseRevoked,
            "write authority is unavailable",
            None,
        ),
        AppError::StaleEpoch => (WireErrorCode::StaleEpoch, "gateway epoch is stale", None),
        AppError::StaleSession => (
            WireErrorCode::StaleSession,
            "session generation is stale",
            None,
        ),
        AppError::PersistenceFailed => (
            WireErrorCode::PersistenceFailed,
            "workspace persistence failed",
            None,
        ),
        AppError::SecretStoreUnavailable => (
            WireErrorCode::SecretStoreUnavailable,
            "secret storage is unavailable",
            None,
        ),
        AppError::SecretMutationFailed => (
            WireErrorCode::SecretWriteFailed,
            "secret update failed",
            None,
        ),
        AppError::PartialRequiresReconcile {
            metadata_committed,
            current_revision,
            affected,
            affected_total,
            affected_truncated,
        } => (
            WireErrorCode::SecretCompensationFailed,
            "secret update requires reconciliation",
            Some(ErrorDetailsDto::PartialRequiresReconcile {
                metadata_committed,
                current_revision: DecimalU64(current_revision.0),
                affected: affected
                    .into_vec()
                    .into_iter()
                    .map(secret_ref_to_wire)
                    .collect(),
                affected_total,
                affected_truncated,
            }),
        ),
        AppError::SessionFailed { reason } => (
            WireErrorCode::SessionFailed,
            "session setup failed",
            Some(ErrorDetailsDto::SessionFailed {
                reason: map_session_failure(reason),
            }),
        ),
        AppError::ServiceStopping => (WireErrorCode::ServiceStopping, "service is stopping", None),
        AppError::TransportUncertain { .. } => (
            WireErrorCode::TransportLost,
            "accepted operation completion is uncertain",
            Some(ErrorDetailsDto::TransportUncertain {
                original_request_id,
            }),
        ),
        AppError::RevisionExhausted => (
            WireErrorCode::RevisionExhausted,
            "workspace revision is exhausted",
            None,
        ),
    };
    ErrorDto {
        code,
        message: message.to_string(),
        retry: code.retry_hint(),
        details: RequiredNullable(details),
    }
}

fn secret_ref_to_wire(value: SecretRefId) -> CredentialRefDto {
    let (owner, id, purpose) = match value {
        SecretRefId::Connection { id, purpose } => (SecretOwnerDto::Connection, id.get(), purpose),
        SecretRefId::Credential { id, purpose } => (SecretOwnerDto::Credential, id.get(), purpose),
    };
    CredentialRefDto {
        owner,
        entity_id: DecimalI64(id),
        purpose: match purpose {
            CredentialPurpose::Password => SecretPurposeDto::Password,
            CredentialPurpose::SshKey => SecretPurposeDto::SshKey,
            CredentialPurpose::SshPassphrase => SecretPurposeDto::SshPassphrase,
        },
    }
}

fn map_app_field(value: AppField) -> AppFieldDto {
    match value {
        AppField::Name => AppFieldDto::Name,
        AppField::Host => AppFieldDto::Host,
        AppField::Port => AppFieldDto::Port,
        AppField::Username => AppFieldDto::Username,
        AppField::Domain => AppFieldDto::Domain,
        AppField::Group => AppFieldDto::Group,
        AppField::Credential => AppFieldDto::Credential,
        AppField::Settings => AppFieldDto::Settings,
        AppField::Preference => AppFieldDto::Preference,
        AppField::Import => AppFieldDto::Import,
        AppField::Input => AppFieldDto::Input,
    }
}

fn map_capability(value: Capability) -> CapabilityDto {
    match value {
        Capability::Ssh => CapabilityDto::Ssh,
        Capability::QuickConnectPassword => CapabilityDto::QuickConnectPassword,
        Capability::Telnet => CapabilityDto::Telnet,
        Capability::Rdp => CapabilityDto::Rdp,
        Capability::GatewayTerminal => CapabilityDto::GatewayTerminal,
        Capability::SavedCredentials => CapabilityDto::SavedCredentials,
        Capability::Import => CapabilityDto::Import,
        Capability::Export => CapabilityDto::Export,
        Capability::TextClipboard => CapabilityDto::TextClipboard,
        Capability::Search => CapabilityDto::Search,
        Capability::ControlTransfer => CapabilityDto::ControlTransfer,
        Capability::SecretStore => CapabilityDto::SecretStore,
        Capability::RdpResize => CapabilityDto::RdpResize,
    }
}

fn connection_kind_from_wire(value: ConnectionKindDto) -> ConnectionKind {
    match value {
        ConnectionKindDto::Rdp => ConnectionKind::Rdp,
        ConnectionKindDto::Ssh => ConnectionKind::Ssh,
        ConnectionKindDto::Telnet => ConnectionKind::Telnet,
        ConnectionKindDto::Local => ConnectionKind::LocalTerminal,
    }
}

fn connection_kind_to_wire(value: ConnectionKind) -> ConnectionKindDto {
    match value {
        ConnectionKind::Rdp => ConnectionKindDto::Rdp,
        ConnectionKind::Ssh => ConnectionKindDto::Ssh,
        ConnectionKind::Telnet => ConnectionKindDto::Telnet,
        ConnectionKind::LocalTerminal => ConnectionKindDto::Local,
    }
}

fn map_session_failure(
    value: cm_core::SessionFailureKind,
) -> cm_web_protocol::SessionFailureKindDto {
    match value {
        cm_core::SessionFailureKind::Setup => cm_web_protocol::SessionFailureKindDto::Setup,
        cm_core::SessionFailureKind::Authentication => {
            cm_web_protocol::SessionFailureKindDto::Authentication
        }
        cm_core::SessionFailureKind::TrustRejected => {
            cm_web_protocol::SessionFailureKindDto::TrustRejected
        }
        cm_core::SessionFailureKind::DestinationDenied => {
            cm_web_protocol::SessionFailureKindDto::DestinationDenied
        }
        cm_core::SessionFailureKind::Timeout => cm_web_protocol::SessionFailureKindDto::Timeout,
        cm_core::SessionFailureKind::Disconnected => {
            cm_web_protocol::SessionFailureKindDto::Disconnected
        }
        cm_core::SessionFailureKind::ResourceLimit => {
            cm_web_protocol::SessionFailureKindDto::ResourceLimit
        }
        cm_core::SessionFailureKind::Cancelled => cm_web_protocol::SessionFailureKindDto::Cancelled,
    }
}

fn map_limits(value: cm_core::application::EffectiveLimits) -> cm_web_protocol::EffectiveLimitsDto {
    cm_web_protocol::EffectiveLimitsDto {
        max_sessions: value.max_sessions,
        max_rdp_sessions: value.max_rdp_sessions,
        max_rdp_width: value.max_rdp_width,
        max_rdp_height: value.max_rdp_height,
        max_rdp_aggregate_pixels: DecimalU64(value.max_rdp_aggregate_pixels),
        max_terminal_cols: value.max_terminal_cols,
        max_terminal_rows: value.max_terminal_rows,
        max_terminal_history_bytes: DecimalU64(value.max_terminal_history_bytes),
        max_import_bytes: DecimalU64(value.max_import_bytes),
        max_clipboard_bytes: value.max_clipboard_bytes,
        max_secret_bytes: value.max_secret_bytes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cm_web_protocol::SessionTargetDto;

    fn uuid(value: u128) -> CanonicalUuid {
        CanonicalUuid(Uuid::from_u128(value))
    }

    #[test]
    fn bootstrap_session_projection_requires_exact_native_binding() {
        let alias = SessionAlias {
            wire_id: Uuid::from_u128(10),
            core_id: cm_core::application::SessionId(7),
            generation: 3,
            owner: crate::session_registry::SessionOwner {
                auth_session_id: Uuid::from_u128(1),
                socket_instance: 2,
                lease_generation: 4,
            },
            kind: ConnectionKind::Ssh,
            rdp_resize_ready: false,
        };
        let native = [cm_core::application::SessionDto {
            id: alias.core_id,
            generation: alias.generation,
            kind: alias.kind,
            status: ApplicationSessionStatus::Connected,
            saved_connection_id: Some(ConnectionId::new(42)),
            rdp_resize_ready: false,
        }];
        let projected = project_sessions(&native, &[alias]).unwrap();
        assert_eq!(projected.len(), 1);
        assert_eq!(projected[0].id, CanonicalUuid(alias.wire_id));
        assert_eq!(projected[0].generation, DecimalU64(3));
        assert_eq!(
            projected[0].saved_connection_id,
            RequiredNullable(Some(DecimalI64(42)))
        );

        let mut stale = native[0].clone();
        stale.generation += 1;
        assert!(matches!(
            project_sessions(&[stale], &[alias]),
            Err(MappingError::InternalContract)
        ));
    }

    #[test]
    fn secret_upload_ready_contains_only_request_transfer_and_purpose() {
        let notification = map_secret_upload_ready(
            uuid(2),
            uuid(3),
            cm_web_protocol::TransferKindDto::SecretPassword,
        )
        .expect("the bounded readiness notification is valid");
        let encoded = serde_json::to_value(&notification).expect("notification serializes");
        assert_eq!(
            notification,
            cm_web_protocol::NotificationDto::SecretUploadReady {
                request_id: uuid(2),
                transfer_id: uuid(3),
                kind: cm_web_protocol::TransferKindDto::SecretPassword,
            }
        );
        let fields: std::collections::BTreeSet<_> = encoded
            .as_object()
            .expect("notification is an object")
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            fields,
            ["kind", "request_id", "transfer_id", "type"]
                .into_iter()
                .collect()
        );
        assert_eq!(encoded["type"], "secret_upload_ready");
        assert_eq!(encoded["kind"], "secret_password");
        assert_eq!(
            encoded["request_id"],
            serde_json::to_value(uuid(2)).unwrap()
        );
        assert_eq!(
            encoded["transfer_id"],
            serde_json::to_value(uuid(3)).unwrap()
        );
    }

    #[test]
    fn rdp_resize_ready_notification_preserves_exact_session_generation() {
        let budget = cm_core::application::NotificationBudget::new();
        let delivery = budget
            .prepare(cm_core::application::AppNotification::RdpResizeReady {
                session_id: cm_core::application::SessionId(42),
                session_generation: 7,
            })
            .expect("bounded ready notification");
        assert_eq!(
            map_notification(
                &delivery,
                &crate::application_bridge::NotificationIdentity::Session {
                    session_id: uuid(88),
                }
            ),
            Some(cm_web_protocol::NotificationDto::RdpResizeReady {
                session_id: uuid(88),
                session_generation: DecimalU64(7),
            })
        );
        assert_eq!(budget.retained_records(), 1);
        drop(delivery);
        assert_eq!(budget.retained_records(), 0);
    }

    fn context(control_state: ControlStateDto) -> CommandContext {
        CommandContext {
            expected_epoch: uuid(1),
            current_lease_generation: 9,
            control_state,
            socket_instance: 17,
            auth_session_id: Uuid::from_u128(18),
            resolved_session: None,
            challenge_id: None,
            query_request_id: None,
        }
    }

    fn resolved_session() -> ResolvedSession {
        ResolvedSession {
            core_id: cm_core::application::SessionId(42),
            generation: 7,
            owner: crate::session_registry::SessionOwner {
                auth_session_id: Uuid::from_u128(18),
                socket_instance: 17,
                lease_generation: 9,
            },
            accepts_input: true,
            rdp_resize_ready: false,
            kind: cm_core::ConnectionKind::LocalTerminal,
        }
    }

    fn envelope(command: CommandDto) -> CommandEnvelope {
        CommandEnvelope {
            request_id: uuid(2),
            gateway_epoch: uuid(1),
            lease_generation: DecimalU64(9),
            session_id: RequiredNullable(None),
            session_generation: RequiredNullable(None),
            expected_revision: RequiredNullable(Some(DecimalU64(4))),
            idempotency_id: RequiredNullable(Some(uuid(3))),
            command,
        }
    }

    #[test]
    fn quick_connect_password_maps_only_after_closed_target_validation() {
        let transfer_id = uuid(44);
        let command = CommandDto::OpenSession {
            target: SessionTargetDto::QuickConnect {
                target: QuickConnectTargetDto::Ssh {
                    host: "ssh.example.test".to_owned(),
                    port: 2222,
                    username: "alice".to_owned(),
                },
                auth: QuickConnectAuthDto::SshPassword {
                    transfer_id: transfer_id.clone(),
                },
            },
            size: cm_web_protocol::TerminalSizeDto { rows: 24, cols: 80 },
        };
        let mut wire = envelope(command);
        wire.expected_revision = RequiredNullable(None);
        wire.idempotency_id = RequiredNullable(None);
        let request =
            quick_connect_upload_request(&wire, &context(ControlStateDto::ControlledByThisBrowser))
                .expect("closed SSH password target is accepted");
        assert_eq!(request.transfer_id, transfer_id);
        assert_eq!(
            request.consumer,
            cm_web_protocol::TransferConsumer::QuickConnectSshPassword
        );

        let mapped = map_quick_connect_command(
            wire.clone(),
            context(ControlStateDto::ControlledByThisBrowser),
            Secret::from_string("hidden-password".to_owned()),
        )
        .expect("validated payload maps into the typed open command");
        let AppCommand::OpenSession {
            target: SessionTarget::QuickConnect { target, auth },
            size,
        } = &mapped.command
        else {
            panic!("expected a Quick Connect open command");
        };
        assert_eq!(target, &request.target);
        assert_eq!((size.cols, size.rows), (80, 24));
        let QuickConnectAuth::SshPassword(password) = auth else {
            panic!("expected SSH password authentication");
        };
        assert_eq!(password.expose(), b"hidden-password");
        assert!(!format!("{:?}", mapped.command).contains("hidden-password"));

        let rejected =
            quick_connect_upload_request(&wire, &context(ControlStateDto::ReadOnlyOtherBrowser));
        assert!(matches!(rejected, Err(MappingError::Protocol(_))));

        let CommandDto::OpenSession {
            target: SessionTargetDto::QuickConnect { auth, .. },
            ..
        } = &mut wire.command
        else {
            unreachable!();
        };
        *auth = QuickConnectAuthDto::RdpPassword {
            transfer_id: transfer_id.clone(),
        };
        assert!(quick_connect_upload_request(
            &wire,
            &context(ControlStateDto::ControlledByThisBrowser),
        )
        .is_err());
    }

    #[test]
    fn validated_saved_password_upload_moves_payload_into_core_mutation() {
        let request_id = uuid(2);
        let transfer_id = uuid(44);
        let wire_envelope = CommandEnvelope {
            request_id: request_id.clone(),
            gateway_epoch: uuid(1),
            lease_generation: DecimalU64(9),
            session_id: RequiredNullable(None),
            session_generation: RequiredNullable(None),
            expected_revision: RequiredNullable(Some(DecimalU64(4))),
            idempotency_id: RequiredNullable(Some(uuid(3))),
            command: CommandDto::Mutate {
                operation: cm_web_protocol::WorkspaceMutationDto::UpsertCredential {
                    value: CredentialDto {
                        id: DecimalI64(5),
                        name: "saved password".to_owned(),
                        kind: CredentialKindDto::Password,
                        folder_id: RequiredNullable(None),
                        username: RequiredNullable(None),
                    },
                    secret_intent: CredentialSecretIntentDto {
                        password: cm_web_protocol::SecretChangeDto::Replace { transfer_id },
                        ssh_key: cm_web_protocol::SecretChangeDto::Clear {},
                        ssh_passphrase: cm_web_protocol::SecretChangeDto::Clear {},
                    },
                },
            },
        };
        let mapped = map_credential_secret_upload_command(
            wire_envelope,
            context(ControlStateDto::ControlledByThisBrowser),
            cm_core::Secret::new(b"private-password".to_vec()),
        )
        .expect("exact password upload shape maps after transfer validation");
        assert_eq!(mapped.envelope.request_id, request_id);
        let AppCommand::Mutate { operation, .. } = mapped.command else {
            panic!("saved password upload must become a mutation");
        };
        let WorkspaceMutation::UpsertCredential { secret_intent, .. } = operation else {
            panic!("saved password upload must upsert its credential");
        };
        let CredentialSecretIntent {
            password,
            ssh_key,
            ssh_passphrase,
        } = secret_intent;
        let SecretChange::Replace(secret) = password else {
            panic!("uploaded bytes must move into the password intent");
        };
        assert_eq!(secret.expose(), b"private-password");
        assert!(matches!(ssh_key, SecretChange::Clear));
        assert!(matches!(ssh_passphrase, SecretChange::Clear));
    }

    #[test]
    fn validated_saved_ssh_key_upload_moves_only_into_ssh_key_purpose() {
        let request_id = uuid(22);
        let transfer_id = uuid(44);
        let wire_envelope = CommandEnvelope {
            request_id: request_id.clone(),
            gateway_epoch: uuid(1),
            lease_generation: DecimalU64(9),
            session_id: RequiredNullable(None),
            session_generation: RequiredNullable(None),
            expected_revision: RequiredNullable(Some(DecimalU64(4))),
            idempotency_id: RequiredNullable(Some(uuid(3))),
            command: CommandDto::Mutate {
                operation: cm_web_protocol::WorkspaceMutationDto::UpsertCredential {
                    value: CredentialDto {
                        id: DecimalI64(5),
                        name: "saved SSH key".to_owned(),
                        kind: CredentialKindDto::SshKey,
                        folder_id: RequiredNullable(None),
                        username: RequiredNullable(Some("deploy".to_owned())),
                    },
                    secret_intent: CredentialSecretIntentDto {
                        password: SecretChangeDto::Clear {},
                        ssh_key: SecretChangeDto::Replace { transfer_id },
                        ssh_passphrase: SecretChangeDto::Clear {},
                    },
                },
            },
        };
        let mapped = map_credential_secret_upload_command(
            wire_envelope,
            context(ControlStateDto::ControlledByThisBrowser),
            cm_core::Secret::new(b"private-key-pem".to_vec()),
        )
        .expect("exact SSH key upload shape maps after transfer validation");
        assert_eq!(mapped.envelope.request_id, request_id);
        let AppCommand::Mutate { operation, .. } = mapped.command else {
            panic!("saved SSH key upload must become a mutation");
        };
        let WorkspaceMutation::UpsertCredential { secret_intent, .. } = operation else {
            panic!("saved SSH key upload must upsert its credential");
        };
        assert!(matches!(secret_intent.password, SecretChange::Clear));
        let SecretChange::Replace(secret) = secret_intent.ssh_key else {
            panic!("uploaded bytes must move into SSH key purpose");
        };
        assert_eq!(secret.expose(), b"private-key-pem");
        assert!(matches!(secret_intent.ssh_passphrase, SecretChange::Clear));
    }

    #[test]
    fn password_upload_mapper_rejects_inline_key_and_unrequested_shapes() {
        let invalid = envelope(CommandDto::Mutate {
            operation: cm_web_protocol::WorkspaceMutationDto::UpsertGroup {
                value: cm_web_protocol::GroupDto {
                    id: DecimalI64(1),
                    parent_id: RequiredNullable(None),
                    name: "group".to_owned(),
                    sort: DecimalI64(0),
                    default_credential: RequiredNullable(None),
                    color: RequiredNullable(None),
                },
            },
        });
        assert!(matches!(
            map_credential_secret_upload_command(
                invalid,
                context(ControlStateDto::ControlledByThisBrowser),
                cm_core::Secret::new(b"secret".to_vec()),
            ),
            Err(MappingError::Protocol(ProtocolError::InvalidRequest))
        ));
    }

    fn result_context(session_wire_id: Option<CanonicalUuid>) -> ResultContext {
        ResultContext {
            build_id: serde_json::from_str(&format!("\"{}\"", "a".repeat(64))).unwrap(),
            gateway_epoch: uuid(1),
            lease_generation: 9,
            control_state: ControlStateDto::ControlledByThisBrowser,
            transfer_id: None,
            delivery: ResultDelivery::Reply,
            session_wire_id,
            session_aliases: Vec::new(),
            original_request_id: uuid(2),
        }
    }

    fn group_dto() -> GroupDto {
        GroupDto {
            id: DecimalI64(0),
            parent_id: RequiredNullable(None),
            name: "wire group".to_string(),
            sort: DecimalI64(2),
            default_credential: RequiredNullable(None),
            color: RequiredNullable(None),
        }
    }

    #[test]
    fn command_mapping_preserves_wire_correlation_and_uses_cas() {
        let mapped = map_command(
            envelope(CommandDto::Mutate {
                operation: cm_web_protocol::WorkspaceMutationDto::UpsertGroup {
                    value: group_dto(),
                },
            }),
            context(ControlStateDto::ControlledByThisBrowser),
        )
        .unwrap();

        assert_eq!(mapped.envelope.request_id, uuid(2));
        assert_eq!(mapped.envelope.idempotency_id.0, Some(uuid(3)));
        assert_eq!(mapped.socket_instance, 17);
        assert_eq!(mapped.auth_session_id, Uuid::from_u128(18));
        let AppCommand::Mutate { meta, operation } = mapped.command else {
            panic!("expected workspace mutation");
        };
        assert_eq!(meta.expected_revision, WorkspaceRevision(4));
        let WorkspaceMutation::UpsertGroup { value } = operation else {
            panic!("expected group upsert");
        };
        assert_eq!(value.name, "wire group");
    }

    #[test]
    fn terminal_search_commands_preserve_exact_session_search_and_content_revision() {
        let search_id = uuid(0xabc);
        let cursor = cm_web_protocol::SearchCursorDto {
            absolute_line: DecimalU64(41),
            column: 7,
            owner_content_revision: DecimalU64(19),
        };
        for command in [
            CommandDto::StartTerminalSearch {
                search_id: search_id.clone(),
                query: "needle".to_owned(),
                direction: cm_web_protocol::SearchDirectionDto::Backward,
                from: cursor,
            },
            CommandDto::ContinueTerminalSearch {
                search_id: search_id.clone(),
                from: cursor,
            },
            CommandDto::CancelTerminalSearch {
                search_id: search_id.clone(),
            },
        ] {
            let mut request = envelope(command);
            request.expected_revision = RequiredNullable(None);
            request.idempotency_id = RequiredNullable(None);
            request.session_id = RequiredNullable(Some(uuid(88)));
            request.session_generation = RequiredNullable(Some(DecimalU64(7)));
            let mut ctx = context(ControlStateDto::ControlledByThisBrowser);
            ctx.resolved_session = Some(resolved_session());
            let mapped = map_command(request, ctx).expect("exact active session maps");
            assert_eq!(
                mapped.command.result_class(),
                cm_core::application::ResultClass::Search
            );
            match mapped.command {
                AppCommand::StartTerminalSearch {
                    session_id,
                    session_generation,
                    search_id: actual,
                    query,
                    direction,
                    from,
                } => {
                    assert_eq!(session_id, cm_core::application::SessionId(42));
                    assert_eq!(session_generation, 7);
                    assert_eq!(actual, cm_core::TerminalSearchId(*search_id.as_bytes()));
                    assert_eq!(query, "needle");
                    assert_eq!(direction, cm_core::TerminalSearchDirection::Backward);
                    assert_eq!(from.absolute_line, 41);
                    assert_eq!(from.column, 7);
                    assert_eq!(from.owner_content_revision.get(), 19);
                }
                AppCommand::ContinueTerminalSearch {
                    session_id,
                    session_generation,
                    search_id: actual,
                    from,
                } => {
                    assert_eq!(session_id, cm_core::application::SessionId(42));
                    assert_eq!(session_generation, 7);
                    assert_eq!(actual, cm_core::TerminalSearchId(*search_id.as_bytes()));
                    assert_eq!(from.absolute_line, 41);
                    assert_eq!(from.owner_content_revision.get(), 19);
                }
                AppCommand::CancelTerminalSearch {
                    session_id,
                    session_generation,
                    search_id: actual,
                } => {
                    assert_eq!(session_id, cm_core::application::SessionId(42));
                    assert_eq!(session_generation, 7);
                    assert_eq!(actual, cm_core::TerminalSearchId(*search_id.as_bytes()));
                }
                _ => panic!("search DTO must map to its distinct Core operation"),
            }
        }
    }

    #[test]
    fn terminal_search_results_map_content_revisions_and_reject_unwireable_rejections() {
        let search_id = cm_core::TerminalSearchId([9; 16]);
        let revision = cm_core::TerminalContentRevision::new(NonZeroU64::new(19).unwrap());
        let mapped = map_result(
            AppResult::TerminalSearch(cm_core::TerminalSearchReply::Result {
                search_id,
                owner_content_revision: revision,
                outcome: cm_core::TerminalSearchOutcome::Page {
                    matches: vec![cm_core::TerminalSearchMatch {
                        absolute_line: 45,
                        start_column: 2,
                        end_column: 8,
                    }],
                    next_cursor: Some(cm_core::TerminalSearchCursor {
                        absolute_line: 46,
                        column: 0,
                        owner_content_revision: revision,
                    }),
                    truncated: false,
                },
            }),
            result_context(None),
        )
        .unwrap();
        let MappedResult::Inline(ResultDto::TerminalSearch {
            search_id: actual_id,
            owner_content_revision,
            outcome:
                cm_web_protocol::SearchOutcomeDto::Page {
                    matches,
                    next_cursor,
                    truncated,
                },
        }) = mapped
        else {
            panic!("terminal page result maps into the v2 page envelope");
        };
        assert_eq!(actual_id, CanonicalUuid::from_bytes([9; 16]));
        assert_eq!(owner_content_revision, DecimalU64(19));
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].absolute_line, DecimalU64(45));
        assert_eq!(matches[0].start_col, 2);
        assert_eq!(matches[0].end_col, 8);
        assert_eq!(
            next_cursor.0.unwrap().owner_content_revision,
            DecimalU64(19)
        );
        assert!(!truncated);

        let rejected = map_result(
            AppResult::TerminalSearch(cm_core::TerminalSearchReply::Rejected {
                search_id,
                outcome: cm_core::TerminalSearchOutcome::NotTerminal,
            }),
            result_context(None),
        );
        assert!(matches!(
            rejected,
            Err(MappingError::Protocol(ProtocolError::InvalidRequest))
        ));
    }

    #[test]
    fn import_preview_commit_and_export_sources_remain_capability_gated() {
        let mut preview = envelope(CommandDto::ImportPreview {
            format: cm_web_protocol::ImportFormatDto::ConManJson,
            filename: "workspace.json".to_owned(),
            transfer_id: uuid(49),
        });
        preview.expected_revision = RequiredNullable(None);
        preview.idempotency_id = RequiredNullable(None);
        assert!(matches!(
            map_command(preview, context(ControlStateDto::ControlledByThisBrowser)),
            Err(MappingError::Application(AppError::CapabilityUnavailable {
                capability: Capability::Import
            }))
        ));

        let mut export = envelope(CommandDto::ExportSecretFree {});
        export.expected_revision = RequiredNullable(None);
        export.idempotency_id = RequiredNullable(None);
        assert!(matches!(
            map_command(export, context(ControlStateDto::ControlledByThisBrowser)),
            Err(MappingError::Application(AppError::CapabilityUnavailable {
                capability: Capability::Export
            }))
        ));

        let commit = envelope(CommandDto::Mutate {
            operation: cm_web_protocol::WorkspaceMutationDto::ImportCommit {
                preview_id: uuid(50),
                preview_revision: DecimalU64(5),
            },
        });
        assert!(matches!(
            map_command(commit, context(ControlStateDto::ControlledByThisBrowser)),
            Err(MappingError::Application(AppError::CapabilityUnavailable {
                capability: Capability::Import
            }))
        ));

        let alias = uuid(51);
        let mapped = map_import_commit_command(
            envelope(CommandDto::Mutate {
                operation: cm_web_protocol::WorkspaceMutationDto::ImportCommit {
                    preview_id: alias.clone(),
                    preview_revision: DecimalU64(5),
                },
            }),
            context(ControlStateDto::ControlledByThisBrowser),
            &alias,
            cm_core::application::PreviewId(77),
        )
        .unwrap();
        let AppCommand::Mutate { operation, .. } = mapped.command else {
            panic!("preview commit must map to an application mutation");
        };
        assert!(matches!(
            operation,
            WorkspaceMutation::ImportCommit {
                preview_id: cm_core::application::PreviewId(77),
                preview_revision: 5,
            }
        ));
        let mismatched_alias = map_import_commit_command(
            envelope(CommandDto::Mutate {
                operation: cm_web_protocol::WorkspaceMutationDto::ImportCommit {
                    preview_id: uuid(50),
                    preview_revision: DecimalU64(5),
                },
            }),
            context(ControlStateDto::ControlledByThisBrowser),
            &alias,
            cm_core::application::PreviewId(77),
        );
        assert!(matches!(
            mismatched_alias,
            Err(MappingError::Protocol(ProtocolError::InvalidRequest))
        ));

        let mut export = envelope(CommandDto::ExportSecretFree {});
        export.expected_revision = RequiredNullable(None);
        export.idempotency_id = RequiredNullable(None);
        let mapped = map_export_secret_free_command(
            export,
            context(ControlStateDto::ControlledByThisBrowser),
        )
        .unwrap();
        assert!(matches!(mapped.command, AppCommand::ExportSecretFree));
    }

    #[test]
    fn command_mapping_checks_epoch_and_socket_relative_lease_before_admission() {
        let stale_epoch = CommandEnvelope {
            gateway_epoch: uuid(99),
            ..envelope(CommandDto::Mutate {
                operation: cm_web_protocol::WorkspaceMutationDto::UpsertGroup {
                    value: group_dto(),
                },
            })
        };
        assert_eq!(
            map_command(
                stale_epoch,
                context(ControlStateDto::ControlledByThisBrowser)
            )
            .unwrap_err(),
            MappingError::Protocol(ProtocolError::StaleEpoch)
        );

        let denied = map_command(
            envelope(CommandDto::Mutate {
                operation: cm_web_protocol::WorkspaceMutationDto::UpsertGroup {
                    value: group_dto(),
                },
            }),
            context(ControlStateDto::ReadOnlyOtherBrowser),
        )
        .unwrap_err();
        assert_eq!(denied, MappingError::Protocol(ProtocolError::LeaseRevoked));
    }

    #[test]
    fn saved_open_session_maps_to_core_session_target() {
        let command = CommandEnvelope {
            expected_revision: RequiredNullable(None),
            idempotency_id: RequiredNullable(None),
            command: CommandDto::OpenSession {
                target: SessionTargetDto::Saved {
                    connection_id: DecimalI64(42),
                },
                size: cm_web_protocol::TerminalSizeDto { cols: 80, rows: 24 },
            },
            ..envelope(CommandDto::Bootstrap {})
        };

        let mapped = map_command(command, context(ControlStateDto::ControlledByThisBrowser))
            .expect("saved SSH sessions are supported");
        assert!(matches!(
            mapped.command,
            AppCommand::OpenSession {
                target: cm_core::application::SessionTarget::Saved(id),
                size: TerminalSize { rows: 24, cols: 80 },
            } if id == ConnectionId::new(42)
        ));
    }

    #[test]
    fn owner_scoped_session_input_and_challenge_alias_map_to_core_ids() {
        let mut command = envelope(CommandDto::SessionInput {
            input: cm_web_protocol::SessionInputDto::Key {
                event: cm_web_protocol::KeyEventDto {
                    key: cm_web_protocol::KeyDto::Enter {},
                    mods: cm_web_protocol::KeyModifiersDto {
                        ctrl: false,
                        alt: false,
                        shift: true,
                        sup: false,
                    },
                },
            },
        });
        command.expected_revision = RequiredNullable(None);
        command.idempotency_id = RequiredNullable(None);
        command.session_id = RequiredNullable(Some(uuid(88)));
        command.session_generation = RequiredNullable(Some(DecimalU64(7)));
        let mut ctx = context(ControlStateDto::ControlledByThisBrowser);
        ctx.resolved_session = Some(resolved_session());
        let mapped = map_command(command, ctx).expect("authorized session input maps");
        assert!(matches!(
            mapped.command,
            AppCommand::SessionInput {
                session_id: cm_core::application::SessionId(42),
                session_generation: 7,
                input: CoreSessionInput::Key(CoreKeyEvent {
                    key: CoreKey::Enter,
                    mods: CoreKeyModifiers { shift: true, .. },
                }),
            }
        ));

        let mut rdp_input = envelope(CommandDto::SessionInput {
            input: cm_web_protocol::SessionInputDto::Rdp {
                events: vec![
                    cm_web_protocol::RdpInputEventDto::KeyDown {
                        scancode: 0x1d,
                        extended: false,
                    },
                    cm_web_protocol::RdpInputEventDto::MouseDown {
                        button: cm_web_protocol::RdpMouseButtonDto::X2,
                        x: 640,
                        y: 480,
                    },
                    cm_web_protocol::RdpInputEventDto::Scroll {
                        delta: -120,
                        vertical: true,
                        x: 640,
                        y: 480,
                    },
                ],
            },
        });
        rdp_input.expected_revision = RequiredNullable(None);
        rdp_input.idempotency_id = RequiredNullable(None);
        rdp_input.session_id = RequiredNullable(Some(uuid(88)));
        rdp_input.session_generation = RequiredNullable(Some(DecimalU64(7)));
        let mut ctx = context(ControlStateDto::ControlledByThisBrowser);
        ctx.resolved_session = Some(resolved_session());
        let mapped = map_command(rdp_input, ctx).expect("RDP input events map to Core input");
        assert!(matches!(
            mapped.command,
            AppCommand::SessionInput {
                session_id: cm_core::application::SessionId(42),
                session_generation: 7,
                input: CoreSessionInput::Rdp(events),
            } if matches!(events.as_slice(), [
                CoreRdpInputEvent::KeyDown { scancode: 0x1d, extended: false },
                CoreRdpInputEvent::MouseDown { button: CoreRdpMouseButton::X2, x: 640, y: 480 },
                CoreRdpInputEvent::Scroll { delta: -120, vertical: true, x: 640, y: 480 },
            ])
        ));

        let mut challenge = envelope(CommandDto::RespondChallenge {
            challenge_id: uuid(89),
            response: cm_web_protocol::ChallengeResponseDto::AcceptSshHostKey {},
        });
        challenge.expected_revision = RequiredNullable(None);
        challenge.idempotency_id = RequiredNullable(None);
        challenge.session_id = RequiredNullable(Some(uuid(88)));
        challenge.session_generation = RequiredNullable(Some(DecimalU64(7)));
        let mut ctx = context(ControlStateDto::ControlledByThisBrowser);
        ctx.resolved_session = Some(resolved_session());
        ctx.challenge_id = Some(ChallengeId(123));
        let mapped = map_command(challenge, ctx).expect("challenge alias maps");
        assert!(matches!(
            mapped.command,
            AppCommand::RespondChallenge {
                session_id: cm_core::application::SessionId(42),
                session_generation: 7,
                challenge_id: ChallengeId(123),
                response: ChallengeResponse::AcceptSshHostKey,
            }
        ));

        let mut empty_keyboard_interactive = envelope(CommandDto::RespondChallenge {
            challenge_id: uuid(91),
            response: cm_web_protocol::ChallengeResponseDto::KeyboardInteractive {
                transfer_ids: Vec::new(),
            },
        });
        empty_keyboard_interactive.expected_revision = RequiredNullable(None);
        empty_keyboard_interactive.idempotency_id = RequiredNullable(None);
        empty_keyboard_interactive.session_id = RequiredNullable(Some(uuid(88)));
        empty_keyboard_interactive.session_generation = RequiredNullable(Some(DecimalU64(7)));
        let mut ctx = context(ControlStateDto::ControlledByThisBrowser);
        ctx.resolved_session = Some(resolved_session());
        ctx.challenge_id = Some(ChallengeId(125));
        let mapped = map_command(empty_keyboard_interactive, ctx)
            .expect("zero-prompt keyboard-interactive challenge maps directly");
        assert!(matches!(
            mapped.command,
            AppCommand::RespondChallenge {
                challenge_id: ChallengeId(125),
                response: ChallengeResponse::KeyboardInteractive(ref answers),
                ..
            } if answers.is_empty()
        ));

        let mut rdp_challenge = envelope(CommandDto::RespondChallenge {
            challenge_id: uuid(90),
            response: cm_web_protocol::ChallengeResponseDto::AcceptRdpCertificate {},
        });
        rdp_challenge.expected_revision = RequiredNullable(None);
        rdp_challenge.idempotency_id = RequiredNullable(None);
        rdp_challenge.session_id = RequiredNullable(Some(uuid(88)));
        rdp_challenge.session_generation = RequiredNullable(Some(DecimalU64(7)));
        let mut ctx = context(ControlStateDto::ControlledByThisBrowser);
        ctx.resolved_session = Some(resolved_session());
        ctx.challenge_id = Some(ChallengeId(124));
        let mapped = map_command(rdp_challenge, ctx).expect("RDP trust decision maps to Core");
        assert!(matches!(
            mapped.command,
            AppCommand::RespondChallenge {
                session_id: cm_core::application::SessionId(42),
                session_generation: 7,
                challenge_id: ChallengeId(124),
                response: ChallengeResponse::AcceptRdpCertificate,
            }
        ));
    }

    #[test]
    fn session_close_resize_and_viewport_commands_use_resolved_core_identity() {
        let commands = [
            CommandDto::CloseSession {},
            CommandDto::ResizeSession {
                cols: 100,
                rows: 36,
            },
            CommandDto::ResizeRdpSession {
                width: 1280,
                height: 720,
            },
            CommandDto::SetViewport { offset: 17 },
        ];
        for command in commands {
            let mut request = envelope(command.clone());
            request.expected_revision = RequiredNullable(None);
            request.idempotency_id = RequiredNullable(None);
            request.session_id = RequiredNullable(Some(uuid(88)));
            request.session_generation = RequiredNullable(Some(DecimalU64(7)));
            let mut ctx = context(ControlStateDto::ControlledByThisBrowser);
            ctx.resolved_session = Some(resolved_session());
            let mapped = map_command(request, ctx).unwrap();
            match command {
                CommandDto::CloseSession {} => assert!(matches!(
                    mapped.command,
                    AppCommand::CloseSession {
                        session_id: cm_core::application::SessionId(42),
                        session_generation: 7,
                    }
                )),
                CommandDto::ResizeSession { .. } => assert!(matches!(
                    mapped.command,
                    AppCommand::ResizeSession {
                        session_id: cm_core::application::SessionId(42),
                        session_generation: 7,
                        cols: 100,
                        rows: 36,
                    }
                )),
                CommandDto::ResizeRdpSession { .. } => assert!(matches!(
                    mapped.command,
                    AppCommand::ResizeRdpSession {
                        session_id: cm_core::application::SessionId(42),
                        session_generation: 7,
                        width: 1280,
                        height: 720,
                    }
                )),
                CommandDto::SetViewport { .. } => assert!(matches!(
                    mapped.command,
                    AppCommand::SetViewport {
                        session_id: cm_core::application::SessionId(42),
                        session_generation: 7,
                        offset: 17,
                    }
                )),
                _ => unreachable!("the test cases are all session commands"),
            }
        }
    }

    #[test]
    fn rdp_resize_mapping_rejects_invalid_pixels_and_read_only_authority() {
        let mut invalid = envelope(CommandDto::ResizeRdpSession {
            width: 1921,
            height: 720,
        });
        invalid.expected_revision = RequiredNullable(None);
        invalid.idempotency_id = RequiredNullable(None);
        invalid.session_id = RequiredNullable(Some(uuid(88)));
        invalid.session_generation = RequiredNullable(Some(DecimalU64(7)));
        let mut ctx = context(ControlStateDto::ControlledByThisBrowser);
        ctx.resolved_session = Some(resolved_session());
        assert_eq!(
            map_command(invalid, ctx).unwrap_err(),
            MappingError::Protocol(ProtocolError::ResourceLimit)
        );

        let mut valid = envelope(CommandDto::ResizeRdpSession {
            width: 1280,
            height: 720,
        });
        valid.expected_revision = RequiredNullable(None);
        valid.idempotency_id = RequiredNullable(None);
        valid.session_id = RequiredNullable(Some(uuid(88)));
        valid.session_generation = RequiredNullable(Some(DecimalU64(7)));
        let mut ctx = context(ControlStateDto::ReadOnlyOtherBrowser);
        ctx.resolved_session = Some(resolved_session());
        assert_eq!(
            map_command(valid, ctx).unwrap_err(),
            MappingError::Protocol(ProtocolError::LeaseRevoked)
        );
    }

    #[test]
    fn session_results_map_with_browser_session_alias_and_exact_ack_fields() {
        let session_alias = uuid(88);
        let opened = map_result(
            AppResult::SessionOpened(cm_core::application::SessionDto {
                id: cm_core::application::SessionId(42),
                generation: 7,
                kind: ConnectionKind::Ssh,
                status: ApplicationSessionStatus::Connecting,
                saved_connection_id: None,
                rdp_resize_ready: false,
            }),
            result_context(Some(session_alias.clone())),
        )
        .unwrap();
        assert!(matches!(
            opened,
            MappedResult::Inline(ResultDto::SessionOpened {
                value: cm_web_protocol::SessionDto {
                    id,
                    generation: DecimalU64(7),
                    kind: cm_web_protocol::SessionKindDto::Ssh,
                    status: cm_web_protocol::SessionStatusDto::Connecting {},
                    saved_connection_id: cm_web_protocol::RequiredNullable(None),
                    rdp_resize_ready: false,
                }
            }) if id == session_alias
        ));

        let ready_rdp = map_result(
            AppResult::SessionOpened(cm_core::application::SessionDto {
                id: cm_core::application::SessionId(43),
                generation: 8,
                kind: ConnectionKind::Rdp,
                status: ApplicationSessionStatus::Connected,
                saved_connection_id: None,
                rdp_resize_ready: true,
            }),
            result_context(Some(session_alias.clone())),
        )
        .unwrap();
        assert!(matches!(
            ready_rdp,
            MappedResult::Inline(ResultDto::SessionOpened {
                value: cm_web_protocol::SessionDto {
                    kind: cm_web_protocol::SessionKindDto::Rdp,
                    generation: DecimalU64(8),
                    rdp_resize_ready: true,
                    ..
                }
            })
        ));

        for (result, expected) in [
            (
                AppResult::SessionInputAccepted { sequence: 5 },
                ResultDto::SessionInputAccepted {
                    sequence: DecimalU64(5),
                },
            ),
            (
                AppResult::ClipboardAccepted { sequence: 6 },
                ResultDto::ClipboardAccepted {
                    sequence: DecimalU64(6),
                },
            ),
            (
                AppResult::SessionResized {
                    cols: 120,
                    rows: 44,
                },
                ResultDto::SessionResized {
                    cols: 120,
                    rows: 44,
                },
            ),
            (
                AppResult::RdpResizeAccepted {
                    width: 1280,
                    height: 720,
                },
                ResultDto::RdpResizeAccepted {
                    width: 1280,
                    height: 720,
                },
            ),
            (AppResult::ViewportSet, ResultDto::ViewportSet {}),
            (AppResult::SessionClosed, ResultDto::SessionClosed {}),
            (
                AppResult::ChallengeResponded,
                ResultDto::ChallengeResponded {},
            ),
        ] {
            assert!(matches!(
                map_result(result, result_context(None)).unwrap(),
                MappedResult::Inline(value) if value == expected
            ));
        }
    }

    #[test]
    fn no_secret_profile_creation_accepts_clear_and_replaces_nonlocal_settings() {
        let command = envelope(CommandDto::Mutate {
            operation: cm_web_protocol::WorkspaceMutationDto::UpsertConnection {
                value: ConnectionDto {
                    id: DecimalI64(0),
                    group_id: RequiredNullable(None),
                    name: "SSH profile".to_string(),
                    kind: ConnectionKindDto::Ssh,
                    settings: ConnectionSettingsDto::Ssh(SshSettingsDto {
                        host: "example.invalid".to_string(),
                        port: 22,
                        username: "operator".to_string(),
                        auth_method: SshAuthMethodDto::Agent {},
                        keepalive_secs: RequiredNullable(None),
                        startup_command: RequiredNullable(None),
                    }),
                    credential_source: RequiredNullable(None),
                    color: RequiredNullable(None),
                    sort: DecimalI64(0),
                    created_at: DecimalI64(0),
                    updated_at: DecimalI64(0),
                },
                secret_intent: InlineSecretIntentDto::Clear {},
            },
        });
        let mapped = map_command(command, context(ControlStateDto::ControlledByThisBrowser))
            .expect("source-less profile creation may clear absent inline secret");
        let AppCommand::Mutate { operation, .. } = mapped.command else {
            panic!("expected profile mutation");
        };
        let WorkspaceMutation::UpsertConnection {
            value,
            local_settings_intent,
            secret_intent,
        } = operation
        else {
            panic!("expected connection upsert");
        };
        assert_eq!(value.kind, ConnectionKind::Ssh);
        assert_eq!(local_settings_intent, LocalSettingsIntent::Replace);
        assert!(matches!(secret_intent, InlineSecretIntent::Clear));
    }

    #[test]
    fn saved_ssh_keyboard_interactive_mapping_preserves_prompt_source() {
        let command = envelope(CommandDto::Mutate {
            operation: cm_web_protocol::WorkspaceMutationDto::UpsertConnection {
                value: ConnectionDto {
                    id: DecimalI64(0),
                    group_id: RequiredNullable(None),
                    name: "Keyboard-interactive SSH".to_owned(),
                    kind: ConnectionKindDto::Ssh,
                    settings: ConnectionSettingsDto::Ssh(SshSettingsDto {
                        host: "example.invalid".to_owned(),
                        port: 22,
                        username: "settings-user".to_owned(),
                        auth_method: SshAuthMethodDto::KeyboardInteractive {},
                        keepalive_secs: RequiredNullable(None),
                        startup_command: RequiredNullable(None),
                    }),
                    credential_source: RequiredNullable(Some(CredentialSourceDto::Prompt)),
                    color: RequiredNullable(None),
                    sort: DecimalI64(0),
                    created_at: DecimalI64(0),
                    updated_at: DecimalI64(0),
                },
                secret_intent: InlineSecretIntentDto::Keep {},
            },
        });
        let mapped = map_command(command, context(ControlStateDto::ControlledByThisBrowser))
            .expect("keyboard-interactive profile maps without stored credentials");
        let AppCommand::Mutate { operation, .. } = mapped.command else {
            panic!("expected a connection mutation");
        };
        let WorkspaceMutation::UpsertConnection { value, .. } = operation else {
            panic!("expected an upserted SSH profile");
        };
        assert_eq!(
            value.credential_source,
            Some(cm_core::CredentialSource::Prompt)
        );
        assert!(matches!(
            value.settings,
            ConnectionSettings::Ssh(SshSettings {
                auth_method: SshAuthMethod::KeyboardInteractive,
                ..
            })
        ));
    }

    #[test]
    fn local_connection_mapping_has_no_wire_surface_for_native_settings() {
        let mut wire_envelope = envelope(CommandDto::Mutate {
            operation: cm_web_protocol::WorkspaceMutationDto::UpsertConnection {
                value: ConnectionDto {
                    id: DecimalI64(0),
                    group_id: RequiredNullable(None),
                    name: "local shell".to_string(),
                    kind: ConnectionKindDto::Local,
                    settings: ConnectionSettingsDto::Local(LocalSettingsDto {}),
                    credential_source: RequiredNullable(None),
                    color: RequiredNullable(None),
                    sort: DecimalI64(0),
                    created_at: DecimalI64(0),
                    updated_at: DecimalI64(0),
                },
                secret_intent: InlineSecretIntentDto::Keep {},
            },
        });
        // LocalSettingsDto is an empty deny-unknown-fields object; the parsed
        // envelope cannot smuggle program, args, cwd, or environment values.
        let mapped = map_command(
            wire_envelope.clone(),
            context(ControlStateDto::ControlledByThisBrowser),
        )
        .unwrap();
        let AppCommand::Mutate { operation, .. } = mapped.command else {
            panic!("expected mutation");
        };
        let WorkspaceMutation::UpsertConnection {
            value,
            local_settings_intent,
            ..
        } = operation
        else {
            panic!("expected connection upsert");
        };
        assert_eq!(local_settings_intent, LocalSettingsIntent::Preserve);
        assert_eq!(
            value.settings,
            ConnectionSettings::Local(LocalSettings::default())
        );

        if let CommandDto::Mutate {
            operation: cm_web_protocol::WorkspaceMutationDto::UpsertConnection { value, .. },
        } = &mut wire_envelope.command
        {
            assert!(
                serde_json::from_value::<ConnectionSettingsDto>(serde_json::json!({
                    "type": "local", "value": {"program": "/tmp/evil"}
                }))
                .is_err()
            );
            let _ = value;
        }
    }

    #[test]
    fn local_snapshot_projection_never_serializes_native_launch_settings() {
        let connection = Connection::new(
            ConnectionId::new(5),
            None,
            "private shell".to_string(),
            ConnectionKind::LocalTerminal,
            ConnectionSettings::Local(LocalSettings {
                program: Some("/private/native/shell".to_string()),
                args: vec!["--private-arg".to_string()],
                working_dir: Some("/private/native/cwd".to_string()),
                env: vec![("PRIVATE_KEY".to_string(), "private-value".to_string())],
            }),
            None,
            0,
            1,
            2,
        )
        .unwrap();
        let wire = map_connection_to_wire(connection).unwrap();
        let json = serde_json::to_string(&wire).unwrap();
        assert!(matches!(
            wire.settings,
            ConnectionSettingsDto::Local(LocalSettingsDto {})
        ));
        assert!(!json.contains("/private/native"));
        assert!(!json.contains("private-arg"));
        assert!(!json.contains("PRIVATE_KEY"));
        assert!(!json.contains("private-value"));
    }

    #[test]
    fn preferences_round_trip_all_typed_fields() {
        let wire = GatewayPreferencesDto {
            theme: ThemeModeDto::Dark,
            accent_color: AccentColorDto::Teal,
            density: DensityDto::Cosy,
            terminal_theme: TerminalThemeDto::Light,
            bundled_font: BundledFontDto::JetBrainsMonoNerdFontMono,
            font_size: 18,
            scrollback_limit: 80_000,
            always_show_scrollbar: true,
            plain_copy_paste_shortcuts: false,
            copy_on_select: true,
            confirm_close_active_tab: false,
        };
        assert_eq!(map_preferences_to_wire(map_preferences(wire.clone())), wire);
    }

    #[test]
    fn workspace_result_uses_actual_snapshot_and_supplied_transfer_id() {
        let transfer_id = uuid(45);
        let result = map_result(
            AppResult::Workspace(WorkspaceDto {
                revision: WorkspaceRevision(12),
                connections: Vec::new(),
                groups: vec![Group {
                    id: GroupId::new(4),
                    parent_id: None,
                    name: "actual".to_string(),
                    sort: 0,
                    default_credential: None,
                    color: None,
                }],
                credentials: Vec::new(),
                credential_folders: Vec::new(),
                recovery_required: Vec::new().into_boxed_slice(),
            }),
            ResultContext {
                build_id: serde_json::from_str(&format!("\"{}\"", "a".repeat(64))).unwrap(),
                gateway_epoch: uuid(1),
                lease_generation: 9,
                control_state: ControlStateDto::Available,
                transfer_id: Some(transfer_id.clone()),
                delivery: ResultDelivery::Reply,
                session_wire_id: None,
                session_aliases: Vec::new(),
                original_request_id: uuid(2),
            },
        )
        .unwrap();

        let MappedResult::WorkspaceTransfer {
            result:
                ResultDto::Workspace {
                    transfer_id: result_id,
                    revision,
                },
            transfer_id: payload_id,
            payload,
        } = result
        else {
            panic!("expected transfer result");
        };
        assert_eq!(result_id, transfer_id);
        assert_eq!(payload_id, transfer_id);
        assert_eq!(revision, DecimalU64(12));
        let snapshot: WorkspaceSnapshotPayload = serde_json::from_slice(&payload).unwrap();
        assert_eq!(snapshot.workspace.revision, DecimalU64(12));
        assert_eq!(snapshot.workspace.groups[0].name, "actual");
    }

    #[test]
    fn workspace_recovery_references_preserve_full_cap_and_reject_overflow() {
        let refs = (1..=MAX_WORKSPACE_RECOVERY_REFS)
            .map(|id| SecretRefId::Credential {
                id: CredentialId::new(id as i64),
                purpose: CredentialPurpose::Password,
            })
            .collect::<Vec<_>>()
            .into_boxed_slice();
        let payload = serialize_workspace(WorkspaceDto {
            revision: WorkspaceRevision(4),
            connections: Vec::new(),
            groups: Vec::new(),
            credentials: Vec::new(),
            credential_folders: Vec::new(),
            recovery_required: refs,
        })
        .unwrap();
        let snapshot: WorkspaceSnapshotPayload = serde_json::from_slice(&payload).unwrap();
        assert_eq!(
            snapshot.workspace.recovery_required.len(),
            MAX_WORKSPACE_RECOVERY_REFS
        );
        assert_eq!(
            snapshot.workspace.recovery_required[0].entity_id,
            DecimalI64(1)
        );
        assert_eq!(
            snapshot.workspace.recovery_required[MAX_WORKSPACE_RECOVERY_REFS - 1].entity_id,
            DecimalI64(MAX_WORKSPACE_RECOVERY_REFS as i64)
        );
        assert!(snapshot.workspace.recovery_required.iter().enumerate().all(
            |(index, reference)| {
                reference.owner == SecretOwnerDto::Credential
                    && reference.entity_id == DecimalI64(index as i64 + 1)
                    && reference.purpose == SecretPurposeDto::Password
            }
        ));

        let too_many = (1..=MAX_WORKSPACE_RECOVERY_REFS + 1)
            .map(|id| SecretRefId::Credential {
                id: CredentialId::new(id as i64),
                purpose: CredentialPurpose::Password,
            })
            .collect::<Vec<_>>()
            .into_boxed_slice();
        assert!(matches!(
            serialize_workspace(WorkspaceDto {
                revision: WorkspaceRevision(4),
                connections: Vec::new(),
                groups: Vec::new(),
                credentials: Vec::new(),
                credential_folders: Vec::new(),
                recovery_required: too_many,
            }),
            Err(MappingError::Application(AppError::ResourceLimit))
        ));
    }

    #[test]
    fn workspace_recovery_wire_mapping_preserves_supported_owner_and_purpose_pairs() {
        let references = [
            SecretRefId::Credential {
                id: CredentialId::new(1),
                purpose: CredentialPurpose::Password,
            },
            SecretRefId::Credential {
                id: CredentialId::new(2),
                purpose: CredentialPurpose::SshKey,
            },
            SecretRefId::Credential {
                id: CredentialId::new(3),
                purpose: CredentialPurpose::SshPassphrase,
            },
            SecretRefId::Connection {
                id: ConnectionId::new(4),
                purpose: CredentialPurpose::Password,
            },
        ];
        let payload = serialize_workspace(WorkspaceDto {
            revision: WorkspaceRevision(5),
            connections: Vec::new(),
            groups: Vec::new(),
            credentials: Vec::new(),
            credential_folders: Vec::new(),
            recovery_required: references.into(),
        })
        .unwrap();
        let snapshot: WorkspaceSnapshotPayload = serde_json::from_slice(&payload).unwrap();
        assert_eq!(
            snapshot.workspace.recovery_required,
            [
                CredentialRefDto {
                    owner: SecretOwnerDto::Credential,
                    entity_id: DecimalI64(1),
                    purpose: SecretPurposeDto::Password,
                },
                CredentialRefDto {
                    owner: SecretOwnerDto::Credential,
                    entity_id: DecimalI64(2),
                    purpose: SecretPurposeDto::SshKey,
                },
                CredentialRefDto {
                    owner: SecretOwnerDto::Credential,
                    entity_id: DecimalI64(3),
                    purpose: SecretPurposeDto::SshPassphrase,
                },
                CredentialRefDto {
                    owner: SecretOwnerDto::Connection,
                    entity_id: DecimalI64(4),
                    purpose: SecretPurposeDto::Password,
                },
            ]
        );
    }

    #[test]
    fn import_preview_result_uses_socket_alias_and_only_summary_fields() {
        let preview_id = uuid(75);
        let mut context = result_context(None);
        context.transfer_id = Some(preview_id.clone());
        let result = map_result(
            AppResult::ImportPreview(cm_core::application::ImportPreviewDto {
                preview_id: cm_core::application::PreviewId(9),
                revision: 10,
                format: cm_core::application::ImportFormat::ConManJson,
                profile_counts: cm_core::application::ImportCounts {
                    connections: 1,
                    groups: 2,
                    credentials: 3,
                    credential_folders: 4,
                },
                warnings: Vec::new(),
                contains_secrets: true,
            }),
            context,
        )
        .unwrap();
        let MappedResult::Inline(ResultDto::ImportPreview { value }) = result else {
            panic!("expected inline import preview summary");
        };
        assert_eq!(value.preview_id, preview_id);
        assert_eq!(value.revision, DecimalU64(10));
        assert!(value.contains_secrets);
        assert_eq!(value.profile_counts.connections, 1);
        assert!(value.warnings.is_empty());
    }

    #[test]
    fn secret_free_export_maps_to_typed_outbound_transfer() {
        let transfer_id = uuid(47);
        let mut context = result_context(None);
        context.transfer_id = Some(transfer_id.clone());
        let mapped = map_result(
            AppResult::Export(cm_core::application::ExportDto {
                filename: "workspace.json".to_owned(),
                content_type: "application/json".to_owned(),
                bytes: b"{\"version\":1}".to_vec(),
            }),
            context,
        )
        .unwrap();
        let MappedResult::ExportTransfer {
            result:
                ResultDto::Export {
                    filename,
                    content_type,
                    transfer_id: result_transfer_id,
                },
            transfer_id: payload_transfer_id,
            payload,
        } = mapped
        else {
            panic!("expected export transfer");
        };
        assert_eq!(filename, "workspace.json");
        assert_eq!(content_type, "application/json");
        assert_eq!(result_transfer_id, transfer_id);
        assert_eq!(payload_transfer_id, transfer_id);
        assert_eq!(payload.as_slice(), b"{\"version\":1}");
    }

    #[test]
    fn export_mapping_rejects_non_reply_delivery() {
        let mut context = result_context(None);
        context.transfer_id = Some(uuid(48));
        context.delivery = ResultDelivery::InitialAuthentication;
        assert!(matches!(
            map_result(
                AppResult::Export(cm_core::application::ExportDto {
                    filename: "workspace.json".to_owned(),
                    content_type: "application/json".to_owned(),
                    bytes: Vec::new(),
                }),
                context,
            ),
            Err(MappingError::Application(AppError::CapabilityUnavailable {
                capability: Capability::Export
            }))
        ));
    }

    #[test]
    fn initial_bootstrap_contains_actual_metadata_and_workspace_payload() {
        let transfer_id = uuid(46);
        let preferences = GatewayPreferences {
            theme: ThemeMode::Light,
            accent_color: AccentColor::Purple,
            density: Density::Compact,
            terminal_theme: TerminalTheme::Dark,
            bundled_font: BundledFont::JetBrainsMonoNerdFontMono,
            font_size: 15,
            scrollback_limit: 12_000,
            always_show_scrollbar: false,
            plain_copy_paste_shortcuts: true,
            copy_on_select: false,
            confirm_close_active_tab: true,
        };
        let mut bootstrap = cm_core::application::BootstrapDto {
            workspace_revision: WorkspaceRevision(3),
            control: ApplicationControl::ControlledByThisApplication,
            capabilities: vec![Capability::Ssh, Capability::ControlTransfer],
            workspace: WorkspaceDto {
                revision: WorkspaceRevision(3),
                connections: Vec::new(),
                groups: Vec::new(),
                credentials: Vec::new(),
                credential_folders: Vec::new(),
                recovery_required: Vec::new().into_boxed_slice(),
            },
            preferences: preferences.clone(),
            sessions: Vec::new(),
            limits: cm_core::application::EffectiveLimits {
                max_sessions: 0,
                max_rdp_sessions: 0,
                max_rdp_width: 0,
                max_rdp_height: 0,
                max_rdp_aggregate_pixels: 0,
                max_terminal_cols: 0,
                max_terminal_rows: 0,
                max_terminal_history_bytes: 0,
                max_import_bytes: 0,
                max_clipboard_bytes: 0,
                max_secret_bytes: 0,
            },
        };
        let result = map_result(
            AppResult::Bootstrap(bootstrap.clone()),
            ResultContext {
                build_id: serde_json::from_str(&format!("\"{}\"", "b".repeat(64))).unwrap(),
                gateway_epoch: uuid(1),
                lease_generation: 9,
                control_state: ControlStateDto::ControlledByThisBrowser,
                transfer_id: Some(transfer_id.clone()),
                delivery: ResultDelivery::InitialAuthentication,
                session_wire_id: None,
                session_aliases: Vec::new(),
                original_request_id: uuid(2),
            },
        )
        .unwrap();

        let MappedResult::AuthenticatedBootstrap {
            value,
            transfer_id: returned_transfer_id,
            payload,
        } = result
        else {
            panic!("expected authenticated bootstrap");
        };
        assert_eq!(returned_transfer_id, transfer_id);
        assert_eq!(value.bootstrap.workspace_transfer_id, transfer_id);
        assert_eq!(value.bootstrap.workspace_revision, DecimalU64(3));
        assert_eq!(
            value.bootstrap.control_state,
            ControlStateDto::ControlledByThisBrowser
        );
        assert_eq!(
            value.bootstrap.preferences,
            map_preferences_to_wire(preferences)
        );
        assert_eq!(
            value.bootstrap.capabilities,
            vec![CapabilityDto::Ssh, CapabilityDto::ControlTransfer]
        );
        assert!(serde_json::from_slice::<WorkspaceSnapshotPayload>(&payload).is_ok());

        bootstrap.control = ApplicationControl::Available;
        assert!(matches!(
            map_result(
                AppResult::Bootstrap(bootstrap),
                ResultContext {
                    build_id: serde_json::from_str(&format!("\"{}\"", "b".repeat(64))).unwrap(),
                    gateway_epoch: uuid(1),
                    lease_generation: 9,
                    control_state: ControlStateDto::ControlledByThisBrowser,
                    transfer_id: Some(uuid(46)),
                    delivery: ResultDelivery::InitialAuthentication,
                    session_wire_id: None,
                    session_aliases: Vec::new(),
                    original_request_id: uuid(2),
                },
            ),
            Err(MappingError::InternalContract)
        ));
    }

    #[test]
    fn inline_result_projection_is_typed_and_uses_decimal_revision() {
        let result = map_result(
            AppResult::MutationCommitted {
                revision: WorkspaceRevision(8),
                result: MutationResult::GroupId(GroupId::new(14)),
            },
            ResultContext {
                build_id: serde_json::from_str(&format!("\"{}\"", "c".repeat(64))).unwrap(),
                gateway_epoch: uuid(1),
                lease_generation: 9,
                control_state: ControlStateDto::Available,
                transfer_id: None,
                delivery: ResultDelivery::Reply,
                session_wire_id: None,
                session_aliases: Vec::new(),
                original_request_id: uuid(2),
            },
        )
        .unwrap();
        let MappedResult::Inline(ResultDto::MutationCommitted { revision, result }) = result else {
            panic!("expected inline mutation result");
        };
        assert_eq!(revision, DecimalU64(8));
        assert_eq!(result, MutationResultDto::GroupId { id: DecimalI64(14) });
    }

    #[test]
    fn missing_idempotency_lookup_projects_only_authoritative_revision() {
        let mapped = map_result(
            AppResult::Workspace(WorkspaceDto {
                revision: WorkspaceRevision(42),
                connections: vec![Connection {
                    id: ConnectionId::new(9),
                    group_id: None,
                    name: "discarded".to_owned(),
                    kind: ConnectionKind::LocalTerminal,
                    settings: ConnectionSettings::Local(LocalSettings::default()),
                    credential_source: None,
                    color: None,
                    sort: 0,
                    created_at: 1,
                    updated_at: 1,
                }],
                groups: Vec::new(),
                credentials: Vec::new(),
                credential_folders: Vec::new(),
                recovery_required: Vec::new().into_boxed_slice(),
            }),
            ResultContext {
                build_id: serde_json::from_str(&format!("\"{}\"", "d".repeat(64))).unwrap(),
                gateway_epoch: uuid(1),
                lease_generation: 2,
                control_state: ControlStateDto::Available,
                transfer_id: None,
                delivery: ResultDelivery::UnknownOutcomeLookup,
                session_wire_id: None,
                session_aliases: Vec::new(),
                original_request_id: uuid(3),
            },
        )
        .unwrap();
        assert!(matches!(
            mapped,
            MappedResult::Inline(ResultDto::MutationOutcome {
                value: MutationOutcomeDto::Unknown {
                    current_revision: DecimalU64(42),
                    reason: cm_web_protocol::UnknownOutcomeReasonDto::NotRetained,
                }
            })
        ));
    }

    #[test]
    fn error_mapping_uses_protocol_retry_and_fixed_safe_details() {
        let error = map_error(
            AppError::Validation {
                field: AppField::Settings,
            },
            uuid(777),
        );
        assert_eq!(error.code, WireErrorCode::ValidationFailed);
        assert_eq!(error.retry, error.code.retry_hint());
        assert_eq!(
            error.details.0,
            Some(ErrorDetailsDto::Validation {
                field: AppFieldDto::Settings
            })
        );
        error.validate().unwrap();
    }

    #[test]
    fn input_validation_error_preserves_the_wire_field() {
        let error = map_error(
            AppError::Validation {
                field: AppField::Input,
            },
            uuid(778),
        );
        assert_eq!(
            error.details.0,
            Some(ErrorDetailsDto::Validation {
                field: AppFieldDto::Input
            })
        );
        error.validate().unwrap();
    }

    #[test]
    fn expired_import_preview_uses_the_frozen_wire_error() {
        let error = map_error(AppError::PreviewExpired, uuid(779));
        assert_eq!(error.code, WireErrorCode::PreviewExpired);
        assert_eq!(error.retry, error.code.retry_hint());
        assert_eq!(error.details.0, None);
        error.validate().unwrap();
    }

    #[test]
    fn connection_and_group_color_round_trip_through_gateway_wire_mapping() {
        for label in ColorLabel::ALL {
            let wire_label = color_label_to_wire(label);
            assert_eq!(color_label_from_wire(wire_label), label);

            // Command path: UpsertGroup
            let mut group = group_dto();
            group.color = RequiredNullable(Some(wire_label));
            let mapped_group_cmd = map_command(
                envelope(CommandDto::Mutate {
                    operation: cm_web_protocol::WorkspaceMutationDto::UpsertGroup { value: group },
                }),
                context(ControlStateDto::ControlledByThisBrowser),
            )
            .expect("colored group command maps");
            let AppCommand::Mutate {
                operation: WorkspaceMutation::UpsertGroup { value: core_group },
                ..
            } = mapped_group_cmd.command
            else {
                panic!("expected UpsertGroup");
            };
            assert_eq!(core_group.color, Some(label));

            // Command path: UpsertConnection
            let conn_dto = ConnectionDto {
                id: DecimalI64(0),
                group_id: RequiredNullable(None),
                name: "colored".to_owned(),
                kind: ConnectionKindDto::Local,
                settings: ConnectionSettingsDto::Local(LocalSettingsDto {}),
                credential_source: RequiredNullable(None),
                color: RequiredNullable(Some(wire_label)),
                sort: DecimalI64(0),
                created_at: DecimalI64(0),
                updated_at: DecimalI64(0),
            };
            let mapped_conn_cmd = map_command(
                envelope(CommandDto::Mutate {
                    operation: cm_web_protocol::WorkspaceMutationDto::UpsertConnection {
                        value: conn_dto,
                        secret_intent: InlineSecretIntentDto::Keep {},
                    },
                }),
                context(ControlStateDto::ControlledByThisBrowser),
            )
            .expect("colored connection command maps");
            let AppCommand::Mutate {
                operation:
                    WorkspaceMutation::UpsertConnection {
                        value: core_conn, ..
                    },
                ..
            } = mapped_conn_cmd.command
            else {
                panic!("expected UpsertConnection");
            };
            assert_eq!(core_conn.color, Some(label));

            // Result path: Workspace snapshot payload preserves both explicit & None colors
            let plain_group = Group {
                id: GroupId::new(2),
                parent_id: None,
                name: "plain".to_owned(),
                sort: 1,
                default_credential: None,
                color: None,
            };
            let plain_conn = Connection::new(
                ConnectionId::new(2),
                None,
                "plain-conn".to_owned(),
                ConnectionKind::LocalTerminal,
                ConnectionSettings::Local(LocalSettings::default()),
                None,
                1,
                0,
                0,
            )
            .unwrap();
            let mapped_result = map_result(
                AppResult::Workspace(WorkspaceDto {
                    revision: WorkspaceRevision(5),
                    connections: vec![core_conn, plain_conn],
                    groups: vec![core_group, plain_group],
                    credentials: Vec::new(),
                    credential_folders: Vec::new(),
                    recovery_required: Vec::new().into_boxed_slice(),
                }),
                ResultContext {
                    transfer_id: Some(uuid(99)),
                    ..result_context(None)
                },
            )
            .expect("workspace snapshot maps");
            let MappedResult::WorkspaceTransfer { payload, .. } = mapped_result else {
                panic!("expected workspace transfer");
            };
            let decoded: WorkspaceSnapshotPayload = serde_json::from_slice(&payload).unwrap();
            assert_eq!(
                decoded.workspace.groups[0].color,
                RequiredNullable(Some(wire_label))
            );
            assert_eq!(decoded.workspace.groups[1].color, RequiredNullable(None));
            assert_eq!(
                decoded.workspace.connections[0].color,
                RequiredNullable(Some(wire_label))
            );
            assert_eq!(
                decoded.workspace.connections[1].color,
                RequiredNullable(None)
            );
        }
    }

    #[test]
    fn ssh_options_round_trip_normalize_and_validate_in_gateway_wire_mapping() {
        assert_eq!(
            SshSettingsDto::KEEPALIVE_MIN_SECS,
            SshSettings::KEEPALIVE_MIN_SECS
        );
        assert_eq!(
            SshSettingsDto::KEEPALIVE_MAX_SECS,
            SshSettings::KEEPALIVE_MAX_SECS
        );
        assert_eq!(
            SshSettingsDto::STARTUP_COMMAND_MAX_BYTES,
            SshSettings::STARTUP_COMMAND_MAX_BYTES
        );

        let make_cmd = |keepalive_secs: Option<u16>, startup_command: Option<String>| {
            envelope(CommandDto::Mutate {
                operation: cm_web_protocol::WorkspaceMutationDto::UpsertConnection {
                    value: ConnectionDto {
                        id: DecimalI64(0),
                        group_id: RequiredNullable(None),
                        name: "ssh-opts".to_owned(),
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
                    },
                    secret_intent: InlineSecretIntentDto::Keep {},
                },
            })
        };

        // 1. Valid boundaries + empty -> None normalization on inbound command mapping.
        let max_cmd = "k".repeat(SshSettings::STARTUP_COMMAND_MAX_BYTES);
        for (ka, cmd, expected_cmd) in [
            (None, None, None),
            (Some(10), Some(String::new()), None),
            (Some(3600), Some(max_cmd.clone()), Some(max_cmd.clone())),
        ] {
            let mapped = map_command(
                make_cmd(ka, cmd),
                context(ControlStateDto::ControlledByThisBrowser),
            )
            .expect("valid ssh options map cleanly");
            let AppCommand::Mutate {
                operation: WorkspaceMutation::UpsertConnection { value, .. },
                ..
            } = mapped.command
            else {
                panic!("expected UpsertConnection");
            };
            let ConnectionSettings::Ssh(ssh) = &value.settings else {
                panic!("expected ssh settings");
            };
            assert_eq!(ssh.keepalive_secs, ka);
            assert_eq!(ssh.startup_command, expected_cmd);

            // Round-trip outbound via Workspace snapshot transfer.
            let mapped_result = map_result(
                AppResult::Workspace(WorkspaceDto {
                    revision: WorkspaceRevision(5),
                    connections: vec![value],
                    groups: Vec::new(),
                    credentials: Vec::new(),
                    credential_folders: Vec::new(),
                    recovery_required: Vec::new().into_boxed_slice(),
                }),
                ResultContext {
                    transfer_id: Some(uuid(77)),
                    ..result_context(None)
                },
            )
            .expect("workspace transfer maps cleanly");
            let MappedResult::WorkspaceTransfer { payload, .. } = mapped_result else {
                panic!("expected WorkspaceTransfer");
            };
            let decoded: WorkspaceSnapshotPayload = serde_json::from_slice(&payload).unwrap();
            let ConnectionSettingsDto::Ssh(wire_ssh) = &decoded.workspace.connections[0].settings
            else {
                panic!("expected wire ssh settings");
            };
            assert_eq!(wire_ssh.keepalive_secs, RequiredNullable(ka));
            assert_eq!(wire_ssh.startup_command, RequiredNullable(expected_cmd));
        }

        // 2. Inbound invalid keepalive and startup_command rejected.
        for bad_ka in [0_u16, 9, 3601] {
            assert!(
                map_command(
                    make_cmd(Some(bad_ka), None),
                    context(ControlStateDto::ControlledByThisBrowser),
                )
                .is_err(),
                "expected error for keepalive {bad_ka}"
            );
        }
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
            assert!(
                map_command(
                    make_cmd(Some(30), Some(bad_cmd.to_owned())),
                    context(ControlStateDto::ControlledByThisBrowser),
                )
                .is_err(),
                "expected error for startup_command {bad_cmd:?}"
            );
        }

        // 3. Outbound invalid domain SSH settings also rejected (and empty normalized).
        let mut bad_conn = Connection::new(
            ConnectionId::new(1),
            None,
            "bad-outbound".to_owned(),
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
        if let ConnectionSettings::Ssh(ssh) = &mut bad_conn.settings {
            ssh.keepalive_secs = Some(9);
        }
        assert!(
            map_result(
                AppResult::Workspace(WorkspaceDto {
                    revision: WorkspaceRevision(6),
                    connections: vec![bad_conn],
                    groups: Vec::new(),
                    credentials: Vec::new(),
                    credential_folders: Vec::new(),
                    recovery_required: Vec::new().into_boxed_slice(),
                }),
                ResultContext {
                    transfer_id: Some(uuid(78)),
                    ..result_context(None)
                },
            )
            .is_err()
        );
    }
}
