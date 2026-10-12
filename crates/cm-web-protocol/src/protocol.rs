use serde::de::DeserializeOwned;

use crate::{
    AuthenticatedDto, CanonicalUuid, CommandDto, CommandEnvelope, DecimalU64, LoginRequestDto,
    NotificationEnvelope, ReplyEnvelope, WsAuthenticateDto,
    auth::{AssetManifestDto, WsTicketRequestDto},
    command::{ConnectionDto, CredentialDto, SearchOutcomeDto},
    result::{
        BootstrapResultDto, ChallengeKindDto, MutationOutcomeDto, NotificationDto, ResultDto,
        WorkspaceDto,
    },
};

pub const SCHEMA_VERSION: u32 = 2;
pub const MAX_CONTROL_JSON_BYTES: usize = 1024 * 1024;
pub const MAX_JSON_NESTING: usize = 32;
pub const MAX_STRING_BYTES: usize = 64 * 1024;
pub const MAX_ARRAY_ITEMS: usize = 4096;
pub const MAX_IN_FLIGHT_REQUESTS_PER_CONNECTION: usize = 64;
pub const MAX_IMPORT_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_SECRET_BYTES: usize = 64 * 1024;
pub const MAX_CLIPBOARD_TEXT_BYTES: usize = 1024 * 1024;
pub const MAX_SEARCH_QUERY_BYTES: usize = 4096;
pub const MAX_SEARCH_MATCHES: usize = 200;
pub const MAX_KEYBOARD_PROMPTS: usize = 32;
pub const MAX_CHALLENGE_TTL_MS: u32 = 120_000;
pub const MAX_RDP_INPUT_EVENTS: usize = 512;
pub const MAX_PARTIAL_SECRET_REFS: usize = 32;
pub const MAX_WORKSPACE_RECOVERY_REFS: usize = 8_192;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtocolError {
    InvalidUtf8,
    MalformedJson,
    MessageTooLarge,
    NestingTooDeep,
    InvalidRequest,
    UnsupportedSchema,
    BuildMismatch,
    StaleEpoch,
    LeaseRevoked,
    ResourceLimit,
    AuthFailed,
}

pub fn parse_strict<T: DeserializeOwned>(input: &[u8]) -> Result<T, ProtocolError> {
    if input.len() > MAX_CONTROL_JSON_BYTES {
        return Err(ProtocolError::MessageTooLarge);
    }
    std::str::from_utf8(input).map_err(|_| ProtocolError::InvalidUtf8)?;
    if nesting_exceeds_limit(input, MAX_JSON_NESTING) {
        return Err(ProtocolError::NestingTooDeep);
    }
    serde_json::from_slice(input).map_err(|_| ProtocolError::MalformedJson)
}

pub fn parse_command(input: &[u8]) -> Result<CommandEnvelope, ProtocolError> {
    let command: CommandEnvelope = parse_strict(input)?;
    command.validate()?;
    Ok(command)
}

pub fn parse_login(
    input: &[u8],
    expected_build: &crate::BuildId,
) -> Result<LoginRequestDto, ProtocolError> {
    if input.len() > 1024 {
        return Err(ProtocolError::MessageTooLarge);
    }
    let request: LoginRequestDto = parse_strict(input)?;
    validate_schema(request.schema)?;
    validate_build_id(&request.build_id, expected_build)?;
    Ok(request)
}

pub fn parse_ws_ticket_request(
    input: &[u8],
    expected_build: &crate::BuildId,
) -> Result<WsTicketRequestDto, ProtocolError> {
    let request: WsTicketRequestDto = parse_strict(input)?;
    validate_schema(request.schema)?;
    validate_build_id(&request.build_id, expected_build)?;
    Ok(request)
}

pub fn parse_ws_authenticate(
    input: &[u8],
    expected_build: &crate::BuildId,
) -> Result<WsAuthenticateDto, ProtocolError> {
    let request: WsAuthenticateDto = parse_strict(input)?;
    validate_schema(request.schema)?;
    validate_build_id(&request.build_id, expected_build)?;
    Ok(request)
}

pub fn parse_command_and_authorize(
    input: &[u8],
    expected_epoch: &CanonicalUuid,
    current_lease_generation: u64,
    has_owner_lease: bool,
) -> Result<CommandEnvelope, ProtocolError> {
    let command = parse_command(input)?;
    validate_command_authority(
        &command,
        expected_epoch,
        current_lease_generation,
        has_owner_lease,
    )?;
    Ok(command)
}

pub fn parse_reply(input: &[u8]) -> Result<ReplyEnvelope, ProtocolError> {
    let reply: ReplyEnvelope = parse_strict(input)?;
    reply.validate()?;
    if let Some(error) = &reply.error.0 {
        error.validate()?;
    }
    if let Some(result) = &reply.result.0 {
        validate_result(result)?;
    }
    Ok(reply)
}

pub fn parse_notification(input: &[u8]) -> Result<NotificationEnvelope, ProtocolError> {
    let envelope: NotificationEnvelope = parse_strict(input)?;
    validate_notification(&envelope.notification)?;
    Ok(envelope)
}

pub fn parse_authenticated(input: &[u8]) -> Result<AuthenticatedDto, ProtocolError> {
    let response: AuthenticatedDto = parse_strict(input)?;
    validate_bootstrap(&response.bootstrap)?;
    Ok(response)
}

pub fn parse_asset_manifest(input: &[u8]) -> Result<AssetManifestDto, ProtocolError> {
    let manifest: AssetManifestDto = parse_strict(input)?;
    validate_schema(manifest.schema)?;
    check_array(&manifest.asset_hashes, MAX_ARRAY_ITEMS)?;
    Ok(manifest)
}

pub fn serialize_control<T: serde::Serialize>(value: &T) -> Result<Vec<u8>, ProtocolError> {
    let bytes = serde_json::to_vec(value).map_err(|_| ProtocolError::InvalidRequest)?;
    if bytes.len() > MAX_CONTROL_JSON_BYTES {
        return Err(ProtocolError::MessageTooLarge);
    }
    Ok(bytes)
}

pub fn validate_result(value: &ResultDto) -> Result<(), ProtocolError> {
    match value {
        ResultDto::Bootstrap { value } => validate_bootstrap(value),
        ResultDto::ImportPreview { value } => {
            check_array(&value.warnings, 256)?;
            Ok(())
        }
        ResultDto::Export {
            filename,
            content_type,
            ..
        } => {
            check_string(filename, 255)?;
            check_string(content_type, 256)
        }
        ResultDto::SessionOpened { value } | ResultDto::SessionAttached { value } => {
            validate_session(value)
        }
        ResultDto::RdpResizeAccepted { width, height } => {
            crate::command::validate_rdp_dimensions(*width, *height)
        }
        ResultDto::TerminalSearch {
            owner_content_revision,
            outcome,
            ..
        } => validate_search(*owner_content_revision, outcome),
        ResultDto::MutationCommitted { result, .. } => match result {
            crate::result::MutationResultDto::Preferences { .. }
            | crate::result::MutationResultDto::ConnectionId { .. }
            | crate::result::MutationResultDto::GroupId { .. }
            | crate::result::MutationResultDto::CredentialId { .. }
            | crate::result::MutationResultDto::CredentialFolderId { .. }
            | crate::result::MutationResultDto::Deleted {} => Ok(()),
            crate::result::MutationResultDto::ImportCommitted { .. } => Ok(()),
        },
        ResultDto::MutationOutcome {
            value: MutationOutcomeDto::Failed { error, .. },
        } => error.validate(),
        _ => Ok(()),
    }
}

pub fn validate_notification(value: &NotificationDto) -> Result<(), ProtocolError> {
    match value {
        NotificationDto::TerminalSurface {
            surface_sequence, ..
        } if surface_sequence.0 == 0 => Err(ProtocolError::InvalidRequest),
        NotificationDto::RdpFrame {
            frame_epoch,
            frame_sequence,
            base_sequence,
            ..
        } => {
            if frame_epoch.0 == 0
                || frame_sequence.0 == 0
                || base_sequence
                    .0
                    .is_some_and(|base| base.0 == 0 || base.0 >= frame_sequence.0)
            {
                Err(ProtocolError::InvalidRequest)
            } else {
                Ok(())
            }
        }
        NotificationDto::RdpResizeReady {
            session_generation, ..
        } if session_generation.0 == 0 => Err(ProtocolError::InvalidRequest),
        NotificationDto::RemoteClipboardOfferedText {
            session_generation,
            revision,
            ..
        } if session_generation.0 == 0 || revision.0 == 0 => Err(ProtocolError::InvalidRequest),
        NotificationDto::SecretUploadReady { kind, .. }
            if !matches!(
                kind,
                crate::TransferKindDto::SecretPassword
                    | crate::TransferKindDto::SecretSshKey
                    | crate::TransferKindDto::SecretSshPassphrase
            ) =>
        {
            Err(ProtocolError::InvalidRequest)
        }
        NotificationDto::ClipboardUploadReady {
            session_generation, ..
        } if session_generation.0 == 0 => Err(ProtocolError::InvalidRequest),
        NotificationDto::ImportUploadReady { .. } => Ok(()),
        NotificationDto::ChallengeIssued { challenge } => {
            if challenge.remaining_ms == 0 || challenge.remaining_ms > MAX_CHALLENGE_TTL_MS {
                return Err(ProtocolError::InvalidRequest);
            }
            match &challenge.kind {
                ChallengeKindDto::SshHost {
                    host, fingerprint, ..
                }
                | ChallengeKindDto::RdpCertificate {
                    host, fingerprint, ..
                } => {
                    check_string(host, 253)?;
                    check_string(fingerprint, 4096)
                }
                ChallengeKindDto::KeyboardInteractive { prompts } => {
                    check_array(prompts, MAX_KEYBOARD_PROMPTS)?;
                    for prompt in prompts {
                        check_string(prompt, 256)?;
                    }
                    Ok(())
                }
                ChallengeKindDto::Password {} | ChallengeKindDto::PrivateKey {} => Ok(()),
            }
        }
        _ => Ok(()),
    }
}

fn validate_bootstrap(value: &BootstrapResultDto) -> Result<(), ProtocolError> {
    validate_schema(value.schema)?;
    check_array(&value.capabilities, 64)?;
    check_array(&value.sessions, value.limits.max_sessions as usize)?;
    for session in &value.sessions {
        validate_session(session)?;
    }
    Ok(())
}

fn validate_session(value: &crate::result::SessionDto) -> Result<(), ProtocolError> {
    if (value.rdp_resize_ready && value.kind != crate::result::SessionKindDto::Rdp)
        || value
            .saved_connection_id
            .0
            .is_some_and(|connection_id| connection_id.0 <= 0)
    {
        Err(ProtocolError::InvalidRequest)
    } else {
        Ok(())
    }
}

fn validate_search(
    owner_content_revision: DecimalU64,
    outcome: &SearchOutcomeDto,
) -> Result<(), ProtocolError> {
    if owner_content_revision.0 == 0 {
        return Err(ProtocolError::InvalidRequest);
    }
    match outcome {
        SearchOutcomeDto::Page {
            matches,
            next_cursor,
            truncated,
        } => {
            check_array(matches, MAX_SEARCH_MATCHES)?;
            if matches.iter().any(|value| value.start_col > value.end_col)
                || next_cursor
                    .0
                    .as_ref()
                    .is_some_and(|cursor| cursor.owner_content_revision != owner_content_revision)
                || (*truncated && next_cursor.0.is_some())
            {
                return Err(ProtocolError::InvalidRequest);
            }
            Ok(())
        }
        SearchOutcomeDto::StaleSurface {
            current_owner_content_revision,
        } => {
            if current_owner_content_revision.0 <= owner_content_revision.0 {
                Err(ProtocolError::InvalidRequest)
            } else {
                Ok(())
            }
        }
        SearchOutcomeDto::SearchExpired {}
        | SearchOutcomeDto::InvalidStream {}
        | SearchOutcomeDto::ResourceLimit {} => Ok(()),
    }
}

pub fn validate_workspace(value: &WorkspaceDto) -> Result<(), ProtocolError> {
    check_array(&value.connections, MAX_ARRAY_ITEMS)?;
    check_array(&value.groups, MAX_ARRAY_ITEMS)?;
    check_array(&value.credentials, MAX_ARRAY_ITEMS)?;
    check_array(&value.credential_folders, MAX_ARRAY_ITEMS)?;
    check_array(&value.recovery_required, MAX_WORKSPACE_RECOVERY_REFS)?;
    if value
        .recovery_required
        .iter()
        .any(|reference| reference.entity_id.0 <= 0)
    {
        return Err(ProtocolError::InvalidRequest);
    }
    for connection in &value.connections {
        validate_connection(connection)?;
    }
    for group in &value.groups {
        check_string(&group.name, 256)?;
    }
    for credential in &value.credentials {
        validate_credential(credential)?;
    }
    for folder in &value.credential_folders {
        check_string(&folder.name, 256)?;
    }
    Ok(())
}

fn validate_credential(value: &CredentialDto) -> Result<(), ProtocolError> {
    check_string(&value.name, 256)?;
    if let Some(username) = &value.username.0 {
        check_string(username, 256)?;
    }
    Ok(())
}

fn validate_connection(value: &ConnectionDto) -> Result<(), ProtocolError> {
    crate::command::validate_connection(value)
}

fn check_string(value: &str, max: usize) -> Result<(), ProtocolError> {
    if value.len() > max {
        Err(ProtocolError::ResourceLimit)
    } else {
        Ok(())
    }
}

fn check_array<T>(values: &[T], max: usize) -> Result<(), ProtocolError> {
    if values.len() > max {
        Err(ProtocolError::ResourceLimit)
    } else {
        Ok(())
    }
}

pub fn validate_schema(schema: u32) -> Result<(), ProtocolError> {
    if schema == SCHEMA_VERSION {
        Ok(())
    } else {
        Err(ProtocolError::UnsupportedSchema)
    }
}

pub fn validate_build_id(
    actual: &crate::BuildId,
    expected: &crate::BuildId,
) -> Result<(), ProtocolError> {
    if actual == expected {
        Ok(())
    } else {
        Err(ProtocolError::BuildMismatch)
    }
}

pub fn validate_command_authority(
    command: &CommandEnvelope,
    expected_epoch: &CanonicalUuid,
    current_lease_generation: u64,
    has_owner_lease: bool,
) -> Result<(), ProtocolError> {
    if &command.gateway_epoch != expected_epoch {
        return Err(ProtocolError::StaleEpoch);
    }
    if command_requires_owner(&command.command)
        && (!has_owner_lease || command.lease_generation.0 != current_lease_generation)
    {
        return Err(ProtocolError::LeaseRevoked);
    }
    Ok(())
}

pub fn command_requires_owner(command: &CommandDto) -> bool {
    !matches!(
        command,
        CommandDto::Bootstrap {}
            | CommandDto::ListWorkspace {}
            | CommandDto::QueryOutcome { .. }
            | CommandDto::RequestControl {}
    )
}

fn nesting_exceeds_limit(input: &[u8], maximum: usize) -> bool {
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for &byte in input {
        if in_string {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
            }
            continue;
        }
        match byte {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth += 1;
                if depth > maximum {
                    return true;
                }
            }
            b'}' | b']' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use crate::{DecimalI64, DecimalU64, NotificationDto, NotificationEnvelope};

    use super::{
        ProtocolError, parse_command, parse_notification, validate_notification, validate_result,
        validate_session,
    };

    fn notification(sequence: u64) -> NotificationDto {
        NotificationDto::TerminalSurface {
            session_id: serde_json::from_str("\"00000000-0000-4000-8000-000000000001\"").unwrap(),
            session_generation: DecimalU64(7),
            surface_sequence: DecimalU64(sequence),
            transfer_id: serde_json::from_str("\"00000000-0000-4000-8000-000000000002\"").unwrap(),
        }
    }

    #[test]
    fn import_upload_ready_round_trips_and_correlates_to_preview_command() {
        let request_id = "00000000-0000-4000-8000-000000000011";
        let transfer_id = "00000000-0000-4000-8000-000000000012";
        let epoch = "00000000-0000-4000-8000-000000000013";
        let command_json = format!(
            r#"{{"request_id":"{request_id}","gateway_epoch":"{epoch}","lease_generation":"4","session_id":null,"session_generation":null,"expected_revision":null,"idempotency_id":null,"command":{{"type":"import_preview","format":"con_man_json","filename":"backup.json","transfer_id":"{transfer_id}"}}}}"#
        );
        let notification_json = format!(
            r#"{{"gateway_epoch":"{epoch}","lease_generation":"4","notification":{{"type":"import_upload_ready","request_id":"{request_id}","transfer_id":"{transfer_id}"}}}}"#
        );
        let command = parse_command(command_json.as_bytes()).unwrap();
        let notification = parse_notification(notification_json.as_bytes()).unwrap();
        let serialized = serde_json::to_vec(&notification).unwrap();
        assert_eq!(parse_notification(&serialized).unwrap(), notification);
        assert_eq!(
            notification.notification,
            NotificationDto::ImportUploadReady {
                request_id: command.request_id.clone(),
                transfer_id: match &command.command {
                    crate::CommandDto::ImportPreview { transfer_id, .. } => transfer_id.clone(),
                    _ => panic!("expected import preview command"),
                },
            }
        );
        assert_eq!(notification.gateway_epoch, command.gateway_epoch);
        assert_eq!(notification.lease_generation, command.lease_generation);
        assert!(parse_notification(
            format!(
                r#"{{"gateway_epoch":"{epoch}","lease_generation":"4","notification":{{"type":"import_upload_ready","request_id":"{request_id}","transfer_id":"{transfer_id}","kind":"import"}}}}"#
            )
            .as_bytes()
        )
        .is_err());
        let mismatched_transfer =
            notification_json.replace(transfer_id, "00000000-0000-4000-8000-000000000099");
        let mismatched_transfer = parse_notification(mismatched_transfer.as_bytes()).unwrap();
        assert_ne!(
            mismatched_transfer.notification,
            NotificationDto::ImportUploadReady {
                request_id: command.request_id,
                transfer_id: match command.command {
                    crate::CommandDto::ImportPreview { transfer_id, .. } => transfer_id,
                    _ => panic!("expected import preview command"),
                },
            }
        );
    }

    #[test]
    fn terminal_surface_sequence_must_be_nonzero() {
        assert_eq!(
            validate_notification(&notification(0)),
            Err(ProtocolError::InvalidRequest)
        );
        assert_eq!(validate_notification(&notification(1)), Ok(()));
    }

    #[test]
    fn rdp_frame_notification_requires_valid_epoch_sequence_and_base() {
        let base = NotificationDto::RdpFrame {
            session_id: serde_json::from_str("\"00000000-0000-4000-8000-000000000001\"").unwrap(),
            session_generation: DecimalU64(7),
            frame_epoch: DecimalU64(2),
            frame_sequence: DecimalU64(4),
            base_sequence: crate::RequiredNullable(Some(DecimalU64(3))),
            transfer_id: serde_json::from_str("\"00000000-0000-4000-8000-000000000002\"").unwrap(),
        };
        assert_eq!(validate_notification(&base), Ok(()));
        let invalid = NotificationDto::RdpFrame {
            session_id: serde_json::from_str("\"00000000-0000-4000-8000-000000000001\"").unwrap(),
            session_generation: DecimalU64(7),
            frame_epoch: DecimalU64(2),
            frame_sequence: DecimalU64(4),
            base_sequence: crate::RequiredNullable(Some(DecimalU64(4))),
            transfer_id: serde_json::from_str("\"00000000-0000-4000-8000-000000000002\"").unwrap(),
        };
        assert_eq!(
            validate_notification(&invalid),
            Err(ProtocolError::InvalidRequest)
        );
    }

    #[test]
    fn rdp_resize_ready_requires_a_nonzero_session_generation() {
        let notification = |generation| NotificationDto::RdpResizeReady {
            session_id: serde_json::from_str("\"00000000-0000-4000-8000-000000000001\"").unwrap(),
            session_generation: DecimalU64(generation),
        };
        assert_eq!(validate_notification(&notification(1)), Ok(()));
        assert_eq!(
            validate_notification(&notification(0)),
            Err(ProtocolError::InvalidRequest)
        );
    }

    #[test]
    fn resize_readiness_snapshot_is_only_valid_for_rdp_sessions() {
        let session = |kind, rdp_resize_ready| crate::result::SessionDto {
            id: serde_json::from_str("\"00000000-0000-4000-8000-000000000001\"").unwrap(),
            generation: DecimalU64(1),
            kind,
            status: crate::result::SessionStatusDto::Connected {},
            saved_connection_id: crate::RequiredNullable(None),
            rdp_resize_ready,
        };
        assert_eq!(
            validate_session(&session(crate::result::SessionKindDto::Rdp, true)),
            Ok(())
        );
        assert_eq!(
            validate_session(&session(crate::result::SessionKindDto::Ssh, false)),
            Ok(())
        );
        assert_eq!(
            validate_session(&session(crate::result::SessionKindDto::Ssh, true)),
            Err(ProtocolError::InvalidRequest)
        );
        let saved = crate::result::SessionDto {
            saved_connection_id: crate::RequiredNullable(Some(DecimalI64(7))),
            ..session(crate::result::SessionKindDto::Ssh, false)
        };
        assert_eq!(validate_session(&saved), Ok(()));
        for invalid_id in [0, -1] {
            let invalid = crate::result::SessionDto {
                saved_connection_id: crate::RequiredNullable(Some(DecimalI64(invalid_id))),
                ..session(crate::result::SessionKindDto::Ssh, false)
            };
            assert_eq!(
                validate_session(&invalid),
                Err(ProtocolError::InvalidRequest)
            );
        }
    }

    #[test]
    fn session_saved_connection_id_is_required_nullable_on_wire() {
        let mut value = serde_json::json!({
            "id": "00000000-0000-4000-8000-000000000001",
            "generation": "1",
            "kind": "ssh",
            "status": { "type": "connected" },
            "rdp_resize_ready": false
        });
        assert!(serde_json::from_value::<crate::result::SessionDto>(value.clone()).is_err());
        value["saved_connection_id"] = serde_json::Value::Null;
        let parsed: crate::result::SessionDto = serde_json::from_value(value).unwrap();
        assert_eq!(parsed.saved_connection_id, crate::RequiredNullable(None));
    }

    #[test]
    fn rdp_resize_result_preserves_bounded_pixel_dimensions() {
        assert_eq!(
            validate_result(&crate::ResultDto::RdpResizeAccepted {
                width: 1920,
                height: 1080,
            }),
            Ok(())
        );
        assert_eq!(
            validate_result(&crate::ResultDto::RdpResizeAccepted {
                width: 0,
                height: 1080,
            }),
            Err(ProtocolError::ResourceLimit)
        );
    }

    #[test]
    fn rdp_frame_announcement_resync_and_reply_correlate_stream_position() {
        let session: crate::CanonicalUuid =
            serde_json::from_str("\"00000000-0000-4000-8000-000000000001\"").unwrap();
        let transfer: crate::CanonicalUuid =
            serde_json::from_str("\"00000000-0000-4000-8000-000000000002\"").unwrap();
        let epoch: crate::CanonicalUuid =
            serde_json::from_str("\"00000000-0000-4000-8000-000000000003\"").unwrap();
        let notification = NotificationDto::RdpFrame {
            session_id: session.clone(),
            session_generation: DecimalU64(4),
            frame_epoch: DecimalU64(5),
            frame_sequence: DecimalU64(6),
            base_sequence: crate::RequiredNullable(Some(DecimalU64(3))),
            transfer_id: transfer,
        };
        let envelope = crate::CommandEnvelope {
            request_id: serde_json::from_str("\"00000000-0000-4000-8000-000000000004\"").unwrap(),
            gateway_epoch: epoch,
            lease_generation: DecimalU64(7),
            session_id: crate::RequiredNullable(Some(session)),
            session_generation: crate::RequiredNullable(Some(DecimalU64(4))),
            expected_revision: crate::RequiredNullable(None),
            idempotency_id: crate::RequiredNullable(None),
            command: crate::CommandDto::ResyncRdpFrame {
                frame_epoch: DecimalU64(5),
                frame_sequence: DecimalU64(6),
                reason: crate::RdpResyncReasonDto::BaselineMismatch,
            },
        };
        let reply = crate::ResultDto::RdpFrameResync {
            outcome: crate::RdpFrameResyncOutcomeDto::KeyframeQueued,
        };
        let notification_json = crate::serialize_control(&NotificationEnvelope {
            gateway_epoch: serde_json::from_str("\"00000000-0000-4000-8000-000000000003\"")
                .unwrap(),
            lease_generation: DecimalU64(7),
            notification: notification.clone(),
        })
        .unwrap();
        let command_json = crate::serialize_control(&envelope).unwrap();
        let reply_json = crate::serialize_control(&reply).unwrap();
        assert_eq!(
            parse_notification(&notification_json).unwrap().notification,
            notification
        );
        assert_eq!(parse_command(&command_json).unwrap(), envelope);
        assert_eq!(
            serde_json::from_slice::<crate::ResultDto>(&reply_json).unwrap(),
            reply
        );
    }
}
