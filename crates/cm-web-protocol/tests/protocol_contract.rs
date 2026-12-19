use cm_web_protocol::{
    CanonicalUuid, ProtocolError, command_requires_owner, parse_command, parse_strict,
    validate_command_authority,
};

const EPOCH: &str = "49d2f963-2bc2-4b47-95f0-7dce77e973f0";
const REQUEST: &str = "00000000-0000-4000-8000-000000000001";

fn command(command: &str) -> String {
    format!(
        r#"{{"request_id":"{REQUEST}","gateway_epoch":"{EPOCH}","lease_generation":"2","session_id":null,"session_generation":null,"expected_revision":null,"idempotency_id":null,"command":{command}}}"#
    )
}

#[test]
fn required_nullable_distinguishes_absence_from_explicit_null() {
    let absent = command(r#"{"type":"bootstrap"}"#).replace("\"session_id\":null,", "");
    assert!(parse_command(absent.as_bytes()).is_err());

    let present = parse_command(command(r#"{"type":"bootstrap"}"#).as_bytes())
        .expect("all nullable envelope fields are explicitly present");
    assert!(present.session_id.0.is_none());
}

#[test]
fn canonical_primitives_reject_alternate_spellings() {
    assert!(parse_strict::<cm_web_protocol::DecimalU64>(br#""01""#).is_err());
    assert!(parse_strict::<cm_web_protocol::DecimalI64>(br#""-0""#).is_err());
    assert!(parse_strict::<CanonicalUuid>(br#""49D2F963-2BC2-4B47-95F0-7DCE77E973F0""#).is_err());

    let bytes = [
        0x49, 0xd2, 0xf9, 0x63, 0x2b, 0xc2, 0x4b, 0x47, 0x95, 0xf0, 0x7d, 0xce, 0x77, 0xe9, 0x73,
        0xf0,
    ];
    let uuid = CanonicalUuid::from_bytes(bytes);
    assert_eq!(uuid.as_bytes(), &bytes);
    assert_eq!(
        serde_json::to_string(&uuid).unwrap(),
        r#""49d2f963-2bc2-4b47-95f0-7dce77e973f0""#
    );
}

#[test]
fn owner_authority_is_only_required_for_mutating_and_session_commands() {
    let readonly = parse_command(command(r#"{"type":"bootstrap"}"#).as_bytes()).unwrap();
    let epoch = CanonicalUuid(uuid::Uuid::parse_str(EPOCH).unwrap());
    assert!(!command_requires_owner(&readonly.command));
    validate_command_authority(&readonly, &epoch, 2, false).unwrap();

    let write = parse_command(command(r#"{"type":"request_control"}"#).as_bytes()).unwrap();
    assert!(!command_requires_owner(&write.command));
    validate_command_authority(&write, &epoch, 2, false).unwrap();

    let mutation = parse_command(command(r#"{"type":"export_secret_free"}"#).as_bytes()).unwrap();
    assert!(command_requires_owner(&mutation.command));
    assert_eq!(
        validate_command_authority(&mutation, &epoch, 2, false),
        Err(ProtocolError::LeaseRevoked)
    );
}

#[test]
fn set_viewport_requires_session_scope() {
    let valid = format!(
        r#"{{"request_id":"{REQUEST}","gateway_epoch":"{EPOCH}","lease_generation":"2","session_id":"b4204de7-4dcb-4dd9-8f36-9117e42a18ac","session_generation":"1","expected_revision":null,"idempotency_id":null,"command":{{"type":"set_viewport","offset":0}}}}"#
    );
    let decoded: cm_web_protocol::CommandEnvelope = serde_json::from_str(&valid).unwrap();
    decoded.validate().unwrap();
}

#[test]
fn terminal_search_commands_use_exact_revision_bound_streams() {
    let base = format!(
        r#"{{"request_id":"{REQUEST}","gateway_epoch":"{EPOCH}","lease_generation":"2","session_id":"b4204de7-4dcb-4dd9-8f36-9117e42a18ac","session_generation":"1","expected_revision":null,"idempotency_id":null,"command":{{}}}}"#
    );
    let start = base.replace(
        "\"command\":{}",
        r#""command":{"type":"start_terminal_search","search_id":"00000000-0000-4000-8000-000000000005","query":"needle","direction":"backward","from":{"absolute_line":"18446744073709551615","column":65535,"owner_content_revision":"9"}}"#,
    );
    let decoded = parse_command(start.as_bytes()).expect("large absolute line is representable");
    assert!(matches!(
        decoded.command,
        cm_web_protocol::CommandDto::StartTerminalSearch {
            search_id: CanonicalUuid(id),
            from: cm_web_protocol::SearchCursorDto {
                absolute_line: cm_web_protocol::DecimalU64(u64::MAX),
                column: u16::MAX,
                owner_content_revision: cm_web_protocol::DecimalU64(9),
            },
            ..
        } if id.to_string() == "00000000-0000-4000-8000-000000000005"
    ));

    let continue_command = base.replace(
        "\"command\":{}",
        r#""command":{"type":"continue_terminal_search","search_id":"00000000-0000-4000-8000-000000000005","from":{"absolute_line":"70000","column":3,"owner_content_revision":"9"}}"#,
    );
    assert!(matches!(
        parse_command(continue_command.as_bytes()).unwrap().command,
        cm_web_protocol::CommandDto::ContinueTerminalSearch { .. }
    ));

    let cancel = base.replace(
        "\"command\":{}",
        r#""command":{"type":"cancel_terminal_search","search_id":"00000000-0000-4000-8000-000000000005"}"#,
    );
    assert!(matches!(
        parse_command(cancel.as_bytes()).unwrap().command,
        cm_web_protocol::CommandDto::CancelTerminalSearch { .. }
    ));

    let old = base.replace(
        "\"command\":{}",
        r#""command":{"type":"search_terminal","query":"needle","direction":"forward","from":{"row":0,"column":0,"surface_sequence":"1"}}"#,
    );
    assert!(parse_command(old.as_bytes()).is_err());

    let empty_query = base.replace(
        "\"command\":{}",
        r#""command":{"type":"start_terminal_search","search_id":"00000000-0000-4000-8000-000000000005","query":"","direction":"forward","from":{"absolute_line":"0","column":0,"owner_content_revision":"9"}}"#,
    );
    assert_eq!(
        parse_command(empty_query.as_bytes()),
        Err(ProtocolError::InvalidRequest)
    );

    let zero_revision = base.replace(
        "\"command\":{}",
        r#""command":{"type":"start_terminal_search","search_id":"00000000-0000-4000-8000-000000000005","query":"needle","direction":"forward","from":{"absolute_line":"0","column":0,"owner_content_revision":"0"}}"#,
    );
    assert_eq!(
        parse_command(zero_revision.as_bytes()),
        Err(ProtocolError::InvalidRequest)
    );

    for invalid in [
        base.replace(
            "\"command\":{}",
            r#""command":{"type":"start_terminal_search","search_id":"00000000-0000-4000-8000-000000000005","query":"","direction":"forward","from":{"absolute_line":"0","column":0,"owner_content_revision":"9"}}"#,
        ),
        base.replace(
            "\"command\":{}",
            r#""command":{"type":"start_terminal_search","search_id":"00000000-0000-4000-8000-000000000005","query":"needle","direction":"forward","from":{"absolute_line":"0","column":0,"owner_content_revision":"0"}}"#,
        ),
        base.replace(
            "\"command\":{}",
            r#""command":{"type":"continue_terminal_search","search_id":"00000000-0000-4000-8000-000000000005","from":{"absolute_line":"0","column":0,"owner_content_revision":"0"}}"#,
        ),
        base.replace(
            "\"command\":{}",
            r#""command":{"type":"start_terminal_search","search_id":"00000000-0000-4000-8000-000000000005","query":"needle","direction":"forward","from":{"absolute_line":"0","column":0,"owner_content_revision":"0"}}"#,
        ),
        base.replace(
            "\"command\":{}",
            r#""command":{"type":"start_terminal_search","search_id":"00000000-0000-4000-8000-000000000005","query":"needle","direction":"forward","from":{"row":0,"column":0,"surface_sequence":"9"}}"#,
        ),
    ] {
        assert!(parse_command(invalid.as_bytes()).is_err());
    }
    let oversized_query = start.replace(
        "\"query\":\"needle\"",
        &format!(
            "\"query\":\"{}\"",
            "x".repeat(cm_web_protocol::MAX_SEARCH_QUERY_BYTES + 1)
        ),
    );
    assert_eq!(
        parse_command(oversized_query.as_bytes()),
        Err(ProtocolError::ResourceLimit)
    );
}

#[test]
fn terminal_search_results_echo_id_revision_and_typed_outcomes() {
    use cm_web_protocol::{ResultDto, SearchCursorDto, SearchMatchDto, SearchOutcomeDto};

    let search_id = CanonicalUuid(uuid::Uuid::parse_str(REQUEST).unwrap());
    let revision = cm_web_protocol::DecimalU64(9);
    let page = ResultDto::TerminalSearch {
        search_id: search_id.clone(),
        owner_content_revision: revision,
        outcome: SearchOutcomeDto::Page {
            matches: vec![SearchMatchDto {
                absolute_line: cm_web_protocol::DecimalU64(70_000),
                start_col: u16::MAX - 1,
                end_col: u16::MAX,
            }],
            next_cursor: cm_web_protocol::RequiredNullable(Some(SearchCursorDto {
                absolute_line: cm_web_protocol::DecimalU64(70_001),
                column: 0,
                owner_content_revision: revision,
            })),
            truncated: false,
        },
    };
    cm_web_protocol::validate_result(&page).expect("bounded page validates");
    let encoded = cm_web_protocol::serialize_control(&page).unwrap();
    assert_eq!(
        encoded,
        format!(
            r#"{{"type":"terminal_search","search_id":"{REQUEST}","owner_content_revision":"9","outcome":{{"type":"page","matches":[{{"absolute_line":"70000","start_col":65534,"end_col":65535}}],"next_cursor":{{"absolute_line":"70001","column":0,"owner_content_revision":"9"}},"truncated":false}}}}"#
        )
        .as_bytes()
    );
    assert_eq!(serde_json::from_slice::<ResultDto>(&encoded).unwrap(), page);
    assert!(serde_json::from_str::<ResultDto>(
        r#"{"type":"terminal_search","search_id":"00000000-0000-4000-8000-000000000001","owner_content_revision":"9","outcome":{"type":"page","matches":[],"truncated":false}}"#
    )
    .is_err(), "page cursor is required even when it is explicitly null");

    for outcome in [
        SearchOutcomeDto::StaleSurface {
            current_owner_content_revision: cm_web_protocol::DecimalU64(10),
        },
        SearchOutcomeDto::SearchExpired {},
        SearchOutcomeDto::InvalidStream {},
        SearchOutcomeDto::ResourceLimit {},
    ] {
        let result = ResultDto::TerminalSearch {
            search_id: search_id.clone(),
            owner_content_revision: revision,
            outcome,
        };
        cm_web_protocol::validate_result(&result).expect("typed non-page outcome validates");
        let encoded = cm_web_protocol::serialize_control(&result).unwrap();
        assert_eq!(
            serde_json::from_slice::<ResultDto>(&encoded).unwrap(),
            result
        );
    }

    for invalid in [
        ResultDto::TerminalSearch {
            search_id: search_id.clone(),
            owner_content_revision: cm_web_protocol::DecimalU64(0),
            outcome: SearchOutcomeDto::SearchExpired {},
        },
        ResultDto::TerminalSearch {
            search_id: search_id.clone(),
            owner_content_revision: revision,
            outcome: SearchOutcomeDto::StaleSurface {
                current_owner_content_revision: revision,
            },
        },
        ResultDto::TerminalSearch {
            search_id: search_id.clone(),
            owner_content_revision: revision,
            outcome: SearchOutcomeDto::StaleSurface {
                current_owner_content_revision: cm_web_protocol::DecimalU64(8),
            },
        },
        ResultDto::TerminalSearch {
            search_id: search_id.clone(),
            owner_content_revision: revision,
            outcome: SearchOutcomeDto::Page {
                matches: Vec::new(),
                next_cursor: cm_web_protocol::RequiredNullable(Some(SearchCursorDto {
                    absolute_line: cm_web_protocol::DecimalU64(0),
                    column: 0,
                    owner_content_revision: cm_web_protocol::DecimalU64(10),
                })),
                truncated: false,
            },
        },
        ResultDto::TerminalSearch {
            search_id: search_id.clone(),
            owner_content_revision: revision,
            outcome: SearchOutcomeDto::Page {
                matches: Vec::new(),
                next_cursor: cm_web_protocol::RequiredNullable(Some(SearchCursorDto {
                    absolute_line: cm_web_protocol::DecimalU64(0),
                    column: 0,
                    owner_content_revision: revision,
                })),
                truncated: true,
            },
        },
        ResultDto::TerminalSearch {
            search_id: search_id.clone(),
            owner_content_revision: revision,
            outcome: SearchOutcomeDto::Page {
                matches: vec![SearchMatchDto {
                    absolute_line: cm_web_protocol::DecimalU64(1),
                    start_col: 2,
                    end_col: 1,
                }],
                next_cursor: cm_web_protocol::RequiredNullable(None),
                truncated: false,
            },
        },
    ] {
        assert_eq!(
            cm_web_protocol::validate_result(&invalid),
            Err(cm_web_protocol::ProtocolError::InvalidRequest)
        );
    }

    let overfull = ResultDto::TerminalSearch {
        search_id: search_id.clone(),
        owner_content_revision: revision,
        outcome: SearchOutcomeDto::Page {
            matches: vec![
                SearchMatchDto {
                    absolute_line: cm_web_protocol::DecimalU64(1),
                    start_col: 0,
                    end_col: 0,
                };
                cm_web_protocol::MAX_SEARCH_MATCHES + 1
            ],
            next_cursor: cm_web_protocol::RequiredNullable(None),
            truncated: false,
        },
    };
    assert_eq!(
        cm_web_protocol::validate_result(&overfull),
        Err(cm_web_protocol::ProtocolError::ResourceLimit)
    );

    let cancelled = ResultDto::TerminalSearchCancelled {
        search_id: search_id.clone(),
    };
    let cancelled_wire = cm_web_protocol::serialize_control(&cancelled).unwrap();
    assert_eq!(
        cancelled_wire,
        format!(r#"{{"type":"terminal_search_cancelled","search_id":"{REQUEST}"}}"#).as_bytes()
    );
}

#[test]
fn authentication_secrets_have_redacted_debug_and_strict_token_shape() {
    let login: cm_web_protocol::LoginRequestDto = serde_json::from_str(
        r#"{"build_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","schema":2,"password":"correct-horse-test"}"#,
    )
    .unwrap();
    let debug = format!("{login:?}");
    assert!(!debug.contains("correct-horse-test"));
    assert!(debug.contains("redacted"));

    let ticket: cm_web_protocol::WsTicketResponseDto = serde_json::from_str(
        r#"{"ticket":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","expires_in_seconds":30}"#,
    )
    .unwrap();
    let debug = format!("{ticket:?}");
    assert!(!debug.contains("cccccccccccccccc"));
    assert!(debug.contains("redacted"));
    assert!(serde_json::from_str::<cm_web_protocol::WsTicketResponseDto>(
        r#"{"ticket":"CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC","expires_in_seconds":30}"#
    )
    .is_err());
}

#[test]
fn login_handshake_binds_exact_build_and_schema() {
    let build: cm_web_protocol::BuildId =
        serde_json::from_str(&format!("\"{}\"", "a".repeat(64))).unwrap();
    let valid = br#"{"build_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","schema":2,"password":"correct-horse-test"}"#;
    cm_web_protocol::parse_login(valid, &build).unwrap();

    let different_build: cm_web_protocol::BuildId =
        serde_json::from_str(&format!("\"{}\"", "b".repeat(64))).unwrap();
    assert_eq!(
        cm_web_protocol::parse_login(valid, &different_build).unwrap_err(),
        ProtocolError::BuildMismatch
    );
    let wrong_schema = br#"{"build_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","schema":1,"password":"correct-horse-test"}"#;
    assert_eq!(
        cm_web_protocol::parse_login(wrong_schema, &build).unwrap_err(),
        ProtocolError::UnsupportedSchema
    );
}

#[test]
fn parser_enforces_control_message_and_nesting_limits() {
    let too_large = vec![b' '; cm_web_protocol::MAX_CONTROL_JSON_BYTES + 1];
    assert_eq!(
        parse_command(&too_large),
        Err(ProtocolError::MessageTooLarge)
    );

    let too_deep = format!("{}0{}", "[".repeat(33), "]".repeat(33));
    assert_eq!(
        parse_strict::<u32>(too_deep.as_bytes()),
        Err(ProtocolError::NestingTooDeep)
    );
}

#[test]
fn frozen_non_stream_command_goldens_parse_and_serialize_canonically() {
    for (line_number, line) in include_str!("fixtures/valid_commands.jsonl")
        .lines()
        .enumerate()
    {
        let command = parse_command(line.as_bytes())
            .unwrap_or_else(|error| panic!("golden {} rejected: {error:?}", line_number + 1));
        let encoded = cm_web_protocol::serialize_control(&command).unwrap();
        assert_eq!(
            encoded,
            line.as_bytes(),
            "golden {} changed",
            line_number + 1
        );
    }

    for (line_number, line) in include_str!("fixtures/invalid_commands.jsonl")
        .lines()
        .enumerate()
    {
        assert!(
            parse_command(line.as_bytes()).is_err(),
            "invalid golden {} was accepted",
            line_number + 1
        );
    }
}

#[test]
fn frozen_reply_and_notification_goldens_parse_and_serialize_canonically() {
    for line in include_str!("fixtures/valid_replies_notifications.jsonl").lines() {
        let encoded = if line.contains("\"notification\":") {
            let value = cm_web_protocol::parse_notification(line.as_bytes()).unwrap();
            cm_web_protocol::serialize_control(&value).unwrap()
        } else {
            let value = cm_web_protocol::parse_reply(line.as_bytes()).unwrap();
            cm_web_protocol::serialize_control(&value).unwrap()
        };
        assert_eq!(encoded, line.as_bytes());
    }

    for (line_number, line) in include_str!("fixtures/invalid_replies_notifications.jsonl")
        .lines()
        .enumerate()
    {
        let accepted = if line.contains("\"notification\":") {
            cm_web_protocol::parse_notification(line.as_bytes()).is_ok()
        } else {
            cm_web_protocol::parse_reply(line.as_bytes()).is_ok()
        };
        assert!(
            !accepted,
            "invalid reply/notification golden {} was accepted",
            line_number + 1
        );
    }
}

#[test]
fn workspace_recovery_references_are_required_wire_data() {
    let valid = br#"{"workspace":{"revision":"1","connections":[],"groups":[],"credentials":[],"credential_folders":[],"recovery_required":[]}}"#;
    let snapshot: cm_web_protocol::WorkspaceSnapshotPayload =
        serde_json::from_slice(valid).expect("required empty recovery list parses");
    assert!(snapshot.workspace.recovery_required.is_empty());
    let encoded = serde_json::to_vec(&snapshot).unwrap();
    assert_eq!(encoded.as_slice(), valid.as_slice());

    let missing = br#"{"workspace":{"revision":"1","connections":[],"groups":[],"credentials":[],"credential_folders":[]}}"#;
    assert!(serde_json::from_slice::<cm_web_protocol::WorkspaceSnapshotPayload>(missing).is_err());
}

#[test]
fn workspace_validator_bounds_recovery_references_and_requires_persisted_ids() {
    let workspace = |recovery_required| cm_web_protocol::WorkspaceDto {
        revision: cm_web_protocol::DecimalU64(1),
        connections: Vec::new(),
        groups: Vec::new(),
        credentials: Vec::new(),
        credential_folders: Vec::new(),
        recovery_required,
    };
    let reference = |id| cm_web_protocol::CredentialRefDto {
        owner: cm_web_protocol::SecretOwnerDto::Connection,
        entity_id: cm_web_protocol::DecimalI64(id),
        purpose: cm_web_protocol::SecretPurposeDto::Password,
    };

    let at_cap = workspace(
        (1..=cm_web_protocol::MAX_WORKSPACE_RECOVERY_REFS)
            .map(|id| reference(id as i64))
            .collect(),
    );
    assert_eq!(cm_web_protocol::validate_workspace(&at_cap), Ok(()));

    let over_cap = workspace(
        (1..=cm_web_protocol::MAX_WORKSPACE_RECOVERY_REFS + 1)
            .map(|id| reference(id as i64))
            .collect(),
    );
    assert_eq!(
        cm_web_protocol::validate_workspace(&over_cap),
        Err(cm_web_protocol::ProtocolError::ResourceLimit)
    );

    for id in [0, -1] {
        assert_eq!(
            cm_web_protocol::validate_workspace(&workspace(vec![reference(id)])),
            Err(cm_web_protocol::ProtocolError::InvalidRequest)
        );
    }
}

#[test]
fn challenge_remaining_ttl_is_bounded_and_rejects_absolute_deadlines() {
    let notification = |ttl| {
        format!(
            r#"{{"gateway_epoch":"49d2f963-2bc2-4b47-95f0-7dce77e973f0","lease_generation":"3","notification":{{"type":"challenge_issued","challenge":{{"challenge_id":"00000000-0000-4000-8000-000000000002","session_id":"b4204de7-4dcb-4dd9-8f36-9117e42a18ac","session_generation":"1","remaining_ms":{ttl},"kind":{{"type":"password"}}}}}}}}"#
        )
    };
    assert!(cm_web_protocol::parse_notification(notification(1).as_bytes()).is_ok());
    assert!(cm_web_protocol::parse_notification(notification(120_000).as_bytes()).is_ok());
    assert!(cm_web_protocol::parse_notification(notification(0).as_bytes()).is_err());
    assert!(cm_web_protocol::parse_notification(notification(120_001).as_bytes()).is_err());

    let absolute = br#"{"gateway_epoch":"49d2f963-2bc2-4b47-95f0-7dce77e973f0","lease_generation":"3","notification":{"type":"challenge_issued","challenge":{"challenge_id":"00000000-0000-4000-8000-000000000002","session_id":"b4204de7-4dcb-4dd9-8f36-9117e42a18ac","session_generation":"1","expires_at_ms":"1791492437123","kind":{"type":"password"}}}}"#;
    assert!(cm_web_protocol::parse_notification(absolute).is_err());
}

#[test]
fn settings_validation_field_round_trips_and_unknown_field_stays_invalid() {
    let valid = br#"{"request_id":"00000000-0000-4000-8000-000000000001","gateway_epoch":"49d2f963-2bc2-4b47-95f0-7dce77e973f0","lease_generation":"2","result":null,"error":{"code":"validation_failed","message":"Invalid connection settings.","retry":"never","details":{"type":"validation","field":"settings"}}}"#;
    let reply = cm_web_protocol::parse_reply(valid).expect("settings validation fixture parses");
    let error = reply.error.0.as_ref().expect("validation error is present");
    assert_eq!(error.code, cm_web_protocol::WireErrorCode::ValidationFailed);
    assert_eq!(
        error.details.0.as_ref(),
        Some(&cm_web_protocol::ErrorDetailsDto::Validation {
            field: cm_web_protocol::AppFieldDto::Settings,
        })
    );
    assert_eq!(cm_web_protocol::serialize_control(&reply).unwrap(), valid);

    let unknown = br#"{"request_id":"00000000-0000-4000-8000-000000000001","gateway_epoch":"49d2f963-2bc2-4b47-95f0-7dce77e973f0","lease_generation":"2","result":null,"error":{"code":"validation_failed","message":"Invalid connection settings.","retry":"never","details":{"type":"validation","field":"connection_kind"}}}"#;
    assert!(cm_web_protocol::parse_reply(unknown).is_err());
}

#[test]
fn error_code_retry_hints_are_exact_and_enforced() {
    use cm_web_protocol::{ErrorDto, RequiredNullable, RetryHint, WireErrorCode as C};

    let cases = [
        (C::InvalidRequest, RetryHint::Never),
        (C::UnsupportedSchema, RetryHint::Never),
        (C::BuildMismatch, RetryHint::Never),
        (C::AuthFailed, RetryHint::Never),
        (C::Unauthenticated, RetryHint::Never),
        (C::OriginDenied, RetryHint::Never),
        (C::CsrfDenied, RetryHint::Never),
        (C::TicketInvalid, RetryHint::Never),
        (C::RateLimited, RetryHint::Never),
        (C::LeaseRevoked, RetryHint::AfterRefresh),
        (C::StaleEpoch, RetryHint::AfterRefresh),
        (C::StaleSession, RetryHint::AfterRefresh),
        (C::RevisionConflict, RetryHint::AfterRefresh),
        (C::DuplicateOperationMismatch, RetryHint::Never),
        (C::OperationCacheFull, RetryHint::Never),
        (C::OutcomeUnknown, RetryHint::Never),
        (C::NotFound, RetryHint::Never),
        (C::ValidationFailed, RetryHint::Never),
        (C::PolicyDenied, RetryHint::Never),
        (C::CapabilityUnavailable, RetryHint::Never),
        (C::PersistenceFailed, RetryHint::Never),
        (C::SecretStoreUnavailable, RetryHint::Never),
        (C::SecretWriteFailed, RetryHint::Never),
        (C::SecretCompensationFailed, RetryHint::Never),
        (C::ImportTooLarge, RetryHint::Never),
        (C::ImportInvalid, RetryHint::Never),
        (C::PreviewExpired, RetryHint::Never),
        (C::QueueFull, RetryHint::Never),
        (C::ResourceLimit, RetryHint::Never),
        (C::ChallengeExpired, RetryHint::Never),
        (C::ChallengeAlreadyAnswered, RetryHint::Never),
        (C::SessionFailed, RetryHint::Never),
        (C::ServiceStopping, RetryHint::Never),
        (C::TransportLost, RetryHint::QueryOutcome),
        (C::RevisionExhausted, RetryHint::Never),
        (C::InternalContractError, RetryHint::Never),
        (C::InternalError, RetryHint::Never),
    ];
    let all_hints = [
        RetryHint::Never,
        RetryHint::AfterRefresh,
        RetryHint::QueryOutcome,
    ];
    for (code, expected) in cases {
        assert_eq!(code.retry_hint(), expected);
        for retry in all_hints {
            let error = ErrorDto {
                code,
                message: "safe".into(),
                retry,
                details: RequiredNullable(None),
            };
            assert_eq!(
                error.validate().is_ok(),
                retry == expected,
                "{code:?}/{retry:?}"
            );
        }
    }
}

#[test]
fn failed_mutation_outcome_enforces_retry_mapping_too() {
    let valid = format!(
        r#"{{"request_id":"{REQUEST}","gateway_epoch":"{EPOCH}","lease_generation":"2","result":{{"type":"mutation_outcome","value":{{"type":"failed","current_revision":"0","error":{{"code":"transport_lost","message":"uncertain","retry":"query_outcome","details":{{"type":"transport_uncertain","original_request_id":"00000000-0000-4000-8000-000000000002"}}}}}}}},"error":null}}"#
    );
    cm_web_protocol::parse_reply(valid.as_bytes()).unwrap();

    let invalid = valid.replace("query_outcome", "never");
    assert!(cm_web_protocol::parse_reply(invalid.as_bytes()).is_err());
}

#[test]
fn service_stopping_wire_error_is_never_retry_with_explicit_null_details() {
    let valid = format!(
        r#"{{"request_id":"{REQUEST}","gateway_epoch":"{EPOCH}","lease_generation":"2","result":null,"error":{{"code":"service_stopping","message":"The service is stopping.","retry":"never","details":null}}}}"#
    );
    cm_web_protocol::parse_reply(valid.as_bytes()).unwrap();

    let wrong_retry = valid.replace("\"retry\":\"never\"", "\"retry\":\"after_refresh\"");
    assert!(cm_web_protocol::parse_reply(wrong_retry.as_bytes()).is_err());
    let missing_details = valid.replace(",\"details\":null", "");
    assert!(cm_web_protocol::parse_reply(missing_details.as_bytes()).is_err());
}

#[test]
fn gateway_local_session_kind_has_only_the_canonical_spelling() {
    assert_eq!(
        serde_json::from_str::<cm_web_protocol::SessionKindDto>("\"gateway_terminal\"").unwrap(),
        cm_web_protocol::SessionKindDto::GatewayTerminal
    );
    assert!(serde_json::from_str::<cm_web_protocol::SessionKindDto>("\"local_terminal\"").is_err());
}

#[test]
fn transfer_kind_exposes_only_typed_size_policy() {
    use cm_web_protocol::TransferKindDto as K;

    assert_eq!(K::Import.max_total_bytes(), 16 * 1024 * 1024);
    assert_eq!(K::Export.max_total_bytes(), 16 * 1024 * 1024);
    assert_eq!(K::WorkspaceSnapshot.max_total_bytes(), 16 * 1024 * 1024);
    assert_eq!(K::TerminalSnapshot.max_total_bytes(), 16 * 1024 * 1024);
    assert_eq!(K::TerminalSnapshot.max_chunk_bytes(), 64 * 1024);
    assert_eq!(K::TerminalSnapshot.max_chunks(), 256);
    assert_eq!(K::WorkspaceSnapshot.max_chunk_bytes(), 256 * 1024);
    assert_eq!(K::WorkspaceSnapshot.max_chunks(), 64);
    assert_eq!(K::ClipboardText.max_total_bytes(), 1024 * 1024);
    assert_eq!(K::SecretPassword.max_total_bytes(), 64 * 1024);
    assert_eq!(K::SecretSshKey.max_total_bytes(), 64 * 1024);
    assert_eq!(K::SecretSshPassphrase.max_total_bytes(), 64 * 1024);
}

#[test]
fn connection_and_group_color_is_required_nullable_with_closed_labels() {
    use cm_web_protocol::{ColorLabelDto, ConnectionDto, GroupDto, RequiredNullable};

    let labels = [
        (ColorLabelDto::Red, "red"),
        (ColorLabelDto::Orange, "orange"),
        (ColorLabelDto::Yellow, "yellow"),
        (ColorLabelDto::Green, "green"),
        (ColorLabelDto::Teal, "teal"),
        (ColorLabelDto::Blue, "blue"),
        (ColorLabelDto::Purple, "purple"),
        (ColorLabelDto::Gray, "gray"),
    ];

    for (variant, name) in labels {
        let group_json = format!(
            r#"{{"id":"1","parent_id":null,"name":"Prod","sort":"0","default_credential":null,"color":"{name}"}}"#
        );
        let parsed_group: GroupDto = serde_json::from_str(&group_json).unwrap();
        assert_eq!(parsed_group.color, RequiredNullable(Some(variant)));
        assert_eq!(serde_json::to_string(&parsed_group).unwrap(), group_json);

        let conn_json = format!(
            r#"{{"id":"2","group_id":"1","name":"Web","kind":"local","settings":{{"type":"local","value":{{}}}},"credential_source":null,"color":"{name}","sort":"0","created_at":"0","updated_at":"0"}}"#
        );
        let parsed_conn: ConnectionDto = serde_json::from_str(&conn_json).unwrap();
        assert_eq!(parsed_conn.color, RequiredNullable(Some(variant)));
        assert_eq!(serde_json::to_string(&parsed_conn).unwrap(), conn_json);
    }

    // Explicit null is accepted.
    let null_group = r#"{"id":"1","parent_id":null,"name":"Prod","sort":"0","default_credential":null,"color":null}"#;
    let parsed_null_group: GroupDto = serde_json::from_str(null_group).unwrap();
    assert_eq!(parsed_null_group.color, RequiredNullable(None));
    assert_eq!(
        serde_json::to_string(&parsed_null_group).unwrap(),
        null_group
    );

    let null_conn = r#"{"id":"2","group_id":null,"name":"Web","kind":"local","settings":{"type":"local","value":{}},"credential_source":null,"color":null,"sort":"0","created_at":"0","updated_at":"0"}"#;
    let parsed_null_conn: ConnectionDto = serde_json::from_str(null_conn).unwrap();
    assert_eq!(parsed_null_conn.color, RequiredNullable(None));
    assert_eq!(serde_json::to_string(&parsed_null_conn).unwrap(), null_conn);

    // Missing color field is rejected (RequiredNullable).
    assert!(
        serde_json::from_str::<GroupDto>(
            r#"{"id":"1","parent_id":null,"name":"Prod","sort":"0","default_credential":null}"#
        )
        .is_err()
    );
    assert!(serde_json::from_str::<ConnectionDto>(
        r#"{"id":"2","group_id":null,"name":"Web","kind":"local","settings":{"type":"local","value":{}},"credential_source":null,"sort":"0","created_at":"0","updated_at":"0"}"#
    )
    .is_err());

    // Unknown colour label is rejected.
    assert!(serde_json::from_str::<GroupDto>(
        r#"{"id":"1","parent_id":null,"name":"Prod","sort":"0","default_credential":null,"color":"magenta"}"#
    )
    .is_err());
    assert!(serde_json::from_str::<ConnectionDto>(
        r#"{"id":"2","group_id":null,"name":"Web","kind":"local","settings":{"type":"local","value":{}},"credential_source":null,"color":"magenta","sort":"0","created_at":"0","updated_at":"0"}"#
    )
    .is_err());
}

#[test]
fn ssh_settings_dto_round_trips_required_nullables_and_validates_options() {
    use cm_web_protocol::{
        CanonicalUuid, CommandDto, CommandEnvelope, ConnectionDto, ConnectionKindDto,
        ConnectionSettingsDto, DecimalI64, DecimalU64, InlineSecretIntentDto, ProtocolError,
        RequiredNullable, SshAuthMethodDto, SshSettingsDto, WorkspaceMutationDto,
    };

    assert_eq!(SshSettingsDto::KEEPALIVE_MIN_SECS, 10);
    assert_eq!(SshSettingsDto::KEEPALIVE_MAX_SECS, 3600);
    assert_eq!(SshSettingsDto::STARTUP_COMMAND_MAX_BYTES, 1024);

    // Explicit values and explicit nulls round-trip.
    let set_json = r#"{"host":"ssh.example","port":22,"username":"ops","auth_method":{"method":"agent"},"keepalive_secs":30,"startup_command":"tmux attach"}"#;
    let parsed_set: SshSettingsDto = serde_json::from_str(set_json).unwrap();
    assert_eq!(parsed_set.keepalive_secs, RequiredNullable(Some(30)));
    assert_eq!(
        parsed_set.startup_command,
        RequiredNullable(Some("tmux attach".to_owned()))
    );
    assert_eq!(serde_json::to_string(&parsed_set).unwrap(), set_json);

    let null_json = r#"{"host":"ssh.example","port":22,"username":"ops","auth_method":{"method":"agent"},"keepalive_secs":null,"startup_command":null}"#;
    let parsed_null: SshSettingsDto = serde_json::from_str(null_json).unwrap();
    assert_eq!(parsed_null.keepalive_secs, RequiredNullable(None));
    assert_eq!(parsed_null.startup_command, RequiredNullable(None));
    assert_eq!(serde_json::to_string(&parsed_null).unwrap(), null_json);

    // Missing required-nullable fields and unknown fields are rejected.
    assert!(
        serde_json::from_str::<SshSettingsDto>(
            r#"{"host":"ssh.example","port":22,"username":"ops","auth_method":{"method":"agent"},"startup_command":null}"#
        )
        .is_err()
    );
    assert!(
        serde_json::from_str::<SshSettingsDto>(
            r#"{"host":"ssh.example","port":22,"username":"ops","auth_method":{"method":"agent"},"keepalive_secs":null}"#
        )
        .is_err()
    );
    assert!(
        serde_json::from_str::<SshSettingsDto>(
            r#"{"host":"ssh.example","port":22,"username":"ops","auth_method":{"method":"agent"},"keepalive_secs":null,"startup_command":null,"extra":1}"#
        )
        .is_err()
    );

    let make_env = |keepalive_secs: Option<u16>, startup_command: Option<String>| CommandEnvelope {
        request_id: CanonicalUuid::from_bytes([1; 16]),
        gateway_epoch: CanonicalUuid::from_bytes([2; 16]),
        lease_generation: DecimalU64(1),
        session_id: RequiredNullable(None),
        session_generation: RequiredNullable(None),
        expected_revision: RequiredNullable(Some(DecimalU64(1))),
        idempotency_id: RequiredNullable(Some(CanonicalUuid::from_bytes([3; 16]))),
        command: CommandDto::Mutate {
            operation: WorkspaceMutationDto::UpsertConnection {
                value: ConnectionDto {
                    id: DecimalI64(0),
                    group_id: RequiredNullable(None),
                    name: "SSH".to_owned(),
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
        },
    };

    // Valid boundaries + empty string (normalized by domain mapper).
    assert!(make_env(None, None).validate().is_ok());
    assert!(make_env(Some(10), Some(String::new())).validate().is_ok());
    assert!(
        make_env(
            Some(3600),
            Some("a".repeat(SshSettingsDto::STARTUP_COMMAND_MAX_BYTES))
        )
        .validate()
        .is_ok()
    );

    // Out-of-range keepalive rejected.
    for bad_ka in [0_u16, 9, 3601] {
        assert_eq!(
            make_env(Some(bad_ka), None).validate(),
            Err(ProtocolError::InvalidRequest)
        );
    }

    // Over-limit startup_command rejected.
    assert_eq!(
        make_env(
            Some(30),
            Some("a".repeat(SshSettingsDto::STARTUP_COMMAND_MAX_BYTES + 1))
        )
        .validate(),
        Err(ProtocolError::ResourceLimit)
    );

    // Control characters and Unicode line separators rejected.
    for bad_cmd in [
        "a\nb",
        "a\rb",
        "a\0b",
        "a\tb",
        "a\x1bb",
        "a\u{2028}b",
        "a\u{2029}b",
    ] {
        assert_eq!(
            make_env(Some(30), Some(bad_cmd.to_owned())).validate(),
            Err(ProtocolError::InvalidRequest),
            "expected InvalidRequest for {bad_cmd:?}"
        );
    }
}
