use cm_web_protocol::{
    BinaryRecordHeader, BinaryRecordType, CanonicalUuid, TransferConsumer, TransferDirection,
    TransferKindDto, TransferPayload, TransferPermit, TransferProgress, TransferRegistry,
    TransferSocketContext, encode_binary_record_header, parse_binary_record,
};
use uuid::Uuid;

const EPOCH: u128 = 0x49d2_f963_2bc2_4b47_95f0_7dce_77e9_73f0;

fn uuid(value: u128) -> CanonicalUuid {
    CanonicalUuid(Uuid::from_u128(value))
}

fn permit(id: u128, direction: TransferDirection) -> TransferPermit {
    TransferPermit {
        transfer_id: uuid(id),
        kind: TransferKindDto::ClipboardText,
        direction,
        consumer: TransferConsumer::TerminalPaste,
        request_id: Some(uuid(id + 100_000)),
        lease_generation: 1,
        session: None,
    }
}

#[allow(clippy::too_many_arguments)]
fn frame(
    kind: TransferKindDto,
    record_type: BinaryRecordType,
    direction: TransferDirection,
    seq: u32,
    id: CanonicalUuid,
    index: u32,
    count: u32,
    total: u32,
    payload: &[u8],
) -> Vec<u8> {
    let header = BinaryRecordHeader {
        kind,
        record_type,
        record_seq: seq,
        gateway_epoch: uuid(EPOCH),
        transfer_id: id,
        chunk_index: index,
        chunk_count: count,
        total_bytes: total,
    };
    let encoded = encode_binary_record_header(&header, payload, direction).unwrap();
    [encoded.as_slice(), payload].concat()
}

fn registry() -> (TransferRegistry, cm_web_protocol::TransferSocketId) {
    let mut registry = TransferRegistry::new();
    let socket = registry
        .open_connection(TransferSocketContext {
            gateway_epoch: uuid(EPOCH),
            lease_generation: 1,
        })
        .unwrap();
    (registry, socket)
}

fn complete_empty_clipboard(
    registry: &mut TransferRegistry,
    socket: cm_web_protocol::TransferSocketId,
    id: u128,
) -> cm_web_protocol::CompletedTransfer {
    let transfer_id = uuid(id);
    registry
        .register_permit(
            socket,
            permit(id, TransferDirection::GatewayToBrowser),
            id as u64,
        )
        .unwrap();
    let mut data = frame(
        TransferKindDto::ClipboardText,
        BinaryRecordType::Data { final_chunk: true },
        TransferDirection::GatewayToBrowser,
        (id % 100) as u32,
        transfer_id.clone(),
        0,
        1,
        0,
        &[],
    );
    assert_eq!(
        registry.receive_binary(
            socket,
            TransferDirection::GatewayToBrowser,
            &mut data,
            id as u64,
        ),
        Ok(TransferProgress::AckRequired)
    );
    let ack = registry.prepare_ack(socket, transfer_id.clone()).unwrap();
    registry.outbound_record_sent(ack, id as u64 + 1).unwrap();
    registry
        .acknowledge_received(socket, transfer_id, id as u64 + 1)
        .unwrap()
}

#[test]
fn assembles_exact_multichunk_transfer_and_hands_off_only_after_ack() {
    let (mut registry, socket) = registry();
    let id = uuid(1);
    registry
        .register_permit(socket, permit(1, TransferDirection::GatewayToBrowser), 0)
        .unwrap();
    let first = vec![b'a'; MAX_BINARY_PAYLOAD_BYTES];
    let last = b"z";
    let mut first_frame = frame(
        TransferKindDto::ClipboardText,
        BinaryRecordType::Data { final_chunk: false },
        TransferDirection::GatewayToBrowser,
        0,
        id.clone(),
        0,
        2,
        (MAX_BINARY_PAYLOAD_BYTES + 1) as u32,
        &first,
    );
    assert_eq!(
        registry
            .receive_binary(
                socket,
                TransferDirection::GatewayToBrowser,
                &mut first_frame,
                1
            )
            .unwrap(),
        TransferProgress::AcceptedChunk {
            next_chunk: 1,
            chunk_count: 2
        }
    );
    let mut final_frame = frame(
        TransferKindDto::ClipboardText,
        BinaryRecordType::Data { final_chunk: true },
        TransferDirection::GatewayToBrowser,
        1,
        id.clone(),
        1,
        2,
        (MAX_BINARY_PAYLOAD_BYTES + 1) as u32,
        last,
    );
    assert_eq!(
        registry
            .receive_binary(
                socket,
                TransferDirection::GatewayToBrowser,
                &mut final_frame,
                2
            )
            .unwrap(),
        TransferProgress::AckRequired
    );
    assert_eq!(
        registry.usage().reserved_transfer_bytes,
        MAX_BINARY_PAYLOAD_BYTES + 1
    );
    assert_eq!(
        registry
            .acknowledge_received(socket, id.clone(), 2)
            .unwrap_err(),
        cm_web_protocol::TransferError::NotReady
    );
    let ack = registry.prepare_ack(socket, id.clone()).unwrap();
    let parsed = parse_binary_record(
        registry.outbound_record_bytes(&ack),
        TransferDirection::BrowserToGateway,
    )
    .unwrap();
    assert_eq!(parsed.header.record_type, BinaryRecordType::Ack);
    registry.outbound_record_sent(ack, 3).unwrap();
    let completed = registry
        .acknowledge_received(socket, id.clone(), 3)
        .unwrap();
    assert_eq!(completed.as_bytes().len(), MAX_BINARY_PAYLOAD_BYTES + 1);
    assert_eq!(completed.as_bytes()[0], b'a');
    assert_eq!(completed.as_bytes().last(), Some(&b'z'));
    assert_eq!(
        registry.usage().reserved_transfer_bytes,
        MAX_BINARY_PAYLOAD_BYTES + 1
    );
    drop(completed);
    assert_eq!(registry.usage().reserved_transfer_bytes, 0);
    assert_eq!(
        registry.receive_binary(
            socket,
            TransferDirection::GatewayToBrowser,
            &mut final_frame,
            4
        ),
        Err(cm_web_protocol::TransferError::ProtocolViolation)
    );
}

#[test]
fn wrong_sequence_closes_socket_and_drops_partial_payload() {
    let (mut registry, socket) = registry();
    let transfer = permit(2, TransferDirection::GatewayToBrowser);
    registry.register_permit(socket, transfer, 0).unwrap();
    let mut bad = frame(
        TransferKindDto::ClipboardText,
        BinaryRecordType::Data { final_chunk: true },
        TransferDirection::GatewayToBrowser,
        4,
        uuid(2),
        0,
        1,
        1,
        b"x",
    );
    assert_eq!(
        registry.receive_binary(socket, TransferDirection::GatewayToBrowser, &mut bad, 1),
        Err(cm_web_protocol::TransferError::ProtocolViolation)
    );
    assert_eq!(
        registry.register_permit(socket, permit(3, TransferDirection::GatewayToBrowser), 2),
        Err(cm_web_protocol::TransferError::UnknownConnection)
    );
}

#[test]
fn oversized_total_is_rejected_before_reserving_or_delivering() {
    let (mut registry, socket) = registry();
    registry
        .register_permit(socket, permit(7, TransferDirection::GatewayToBrowser), 0)
        .unwrap();
    let mut oversized = frame(
        TransferKindDto::ClipboardText,
        BinaryRecordType::Data { final_chunk: true },
        TransferDirection::GatewayToBrowser,
        0,
        uuid(7),
        0,
        1,
        1,
        b"x",
    );
    oversized[56..60].copy_from_slice(&((1024 * 1024 + 1) as u32).to_le_bytes());
    assert_eq!(
        registry.receive_binary(
            socket,
            TransferDirection::GatewayToBrowser,
            &mut oversized,
            1
        ),
        Err(cm_web_protocol::TransferError::ProtocolViolation)
    );
    assert_eq!(registry.usage().reserved_transfer_bytes, 0);
    assert_eq!(registry.usage().live_permits, 0);
}

#[test]
fn cancel_record_releases_permit_and_adds_replay_tombstone() {
    let (mut registry, socket) = registry();
    registry
        .register_permit(socket, permit(8, TransferDirection::GatewayToBrowser), 0)
        .unwrap();
    let mut cancel = frame(
        TransferKindDto::ClipboardText,
        BinaryRecordType::Cancel,
        TransferDirection::BrowserToGateway,
        0,
        uuid(8),
        0,
        0,
        0,
        &[],
    );
    assert_eq!(
        registry.receive_binary(socket, TransferDirection::BrowserToGateway, &mut cancel, 1),
        Ok(TransferProgress::Cancelled)
    );
    assert_eq!(registry.usage().live_permits, 0);
    assert_eq!(
        registry.register_permit(socket, permit(8, TransferDirection::GatewayToBrowser), 2),
        Err(cm_web_protocol::TransferError::DuplicateTransferId)
    );
}

#[test]
fn dropping_prepared_record_releases_pending_frame_credit() {
    let (mut registry, socket) = registry();
    let id = uuid(9);
    registry
        .queue_outbound(
            socket,
            permit(9, TransferDirection::GatewayToBrowser),
            b"frame",
            0,
        )
        .unwrap();
    let prepared = registry
        .prepare_outbound_record(socket, id.clone())
        .unwrap();
    assert!(registry.usage().outbound_frame_staging_bytes > 0);
    drop(prepared);
    assert_eq!(registry.usage().outbound_frame_staging_bytes, 0);
    let retry = registry.prepare_outbound_record(socket, id).unwrap();
    drop(retry);
    assert_eq!(registry.usage().outbound_frame_staging_bytes, 0);
}

#[test]
fn oversized_caller_capacity_is_refused_without_reserving_it() {
    let (mut registry, socket) = registry();
    let mut spare = Vec::with_capacity(cm_web_protocol::MAX_PROCESS_RESERVED_BYTES + 1);
    spare.push(b'x');
    assert_eq!(
        registry.queue_outbound_owned(
            socket,
            permit(10, TransferDirection::GatewayToBrowser),
            TransferPayload::new(spare),
            0,
        ),
        Err(cm_web_protocol::TransferError::ResourceLimit)
    );
    assert_eq!(registry.usage().reserved_transfer_bytes, 0);
    assert_eq!(registry.usage().live_permits, 0);
}

#[test]
fn outbound_cancel_releases_retained_bytes_after_control_send() {
    let (mut registry, socket) = registry();
    let id = uuid(11);
    registry
        .queue_outbound(
            socket,
            permit(11, TransferDirection::GatewayToBrowser),
            b"cancel me",
            0,
        )
        .unwrap();
    assert_eq!(registry.usage().reserved_transfer_bytes, 9);
    let cancel = registry
        .prepare_cancel(socket, id.clone(), TransferDirection::BrowserToGateway)
        .unwrap();
    assert_eq!(registry.usage().outbound_frame_staging_bytes, 60);
    assert_eq!(
        parse_binary_record(
            registry.outbound_record_bytes(&cancel),
            TransferDirection::BrowserToGateway
        )
        .unwrap()
        .header
        .record_type,
        BinaryRecordType::Cancel
    );
    registry.outbound_record_sent(cancel, 1).unwrap();
    assert_eq!(registry.usage().reserved_transfer_bytes, 0);
    assert_eq!(registry.usage().outbound_frame_staging_bytes, 0);
    assert_eq!(registry.usage().live_permits, 0);
}

#[test]
fn secret_transport_buffer_is_wiped_and_completed_owner_is_redacted() {
    let (mut registry, socket) = registry();
    let id = uuid(12);
    registry
        .register_permit(
            socket,
            TransferPermit {
                transfer_id: id.clone(),
                kind: TransferKindDto::SecretPassword,
                direction: TransferDirection::BrowserToGateway,
                consumer: TransferConsumer::SecretPassword,
                request_id: Some(uuid(100_012)),
                lease_generation: 1,
                session: None,
            },
            0,
        )
        .unwrap();
    let mut secret_frame = frame(
        TransferKindDto::SecretPassword,
        BinaryRecordType::Data { final_chunk: true },
        TransferDirection::BrowserToGateway,
        0,
        id.clone(),
        0,
        1,
        2,
        b"pw",
    );
    assert_eq!(
        registry.receive_binary(
            socket,
            TransferDirection::BrowserToGateway,
            &mut secret_frame,
            1,
        ),
        Ok(TransferProgress::AckRequired)
    );
    assert!(secret_frame.iter().all(|byte| *byte == 0));
    let ack = registry.prepare_ack(socket, id.clone()).unwrap();
    registry.outbound_record_sent(ack, 2).unwrap();
    let completed = registry.acknowledge_received(socket, id, 2).unwrap();
    assert_eq!(completed.as_bytes(), b"pw");
    let diagnostics = format!("{completed:?}");
    assert!(!diagnostics.contains("pw"));
    assert!(diagnostics.contains("redacted"));
    drop(completed);
    assert_eq!(registry.usage().reserved_transfer_bytes, 0);
}

#[test]
fn held_zero_length_handoffs_keep_fixed_permit_credits() {
    let (mut registry, socket) = registry();
    let mut completed = Vec::new();
    for id in 100..100 + cm_web_protocol::MAX_CONNECTION_PERMITS as u128 {
        completed.push(complete_empty_clipboard(&mut registry, socket, id));
    }
    assert_eq!(registry.usage().live_permits, 0);
    assert_eq!(
        registry.usage().pending_handoffs,
        cm_web_protocol::MAX_CONNECTION_PERMITS
    );
    assert_eq!(
        registry.register_permit(
            socket,
            permit(200, TransferDirection::GatewayToBrowser),
            1_000,
        ),
        Err(cm_web_protocol::TransferError::PermitLimit)
    );
    drop(completed.pop());
    assert_eq!(
        registry.usage().pending_handoffs,
        cm_web_protocol::MAX_CONNECTION_PERMITS - 1
    );
    registry
        .register_permit(
            socket,
            permit(200, TransferDirection::GatewayToBrowser),
            1_001,
        )
        .unwrap();
}

#[test]
fn held_zero_length_handoffs_keep_process_permit_credits() {
    let mut registry = TransferRegistry::new();
    let mut completed = Vec::new();
    let mut last_socket = None;
    for connection in
        0..(cm_web_protocol::MAX_PROCESS_PERMITS / cm_web_protocol::MAX_CONNECTION_PERMITS)
    {
        let socket = registry
            .open_connection(TransferSocketContext {
                gateway_epoch: uuid(EPOCH),
                lease_generation: 1,
            })
            .unwrap();
        last_socket = Some(socket);
        for offset in 0..cm_web_protocol::MAX_CONNECTION_PERMITS {
            let id = 1_000 + (connection * 100 + offset) as u128;
            completed.push(complete_empty_clipboard(&mut registry, socket, id));
        }
    }
    let socket = last_socket.expect("at least one permit credit");
    assert_eq!(
        registry.usage().pending_handoffs,
        cm_web_protocol::MAX_PROCESS_PERMITS
    );
    assert_eq!(
        registry.register_permit(
            socket,
            permit(9_000, TransferDirection::GatewayToBrowser),
            10_000,
        ),
        Err(cm_web_protocol::TransferError::PermitLimit)
    );
    drop(completed.pop());
    assert_eq!(
        registry.usage().pending_handoffs,
        cm_web_protocol::MAX_PROCESS_PERMITS - 1
    );
    registry
        .register_permit(
            socket,
            permit(9_000, TransferDirection::GatewayToBrowser),
            10_001,
        )
        .unwrap();
}

#[test]
fn timeout_releases_active_assembly_and_tombstones_the_id() {
    let (mut registry, socket) = registry();
    registry
        .register_permit(socket, permit(4, TransferDirection::GatewayToBrowser), 10)
        .unwrap();
    let first = vec![b'a'; MAX_BINARY_PAYLOAD_BYTES];
    let mut partial = frame(
        TransferKindDto::ClipboardText,
        BinaryRecordType::Data { final_chunk: false },
        TransferDirection::GatewayToBrowser,
        0,
        uuid(4),
        0,
        2,
        (MAX_BINARY_PAYLOAD_BYTES + 1) as u32,
        &first,
    );
    registry
        .receive_binary(
            socket,
            TransferDirection::GatewayToBrowser,
            &mut partial,
            11,
        )
        .unwrap();
    let expired = registry.expire(5_011);
    assert_eq!(expired.len(), 1);
    assert_eq!(expired.iter().next().unwrap().transfer_id, uuid(4));
    assert_eq!(registry.usage().reserved_transfer_bytes, 0);
    assert_eq!(registry.usage().active_assemblers_by_direction, [0, 0]);
    assert_eq!(
        registry.register_permit(
            socket,
            permit(4, TransferDirection::GatewayToBrowser),
            5_012
        ),
        Err(cm_web_protocol::TransferError::DuplicateTransferId)
    );
    registry
        .register_permit(
            socket,
            permit(5, TransferDirection::GatewayToBrowser),
            5_012,
        )
        .unwrap();
}

#[test]
fn outbound_sender_retains_until_ack_and_cancellation_releases() {
    let (mut registry, socket) = registry();
    let id = uuid(6);
    let data = vec![b'q'; MAX_BINARY_PAYLOAD_BYTES + 1];
    registry
        .queue_outbound(
            socket,
            permit(6, TransferDirection::GatewayToBrowser),
            &data,
            0,
        )
        .unwrap();
    for expected_chunk in 0..2 {
        let record = registry
            .prepare_outbound_record(socket, id.clone())
            .unwrap();
        let parsed = parse_binary_record(
            registry.outbound_record_bytes(&record),
            TransferDirection::GatewayToBrowser,
        )
        .unwrap();
        assert_eq!(parsed.header.chunk_index, expected_chunk);
        registry
            .outbound_record_sent(record, expected_chunk as u64 + 1)
            .unwrap();
    }
    let mut ack = frame(
        TransferKindDto::ClipboardText,
        BinaryRecordType::Ack,
        TransferDirection::BrowserToGateway,
        0,
        id.clone(),
        0,
        0,
        0,
        &[],
    );
    assert_eq!(
        registry
            .receive_binary(socket, TransferDirection::BrowserToGateway, &mut ack, 3)
            .unwrap(),
        TransferProgress::Acknowledged
    );
    assert!(registry.prepare_outbound_record(socket, id).is_err());
}

#[test]
fn permit_cap_refuses_without_evicting_existing_entries() {
    let (mut registry, socket) = registry();
    for id in 1..=32 {
        registry
            .register_permit(socket, permit(id, TransferDirection::GatewayToBrowser), 0)
            .unwrap();
    }
    assert_eq!(
        registry.register_permit(socket, permit(33, TransferDirection::GatewayToBrowser), 0),
        Err(cm_web_protocol::TransferError::PermitLimit)
    );
    let mut first_chunk = frame(
        TransferKindDto::ClipboardText,
        BinaryRecordType::Data { final_chunk: true },
        TransferDirection::GatewayToBrowser,
        0,
        uuid(1),
        0,
        1,
        1,
        b"x",
    );
    assert_eq!(
        registry.receive_binary(
            socket,
            TransferDirection::GatewayToBrowser,
            &mut first_chunk,
            1
        ),
        Ok(TransferProgress::AckRequired)
    );
}

const MAX_BINARY_PAYLOAD_BYTES: usize = cm_web_protocol::MAX_BINARY_PAYLOAD_BYTES;
