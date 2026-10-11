use cm_web_protocol::{
    BinaryRecordHeader, BinaryRecordType, CanonicalUuid, TransferConsumer, TransferDirection,
    TransferEndpoint, TransferKindDto, TransferPayload, TransferPermit, TransferProgress,
    TransferRegistry, TransferSessionBinding, TransferSocketContext, encode_binary_record_header,
    parse_binary_record,
};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use uuid::Uuid;

struct DropCount(Arc<AtomicUsize>);

impl Drop for DropCount {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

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
        session: Some(TransferSessionBinding {
            session_id: uuid(700_000),
            generation: 1,
        }),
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
    registry_for(TransferEndpoint::Gateway)
}

fn registry_for(
    endpoint: TransferEndpoint,
) -> (TransferRegistry, cm_web_protocol::TransferSocketId) {
    let mut registry = TransferRegistry::new();
    let socket = registry
        .open_connection(TransferSocketContext {
            endpoint,
            gateway_epoch: uuid(EPOCH),
            lease_generation: 1,
        })
        .unwrap();
    (registry, socket)
}

#[test]
fn outbound_data_reports_another_active_transfer_as_busy() {
    let (mut registry, socket) = registry();
    let active_id = uuid(801_001);
    let waiting_id = uuid(801_002);
    registry
        .queue_outbound_owned(
            socket,
            permit(801_001, TransferDirection::GatewayToBrowser),
            TransferPayload::new(vec![b'a'; MAX_BINARY_PAYLOAD_BYTES + 1]),
            1,
        )
        .unwrap();
    registry
        .queue_outbound_owned(
            socket,
            permit(801_002, TransferDirection::GatewayToBrowser),
            TransferPayload::new(b"waiting".to_vec()),
            1,
        )
        .unwrap();

    let first = registry
        .prepare_outbound_record(socket, active_id.clone(), 2)
        .unwrap();
    registry.outbound_record_sent(first, 2).unwrap();
    assert_eq!(
        registry
            .prepare_outbound_record(socket, waiting_id.clone(), 3)
            .unwrap_err(),
        cm_web_protocol::TransferError::OutboundBusy
    );

    let final_chunk = registry
        .prepare_outbound_record(socket, active_id, 4)
        .unwrap();
    registry.outbound_record_sent(final_chunk, 4).unwrap();
    let waiting = registry
        .prepare_outbound_record(socket, waiting_id, 5)
        .unwrap();
    registry.outbound_record_sent(waiting, 5).unwrap();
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
    let ack = registry
        .prepare_ack(socket, transfer_id.clone(), id as u64)
        .unwrap();
    registry.outbound_record_sent(ack, id as u64 + 1).unwrap();
    registry
        .acknowledge_received(socket, transfer_id, id as u64 + 1)
        .unwrap()
}

#[test]
fn assembles_exact_multichunk_transfer_and_hands_off_only_after_ack() {
    let (mut registry, socket) = registry_for(TransferEndpoint::Browser);
    let id = uuid(1);
    registry
        .register_permit(socket, permit(1, TransferDirection::GatewayToBrowser), 10)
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
                11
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
                12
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
            .acknowledge_received(socket, id.clone(), 12)
            .unwrap_err(),
        cm_web_protocol::TransferError::NotReady
    );
    let ack = registry.prepare_ack(socket, id.clone(), 12).unwrap();
    let parsed = parse_binary_record(
        registry.outbound_record_bytes(&ack),
        TransferDirection::BrowserToGateway,
    )
    .unwrap();
    assert_eq!(parsed.header.record_type, BinaryRecordType::Ack);
    registry.outbound_record_sent(ack, 13).unwrap();
    let completed = registry
        .acknowledge_received(socket, id.clone(), 13)
        .unwrap();
    let session = permit(1, TransferDirection::GatewayToBrowser).session;
    let completed = registry
        .validate_completed(completed, session.as_ref())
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
        .register_permit(socket, permit(7, TransferDirection::BrowserToGateway), 0)
        .unwrap();
    let mut oversized = frame(
        TransferKindDto::ClipboardText,
        BinaryRecordType::Data { final_chunk: true },
        TransferDirection::BrowserToGateway,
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
            TransferDirection::BrowserToGateway,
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
    let mut replay = frame(
        TransferKindDto::ClipboardText,
        BinaryRecordType::Cancel,
        TransferDirection::BrowserToGateway,
        1,
        uuid(8),
        0,
        0,
        0,
        &[],
    );
    assert_eq!(
        registry.receive_binary(socket, TransferDirection::BrowserToGateway, &mut replay, 3,),
        Err(cm_web_protocol::TransferError::ProtocolViolation)
    );
}

#[test]
fn sender_cancel_from_inbound_direction_is_accepted_for_exact_permit() {
    let (mut registry, socket) = registry_for(TransferEndpoint::Gateway);
    let id = uuid(8_001);
    registry
        .register_permit(
            socket,
            permit(8_001, TransferDirection::BrowserToGateway),
            0,
        )
        .unwrap();
    let mut cancel = frame(
        TransferKindDto::ClipboardText,
        BinaryRecordType::Cancel,
        TransferDirection::BrowserToGateway,
        0,
        id,
        0,
        0,
        0,
        &[],
    );
    assert_eq!(
        registry.receive_binary(socket, TransferDirection::BrowserToGateway, &mut cancel, 1,),
        Ok(TransferProgress::Cancelled)
    );
    assert_eq!(registry.usage().live_permits, 0);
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
            10,
        )
        .unwrap();
    let prepared = registry
        .prepare_outbound_record(socket, id.clone(), 11)
        .unwrap();
    assert!(registry.usage().outbound_frame_staging_bytes > 0);
    drop(prepared);
    assert_eq!(registry.usage().outbound_frame_staging_bytes, 0);
    let retry = registry.prepare_outbound_record(socket, id, 12).unwrap();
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
        .register_permit(socket, permit(11, TransferDirection::BrowserToGateway), 0)
        .unwrap();
    let mut partial = frame(
        TransferKindDto::ClipboardText,
        BinaryRecordType::Data { final_chunk: false },
        TransferDirection::BrowserToGateway,
        0,
        id.clone(),
        0,
        2,
        (MAX_BINARY_PAYLOAD_BYTES + 1) as u32,
        &vec![b'c'; MAX_BINARY_PAYLOAD_BYTES],
    );
    assert_eq!(
        registry.receive_binary(socket, TransferDirection::BrowserToGateway, &mut partial, 1),
        Ok(TransferProgress::AcceptedChunk {
            next_chunk: 1,
            chunk_count: 2
        })
    );
    assert_eq!(
        registry.usage().reserved_transfer_bytes,
        MAX_BINARY_PAYLOAD_BYTES + 1
    );
    let cancel = registry
        .prepare_cancel(socket, id.clone(), TransferDirection::GatewayToBrowser)
        .unwrap();
    assert_eq!(registry.usage().outbound_frame_staging_bytes, 60);
    assert_eq!(
        parse_binary_record(
            registry.outbound_record_bytes(&cancel),
            TransferDirection::GatewayToBrowser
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
fn sender_cancel_after_ack_timeout_releases_only_its_transfer_and_sibling_completes() {
    let (mut registry, socket) = registry_for(TransferEndpoint::Gateway);
    let other_socket = registry
        .open_connection(TransferSocketContext {
            endpoint: TransferEndpoint::Gateway,
            gateway_epoch: uuid(EPOCH),
            lease_generation: 1,
        })
        .unwrap();
    let cancelled_id = uuid(31_001);
    registry
        .queue_outbound(
            socket,
            permit(31_001, TransferDirection::GatewayToBrowser),
            b"cancel after ACK timeout",
            10,
        )
        .unwrap();
    let sibling_id = uuid(31_002);
    registry
        .register_permit(
            socket,
            permit(31_002, TransferDirection::BrowserToGateway),
            10,
        )
        .unwrap();
    let data = registry
        .prepare_outbound_record(socket, cancelled_id.clone(), 11)
        .unwrap();
    registry.outbound_record_sent(data, 12).unwrap();
    assert_eq!(registry.usage().live_permits, 2);

    // The terminal stream's five-second ACK timeout has elapsed, while the
    // registry permit is still live (its independent absolute TTL is longer).
    let cancel_at = 5_001;
    assert_eq!(registry.usage().live_permits, 2);
    assert!(matches!(
        registry.prepare_cancel(
            other_socket,
            cancelled_id.clone(),
            TransferDirection::GatewayToBrowser,
        ),
        Err(cm_web_protocol::TransferError::ProtocolViolation)
    ));
    assert!(matches!(
        registry.prepare_cancel(
            socket,
            cancelled_id.clone(),
            TransferDirection::BrowserToGateway,
        ),
        Err(cm_web_protocol::TransferError::InvalidPermit)
    ));
    let cancel = registry
        .prepare_cancel(
            socket,
            cancelled_id.clone(),
            TransferDirection::GatewayToBrowser,
        )
        .unwrap();
    assert_eq!(
        parse_binary_record(
            registry.outbound_record_bytes(&cancel),
            TransferDirection::GatewayToBrowser,
        )
        .unwrap()
        .header
        .record_type,
        BinaryRecordType::Cancel
    );
    registry.outbound_record_sent(cancel, cancel_at).unwrap();
    assert_eq!(registry.usage().live_permits, 1);

    // A sibling browser upload can still use the reverse direction, receive
    // its ACK, and hand its exact payload to the consumer.
    let mut sibling_data = frame(
        TransferKindDto::ClipboardText,
        BinaryRecordType::Data { final_chunk: true },
        TransferDirection::BrowserToGateway,
        0,
        sibling_id.clone(),
        0,
        1,
        7,
        b"sibling",
    );
    assert_eq!(
        registry.receive_binary(
            socket,
            TransferDirection::BrowserToGateway,
            &mut sibling_data,
            cancel_at + 1,
        ),
        Ok(TransferProgress::AckRequired)
    );
    let ack = registry
        .prepare_ack(socket, sibling_id.clone(), cancel_at + 1)
        .unwrap();
    registry.outbound_record_sent(ack, cancel_at + 2).unwrap();
    let completed = registry
        .acknowledge_received(socket, sibling_id, cancel_at + 2)
        .unwrap();
    let binding = permit(31_002, TransferDirection::BrowserToGateway).session;
    let completed = registry
        .validate_completed(completed, binding.as_ref())
        .unwrap();
    assert_eq!(completed.as_bytes(), b"sibling");

    // A late ACK for the cancelled transfer has no live registration and is
    // a protocol error; cancellation does not create an ACK exception.
    let mut late_ack = frame(
        TransferKindDto::ClipboardText,
        BinaryRecordType::Ack,
        TransferDirection::BrowserToGateway,
        1,
        cancelled_id,
        0,
        0,
        0,
        &[],
    );
    assert_eq!(
        registry.receive_binary(
            socket,
            TransferDirection::BrowserToGateway,
            &mut late_ack,
            cancel_at + 3,
        ),
        Err(cm_web_protocol::TransferError::ProtocolViolation)
    );
}

#[test]
fn cancel_cannot_be_prepared_after_registry_expiration() {
    let (mut registry, socket) = registry_for(TransferEndpoint::Gateway);
    let id = uuid(31_003);
    registry
        .queue_outbound(
            socket,
            permit(31_003, TransferDirection::GatewayToBrowser),
            b"expires",
            10,
        )
        .unwrap();
    let data = registry
        .prepare_outbound_record(socket, id.clone(), 11)
        .unwrap();
    registry.outbound_record_sent(data, 12).unwrap();

    let expired = registry.expire(cm_web_protocol::PERMIT_TTL_MS + 11);
    assert_eq!(expired.len(), 1);
    assert!(matches!(
        registry.prepare_cancel(socket, id, TransferDirection::GatewayToBrowser),
        Err(cm_web_protocol::TransferError::ProtocolViolation)
    ));
}

#[test]
fn failed_cancel_write_releases_all_credits_only_on_the_failed_socket() {
    let (mut registry, failed_socket) = registry_for(TransferEndpoint::Gateway);
    let other_socket = registry
        .open_connection(TransferSocketContext {
            endpoint: TransferEndpoint::Gateway,
            gateway_epoch: uuid(EPOCH),
            lease_generation: 1,
        })
        .unwrap();

    registry
        .queue_outbound(
            failed_socket,
            permit(31_004, TransferDirection::GatewayToBrowser),
            b"cancelled transfer",
            10,
        )
        .unwrap();
    registry
        .queue_outbound(
            failed_socket,
            permit(31_005, TransferDirection::GatewayToBrowser),
            b"sibling transfer",
            10,
        )
        .unwrap();
    assert_eq!(registry.usage().live_permits, 2);
    let failed_socket_bytes = registry.usage().reserved_transfer_bytes;

    registry
        .queue_outbound(
            other_socket,
            permit(31_006, TransferDirection::GatewayToBrowser),
            b"other socket transfer",
            10,
        )
        .unwrap();
    let other_socket_bytes = registry.usage().reserved_transfer_bytes - failed_socket_bytes;
    assert_eq!(registry.usage().live_permits, 3);

    let cancel = registry
        .prepare_cancel(
            failed_socket,
            uuid(31_004),
            TransferDirection::GatewayToBrowser,
        )
        .unwrap();
    assert!(registry.usage().outbound_frame_staging_bytes > 0);
    registry.outbound_record_failed(cancel, 11).unwrap();

    let usage = registry.usage();
    assert_eq!(usage.authenticated_connections, 1);
    assert_eq!(usage.live_permits, 1);
    assert_eq!(usage.reserved_transfer_bytes, other_socket_bytes);
    assert_eq!(usage.outbound_frame_staging_bytes, 0);

    // The independent socket's retained transfer is still usable after the
    // uncertain CANCEL write invalidates its sibling socket.
    let record = registry
        .prepare_outbound_record(other_socket, uuid(31_006), 11)
        .unwrap();
    assert_eq!(
        parse_binary_record(
            registry.outbound_record_bytes(&record),
            TransferDirection::GatewayToBrowser,
        )
        .unwrap()
        .header
        .record_type,
        BinaryRecordType::Data { final_chunk: true }
    );
    registry.outbound_record_sent(record, 2).unwrap();
    assert_eq!(registry.usage().live_permits, 1);
    assert_eq!(registry.usage().reserved_transfer_bytes, other_socket_bytes);
}

fn complete_secret_upload(
    registry: &mut TransferRegistry,
    socket: cm_web_protocol::TransferSocketId,
    transfer_id: u128,
    kind: TransferKindDto,
    consumer: TransferConsumer,
) -> (cm_web_protocol::ValidatedCompletedTransfer, Vec<u8>) {
    let id = uuid(transfer_id);
    registry
        .register_permit(
            socket,
            TransferPermit {
                transfer_id: id.clone(),
                kind,
                direction: TransferDirection::BrowserToGateway,
                consumer,
                request_id: Some(uuid(100_000 + transfer_id)),
                lease_generation: 1,
                session: None,
            },
            0,
        )
        .unwrap();
    let mut secret_frame = frame(
        kind,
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
    let ack = registry.prepare_ack(socket, id.clone(), 1).unwrap();
    registry.outbound_record_sent(ack, 2).unwrap();
    let completed = registry.acknowledge_received(socket, id, 2).unwrap();
    (
        registry.validate_completed(completed, None).unwrap(),
        secret_frame,
    )
}

#[test]
fn secret_upload_consumers_move_zeroizing_bytes_and_keep_exact_retention() {
    for (index, (kind, consumer)) in [
        (
            TransferKindDto::SecretPassword,
            TransferConsumer::SecretPassword,
        ),
        (
            TransferKindDto::SecretPassword,
            TransferConsumer::QuickConnectSshPassword,
        ),
        (
            TransferKindDto::SecretPassword,
            TransferConsumer::QuickConnectRdpPassword,
        ),
        (
            TransferKindDto::SecretSshKey,
            TransferConsumer::SecretSshKey,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let transfer_id = 12 + index as u128;
        let (mut registry, socket) = registry();
        let (completed, secret_frame) =
            complete_secret_upload(&mut registry, socket, transfer_id, kind, consumer);
        assert!(secret_frame.iter().all(|byte| *byte == 0));
        assert_eq!(completed.as_bytes(), b"pw");
        let allocation = completed.as_bytes().as_ptr();
        assert_eq!(completed.request_id(), Some(&uuid(100_000 + transfer_id)));
        let diagnostics = format!("{completed:?}");
        assert!(!diagnostics.contains("pw"));
        assert!(diagnostics.contains("redacted"));
        let payload = completed.into_secret_payload().unwrap();
        assert_eq!(payload.as_bytes().as_ptr(), allocation);
        assert_eq!(registry.usage().reserved_transfer_bytes, 2);
        assert_eq!(registry.usage().pending_handoffs, 1);
        let (bytes, retention) = payload.into_secret_parts();
        assert_eq!(bytes.as_ptr(), allocation);
        assert_eq!(bytes.as_slice(), b"pw");
        assert!(retention.is_some());
        drop(retention);
        assert_eq!(registry.usage().reserved_transfer_bytes, 0);
        assert_eq!(registry.usage().pending_handoffs, 0);
    }

    let (mut registry, socket) = registry();
    assert_eq!(
        registry.register_permit(
            socket,
            TransferPermit {
                transfer_id: uuid(20),
                kind: TransferKindDto::SecretSshKey,
                direction: TransferDirection::BrowserToGateway,
                consumer: TransferConsumer::SecretPassword,
                request_id: Some(uuid(100_020)),
                lease_generation: 1,
                session: None,
            },
            0,
        ),
        Err(cm_web_protocol::TransferError::InvalidPermit)
    );
}

#[test]
fn held_zero_length_handoffs_keep_fixed_permit_credits() {
    let (mut registry, socket) = registry_for(TransferEndpoint::Browser);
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
                endpoint: TransferEndpoint::Browser,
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
fn endpoint_role_gates_data_and_secret_outbound() {
    let (mut registry, socket) = registry_for(TransferEndpoint::Browser);
    let secret_id = uuid(20_001);
    let secret_permit = TransferPermit {
        transfer_id: secret_id.clone(),
        kind: TransferKindDto::SecretPassword,
        direction: TransferDirection::BrowserToGateway,
        consumer: TransferConsumer::SecretPassword,
        request_id: None,
        lease_generation: 1,
        session: None,
    };
    registry
        .queue_secret_outbound(
            socket,
            secret_permit,
            TransferPayload::new(b"browser-owned-secret".to_vec()),
            10,
        )
        .unwrap();
    let prepared = registry
        .prepare_outbound_record(socket, secret_id.clone(), 11)
        .unwrap();
    assert_eq!(
        parse_binary_record(
            registry.outbound_record_bytes(&prepared),
            TransferDirection::BrowserToGateway,
        )
        .unwrap()
        .header
        .record_type,
        BinaryRecordType::Data { final_chunk: true }
    );
    registry.outbound_record_sent(prepared, 1).unwrap();
    let mut ack = frame(
        TransferKindDto::SecretPassword,
        BinaryRecordType::Ack,
        TransferDirection::GatewayToBrowser,
        0,
        secret_id,
        0,
        0,
        0,
        &[],
    );
    assert_eq!(
        registry.receive_binary(socket, TransferDirection::GatewayToBrowser, &mut ack, 2),
        Ok(TransferProgress::Acknowledged)
    );
}

#[test]
fn gateway_endpoint_rejects_forged_browser_outbound() {
    let (mut registry, socket) = registry_for(TransferEndpoint::Gateway);
    assert_eq!(
        registry.queue_outbound(
            socket,
            permit(20_000, TransferDirection::BrowserToGateway),
            b"forged browser secret path",
            0,
        ),
        Err(cm_web_protocol::TransferError::InvalidPermit)
    );
    assert_eq!(registry.usage().live_permits, 0);
    assert_eq!(registry.usage().reserved_transfer_bytes, 0);
}

#[test]
fn session_bound_handoff_must_match_current_session_generation() {
    let (mut registry, socket) = registry_for(TransferEndpoint::Browser);
    let completed = complete_empty_clipboard(&mut registry, socket, 21_000);
    // This fixture models the binding returned by the live session actor
    // after looking it up by the immutable target session id.
    let mut actor_binding = TransferSessionBinding {
        session_id: uuid(700_000),
        generation: 1,
    };
    assert_eq!(
        completed.target_session_binding().unwrap().session_id,
        actor_binding.session_id
    );
    let validated = registry
        .validate_completed(completed, Some(&actor_binding))
        .unwrap();
    assert_eq!(validated.as_bytes(), b"");

    let completed = complete_empty_clipboard(&mut registry, socket, 21_001);
    actor_binding.generation = 2;
    assert_eq!(
        completed.target_session_binding().unwrap().session_id,
        actor_binding.session_id
    );
    assert!(matches!(
        registry.validate_completed(completed, Some(&actor_binding)),
        Err(cm_web_protocol::TransferError::AuthorityChanged)
    ));
    assert_eq!(registry.usage().pending_handoffs, 1);
}

#[test]
fn registry_context_update_invalidates_completed_handoff_and_releases_credits() {
    let (mut registry, socket) = registry_for(TransferEndpoint::Browser);
    let completed = complete_empty_clipboard(&mut registry, socket, 21_100);
    assert_eq!(registry.usage().pending_handoffs, 1);
    assert_eq!(registry.usage().live_permits, 0);
    registry
        .update_context(
            socket,
            TransferSocketContext {
                endpoint: TransferEndpoint::Browser,
                gateway_epoch: uuid(EPOCH),
                lease_generation: 2,
            },
            21_101,
        )
        .unwrap();
    let current = permit(21_100, TransferDirection::GatewayToBrowser)
        .session
        .unwrap();
    assert!(matches!(
        registry.validate_completed(completed, Some(&current)),
        Err(cm_web_protocol::TransferError::AuthorityChanged)
    ));
    assert_eq!(registry.usage().pending_handoffs, 0);
    assert_eq!(registry.usage().reserved_transfer_bytes, 0);
}

#[test]
fn registry_close_invalidates_completed_handoff_and_releases_credits() {
    let (mut registry, socket) = registry_for(TransferEndpoint::Browser);
    let completed = complete_empty_clipboard(&mut registry, socket, 21_200);
    registry.close_connection(socket, 21_102).unwrap();
    let current = permit(21_200, TransferDirection::GatewayToBrowser)
        .session
        .unwrap();
    assert!(matches!(
        registry.validate_completed(completed, Some(&current)),
        Err(cm_web_protocol::TransferError::AuthorityChanged)
    ));
    assert_eq!(registry.usage().pending_handoffs, 0);
    assert_eq!(registry.usage().reserved_transfer_bytes, 0);
}

#[test]
fn permit_session_binding_matches_consumer_scope() {
    let (mut registry, socket) = registry();
    let mut missing_session = permit(22_000, TransferDirection::BrowserToGateway);
    missing_session.session = None;
    assert_eq!(
        registry.register_permit(socket, missing_session, 0),
        Err(cm_web_protocol::TransferError::InvalidPermit)
    );

    let mut non_session = TransferPermit {
        transfer_id: uuid(22_001),
        kind: TransferKindDto::Import,
        direction: TransferDirection::BrowserToGateway,
        consumer: TransferConsumer::ImportPreview,
        request_id: Some(uuid(122_001)),
        lease_generation: 1,
        session: None,
    };
    registry
        .register_permit(socket, non_session.clone(), 0)
        .unwrap();
    non_session.transfer_id = uuid(22_002);
    non_session.session = Some(TransferSessionBinding {
        session_id: uuid(722_002),
        generation: 1,
    });
    assert_eq!(
        registry.register_permit(socket, non_session, 0),
        Err(cm_web_protocol::TransferError::InvalidPermit)
    );
}

#[test]
fn session_generation_change_invalidates_active_session_transfer() {
    let (mut registry, socket) = registry();
    let session_id = uuid(730_000);
    let mut session_permit = permit(22_003, TransferDirection::BrowserToGateway);
    session_permit.session = Some(TransferSessionBinding {
        session_id: session_id.clone(),
        generation: 1,
    });
    registry.register_permit(socket, session_permit, 0).unwrap();
    assert_eq!(
        registry
            .update_session_generation(socket, &session_id, Some(2), 1)
            .unwrap(),
        1
    );
    assert_eq!(registry.usage().live_permits, 0);
    assert_eq!(
        registry.register_permit(
            socket,
            permit(22_003, TransferDirection::BrowserToGateway),
            2,
        ),
        Err(cm_web_protocol::TransferError::DuplicateTransferId)
    );
}

#[test]
fn cancel_record_from_wrong_endpoint_direction_is_rejected_and_closes_socket() {
    let (mut registry, socket) = registry_for(TransferEndpoint::Browser);
    registry
        .register_permit(
            socket,
            permit(22_004, TransferDirection::GatewayToBrowser),
            0,
        )
        .unwrap();
    let mut cancel = frame(
        TransferKindDto::ClipboardText,
        BinaryRecordType::Cancel,
        TransferDirection::BrowserToGateway,
        0,
        uuid(22_004),
        0,
        0,
        0,
        &[],
    );
    assert_eq!(
        registry.receive_binary(socket, TransferDirection::BrowserToGateway, &mut cancel, 1),
        Err(cm_web_protocol::TransferError::ProtocolViolation)
    );
    assert_eq!(registry.usage().live_permits, 0);
    assert_eq!(
        registry.register_permit(
            socket,
            permit(22_005, TransferDirection::GatewayToBrowser),
            2,
        ),
        Err(cm_web_protocol::TransferError::UnknownConnection)
    );
}

#[test]
fn receive_resource_exhaustion_closes_connection_and_releases_all_credits() {
    let mut registry = TransferRegistry::new();
    let mut sockets = Vec::new();
    let chunk = vec![b'x'; MAX_BINARY_PAYLOAD_BYTES];
    let total = TransferKindDto::WorkspaceSnapshot.max_total_bytes();
    for index in 0..3 {
        let socket = registry
            .open_connection(TransferSocketContext {
                endpoint: TransferEndpoint::Browser,
                gateway_epoch: uuid(EPOCH),
                lease_generation: 1,
            })
            .unwrap();
        let id = 23_000 + index as u128;
        let mut workspace_permit = permit(id, TransferDirection::GatewayToBrowser);
        workspace_permit.kind = TransferKindDto::WorkspaceSnapshot;
        workspace_permit.consumer = TransferConsumer::WorkspaceSnapshot;
        workspace_permit.session = None;
        registry
            .register_permit(socket, workspace_permit, 0)
            .unwrap();
        let mut data = frame(
            TransferKindDto::WorkspaceSnapshot,
            BinaryRecordType::Data { final_chunk: false },
            TransferDirection::GatewayToBrowser,
            0,
            uuid(id),
            0,
            total.div_ceil(MAX_BINARY_PAYLOAD_BYTES) as u32,
            total as u32,
            &chunk,
        );
        if index < 2 {
            assert!(matches!(
                registry.receive_binary(socket, TransferDirection::GatewayToBrowser, &mut data, 1,),
                Ok(TransferProgress::AcceptedChunk { .. })
            ));
            sockets.push(socket);
        } else {
            assert_eq!(
                registry.receive_binary(socket, TransferDirection::GatewayToBrowser, &mut data, 1,),
                Err(cm_web_protocol::TransferError::ResourceLimit)
            );
            assert_eq!(
                registry.register_permit(
                    socket,
                    permit(24_000, TransferDirection::GatewayToBrowser),
                    2,
                ),
                Err(cm_web_protocol::TransferError::UnknownConnection)
            );
        }
    }
    assert_eq!(registry.usage().active_assemblers_by_direction, [0, 2]);
    assert_eq!(
        registry.usage().reserved_transfer_bytes,
        cm_web_protocol::MAX_PROCESS_RESERVED_BYTES
    );
    for socket in sockets {
        registry.close_connection(socket, 3).unwrap();
    }
    assert_eq!(registry.usage().active_assemblers_by_direction, [0, 0]);
    assert_eq!(registry.usage().reserved_transfer_bytes, 0);
    assert_eq!(registry.usage().live_permits, 0);
    assert!(
        registry
            .open_connection(TransferSocketContext {
                endpoint: TransferEndpoint::Browser,
                gateway_epoch: uuid(EPOCH),
                lease_generation: 1,
            })
            .is_ok()
    );
}

#[test]
fn timeout_releases_active_assembly_and_tombstones_the_id() {
    let (mut registry, socket) = registry_for(TransferEndpoint::Browser);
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
            10,
        )
        .unwrap();
    for expected_chunk in 0..2 {
        let record = registry
            .prepare_outbound_record(socket, id.clone(), expected_chunk as u64 + 10)
            .unwrap();
        let parsed = parse_binary_record(
            registry.outbound_record_bytes(&record),
            TransferDirection::GatewayToBrowser,
        )
        .unwrap();
        assert_eq!(parsed.header.chunk_index, expected_chunk);
        registry
            .outbound_record_sent(record, expected_chunk as u64 + 11)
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
            .receive_binary(socket, TransferDirection::BrowserToGateway, &mut ack, 13)
            .unwrap(),
        TransferProgress::Acknowledged
    );
    assert!(registry.prepare_outbound_record(socket, id, 14).is_err());
}

#[test]
fn credited_terminal_payload_moves_into_permit_and_releases_on_ack_or_cancel() {
    let (mut registry, socket) = registry();
    let released = Arc::new(AtomicUsize::new(0));
    let session = TransferSessionBinding {
        session_id: uuid(700_000),
        generation: 1,
    };
    let terminal_permit = |id| TransferPermit {
        transfer_id: uuid(id),
        kind: TransferKindDto::TerminalSnapshot,
        direction: TransferDirection::GatewayToBrowser,
        consumer: TransferConsumer::TerminalSurface,
        request_id: None,
        lease_generation: 1,
        session: Some(session.clone()),
    };

    let ack_id = uuid(60_001);
    registry
        .queue_outbound_owned(
            socket,
            terminal_permit(60_001),
            TransferPayload::new_with_retention(
                b"CMTS payload".to_vec(),
                Box::new(DropCount(Arc::clone(&released))),
            ),
            10,
        )
        .unwrap();
    assert_eq!(released.load(Ordering::Relaxed), 0);
    let data = registry
        .prepare_outbound_record(socket, ack_id.clone(), 11)
        .unwrap();
    registry.outbound_record_sent(data, 12).unwrap();
    let mut ack = frame(
        TransferKindDto::TerminalSnapshot,
        BinaryRecordType::Ack,
        TransferDirection::BrowserToGateway,
        0,
        ack_id,
        0,
        0,
        0,
        &[],
    );
    assert_eq!(
        registry
            .receive_binary(socket, TransferDirection::BrowserToGateway, &mut ack, 13)
            .unwrap(),
        TransferProgress::Acknowledged
    );
    assert_eq!(released.load(Ordering::Relaxed), 1);

    let cancel_id = uuid(60_002);
    registry
        .queue_outbound_owned(
            socket,
            terminal_permit(60_002),
            TransferPayload::new_with_retention(
                b"CMTS payload".to_vec(),
                Box::new(DropCount(Arc::clone(&released))),
            ),
            14,
        )
        .unwrap();
    assert_eq!(released.load(Ordering::Relaxed), 1);
    let mut cancel = frame(
        TransferKindDto::TerminalSnapshot,
        BinaryRecordType::Cancel,
        TransferDirection::BrowserToGateway,
        1,
        cancel_id,
        0,
        0,
        0,
        &[],
    );
    assert_eq!(
        registry
            .receive_binary(socket, TransferDirection::BrowserToGateway, &mut cancel, 15)
            .unwrap(),
        TransferProgress::Cancelled
    );
    assert_eq!(released.load(Ordering::Relaxed), 2);
}

#[test]
fn permit_cap_refuses_without_evicting_existing_entries() {
    let (mut registry, socket) = registry_for(TransferEndpoint::Browser);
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
