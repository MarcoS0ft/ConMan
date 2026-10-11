//! Deterministic generated properties for frozen P13.4 transfer framing and
//! registry ownership. The bounded generator uses no external dependency.
use cm_web_protocol::transfer::{
    BINARY_RECORD_HEADER_BYTES, BinaryRecordError, BinaryRecordHeader, BinaryRecordType,
    MAX_BINARY_PAYLOAD_BYTES, PERMIT_TTL_MS, TransferConsumer, TransferDirection, TransferEndpoint,
    TransferKindDto, TransferPermit, TransferProgress, TransferRegistry, TransferSessionBinding,
    TransferSocketContext, encode_binary_record_header, parse_binary_record,
};
use cm_web_protocol::{CanonicalUuid, TransferError};
use uuid::Uuid;

const EPOCH: u128 = 0x49d2_f963_2bc2_4b47_95f0_7dce_77e9_73f0;
const FIRST_TRANSFER: u128 = 0x1000;
const SESSION: u128 = 0x7000;
const MAX_GENERATED_CASES: usize = 32;

fn uuid(value: u128) -> CanonicalUuid {
    CanonicalUuid(Uuid::from_u128(value))
}

fn generated_lengths() -> Vec<usize> {
    let chunk = MAX_BINARY_PAYLOAD_BYTES;
    let maximum = TransferKindDto::Import.max_total_bytes();
    let mut lengths = vec![
        0,
        1,
        chunk - 1,
        chunk,
        chunk + 1,
        2 * chunk - 1,
        2 * chunk,
        2 * chunk + 1,
        3 * chunk - 1,
        3 * chunk,
        3 * chunk + 1,
        maximum - 1,
        maximum,
    ];
    let mut state = 0x8f3d_9a72_c641_5be1_u64;
    for _ in 0..MAX_GENERATED_CASES {
        // Fixed xorshift64* state evolution gives reproducible, varied lengths.
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        let sample = state.wrapping_mul(0x2545_f491_4f6c_dd1d);
        lengths.push((sample as usize) % (4 * chunk + 1));
    }
    lengths
}

fn payload(length: usize, case: usize) -> Vec<u8> {
    (0..length)
        .map(|index| ((index.wrapping_mul(37) + case.wrapping_mul(19)) % 251) as u8)
        .collect()
}

fn data_record(
    kind: TransferKindDto,
    transfer_id: &CanonicalUuid,
    record_seq: u32,
    chunk_index: u32,
    chunk_count: u32,
    total_bytes: usize,
    bytes: &[u8],
) -> Vec<u8> {
    let header = BinaryRecordHeader {
        kind,
        record_type: BinaryRecordType::Data {
            final_chunk: chunk_index + 1 == chunk_count,
        },
        record_seq,
        gateway_epoch: uuid(EPOCH),
        transfer_id: transfer_id.clone(),
        chunk_index,
        chunk_count,
        total_bytes: total_bytes as u32,
    };
    let mut message =
        encode_binary_record_header(&header, bytes, TransferDirection::BrowserToGateway)
            .unwrap()
            .to_vec();
    message.extend_from_slice(bytes);
    message
}

fn upload_permit(id: u128, lease_generation: u64) -> TransferPermit {
    TransferPermit {
        transfer_id: uuid(id),
        kind: TransferKindDto::Import,
        direction: TransferDirection::BrowserToGateway,
        consumer: TransferConsumer::ImportPreview,
        request_id: Some(uuid(id + 0x10_0000)),
        lease_generation,
        session: None,
    }
}

fn gateway_registry(
    lease_generation: u64,
) -> (TransferRegistry, cm_web_protocol::TransferSocketId) {
    let mut registry = TransferRegistry::new();
    let socket = registry
        .open_connection(TransferSocketContext {
            endpoint: TransferEndpoint::Gateway,
            gateway_epoch: uuid(EPOCH),
            lease_generation,
        })
        .unwrap();
    (registry, socket)
}

#[test]
fn generated_chunk_geometry_round_trips_and_reconstructs_exact_bytes() {
    let kind = TransferKindDto::Import;
    let chunk_limit = kind.max_chunk_bytes();
    let mut saw_full_total = false;

    for (case, total) in generated_lengths().into_iter().enumerate() {
        let original = payload(total, case);
        let count = total.div_ceil(chunk_limit).max(1);
        assert!(count <= kind.max_chunks() as usize);
        assert!(total <= kind.max_total_bytes());
        saw_full_total |= total == kind.max_total_bytes();
        let transfer_id = uuid(FIRST_TRANSFER + case as u128);
        let mut reconstructed = Vec::with_capacity(total);

        for index in 0..count {
            let start = index * chunk_limit;
            let end = (start + chunk_limit).min(total);
            let chunk = &original[start..end];
            let message = data_record(
                kind,
                &transfer_id,
                index as u32,
                index as u32,
                count as u32,
                total,
                chunk,
            );
            assert_eq!(message.len(), BINARY_RECORD_HEADER_BYTES + chunk.len());
            let record = parse_binary_record(&message, TransferDirection::BrowserToGateway)
                .expect("generated legal chunk must parse");
            assert_eq!(record.header.transfer_id, transfer_id);
            assert_eq!(record.header.chunk_count as usize, count);
            assert_eq!(record.header.chunk_index as usize, index);
            assert_eq!(record.header.total_bytes as usize, total);
            assert_eq!(record.payload(), chunk);
            assert_eq!(
                record.header.record_type,
                BinaryRecordType::Data {
                    final_chunk: index + 1 == count
                }
            );
            reconstructed.extend_from_slice(record.payload());
        }
        assert_eq!(reconstructed.len(), total);
        assert_eq!(reconstructed, original);
    }

    assert!(saw_full_total, "generator must exercise the frozen maximum");
}

#[test]
fn generated_malformed_chunk_boundaries_are_rejected_by_the_public_parser() {
    let kind = TransferKindDto::Import;
    let cap = kind.max_chunk_bytes();
    let id = uuid(FIRST_TRANSFER + 0x1000);
    let valid_final = data_record(kind, &id, 1, 1, 2, cap + 1, &[0x5a]);
    assert!(parse_binary_record(&valid_final, TransferDirection::BrowserToGateway).is_ok());

    let mut wrong_count = valid_final.clone();
    wrong_count[52..56].copy_from_slice(&3_u32.to_le_bytes());
    assert_eq!(
        parse_binary_record(&wrong_count, TransferDirection::BrowserToGateway).unwrap_err(),
        BinaryRecordError::InvalidChunkCount
    );

    let mut wrong_index = valid_final.clone();
    wrong_index[48..52].copy_from_slice(&2_u32.to_le_bytes());
    assert_eq!(
        parse_binary_record(&wrong_index, TransferDirection::BrowserToGateway).unwrap_err(),
        BinaryRecordError::InvalidChunkIndex
    );

    let mut wrong_final_flag = valid_final.clone();
    wrong_final_flag[5] = 0;
    assert_eq!(
        parse_binary_record(&wrong_final_flag, TransferDirection::BrowserToGateway).unwrap_err(),
        BinaryRecordError::InvalidFlags
    );

    let mut wrong_last_chunk_length = valid_final.clone();
    wrong_last_chunk_length[56..60].copy_from_slice(&((cap + 2) as u32).to_le_bytes());
    assert_eq!(
        parse_binary_record(
            &wrong_last_chunk_length,
            TransferDirection::BrowserToGateway
        )
        .unwrap_err(),
        BinaryRecordError::InvalidPayloadLength
    );

    let mut oversized_payload_declaration = valid_final.clone();
    oversized_payload_declaration[8..12].copy_from_slice(&((cap + 1) as u32).to_le_bytes());
    assert_eq!(
        parse_binary_record(
            &oversized_payload_declaration,
            TransferDirection::BrowserToGateway
        )
        .unwrap_err(),
        BinaryRecordError::InvalidPayloadLength
    );
    assert_eq!(
        parse_binary_record(
            &valid_final[..valid_final.len() - 1],
            TransferDirection::BrowserToGateway
        )
        .unwrap_err(),
        BinaryRecordError::PayloadLengthMismatch
    );

    for short_len in 0..BINARY_RECORD_HEADER_BYTES {
        assert_eq!(
            parse_binary_record(
                &valid_final[..short_len],
                TransferDirection::BrowserToGateway
            )
            .unwrap_err(),
            BinaryRecordError::TooShort
        );
    }
}

#[test]
fn generated_registry_sequences_hold_credit_until_ack_then_release_on_drop() {
    let (mut registry, socket) = gateway_registry(17);
    let mut inbound_sequence = 0_u32;
    let mut now_ms = 0_u64;
    let mut accepted_cases = 0;

    for (case, total) in generated_lengths()
        .into_iter()
        .filter(|length| *length <= 3 * MAX_BINARY_PAYLOAD_BYTES)
        .enumerate()
    {
        let id_value = FIRST_TRANSFER + 0x2000 + case as u128;
        let id = uuid(id_value);
        let original = payload(total, case + 100);
        registry
            .register_permit(socket, upload_permit(id_value, 17), now_ms)
            .unwrap();
        now_ms += 1;

        let chunk_limit = TransferKindDto::Import.max_chunk_bytes();
        let count = total.div_ceil(chunk_limit).max(1);
        for index in 0..count {
            let start = index * chunk_limit;
            let end = (start + chunk_limit).min(total);
            let mut message = data_record(
                TransferKindDto::Import,
                &id,
                inbound_sequence,
                index as u32,
                count as u32,
                total,
                &original[start..end],
            );
            let expected = if index + 1 == count {
                TransferProgress::AckRequired
            } else {
                TransferProgress::AcceptedChunk {
                    next_chunk: index as u32 + 1,
                    chunk_count: count as u32,
                }
            };
            assert_eq!(
                registry.receive_binary(
                    socket,
                    TransferDirection::BrowserToGateway,
                    &mut message,
                    now_ms,
                ),
                Ok(expected)
            );
            inbound_sequence += 1;
            now_ms += 1;
        }

        assert_eq!(registry.usage().reserved_transfer_bytes, total);
        assert!(
            matches!(
                registry.acknowledge_received(socket, id.clone(), now_ms),
                Err(TransferError::NotReady)
            ),
            "payload handoff must wait for the ACK write"
        );
        assert_eq!(registry.usage().reserved_transfer_bytes, total);

        let ack = registry.prepare_ack(socket, id.clone(), now_ms).unwrap();
        let ack_record = parse_binary_record(
            registry.outbound_record_bytes(&ack),
            TransferDirection::GatewayToBrowser,
        )
        .unwrap();
        assert_eq!(ack_record.header.record_type, BinaryRecordType::Ack);
        assert_eq!(ack_record.header.transfer_id, id);
        registry.outbound_record_sent(ack, now_ms).unwrap();
        let completed = registry
            .acknowledge_received(socket, id.clone(), now_ms)
            .unwrap();
        let validated = registry.validate_completed(completed, None).unwrap();
        assert_eq!(validated.as_bytes(), original);
        assert_eq!(registry.usage().reserved_transfer_bytes, total);
        drop(validated);
        assert_eq!(registry.usage().reserved_transfer_bytes, 0);
        assert_eq!(registry.usage().pending_handoffs, 0);
        assert_eq!(registry.usage().live_permits, 0);
        assert_eq!(
            registry.register_permit(socket, upload_permit(id_value, 17), now_ms),
            Err(TransferError::DuplicateTransferId),
            "completed transfer IDs remain tombstoned"
        );
        now_ms += 1;
        accepted_cases += 1;
    }
    assert!(accepted_cases >= 24, "generator must produce a varied set");
}

#[test]
fn duplicate_chunk_and_missing_ack_expiry_never_leak_registry_credit() {
    let (mut registry, socket) = gateway_registry(23);
    let duplicate_id = uuid(FIRST_TRANSFER + 0x3000);
    registry
        .register_permit(socket, upload_permit(duplicate_id.0.as_u128(), 23), 0)
        .unwrap();
    let cap = TransferKindDto::Import.max_chunk_bytes();
    let mut first = data_record(
        TransferKindDto::Import,
        &duplicate_id,
        0,
        0,
        2,
        cap + 1,
        &vec![0x41; cap],
    );
    assert_eq!(
        registry.receive_binary(socket, TransferDirection::BrowserToGateway, &mut first, 1),
        Ok(TransferProgress::AcceptedChunk {
            next_chunk: 1,
            chunk_count: 2
        })
    );
    let mut duplicate = data_record(
        TransferKindDto::Import,
        &duplicate_id,
        1,
        0,
        2,
        cap + 1,
        &vec![0x41; cap],
    );
    assert_eq!(
        registry.receive_binary(
            socket,
            TransferDirection::BrowserToGateway,
            &mut duplicate,
            2
        ),
        Err(TransferError::ProtocolViolation)
    );
    assert_eq!(registry.usage().live_permits, 0);
    assert_eq!(registry.usage().reserved_transfer_bytes, 0);
    assert_eq!(registry.usage().active_assemblers_by_direction, [0, 0]);

    let (mut registry, socket) = gateway_registry(23);
    let id_value = FIRST_TRANSFER + 0x3001;
    let id = uuid(id_value);
    registry
        .register_permit(socket, upload_permit(id_value, 23), 0)
        .unwrap();
    let mut last = data_record(TransferKindDto::Import, &id, 0, 0, 1, 1, b"x");
    assert_eq!(
        registry.receive_binary(socket, TransferDirection::BrowserToGateway, &mut last, 1),
        Ok(TransferProgress::AckRequired)
    );
    assert_eq!(registry.usage().reserved_transfer_bytes, 1);
    let expired = registry.expire(PERMIT_TTL_MS + 1);
    assert_eq!(expired.len(), 1);
    assert_eq!(expired.iter().next().unwrap().transfer_id, id);
    assert_eq!(registry.usage().live_permits, 0);
    assert_eq!(registry.usage().reserved_transfer_bytes, 0);
    assert_eq!(registry.usage().active_assemblers_by_direction, [0, 0]);
}

fn complete_session_bound_offer(
    id_value: u128,
    lease_generation: u64,
    session: TransferSessionBinding,
) -> (
    TransferRegistry,
    cm_web_protocol::TransferSocketId,
    cm_web_protocol::CompletedTransfer,
) {
    let mut registry = TransferRegistry::new();
    let socket = registry
        .open_connection(TransferSocketContext {
            endpoint: TransferEndpoint::Browser,
            gateway_epoch: uuid(EPOCH),
            lease_generation,
        })
        .unwrap();
    let id = uuid(id_value);
    registry
        .register_permit(
            socket,
            TransferPermit {
                transfer_id: id.clone(),
                kind: TransferKindDto::ClipboardText,
                direction: TransferDirection::GatewayToBrowser,
                consumer: TransferConsumer::RemoteClipboardOffer,
                request_id: Some(uuid(id_value + 0x10_0000)),
                lease_generation,
                session: Some(session),
            },
            1,
        )
        .unwrap();
    let header = BinaryRecordHeader {
        kind: TransferKindDto::ClipboardText,
        record_type: BinaryRecordType::Data { final_chunk: true },
        record_seq: 0,
        gateway_epoch: uuid(EPOCH),
        transfer_id: id.clone(),
        chunk_index: 0,
        chunk_count: 1,
        total_bytes: 1,
    };
    let mut data = encode_binary_record_header(&header, b"x", TransferDirection::GatewayToBrowser)
        .unwrap()
        .to_vec();
    data.push(b'x');
    assert_eq!(
        registry.receive_binary(socket, TransferDirection::GatewayToBrowser, &mut data, 2),
        Ok(TransferProgress::AckRequired)
    );
    let ack = registry.prepare_ack(socket, id.clone(), 3).unwrap();
    registry.outbound_record_sent(ack, 4).unwrap();
    let completed = registry.acknowledge_received(socket, id, 4).unwrap();
    (registry, socket, completed)
}

#[test]
fn generated_session_and_lease_identity_changes_reject_handoffs_and_release_credit() {
    for case in 0..12_u128 {
        let lease = case as u64 + 3;
        let session_id = uuid(SESSION + case);
        let generation = case as u64 + 1;
        let session = TransferSessionBinding {
            session_id: session_id.clone(),
            generation,
        };
        let id_value = FIRST_TRANSFER + 0x4000 + case;
        let (registry, _socket, completed) =
            complete_session_bound_offer(id_value, lease, session.clone());
        assert_eq!(registry.usage().reserved_transfer_bytes, 1);
        if case % 3 == 0 {
            let validated = registry
                .validate_completed(completed, Some(&session))
                .expect("exact session generation must retain authority");
            assert_eq!(validated.as_bytes(), b"x");
            drop(validated);
        } else {
            let mut wrong_binding = session;
            if case % 2 == 0 {
                wrong_binding.generation += 1;
            } else {
                wrong_binding.session_id = uuid(SESSION + case + 100);
            }
            assert_eq!(
                registry
                    .validate_completed(completed, Some(&wrong_binding))
                    .err(),
                Some(TransferError::AuthorityChanged)
            );
        }
        assert_eq!(registry.usage().pending_handoffs, 0);
        assert_eq!(registry.usage().reserved_transfer_bytes, 0);
    }

    for case in 0..8_u64 {
        let lease = 30 + case;
        let id_value = FIRST_TRANSFER + 0x5000 + case as u128;
        let session = TransferSessionBinding {
            session_id: uuid(SESSION + case as u128 + 200),
            generation: case + 1,
        };
        let (mut registry, socket, completed) =
            complete_session_bound_offer(id_value, lease, session.clone());
        registry
            .update_context(
                socket,
                TransferSocketContext {
                    endpoint: TransferEndpoint::Browser,
                    gateway_epoch: uuid(EPOCH),
                    lease_generation: lease + 1,
                },
                5,
            )
            .unwrap();
        assert_eq!(
            registry.validate_completed(completed, Some(&session)).err(),
            Some(TransferError::AuthorityChanged)
        );
        assert_eq!(registry.usage().pending_handoffs, 0);
        assert_eq!(registry.usage().reserved_transfer_bytes, 0);
    }
}
