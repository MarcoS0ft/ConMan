//! Gateway-local state for the two-stage saved credential-secret mutation.
//!
//! The JSON command contains metadata and a transfer ID only. Its bridge
//! reservation is acquired before `SecretUploadReady` is written; the secret
//! enters only through a request-bound WIRE2 transfer.

use std::fmt;

use tokio::time::Instant;

use crate::application_bridge::{MutationReservation, RequestOwnerKey};
use cm_web_protocol::{
    CanonicalUuid, CommandDto, CommandEnvelope, CredentialKindDto, InlineSecretIntentDto,
    SecretChangeDto, TransferConsumer, TransferDirection, TransferKindDto, TransferPermit,
};

// Initial browser upload flow exposes one secret mutation at a time. Besides
// matching the browser contract, this keeps expiry/socket teardown from
// stranding unrelated uploads on the same socket.
pub(crate) const MAX_PENDING_PER_SOCKET: usize = 1;

/// Private, socket-local handle for a Quick Connect reservation retained by
/// the BridgeOwner. It reveals no service session identifier or allocation.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct QuickConnectReservationId(u64);

impl QuickConnectReservationId {
    pub(crate) const fn new(value: u64) -> Self {
        Self(value)
    }
}

impl fmt::Debug for QuickConnectReservationId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("QuickConnectReservationId([OPAQUE])")
    }
}

pub(crate) struct PendingQuickConnectUpload {
    pub(crate) envelope: CommandEnvelope,
    pub(crate) transfer_id: CanonicalUuid,
    pub(crate) consumer: TransferConsumer,
    pub(crate) lease_generation: u64,
    pub(crate) expires_at: Instant,
    pub(crate) reservation_id: QuickConnectReservationId,
    pub(crate) owner_key: RequestOwnerKey,
}

impl fmt::Debug for PendingQuickConnectUpload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PendingQuickConnectUpload([target, request and password redacted])")
    }
}

impl PendingQuickConnectUpload {
    pub(crate) fn new(
        envelope: CommandEnvelope,
        transfer_id: CanonicalUuid,
        consumer: TransferConsumer,
        lease_generation: u64,
        now: Instant,
        reservation_id: QuickConnectReservationId,
        owner_key: RequestOwnerKey,
    ) -> Self {
        Self {
            envelope,
            transfer_id,
            consumer,
            lease_generation,
            expires_at: now + std::time::Duration::from_millis(cm_web_protocol::PERMIT_TTL_MS),
            reservation_id,
            owner_key,
        }
    }

    pub(crate) fn permit(&self) -> TransferPermit {
        TransferPermit {
            transfer_id: self.transfer_id.clone(),
            kind: TransferKindDto::SecretPassword,
            direction: TransferDirection::BrowserToGateway,
            consumer: self.consumer,
            request_id: Some(self.envelope.request_id.clone()),
            lease_generation: self.lease_generation,
            session: None,
        }
    }

    pub(crate) fn is_expired(&self, now: Instant) -> bool {
        now >= self.expires_at
    }
}

pub(crate) fn can_admit_pending(current: usize) -> bool {
    current < MAX_PENDING_PER_SOCKET
}

pub(crate) struct PendingSecretUpload {
    pub(crate) envelope: CommandEnvelope,
    pub(crate) transfer_id: CanonicalUuid,
    pub(crate) kind: TransferKindDto,
    pub(crate) consumer: TransferConsumer,
    pub(crate) lease_generation: u64,
    pub(crate) expires_at: Instant,
    pub(crate) reservation: MutationReservation,
}

impl fmt::Debug for PendingSecretUpload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PendingSecretUpload([secret payload and request redacted])")
    }
}

impl PendingSecretUpload {
    pub(crate) fn new(
        envelope: CommandEnvelope,
        lease_generation: u64,
        now: Instant,
        reservation: MutationReservation,
    ) -> Option<Self> {
        let (transfer_id, kind, consumer) = credential_secret_transfer(&envelope)?;
        Some(Self {
            envelope,
            transfer_id,
            kind,
            consumer,
            lease_generation,
            expires_at: now + std::time::Duration::from_millis(cm_web_protocol::PERMIT_TTL_MS),
            reservation,
        })
    }

    pub(crate) fn permit(&self) -> TransferPermit {
        TransferPermit {
            transfer_id: self.transfer_id.clone(),
            kind: self.kind,
            direction: TransferDirection::BrowserToGateway,
            consumer: self.consumer,
            request_id: Some(self.envelope.request_id.clone()),
            lease_generation: self.lease_generation,
            session: None,
        }
    }

    pub(crate) fn is_expired(&self, now: Instant) -> bool {
        now >= self.expires_at
    }
}

/// Test helper for the saved Password credential transfer lane.
#[cfg(test)]
pub(crate) fn password_transfer_id(envelope: &CommandEnvelope) -> Option<CanonicalUuid> {
    let (transfer_id, kind, _) = credential_secret_transfer(envelope)?;
    (kind == TransferKindDto::SecretPassword).then_some(transfer_id)
}

pub(crate) fn credential_secret_transfer(
    envelope: &CommandEnvelope,
) -> Option<(CanonicalUuid, TransferKindDto, TransferConsumer)> {
    if envelope.validate().is_err() {
        return None;
    }
    let CommandDto::Mutate { operation } = &envelope.command else {
        return None;
    };
    let cm_web_protocol::WorkspaceMutationDto::UpsertCredential {
        value,
        secret_intent,
    } = operation
    else {
        return None;
    };
    match value.kind {
        CredentialKindDto::Password
            if matches!(&secret_intent.ssh_key, SecretChangeDto::Clear {})
                && matches!(&secret_intent.ssh_passphrase, SecretChangeDto::Clear {}) =>
        {
            match &secret_intent.password {
                SecretChangeDto::Replace { transfer_id } => Some((
                    transfer_id.clone(),
                    TransferKindDto::SecretPassword,
                    TransferConsumer::SecretPassword,
                )),
                _ => None,
            }
        }
        CredentialKindDto::SshKey
            if matches!(&secret_intent.password, SecretChangeDto::Clear {})
                && matches!(&secret_intent.ssh_passphrase, SecretChangeDto::Clear {}) =>
        {
            match &secret_intent.ssh_key {
                SecretChangeDto::Replace { transfer_id } => Some((
                    transfer_id.clone(),
                    TransferKindDto::SecretSshKey,
                    TransferConsumer::SecretSshKey,
                )),
                _ => None,
            }
        }
        _ => None,
    }
}

pub(crate) fn is_inline_password_upload(envelope: &CommandEnvelope) -> bool {
    matches!(
        &envelope.command,
        CommandDto::Mutate {
            operation: cm_web_protocol::WorkspaceMutationDto::UpsertConnection {
                secret_intent: InlineSecretIntentDto::Replace { .. },
                ..
            }
        }
    )
}

pub(crate) fn is_quick_connect_password_upload(envelope: &CommandEnvelope) -> bool {
    matches!(
        &envelope.command,
        CommandDto::OpenSession {
            target: cm_web_protocol::SessionTargetDto::QuickConnect {
                auth: cm_web_protocol::QuickConnectAuthDto::SshPassword { .. }
                    | cm_web_protocol::QuickConnectAuthDto::RdpPassword { .. },
                ..
            },
            ..
        }
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use cm_web_protocol::{
        CanonicalUuid, CommandDto, CommandEnvelope, CredentialDto, CredentialSecretIntentDto,
        DecimalI64, DecimalU64, RequiredNullable, SecretChangeDto, WorkspaceMutationDto,
    };

    fn id(n: u128) -> CanonicalUuid {
        CanonicalUuid(uuid::Uuid::from_u128(n))
    }

    fn envelope(
        kind: CredentialKindDto,
        password: SecretChangeDto,
        ssh_key: SecretChangeDto,
        ssh_passphrase: SecretChangeDto,
    ) -> CommandEnvelope {
        CommandEnvelope {
            request_id: id(1),
            gateway_epoch: id(2),
            lease_generation: DecimalU64(3),
            session_id: RequiredNullable(None),
            session_generation: RequiredNullable(None),
            expected_revision: RequiredNullable(Some(DecimalU64(4))),
            idempotency_id: RequiredNullable(Some(id(5))),
            command: CommandDto::Mutate {
                operation: WorkspaceMutationDto::UpsertCredential {
                    value: CredentialDto {
                        id: DecimalI64(6),
                        name: "Saved password".into(),
                        kind,
                        folder_id: RequiredNullable(None),
                        username: RequiredNullable(None),
                    },
                    secret_intent: CredentialSecretIntentDto {
                        password,
                        ssh_key,
                        ssh_passphrase,
                    },
                },
            },
        }
    }

    #[test]
    fn only_exact_saved_password_or_unencrypted_key_replace_is_admitted() {
        let valid = envelope(
            CredentialKindDto::Password,
            SecretChangeDto::Replace { transfer_id: id(9) },
            SecretChangeDto::Clear {},
            SecretChangeDto::Clear {},
        );
        assert_eq!(password_transfer_id(&valid), Some(id(9)));

        let noncanonical_keep = envelope(
            CredentialKindDto::Password,
            SecretChangeDto::Replace { transfer_id: id(9) },
            SecretChangeDto::Keep {},
            SecretChangeDto::Keep {},
        );
        assert_eq!(password_transfer_id(&noncanonical_keep), None);

        let ssh_key_replace = envelope(
            CredentialKindDto::Password,
            SecretChangeDto::Replace { transfer_id: id(9) },
            SecretChangeDto::Replace {
                transfer_id: id(10),
            },
            SecretChangeDto::Clear {},
        );
        assert_eq!(password_transfer_id(&ssh_key_replace), None);

        let passphrase_replace = envelope(
            CredentialKindDto::Password,
            SecretChangeDto::Replace { transfer_id: id(9) },
            SecretChangeDto::Clear {},
            SecretChangeDto::Replace {
                transfer_id: id(11),
            },
        );
        assert_eq!(password_transfer_id(&passphrase_replace), None);

        let key_keep = envelope(
            CredentialKindDto::Password,
            SecretChangeDto::Replace { transfer_id: id(9) },
            SecretChangeDto::Keep {},
            SecretChangeDto::Clear {},
        );
        assert_eq!(password_transfer_id(&key_keep), None);

        let ssh_credential = envelope(
            CredentialKindDto::SshKey,
            SecretChangeDto::Clear {},
            SecretChangeDto::Replace { transfer_id: id(9) },
            SecretChangeDto::Clear {},
        );
        assert_eq!(password_transfer_id(&ssh_credential), None);
        assert_eq!(
            credential_secret_transfer(&ssh_credential),
            Some((
                id(9),
                TransferKindDto::SecretSshKey,
                TransferConsumer::SecretSshKey
            ))
        );

        let wrong_key_purpose = envelope(
            CredentialKindDto::SshKey,
            SecretChangeDto::Clear {},
            SecretChangeDto::Replace { transfer_id: id(9) },
            SecretChangeDto::Keep {},
        );
        assert_eq!(credential_secret_transfer(&wrong_key_purpose), None);
    }

    #[test]
    fn permit_binds_password_upload_to_original_request_and_lease() {
        let envelope = envelope(
            CredentialKindDto::Password,
            SecretChangeDto::Replace { transfer_id: id(9) },
            SecretChangeDto::Clear {},
            SecretChangeDto::Clear {},
        );
        let transfer_id = password_transfer_id(&envelope).unwrap();
        assert_eq!(transfer_id, id(9));
        // The pending owner constructs the permit only after bridge reservation
        // and authority checks; the fields here are the immutable contract.
        let permit = TransferPermit {
            transfer_id,
            kind: TransferKindDto::SecretPassword,
            direction: TransferDirection::BrowserToGateway,
            consumer: TransferConsumer::SecretPassword,
            request_id: Some(envelope.request_id.clone()),
            lease_generation: envelope.lease_generation.0,
            session: None,
        };
        assert_eq!(permit.request_id, Some(id(1)));
        assert_eq!(permit.lease_generation, 3);
        assert_eq!(permit.kind.max_total_bytes(), 64 * 1024);
    }

    #[test]
    fn password_permit_rejects_stale_lease_and_reused_transfer_id() {
        let mut registry = cm_web_protocol::TransferRegistry::new();
        let epoch = id(20);
        let socket = registry
            .open_connection(cm_web_protocol::TransferSocketContext {
                endpoint: cm_web_protocol::TransferEndpoint::Gateway,
                gateway_epoch: epoch,
                lease_generation: 3,
            })
            .unwrap();
        let permit = |lease_generation, request_id| TransferPermit {
            transfer_id: id(21),
            kind: TransferKindDto::SecretPassword,
            direction: TransferDirection::BrowserToGateway,
            consumer: TransferConsumer::SecretPassword,
            request_id: Some(id(request_id)),
            lease_generation,
            session: None,
        };
        assert_eq!(
            registry.register_permit(socket, permit(2, 1), 0),
            Err(cm_web_protocol::TransferError::InvalidPermit),
            "permit lease must match the authenticated transfer socket"
        );
        registry.register_permit(socket, permit(3, 1), 0).unwrap();
        assert_eq!(
            registry.register_permit(socket, permit(3, 2), 0),
            Err(cm_web_protocol::TransferError::DuplicateTransferId),
            "a completed or pending transfer ID cannot be rebound to another request"
        );
    }

    #[test]
    fn pending_password_upload_capacity_is_one_per_socket() {
        assert!(can_admit_pending(0));
        assert!(!can_admit_pending(1));
        assert!(!can_admit_pending(2));
        assert_eq!(MAX_PENDING_PER_SOCKET, 1);
    }
}
