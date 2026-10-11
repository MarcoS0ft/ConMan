//! Private, owner-bound state for browser text clipboard transfers.
//!
//! Paste openings are one-per-WebSocket. Remote Copy offers are latest-wins
//! and bounded by the eight live session bindings owned by that socket.

use std::time::Duration;

use cm_core::{
    StreamStagingBudget,
    application::{AppNotification, NotificationDelivery, SessionId},
};
use cm_web_protocol::{
    CanonicalUuid, CommandDto, CommandEnvelope, DecimalU64, TransferConsumer, TransferDirection,
    TransferKindDto, TransferPayload, TransferPermit, TransferSessionBinding,
};
use tokio::time::Instant;

use crate::session_registry::{MAX_LIVE_SESSION_BINDINGS, SessionOwner};

pub(crate) const CLIPBOARD_TTL: Duration = Duration::from_secs(30);
pub(crate) const MAX_CLIPBOARD_TEXT_BYTES: usize = 1_048_576;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ClipboardSessionKey {
    pub(crate) owner: SessionOwner,
    pub(crate) wire_session_id: CanonicalUuid,
    pub(crate) core_session_id: SessionId,
    pub(crate) generation: u64,
}

/// One pending browser-to-gateway Paste. It remains alive from opening command
/// through transfer assembly and the original C1 request completion.
#[derive(Debug)]
pub(crate) struct PendingClipboardPaste {
    pub(crate) request_id: CanonicalUuid,
    pub(crate) gateway_epoch: CanonicalUuid,
    pub(crate) transfer_id: CanonicalUuid,
    pub(crate) key: ClipboardSessionKey,
    expires_at: Instant,
}

impl PendingClipboardPaste {
    pub(crate) fn new(
        envelope: &CommandEnvelope,
        key: ClipboardSessionKey,
        gateway_epoch: CanonicalUuid,
        lease_generation: u64,
        transfer_id: CanonicalUuid,
        now: Instant,
    ) -> Option<Self> {
        if envelope.validate().is_err()
            || envelope.gateway_epoch != gateway_epoch
            || envelope.lease_generation.0 != lease_generation
            || key.owner.lease_generation != lease_generation
            || envelope.session_id.0.as_ref() != Some(&key.wire_session_id)
            || envelope.session_generation.0.map(|value| value.0) != Some(key.generation)
            || !matches!(&envelope.command, CommandDto::ClipboardPasteText { transfer_id: id } if id == &transfer_id)
        {
            return None;
        }
        Some(Self {
            request_id: envelope.request_id.clone(),
            gateway_epoch,
            transfer_id,
            key,
            expires_at: now + CLIPBOARD_TTL,
        })
    }

    pub(crate) fn permit(&self) -> TransferPermit {
        TransferPermit {
            transfer_id: self.transfer_id.clone(),
            kind: TransferKindDto::ClipboardText,
            direction: TransferDirection::BrowserToGateway,
            consumer: TransferConsumer::ClipboardPaste,
            request_id: Some(self.request_id.clone()),
            lease_generation: self.key.owner.lease_generation,
            session: Some(TransferSessionBinding {
                session_id: self.key.wire_session_id.clone(),
                generation: self.key.generation,
            }),
        }
    }

    pub(crate) fn ready_notification(&self) -> cm_web_protocol::NotificationDto {
        cm_web_protocol::NotificationDto::ClipboardUploadReady {
            request_id: self.request_id.clone(),
            transfer_id: self.transfer_id.clone(),
            session_id: self.key.wire_session_id.clone(),
            session_generation: DecimalU64(self.key.generation),
        }
    }

    pub(crate) fn is_expired(&self, now: Instant) -> bool {
        now >= self.expires_at
    }
}

struct PendingClipboardOffer {
    key: ClipboardSessionKey,
    revision: u64,
    transfer_id: CanonicalUuid,
    expires_at_ms: Option<u64>,
    delivery: NotificationDelivery,
    remaining_chunks: usize,
}

struct RetiredClipboardOffer {
    key: ClipboardSessionKey,
    transfer_id: CanonicalUuid,
    expires_at_ms: Option<u64>,
    remaining_chunks: usize,
    delivery: NotificationDelivery,
}

impl std::fmt::Debug for PendingClipboardOffer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingClipboardOffer")
            .field("key", &"[owner/session redacted]")
            .field("revision", &self.revision)
            .field("transfer_id", &"[redacted]")
            .field("expires_at_ms", &self.expires_at_ms)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ClipboardTransferError {
    InvalidOffer,
    Stale,
    ResourceLimit,
    NotFound,
}

/// One socket's bounded latest Copy offers. The NotificationDelivery remains
/// here until matching ACK, accepted CANCEL, expiry, or authority teardown.
pub(crate) struct ClipboardOffers {
    budget: StreamStagingBudget,
    slots: [Option<PendingClipboardOffer>; MAX_LIVE_SESSION_BINDINGS],
    retired: [Option<RetiredClipboardOffer>; MAX_LIVE_SESSION_BINDINGS],
    round_robin: usize,
}

impl std::fmt::Debug for ClipboardOffers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClipboardOffers")
            .field("slots", &self.slots.iter().flatten().count())
            .field("retired", &self.retired.iter().flatten().count())
            .finish()
    }
}

impl ClipboardOffers {
    pub(crate) fn new(budget: StreamStagingBudget) -> Self {
        Self {
            budget,
            slots: std::array::from_fn(|_| None),
            retired: std::array::from_fn(|_| None),
            round_robin: 0,
        }
    }

    /// Install a newer source receipt and return any previous transfer that
    /// the caller must cancel in TransferRegistry before continuing.
    pub(crate) fn offer(
        &mut self,
        key: ClipboardSessionKey,
        transfer_id: CanonicalUuid,
        delivery: NotificationDelivery,
    ) -> Result<Option<CanonicalUuid>, ClipboardTransferError> {
        let (session_id, generation, revision, text) = match delivery.notification() {
            AppNotification::RemoteClipboardOfferedText {
                session_id,
                session_generation,
                revision,
                text,
            } => (*session_id, *session_generation, *revision, text),
            _ => return Err(ClipboardTransferError::InvalidOffer),
        };
        if session_id != key.core_session_id
            || generation != key.generation
            || revision == 0
            || text.len() > MAX_CLIPBOARD_TEXT_BYTES
            || text.contains('\0')
        {
            return Err(ClipboardTransferError::InvalidOffer);
        }

        let index = if let Some(index) = self
            .slots
            .iter()
            .position(|slot| slot.as_ref().is_some_and(|slot| slot.key == key))
        {
            let existing = self.slots[index].as_ref().expect("slot found");
            if revision <= existing.revision {
                return Err(ClipboardTransferError::Stale);
            }
            index
        } else {
            self.slots
                .iter()
                .position(Option::is_none)
                .ok_or(ClipboardTransferError::ResourceLimit)?
        };

        if self.slots[index].is_some() && self.retired.iter().all(Option::is_some) {
            return Err(ClipboardTransferError::ResourceLimit);
        }

        let old_offer = self.slots[index].replace(PendingClipboardOffer {
            key,
            revision,
            transfer_id,
            // The owner starts this deadline when its matching WIRE permit is
            // queued, after any replacement CANCEL has been written.
            expires_at_ms: None,
            delivery,
            remaining_chunks: 0,
        });
        let old = old_offer.map(|slot| {
            let transfer_id = slot.transfer_id.clone();
            let retired_index = self
                .retired
                .iter()
                .position(Option::is_none)
                .expect("retired capacity checked");
            self.retired[retired_index] = Some(RetiredClipboardOffer {
                key: slot.key,
                transfer_id: slot.transfer_id,
                expires_at_ms: slot.expires_at_ms,
                remaining_chunks: slot.remaining_chunks,
                delivery: slot.delivery,
            });
            transfer_id
        });
        Ok(old)
    }

    /// Build the distinct outbound WIRE2 copy before allocation credit is
    /// acquired; the source receipt remains in its slot independently.
    pub(crate) fn payload(
        &self,
        key: &ClipboardSessionKey,
        transfer_id: &CanonicalUuid,
    ) -> Result<TransferPayload, ClipboardTransferError> {
        let delivery = self
            .slots
            .iter()
            .flatten()
            .find(|offer| &offer.key == key && &offer.transfer_id == transfer_id)
            .map(|offer| &offer.delivery)
            .or_else(|| {
                self.retired
                    .iter()
                    .flatten()
                    .find(|offer| &offer.key == key && &offer.transfer_id == transfer_id)
                    .map(|offer| &offer.delivery)
            })
            .ok_or(ClipboardTransferError::NotFound)?;
        let text = match delivery.notification() {
            AppNotification::RemoteClipboardOfferedText { text, .. } => text,
            _ => return Err(ClipboardTransferError::InvalidOffer),
        };
        if text.len() > MAX_CLIPBOARD_TEXT_BYTES || text.contains('\0') {
            return Err(ClipboardTransferError::InvalidOffer);
        }
        let mut reservation = self
            .budget
            .try_reserve(text.len())
            .map_err(|_| ClipboardTransferError::ResourceLimit)?;
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(text.len())
            .map_err(|_| ClipboardTransferError::ResourceLimit)?;
        bytes.extend_from_slice(text.as_bytes());
        reservation
            .reconcile(bytes.capacity())
            .map_err(|_| ClipboardTransferError::ResourceLimit)?;
        Ok(TransferPayload::new_with_retention(
            bytes,
            Box::new(reservation.commit()),
        ))
    }

    #[cfg(test)]
    fn permit_for(
        &self,
        key: &ClipboardSessionKey,
        transfer_id: &CanonicalUuid,
    ) -> Option<TransferPermit> {
        let exists = self
            .slots
            .iter()
            .flatten()
            .find(|offer| &offer.key == key && &offer.transfer_id == transfer_id)
            .is_some()
            || self
                .retired
                .iter()
                .flatten()
                .any(|offer| &offer.key == key && &offer.transfer_id == transfer_id);
        if !exists {
            return None;
        }
        Some(TransferPermit {
            transfer_id: transfer_id.clone(),
            kind: TransferKindDto::ClipboardText,
            direction: TransferDirection::GatewayToBrowser,
            consumer: TransferConsumer::RemoteClipboardOffer,
            request_id: None,
            lease_generation: key.owner.lease_generation,
            session: Some(TransferSessionBinding {
                session_id: key.wire_session_id.clone(),
                generation: key.generation,
            }),
        })
    }

    pub(crate) fn mark_queued(
        &mut self,
        key: &ClipboardSessionKey,
        transfer_id: &CanonicalUuid,
        chunks: usize,
    ) -> Result<(), ClipboardTransferError> {
        if chunks == 0 {
            return Err(ClipboardTransferError::InvalidOffer);
        }
        let offer = self
            .slots
            .iter_mut()
            .flatten()
            .find(|offer| &offer.key == key && &offer.transfer_id == transfer_id)
            .ok_or(ClipboardTransferError::NotFound)?;
        offer.remaining_chunks = chunks;
        Ok(())
    }

    pub(crate) fn arm_permit_deadline(
        &mut self,
        key: &ClipboardSessionKey,
        transfer_id: &CanonicalUuid,
        now_ms: u64,
    ) -> Result<(), ClipboardTransferError> {
        let offer = self
            .slots
            .iter_mut()
            .flatten()
            .find(|offer| &offer.key == key && &offer.transfer_id == transfer_id)
            .ok_or(ClipboardTransferError::NotFound)?;
        if offer.expires_at_ms.is_some() {
            return Err(ClipboardTransferError::InvalidOffer);
        }
        offer.expires_at_ms = Some(now_ms.saturating_add(cm_web_protocol::PERMIT_TTL_MS));
        Ok(())
    }

    pub(crate) fn has_pending_chunks(&self) -> bool {
        self.slots
            .iter()
            .flatten()
            .any(|offer| offer.remaining_chunks > 0)
    }

    pub(crate) fn next_transfer(&mut self) -> Option<(ClipboardSessionKey, CanonicalUuid, u64)> {
        for step in 0..MAX_LIVE_SESSION_BINDINGS {
            let index = (self.round_robin + step) % MAX_LIVE_SESSION_BINDINGS;
            let Some(offer) = self.slots[index].as_ref() else {
                continue;
            };
            if offer.remaining_chunks > 0
                && let Some(expires_at_ms) = offer.expires_at_ms
            {
                self.round_robin = (index + 1) % MAX_LIVE_SESSION_BINDINGS;
                return Some((offer.key.clone(), offer.transfer_id.clone(), expires_at_ms));
            }
        }
        None
    }

    pub(crate) fn record_chunk_sent(
        &mut self,
        transfer_id: &CanonicalUuid,
    ) -> Result<(), ClipboardTransferError> {
        let offer = self
            .slots
            .iter_mut()
            .flatten()
            .find(|offer| &offer.transfer_id == transfer_id)
            .ok_or(ClipboardTransferError::NotFound)?;
        offer.remaining_chunks = offer
            .remaining_chunks
            .checked_sub(1)
            .ok_or(ClipboardTransferError::NotFound)?;
        Ok(())
    }

    pub(crate) fn key_for_transfer(
        &self,
        transfer_id: &CanonicalUuid,
    ) -> Option<ClipboardSessionKey> {
        self.slots
            .iter()
            .flatten()
            .find(|offer| &offer.transfer_id == transfer_id)
            .map(|offer| offer.key.clone())
            .or_else(|| {
                self.retired
                    .iter()
                    .flatten()
                    .find(|offer| &offer.transfer_id == transfer_id)
                    .map(|offer| offer.key.clone())
            })
    }

    /// A gateway CANCEL is safe only while the final DATA chunk has not yet
    /// been sent. Fully sent offers stay retired until their ACK or TTL.
    pub(crate) fn needs_cancel(&self, transfer_id: &CanonicalUuid) -> bool {
        self.retired
            .iter()
            .flatten()
            .find(|offer| &offer.transfer_id == transfer_id)
            .is_some_and(|offer| offer.remaining_chunks > 0)
    }

    pub(crate) fn acknowledge(
        &mut self,
        key: &ClipboardSessionKey,
        transfer_id: &CanonicalUuid,
    ) -> Result<(), ClipboardTransferError> {
        self.settle(key, transfer_id)
    }

    pub(crate) fn accepted_cancel(
        &mut self,
        key: &ClipboardSessionKey,
        transfer_id: &CanonicalUuid,
    ) -> Result<(), ClipboardTransferError> {
        self.settle(key, transfer_id)
    }

    fn settle(
        &mut self,
        key: &ClipboardSessionKey,
        transfer_id: &CanonicalUuid,
    ) -> Result<(), ClipboardTransferError> {
        let index = self.slots.iter().position(|slot| {
            slot.as_ref()
                .is_some_and(|slot| &slot.key == key && &slot.transfer_id == transfer_id)
        });
        if let Some(index) = index {
            self.slots[index] = None;
            return Ok(());
        }
        let index = self
            .retired
            .iter()
            .position(|slot| {
                slot.as_ref()
                    .is_some_and(|slot| &slot.key == key && &slot.transfer_id == transfer_id)
            })
            .ok_or(ClipboardTransferError::NotFound)?;
        self.retired[index] = None;
        Ok(())
    }

    pub(crate) fn expire(
        &mut self,
        now_ms: u64,
    ) -> [Option<(ClipboardSessionKey, CanonicalUuid)>; MAX_LIVE_SESSION_BINDINGS * 2] {
        let mut expired = std::array::from_fn(|_| None);
        for index in 0..MAX_LIVE_SESSION_BINDINGS {
            if self.slots[index].as_ref().is_some_and(|slot| {
                slot.expires_at_ms
                    .is_some_and(|deadline| now_ms >= deadline)
            }) {
                expired[index] = self.slots[index]
                    .take()
                    .map(|slot| (slot.key, slot.transfer_id));
            }
            if self.retired[index].as_ref().is_some_and(|slot| {
                slot.expires_at_ms
                    .is_some_and(|deadline| now_ms >= deadline)
            }) {
                expired[MAX_LIVE_SESSION_BINDINGS + index] = self.retired[index]
                    .take()
                    .map(|slot| (slot.key, slot.transfer_id));
            }
        }
        expired
    }

    pub(crate) fn expire_exact(
        &mut self,
        key: &ClipboardSessionKey,
        transfer_id: &CanonicalUuid,
        now_ms: u64,
    ) -> Result<(), ClipboardTransferError> {
        let expires_at = self
            .slots
            .iter()
            .flatten()
            .find(|offer| &offer.key == key && &offer.transfer_id == transfer_id)
            .and_then(|offer| offer.expires_at_ms)
            .or_else(|| {
                self.retired
                    .iter()
                    .flatten()
                    .find(|offer| &offer.key == key && &offer.transfer_id == transfer_id)
                    .and_then(|offer| offer.expires_at_ms)
            })
            .ok_or(ClipboardTransferError::NotFound)?;
        if now_ms < expires_at {
            return Err(ClipboardTransferError::NotFound);
        }
        self.settle(key, transfer_id)
    }

    pub(crate) fn clear_owner(
        &mut self,
        owner: SessionOwner,
    ) -> [Option<(ClipboardSessionKey, CanonicalUuid)>; MAX_LIVE_SESSION_BINDINGS * 2] {
        let mut removed = std::array::from_fn(|_| None);
        for index in 0..MAX_LIVE_SESSION_BINDINGS {
            if self.slots[index]
                .as_ref()
                .is_some_and(|slot| slot.key.owner == owner)
            {
                removed[index] = self.slots[index]
                    .take()
                    .map(|slot| (slot.key, slot.transfer_id));
            }
            if self.retired[index]
                .as_ref()
                .is_some_and(|slot| slot.key.owner == owner)
            {
                removed[MAX_LIVE_SESSION_BINDINGS + index] = self.retired[index]
                    .take()
                    .map(|slot| (slot.key, slot.transfer_id));
            }
        }
        removed
    }

    pub(crate) fn clear_session(
        &mut self,
        core_session_id: SessionId,
        generation: u64,
    ) -> [Option<(ClipboardSessionKey, CanonicalUuid)>; MAX_LIVE_SESSION_BINDINGS * 2] {
        let mut removed = std::array::from_fn(|_| None);
        for index in 0..MAX_LIVE_SESSION_BINDINGS {
            if self.slots[index].as_ref().is_some_and(|slot| {
                slot.key.core_session_id == core_session_id && slot.key.generation == generation
            }) {
                removed[index] = self.slots[index]
                    .take()
                    .map(|slot| (slot.key, slot.transfer_id));
            }
            if self.retired[index].as_ref().is_some_and(|slot| {
                slot.key.core_session_id == core_session_id && slot.key.generation == generation
            }) {
                removed[MAX_LIVE_SESSION_BINDINGS + index] = self.retired[index]
                    .take()
                    .map(|slot| (slot.key, slot.transfer_id));
            }
        }
        removed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cm_core::{StreamStagingBudget, application::NotificationBudget};

    fn id(value: u128) -> CanonicalUuid {
        CanonicalUuid(uuid::Uuid::from_u128(value))
    }

    fn key(generation: u64) -> ClipboardSessionKey {
        ClipboardSessionKey {
            owner: SessionOwner {
                auth_session_id: uuid::Uuid::from_u128(1),
                socket_instance: 2,
                lease_generation: 3,
            },
            wire_session_id: id(4),
            core_session_id: SessionId(5),
            generation,
        }
    }

    fn delivery(
        budget: &NotificationBudget,
        generation: u64,
        revision: u64,
        text: &str,
    ) -> NotificationDelivery {
        budget
            .prepare(AppNotification::RemoteClipboardOfferedText {
                session_id: SessionId(5),
                session_generation: generation,
                revision,
                text: std::sync::Arc::new(text.to_owned()),
            })
            .unwrap()
    }

    fn opening(envelope: &CommandEnvelope) -> PendingClipboardPaste {
        PendingClipboardPaste::new(envelope, key(7), id(20), 3, id(8), Instant::now()).unwrap()
    }

    fn paste_envelope() -> CommandEnvelope {
        CommandEnvelope {
            request_id: id(10),
            gateway_epoch: id(20),
            lease_generation: DecimalU64(3),
            session_id: cm_web_protocol::RequiredNullable(Some(id(4))),
            session_generation: cm_web_protocol::RequiredNullable(Some(DecimalU64(7))),
            expected_revision: cm_web_protocol::RequiredNullable(None),
            idempotency_id: cm_web_protocol::RequiredNullable(None),
            command: CommandDto::ClipboardPasteText { transfer_id: id(8) },
        }
    }

    #[test]
    fn paste_permit_and_ready_bind_original_owner_request_and_session() {
        let envelope = paste_envelope();
        let pending = opening(&envelope);
        let permit = pending.permit();
        assert_eq!(permit.transfer_id, id(8));
        assert_eq!(permit.request_id, Some(id(10)));
        assert_eq!(permit.kind, TransferKindDto::ClipboardText);
        assert_eq!(permit.direction, TransferDirection::BrowserToGateway);
        assert_eq!(permit.consumer, TransferConsumer::ClipboardPaste);
        assert_eq!(permit.lease_generation, 3);
        assert_eq!(permit.session.as_ref().unwrap().session_id, id(4));
        assert_eq!(permit.session.as_ref().unwrap().generation, 7);
        assert_eq!(
            pending.ready_notification(),
            cm_web_protocol::NotificationDto::ClipboardUploadReady {
                request_id: id(10),
                transfer_id: id(8),
                session_id: id(4),
                session_generation: DecimalU64(7),
            }
        );
    }

    #[test]
    fn paste_open_rejects_changed_epoch_lease_session_and_transfer() {
        let mut envelope = paste_envelope();
        envelope.gateway_epoch = id(21);
        assert!(
            PendingClipboardPaste::new(&envelope, key(7), id(20), 3, id(8), Instant::now())
                .is_none()
        );
        let mut envelope = paste_envelope();
        envelope.lease_generation = DecimalU64(9);
        assert!(
            PendingClipboardPaste::new(&envelope, key(7), id(20), 3, id(8), Instant::now())
                .is_none()
        );
        let mut envelope = paste_envelope();
        envelope.command = CommandDto::ClipboardPasteText { transfer_id: id(9) };
        assert!(
            PendingClipboardPaste::new(&envelope, key(7), id(20), 3, id(8), Instant::now())
                .is_none()
        );
        assert!(
            PendingClipboardPaste::new(&paste_envelope(), key(8), id(20), 3, id(8), Instant::now())
                .is_none()
        );
    }

    #[test]
    fn remote_offer_payload_is_bounded_separately_and_receipt_lives_until_ack() {
        let staging = StreamStagingBudget::with_limit(2 * MAX_CLIPBOARD_TEXT_BYTES);
        let notifications = NotificationBudget::with_stream_staging_budget(staging.clone());
        let mut offers = ClipboardOffers::new(staging.clone());
        let key = key(7);
        assert_eq!(
            offers.offer(key.clone(), id(30), delivery(&notifications, 7, 1, "copy"),),
            Ok(None)
        );
        let source_charge = staging.used_bytes();
        let payload = offers.payload(&key, &id(30)).unwrap();
        assert_eq!(payload.as_bytes(), b"copy");
        assert!(staging.used_bytes() > source_charge);
        offers.acknowledge(&key, &id(30)).unwrap();
        assert!(staging.used_bytes() > 0);
        drop(payload);
        assert_eq!(staging.used_bytes(), 0);
    }

    #[test]
    fn newer_revision_retires_old_receipt_until_cancel_or_ack() {
        let staging = StreamStagingBudget::with_limit(2 * MAX_CLIPBOARD_TEXT_BYTES);
        let notifications = NotificationBudget::with_stream_staging_budget(staging.clone());
        let mut offers = ClipboardOffers::new(staging);
        let key = key(7);
        assert_eq!(
            offers.offer(key.clone(), id(30), delivery(&notifications, 7, 1, "old"),),
            Ok(None)
        );
        offers.mark_queued(&key, &id(30), 1).unwrap();
        assert_eq!(
            offers.offer(key.clone(), id(31), delivery(&notifications, 7, 2, "new"),),
            Ok(Some(id(30)))
        );
        assert_eq!(offers.key_for_transfer(&id(30)), Some(key.clone()));
        assert_eq!(offers.key_for_transfer(&id(31)), Some(key.clone()));
        assert!(offers.needs_cancel(&id(30)));
        let with_both_receipts = offers.budget.used_bytes();
        assert!(with_both_receipts > 0);
        assert_eq!(offers.key_for_transfer(&id(30)), Some(key.clone()));
        offers.accepted_cancel(&key, &id(30)).unwrap();
        assert!(offers.budget.used_bytes() < with_both_receipts);
        assert_eq!(offers.key_for_transfer(&id(30)), None);
        assert_eq!(offers.key_for_transfer(&id(31)), Some(key.clone()));
        assert_eq!(offers.payload(&key, &id(31)).unwrap().as_bytes(), b"new");
    }

    #[test]
    fn fully_sent_offer_ack_survives_revision_replacement_and_expiry_is_aligned() {
        use cm_web_protocol::{
            TransferEndpoint, TransferRegistry, TransferSocketContext, transfer::TransferProgress,
        };

        let staging = StreamStagingBudget::with_limit(2 * MAX_CLIPBOARD_TEXT_BYTES);
        let notifications = NotificationBudget::with_stream_staging_budget(staging.clone());
        let mut offers = ClipboardOffers::new(staging);
        let key = key(7);
        let epoch = id(40);
        let mut gateway = TransferRegistry::new();
        let mut browser = TransferRegistry::new();
        let gateway_socket = gateway
            .open_connection(TransferSocketContext {
                endpoint: TransferEndpoint::Gateway,
                gateway_epoch: epoch.clone(),
                lease_generation: key.owner.lease_generation,
            })
            .unwrap();
        let browser_socket = browser
            .open_connection(TransferSocketContext {
                endpoint: TransferEndpoint::Browser,
                gateway_epoch: epoch,
                lease_generation: key.owner.lease_generation,
            })
            .unwrap();
        let now_ms = 10_000;
        let transfer_id = id(30);
        offers
            .offer(
                key.clone(),
                transfer_id.clone(),
                delivery(&notifications, 7, 1, "old"),
            )
            .unwrap();
        offers
            .arm_permit_deadline(&key, &transfer_id, now_ms)
            .unwrap();
        let permit = offers
            .permit_for(&key, &transfer_id)
            .expect("the exact offered transfer has a permit");
        let payload = offers.payload(&key, &transfer_id).unwrap();
        gateway
            .queue_outbound_owned(gateway_socket, permit.clone(), payload, now_ms)
            .unwrap();
        browser
            .register_permit(browser_socket, permit, now_ms)
            .unwrap();
        offers.mark_queued(&key, &transfer_id, 1).unwrap();

        let record = gateway
            .prepare_outbound_record(gateway_socket, transfer_id.clone(), now_ms + 1)
            .unwrap();
        let mut bytes = gateway.outbound_record_bytes(&record).to_vec();
        gateway.outbound_record_sent(record, now_ms + 1).unwrap();
        assert_eq!(
            browser
                .receive_binary(
                    browser_socket,
                    TransferDirection::GatewayToBrowser,
                    &mut bytes,
                    now_ms + 1,
                )
                .unwrap(),
            TransferProgress::AckRequired
        );
        offers.record_chunk_sent(&transfer_id).unwrap();

        assert_eq!(
            offers
                .offer(key.clone(), id(31), delivery(&notifications, 7, 2, "new"),)
                .unwrap(),
            Some(transfer_id.clone())
        );
        assert!(!offers.needs_cancel(&transfer_id));

        let ack = browser
            .prepare_ack(browser_socket, transfer_id.clone(), now_ms + 3)
            .unwrap();
        let mut ack_bytes = browser.outbound_record_bytes(&ack).to_vec();
        browser.outbound_record_sent(ack, now_ms + 3).unwrap();
        assert_eq!(
            gateway
                .receive_binary(
                    gateway_socket,
                    TransferDirection::BrowserToGateway,
                    &mut ack_bytes,
                    now_ms + 4,
                )
                .unwrap(),
            TransferProgress::Acknowledged
        );
        offers.acknowledge(&key, &transfer_id).unwrap();
        assert_eq!(offers.payload(&key, &id(31)).unwrap().as_bytes(), b"new");

        // Both owner and protocol expiries use the identical creation tick and
        // 30-second TTL, so maintenance never releases a source receipt while
        // its exact permit can still accept an ACK.
        let expiry_id = id(32);
        let expiry_time = 20_000;
        offers
            .offer(
                key.clone(),
                expiry_id.clone(),
                delivery(&notifications, 7, 3, "expiry"),
            )
            .unwrap();
        offers
            .arm_permit_deadline(&key, &expiry_id, expiry_time)
            .unwrap();
        let expiry_permit = offers.permit_for(&key, &expiry_id).unwrap();
        gateway
            .queue_outbound_owned(
                gateway_socket,
                expiry_permit.clone(),
                offers.payload(&key, &expiry_id).unwrap(),
                expiry_time,
            )
            .unwrap();
        browser
            .register_permit(browser_socket, expiry_permit, expiry_time)
            .unwrap();
        let deadline = expiry_time + cm_web_protocol::PERMIT_TTL_MS;
        let registry_expired = gateway.expire_socket(gateway_socket, deadline).unwrap();
        let peer_expired = browser.expire_socket(browser_socket, deadline).unwrap();
        assert!(registry_expired.iter().any(|event| {
            event.transfer_id == expiry_id
                && event.kind == TransferKindDto::ClipboardText
                && event.consumer == TransferConsumer::RemoteClipboardOffer
        }));
        assert!(
            peer_expired
                .iter()
                .any(|event| event.transfer_id == expiry_id)
        );
        offers
            .expire_exact(&key, &expiry_id, deadline)
            .expect("the exact WIRE expiry settles its matching owner receipt");
        assert!(offers.expire(deadline).iter().all(Option::is_none));
        assert!(offers.key_for_transfer(&expiry_id).is_none());
    }

    #[test]
    fn stale_invalid_expired_and_owner_teardown_release_offer_receipts() {
        let staging = StreamStagingBudget::with_limit(2 * MAX_CLIPBOARD_TEXT_BYTES);
        let notifications = NotificationBudget::with_stream_staging_budget(staging.clone());
        let mut offers = ClipboardOffers::new(staging.clone());
        let key = key(7);
        let now = 5_000;
        offers
            .offer(key.clone(), id(30), delivery(&notifications, 7, 2, "valid"))
            .unwrap();
        let valid_source_charge = staging.used_bytes();
        assert_eq!(
            offers.offer(key.clone(), id(31), delivery(&notifications, 7, 1, "stale"),),
            Err(ClipboardTransferError::Stale)
        );
        assert_eq!(staging.used_bytes(), valid_source_charge);
        assert_eq!(
            offers.offer(key.clone(), id(32), delivery(&notifications, 8, 3, "wrong"),),
            Err(ClipboardTransferError::InvalidOffer)
        );
        assert_eq!(staging.used_bytes(), valid_source_charge);
        // Core's credited producer rejects NUL before it can create a
        // NotificationDelivery, so the gateway's defensive check is not a
        // reachable notification-path fixture.
        assert!(
            notifications
                .prepare(AppNotification::RemoteClipboardOfferedText {
                    session_id: SessionId(5),
                    session_generation: 7,
                    revision: 3,
                    text: std::sync::Arc::new("bad\0text".to_owned()),
                })
                .is_err()
        );
        assert_eq!(staging.used_bytes(), valid_source_charge);
        offers.arm_permit_deadline(&key, &id(30), now).unwrap();
        let expired = offers.expire(now + cm_web_protocol::PERMIT_TTL_MS);
        assert_eq!(expired[0].as_ref().unwrap().1, id(30));
        assert_eq!(staging.used_bytes(), 0);
        assert!(
            offers
                .offer(key.clone(), id(34), delivery(&notifications, 7, 4, "again"),)
                .is_ok()
        );
        let cleared = offers.clear_owner(key.owner);
        assert_eq!(cleared[0].as_ref().unwrap().1, id(34));
        assert_eq!(staging.used_bytes(), 0);
    }

    #[test]
    fn offer_budget_failure_occurs_before_payload_copy() {
        let staging = StreamStagingBudget::with_limit(0);
        let notifications = NotificationBudget::new();
        let mut offers = ClipboardOffers::new(staging);
        let key = key(7);
        offers
            .offer(key.clone(), id(30), delivery(&notifications, 7, 1, "text"))
            .unwrap();
        assert_eq!(
            offers.payload(&key, &id(30)).unwrap_err(),
            ClipboardTransferError::ResourceLimit
        );
    }

    #[test]
    fn paste_expiry_is_absolute_and_bounded() {
        let now = Instant::now();
        let pending =
            PendingClipboardPaste::new(&paste_envelope(), key(7), id(20), 3, id(8), now).unwrap();
        assert!(!pending.is_expired(now + CLIPBOARD_TTL - Duration::from_millis(1)));
        assert!(pending.is_expired(now + CLIPBOARD_TTL));
    }
}
