//! Credited full-surface producer for the browser terminal transfer path.
//!
//! A single registry is owned by the gateway's process-level session actor.
//! The eight fixed session slots match that actor's fixed cardinality. The
//! supplied staging ledger must be the process-wide native-gateway budget;
//! this module never creates an implicit budget or broadcasts a surface.

use std::{
    array,
    time::{Duration, Instant},
};

use crate::session_registry::{SessionAlias, SessionOwner};
use cm_core::application::NotificationDelivery;
use cm_core::{
    AppNotification, Cell, Color, CursorShape as CoreCursorShape, GridSnapshot, SessionId,
    StagingCredit, StreamStagingBudget, StreamStagingBudgetError,
};
use cm_web_protocol::{
    CanonicalUuid, MAX_TERMINAL_COLS, MAX_TERMINAL_GRAPHEME_BYTES, MAX_TERMINAL_ROWS,
    MAX_TERMINAL_SNAPSHOT_BYTES, TerminalCellRef, TerminalColor, TerminalSnapshotError,
    TerminalSnapshotHeader, encode_terminal_snapshot_borrowed,
};
use uuid::Uuid;

const MAX_SESSIONS: usize = 8;
const ACK_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_RESYNC_FAILURES: u8 = 3;
const TERMINAL_HEADER_BYTES: usize = cm_web_protocol::TERMINAL_SNAPSHOT_HEADER_BYTES;
const TERMINAL_CELL_HEADER_BYTES: usize = 14;

/// Gateway identity for the exact authenticated socket which owns a session.
/// The HTTP/bridge caller passes the crate-private gateway `SessionOwner`
/// fields unchanged, followed by its exact wire binding.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct TerminalSessionKey {
    pub(crate) auth_session_id: Uuid,
    pub(crate) socket_instance: u64,
    pub(crate) lease_generation: u64,
    pub(crate) wire_session_id: CanonicalUuid,
    pub(crate) session_generation: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TerminalStreamError {
    Capacity,
    DuplicateSession,
    UnknownSession,
    StaleGeneration,
    SequenceExhausted,
    InvalidSurface,
    ResourceLimit,
    BudgetExceeded,
    NotReady,
    TransferMismatch,
    Closed,
    BudgetMismatch,
}

/// Payload handoff for `TransferRegistry::queue_outbound_owned`.
///
/// The bytes are moved exactly once. The credit represents that exact Vec's
/// actual capacity and moves with it into the transfer permit. The native
/// snapshot has a separate receipt-held credit for its own body capacity.
#[derive(Debug)]
pub(crate) struct TerminalTransferPayload {
    pub(crate) bytes: Vec<u8>,
    pub(crate) credit: StagingCredit,
}

impl TerminalTransferPayload {
    #[cfg(test)]
    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub(crate) fn into_parts(self) -> (Vec<u8>, StagingCredit) {
        (self.bytes, self.credit)
    }
}

impl TerminalSessionKey {
    fn is_owned_by(&self, owner: SessionOwner) -> bool {
        self.auth_session_id == owner.auth_session_id
            && self.socket_instance == owner.socket_instance
            && self.lease_generation == owner.lease_generation
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TerminalAnnouncement {
    pub(crate) key: TerminalSessionKey,
    pub(crate) surface_sequence: u64,
    pub(crate) transfer_id: CanonicalUuid,
}

/// Actions are descriptions for the gateway owner to perform through its
/// actual session actor and transfer registry ports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TerminalRecoveryAction {
    CancelTransfer {
        key: TerminalSessionKey,
        transfer_id: CanonicalUuid,
    },
    ResyncSurface {
        session_id: SessionId,
        generation: u64,
    },
    CancelSession {
        session_id: SessionId,
        generation: u64,
    },
}

struct PendingSurface {
    sequence: u64,
    transfer_id: CanonicalUuid,
    payload: Option<TerminalTransferPayload>,
    /// The C1 receipt is retained until the exact transfer ACK is validated.
    _receipt: Option<NotificationDelivery>,
    /// Clone of the receipt's identity-deduplicated path credit for the exact
    /// immutable surface Arc. It keeps that body charge paired with this
    /// pending surface without reserving the same allocation a second time.
    _source_credit: StagingCredit,
    announced_at: Option<Instant>,
    queued: bool,
    cancel_requested: bool,
}

struct SessionSlot {
    key: TerminalSessionKey,
    session_id: SessionId,
    last_sequence: u64,
    failures: u8,
    closed: bool,
    in_flight: Option<PendingSurface>,
    latest: Option<PendingSurface>,
}

/// Process-wide bounded staging owner for terminal surfaces. Construct it
/// with one clone of the path owner's `StreamStagingBudget::native_gateway()`.
pub(crate) struct TerminalStreamRegistry {
    budget: StreamStagingBudget,
    slots: [Option<SessionSlot>; MAX_SESSIONS],
    round_robin: usize,
}

impl TerminalStreamRegistry {
    pub(crate) fn new(budget: StreamStagingBudget) -> Self {
        Self {
            budget,
            slots: array::from_fn(|_| None),
            round_robin: 0,
        }
    }

    pub(crate) fn binding_count(&self) -> usize {
        self.slots.iter().flatten().count()
    }

    /// Bind one actor-backed native generation to its exact socket/wire key.
    pub(crate) fn register(
        &mut self,
        key: TerminalSessionKey,
        session_id: SessionId,
    ) -> Result<(), TerminalStreamError> {
        if self.find(&key).is_some() {
            return Err(TerminalStreamError::DuplicateSession);
        }
        let slot = self
            .slots
            .iter_mut()
            .find(|slot| slot.is_none())
            .ok_or(TerminalStreamError::Capacity)?;
        *slot = Some(SessionSlot {
            key,
            session_id,
            last_sequence: 0,
            failures: 0,
            closed: false,
            in_flight: None,
            latest: None,
        });
        Ok(())
    }

    /// Transfer an existing stream to the new exact socket lease. Old in-flight
    /// ACK state is discarded; the bounded latest surface is retained for the
    /// replacement owner to send under a fresh transfer.
    pub(crate) fn rebind_retained(
        &mut self,
        alias: SessionAlias,
    ) -> Result<(), TerminalStreamError> {
        let index = self
            .slots
            .iter()
            .position(|slot| {
                slot.as_ref().is_some_and(|slot| {
                    slot.session_id == alias.core_id
                        && slot.key.wire_session_id.0 == alias.wire_id
                        && slot.key.session_generation == alias.generation
                        && slot.key.auth_session_id == alias.owner.auth_session_id
                })
            })
            .ok_or(TerminalStreamError::UnknownSession)?;
        let slot = self.slots[index].as_mut().expect("found occupied slot");
        slot.key.socket_instance = alias.owner.socket_instance;
        slot.key.lease_generation = alias.owner.lease_generation;
        slot.in_flight = None;
        slot.closed = false;
        slot.failures = 0;
        Ok(())
    }

    pub(crate) fn can_rebind_retained(&self, alias: SessionAlias) -> bool {
        self.slots.iter().flatten().any(|slot| {
            slot.session_id == alias.core_id
                && slot.key.wire_session_id.0 == alias.wire_id
                && slot.key.session_generation == alias.generation
                && slot.key.auth_session_id == alias.owner.auth_session_id
                && !slot.closed
        })
    }

    /// Retain a full surface from the exact native generation. There is one
    /// in-flight surface and one replaceable latest surface per registered
    /// session; replacing latest drops its receipt and staging credit.
    pub(crate) fn enqueue(
        &mut self,
        key: &TerminalSessionKey,
        transfer_id: CanonicalUuid,
        delivery: NotificationDelivery,
    ) -> Result<(), TerminalStreamError> {
        let index = self.find(key).ok_or(TerminalStreamError::UnknownSession)?;
        let slot = self.slots[index].as_mut().expect("found occupied slot");
        if slot.closed {
            return Err(TerminalStreamError::Closed);
        }
        let Some(sequence) = slot.last_sequence.checked_add(1) else {
            // Stop producing immediately. The caller maps this typed error to
            // native session cancellation and uses `close` to cancel any
            // transfer that was already in flight.
            slot.closed = true;
            slot.latest.take();
            return Err(TerminalStreamError::SequenceExhausted);
        };
        let (session_id, generation) = match delivery.notification() {
            AppNotification::TerminalSurface {
                session_id,
                session_generation,
                ..
            } => (*session_id, *session_generation),
            _ => return Err(TerminalStreamError::InvalidSurface),
        };
        if session_id != slot.session_id || generation != key.session_generation {
            return Err(TerminalStreamError::StaleGeneration);
        }
        if slot
            .in_flight
            .as_ref()
            .is_some_and(|pending| pending.transfer_id == transfer_id)
            || slot
                .latest
                .as_ref()
                .is_some_and(|pending| pending.transfer_id == transfer_id)
        {
            return Err(TerminalStreamError::TransferMismatch);
        }

        // A superseded latest receipt must release before reserving its
        // replacement, or the shared path budget can spuriously reject it.
        if slot.in_flight.is_some() {
            slot.latest.take();
        }
        let source_credit = delivery
            .staging_credit()
            .filter(|credit| credit.belongs_to(&self.budget))
            .ok_or(TerminalStreamError::BudgetMismatch)?;
        let payload = match delivery.notification() {
            AppNotification::TerminalSurface { surface, .. } => {
                encode_grid_snapshot(&self.budget, surface)?
            }
            _ => return Err(TerminalStreamError::InvalidSurface),
        };
        let pending = PendingSurface {
            sequence,
            transfer_id,
            payload: Some(payload),
            _receipt: Some(delivery),
            _source_credit: source_credit,
            announced_at: None,
            queued: false,
            cancel_requested: false,
        };
        slot.last_sequence = sequence;
        if slot.in_flight.is_none() {
            slot.in_flight = Some(pending);
        } else {
            slot.latest = Some(pending);
        }
        Ok(())
    }

    /// Return the next unsent control announcement in round-robin order.
    /// The caller must invoke `announcement_sent` only after its actual
    /// awaited WebSocket write succeeds.
    pub(crate) fn next_announcement_for_owner(
        &mut self,
        owner: SessionOwner,
    ) -> Option<TerminalAnnouncement> {
        for step in 0..MAX_SESSIONS {
            let index = (self.round_robin + step) % MAX_SESSIONS;
            let Some(slot) = self.slots[index].as_ref() else {
                continue;
            };
            if !slot.key.is_owned_by(owner) {
                continue;
            }
            let Some(pending) = slot.in_flight.as_ref() else {
                continue;
            };
            if slot.closed || pending.announced_at.is_some() {
                continue;
            }
            self.round_robin = (index + 1) % MAX_SESSIONS;
            return Some(TerminalAnnouncement {
                key: slot.key.clone(),
                surface_sequence: pending.sequence,
                transfer_id: pending.transfer_id.clone(),
            });
        }
        None
    }

    /// Whether this exact socket owner must close to settle a transfer whose
    /// cancellation has been requested. A WIRE2 Cancel write alone is not a
    /// settlement; only the transfer registry's release callback clears it.
    #[cfg(test)]
    pub(crate) fn has_pending_cancel_for_owner(&self, owner: SessionOwner) -> bool {
        self.slots.iter().flatten().any(|slot| {
            slot.key.is_owned_by(owner)
                && slot
                    .in_flight
                    .as_ref()
                    .is_some_and(|pending| pending.cancel_requested)
        })
    }

    /// Exact queued transfers for which this socket owner must send WIRE2
    /// CANCEL. The caller waits for validated peer CANCEL (or actual socket
    /// teardown) before settling the transfer permit and releasing its credit.
    pub(crate) fn pending_cancellations_for_owner(
        &self,
        owner: SessionOwner,
    ) -> Vec<TerminalRecoveryAction> {
        let mut actions = Vec::with_capacity(MAX_SESSIONS);
        for slot in self.slots.iter().flatten() {
            if !slot.key.is_owned_by(owner) {
                continue;
            }
            let Some(pending) = slot.in_flight.as_ref() else {
                continue;
            };
            if !pending.cancel_requested || !pending.queued {
                continue;
            }
            actions.push(TerminalRecoveryAction::CancelTransfer {
                key: slot.key.clone(),
                transfer_id: pending.transfer_id.clone(),
            });
        }
        actions
    }

    /// Start the ACK deadline after the notification really reaches the peer.
    pub(crate) fn announcement_sent(
        &mut self,
        announcement: &TerminalAnnouncement,
        now: Instant,
    ) -> Result<(), TerminalStreamError> {
        let slot = self
            .slot_mut(&announcement.key)
            .ok_or(TerminalStreamError::UnknownSession)?;
        let pending = slot
            .in_flight
            .as_mut()
            .ok_or(TerminalStreamError::NotReady)?;
        if slot.closed || pending.cancel_requested {
            return Err(TerminalStreamError::Closed);
        }
        if pending.sequence != announcement.surface_sequence
            || pending.transfer_id != announcement.transfer_id
            || pending.announced_at.is_some()
        {
            return Err(TerminalStreamError::TransferMismatch);
        }
        pending.announced_at = Some(now);
        Ok(())
    }

    /// Move the encoded Vec into the transfer registry. Its credit and C1
    /// receipt remain retained here until the exact transfer ACK/cancel result.
    pub(crate) fn take_transfer_payload(
        &mut self,
        key: &TerminalSessionKey,
        transfer_id: &CanonicalUuid,
    ) -> Result<TerminalTransferPayload, TerminalStreamError> {
        let slot = self
            .slot_mut(key)
            .ok_or(TerminalStreamError::UnknownSession)?;
        if slot.closed {
            return Err(TerminalStreamError::Closed);
        }
        let pending = slot
            .in_flight
            .as_mut()
            .ok_or(TerminalStreamError::NotReady)?;
        if pending.cancel_requested {
            return Err(TerminalStreamError::Closed);
        }
        if pending.announced_at.is_none() || &pending.transfer_id != transfer_id || pending.queued {
            return Err(TerminalStreamError::TransferMismatch);
        }
        pending.queued = true;
        pending.payload.take().ok_or(TerminalStreamError::NotReady)
    }

    /// Settle a surface only after `TransferRegistry` returns `Acknowledged`.
    pub(crate) fn acknowledged(
        &mut self,
        key: &TerminalSessionKey,
        transfer_id: &CanonicalUuid,
        now: Instant,
    ) -> Result<Option<TerminalRecoveryAction>, TerminalStreamError> {
        let slot = self
            .slot_mut(key)
            .ok_or(TerminalStreamError::UnknownSession)?;
        let pending = slot
            .in_flight
            .as_ref()
            .ok_or(TerminalStreamError::NotReady)?;
        if !pending.queued || &pending.transfer_id != transfer_id {
            return Err(TerminalStreamError::TransferMismatch);
        }
        let Some(announced_at) = pending.announced_at else {
            return Err(TerminalStreamError::NotReady);
        };
        let cancel_requested = pending.cancel_requested;
        slot.in_flight.take();
        if slot.closed || cancel_requested {
            if !slot.closed {
                Self::promote_latest(slot);
            }
            return Ok(None);
        }
        if now.saturating_duration_since(announced_at) >= ACK_TIMEOUT {
            slot.failures = slot.failures.saturating_add(1);
            if slot.failures >= MAX_RESYNC_FAILURES {
                slot.closed = true;
                slot.latest.take();
                return Ok(Some(TerminalRecoveryAction::CancelSession {
                    session_id: slot.session_id,
                    generation: slot.key.session_generation,
                }));
            }
            Self::promote_latest(slot);
            return Ok(Some(TerminalRecoveryAction::ResyncSurface {
                session_id: slot.session_id,
                generation: slot.key.session_generation,
            }));
        }
        slot.failures = 0;
        Self::promote_latest(slot);
        Ok(None)
    }

    /// Settle a payload whose move-only queue operation was rejected before a
    /// transfer permit became live. The caller must have dropped the consumed
    /// `TransferPayload` first so its staging guard has released.
    pub(crate) fn transfer_rejected(
        &mut self,
        key: &TerminalSessionKey,
        transfer_id: &CanonicalUuid,
    ) -> Result<Option<TerminalRecoveryAction>, TerminalStreamError> {
        let slot = self
            .slot_mut(key)
            .ok_or(TerminalStreamError::UnknownSession)?;
        let pending = slot
            .in_flight
            .as_ref()
            .ok_or(TerminalStreamError::NotReady)?;
        if !pending.queued || pending.payload.is_some() || &pending.transfer_id != transfer_id {
            return Err(TerminalStreamError::TransferMismatch);
        }
        let cancel_requested = pending.cancel_requested;
        slot.in_flight.take();
        if slot.closed || cancel_requested {
            return Ok(None);
        }
        slot.failures = slot.failures.saturating_add(1);
        if slot.failures >= MAX_RESYNC_FAILURES {
            slot.closed = true;
            slot.latest.take();
            Ok(Some(TerminalRecoveryAction::CancelSession {
                session_id: slot.session_id,
                generation: slot.key.session_generation,
            }))
        } else {
            Self::promote_latest(slot);
            Ok(Some(TerminalRecoveryAction::ResyncSurface {
                session_id: slot.session_id,
                generation: slot.key.session_generation,
            }))
        }
    }

    /// Record the transfer registry's actual cancellation/close settlement.
    /// This is the only timeout path which releases the in-flight receipt.
    pub(crate) fn transfer_cancelled(
        &mut self,
        key: &TerminalSessionKey,
        transfer_id: &CanonicalUuid,
    ) -> Result<(), TerminalStreamError> {
        let slot = self
            .slot_mut(key)
            .ok_or(TerminalStreamError::UnknownSession)?;
        let pending = slot
            .in_flight
            .as_ref()
            .ok_or(TerminalStreamError::NotReady)?;
        if (!pending.cancel_requested && !slot.closed) || &pending.transfer_id != transfer_id {
            return Err(TerminalStreamError::TransferMismatch);
        }
        slot.in_flight.take();
        if !slot.closed {
            Self::promote_latest(slot);
        }
        Ok(())
    }

    /// Settle a peer-initiated cancellation only after the transfer registry
    /// validates it and releases the exact queued payload permit. If this
    /// generation is still live, return the same bounded resync/close action
    /// used for a rejected transfer.
    pub(crate) fn peer_transfer_cancelled(
        &mut self,
        key: &TerminalSessionKey,
        transfer_id: &CanonicalUuid,
    ) -> Result<Option<TerminalRecoveryAction>, TerminalStreamError> {
        let slot = self
            .slot_mut(key)
            .ok_or(TerminalStreamError::UnknownSession)?;
        let pending = slot
            .in_flight
            .as_ref()
            .ok_or(TerminalStreamError::NotReady)?;
        if !pending.queued || pending.payload.is_some() || &pending.transfer_id != transfer_id {
            return Err(TerminalStreamError::TransferMismatch);
        }
        slot.in_flight.take();
        if slot.closed {
            return Ok(None);
        }
        slot.failures = slot.failures.saturating_add(1);
        if slot.failures >= MAX_RESYNC_FAILURES {
            slot.closed = true;
            slot.latest.take();
            Ok(Some(TerminalRecoveryAction::CancelSession {
                session_id: slot.session_id,
                generation: slot.key.session_generation,
            }))
        } else {
            Self::promote_latest(slot);
            Ok(Some(TerminalRecoveryAction::ResyncSurface {
                session_id: slot.session_id,
                generation: slot.key.session_generation,
            }))
        }
    }

    /// Settle an exact terminal transfer after the WIRE2 registry expires and
    /// releases its permit. A cancellation already requested by this producer
    /// has already charged its failure and returned recovery actions, so this
    /// callback only releases that receipt and promotes the newest live
    /// surface. A spontaneous expiry counts as one failed delivery.
    pub(crate) fn transfer_expired(
        &mut self,
        key: &TerminalSessionKey,
        transfer_id: &CanonicalUuid,
    ) -> Result<Option<TerminalRecoveryAction>, TerminalStreamError> {
        let slot = self
            .slot_mut(key)
            .ok_or(TerminalStreamError::UnknownSession)?;
        let pending = slot
            .in_flight
            .as_ref()
            .ok_or(TerminalStreamError::NotReady)?;
        if !pending.queued || pending.payload.is_some() || &pending.transfer_id != transfer_id {
            return Err(TerminalStreamError::TransferMismatch);
        }
        let cancel_requested = pending.cancel_requested;
        slot.in_flight.take();
        if slot.closed || cancel_requested {
            if !slot.closed {
                Self::promote_latest(slot);
            }
            return Ok(None);
        }
        slot.failures = slot.failures.saturating_add(1);
        if slot.failures >= MAX_RESYNC_FAILURES {
            slot.closed = true;
            slot.latest.take();
            Ok(Some(TerminalRecoveryAction::CancelSession {
                session_id: slot.session_id,
                generation: slot.key.session_generation,
            }))
        } else {
            Self::promote_latest(slot);
            Ok(Some(TerminalRecoveryAction::ResyncSurface {
                session_id: slot.session_id,
                generation: slot.key.session_generation,
            }))
        }
    }

    /// Mark one exact generation closed and return the transfer cancellation
    /// the gateway must execute before dropping a queued payload's credit.
    pub(crate) fn close(
        &mut self,
        key: &TerminalSessionKey,
    ) -> Result<Option<TerminalRecoveryAction>, TerminalStreamError> {
        let slot = self
            .slot_mut(key)
            .ok_or(TerminalStreamError::UnknownSession)?;
        slot.closed = true;
        slot.latest.take();
        if slot
            .in_flight
            .as_ref()
            .is_some_and(|pending| !pending.queued)
        {
            // The encoded payload and notification are still private to this
            // registry, so no TransferRegistry permit can refer to them.
            slot.in_flight.take();
            return Ok(None);
        }
        let Some(pending) = slot.in_flight.as_mut() else {
            return Ok(None);
        };
        if pending.cancel_requested {
            return Ok(None);
        }
        pending.cancel_requested = true;
        Ok(Some(TerminalRecoveryAction::CancelTransfer {
            key: slot.key.clone(),
            transfer_id: pending.transfer_id.clone(),
        }))
    }

    /// Remove a closed session after its transfer permit has been settled.
    pub(crate) fn unregister(
        &mut self,
        key: &TerminalSessionKey,
    ) -> Result<(), TerminalStreamError> {
        let index = self.find(key).ok_or(TerminalStreamError::UnknownSession)?;
        let slot = self.slots[index].as_ref().expect("found occupied slot");
        if !slot.closed || slot.in_flight.is_some() {
            return Err(TerminalStreamError::NotReady);
        }
        self.slots[index] = None;
        Ok(())
    }

    /// Poll timed-out sessions owned by this exact authenticated socket at most
    /// once. Other owners' deadlines remain untouched for their own socket
    /// service loop.
    pub(crate) fn timeouts_for_owner(
        &mut self,
        owner: SessionOwner,
        now: Instant,
    ) -> Vec<TerminalRecoveryAction> {
        let mut actions = Vec::with_capacity(MAX_SESSIONS * 2);
        for slot in self.slots.iter_mut().flatten() {
            if !slot.key.is_owned_by(owner) {
                continue;
            }
            let Some(pending) = slot.in_flight.as_mut() else {
                continue;
            };
            let Some(sent_at) = pending.announced_at else {
                continue;
            };
            if pending.cancel_requested || now.saturating_duration_since(sent_at) < ACK_TIMEOUT {
                continue;
            }
            pending.cancel_requested = true;
            slot.failures = slot.failures.saturating_add(1);
            actions.push(TerminalRecoveryAction::CancelTransfer {
                key: slot.key.clone(),
                transfer_id: pending.transfer_id.clone(),
            });
            if slot.failures >= MAX_RESYNC_FAILURES {
                slot.closed = true;
                slot.latest.take();
                actions.push(TerminalRecoveryAction::CancelSession {
                    session_id: slot.session_id,
                    generation: slot.key.session_generation,
                });
            } else {
                actions.push(TerminalRecoveryAction::ResyncSurface {
                    session_id: slot.session_id,
                    generation: slot.key.session_generation,
                });
            }
        }
        actions
    }

    fn promote_latest(slot: &mut SessionSlot) {
        if !slot.closed {
            slot.in_flight = slot.latest.take();
        }
    }

    fn find(&self, key: &TerminalSessionKey) -> Option<usize> {
        self.slots
            .iter()
            .position(|slot| slot.as_ref().is_some_and(|slot| &slot.key == key))
    }

    fn slot_mut(&mut self, key: &TerminalSessionKey) -> Option<&mut SessionSlot> {
        self.slots
            .iter_mut()
            .flatten()
            .find(|slot| &slot.key == key)
    }
}

fn encode_grid_snapshot(
    budget: &StreamStagingBudget,
    grid: &GridSnapshot,
) -> Result<TerminalTransferPayload, TerminalStreamError> {
    let upper_bound = snapshot_upper_bound(grid)?;
    let mut reservation = budget.try_reserve(upper_bound).map_err(map_budget_error)?;
    let header = TerminalSnapshotHeader {
        owner_content_revision: cm_web_protocol::DecimalU64(grid.owner_content_revision.get()),
        rows: grid.size.rows,
        cols: grid.size.cols,
        cursor_row: grid.cursor.row,
        cursor_col: grid.cursor.col,
        cursor_shape: map_cursor_shape(grid.cursor.shape),
        cursor_visible: grid.cursor.visible,
        mouse_tracking: grid.mouse_tracking,
        scrollback_len: grid.scrollback_len,
        scroll_offset: grid.scroll_offset,
    };
    let bytes = encode_terminal_snapshot_borrowed(header, grid.cells.len(), |index| {
        grid.cells.get(index).map(map_cell)
    })
    .map_err(map_codec_error)?;
    reservation
        .reconcile(bytes.capacity())
        .map_err(map_budget_error)?;
    let credit = reservation.commit();
    Ok(TerminalTransferPayload { bytes, credit })
}

fn snapshot_upper_bound(grid: &GridSnapshot) -> Result<usize, TerminalStreamError> {
    let rows = grid.size.rows;
    let cols = grid.size.cols;
    if rows == 0 || rows > MAX_TERMINAL_ROWS || cols == 0 || cols > MAX_TERMINAL_COLS {
        return Err(TerminalStreamError::InvalidSurface);
    }
    if grid.cells.len() != grid.size.cell_count()
        || grid.cursor.row >= rows
        || grid.cursor.col >= cols
        || grid.scroll_offset > grid.scrollback_len
    {
        return Err(TerminalStreamError::InvalidSurface);
    }
    let mut total = TERMINAL_HEADER_BYTES;
    for cell in &grid.cells {
        if cell.grapheme.len() > MAX_TERMINAL_GRAPHEME_BYTES
            || cell.attrs.bits() & !0x00ff != 0
            || !matches!(cell.width, 1 | 2)
        {
            return Err(TerminalStreamError::InvalidSurface);
        }
        total = total
            .checked_add(TERMINAL_CELL_HEADER_BYTES)
            .and_then(|n| n.checked_add(cell.grapheme.len()))
            .ok_or(TerminalStreamError::ResourceLimit)?;
        if total > MAX_TERMINAL_SNAPSHOT_BYTES {
            return Err(TerminalStreamError::ResourceLimit);
        }
    }
    Ok(total)
}

fn map_cell(cell: &Cell) -> TerminalCellRef<'_> {
    TerminalCellRef {
        foreground: map_color(cell.fg),
        background: map_color(cell.bg),
        attributes: cell.attrs.bits(),
        width: cell.width,
        grapheme: &cell.grapheme,
    }
}

fn map_color(color: Color) -> TerminalColor {
    match color {
        Color::Default => TerminalColor::Default,
        Color::Palette(index) => TerminalColor::Palette(index),
        Color::Rgb { r, g, b } => TerminalColor::Rgb {
            red: r,
            green: g,
            blue: b,
        },
    }
}

fn map_cursor_shape(shape: CoreCursorShape) -> cm_web_protocol::CursorShape {
    match shape {
        CoreCursorShape::Block => cm_web_protocol::CursorShape::Block,
        CoreCursorShape::Underline => cm_web_protocol::CursorShape::Underline,
        CoreCursorShape::Bar => cm_web_protocol::CursorShape::Bar,
    }
}

fn map_budget_error(_: StreamStagingBudgetError) -> TerminalStreamError {
    TerminalStreamError::BudgetExceeded
}

fn map_codec_error(error: TerminalSnapshotError) -> TerminalStreamError {
    match error {
        TerminalSnapshotError::MessageTooLarge
        | TerminalSnapshotError::GraphemeTooLarge
        | TerminalSnapshotError::DecodedCapacityExceeded
        | TerminalSnapshotError::LengthOverflow => TerminalStreamError::ResourceLimit,
        _ => TerminalStreamError::InvalidSurface,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use cm_core::application::NotificationBudget;
    use cm_core::terminal::TerminalEngine;
    use cm_core::{
        AppNotification, CellAttrs, CursorState, StagedArc, TerminalContentRevision,
        TerminalOptions, TerminalSize,
    };
    use cm_web_protocol::{
        CursorShape, TerminalCell, TerminalColor, TerminalSnapshot, decode_terminal_snapshot,
        encode_terminal_snapshot,
    };
    use std::num::NonZeroU64;
    use std::sync::Arc;

    fn key(socket_instance: u64, generation: u64) -> TerminalSessionKey {
        TerminalSessionKey {
            auth_session_id: Uuid::from_u128(0x101),
            socket_instance,
            lease_generation: 9,
            wire_session_id: CanonicalUuid(Uuid::from_u128(0x202 + socket_instance as u128)),
            session_generation: generation,
        }
    }

    fn owner(key: &TerminalSessionKey) -> SessionOwner {
        SessionOwner {
            auth_session_id: key.auth_session_id,
            socket_instance: key.socket_instance,
            lease_generation: key.lease_generation,
        }
    }

    fn grid() -> GridSnapshot {
        let mut attrs = CellAttrs::empty();
        attrs.insert(CellAttrs::BOLD);
        attrs.insert(CellAttrs::ITALIC);
        GridSnapshot {
            owner_content_revision: TerminalContentRevision::new(NonZeroU64::new(1).unwrap()),
            size: TerminalSize { rows: 2, cols: 2 },
            cells: vec![
                Cell {
                    grapheme: "A".to_owned(),
                    fg: Color::Palette(5),
                    bg: Color::Rgb { r: 9, g: 8, b: 7 },
                    attrs,
                    width: 1,
                },
                Cell {
                    grapheme: "界".to_owned(),
                    fg: Color::Default,
                    bg: Color::Palette(4),
                    attrs: CellAttrs::empty(),
                    width: 2,
                },
                Cell {
                    grapheme: "e\u{301}".to_owned(),
                    fg: Color::Rgb { r: 1, g: 2, b: 3 },
                    bg: Color::Default,
                    attrs: CellAttrs::STRIKETHROUGH,
                    width: 1,
                },
                Cell::default(),
            ],
            cursor: CursorState {
                row: 1,
                col: 1,
                visible: true,
                shape: CoreCursorShape::Bar,
            },
            scrollback_len: 19,
            scroll_offset: 7,
            mouse_tracking: true,
        }
    }

    fn grid_owned_capacity(grid: &GridSnapshot) -> usize {
        std::mem::size_of::<GridSnapshot>()
            + 2 * std::mem::size_of::<usize>()
            + grid.cells.capacity() * std::mem::size_of::<Cell>()
            + grid
                .cells
                .iter()
                .map(|cell| cell.grapheme.capacity())
                .sum::<usize>()
    }

    fn delivery(
        budget: &NotificationBudget,
        id: SessionId,
        generation: u64,
    ) -> NotificationDelivery {
        budget
            .prepare(AppNotification::TerminalSurface {
                session_id: id,
                session_generation: generation,
                surface: Arc::new(grid()),
            })
            .unwrap()
    }

    fn staged_delivery(
        budget: &NotificationBudget,
        staging: &StreamStagingBudget,
        id: SessionId,
        generation: u64,
    ) -> NotificationDelivery {
        let surface = grid();
        let credit = staging
            .try_reserve(grid_owned_capacity(&surface))
            .unwrap()
            .commit();
        budget
            .prepare_staged_surface(id, generation, StagedArc::new(surface, credit))
            .unwrap()
    }

    fn expected_grid() -> TerminalSnapshot {
        TerminalSnapshot {
            owner_content_revision: cm_web_protocol::DecimalU64(1),
            rows: 2,
            cols: 2,
            cursor_row: 1,
            cursor_col: 1,
            cursor_shape: CursorShape::Bar,
            cursor_visible: true,
            mouse_tracking: true,
            scrollback_len: 19,
            scroll_offset: 7,
            cells: vec![
                TerminalCell {
                    foreground: TerminalColor::Palette(5),
                    background: TerminalColor::Rgb {
                        red: 9,
                        green: 8,
                        blue: 7,
                    },
                    attributes: CellAttrs::BOLD.bits() | CellAttrs::ITALIC.bits(),
                    width: 1,
                    grapheme: "A".to_owned(),
                },
                TerminalCell {
                    foreground: TerminalColor::Default,
                    background: TerminalColor::Palette(4),
                    attributes: 0,
                    width: 2,
                    grapheme: "界".to_owned(),
                },
                TerminalCell {
                    foreground: TerminalColor::Rgb {
                        red: 1,
                        green: 2,
                        blue: 3,
                    },
                    background: TerminalColor::Default,
                    attributes: CellAttrs::STRIKETHROUGH.bits(),
                    width: 1,
                    grapheme: "e\u{301}".to_owned(),
                },
                TerminalCell {
                    foreground: TerminalColor::Default,
                    background: TerminalColor::Default,
                    attributes: 0,
                    width: 1,
                    grapheme: String::new(),
                },
            ],
        }
    }

    fn transfer_id(n: u128) -> CanonicalUuid {
        CanonicalUuid(Uuid::from_u128(n))
    }

    #[test]
    fn native_surface_maps_borrowed_and_credit_survives_until_ack_owner_drops_it() {
        let staging = StreamStagingBudget::with_limit(1024 * 1024);
        let notifications = NotificationBudget::with_stream_staging_budget(staging.clone());
        let key = key(1, 4);
        let session_id = SessionId(7);
        let mut stream = TerminalStreamRegistry::new(staging.clone());
        stream.register(key.clone(), session_id).unwrap();
        let notification_baseline = notifications.retained_bytes();
        let surface = grid();
        let surface_bytes = grid_owned_capacity(&surface);
        let credit = staging.try_reserve(surface_bytes).unwrap().commit();
        let receipt = notifications
            .prepare_staged_surface(session_id, 4, StagedArc::new(surface, credit))
            .unwrap();
        let body_credit = receipt.staging_credit().unwrap();
        assert!(body_credit.belongs_to(&staging));
        assert_eq!(body_credit.bytes(), surface_bytes);
        let receipt_bytes = notifications
            .retained_bytes()
            .checked_sub(notification_baseline)
            .unwrap();
        let inline_bytes = receipt_bytes.checked_sub(body_credit.bytes()).unwrap();
        assert!(inline_bytes > 0);
        assert_eq!(staging.used_bytes(), body_credit.bytes() + inline_bytes);
        stream.enqueue(&key, transfer_id(1), receipt).unwrap();
        let announcement = stream.next_announcement_for_owner(owner(&key)).unwrap();
        assert_eq!(announcement.surface_sequence, 1);
        assert_eq!(announcement.key, key);
        let sent_at = Instant::now();
        stream.announcement_sent(&announcement, sent_at).unwrap();
        let payload = stream.take_transfer_payload(&key, &transfer_id(1)).unwrap();
        let (wire, credit) = payload.into_parts();
        assert_eq!(wire, encode_terminal_snapshot(&expected_grid()).unwrap());
        assert_eq!(credit.bytes(), wire.capacity());
        assert_eq!(
            staging.used_bytes(),
            body_credit.bytes() + inline_bytes + credit.bytes()
        );
        assert_eq!(notifications.retained_records(), 1);

        // This call represents TransferRegistry's validated Acknowledged
        // result. The transfer payload owner keeps its same credit until its
        // permit releases the moved allocation.
        assert_eq!(
            stream.acknowledged(&key, &transfer_id(1), Instant::now()),
            Ok(None)
        );
        assert_eq!(notifications.retained_records(), 0);
        assert_eq!(staging.used_bytes(), body_credit.bytes() + credit.bytes());
        drop((wire, credit, body_credit));
        assert_eq!(staging.used_bytes(), 0);
    }

    #[test]
    fn late_ack_uses_timeout_recovery_and_does_not_override_requested_cancel() {
        let staging = StreamStagingBudget::with_limit(4 * 1024 * 1024);
        let notifications = NotificationBudget::with_stream_staging_budget(staging.clone());
        let key = key(19, 28);
        let session_id = SessionId(190);
        let mut sibling_key = key.clone();
        sibling_key.wire_session_id = CanonicalUuid(Uuid::from_u128(0x404));
        sibling_key.session_generation = 29;
        let sibling_id = SessionId(191);
        let mut stream = TerminalStreamRegistry::new(staging.clone());
        stream.register(key.clone(), session_id).unwrap();
        stream.register(sibling_key.clone(), sibling_id).unwrap();

        let first_id = transfer_id(1901);
        stream
            .enqueue(
                &key,
                first_id.clone(),
                staged_delivery(&notifications, &staging, session_id, key.session_generation),
            )
            .unwrap();
        let first = stream.next_announcement_for_owner(owner(&key)).unwrap();
        let first_sent = Instant::now();
        stream.announcement_sent(&first, first_sent).unwrap();
        drop(stream.take_transfer_payload(&key, &first_id).unwrap());

        // The WIRE2 registry accepted ACK before the socket's timeout poll ran.
        // The producer still enforces its own five-second deadline.
        assert_eq!(
            stream.acknowledged(&key, &first_id, first_sent + ACK_TIMEOUT),
            Ok(Some(TerminalRecoveryAction::ResyncSurface {
                session_id,
                generation: key.session_generation,
            }))
        );
        assert_eq!(stream.slot_mut(&key).unwrap().failures, 1);
        assert_eq!(notifications.retained_records(), 0);

        let second_id = transfer_id(1902);
        stream
            .enqueue(
                &key,
                second_id.clone(),
                staged_delivery(&notifications, &staging, session_id, key.session_generation),
            )
            .unwrap();
        let second = stream.next_announcement_for_owner(owner(&key)).unwrap();
        let second_sent = Instant::now();
        stream.announcement_sent(&second, second_sent).unwrap();
        drop(stream.take_transfer_payload(&key, &second_id).unwrap());
        let third_id = transfer_id(1903);
        stream
            .enqueue(
                &key,
                third_id.clone(),
                staged_delivery(&notifications, &staging, session_id, key.session_generation),
            )
            .unwrap();

        assert_eq!(
            stream.timeouts_for_owner(owner(&key), second_sent + ACK_TIMEOUT),
            vec![
                TerminalRecoveryAction::CancelTransfer {
                    key: key.clone(),
                    transfer_id: second_id.clone(),
                },
                TerminalRecoveryAction::ResyncSurface {
                    session_id,
                    generation: key.session_generation,
                },
            ]
        );
        assert_eq!(
            stream.acknowledged(&key, &second_id, second_sent + ACK_TIMEOUT),
            Ok(None),
            "a cancellation-requested transfer cannot turn into success or charge twice"
        );
        assert_eq!(stream.slot_mut(&key).unwrap().failures, 2);
        assert_eq!(notifications.retained_records(), 1);

        let third = stream.next_announcement_for_owner(owner(&key)).unwrap();
        let third_sent = second_sent + ACK_TIMEOUT;
        stream.announcement_sent(&third, third_sent).unwrap();
        drop(stream.take_transfer_payload(&key, &third_id).unwrap());
        assert_eq!(
            stream.acknowledged(&key, &third_id, third_sent + ACK_TIMEOUT),
            Ok(Some(TerminalRecoveryAction::CancelSession {
                session_id,
                generation: key.session_generation,
            }))
        );
        assert!(stream.slot_mut(&key).unwrap().closed);
        assert!(!stream.slot_mut(&sibling_key).unwrap().closed);
        assert_eq!(notifications.retained_records(), 0);

        stream
            .enqueue(
                &sibling_key,
                transfer_id(1911),
                staged_delivery(
                    &notifications,
                    &staging,
                    sibling_id,
                    sibling_key.session_generation,
                ),
            )
            .unwrap();
        let sibling = stream
            .next_announcement_for_owner(owner(&sibling_key))
            .unwrap();
        assert_eq!(sibling.key, sibling_key);
    }

    #[test]
    fn rejected_transfer_queue_releases_receipt_and_reports_exact_resync() {
        let staging = StreamStagingBudget::with_limit(1024 * 1024);
        let notifications = NotificationBudget::with_stream_staging_budget(staging.clone());
        let key = key(4, 10);
        let session_id = SessionId(44);
        let mut stream = TerminalStreamRegistry::new(staging.clone());
        stream.register(key.clone(), session_id).unwrap();
        let notification_baseline = notifications.retained_bytes();
        let receipt = staged_delivery(&notifications, &staging, session_id, 10);
        let receipt_bytes = notifications
            .retained_bytes()
            .checked_sub(notification_baseline)
            .unwrap();
        assert_eq!(staging.used_bytes(), receipt_bytes);
        let body_credit = receipt.staging_credit().unwrap();
        assert_eq!(staging.used_bytes(), receipt_bytes);
        stream.enqueue(&key, transfer_id(200), receipt).unwrap();
        let announcement = stream.next_announcement_for_owner(owner(&key)).unwrap();
        stream
            .announcement_sent(&announcement, Instant::now())
            .unwrap();
        let payload = stream
            .take_transfer_payload(&key, &transfer_id(200))
            .unwrap();
        let (bytes, credit) = payload.into_parts();
        let capacity = bytes.capacity();
        assert_eq!(staging.used_bytes(), receipt_bytes + capacity);

        // Models a queue API which consumes and drops a rejected payload. The
        // module then releases the matching delivery receipt without waiting
        // for a browser ACK that can never arrive.
        drop((bytes, credit));
        assert_eq!(staging.used_bytes(), receipt_bytes);
        assert_eq!(
            stream.transfer_rejected(&key, &transfer_id(200)),
            Ok(Some(TerminalRecoveryAction::ResyncSurface {
                session_id,
                generation: 10,
            }))
        );
        assert_eq!(staging.used_bytes(), body_credit.bytes());
        assert_eq!(notifications.retained_records(), 0);
        drop(body_credit);
        assert_eq!(staging.used_bytes(), 0);
    }

    #[test]
    fn one_in_flight_and_one_replaceable_latest_preserve_exact_surface_sequence() {
        let staging = StreamStagingBudget::with_limit(4 * 1024 * 1024);
        let notifications = NotificationBudget::with_stream_staging_budget(staging.clone());
        let key = key(2, 8);
        let session_id = SessionId(22);
        let mut stream = TerminalStreamRegistry::new(staging.clone());
        stream.register(key.clone(), session_id).unwrap();

        stream
            .enqueue(
                &key,
                transfer_id(10),
                staged_delivery(&notifications, &staging, session_id, 8),
            )
            .unwrap();
        let first = stream.next_announcement_for_owner(owner(&key)).unwrap();
        stream.announcement_sent(&first, Instant::now()).unwrap();
        let first_payload = stream
            .take_transfer_payload(&key, &transfer_id(10))
            .unwrap();
        let (first_bytes, first_credit) = first_payload.into_parts();

        stream
            .enqueue(
                &key,
                transfer_id(11),
                staged_delivery(&notifications, &staging, session_id, 8),
            )
            .unwrap();
        let after_second = staging.used_bytes();
        stream
            .enqueue(
                &key,
                transfer_id(12),
                staged_delivery(&notifications, &staging, session_id, 8),
            )
            .unwrap();
        assert_eq!(staging.used_bytes(), after_second);
        assert_eq!(notifications.retained_records(), 2);

        assert_eq!(
            stream.acknowledged(&key, &transfer_id(10), Instant::now()),
            Ok(None)
        );
        let latest = stream.next_announcement_for_owner(owner(&key)).unwrap();
        assert_eq!(latest.surface_sequence, 3);
        assert_eq!(latest.transfer_id, transfer_id(12));
        stream.announcement_sent(&latest, Instant::now()).unwrap();
        let latest_payload = stream
            .take_transfer_payload(&key, &transfer_id(12))
            .unwrap();
        let (latest_bytes, latest_credit) = latest_payload.into_parts();
        assert_eq!(
            stream.acknowledged(&key, &transfer_id(12), Instant::now()),
            Ok(None)
        );
        assert_eq!(notifications.retained_records(), 0);
        drop((first_bytes, first_credit, latest_bytes, latest_credit));
        assert_eq!(staging.used_bytes(), 0);
        assert!(stream.next_announcement_for_owner(owner(&key)).is_none());
    }

    #[test]
    fn close_invalidates_selected_announcement_and_delayed_payload_take() {
        let staging = StreamStagingBudget::with_limit(1024 * 1024);
        let notifications = NotificationBudget::with_stream_staging_budget(staging.clone());
        let key = key(8, 17);
        let session_id = SessionId(88);
        let mut stream = TerminalStreamRegistry::new(staging.clone());
        stream.register(key.clone(), session_id).unwrap();
        stream
            .enqueue(
                &key,
                transfer_id(801),
                staged_delivery(&notifications, &staging, session_id, 17),
            )
            .unwrap();
        let stale = stream.next_announcement_for_owner(owner(&key)).unwrap();
        let held = staging.used_bytes();
        assert!(held > 0);

        assert_eq!(stream.close(&key), Ok(None));
        assert_eq!(
            stream.announcement_sent(&stale, Instant::now()),
            Err(TerminalStreamError::NotReady)
        );
        assert!(matches!(
            stream.take_transfer_payload(&key, &transfer_id(801)),
            Err(TerminalStreamError::Closed)
        ));
        assert!(held > 0);
        assert_eq!(staging.used_bytes(), 0);
        assert_eq!(notifications.retained_records(), 0);
        stream.unregister(&key).unwrap();
    }

    #[test]
    fn timeout_invalidates_delayed_payload_take_until_transfer_settles() {
        let staging = StreamStagingBudget::with_limit(1024 * 1024);
        let notifications = NotificationBudget::with_stream_staging_budget(staging.clone());
        let key = key(9, 18);
        let session_id = SessionId(99);
        let mut stream = TerminalStreamRegistry::new(staging.clone());
        stream.register(key.clone(), session_id).unwrap();
        stream
            .enqueue(
                &key,
                transfer_id(901),
                staged_delivery(&notifications, &staging, session_id, 18),
            )
            .unwrap();
        let announcement = stream.next_announcement_for_owner(owner(&key)).unwrap();
        let sent_at = Instant::now();
        stream.announcement_sent(&announcement, sent_at).unwrap();
        let held = staging.used_bytes();
        let actions = stream.timeouts_for_owner(owner(&key), sent_at + ACK_TIMEOUT);
        assert!(matches!(
            actions.first(),
            Some(TerminalRecoveryAction::CancelTransfer { .. })
        ));
        assert!(matches!(
            stream.take_transfer_payload(&key, &transfer_id(901)),
            Err(TerminalStreamError::Closed)
        ));
        assert_eq!(staging.used_bytes(), held);
        stream.transfer_cancelled(&key, &transfer_id(901)).unwrap();
        assert_eq!(staging.used_bytes(), 0);
        assert_eq!(notifications.retained_records(), 0);
    }

    #[test]
    fn rejected_queue_after_close_releases_without_recovering_closed_session() {
        let staging = StreamStagingBudget::with_limit(1024 * 1024);
        let notifications = NotificationBudget::with_stream_staging_budget(staging.clone());
        let key = key(10, 19);
        let session_id = SessionId(100);
        let mut stream = TerminalStreamRegistry::new(staging.clone());
        stream.register(key.clone(), session_id).unwrap();
        stream
            .enqueue(
                &key,
                transfer_id(1001),
                staged_delivery(&notifications, &staging, session_id, 19),
            )
            .unwrap();
        let announcement = stream.next_announcement_for_owner(owner(&key)).unwrap();
        stream
            .announcement_sent(&announcement, Instant::now())
            .unwrap();
        let payload = stream
            .take_transfer_payload(&key, &transfer_id(1001))
            .unwrap();
        assert!(stream.close(&key).unwrap().is_some());

        // A queue operation can reject after close requested cancellation.
        // The payload owner drops its encoded credit before this settlement.
        drop(payload);
        assert_eq!(stream.transfer_rejected(&key, &transfer_id(1001)), Ok(None));
        assert_eq!(staging.used_bytes(), 0);
        assert_eq!(notifications.retained_records(), 0);
        assert!(
            stream
                .timeouts_for_owner(owner(&key), Instant::now() + ACK_TIMEOUT)
                .is_empty()
        );
    }

    #[test]
    fn actor_slot_limit_and_stale_generation_are_enforced() {
        let staging = StreamStagingBudget::with_limit(1024 * 1024);
        let mut stream = TerminalStreamRegistry::new(staging.clone());
        for index in 0..MAX_SESSIONS {
            stream
                .register(key(index as u64, 1), SessionId(index as u64))
                .unwrap();
        }
        assert_eq!(
            stream.register(key(99, 1), SessionId(99)),
            Err(TerminalStreamError::Capacity)
        );
        let wrong_generation_key = key(0, 2);
        assert_eq!(
            stream.enqueue(
                &key(0, 1),
                transfer_id(50),
                delivery(
                    &NotificationBudget::with_stream_staging_budget(staging.clone()),
                    SessionId(0),
                    2
                ),
            ),
            Err(TerminalStreamError::StaleGeneration)
        );
        assert_eq!(wrong_generation_key.session_generation, 2);
    }

    #[test]
    fn surface_receipt_must_carry_credit_from_the_registry_budget() {
        let staging = StreamStagingBudget::with_limit(1024 * 1024);
        let other_staging = StreamStagingBudget::with_limit(1024 * 1024);
        let notifications = NotificationBudget::with_stream_staging_budget(other_staging.clone());
        let key = key(11, 20);
        let session_id = SessionId(111);
        let mut stream = TerminalStreamRegistry::new(staging.clone());
        stream.register(key.clone(), session_id).unwrap();

        assert_eq!(
            stream.enqueue(
                &key,
                transfer_id(1101),
                delivery(&notifications, session_id, 20),
            ),
            Err(TerminalStreamError::BudgetMismatch)
        );
        assert_eq!(staging.used_bytes(), 0);
        assert_eq!(other_staging.used_bytes(), 0);
        assert_eq!(notifications.retained_records(), 0);
    }

    #[test]
    fn announcements_are_filtered_to_exact_socket_owner() {
        let staging = StreamStagingBudget::with_limit(4 * 1024 * 1024);
        let notifications = NotificationBudget::with_stream_staging_budget(staging.clone());
        let first_key = key(12, 21);
        let second_key = key(13, 22);
        let mut stream = TerminalStreamRegistry::new(staging.clone());
        stream.register(first_key.clone(), SessionId(121)).unwrap();
        stream.register(second_key.clone(), SessionId(131)).unwrap();
        stream
            .enqueue(
                &first_key,
                transfer_id(1201),
                staged_delivery(&notifications, &staging, SessionId(121), 21),
            )
            .unwrap();
        stream
            .enqueue(
                &second_key,
                transfer_id(1301),
                staged_delivery(&notifications, &staging, SessionId(131), 22),
            )
            .unwrap();

        let first = stream
            .next_announcement_for_owner(owner(&first_key))
            .unwrap();
        assert_eq!(first.key, first_key);
        let first_owner = owner(&first_key);
        stream.announcement_sent(&first, Instant::now()).unwrap();
        assert!(stream.next_announcement_for_owner(first_owner).is_none());
        let second = stream
            .next_announcement_for_owner(owner(&second_key))
            .unwrap();
        assert_eq!(second.key, second_key);
    }

    #[test]
    fn pending_cancel_is_visible_only_to_exact_owner_until_transfer_settles() {
        let staging = StreamStagingBudget::with_limit(4 * 1024 * 1024);
        let notifications = NotificationBudget::with_stream_staging_budget(staging.clone());
        let first_key = key(15, 24);
        let other_key = key(16, 25);
        let mut stream = TerminalStreamRegistry::new(staging.clone());
        stream.register(first_key.clone(), SessionId(151)).unwrap();
        stream.register(other_key.clone(), SessionId(161)).unwrap();
        stream
            .enqueue(
                &first_key,
                transfer_id(1501),
                staged_delivery(&notifications, &staging, SessionId(151), 24),
            )
            .unwrap();
        let announcement = stream
            .next_announcement_for_owner(owner(&first_key))
            .unwrap();
        stream
            .announcement_sent(&announcement, Instant::now())
            .unwrap();
        drop(
            stream
                .take_transfer_payload(&first_key, &transfer_id(1501))
                .unwrap(),
        );

        assert!(stream.close(&first_key).unwrap().is_some());
        assert!(stream.has_pending_cancel_for_owner(owner(&first_key)));
        assert!(!stream.has_pending_cancel_for_owner(owner(&other_key)));

        stream
            .transfer_cancelled(&first_key, &transfer_id(1501))
            .unwrap();
        assert!(!stream.has_pending_cancel_for_owner(owner(&first_key)));
        stream.unregister(&first_key).unwrap();
    }

    #[test]
    fn timeout_poll_and_cancel_actions_are_scoped_to_exact_socket_owner() {
        let staging = StreamStagingBudget::with_limit(1024 * 1024);
        let notifications = NotificationBudget::with_stream_staging_budget(staging.clone());
        let first_key = key(40, 50);
        let other_key = key(41, 51);
        let mut stream = TerminalStreamRegistry::new(staging.clone());
        stream.register(first_key.clone(), SessionId(40)).unwrap();
        stream.register(other_key.clone(), SessionId(41)).unwrap();
        for (session_key, session_id, id) in [
            (&first_key, SessionId(40), transfer_id(4010)),
            (&other_key, SessionId(41), transfer_id(4110)),
        ] {
            stream
                .enqueue(
                    session_key,
                    id.clone(),
                    staged_delivery(
                        &notifications,
                        &staging,
                        session_id,
                        session_key.session_generation,
                    ),
                )
                .unwrap();
            let announcement = stream
                .next_announcement_for_owner(owner(session_key))
                .unwrap();
            stream
                .announcement_sent(&announcement, Instant::now())
                .unwrap();
            stream.take_transfer_payload(session_key, &id).unwrap();
        }

        let first_owner = owner(&first_key);
        let other_owner = owner(&other_key);
        let timeout_at = Instant::now() + ACK_TIMEOUT;
        let actions = stream.timeouts_for_owner(first_owner, timeout_at);
        assert_eq!(
            actions,
            vec![
                TerminalRecoveryAction::CancelTransfer {
                    key: first_key.clone(),
                    transfer_id: transfer_id(4010),
                },
                TerminalRecoveryAction::ResyncSurface {
                    session_id: SessionId(40),
                    generation: first_key.session_generation,
                },
            ]
        );
        assert_eq!(
            stream.pending_cancellations_for_owner(first_owner),
            vec![TerminalRecoveryAction::CancelTransfer {
                key: first_key.clone(),
                transfer_id: transfer_id(4010),
            }]
        );
        assert!(
            stream
                .pending_cancellations_for_owner(other_owner)
                .is_empty()
        );
        assert_eq!(stream.timeouts_for_owner(other_owner, timeout_at).len(), 2);
        assert_eq!(
            stream.pending_cancellations_for_owner(other_owner),
            vec![TerminalRecoveryAction::CancelTransfer {
                key: other_key,
                transfer_id: transfer_id(4110),
            }]
        );
    }

    #[test]
    fn validated_peer_cancel_settles_exact_queued_transfer_and_requests_resync() {
        let staging = StreamStagingBudget::with_limit(4 * 1024 * 1024);
        let notifications = NotificationBudget::with_stream_staging_budget(staging.clone());
        let key = key(17, 26);
        let session_id = SessionId(171);
        let mut stream = TerminalStreamRegistry::new(staging.clone());
        stream.register(key.clone(), session_id).unwrap();
        stream
            .enqueue(
                &key,
                transfer_id(1701),
                staged_delivery(&notifications, &staging, session_id, 26),
            )
            .unwrap();
        let announcement = stream.next_announcement_for_owner(owner(&key)).unwrap();
        stream
            .announcement_sent(&announcement, Instant::now())
            .unwrap();
        let payload = stream
            .take_transfer_payload(&key, &transfer_id(1701))
            .unwrap();
        drop(payload);

        assert_eq!(
            stream.peer_transfer_cancelled(&key, &transfer_id(1701)),
            Ok(Some(TerminalRecoveryAction::ResyncSurface {
                session_id,
                generation: 26,
            }))
        );
        assert_eq!(notifications.retained_records(), 0);
        assert!(stream.next_announcement_for_owner(owner(&key)).is_none());
    }

    #[test]
    fn transfer_expiry_settles_exact_permit_and_bounds_live_recovery() {
        let staging = StreamStagingBudget::with_limit(4 * 1024 * 1024);
        let notifications = NotificationBudget::with_stream_staging_budget(staging.clone());
        let key = key(18, 27);
        let session_id = SessionId(180);
        let mut sibling_key = key.clone();
        sibling_key.wire_session_id = CanonicalUuid(Uuid::from_u128(0x303));
        sibling_key.session_generation = 28;
        let sibling_id = SessionId(181);
        let mut stream = TerminalStreamRegistry::new(staging.clone());
        stream.register(key.clone(), session_id).unwrap();
        stream.register(sibling_key.clone(), sibling_id).unwrap();

        macro_rules! start_transfer {
            ($id:expr, $sent_at:expr) => {{
                let id = $id;
                stream
                    .enqueue(
                        &key,
                        id.clone(),
                        staged_delivery(
                            &notifications,
                            &staging,
                            session_id,
                            key.session_generation,
                        ),
                    )
                    .unwrap();
                let announcement = stream
                    .next_announcement_for_owner(owner(&key))
                    .expect("live session has an announcement");
                assert_eq!(announcement.key, key);
                assert_eq!(announcement.transfer_id, id);
                stream.announcement_sent(&announcement, $sent_at).unwrap();
                drop(stream.take_transfer_payload(&key, &id).unwrap());
            }};
        }

        let first_id = transfer_id(1801);
        start_transfer!(first_id.clone(), Instant::now());
        assert_eq!(
            stream.transfer_expired(&key, &transfer_id(1899)),
            Err(TerminalStreamError::TransferMismatch),
            "a stale permit ID cannot settle the in-flight surface"
        );
        assert_eq!(notifications.retained_records(), 1);
        assert_eq!(
            stream.transfer_expired(&key, &first_id),
            Ok(Some(TerminalRecoveryAction::ResyncSurface {
                session_id,
                generation: key.session_generation,
            }))
        );
        assert_eq!(notifications.retained_records(), 0);

        let second_id = transfer_id(1802);
        let timed_out_at = Instant::now();
        start_transfer!(second_id.clone(), timed_out_at);
        assert_eq!(
            stream.timeouts_for_owner(owner(&key), timed_out_at + ACK_TIMEOUT),
            vec![
                TerminalRecoveryAction::CancelTransfer {
                    key: key.clone(),
                    transfer_id: second_id.clone(),
                },
                TerminalRecoveryAction::ResyncSurface {
                    session_id,
                    generation: key.session_generation,
                },
            ]
        );
        assert_eq!(
            stream.transfer_expired(&key, &second_id),
            Ok(None),
            "expiry settles the already-requested timeout cancellation without charging twice"
        );
        assert_eq!(stream.slot_mut(&key).unwrap().failures, 2);

        let third_id = transfer_id(1803);
        start_transfer!(third_id.clone(), Instant::now());
        assert_eq!(
            stream.transfer_expired(&key, &third_id),
            Ok(Some(TerminalRecoveryAction::CancelSession {
                session_id,
                generation: key.session_generation,
            }))
        );
        assert!(stream.slot_mut(&key).unwrap().closed);
        assert!(!stream.slot_mut(&sibling_key).unwrap().closed);
        assert_eq!(notifications.retained_records(), 0);

        stream
            .enqueue(
                &sibling_key,
                transfer_id(1811),
                staged_delivery(
                    &notifications,
                    &staging,
                    sibling_id,
                    sibling_key.session_generation,
                ),
            )
            .unwrap();
        let sibling_announcement = stream
            .next_announcement_for_owner(owner(&sibling_key))
            .expect("the sibling generation remains independently active");
        assert_eq!(sibling_announcement.key, sibling_key);
    }

    #[test]
    fn sequence_exhaustion_closes_slot_without_wrapping() {
        let staging = StreamStagingBudget::with_limit(1024 * 1024);
        let notifications = NotificationBudget::with_stream_staging_budget(staging.clone());
        let key = key(14, 23);
        let mut stream = TerminalStreamRegistry::new(staging.clone());
        stream.register(key.clone(), SessionId(141)).unwrap();
        stream.slot_mut(&key).unwrap().last_sequence = u64::MAX;

        assert_eq!(
            stream.enqueue(
                &key,
                transfer_id(1401),
                staged_delivery(&notifications, &staging, SessionId(141), 23),
            ),
            Err(TerminalStreamError::SequenceExhausted)
        );
        assert!(stream.next_announcement_for_owner(owner(&key)).is_none());
        assert_eq!(
            stream.enqueue(
                &key,
                transfer_id(1402),
                staged_delivery(&notifications, &staging, SessionId(141), 23),
            ),
            Err(TerminalStreamError::Closed)
        );
        assert_eq!(staging.used_bytes(), 0);
        assert_eq!(notifications.retained_records(), 0);
    }

    #[test]
    fn timeout_returns_exact_cancel_and_resync_then_exact_session_cancel() {
        let staging = StreamStagingBudget::with_limit(1024 * 1024);
        let notifications = NotificationBudget::with_stream_staging_budget(staging.clone());
        let key = key(3, 6);
        let session_id = SessionId(33);
        let mut stream = TerminalStreamRegistry::new(staging.clone());
        stream.register(key.clone(), session_id).unwrap();
        let origin = Instant::now();
        for failure in 1..=MAX_RESYNC_FAILURES {
            let id = transfer_id(100 + u128::from(failure));
            stream
                .enqueue(
                    &key,
                    id.clone(),
                    staged_delivery(&notifications, &staging, session_id, 6),
                )
                .unwrap();
            let announcement = stream.next_announcement_for_owner(owner(&key)).unwrap();
            stream.announcement_sent(&announcement, origin).unwrap();
            let payload = stream.take_transfer_payload(&key, &id).unwrap();
            let actions = stream.timeouts_for_owner(owner(&key), origin + ACK_TIMEOUT);
            assert_eq!(
                actions[0],
                TerminalRecoveryAction::CancelTransfer {
                    key: key.clone(),
                    transfer_id: id.clone(),
                }
            );
            if failure < MAX_RESYNC_FAILURES {
                assert_eq!(
                    actions[1],
                    TerminalRecoveryAction::ResyncSurface {
                        session_id,
                        generation: 6,
                    }
                );
            } else {
                assert_eq!(
                    actions[1],
                    TerminalRecoveryAction::CancelSession {
                        session_id,
                        generation: 6,
                    }
                );
            }
            drop(payload);
            stream.transfer_cancelled(&key, &id).unwrap();
        }
        assert_eq!(notifications.retained_records(), 0);
        assert_eq!(stream.close(&key), Ok(None));
        stream.unregister(&key).unwrap();
    }

    #[test]
    fn libghostty_native_vt_surface_round_trips_renderer_fields_through_borrowed_codec() {
        use cm_session::LibghosttyEngine;

        let mut engine = LibghosttyEngine::new(
            TerminalSize { rows: 4, cols: 20 },
            TerminalOptions::default(),
        )
        .expect("native VT engine initializes");
        engine
            .feed(b"\x1b[1;3;4;5;7;8;9mA\x1b[0m")
            .expect("feed styled cells");
        engine
            .feed(b"\x1b[38;5;196mP\x1b[0m")
            .expect("feed palette color");
        engine
            .feed(b"\x1b[38;2;1;2;3;48;2;4;5;6mR\x1b[0m")
            .expect("feed RGB colors");
        engine
            .feed("e\u{301}界".as_bytes())
            .expect("feed grapheme clusters");
        engine
            .feed(b"\x1b[5 q\x1b[?25l\x1b[?1000h")
            .expect("feed cursor and mouse modes");
        engine
            .feed(b"\r\nline 1\r\nline 2\r\nline 3\r\nline 4\r\nline 5")
            .expect("feed scrollback lines");

        let history_lines = engine.snapshot(0).scrollback_len;
        assert!(history_lines > 0);
        let before_resize = engine.snapshot(history_lines);
        let budget = StreamStagingBudget::with_limit(1024 * 1024);
        let payload = encode_grid_snapshot(&budget, &before_resize).unwrap();
        let (decoded, _) = decode_terminal_snapshot(payload.as_bytes()).unwrap();
        assert_eq!(decoded.rows, before_resize.size.rows);
        assert_eq!(decoded.cols, before_resize.size.cols);
        assert_eq!(decoded.cursor_row, before_resize.cursor.row);
        assert_eq!(decoded.cursor_col, before_resize.cursor.col);
        assert_eq!(decoded.cursor_visible, before_resize.cursor.visible);
        assert_eq!(decoded.mouse_tracking, before_resize.mouse_tracking);
        assert_eq!(decoded.scrollback_len, before_resize.scrollback_len);
        assert_eq!(decoded.scroll_offset, before_resize.scroll_offset);
        assert_eq!(decoded.cells.len(), before_resize.cells.len());
        for (native, wire) in before_resize.cells.iter().zip(&decoded.cells) {
            assert_eq!(wire.foreground, map_color(native.fg));
            assert_eq!(wire.background, map_color(native.bg));
            assert_eq!(wire.attributes, native.attrs.bits());
            assert_eq!(wire.width, native.width);
            assert_eq!(wire.grapheme, native.grapheme);
        }
        assert!(decoded.scrollback_len > 0);
        assert_eq!(decoded.scroll_offset, history_lines);
        assert_eq!(decoded.cursor_shape, CursorShape::Block);
        assert!(!decoded.cursor_visible);
        assert!(decoded.mouse_tracking);
        let find_cell = |text: &str| {
            decoded
                .cells
                .iter()
                .find(|cell| cell.grapheme == text)
                .unwrap_or_else(|| panic!("missing native terminal grapheme {text:?}"))
        };
        let styled = find_cell("A");
        assert_eq!(
            styled.attributes,
            CellAttrs::BOLD.bits()
                | CellAttrs::ITALIC.bits()
                | CellAttrs::UNDERLINE.bits()
                | CellAttrs::BLINK.bits()
                | CellAttrs::REVERSE.bits()
                | CellAttrs::HIDDEN.bits()
                | CellAttrs::STRIKETHROUGH.bits()
        );
        assert_eq!(find_cell("P").foreground, TerminalColor::Palette(196));
        assert_eq!(
            find_cell("R").foreground,
            TerminalColor::Rgb {
                red: 1,
                green: 2,
                blue: 3,
            }
        );
        assert_eq!(
            find_cell("R").background,
            TerminalColor::Rgb {
                red: 4,
                green: 5,
                blue: 6,
            }
        );
        assert_eq!(find_cell("e\u{301}").grapheme, "e\u{301}");
        assert_eq!(find_cell("界").width, 2);

        // The current native adapter exposes a block cursor. Independently
        // exercise every wire-supported cursor shape through the same mapper.
        for shape in [
            CoreCursorShape::Block,
            CoreCursorShape::Underline,
            CoreCursorShape::Bar,
        ] {
            let mut shaped = before_resize.clone();
            shaped.cursor.shape = shape;
            let encoded = encode_grid_snapshot(&budget, &shaped).unwrap();
            let (decoded_shape, _) = decode_terminal_snapshot(encoded.as_bytes()).unwrap();
            assert_eq!(decoded_shape.cursor_shape, map_cursor_shape(shape));
        }

        engine
            .resize(TerminalSize { rows: 3, cols: 16 })
            .expect("resize native VT engine");
        let resized_history_lines = engine.snapshot(0).scrollback_len;
        let after_resize = engine.snapshot(resized_history_lines.min(1));
        let resized = encode_grid_snapshot(&budget, &after_resize).unwrap();
        let (decoded_resized, _) = decode_terminal_snapshot(resized.as_bytes()).unwrap();
        assert_eq!(decoded_resized.rows, 3);
        assert_eq!(decoded_resized.cols, 16);
        assert_eq!(decoded_resized.cells.len(), 48);
        for (native, wire) in after_resize.cells.iter().zip(&decoded_resized.cells) {
            assert_eq!(wire.foreground, map_color(native.fg));
            assert_eq!(wire.background, map_color(native.bg));
            assert_eq!(wire.attributes, native.attrs.bits());
            assert_eq!(wire.width, native.width);
            assert_eq!(wire.grapheme, native.grapheme);
        }
    }
}
