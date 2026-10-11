//! Bounded server-owned identities for Core sessions and authentication
//! challenges. Browser UUIDs are opaque aliases; Core identifiers never cross
//! this boundary.

use cm_core::ConnectionKind;
use cm_core::application::{ChallengeId, SessionId};
use cm_web_protocol::CanonicalUuid;
use uuid::Uuid;

pub(crate) const MAX_LIVE_SESSION_BINDINGS: usize = 8;
const MAX_RETIRED_CLOSE_RECEIPTS: usize = MAX_LIVE_SESSION_BINDINGS;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SessionOwner {
    pub(crate) auth_session_id: Uuid,
    pub(crate) socket_instance: u64,
    pub(crate) lease_generation: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ResolvedSession {
    pub(crate) core_id: SessionId,
    pub(crate) generation: u64,
    pub(crate) owner: SessionOwner,
    pub(crate) accepts_input: bool,
    pub(crate) rdp_resize_ready: bool,
    pub(crate) kind: ConnectionKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RegistryError {
    Capacity,
    Duplicate,
    NotFound,
    WrongOwner,
    Inactive,
    ChallengeExists,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ChallengeBinding {
    wire_id: Uuid,
    core_id: ChallengeId,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SessionBinding {
    wire_id: Uuid,
    core_id: SessionId,
    generation: u64,
    owner: SessionOwner,
    accepts_input: bool,
    rdp_resize_ready: bool,
    kind: ConnectionKind,
    challenge: Option<ChallengeBinding>,
    close_acknowledgeable: bool,
    close_ack_consumed: bool,
    retain_close_receipt: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RetiredCloseBinding {
    pub(crate) wire_id: Uuid,
    pub(crate) core_id: SessionId,
    pub(crate) generation: u64,
    pub(crate) owner: SessionOwner,
    pub(crate) kind: ConnectionKind,
}

/// Fixed-size live table plus a small ring of exact close evidence created
/// only after native post-reaper retirement.
#[derive(Debug)]
pub(crate) struct SessionRegistry {
    entries: [Option<SessionBinding>; MAX_LIVE_SESSION_BINDINGS],
    retired_close: [Option<RetiredCloseBinding>; MAX_RETIRED_CLOSE_RECEIPTS],
    next_retired_close: usize,
}

impl Default for SessionRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionRegistry {
    pub(crate) const fn new() -> Self {
        Self {
            entries: [None; MAX_LIVE_SESSION_BINDINGS],
            retired_close: [None; MAX_RETIRED_CLOSE_RECEIPTS],
            next_retired_close: 0,
        }
    }

    /// Register only after Core returns a successful `SessionOpened` result.
    pub(crate) fn register_with_rdp_resize_ready(
        &mut self,
        wire_id: &CanonicalUuid,
        core_id: SessionId,
        generation: u64,
        owner: SessionOwner,
        kind: ConnectionKind,
        rdp_resize_ready: bool,
    ) -> Result<(), RegistryError> {
        if self
            .entries
            .iter()
            .flatten()
            .any(|entry| entry.core_id == core_id || entry.wire_id == wire_id.0)
        {
            return Err(RegistryError::Duplicate);
        }
        let Some(slot) = self.entries.iter_mut().find(|slot| slot.is_none()) else {
            return Err(RegistryError::Capacity);
        };
        *slot = Some(SessionBinding {
            wire_id: wire_id.0,
            core_id,
            generation,
            owner,
            accepts_input: true,
            rdp_resize_ready,
            kind,
            challenge: None,
            close_acknowledgeable: false,
            close_ack_consumed: false,
            retain_close_receipt: true,
        });
        Ok(())
    }

    pub(crate) fn resolve(
        &self,
        wire_id: &CanonicalUuid,
        generation: u64,
        owner: SessionOwner,
        require_input: bool,
    ) -> Result<ResolvedSession, RegistryError> {
        let Some(entry) = self
            .entries
            .iter()
            .flatten()
            .find(|entry| entry.wire_id == wire_id.0 && entry.generation == generation)
        else {
            return Err(RegistryError::NotFound);
        };
        if entry.owner != owner {
            return Err(RegistryError::WrongOwner);
        }
        if require_input && !entry.accepts_input {
            return Err(RegistryError::Inactive);
        }
        Ok(ResolvedSession {
            core_id: entry.core_id,
            generation: entry.generation,
            owner: entry.owner,
            accepts_input: entry.accepts_input,
            rdp_resize_ready: entry.rdp_resize_ready,
            kind: entry.kind,
        })
    }

    /// Apply the one-way readiness edge only to the exact still-active
    /// generation. Returns true only for the first transition to ready.
    pub(crate) fn mark_rdp_resize_ready(
        &mut self,
        session_id: SessionId,
        generation: u64,
    ) -> Result<bool, RegistryError> {
        let entry = self
            .entries
            .iter_mut()
            .flatten()
            .find(|entry| entry.core_id == session_id && entry.generation == generation)
            .ok_or(RegistryError::NotFound)?;
        if !entry.accepts_input {
            return Err(RegistryError::Inactive);
        }
        if entry.rdp_resize_ready {
            return Ok(false);
        }
        entry.rdp_resize_ready = true;
        Ok(true)
    }

    pub(crate) fn owner_for_core(
        &self,
        session_id: SessionId,
        generation: u64,
    ) -> Option<SessionOwner> {
        self.entries
            .iter()
            .flatten()
            .find(|entry| entry.core_id == session_id && entry.generation == generation)
            .map(|entry| entry.owner)
    }

    /// Return the exact owner only while this session binding still accepts
    /// commands. `owner_for_core` remains available for routing terminal close
    /// and retirement notifications after authority has been invalidated.
    pub(crate) fn active_owner_for_core(
        &self,
        session_id: SessionId,
        generation: u64,
    ) -> Option<SessionOwner> {
        self.entries
            .iter()
            .flatten()
            .find(|entry| {
                entry.core_id == session_id && entry.generation == generation && entry.accepts_input
            })
            .map(|entry| entry.owner)
    }

    pub(crate) fn wire_for_core(
        &self,
        session_id: SessionId,
        generation: u64,
    ) -> Option<CanonicalUuid> {
        self.entries
            .iter()
            .flatten()
            .find(|entry| entry.core_id == session_id && entry.generation == generation)
            .map(|entry| CanonicalUuid(entry.wire_id))
    }

    pub(crate) fn sessions_for_owner(
        &self,
        owner: SessionOwner,
    ) -> [Option<(SessionId, u64)>; MAX_LIVE_SESSION_BINDINGS] {
        let mut result = [None; MAX_LIVE_SESSION_BINDINGS];
        for (next, entry) in self
            .entries
            .iter()
            .flatten()
            .filter(|entry| entry.owner == owner)
            .enumerate()
        {
            result[next] = Some((entry.core_id, entry.generation));
        }
        result
    }

    pub(crate) fn cancel_challenge_and_get_wire(
        &mut self,
        session_id: SessionId,
        generation: u64,
        challenge_id: ChallengeId,
    ) -> Option<CanonicalUuid> {
        let entry = self
            .entries
            .iter_mut()
            .flatten()
            .find(|entry| entry.core_id == session_id && entry.generation == generation)?;
        let challenge = entry
            .challenge
            .filter(|challenge| challenge.core_id == challenge_id)?;
        entry.challenge = None;
        Some(CanonicalUuid(challenge.wire_id))
    }

    /// Resolve a browser challenge alias only under the exact active owner and
    /// native session generation which received it. The Core router remains
    /// responsible for challenge kind, expiry, and one-answer enforcement.
    pub(crate) fn resolve_challenge(
        &self,
        session_id: SessionId,
        generation: u64,
        owner: SessionOwner,
        wire_id: &CanonicalUuid,
    ) -> Result<ChallengeId, RegistryError> {
        let entry = self
            .entries
            .iter()
            .flatten()
            .find(|entry| entry.core_id == session_id && entry.generation == generation)
            .ok_or(RegistryError::NotFound)?;
        if entry.owner != owner {
            return Err(RegistryError::WrongOwner);
        }
        if !entry.accepts_input {
            return Err(RegistryError::Inactive);
        }
        entry
            .challenge
            .filter(|challenge| challenge.wire_id == wire_id.0)
            .map(|challenge| challenge.core_id)
            .ok_or(RegistryError::NotFound)
    }

    /// A challenge is addressable only after Core actually issued it and only
    /// while its exact owning session remains active.
    pub(crate) fn register_challenge(
        &mut self,
        session_id: SessionId,
        generation: u64,
        owner: SessionOwner,
        wire_id: &CanonicalUuid,
        core_id: ChallengeId,
    ) -> Result<(), RegistryError> {
        if self.entries.iter().flatten().any(|entry| {
            entry
                .challenge
                .is_some_and(|challenge| challenge.wire_id == wire_id.0)
        }) {
            return Err(RegistryError::Duplicate);
        }
        let entry = self
            .entries
            .iter_mut()
            .flatten()
            .find(|entry| entry.core_id == session_id && entry.generation == generation)
            .ok_or(RegistryError::NotFound)?;
        if entry.owner != owner {
            return Err(RegistryError::WrongOwner);
        }
        if !entry.accepts_input {
            return Err(RegistryError::Inactive);
        }
        if entry.challenge.is_some() {
            return Err(RegistryError::ChallengeExists);
        }
        entry.challenge = Some(ChallengeBinding {
            wire_id: wire_id.0,
            core_id,
        });
        Ok(())
    }

    /// Logical close/failure revokes input and challenge authority immediately;
    /// the entry stays present until `retire` receives post-reaper evidence.
    pub(crate) fn invalidate(&mut self, session_id: SessionId, generation: u64) -> bool {
        let Some(entry) = self
            .entries
            .iter_mut()
            .flatten()
            .find(|entry| entry.core_id == session_id && entry.generation == generation)
        else {
            return false;
        };
        entry.accepts_input = false;
        entry.challenge = None;
        true
    }

    pub(crate) fn mark_close_acknowledgeable(
        &mut self,
        session_id: SessionId,
        generation: u64,
    ) -> bool {
        let Some(entry) = self
            .entries
            .iter_mut()
            .flatten()
            .find(|entry| entry.core_id == session_id && entry.generation == generation)
        else {
            return false;
        };
        entry.close_acknowledgeable = true;
        true
    }

    pub(crate) fn mark_close_dispatched(
        &mut self,
        wire_id: &CanonicalUuid,
        session_id: SessionId,
        generation: u64,
        owner: SessionOwner,
    ) -> Option<bool> {
        let entry = self.entries.iter_mut().flatten().find(|entry| {
            entry.wire_id == wire_id.0
                && entry.core_id == session_id
                && entry.generation == generation
                && entry.owner == owner
        })?;
        let previous = entry.close_acknowledgeable;
        entry.close_acknowledgeable = true;
        Some(previous)
    }

    pub(crate) fn restore_close_acknowledgeable(
        &mut self,
        session_id: SessionId,
        generation: u64,
        previous: bool,
    ) {
        if let Some(entry) = self
            .entries
            .iter_mut()
            .flatten()
            .find(|entry| entry.core_id == session_id && entry.generation == generation)
        {
            entry.close_acknowledgeable = previous;
        }
    }

    pub(crate) fn discard_close_receipt(
        &mut self,
        wire_id: &CanonicalUuid,
        generation: u64,
        owner: SessionOwner,
    ) {
        for receipt in &mut self.retired_close {
            if receipt.is_some_and(|receipt| {
                receipt.wire_id == wire_id.0
                    && receipt.generation == generation
                    && receipt.owner == owner
            }) {
                *receipt = None;
            }
        }
    }

    pub(crate) fn close_acknowledgeable(&self, session_id: SessionId, generation: u64) -> bool {
        self.entries.iter().flatten().any(|entry| {
            entry.core_id == session_id
                && entry.generation == generation
                && entry.close_acknowledgeable
                && !entry.close_ack_consumed
                && !entry.accepts_input
        })
    }

    pub(crate) fn consume_live_close_ack(
        &mut self,
        session_id: SessionId,
        generation: u64,
    ) -> bool {
        let Some(entry) = self
            .entries
            .iter_mut()
            .flatten()
            .find(|entry| entry.core_id == session_id && entry.generation == generation)
        else {
            return false;
        };
        if !entry.close_acknowledgeable || entry.accepts_input || entry.close_ack_consumed {
            return false;
        }
        entry.close_ack_consumed = true;
        true
    }

    pub(crate) fn lookup_retired_close(
        &self,
        wire_id: &CanonicalUuid,
        generation: u64,
        owner: SessionOwner,
    ) -> Result<RetiredCloseBinding, RegistryError> {
        let Some(receipt) = self
            .retired_close
            .iter()
            .flatten()
            .find(|receipt| receipt.wire_id == wire_id.0 && receipt.generation == generation)
        else {
            return Err(RegistryError::NotFound);
        };
        if receipt.owner != owner {
            return Err(RegistryError::WrongOwner);
        }
        Ok(*receipt)
    }

    pub(crate) fn consume_retired_close(
        &mut self,
        wire_id: &CanonicalUuid,
        generation: u64,
        owner: SessionOwner,
    ) -> Result<RetiredCloseBinding, RegistryError> {
        let receipt = self.lookup_retired_close(wire_id, generation, owner)?;
        let Some(slot) = self.retired_close.iter_mut().find(|slot| {
            slot.is_some_and(|candidate| {
                candidate.wire_id == receipt.wire_id
                    && candidate.generation == receipt.generation
                    && candidate.owner == receipt.owner
            })
        }) else {
            return Err(RegistryError::NotFound);
        };
        *slot = None;
        Ok(receipt)
    }

    /// Remove close evidence for a disconnected owner and prevent a queued
    /// native retirement from recreating it afterward.
    pub(crate) fn purge_close_receipts_for_owner(&mut self, owner: SessionOwner) {
        for receipt in &mut self.retired_close {
            if receipt.is_some_and(|receipt| receipt.owner == owner) {
                *receipt = None;
            }
        }
        for entry in self.entries.iter_mut().flatten() {
            if entry.owner == owner {
                entry.retain_close_receipt = false;
            }
        }
    }

    pub(crate) fn retire(&mut self, session_id: SessionId, generation: u64) -> bool {
        let Some(slot) = self.entries.iter_mut().find(|slot| {
            slot.is_some_and(|entry| entry.core_id == session_id && entry.generation == generation)
        }) else {
            return false;
        };
        if let Some(entry) = *slot
            && entry.retain_close_receipt
            && entry.close_acknowledgeable
            && !entry.close_ack_consumed
        {
            self.retired_close[self.next_retired_close] = Some(RetiredCloseBinding {
                wire_id: entry.wire_id,
                core_id: entry.core_id,
                generation: entry.generation,
                owner: entry.owner,
                kind: entry.kind,
            });
            self.next_retired_close = (self.next_retired_close + 1) % MAX_RETIRED_CLOSE_RECEIPTS;
        }
        *slot = None;
        true
    }

    pub(crate) fn len(&self) -> usize {
        self.entries.iter().flatten().count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn uuid(value: u128) -> CanonicalUuid {
        CanonicalUuid(Uuid::from_u128(value))
    }

    fn owner() -> SessionOwner {
        SessionOwner {
            auth_session_id: Uuid::from_u128(100),
            socket_instance: 12,
            lease_generation: 7,
        }
    }

    #[test]
    fn registration_is_bounded_and_requires_exact_owner_and_generation() {
        let mut registry = SessionRegistry::new();
        for index in 0..MAX_LIVE_SESSION_BINDINGS {
            registry
                .register_with_rdp_resize_ready(
                    &uuid(index as u128 + 1),
                    SessionId(index as u64 + 1),
                    9,
                    owner(),
                    cm_core::ConnectionKind::Ssh,
                    false,
                )
                .expect("register bounded slot");
        }
        assert_eq!(registry.len(), MAX_LIVE_SESSION_BINDINGS);
        assert_eq!(
            registry.register_with_rdp_resize_ready(
                &uuid(20),
                SessionId(20),
                9,
                owner(),
                cm_core::ConnectionKind::Ssh,
                false
            ),
            Err(RegistryError::Capacity)
        );
        assert_eq!(
            registry.resolve(&uuid(1), 8, owner(), true),
            Err(RegistryError::NotFound)
        );
        assert_eq!(
            registry.resolve(
                &uuid(1),
                9,
                SessionOwner {
                    socket_instance: 13,
                    ..owner()
                },
                true
            ),
            Err(RegistryError::WrongOwner)
        );
    }

    #[test]
    fn retired_close_receipt_is_exact_one_shot_and_bounded() {
        let mut registry = SessionRegistry::new();
        let wire = uuid(41);
        registry
            .register_with_rdp_resize_ready(
                &wire,
                SessionId(41),
                9,
                owner(),
                cm_core::ConnectionKind::Ssh,
                false,
            )
            .unwrap();
        registry.mark_close_acknowledgeable(SessionId(41), 9);
        registry.invalidate(SessionId(41), 9);
        assert!(registry.retire(SessionId(41), 9));

        assert_eq!(
            registry.lookup_retired_close(&wire, 9, owner()),
            Ok(RetiredCloseBinding {
                wire_id: wire.0,
                core_id: SessionId(41),
                generation: 9,
                owner: owner(),
                kind: cm_core::ConnectionKind::Ssh,
            })
        );
        assert_eq!(
            registry.lookup_retired_close(
                &wire,
                9,
                SessionOwner {
                    socket_instance: 13,
                    ..owner()
                }
            ),
            Err(RegistryError::WrongOwner)
        );
        assert_eq!(
            registry.lookup_retired_close(&wire, 10, owner()),
            Err(RegistryError::NotFound)
        );
        assert_eq!(
            registry.lookup_retired_close(&uuid(42), 9, owner()),
            Err(RegistryError::NotFound)
        );
        assert!(registry.consume_retired_close(&wire, 9, owner()).is_ok());
        assert_eq!(
            registry.consume_retired_close(&wire, 9, owner()),
            Err(RegistryError::NotFound)
        );

        for index in 0..=MAX_RETIRED_CLOSE_RECEIPTS {
            let wire_id = uuid(100 + index as u128);
            let core_id = SessionId(100 + index as u64);
            registry
                .register_with_rdp_resize_ready(
                    &wire_id,
                    core_id,
                    1,
                    owner(),
                    cm_core::ConnectionKind::Ssh,
                    false,
                )
                .unwrap();
            registry.mark_close_acknowledgeable(core_id, 1);
            registry.retire(core_id, 1);
        }
        assert_eq!(
            registry.lookup_retired_close(&uuid(100), 1, owner()),
            Err(RegistryError::NotFound),
            "the fixed ring evicts its oldest receipt"
        );
        assert!(
            registry
                .lookup_retired_close(&uuid(100 + MAX_RETIRED_CLOSE_RECEIPTS as u128), 1, owner())
                .is_ok()
        );
    }

    #[test]
    fn retirement_receipts_are_purged_for_disconnected_owner() {
        let mut registry = SessionRegistry::new();
        let wire = uuid(61);
        registry
            .register_with_rdp_resize_ready(
                &wire,
                SessionId(61),
                4,
                owner(),
                cm_core::ConnectionKind::Ssh,
                false,
            )
            .unwrap();
        registry.mark_close_acknowledgeable(SessionId(61), 4);
        registry.purge_close_receipts_for_owner(owner());
        registry.retire(SessionId(61), 4);
        assert_eq!(
            registry.lookup_retired_close(&wire, 4, owner()),
            Err(RegistryError::NotFound)
        );
    }

    #[test]
    fn issued_challenge_is_owner_bound_and_one_per_live_generation() {
        let mut registry = SessionRegistry::new();
        let session_wire = uuid(1);
        let challenge_wire = uuid(2);
        registry
            .register_with_rdp_resize_ready(
                &session_wire,
                SessionId(4),
                6,
                owner(),
                cm_core::ConnectionKind::Ssh,
                false,
            )
            .expect("session");
        registry
            .register_challenge(SessionId(4), 6, owner(), &challenge_wire, ChallengeId(88))
            .expect("issued challenge");
        assert_eq!(
            registry.resolve_challenge(SessionId(4), 6, owner(), &challenge_wire),
            Ok(ChallengeId(88))
        );
        assert_eq!(
            registry.resolve_challenge(SessionId(4), 7, owner(), &challenge_wire),
            Err(RegistryError::NotFound)
        );
        assert_eq!(
            registry.resolve_challenge(
                SessionId(4),
                6,
                SessionOwner {
                    socket_instance: 13,
                    ..owner()
                },
                &challenge_wire,
            ),
            Err(RegistryError::WrongOwner)
        );
        assert_eq!(
            registry.resolve_challenge(SessionId(4), 6, owner(), &uuid(3)),
            Err(RegistryError::NotFound)
        );
        assert_eq!(
            registry.register_challenge(
                SessionId(4),
                6,
                SessionOwner {
                    auth_session_id: Uuid::from_u128(101),
                    ..owner()
                },
                &uuid(3),
                ChallengeId(89)
            ),
            Err(RegistryError::WrongOwner)
        );
        assert_eq!(
            registry.register_challenge(SessionId(4), 6, owner(), &uuid(3), ChallengeId(89)),
            Err(RegistryError::ChallengeExists)
        );
        assert_eq!(
            registry.cancel_challenge_and_get_wire(SessionId(4), 7, ChallengeId(88)),
            None
        );
        assert_eq!(
            registry.cancel_challenge_and_get_wire(SessionId(4), 6, ChallengeId(89)),
            None
        );
        assert_eq!(
            registry.cancel_challenge_and_get_wire(SessionId(4), 6, ChallengeId(88)),
            Some(challenge_wire)
        );
    }

    #[test]
    fn logical_invalidation_keeps_route_until_exact_retirement() {
        let mut registry = SessionRegistry::new();
        registry
            .register_with_rdp_resize_ready(
                &uuid(1),
                SessionId(4),
                6,
                owner(),
                cm_core::ConnectionKind::Ssh,
                false,
            )
            .expect("session");
        assert!(registry.invalidate(SessionId(4), 6));
        assert_eq!(
            registry.resolve(&uuid(1), 6, owner(), true),
            Err(RegistryError::Inactive)
        );
        assert!(registry.resolve(&uuid(1), 6, owner(), false).is_ok());
        assert!(!registry.retire(SessionId(4), 7));
        assert!(registry.retire(SessionId(4), 6));
        assert_eq!(registry.len(), 0);
    }

    #[test]
    fn rdp_resize_ready_is_exact_generation_and_monotonic() {
        let mut registry = SessionRegistry::new();
        let session = SessionId(54);
        let generation = 8;
        let wire = uuid(54);
        registry
            .register_with_rdp_resize_ready(
                &wire,
                session,
                generation,
                owner(),
                cm_core::ConnectionKind::Rdp,
                false,
            )
            .expect("register not-ready RDP session");
        assert!(
            !registry
                .resolve(&wire, generation, owner(), true)
                .expect("resolve exact generation")
                .rdp_resize_ready
        );
        assert_eq!(
            registry.mark_rdp_resize_ready(session, generation + 1),
            Err(RegistryError::NotFound)
        );
        assert_eq!(
            registry.mark_rdp_resize_ready(session, generation),
            Ok(true)
        );
        assert_eq!(
            registry.mark_rdp_resize_ready(session, generation),
            Ok(false)
        );
        assert!(
            registry
                .resolve(&wire, generation, owner(), true)
                .expect("ready exact generation")
                .rdp_resize_ready
        );
        registry.invalidate(session, generation);
        assert_eq!(
            registry.mark_rdp_resize_ready(session, generation),
            Err(RegistryError::Inactive)
        );
    }
}
