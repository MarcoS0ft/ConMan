//! Bounded server-owned identities for Core sessions and authentication
//! challenges. Browser UUIDs are opaque aliases; Core identifiers never cross
//! this boundary.

use cm_core::application::{ChallengeId, SessionId};
use cm_web_protocol::CanonicalUuid;
use uuid::Uuid;

pub(crate) const MAX_LIVE_SESSION_BINDINGS: usize = 8;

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
    challenge: Option<ChallengeBinding>,
}

/// Fixed-size table. No session history or tombstones are retained after the
/// actual post-reaper retirement event.
#[derive(Debug)]
pub(crate) struct SessionRegistry {
    entries: [Option<SessionBinding>; MAX_LIVE_SESSION_BINDINGS],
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
        }
    }

    /// Register only after Core returns a successful `SessionOpened` result.
    pub(crate) fn register_with_rdp_resize_ready(
        &mut self,
        wire_id: &CanonicalUuid,
        core_id: SessionId,
        generation: u64,
        owner: SessionOwner,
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
            challenge: None,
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

    pub(crate) fn retire(&mut self, session_id: SessionId, generation: u64) -> bool {
        let Some(slot) = self.entries.iter_mut().find(|slot| {
            slot.is_some_and(|entry| entry.core_id == session_id && entry.generation == generation)
        }) else {
            return false;
        };
        *slot = None;
        true
    }

    #[cfg(test)]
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
                    false,
                )
                .expect("register bounded slot");
        }
        assert_eq!(registry.len(), MAX_LIVE_SESSION_BINDINGS);
        assert_eq!(
            registry.register_with_rdp_resize_ready(&uuid(20), SessionId(20), 9, owner(), false),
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
    fn issued_challenge_is_owner_bound_and_one_per_live_generation() {
        let mut registry = SessionRegistry::new();
        let session_wire = uuid(1);
        let challenge_wire = uuid(2);
        registry
            .register_with_rdp_resize_ready(&session_wire, SessionId(4), 6, owner(), false)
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
            .register_with_rdp_resize_ready(&uuid(1), SessionId(4), 6, owner(), false)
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
            .register_with_rdp_resize_ready(&wire, session, generation, owner(), false)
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
