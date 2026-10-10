//! Bounded SSH and RDP certificate challenge handoff between a session driver
//! and its owner.
//!
//! Synchronous driver verifiers may wait for the owner to publish a challenge
//! and deliver one response. The owner itself only polls
//! [`SessionChallengeRouter::try_take_pending`] and never blocks on this bridge.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TryRecvError, TrySendError};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use cm_core::Secret;
use cm_core::application::{
    AppCommand, ChallengeDto, ChallengeId, ChallengeKind, ChallengeResponse, SessionId,
};
use cm_core::rdp::{CertDecision, CertInfo, CertSituation, CertVerifier};
use cm_core::ssh::{
    HostKeyDecision, HostKeyInfo, HostKeyVerifier, KbdInteractiveChallenge, KbdInteractiveHandler,
};

pub const MAX_SESSION_CHALLENGE_ROUTERS: usize = 8;
pub const SESSION_CHALLENGE_TTL_MS: u64 = 120_000;
pub const MAX_CHALLENGES_PER_SESSION_GENERATION: usize = 17;
const MAX_HOST_BYTES: usize = 253;
const MAX_FINGERPRINT_BYTES: usize = 4096;
const MAX_KEYBOARD_PROMPTS: usize = 32;
const MAX_PROMPT_BYTES: usize = 256;
const MAX_CHALLENGE_SECRET_BYTES: usize = 64 * 1024;
const MAX_RESPONSE_SECRETS_BYTES: usize = MAX_KEYBOARD_PROMPTS * MAX_CHALLENGE_SECRET_BYTES;
// `AppCommand::capacity_bytes` remains the authority for the actual owned
// response charge. This ceiling leaves room for its fixed command/envelope
// and prompt-vector storage while bounding spare capacity around the frozen
// 32 x 64 KiB secret maximum.
const MAX_RESPONSE_COMMAND_BYTES: usize = MAX_RESPONSE_SECRETS_BYTES + 4096;

/// Monotonic process clock used by challenge deadlines. The owner and routers
/// must share the same process clock origin.
pub trait ChallengeClock: Send + Sync {
    fn now_ms(&self) -> u64;
}

#[derive(Debug, Default)]
pub struct ProcessChallengeClock;

impl ChallengeClock for ProcessChallengeClock {
    fn now_ms(&self) -> u64 {
        static ORIGIN: OnceLock<Instant> = OnceLock::new();
        u64::try_from(ORIGIN.get_or_init(Instant::now).elapsed().as_millis()).unwrap_or(u64::MAX)
    }
}

/// A checked monotonic allocator shared by every live session router.
#[derive(Debug)]
pub struct ChallengeIdAllocator {
    next: AtomicU64,
}

impl Default for ChallengeIdAllocator {
    fn default() -> Self {
        Self {
            next: AtomicU64::new(1),
        }
    }
}

impl ChallengeIdAllocator {
    pub fn next_id(&self) -> Option<ChallengeId> {
        self.next
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |next| {
                next.checked_add(1)
            })
            .ok()
            .map(ChallengeId)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChallengeRouterError {
    StaleSession,
    NotFound,
    ChallengeExpired,
    ChallengeAlreadyAnswered,
    Validation,
    ResourceLimit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChallengeOutcome {
    Answered,
    Expired,
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExpectedResponse {
    HostKey,
    RdpCertificate,
    KeyboardInteractive(usize),
}

enum DriverReply {
    HostKey(HostKeyDecision),
    RdpCertificate(CertDecision),
    KeyboardInteractive(Option<Vec<Secret>>),
}

struct ActiveChallenge {
    id: ChallengeId,
    expires_at_ms: u64,
    expected: ExpectedResponse,
    dto: Option<ChallengeDto>,
    reply: SyncSender<DriverReply>,
}

#[derive(Debug, Clone, Copy)]
struct HistoryEntry {
    id: ChallengeId,
    outcome: ChallengeOutcome,
}

struct State {
    closed: bool,
    issued_count: usize,
    history: [Option<HistoryEntry>; MAX_CHALLENGES_PER_SESSION_GENERATION],
    history_len: usize,
    active: Option<ActiveChallenge>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            closed: false,
            issued_count: 0,
            history: [None; MAX_CHALLENGES_PER_SESSION_GENERATION],
            history_len: 0,
            active: None,
        }
    }
}

struct Inner {
    session_id: SessionId,
    session_generation: u64,
    ids: Arc<ChallengeIdAllocator>,
    clock: Arc<dyn ChallengeClock>,
    state: Mutex<State>,
    request_tx: SyncSender<ChallengeId>,
    request_rx: Mutex<Receiver<ChallengeId>>,
}

/// One per-session, one-slot challenge bridge. The constructor owner enforces
/// the process-wide eight-session bound before constructing a router.
pub struct SessionChallengeRouter {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for SessionChallengeRouter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionChallengeRouter")
            .field("session_id", &self.inner.session_id)
            .field("session_generation", &self.inner.session_generation)
            .finish_non_exhaustive()
    }
}

impl SessionChallengeRouter {
    #[must_use]
    pub fn new(
        session_id: SessionId,
        session_generation: u64,
        ids: Arc<ChallengeIdAllocator>,
        clock: Arc<dyn ChallengeClock>,
    ) -> Self {
        let (request_tx, request_rx) = mpsc::sync_channel(1);
        Self {
            inner: Arc::new(Inner {
                session_id,
                session_generation,
                ids,
                clock,
                state: Mutex::new(State::default()),
                request_tx,
                request_rx: Mutex::new(request_rx),
            }),
        }
    }

    #[must_use]
    pub fn session_id(&self) -> SessionId {
        self.inner.session_id
    }

    #[must_use]
    pub fn session_generation(&self) -> u64 {
        self.inner.session_generation
    }

    #[must_use]
    pub fn host_key_verifier(&self) -> Arc<dyn HostKeyVerifier> {
        Arc::new(HostKeyVerifierAdapter(Arc::clone(&self.inner)))
    }

    /// Build a certificate verifier whose unknown/mismatched decisions are
    /// routed through this session generation's one-shot C1 challenge.
    #[must_use]
    pub fn rdp_cert_verifier(&self) -> Arc<dyn CertVerifier> {
        Arc::new(RdpCertificateVerifierAdapter(Arc::clone(&self.inner)))
    }

    #[must_use]
    pub fn keyboard_interactive_handler(&self) -> Arc<dyn KbdInteractiveHandler> {
        Arc::new(KeyboardInteractiveAdapter(Arc::clone(&self.inner)))
    }

    /// Poll one bounded request for the owner to enqueue as `ChallengeIssued`.
    /// A request which expired or was cancelled before polling is discarded.
    pub fn try_take_pending(&self) -> Option<ChallengeDto> {
        let _ = self.expire_due();
        let id = {
            let receiver = self
                .inner
                .request_rx
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match receiver.try_recv() {
                Ok(id) => id,
                Err(TryRecvError::Empty | TryRecvError::Disconnected) => return None,
            }
        };
        let mut state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.closed {
            return None;
        }
        let active = state.active.as_ref()?;
        if active.id != id {
            return None;
        }
        let now = self.inner.clock.now_ms();
        if active.expires_at_ms <= now {
            let active = state.active.take().expect("active challenge was checked");
            record(&mut state, active.id, ChallengeOutcome::Expired);
            let _ = active.reply.try_send(default_reply(active.expected));
            return None;
        }
        let remaining_ms = active
            .expires_at_ms
            .saturating_sub(now)
            .min(SESSION_CHALLENGE_TTL_MS) as u32;
        let active = state.active.as_mut().expect("active challenge was checked");
        let mut dto = active.dto.take()?;
        dto.remaining_ms = remaining_ms;
        Some(dto)
    }

    /// Consume one existing C1 response for this exact session generation.
    /// Its actual retained-capacity charge comes from Core's central command
    /// accounting, not a cm-session estimate.
    pub fn respond(&self, command: AppCommand) -> Result<(), ChallengeRouterError> {
        let AppCommand::RespondChallenge {
            session_id,
            session_generation,
            challenge_id,
            response,
        } = command
        else {
            return Err(ChallengeRouterError::Validation);
        };
        if session_id != self.inner.session_id
            || session_generation != self.inner.session_generation
        {
            return Err(ChallengeRouterError::StaleSession);
        }
        let command = AppCommand::RespondChallenge {
            session_id,
            session_generation,
            challenge_id,
            response,
        };
        let charge = command
            .capacity_bytes()
            .map_err(|_| ChallengeRouterError::ResourceLimit)?;
        if charge > MAX_RESPONSE_COMMAND_BYTES {
            return Err(ChallengeRouterError::ResourceLimit);
        }
        let AppCommand::RespondChallenge { response, .. } = command else {
            unreachable!("command variant was checked above")
        };

        let now = self.inner.clock.now_ms();
        let mut state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.closed {
            return Err(ChallengeRouterError::NotFound);
        }
        let Some(active) = state.active.as_ref() else {
            return Err(history_error(&state, challenge_id));
        };
        if active.id != challenge_id {
            return Err(history_error(&state, challenge_id));
        }
        if active.dto.is_some() {
            return Err(ChallengeRouterError::NotFound);
        }
        if now >= active.expires_at_ms {
            let active = state.active.take().expect("active challenge was checked");
            record(&mut state, active.id, ChallengeOutcome::Expired);
            let _ = active.reply.try_send(default_reply(active.expected));
            return Err(ChallengeRouterError::ChallengeExpired);
        }
        let expected = active.expected;
        let reply = match (expected, response) {
            (ExpectedResponse::HostKey, ChallengeResponse::AcceptSshHostKey) => {
                DriverReply::HostKey(HostKeyDecision::Accept)
            }
            (ExpectedResponse::HostKey, ChallengeResponse::RejectSshHostKey) => {
                DriverReply::HostKey(HostKeyDecision::Reject)
            }
            (ExpectedResponse::HostKey, ChallengeResponse::Cancel) => {
                DriverReply::HostKey(HostKeyDecision::Reject)
            }
            (ExpectedResponse::RdpCertificate, ChallengeResponse::AcceptRdpCertificate) => {
                DriverReply::RdpCertificate(CertDecision::AcceptAndRemember)
            }
            (ExpectedResponse::RdpCertificate, ChallengeResponse::RejectRdpCertificate)
            | (ExpectedResponse::RdpCertificate, ChallengeResponse::Cancel) => {
                DriverReply::RdpCertificate(CertDecision::Reject)
            }
            (
                ExpectedResponse::KeyboardInteractive(count),
                ChallengeResponse::KeyboardInteractive(answers),
            ) if answers.len() == count
                && answers.len() <= MAX_KEYBOARD_PROMPTS
                && answers.capacity() <= MAX_KEYBOARD_PROMPTS =>
            {
                DriverReply::KeyboardInteractive(Some(answers))
            }
            (ExpectedResponse::KeyboardInteractive(_), ChallengeResponse::Cancel) => {
                DriverReply::KeyboardInteractive(None)
            }
            _ => return Err(ChallengeRouterError::Validation),
        };
        let active = state.active.take().expect("active challenge was checked");
        record(&mut state, active.id, ChallengeOutcome::Answered);
        if active.reply.try_send(reply).is_err() {
            let last_history = state.history_len - 1;
            state.history[last_history] = Some(HistoryEntry {
                id: active.id,
                outcome: ChallengeOutcome::Expired,
            });
            Err(ChallengeRouterError::ChallengeExpired)
        } else {
            Ok(())
        }
    }

    /// Cancel one outstanding callback because C1 could not retain or publish
    /// its critical challenge notification. Returns false for stale IDs.
    pub fn cancel(&self, challenge_id: ChallengeId) -> bool {
        let mut state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(active) = state.active.as_ref() else {
            return false;
        };
        if active.id != challenge_id {
            return false;
        }
        let active = state.active.take().expect("active challenge was checked");
        record(&mut state, active.id, ChallengeOutcome::Cancelled);
        let _ = active.reply.try_send(default_reply(active.expected));
        true
    }

    /// Wake an expired driver waiter. Call from the owner pump; the driver
    /// also has its own deadline wait so a stalled pump cannot extend TTL.
    pub fn expire_due(&self) -> Option<ChallengeId> {
        let now = self.inner.clock.now_ms();
        let mut state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let expired = state
            .active
            .as_ref()
            .filter(|active| active.expires_at_ms <= now)
            .map(|active| active.id)?;
        let active = state.active.take().expect("expired challenge was checked");
        record(&mut state, active.id, ChallengeOutcome::Expired);
        let _ = active.reply.try_send(default_reply(active.expected));
        Some(expired)
    }

    /// Close the bridge and reject/cancel only its current waiter.
    pub fn close(&self) -> Option<ChallengeId> {
        let mut state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.closed {
            return None;
        }
        state.closed = true;
        let active = state.active.take()?;
        record(&mut state, active.id, ChallengeOutcome::Cancelled);
        let _ = active.reply.try_send(default_reply(active.expected));
        Some(active.id)
    }

    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .closed
    }

    fn request(
        inner: &Arc<Inner>,
        kind: ChallengeKind,
        expected: ExpectedResponse,
    ) -> Option<DriverReply> {
        let id = inner.ids.next_id()?;
        let now = inner.clock.now_ms();
        let expires_at_ms = now.checked_add(SESSION_CHALLENGE_TTL_MS)?;
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        {
            let mut state = inner
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if state.closed
                || state.active.is_some()
                || state.issued_count == MAX_CHALLENGES_PER_SESSION_GENERATION
            {
                return None;
            }
            state.issued_count += 1;
            let dto = ChallengeDto {
                challenge_id: id,
                session_id: inner.session_id,
                session_generation: inner.session_generation,
                // This placeholder is private until try_take_pending, which
                // replaces it with the remaining duration at publication.
                remaining_ms: SESSION_CHALLENGE_TTL_MS as u32,
                kind,
            };
            state.active = Some(ActiveChallenge {
                id,
                expires_at_ms,
                expected,
                dto: Some(dto),
                reply: reply_tx,
            });
            match inner.request_tx.try_send(id) {
                Ok(()) => {}
                Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => {
                    let active = state.active.take().expect("just installed challenge");
                    record(&mut state, active.id, ChallengeOutcome::Cancelled);
                    return None;
                }
            }
        }

        let remaining = expires_at_ms.saturating_sub(inner.clock.now_ms());
        if remaining == 0 {
            return SessionChallengeRouter::expire_waiter(inner, id, &reply_rx);
        }
        match reply_rx.recv_timeout(Duration::from_millis(remaining)) {
            Ok(reply) => Some(reply),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                let mut state = inner
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if inner.clock.now_ms() < expires_at_ms {
                    if let Ok(reply) = reply_rx.try_recv() {
                        return Some(reply);
                    }
                    drop(state);
                    return SessionChallengeRouter::request_wait_after_timeout(
                        inner,
                        id,
                        expires_at_ms,
                        &reply_rx,
                    );
                }
                if state.active.as_ref().is_some_and(|active| active.id == id) {
                    let active = state.active.take().expect("active id was checked");
                    record(&mut state, active.id, ChallengeOutcome::Expired);
                    Some(default_reply(active.expected))
                } else {
                    match find_outcome(&state, id) {
                        Some(ChallengeOutcome::Answered) => reply_rx.try_recv().ok(),
                        Some(ChallengeOutcome::Expired | ChallengeOutcome::Cancelled) | None => {
                            None
                        }
                    }
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => None,
        }
    }

    fn request_wait_after_timeout(
        inner: &Arc<Inner>,
        id: ChallengeId,
        expires_at_ms: u64,
        reply_rx: &Receiver<DriverReply>,
    ) -> Option<DriverReply> {
        let remaining = expires_at_ms.saturating_sub(inner.clock.now_ms());
        if remaining == 0 {
            return SessionChallengeRouter::expire_waiter(inner, id, reply_rx);
        }
        match reply_rx.recv_timeout(Duration::from_millis(remaining)) {
            Ok(reply) => Some(reply),
            Err(mpsc::RecvTimeoutError::Disconnected) => None,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                let mut state = inner
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if state.active.as_ref().is_some_and(|active| active.id == id) {
                    let active = state.active.take().expect("active id was checked");
                    record(&mut state, active.id, ChallengeOutcome::Expired);
                    Some(default_reply(active.expected))
                } else {
                    reply_rx.try_recv().ok()
                }
            }
        }
    }

    fn expire_waiter(
        inner: &Arc<Inner>,
        id: ChallengeId,
        reply_rx: &Receiver<DriverReply>,
    ) -> Option<DriverReply> {
        // A response admitted before the deadline may already be queued even
        // if this thread was descheduled until after the absolute expiry.
        if let Ok(reply) = reply_rx.try_recv() {
            return Some(reply);
        }
        let mut state = inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.active.as_ref().is_some_and(|active| active.id == id) {
            let active = state.active.take().expect("active id was checked");
            record(&mut state, id, ChallengeOutcome::Expired);
            Some(default_reply(active.expected))
        } else {
            match find_outcome(&state, id) {
                Some(ChallengeOutcome::Answered) => reply_rx.try_recv().ok(),
                Some(ChallengeOutcome::Expired | ChallengeOutcome::Cancelled) | None => None,
            }
        }
    }
}

impl Drop for SessionChallengeRouter {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

fn history_error(state: &State, id: ChallengeId) -> ChallengeRouterError {
    match find_outcome(state, id) {
        Some(ChallengeOutcome::Expired) => ChallengeRouterError::ChallengeExpired,
        Some(ChallengeOutcome::Answered | ChallengeOutcome::Cancelled) => {
            ChallengeRouterError::ChallengeAlreadyAnswered
        }
        None => ChallengeRouterError::NotFound,
    }
}

fn find_outcome(state: &State, id: ChallengeId) -> Option<ChallengeOutcome> {
    state.history[..state.history_len]
        .iter()
        .flatten()
        .find(|entry| entry.id == id)
        .map(|entry| entry.outcome)
}

fn record(state: &mut State, id: ChallengeId, outcome: ChallengeOutcome) {
    debug_assert!(state.history_len < MAX_CHALLENGES_PER_SESSION_GENERATION);
    state.history[state.history_len] = Some(HistoryEntry { id, outcome });
    state.history_len += 1;
}

fn default_reply(expected: ExpectedResponse) -> DriverReply {
    match expected {
        ExpectedResponse::HostKey => DriverReply::HostKey(HostKeyDecision::Reject),
        ExpectedResponse::RdpCertificate => DriverReply::RdpCertificate(CertDecision::Reject),
        ExpectedResponse::KeyboardInteractive(_) => DriverReply::KeyboardInteractive(None),
    }
}

struct HostKeyVerifierAdapter(Arc<Inner>);

impl HostKeyVerifier for HostKeyVerifierAdapter {
    fn decide(&self, info: &HostKeyInfo) -> HostKeyDecision {
        if info.host.len() > MAX_HOST_BYTES
            || info.host.capacity() > MAX_HOST_BYTES
            || info.fingerprint.len() > MAX_FINGERPRINT_BYTES
            || info.fingerprint.capacity() > MAX_FINGERPRINT_BYTES
        {
            return HostKeyDecision::Reject;
        }
        let mut host = String::new();
        if host.try_reserve_exact(info.host.len()).is_err() {
            return HostKeyDecision::Reject;
        }
        host.push_str(&info.host);
        if host.capacity() > MAX_HOST_BYTES {
            return HostKeyDecision::Reject;
        }
        let mut fingerprint = String::new();
        if fingerprint
            .try_reserve_exact(info.fingerprint.len())
            .is_err()
        {
            return HostKeyDecision::Reject;
        }
        fingerprint.push_str(&info.fingerprint);
        if fingerprint.capacity() > MAX_FINGERPRINT_BYTES {
            return HostKeyDecision::Reject;
        }
        let changed = matches!(
            info.situation,
            cm_core::ssh::HostKeySituation::Mismatch { .. }
        );
        match SessionChallengeRouter::request(
            &self.0,
            ChallengeKind::SshHost {
                host,
                fingerprint,
                changed,
            },
            ExpectedResponse::HostKey,
        ) {
            Some(DriverReply::HostKey(decision)) => decision,
            _ => HostKeyDecision::Reject,
        }
    }
}

struct RdpCertificateVerifierAdapter(Arc<Inner>);

impl CertVerifier for RdpCertificateVerifierAdapter {
    fn decide(&self, info: &CertInfo) -> CertDecision {
        if info.host.len() > MAX_HOST_BYTES
            || info.host.capacity() > MAX_HOST_BYTES
            || info.fingerprint.len() > MAX_FINGERPRINT_BYTES
            || info.fingerprint.capacity() > MAX_FINGERPRINT_BYTES
        {
            return CertDecision::Reject;
        }
        let mut host = String::new();
        if host.try_reserve_exact(info.host.len()).is_err() {
            return CertDecision::Reject;
        }
        host.push_str(&info.host);
        if host.capacity() > MAX_HOST_BYTES {
            return CertDecision::Reject;
        }
        let mut fingerprint = String::new();
        if fingerprint
            .try_reserve_exact(info.fingerprint.len())
            .is_err()
        {
            return CertDecision::Reject;
        }
        fingerprint.push_str(&info.fingerprint);
        if fingerprint.capacity() > MAX_FINGERPRINT_BYTES {
            return CertDecision::Reject;
        }
        let changed = matches!(info.situation, CertSituation::Mismatch { .. });
        match SessionChallengeRouter::request(
            &self.0,
            ChallengeKind::RdpCertificate {
                host,
                fingerprint,
                changed,
            },
            ExpectedResponse::RdpCertificate,
        ) {
            Some(DriverReply::RdpCertificate(decision)) => decision,
            _ => CertDecision::Reject,
        }
    }
}

struct KeyboardInteractiveAdapter(Arc<Inner>);

impl KbdInteractiveHandler for KeyboardInteractiveAdapter {
    fn respond(&self, challenge: &KbdInteractiveChallenge) -> Option<Vec<Secret>> {
        // The frozen ChallengeKind carries prompt text only. Server name,
        // instructions, and echo metadata are omitted; all returned answers
        // remain Secret values and are treated as masked input.
        if challenge.prompts.len() > MAX_KEYBOARD_PROMPTS
            || challenge.prompts.capacity() > MAX_KEYBOARD_PROMPTS
        {
            return None;
        }
        let mut prompts = Vec::new();
        prompts.try_reserve_exact(challenge.prompts.len()).ok()?;
        for prompt in &challenge.prompts {
            if prompt.text.len() > MAX_PROMPT_BYTES || prompt.text.capacity() > MAX_PROMPT_BYTES {
                return None;
            }
            let mut text = String::new();
            text.try_reserve_exact(prompt.text.len()).ok()?;
            text.push_str(&prompt.text);
            if text.capacity() > MAX_PROMPT_BYTES {
                return None;
            }
            prompts.push(text);
        }
        if prompts.capacity() > MAX_KEYBOARD_PROMPTS {
            return None;
        }
        let prompt_count = prompts.len();
        match SessionChallengeRouter::request(
            &self.0,
            ChallengeKind::KeyboardInteractive(prompts),
            ExpectedResponse::KeyboardInteractive(prompt_count),
        ) {
            Some(DriverReply::KeyboardInteractive(answers)) => answers,
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cm_core::ssh::{HostKeySituation, KbdInteractivePrompt, KnownHostSource};
    use std::sync::atomic::AtomicU64;
    use std::thread;

    #[derive(Default)]
    struct TestClock(AtomicU64);

    impl ChallengeClock for TestClock {
        fn now_ms(&self) -> u64 {
            self.0.load(Ordering::SeqCst)
        }
    }

    struct ExpiresBeforeFirstWaitClock(AtomicU64);

    impl ChallengeClock for ExpiresBeforeFirstWaitClock {
        fn now_ms(&self) -> u64 {
            if self.0.fetch_add(1, Ordering::SeqCst) == 0 {
                0
            } else {
                SESSION_CHALLENGE_TTL_MS
            }
        }
    }

    struct CrossesDuringFollowupClock(AtomicU64);

    impl ChallengeClock for CrossesDuringFollowupClock {
        fn now_ms(&self) -> u64 {
            match self.0.fetch_add(1, Ordering::SeqCst) {
                0 => 0,
                1 | 2 => SESSION_CHALLENGE_TTL_MS - 1,
                _ => SESSION_CHALLENGE_TTL_MS,
            }
        }
    }

    fn router() -> (SessionChallengeRouter, Arc<TestClock>) {
        let clock = Arc::new(TestClock::default());
        let router = SessionChallengeRouter::new(
            SessionId(9),
            3,
            Arc::new(ChallengeIdAllocator::default()),
            clock.clone(),
        );
        (router, clock)
    }

    fn wait_for_challenge(router: &SessionChallengeRouter) -> ChallengeDto {
        let until = Instant::now() + Duration::from_secs(1);
        loop {
            if let Some(challenge) = router.try_take_pending() {
                return challenge;
            }
            assert!(Instant::now() < until, "driver did not enqueue a challenge");
            thread::yield_now();
        }
    }

    fn wait_for_active_id(router: &SessionChallengeRouter) -> ChallengeId {
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            if let Some(id) = router
                .inner
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .active
                .as_ref()
                .map(|active| active.id)
            {
                return id;
            }
            assert!(
                Instant::now() < deadline,
                "driver did not issue a challenge"
            );
            thread::yield_now();
        }
    }

    fn host_info() -> HostKeyInfo {
        HostKeyInfo {
            host: "example.invalid".into(),
            port: 22,
            algorithm: "ssh-ed25519".into(),
            fingerprint: "SHA256:abcdef".into(),
            situation: HostKeySituation::Unknown,
        }
    }

    fn certificate_info(situation: CertSituation) -> CertInfo {
        CertInfo {
            host: "rdp.example.invalid".into(),
            port: 3389,
            fingerprint: "SHA256:0123456789abcdef".into(),
            subject: "CN=rdp.example.invalid".into(),
            situation,
        }
    }

    fn respond(
        router: &SessionChallengeRouter,
        challenge: &ChallengeDto,
        response: ChallengeResponse,
    ) -> Result<(), ChallengeRouterError> {
        router.respond(AppCommand::RespondChallenge {
            session_id: challenge.session_id,
            session_generation: challenge.session_generation,
            challenge_id: challenge.challenge_id,
            response,
        })
    }

    #[test]
    fn host_trust_round_trip_uses_existing_core_dto_and_accepts_only_matching_id() {
        let (router, _) = router();
        let verifier = router.host_key_verifier();
        let driver = thread::spawn(move || verifier.decide(&host_info()));
        let challenge = wait_for_challenge(&router);
        assert_eq!(challenge.session_id, SessionId(9));
        assert_eq!(challenge.session_generation, 3);
        assert_eq!(challenge.remaining_ms, SESSION_CHALLENGE_TTL_MS as u32);
        assert!(matches!(challenge.kind, ChallengeKind::SshHost { .. }));
        assert_eq!(
            respond(&router, &challenge, ChallengeResponse::AcceptSshHostKey),
            Ok(())
        );
        assert_eq!(driver.join().unwrap(), HostKeyDecision::Accept);
        assert_eq!(
            respond(&router, &challenge, ChallengeResponse::AcceptSshHostKey),
            Err(ChallengeRouterError::ChallengeAlreadyAnswered)
        );
    }

    #[test]
    fn rdp_certificate_first_use_accepts_only_after_exact_generation_response() {
        let (router, _) = router();
        let verifier = router.rdp_cert_verifier();
        let info = certificate_info(CertSituation::Unknown);
        let driver = thread::spawn(move || verifier.decide(&info));
        let challenge = wait_for_challenge(&router);
        assert_eq!(challenge.session_id, SessionId(9));
        assert_eq!(challenge.session_generation, 3);
        assert!(matches!(
            &challenge.kind,
            ChallengeKind::RdpCertificate { host, fingerprint, changed }
                if host == "rdp.example.invalid"
                    && fingerprint == "SHA256:0123456789abcdef"
                    && !changed
        ));
        assert_eq!(
            router.respond(AppCommand::RespondChallenge {
                session_id: challenge.session_id,
                session_generation: challenge.session_generation + 1,
                challenge_id: challenge.challenge_id,
                response: ChallengeResponse::AcceptRdpCertificate,
            }),
            Err(ChallengeRouterError::StaleSession)
        );
        assert_eq!(
            respond(&router, &challenge, ChallengeResponse::AcceptRdpCertificate),
            Ok(())
        );
        assert_eq!(driver.join().unwrap(), CertDecision::AcceptAndRemember);
        assert_eq!(
            respond(&router, &challenge, ChallengeResponse::AcceptRdpCertificate),
            Err(ChallengeRouterError::ChallengeAlreadyAnswered)
        );
    }

    #[test]
    fn rdp_certificate_mismatch_reject_and_cancel_fail_closed() {
        let (router, _) = router();
        let verifier = router.rdp_cert_verifier();
        let info = certificate_info(CertSituation::Mismatch {
            stored_fingerprint: "SHA256:previous".into(),
            source: cm_core::rdp::KnownCertSource::ConManStore,
        });
        let driver = thread::spawn(move || verifier.decide(&info));
        let challenge = wait_for_challenge(&router);
        assert!(matches!(
            &challenge.kind,
            ChallengeKind::RdpCertificate { changed: true, .. }
        ));
        assert_eq!(
            respond(&router, &challenge, ChallengeResponse::RejectRdpCertificate),
            Ok(())
        );
        assert_eq!(driver.join().unwrap(), CertDecision::Reject);
        assert_eq!(
            respond(&router, &challenge, ChallengeResponse::Cancel),
            Err(ChallengeRouterError::ChallengeAlreadyAnswered)
        );

        let verifier = router.rdp_cert_verifier();
        let info = certificate_info(CertSituation::Unknown);
        let driver = thread::spawn(move || verifier.decide(&info));
        let challenge = wait_for_challenge(&router);
        assert_eq!(router.close(), Some(challenge.challenge_id));
        assert_eq!(driver.join().unwrap(), CertDecision::Reject);
    }

    #[test]
    fn expired_rdp_certificate_response_is_rejected_and_cannot_be_replayed() {
        let (router, clock) = router();
        let verifier = router.rdp_cert_verifier();
        let info = certificate_info(CertSituation::Unknown);
        let driver = thread::spawn(move || verifier.decide(&info));
        let challenge = wait_for_challenge(&router);
        clock.0.store(SESSION_CHALLENGE_TTL_MS, Ordering::SeqCst);
        assert_eq!(router.expire_due(), Some(challenge.challenge_id));
        assert_eq!(driver.join().unwrap(), CertDecision::Reject);
        assert_eq!(
            respond(&router, &challenge, ChallengeResponse::AcceptRdpCertificate),
            Err(ChallengeRouterError::ChallengeExpired)
        );
    }

    #[test]
    fn oversized_rdp_certificate_metadata_fails_closed_before_issue() {
        let (router, _) = router();
        let verifier = router.rdp_cert_verifier();
        let mut info = certificate_info(CertSituation::Unknown);
        info.fingerprint = "f".repeat(MAX_FINGERPRINT_BYTES + 1);
        assert_eq!(verifier.decide(&info), CertDecision::Reject);
        assert!(router.try_take_pending().is_none());
    }

    #[test]
    fn keyboard_answers_are_ordered_secret_values_and_prompt_metadata_is_bounded() {
        let (router, _) = router();
        let handler = router.keyboard_interactive_handler();
        let driver = thread::spawn(move || {
            handler.respond(&KbdInteractiveChallenge {
                name: "ignored name".into(),
                instructions: "ignored instructions".into(),
                prompts: vec![
                    KbdInteractivePrompt {
                        text: "First code".into(),
                        echo: true,
                    },
                    KbdInteractivePrompt {
                        text: "Second code".into(),
                        echo: false,
                    },
                ],
            })
        });
        let challenge = wait_for_challenge(&router);
        assert!(matches!(
            &challenge.kind,
            ChallengeKind::KeyboardInteractive(prompts)
                if prompts == &["First code", "Second code"]
        ));
        assert_eq!(
            respond(
                &router,
                &challenge,
                ChallengeResponse::KeyboardInteractive(vec![
                    Secret::new(b"one".to_vec()),
                    Secret::new(b"two".to_vec()),
                ])
            ),
            Ok(())
        );
        let answers = driver.join().unwrap().unwrap();
        assert_eq!(answers[0].expose(), b"one");
        assert_eq!(answers[1].expose(), b"two");
    }

    #[test]
    fn stale_generation_duplicate_wrong_kind_and_wrong_answer_count_do_not_wake_waiter() {
        let (router, _) = router();
        let verifier = router.host_key_verifier();
        let driver = thread::spawn(move || verifier.decide(&host_info()));
        let challenge = wait_for_challenge(&router);
        assert_eq!(
            router.respond(AppCommand::RespondChallenge {
                session_id: challenge.session_id,
                session_generation: challenge.session_generation + 1,
                challenge_id: challenge.challenge_id,
                response: ChallengeResponse::AcceptSshHostKey,
            }),
            Err(ChallengeRouterError::StaleSession)
        );
        assert_eq!(
            respond(
                &router,
                &challenge,
                ChallengeResponse::KeyboardInteractive(Vec::new())
            ),
            Err(ChallengeRouterError::Validation)
        );
        assert_eq!(
            router.respond(AppCommand::RespondChallenge {
                session_id: SessionId(55),
                session_generation: 3,
                challenge_id: ChallengeId(u64::MAX),
                response: ChallengeResponse::AcceptSshHostKey,
            }),
            Err(ChallengeRouterError::StaleSession)
        );
        assert_eq!(
            respond(&router, &challenge, ChallengeResponse::RejectSshHostKey),
            Ok(())
        );
        assert_eq!(driver.join().unwrap(), HostKeyDecision::Reject);
    }

    #[test]
    fn a_stale_id_cannot_cancel_the_current_waiter() {
        let (router, _) = router();
        let verifier = router.host_key_verifier();
        let driver = thread::spawn(move || verifier.decide(&host_info()));
        let challenge = wait_for_challenge(&router);
        assert_eq!(
            router.respond(AppCommand::RespondChallenge {
                session_id: challenge.session_id,
                session_generation: challenge.session_generation,
                challenge_id: ChallengeId(challenge.challenge_id.0 + 100),
                response: ChallengeResponse::RejectSshHostKey,
            }),
            Err(ChallengeRouterError::NotFound)
        );
        assert!(router.try_take_pending().is_none());
        respond(&router, &challenge, ChallengeResponse::RejectSshHostKey).unwrap();
        assert_eq!(driver.join().unwrap(), HostKeyDecision::Reject);
    }

    #[test]
    fn response_uses_core_capacity_cost_and_rejects_excess_spare_capacity() {
        let (router, _) = router();
        let handler = router.keyboard_interactive_handler();
        let driver = thread::spawn(move || {
            handler.respond(&KbdInteractiveChallenge {
                name: String::new(),
                instructions: String::new(),
                prompts: vec![KbdInteractivePrompt {
                    text: "code".into(),
                    echo: false,
                }],
            })
        });
        let challenge = wait_for_challenge(&router);
        let oversized = vec![Secret::new(Vec::with_capacity(
            MAX_RESPONSE_COMMAND_BYTES + 1,
        ))];
        assert_eq!(
            respond(
                &router,
                &challenge,
                ChallengeResponse::KeyboardInteractive(oversized)
            ),
            Err(ChallengeRouterError::ResourceLimit)
        );
        respond(
            &router,
            &challenge,
            ChallengeResponse::KeyboardInteractive(vec![Secret::new(b"123456".to_vec())]),
        )
        .unwrap();
        assert_eq!(driver.join().unwrap().unwrap()[0].expose(), b"123456");
    }

    #[test]
    fn one_pending_callback_per_session_rejects_an_overlapping_challenge() {
        let (router, _) = router();
        let verifier = router.host_key_verifier();
        let first = thread::spawn(move || verifier.decide(&host_info()));
        let challenge = wait_for_challenge(&router);
        let verifier = router.host_key_verifier();
        let second = thread::spawn(move || verifier.decide(&host_info()));
        assert_eq!(second.join().unwrap(), HostKeyDecision::Reject);
        assert_eq!(
            respond(&router, &challenge, ChallengeResponse::AcceptSshHostKey),
            Ok(())
        );
        assert_eq!(first.join().unwrap(), HostKeyDecision::Accept);
        assert!(router.try_take_pending().is_none());
    }

    #[test]
    fn notification_refusal_cancels_the_real_waiter() {
        let (router, _) = router();
        let verifier = router.host_key_verifier();
        let driver = thread::spawn(move || verifier.decide(&host_info()));
        let challenge = wait_for_challenge(&router);
        assert!(router.cancel(challenge.challenge_id));
        assert_eq!(driver.join().unwrap(), HostKeyDecision::Reject);
        assert_eq!(
            respond(&router, &challenge, ChallengeResponse::AcceptSshHostKey),
            Err(ChallengeRouterError::ChallengeAlreadyAnswered)
        );
    }

    #[test]
    fn delayed_publication_uses_remaining_ttl_and_expiry_cancels_only_its_waiter() {
        let (router, clock) = router();

        let verifier = router.host_key_verifier();
        let (first_tx, first_rx) = mpsc::channel();
        let first_driver = thread::spawn(move || {
            first_tx.send(verifier.decide(&host_info())).unwrap();
        });
        let first_id = wait_for_active_id(&router);
        clock.0.store(45_000, Ordering::SeqCst);
        let delayed = router.try_take_pending().expect("publish live challenge");
        assert_eq!(delayed.challenge_id, first_id);
        assert_eq!(
            delayed.remaining_ms,
            (SESSION_CHALLENGE_TTL_MS - 45_000) as u32
        );
        assert!(matches!(first_rx.try_recv(), Err(TryRecvError::Empty)));
        respond(&router, &delayed, ChallengeResponse::AcceptSshHostKey).unwrap();
        assert_eq!(
            first_rx.recv_timeout(Duration::from_secs(1)).unwrap(),
            HostKeyDecision::Accept
        );
        first_driver.join().unwrap();

        let verifier = router.host_key_verifier();
        let (expired_tx, expired_rx) = mpsc::channel();
        let expired_driver = thread::spawn(move || {
            expired_tx.send(verifier.decide(&host_info())).unwrap();
        });
        let expired_id = wait_for_active_id(&router);
        clock
            .0
            .store(45_000 + SESSION_CHALLENGE_TTL_MS, Ordering::SeqCst);
        assert!(router.try_take_pending().is_none());
        assert_eq!(
            expired_rx.recv_timeout(Duration::from_secs(1)).unwrap(),
            HostKeyDecision::Reject
        );
        expired_driver.join().unwrap();
        assert!(!router.cancel(expired_id));

        let verifier = router.host_key_verifier();
        let (next_tx, next_rx) = mpsc::channel();
        let next_driver = thread::spawn(move || {
            next_tx.send(verifier.decide(&host_info())).unwrap();
        });
        let next_id = wait_for_active_id(&router);
        assert_ne!(next_id, expired_id);
        assert!(
            !router.cancel(expired_id),
            "stale expiry must not cancel the next waiter"
        );
        assert!(matches!(next_rx.try_recv(), Err(TryRecvError::Empty)));
        assert!(router.cancel(next_id));
        assert_eq!(
            next_rx.recv_timeout(Duration::from_secs(1)).unwrap(),
            HostKeyDecision::Reject
        );
        next_driver.join().unwrap();
    }

    #[test]
    fn host_and_prompt_metadata_caps_fail_closed_before_challenge_issue() {
        let (router, _) = router();
        let verifier = router.host_key_verifier();
        let mut oversized_host = host_info();
        oversized_host.host = String::with_capacity(MAX_HOST_BYTES + 1);
        oversized_host.host.push('x');
        assert_eq!(verifier.decide(&oversized_host), HostKeyDecision::Reject);
        assert!(router.try_take_pending().is_none());

        let handler = router.keyboard_interactive_handler();
        let result = handler.respond(&KbdInteractiveChallenge {
            name: String::new(),
            instructions: String::new(),
            prompts: vec![KbdInteractivePrompt {
                text: "x".repeat(MAX_PROMPT_BYTES + 1),
                echo: false,
            }],
        });
        assert!(result.is_none());
        assert!(router.try_take_pending().is_none());
    }

    #[test]
    fn stale_or_exhausted_ids_never_wrap() {
        let ids = Arc::new(ChallengeIdAllocator::default());
        ids.next.store(u64::MAX, Ordering::Relaxed);
        assert_eq!(ids.next_id(), None);
        assert_eq!(ids.next.load(Ordering::Relaxed), u64::MAX);
    }

    #[test]
    fn dropping_owner_router_closes_driver_waiter_even_while_adapter_is_alive() {
        let (router, _) = router();
        let verifier = router.host_key_verifier();
        let driver = thread::spawn(move || verifier.decide(&host_info()));
        let _challenge = wait_for_challenge(&router);
        drop(router);
        assert_eq!(driver.join().unwrap(), HostKeyDecision::Reject);
    }

    #[test]
    fn owner_expiry_close_and_unissued_cancel_wake_with_fail_closed_values() {
        let (router, clock) = router();
        let verifier = router.host_key_verifier();
        let driver = thread::spawn(move || verifier.decide(&host_info()));
        let challenge = wait_for_challenge(&router);
        clock.0.store(SESSION_CHALLENGE_TTL_MS, Ordering::SeqCst);
        assert_eq!(router.expire_due(), Some(challenge.challenge_id));
        assert_eq!(driver.join().unwrap(), HostKeyDecision::Reject);
        assert_eq!(
            respond(&router, &challenge, ChallengeResponse::AcceptSshHostKey),
            Err(ChallengeRouterError::ChallengeExpired)
        );
        assert!(router.try_take_pending().is_none());

        let verifier = router.host_key_verifier();
        let driver = thread::spawn(move || verifier.decide(&host_info()));
        let _challenge = wait_for_challenge(&router);
        let cancelled = router.close().expect("close cancels pending challenge");
        assert_eq!(driver.join().unwrap(), HostKeyDecision::Reject);
        assert_eq!(cancelled.0, 2);
        assert!(router.is_closed());
    }

    #[test]
    fn deadline_elapsed_before_initial_wait_expires_without_waiting_another_ttl() {
        let router = SessionChallengeRouter::new(
            SessionId(9),
            3,
            Arc::new(ChallengeIdAllocator::default()),
            Arc::new(ExpiresBeforeFirstWaitClock(AtomicU64::new(0))),
        );
        let verifier = router.host_key_verifier();
        let (result_tx, result_rx) = mpsc::channel();
        let driver = thread::spawn(move || {
            let result = verifier.decide(&host_info());
            let _ = result_tx.send(result);
        });

        let completed_before_close = matches!(
            result_rx.recv_timeout(Duration::from_millis(250)),
            Ok(HostKeyDecision::Reject)
        );
        if !completed_before_close {
            // Let the pre-fix implementation escape its full fresh TTL so
            // this regression fails promptly instead of leaving a thread
            // blocked for two minutes.
            router.close();
        }
        driver.join().unwrap();
        assert!(
            completed_before_close,
            "driver waited after its absolute challenge deadline"
        );
    }

    #[test]
    fn deadline_crossing_in_followup_wait_clears_active_and_allows_next_challenge() {
        let router = SessionChallengeRouter::new(
            SessionId(9),
            3,
            Arc::new(ChallengeIdAllocator::default()),
            Arc::new(CrossesDuringFollowupClock(AtomicU64::new(0))),
        );
        let verifier = router.host_key_verifier();
        let first = thread::spawn(move || verifier.decide(&host_info()));
        assert_eq!(first.join().unwrap(), HostKeyDecision::Reject);

        // The expired request may still be queued if the owner did not poll
        // during the deadline race. Drain that inert DTO before issuing the
        // next challenge through the one-slot request channel.
        assert!(router.try_take_pending().is_none());

        let verifier = router.host_key_verifier();
        let second = thread::spawn(move || verifier.decide(&host_info()));
        let challenge = wait_for_challenge(&router);
        assert_eq!(challenge.challenge_id, ChallengeId(2));
        respond(&router, &challenge, ChallengeResponse::AcceptSshHostKey).unwrap();
        assert_eq!(second.join().unwrap(), HostKeyDecision::Accept);
    }

    #[test]
    fn expiry_cleanup_preserves_a_response_already_queued_before_deadline() {
        let (router, _) = router();
        let id = ChallengeId(42);
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        {
            let mut state = router
                .inner
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.issued_count = 1;
            state.active = Some(ActiveChallenge {
                id,
                expires_at_ms: SESSION_CHALLENGE_TTL_MS,
                expected: ExpectedResponse::HostKey,
                dto: None,
                reply: reply_tx,
            });
        }
        router
            .respond(AppCommand::RespondChallenge {
                session_id: router.session_id(),
                session_generation: router.session_generation(),
                challenge_id: id,
                response: ChallengeResponse::AcceptSshHostKey,
            })
            .unwrap();

        assert!(matches!(
            SessionChallengeRouter::expire_waiter(&router.inner, id, &reply_rx),
            Some(DriverReply::HostKey(HostKeyDecision::Accept))
        ));
    }

    #[test]
    fn bounded_history_prevents_id_replay_without_eviction() {
        let (router, _) = router();
        for _ in 0..MAX_CHALLENGES_PER_SESSION_GENERATION {
            let verifier = router.host_key_verifier();
            let driver = thread::spawn(move || verifier.decide(&host_info()));
            let challenge = wait_for_challenge(&router);
            respond(&router, &challenge, ChallengeResponse::RejectSshHostKey).unwrap();
            assert_eq!(driver.join().unwrap(), HostKeyDecision::Reject);
        }
        let verifier = router.host_key_verifier();
        let driver = thread::spawn(move || verifier.decide(&host_info()));
        assert_eq!(driver.join().unwrap(), HostKeyDecision::Reject);
        assert!(router.try_take_pending().is_none());
    }

    #[test]
    fn mismatch_is_exposed_as_existing_changed_flag() {
        let (router, _) = router();
        let verifier = router.host_key_verifier();
        let driver = thread::spawn(move || {
            let mut info = host_info();
            info.situation = HostKeySituation::Mismatch {
                stored_fingerprint: "SHA256:old".into(),
                source: KnownHostSource::ConManStore,
            };
            verifier.decide(&info)
        });
        let challenge = wait_for_challenge(&router);
        assert!(matches!(
            challenge.kind,
            ChallengeKind::SshHost { changed: true, .. }
        ));
        respond(&router, &challenge, ChallengeResponse::RejectSshHostKey).unwrap();
        assert_eq!(driver.join().unwrap(), HostKeyDecision::Reject);
    }
}
