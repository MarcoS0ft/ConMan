// Strict, payload-minimizing WIRE2 observer for explicit browser/RDP text
// clipboard qualification. Clipboard bytes are compared in memory and erased;
// evidence contains only lengths, digests, and correlation outcomes.
import { createHash } from 'node:crypto';

const HEADER = 60;
const MAX_CLIPBOARD_BYTES = 1024 * 1024;
const CHUNK_BYTES = 256 * 1024;
const MAX_TRACKED_SESSION_INPUTS = 128;
const MAX_INPUT_DIAGNOSTIC_COUNT = 4096;
const MAX_PROFILES = 2;
const MAX_SESSIONS = 2;
const MAX_TRANSFERS = 4;
const WIRE_SCHEMA = 2;
const CAPABILITIES = new Set(['ssh', 'telnet', 'rdp', 'gateway_terminal', 'saved_credentials', 'import', 'export', 'text_clipboard', 'search', 'control_transfer', 'secret_store', 'rdp_resize', 'quick_connect_password']);
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const decimal = (value) => typeof value === 'string' && /^\d{1,20}$/.test(value) ? value : null;
const positiveDecimal = (value) => decimal(value) !== null && BigInt(value) > 0n;
const WIRE_ERROR_CODES = new Set([
  'invalid_request', 'unsupported_schema', 'build_mismatch', 'auth_failed', 'unauthenticated',
  'origin_denied', 'csrf_denied', 'ticket_invalid', 'rate_limited', 'lease_revoked', 'stale_epoch',
  'stale_session', 'revision_conflict', 'duplicate_operation_mismatch', 'operation_cache_full',
  'outcome_unknown', 'not_found', 'validation_failed', 'policy_denied', 'capability_unavailable',
  'persistence_failed', 'secret_store_unavailable', 'secret_write_failed', 'secret_compensation_failed',
  'import_too_large', 'import_invalid', 'preview_expired', 'queue_full', 'resource_limit',
  'challenge_expired', 'challenge_already_answered', 'session_failed', 'service_stopping',
  'transport_lost', 'revision_exhausted', 'internal_contract_error', 'internal_error',
]);
const SAFE_OBSERVER_ERROR_CODES = new Map([
  ['clipboard WIRE2 direction invalid', 'clipboard_wire_observer_rejected'],
  ['clipboard WIRE2 record malformed', 'clipboard_wire_observer_rejected'],
  ['clipboard WIRE2 envelope invalid', 'clipboard_wire_observer_rejected'],
  ['clipboard WIRE2 bootstrap invalid for a fresh per-session qualification', 'clipboard_wire_observer_rejected'],
  ['clipboard WIRE2 record arrived without authenticated socket', 'clipboard_wire_observer_rejected'],
  ['clipboard WIRE2 gateway epoch mismatch', 'clipboard_wire_observer_rejected'],
  ['clipboard WIRE2 socket closed during qualification', 'clipboard_wire_observer_rejected'],
  ['WIRE2 in record sequence invalid', 'clipboard_wire_observer_rejected'],
  ['WIRE2 out record sequence invalid', 'clipboard_wire_observer_rejected'],
  ['remote clipboard offer session/revision identity invalid', 'remote_offer_identity_invalid'],
  ['remote clipboard offer revision or bound invalid', 'remote_offer_revision_invalid'],
  ['remote clipboard download DATA has no preceding offer', 'remote_data_without_offer'],
  ['remote clipboard ACK preceded complete DATA or was duplicated', 'remote_ack_invalid'],
]);
const boundedIncrement = (value) => Math.min(MAX_INPUT_DIAGNOSTIC_COUNT, value + 1);
export function safeClipboardObserverErrorCode(reason) {
  if (reason === null) return null;
  return SAFE_OBSERVER_ERROR_CODES.get(reason) ?? 'clipboard_observer_rejected';
}
function uuidBytes(bytes) {
  const hex = Buffer.from(bytes).toString('hex');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

function parseRecord(input) {
  const bytes = Buffer.isBuffer(input) ? input : Buffer.from(input);
  if (bytes.length < HEADER || bytes.length > HEADER + CHUNK_BYTES || bytes.toString('ascii', 0, 4) !== 'CMW2' || bytes[4] < 1 || bytes[4] > 9 || bytes.readUInt16LE(6) !== HEADER || bytes.readUInt32LE(8) !== bytes.length - HEADER) return null;
  const kind = bytes[4], flag = bytes[5], payload = bytes.subarray(HEADER);
  if (![0, 1, 2, 4].includes(flag)) return null;
  const chunkIndex = bytes.readUInt32LE(48), chunkCount = bytes.readUInt32LE(52), totalBytes = bytes.readUInt32LE(56);
  if (kind === 3 && (flag === 0 || flag === 1)) {
    const count = Math.max(1, Math.ceil(totalBytes / CHUNK_BYTES));
    if (totalBytes > MAX_CLIPBOARD_BYTES || chunkCount !== count || chunkIndex >= chunkCount || (flag === 1) !== (chunkIndex + 1 === chunkCount)) return null;
    const expected = chunkIndex + 1 === chunkCount ? totalBytes - CHUNK_BYTES * (chunkCount - 1) : CHUNK_BYTES;
    if (payload.length !== expected) return null;
  } else if (flag === 2 || flag === 4) {
    if (payload.length || chunkIndex || chunkCount || totalBytes) return null;
  } else if (kind === 3) return null;
  return { kind, flag, sequence: bytes.readUInt32LE(12), epoch: uuidBytes(bytes.subarray(16, 32)), transferId: uuidBytes(bytes.subarray(32, 48)), chunkIndex, chunkCount, totalBytes, payload };
}

function newCounts() {
  return { pasteReady: 0, pasteDataRecords: 0, pasteAck: 0, pasteAccepted: 0, remoteOffers: 0, remoteDataRecords: 0, remoteAck: 0, certificateChallenges: 0, certificateAccepted: 0, sessionInputSent: 0, sessionInputReplied: 0, sessionInputAccepted: 0, sessionInputRejected: 0, sessionInputCorrelationMismatches: 0, sessionInputUntracked: 0 };
}
function incrementCount(state, name) { state.counts[name] = boundedIncrement(state.counts[name]); }

export function createClipboardObserver({ profiles, maxBytes = MAX_CLIPBOARD_BYTES, mode = 'small-markers', clock = () => globalThis.performance.now() } = {}) {
  if (!['small-markers', 'max-roundtrip'].includes(mode) || !Array.isArray(profiles) || profiles.length < 1 || profiles.length > MAX_PROFILES || (mode === 'max-roundtrip' && profiles.length !== 1) || !Number.isInteger(maxBytes) || maxBytes < 1 || maxBytes > MAX_CLIPBOARD_BYTES || (mode === 'max-roundtrip' && maxBytes !== MAX_CLIPBOARD_BYTES)) throw new Error('invalid clipboard qualification profiles');
  const configured = new Map(), markers = new Set();
  for (const profile of profiles) {
    const { connectionId, pasteMarker, remoteMarker } = profile ?? {};
    const expectedKeys = mode === 'max-roundtrip' ? 'connectionId' : 'connectionId,pasteMarker,remoteMarker';
    if (!profile || Object.keys(profile).sort().join(',') !== expectedKeys
      || typeof connectionId !== 'string' || !/^[1-9]\d{0,18}$/.test(connectionId) || BigInt(connectionId) > 9223372036854775807n
      || (mode === 'small-markers' && (typeof pasteMarker !== 'string' || pasteMarker.length === 0 || typeof remoteMarker !== 'string' || remoteMarker.length === 0 || pasteMarker === remoteMarker
        || Buffer.byteLength(pasteMarker, 'utf8') > maxBytes || Buffer.byteLength(remoteMarker, 'utf8') > maxBytes || markers.has(pasteMarker) || markers.has(remoteMarker)))
      || configured.has(connectionId)) throw new Error('invalid or duplicate clipboard profile fixture');
    if (mode === 'small-markers') { markers.add(pasteMarker); markers.add(remoteMarker); }
    configured.set(connectionId, {
      connectionId, expectedPaste: mode === 'small-markers' ? Buffer.from(pasteMarker, 'utf8') : null,
      expectedRemote: mode === 'small-markers' ? Buffer.from(remoteMarker, 'utf8') : null,
      sessionId: null, generation: null, sessionKey: null, connected: false, closed: false, closeAcknowledged: false,
      counts: newCounts(), sessionInputReplied: 0, sessionInputAccepted: 0, sessionInputRejected: 0, sessionInputCorrelationMismatches: 0, sessionInputUntracked: 0,
      sessionInputErrorCodes: Object.create(null), sessionInputOutstandingAtClose: 0, sessionInputPeakOutstanding: 0, sessionInputMaxRttMs: 0,
      certificateChallenges: new Map(), revisions: new Map(), pasteOrdinal: 0, pasteArmAfterOrdinal: null, pasteCandidate: null, pasteProof: null,
      remoteOfferOrdinal: 0, remoteCopyArmAfterOffer: null, remoteCopyCandidate: null, remoteProof: null,
    });
  }
  const sessions = new Map(), sockets = new Set(), requests = new Map(), ready = new Map(), offers = new Map(), foreignTransfers = new Map(), foreignRevisions = new Map(), openRequests = new Map(), closeRequests = new Map(), foreignCloseRequests = new Map(), sessionStates = new Map(), challengeRequests = new Map(), sessionInputRequests = new Map();
  const directions = { in: null, out: null };
  let activeRequestId = null, authenticated = false, authSent = false, epoch = null, lease = null, error = null, controlState = null, negotiatedMaxBytes = maxBytes;
  let expectSocketCloseAfterRetirement = false;
  const fail = (reason) => { error ??= reason; };
  const validEnvelope = (item) => item?.gateway_epoch === epoch && item?.lease_generation === lease;
  const sessionForTuple = (sessionId, generation) => sessions.get(`${String(sessionId).toLowerCase()}/${String(generation)}`) ?? null;
  const hasConfiguredSessionId = (sessionId) => typeof sessionId === 'string'
    && [...configured.values()].some((profile) => profile.sessionId === sessionId.toLowerCase());
  const knownForeignTuple = (sessionId, generation) => {
    if (!UUID_RE.test(sessionId ?? '') || !positiveDecimal(generation) || hasConfiguredSessionId(sessionId)) return null;
    const sessionKey = `${sessionId.toLowerCase()}/${generation}`;
    return sessionStates.get(sessionKey) === 'connected' ? { sessionId: sessionId.toLowerCase(), generation, sessionKey } : null;
  };
  const transferIdInUse = (transferId) => requests.has(transferId) || offers.has(transferId) || foreignTransfers.has(transferId);
  const requestIdInUse = (requestId) => [...requests.values()].some((entry) => entry.requestId === requestId)
    || [...foreignTransfers.values()].some((entry) => entry.kind === 'paste' && entry.requestId === requestId);
  const foreignTransferIsLive = (transfer) => knownForeignTuple(transfer.sessionId, transfer.generation)?.sessionKey === transfer.sessionKey;
  const invalidateForeignSessionTransfers = (sessionKey) => {
    for (const [transferId, transfer] of foreignTransfers) {
      if (transfer.sessionKey === sessionKey) foreignTransfers.delete(transferId);
    }
    foreignRevisions.delete(sessionKey);
  };
  const liveSession = (sessionKey) => {
    const state = sessions.get(sessionKey);
    return state && state.sessionKey === sessionKey && !state.closed && !state.closeAcknowledged && state.connected && state.connectionId && configured.get(state.connectionId) === state ? state : null;
  };
  const invalidateSessionTransfers = (state) => {
    for (const transfer of [...requests.values(), ...offers.values()]) {
      if (transfer.state !== state) continue;
      transfer.invalidated = true;
      for (const part of transfer.parts ?? []) part?.fill(0);
      transfer.parts?.fill(null);
      ready.delete(transfer.transferId);
    }
    state.pasteCandidate = null; state.remoteCopyCandidate = null; state.pasteProof = null; state.remoteProof = null;
  };
  const observeSessionInputRequest = (envelope) => {
    const state = sessionForTuple(envelope.session_id, envelope.session_generation);
    if (!state) {
      const foreign = knownForeignTuple(envelope.session_id, envelope.session_generation);
      if (!foreign || !validEnvelope(envelope) || controlState !== 'controlled_by_this_browser' || !UUID_RE.test(envelope.request_id ?? '')) fail('session input request did not match a known live session generation');
      return;
    }
    if (!validEnvelope(envelope) || !state.connected || state.closed || controlState !== 'controlled_by_this_browser' || !UUID_RE.test(envelope.request_id ?? '')) return fail('configured RDP session input binding invalid');
    if (sessionInputRequests.has(envelope.request_id) || sessionInputRequests.size >= MAX_TRACKED_SESSION_INPUTS) {
      state.sessionInputUntracked = boundedIncrement(state.sessionInputUntracked); state.counts.sessionInputUntracked = boundedIncrement(state.counts.sessionInputUntracked); return;
    }
    let startedAt; try { startedAt = clock(); } catch { startedAt = 0; }
    if (!Number.isFinite(startedAt) || startedAt < 0) startedAt = 0;
    sessionInputRequests.set(envelope.request_id, { state, epoch: envelope.gateway_epoch, lease: envelope.lease_generation, startedAt });
    state.counts.sessionInputSent = boundedIncrement(state.counts.sessionInputSent);
    state.sessionInputPeakOutstanding = Math.max(state.sessionInputPeakOutstanding, [...sessionInputRequests.values()].filter((entry) => entry.state === state).length);
  };
  const observeSessionInputReply = (envelope) => {
    if (typeof envelope.request_id !== 'string') return;
    const pending = sessionInputRequests.get(envelope.request_id); if (!pending) return;
    const state = pending.state;
    if (envelope.gateway_epoch !== pending.epoch || envelope.lease_generation !== pending.lease) {
      state.sessionInputCorrelationMismatches = boundedIncrement(state.sessionInputCorrelationMismatches); state.counts.sessionInputCorrelationMismatches = boundedIncrement(state.counts.sessionInputCorrelationMismatches); return;
    }
    sessionInputRequests.delete(envelope.request_id); state.sessionInputReplied = boundedIncrement(state.sessionInputReplied); state.counts.sessionInputReplied = boundedIncrement(state.counts.sessionInputReplied);
    let finishedAt; try { finishedAt = clock(); } catch { finishedAt = 0; }
    if (Number.isFinite(finishedAt) && finishedAt >= pending.startedAt) state.sessionInputMaxRttMs = Math.max(state.sessionInputMaxRttMs, finishedAt - pending.startedAt);
    if (envelope.result?.type === 'session_input_accepted' && !envelope.error) { state.sessionInputAccepted = boundedIncrement(state.sessionInputAccepted); state.counts.sessionInputAccepted = boundedIncrement(state.counts.sessionInputAccepted); return; }
    state.sessionInputRejected = boundedIncrement(state.sessionInputRejected); state.counts.sessionInputRejected = boundedIncrement(state.counts.sessionInputRejected);
    const code = WIRE_ERROR_CODES.has(envelope.error?.code) ? envelope.error.code : 'unknown';
    state.sessionInputErrorCodes[code] = boundedIncrement(state.sessionInputErrorCodes[code] ?? 0);
  };
  const acceptPayload = (transfer, record, direction) => {
    if (!transfer || transfer.complete || transfer.parts.length !== record.chunkCount || transfer.total !== record.totalBytes || transfer.parts[record.chunkIndex]) return fail('clipboard transfer chunk identity invalid');
    const part = Buffer.from(record.payload); transfer.parts[record.chunkIndex] = part; transfer.received++; transfer.bytes += part.length;
    if (transfer.bytes > negotiatedMaxBytes || transfer.bytes > transfer.total) return fail('clipboard payload bound exceeded');
    if (transfer.received !== transfer.parts.length) return;
    if (transfer.bytes !== transfer.total) return fail('clipboard transfer byte total mismatch');
    const bytes = Buffer.concat(transfer.parts, transfer.bytes);
    try {
      if (bytes.includes(0)) return fail('clipboard payload contains NUL');
      let matchesFixtureMarker;
      if (mode === 'max-roundtrip') {
        matchesFixtureMarker = bytes.length === MAX_CLIPBOARD_BYTES;
        for (let i = 0; matchesFixtureMarker && i < bytes.length; i++) matchesFixtureMarker = bytes[i] === 0x41;
      } else {
        new TextDecoder('utf-8', { fatal: true }).decode(bytes);
        const expected = direction === 'paste' ? transfer.state.expectedPaste : transfer.state.expectedRemote;
        matchesFixtureMarker = bytes.equals(expected);
      }
      const proof = { sessionKey: transfer.state.sessionKey, transferId: transfer.transferId, ...(transfer.revision !== undefined ? { revision: transfer.revision } : {}), bytes: bytes.length, sha256: createHash('sha256').update(bytes).digest('hex'), matchesFixtureMarker, complete: true };
      if (mode === 'max-roundtrip') proof.payloadLabel = 'ascii_a_1mib';
      if (direction === 'paste' && !matchesFixtureMarker) return fail('clipboard upload did not match its non-secret fixture marker');
      if (direction === 'remote' && transfer.eligibleForRemoteCopy && !matchesFixtureMarker) return fail('armed remote clipboard offer did not match its non-secret fixture marker');
      transfer.proof = proof; transfer.complete = true;
      if (direction === 'paste' && transfer.state.pasteCandidate === transfer.transferId) transfer.state.pasteProof = proof;
      else if (direction === 'remote' && transfer.state.remoteCopyCandidate === transfer.transferId) transfer.state.remoteProof = proof;
    } catch { fail('clipboard payload is not valid UTF-8'); }
    finally { bytes.fill(0); for (const part of transfer.parts) part?.fill(0); transfer.parts.fill(null); }
  };
  const acceptForeignChunk = (transfer, record) => {
    if (!transfer || !foreignTransferIsLive(transfer) || !transfer.ready || transfer.complete) return fail('clipboard foreign DATA has no live ready transfer');
    if (transfer.chunkCount === null) {
      transfer.total = record.totalBytes;
      transfer.chunkCount = record.chunkCount;
    } else if (transfer.chunkCount !== record.chunkCount || transfer.total !== record.totalBytes) return fail('clipboard transfer chunk identity invalid');
    if (transfer.seen.has(record.chunkIndex)) return fail('clipboard transfer chunk identity invalid');
    const nextBytes = transfer.receivedBytes + record.payload.length;
    if (nextBytes > negotiatedMaxBytes || nextBytes > transfer.total) return fail('clipboard payload bound exceeded');
    transfer.seen.add(record.chunkIndex);
    transfer.receivedBytes = nextBytes;
    if (transfer.seen.size === transfer.chunkCount) {
      if (transfer.receivedBytes !== transfer.total) return fail('clipboard transfer byte total mismatch');
      transfer.complete = true;
    }
  };
  const recordSeq = (direction, record) => {
    if (record.epoch !== epoch) return fail('clipboard WIRE2 gateway epoch mismatch');
    const prior = directions[direction]; if (prior !== null && record.sequence !== prior + 1) return fail(`WIRE2 ${direction} record sequence invalid`); directions[direction] = record.sequence;
  };
  const basicSessionEvidence = (state) => ({
    connectionId: state.connectionId, sessionId: state.sessionId, generation: state.generation, sessionKey: state.sessionKey,
    connected: state.connected && !state.closed, closed: state.closed, controlState,
    counts: { ...state.counts },
    sessionInput: { outstanding: [...sessionInputRequests.values()].filter((entry) => entry.state === state).length, outstandingAtClose: state.sessionInputOutstandingAtClose, peakOutstanding: state.sessionInputPeakOutstanding, maxRttMs: Number(state.sessionInputMaxRttMs.toFixed(3)), errorCodes: { ...state.sessionInputErrorCodes } },
    certificatePending: [...state.certificateChallenges.values()].some((entry) => !entry.resolved), certificateAccepted: [...state.certificateChallenges.values()].some((entry) => entry.resolved && entry.accepted),
    paste: state.pasteProof && { ...state.pasteProof, queueAdmission: requests.get(state.pasteProof.transferId)?.accepted === true, serverAck: requests.get(state.pasteProof.transferId)?.acked === true },
    remote: state.remoteProof && { ...state.remoteProof, browserAck: offers.get(state.remoteProof.transferId)?.acked === true },
  });
  return {
    get error() { return error; },
    get activeWs() { return authenticated ? activeRequestId : null; },
    get maxClipboardBytes() { return negotiatedMaxBytes; },
    sessionKeyForConnection(connectionId) { const state = configured.get(connectionId); return state?.connected && !state.closed ? state.sessionKey : null; },
    sessionKeyForOpenedConnection(connectionId) {
      const state = configured.get(connectionId);
      return state?.sessionKey && !state.closed && !state.closeAcknowledged && sessions.get(state.sessionKey) === state ? state.sessionKey : null;
    },
    sessionEvidence(sessionKey) { const state = sessions.get(sessionKey); return state ? basicSessionEvidence(state) : null; },
    get evidence() { return { epoch, leaseGeneration: lease, controlState, profiles: [...configured.values()].map((state) => basicSessionEvidence(state)), observerError: safeClipboardObserverErrorCode(error) }; },
    armPaste(sessionKey) {
      if (error) throw new Error(error);
      const state = liveSession(sessionKey); if (!authenticated || !state || controlState !== 'controlled_by_this_browser' || [...requests.values()].some((request) => request.state === state && !request.acked)) throw new Error('clipboard paste cannot be armed for a live controlled session');
      state.pasteArmAfterOrdinal = state.pasteOrdinal; state.pasteCandidate = null; state.pasteProof = null;
      return { afterPasteOrdinal: state.pasteArmAfterOrdinal };
    },
    hasPasteAccepted(sessionKey) {
      const state = liveSession(sessionKey), transfer = state?.pasteCandidate && requests.get(state.pasteCandidate);
      return !error && !!transfer && transfer.complete === true && transfer.acked === true && transfer.accepted === true && transfer.proof?.matchesFixtureMarker === true;
    },
    armRemoteCopy(sessionKey) {
      if (error) throw new Error(error);
      const state = liveSession(sessionKey); if (!authenticated || !state || controlState !== 'controlled_by_this_browser' || [...offers.values()].some((offer) => offer.state === state && offer.eligibleForRemoteCopy && !offer.acked)) throw new Error('remote clipboard copy proof cannot be armed for a live controlled session');
      state.remoteCopyArmAfterOffer = state.remoteOfferOrdinal; state.remoteCopyCandidate = null; state.remoteProof = null;
      return { afterOfferOrdinal: state.remoteCopyArmAfterOffer };
    },
    hasRemoteTransferAcked(sessionKey) {
      const state = liveSession(sessionKey), transfer = state?.remoteCopyCandidate && offers.get(state.remoteCopyCandidate);
      return !error && !!transfer && transfer.complete === true && transfer.acked === true && transfer.proof?.matchesFixtureMarker === true;
    },
    socketCreated(requestId, url, origin) {
      try { const parsed = new URL(url); if (parsed.origin !== origin || parsed.pathname !== '/api/v1/ws') return false; } catch { return false; }
      if (sockets.size >= 8 || sockets.has(requestId)) return fail('clipboard observer WebSocket bound or identity invalid'), false;
      sockets.add(requestId); return true;
    },
    socketHandshake(requestId, status) {
      if (!sockets.has(requestId) || status !== 101 || activeRequestId !== null) return fail('clipboard observer WebSocket handshake invalid'), false;
      activeRequestId = requestId; authenticated = false; authSent = false; epoch = null; lease = null; controlState = null; directions.in = null; directions.out = null; sessionInputRequests.clear(); return true;
    },
    expectSocketCloseAfterRetirement() {
      const retired = configured.size > 0 && [...configured.values()].every((state) => state.sessionKey
        && state.closed && state.closeAcknowledged && !state.connected);
      const transfersRetired = [...requests.values(), ...offers.values()].every((transfer) => transfer.invalidated === true);
      if (!activeRequestId || !authenticated || !retired || !transfersRetired || openRequests.size || closeRequests.size
          || challengeRequests.size || sessionInputRequests.size || ready.size) {
        fail('clipboard socket close cannot be expected before all configured RDP sessions and transfers retire');
        return false;
      }
      expectSocketCloseAfterRetirement = true;
      return true;
    },
    socketClosed(requestId) {
      if (requestId !== activeRequestId) return;
      if (!expectSocketCloseAfterRetirement) fail('clipboard WIRE2 socket closed during qualification');
      expectSocketCloseAfterRetirement = false;
      for (const pending of sessionInputRequests.values()) pending.state.sessionInputOutstandingAtClose++;
      activeRequestId = null; authenticated = false; authSent = false; epoch = null; lease = null;
      for (const transfer of [...requests.values(), ...offers.values()]) for (const part of transfer.parts ?? []) part?.fill(0);
      requests.clear(); offers.clear(); foreignTransfers.clear(); foreignRevisions.clear(); ready.clear(); openRequests.clear(); closeRequests.clear(); foreignCloseRequests.clear(); sessionStates.clear(); challengeRequests.clear(); sessionInputRequests.clear();
      for (const state of configured.values()) { state.expectedPaste.fill(0); state.expectedRemote.fill(0); state.connected = false; state.closed = true; }
    },
    pushText(direction, payload) {
      if (error || !['in', 'out'].includes(direction) || typeof payload !== 'string' || payload.length > 1024 * 1024) return;
      let root; try { root = JSON.parse(payload); } catch { return; }
      const list = Array.isArray(root) ? root : [root];
      if (direction === 'out' && activeRequestId && !authenticated) {
        const auth = list[0]; if (typeof auth?.ticket === 'string' && /^[0-9a-f]{64}$/.test(auth.ticket) && typeof auth.build_id === 'string' && auth.schema === WIRE_SCHEMA) authSent = true;
        return;
      }
      if (direction === 'in' && activeRequestId && !authenticated) {
        const bootstrap = list.find((value) => value?.bootstrap)?.bootstrap, limit = bootstrap?.limits?.max_clipboard_bytes;
        if (authSent && bootstrap && UUID_RE.test(bootstrap.gateway_epoch ?? '') && decimal(bootstrap.lease_generation) !== null && UUID_RE.test(bootstrap.workspace_transfer_id ?? '')
          && bootstrap.schema === WIRE_SCHEMA && typeof bootstrap.build_id === 'string' && positiveDecimal(bootstrap.lease_generation)
          && ['available', 'controlled_by_this_browser', 'read_only_other_browser'].includes(bootstrap.control_state)
          && Array.isArray(bootstrap.capabilities) && bootstrap.capabilities.length <= 64 && bootstrap.capabilities.every((cap) => CAPABILITIES.has(cap))
          && bootstrap.capabilities.includes('text_clipboard') && new Set(bootstrap.capabilities).size === bootstrap.capabilities.length
          && Number.isInteger(limit) && limit > 0 && limit <= MAX_CLIPBOARD_BYTES && Array.isArray(bootstrap.sessions) && bootstrap.sessions.length === 0) {
          if (mode === 'max-roundtrip' && limit !== MAX_CLIPBOARD_BYTES) return fail('max-roundtrip requires the exact 1 MiB advertised clipboard limit');
          authenticated = true; epoch = bootstrap.gateway_epoch.toLowerCase(); lease = bootstrap.lease_generation; controlState = bootstrap.control_state; negotiatedMaxBytes = Math.min(maxBytes, limit);
        } else fail('clipboard WIRE2 bootstrap invalid for a fresh per-session qualification');
        return;
      }
      if (!authenticated || activeRequestId === null) return;
      for (const envelope of list) {
        if (!envelope || typeof envelope !== 'object') return fail('clipboard WIRE2 envelope invalid');
        if (direction === 'out' && envelope.command?.type === 'session_input') observeSessionInputRequest(envelope);
        if (direction === 'in') observeSessionInputReply(envelope);
        if (direction === 'out' && envelope.command?.type === 'open_session') {
          const target = envelope.command.target, profile = configured.get(String(target?.connection_id ?? ''));
          if (!profile) continue;
          if (!validEnvelope(envelope) || envelope.session_id !== null || envelope.session_generation !== null || target?.type !== 'saved' || profile.sessionKey || !UUID_RE.test(envelope.request_id ?? '') || openRequests.size >= configured.size || openRequests.has(envelope.request_id)) return fail('clipboard fixture RDP open request did not target one exact configured saved profile');
          openRequests.set(envelope.request_id, profile);
        }
        if (direction === 'in' && typeof envelope.request_id === 'string' && openRequests.has(envelope.request_id)) {
          const profile = openRequests.get(envelope.request_id), value = envelope.result?.type === 'session_opened' ? envelope.result.value : null;
          const key = value && `${String(value.id).toLowerCase()}/${String(value.generation)}`;
          if (!validEnvelope(envelope) || !value || value.kind !== 'rdp' || !UUID_RE.test(value.id ?? '') || !positiveDecimal(value.generation) || typeof value.rdp_resize_ready !== 'boolean' || !['connecting', 'connected'].includes(value.status?.type) || sessions.size >= MAX_SESSIONS || sessions.has(key)) return fail('clipboard fixture session-open result did not bind one fresh configured RDP generation');
          profile.sessionId = value.id.toLowerCase(); profile.generation = value.generation; profile.sessionKey = key;
          profile.connected = value.status.type === 'connected' || sessionStates.get(key) === 'connected'; profile.closed = false; profile.closeAcknowledged = false;
          sessions.set(key, profile); openRequests.delete(envelope.request_id);
        }
        if (direction === 'out' && envelope.command?.type === 'close_session') {
          const state = sessionForTuple(envelope.session_id, envelope.session_generation);
          if (!state) {
            if (!knownForeignTuple(envelope.session_id, envelope.session_generation) || !validEnvelope(envelope) || !UUID_RE.test(envelope.request_id ?? '')) return fail('session close request did not match an exact live session generation');
            if (foreignCloseRequests.size >= 8 || foreignCloseRequests.has(envelope.request_id)) return fail('foreign session close request identity or bound invalid');
            foreignCloseRequests.set(envelope.request_id, `${envelope.session_id.toLowerCase()}/${envelope.session_generation}`);
            continue;
          }
          if (!validEnvelope(envelope) || state.closed || !UUID_RE.test(envelope.request_id ?? '') || closeRequests.size >= configured.size || closeRequests.has(envelope.request_id)) return fail('session close request did not match an exact open profile generation');
          closeRequests.set(envelope.request_id, state);
        }
        if (direction === 'in' && typeof envelope.request_id === 'string' && closeRequests.has(envelope.request_id)) {
          const state = closeRequests.get(envelope.request_id); closeRequests.delete(envelope.request_id);
          if (!validEnvelope(envelope) || envelope.result?.type !== 'session_closed') return fail('session close reply did not correlate to its exact open profile generation');
          state.closeAcknowledged = true; state.closed = true; state.connected = false;
          invalidateSessionTransfers(state);
          state.sessionInputOutstandingAtClose = [...sessionInputRequests.values()].filter((entry) => entry.state === state).length;
        }
        if (direction === 'in' && typeof envelope.request_id === 'string' && foreignCloseRequests.has(envelope.request_id)) {
          const sessionKey = foreignCloseRequests.get(envelope.request_id);
          foreignCloseRequests.delete(envelope.request_id);
          if (!validEnvelope(envelope) || envelope.result?.type !== 'session_closed') return fail('foreign session close reply did not correlate to its exact session generation');
          if (sessionStates.has(sessionKey)) sessionStates.set(sessionKey, 'disconnected');
          invalidateForeignSessionTransfers(sessionKey);
        }
        if (direction === 'in' && envelope?.notification?.type === 'challenge_issued') {
          const challenge = envelope.notification.challenge, state = sessionForTuple(challenge?.session_id, challenge?.session_generation);
          if (challenge?.kind?.type === 'rdp_certificate') {
            if (!state && !hasConfiguredSessionId(challenge.session_id)) continue;
            if (!validEnvelope(envelope) || !state || state.closed || state.closeAcknowledged || !UUID_RE.test(challenge.challenge_id ?? '') || !Number.isInteger(challenge.remaining_ms) || challenge.remaining_ms < 1 || challenge.remaining_ms > 120000 || state.certificateChallenges.size >= 8 || state.certificateChallenges.has(challenge.challenge_id)) return fail('clipboard fixture certificate challenge identity or bound invalid');
            state.certificateChallenges.set(challenge.challenge_id, { resolved: false, accepted: false }); incrementCount(state, 'certificateChallenges');
          }
        }
        if (direction === 'out' && envelope.command?.type === 'respond_challenge') {
          const id = envelope.command.challenge_id, state = sessionForTuple(envelope.session_id, envelope.session_generation), challenge = state?.certificateChallenges.get(id);
          const known = [...configured.values()].find((profile) => profile.certificateChallenges.has(id))?.certificateChallenges.get(id);
          if (known && envelope.command.response?.type === 'accept_rdp_certificate' && !challenge) return fail('clipboard fixture certificate accept did not target its exact session generation');
          if (challenge && !challenge.resolved && envelope.command.response?.type === 'accept_rdp_certificate') {
            if (!validEnvelope(envelope) || !state || state.closed || state.closeAcknowledged || controlState !== 'controlled_by_this_browser' || !UUID_RE.test(envelope.request_id ?? '') || challengeRequests.size >= 8 || challengeRequests.has(envelope.request_id)) return fail('clipboard fixture certificate accept did not target its exact session generation');
            challengeRequests.set(envelope.request_id, { state, id });
          }
        }
        if (direction === 'in' && typeof envelope.request_id === 'string' && challengeRequests.has(envelope.request_id)) {
          const { state, id } = challengeRequests.get(envelope.request_id), challenge = state.certificateChallenges.get(id); challengeRequests.delete(envelope.request_id);
          if (!validEnvelope(envelope) || !state || state.closed || state.closeAcknowledged || sessions.get(state.sessionKey) !== state || envelope.result?.type !== 'challenge_responded' || !challenge || challenge.resolved) return fail('clipboard fixture certificate acceptance lacks exact live-session ChallengeResponded result');
          challenge.resolved = true; challenge.accepted = true; incrementCount(state, 'certificateAccepted');
        }
        if (direction === 'in' && envelope?.notification?.type === 'session_changed') {
          const n = envelope.notification, key = `${String(n.session_id).toLowerCase()}/${String(n.session_generation)}`;
          if (!validEnvelope(envelope) || !UUID_RE.test(n.session_id ?? '') || !positiveDecimal(n.session_generation) || !['connecting', 'connected', 'disconnected', 'failed'].includes(n.status?.type)) return fail('session state notification epoch or identity invalid');
          const sameId = [...sessions.values()].find((state) => state.sessionId === n.session_id.toLowerCase());
          if (sameId && sameId.generation !== n.session_generation) return fail('stale RDP session generation notification');
          const priorForeignKeys = [];
          for (const [knownKey] of sessionStates) {
            const [knownId, knownGeneration] = knownKey.split('/');
            if (knownId !== n.session_id.toLowerCase() || knownKey === key) continue;
            if (BigInt(n.session_generation) <= BigInt(knownGeneration)) return fail('stale foreign session generation notification');
            priorForeignKeys.push(knownKey);
          }
          for (const oldKey of priorForeignKeys) {
            sessionStates.delete(oldKey);
            invalidateForeignSessionTransfers(oldKey);
          }
          if (sessionStates.size >= 8 && !sessionStates.has(key)) return fail('session state notification bound exceeded');
          if (['disconnected', 'failed'].includes(sessionStates.get(key)) && n.status.type === 'connected') return fail('stale session generation notification became connected again');
          sessionStates.set(key, n.status.type);
          const state = sessions.get(key);
          if (state?.closeAcknowledged && n.status.type === 'connected') return fail('closed RDP session generation became connected again');
          if (state) {
            state.connected = n.status.type === 'connected' && !state.closeAcknowledged;
            state.closed = state.closeAcknowledged || ['disconnected', 'failed'].includes(n.status.type);
            if (state.closed) invalidateSessionTransfers(state);
          }
          if (['disconnected', 'failed'].includes(n.status.type) && !state) invalidateForeignSessionTransfers(key);
        }
        if (direction === 'in' && envelope?.notification?.type === 'control_changed') {
          const control = envelope.notification.control;
          if (!validEnvelope(envelope) || !['available', 'controlled_by_this_browser', 'read_only_other_browser'].includes(control)) return fail('workspace control state epoch or value invalid');
          controlState = control;
        }
        if (direction === 'out' && envelope.command?.type === 'clipboard_paste_text') {
          const state = sessionForTuple(envelope.session_id, envelope.session_generation), id = envelope.command.transfer_id;
          if (!state) {
            const foreign = knownForeignTuple(envelope.session_id, envelope.session_generation);
            const transferId = typeof id === 'string' ? id.toLowerCase() : '';
            if (!foreign || !validEnvelope(envelope) || controlState !== 'controlled_by_this_browser') return fail('clipboard paste request session/epoch/lease binding invalid');
            if (!UUID_RE.test(envelope.request_id ?? '') || !UUID_RE.test(id ?? '') || transferIdInUse(transferId) || requestIdInUse(envelope.request_id) || foreignTransfers.size >= MAX_TRANSFERS) return fail('clipboard paste request identity or bound invalid');
            foreignTransfers.set(transferId, { kind: 'paste', ...foreign, transferId, requestId: envelope.request_id, ready: false, accepted: false, total: null, chunkCount: null, seen: new Set(), receivedBytes: 0, complete: false, acked: false });
            continue;
          }
          if (!validEnvelope(envelope) || !state.connected || state.closed || controlState !== 'controlled_by_this_browser') return fail('clipboard paste request session/epoch/lease binding invalid');
          const transferId = typeof id === 'string' ? id.toLowerCase() : '';
          if (!UUID_RE.test(envelope.request_id ?? '') || !UUID_RE.test(id ?? '') || transferIdInUse(transferId) || requestIdInUse(envelope.request_id) || requests.size >= MAX_TRANSFERS) return fail('clipboard paste request identity or bound invalid');
          const ordinal = ++state.pasteOrdinal, eligible = state.pasteArmAfterOrdinal !== null && ordinal > state.pasteArmAfterOrdinal && state.pasteCandidate === null;
          const request = { state, transferId, requestId: envelope.request_id, sessionId: state.sessionId, generation: state.generation, ordinal, eligibleForPaste: eligible, parts: [], total: null, received: 0, bytes: 0, complete: false, acked: false, accepted: false };
          requests.set(request.transferId, request); if (eligible) state.pasteCandidate = request.transferId;
        }
        if (direction === 'in' && envelope.notification?.type === 'clipboard_upload_ready') {
          const n = envelope.notification, request = requests.get(String(n.transfer_id ?? '').toLowerCase());
          if (!request) {
            const foreign = foreignTransfers.get(String(n.transfer_id ?? '').toLowerCase());
            if (!foreign || foreign.kind !== 'paste' || !foreignTransferIsLive(foreign)
              || !validEnvelope(envelope) || foreign.ready || !positiveDecimal(n.session_generation)
              || n.request_id !== foreign.requestId || n.session_id?.toLowerCase() !== foreign.sessionId
              || n.session_generation !== foreign.generation) return fail('clipboard upload-ready correlation invalid');
            foreign.ready = true;
            continue;
          }
          if (!validEnvelope(envelope) || request.ready || !positiveDecimal(n.session_generation) || n.request_id !== request.requestId || n.session_id?.toLowerCase() !== request.sessionId || n.session_generation !== request.generation) return fail('clipboard upload-ready correlation invalid');
          request.ready = true; ready.set(request.transferId, request); incrementCount(request.state, 'pasteReady');
        }
        if (direction === 'in' && typeof envelope.request_id === 'string' && [...requests.values()].some((entry) => entry.requestId === envelope.request_id)) {
          const request = [...requests.values()].find((entry) => entry.requestId === envelope.request_id);
          if (!validEnvelope(envelope) || envelope.result?.type !== 'clipboard_accepted' || !positiveDecimal(envelope.result.sequence) || request.accepted) return fail('ClipboardAccepted correlation invalid');
          request.accepted = true; request.sequence = envelope.result.sequence; incrementCount(request.state, 'pasteAccepted');
        }
        if (direction === 'in' && typeof envelope.request_id === 'string') {
          const foreign = [...foreignTransfers.values()].find((entry) => entry.kind === 'paste' && entry.requestId === envelope.request_id);
          if (foreign) {
            if (!foreignTransferIsLive(foreign) || !validEnvelope(envelope) || envelope.result?.type !== 'clipboard_accepted'
              || !positiveDecimal(envelope.result.sequence) || foreign.accepted) return fail('ClipboardAccepted correlation invalid');
            foreign.accepted = true;
            foreign.sequence = envelope.result.sequence;
            if (foreign.acked) foreignTransfers.delete(foreign.transferId);
          }
        }
        if (direction === 'in' && envelope.notification?.type === 'remote_clipboard_offered_text') {
          const n = envelope.notification, revision = decimal(n.revision), state = sessionForTuple(n.session_id, n.session_generation);
          if (!state) {
            const foreign = knownForeignTuple(n.session_id, n.session_generation);
            if (!foreign || !validEnvelope(envelope) || controlState !== 'controlled_by_this_browser' || !positiveDecimal(revision) || !UUID_RE.test(n.transfer_id ?? '')) return fail('remote clipboard offer session/revision identity invalid');
            const transferId = n.transfer_id.toLowerCase(), prior = foreignRevisions.get(foreign.sessionKey) ?? '0';
            if (BigInt(revision) <= BigInt(prior) || foreignTransfers.size >= MAX_TRANSFERS || transferIdInUse(transferId)) return fail('remote clipboard offer revision or bound invalid');
            foreignRevisions.set(foreign.sessionKey, revision);
            foreignTransfers.set(transferId, { kind: 'remote', ...foreign, transferId, revision, ready: true, total: null, chunkCount: null, seen: new Set(), receivedBytes: 0, complete: false, acked: false });
            continue;
          }
          if (!validEnvelope(envelope) || !state.connected || state.closed || controlState !== 'controlled_by_this_browser' || !positiveDecimal(revision) || !UUID_RE.test(n.transfer_id ?? '')) return fail('remote clipboard offer session/revision identity invalid');
          const prior = state.revisions.get(state.sessionId) ?? '0';
          const transferId = n.transfer_id.toLowerCase();
          if (BigInt(revision) <= BigInt(prior) || offers.size >= MAX_TRANSFERS || transferIdInUse(transferId)) return fail('remote clipboard offer revision or bound invalid');
          const ordinal = ++state.remoteOfferOrdinal, eligible = state.remoteCopyArmAfterOffer !== null && ordinal > state.remoteCopyArmAfterOffer && state.remoteCopyCandidate === null;
          const offer = { state, transferId: n.transfer_id.toLowerCase(), revision, offerOrdinal: ordinal, eligibleForRemoteCopy: eligible, sessionId: state.sessionId, generation: state.generation, parts: [], total: null, received: 0, bytes: 0, complete: false, acked: false };
          state.revisions.set(state.sessionId, revision); offers.set(offer.transferId, offer); if (eligible) state.remoteCopyCandidate = offer.transferId;
          incrementCount(state, 'remoteOffers');
        }
      }
    },
    pushBinary(direction, input) {
      if (error) return;
      if (!['in', 'out'].includes(direction)) return fail('clipboard WIRE2 direction invalid');
      if (!authenticated || activeRequestId === null) return fail('clipboard WIRE2 record arrived without authenticated socket');
      const record = parseRecord(input); if (!record) return fail('clipboard WIRE2 record malformed');
      recordSeq(direction, record); if (error || record.kind !== 3) return;
      if (record.flag === 2) {
        if (!transferIdInUse(record.transferId.toLowerCase())) return fail('clipboard cancellation has no preceding transfer');
        return fail('clipboard transfer cancelled');
      }
      if (direction === 'out' && (record.flag === 0 || record.flag === 1)) {
        const transferId = record.transferId.toLowerCase();
        const request = ready.get(transferId) ?? requests.get(transferId);
        if (!request) {
          const foreign = foreignTransfers.get(transferId);
          if (!foreign || foreign.kind !== 'paste') return fail('clipboard upload DATA has no preceding paste request');
          if (!foreignTransferIsLive(foreign)) return fail('clipboard upload DATA targeted a closed or stale session transfer');
          if (!foreign.ready) return fail('clipboard upload DATA arrived before its exact ready grant');
          acceptForeignChunk(foreign, record);
          return;
        }
        if (request?.invalidated || request?.state.closed || request?.state.closeAcknowledged || !request?.state.connected || sessions.get(request.state.sessionKey) !== request.state) return fail('clipboard upload DATA targeted a closed or stale session transfer');
        if (!request?.ready) return fail('clipboard upload DATA arrived before its exact ready grant');
        if (request.total === null) { request.total = record.totalBytes; request.parts = new Array(record.chunkCount); }
        if (request.total > negotiatedMaxBytes) return fail('clipboard upload exceeds capability byte limit');
        acceptPayload(request, record, 'paste'); incrementCount(request.state, 'pasteDataRecords');
      } else if (direction === 'in' && (record.flag === 0 || record.flag === 1)) {
        const offer = offers.get(record.transferId.toLowerCase());
        if (!offer) {
          const foreign = foreignTransfers.get(record.transferId.toLowerCase());
          if (!foreign || foreign.kind !== 'remote') return fail('clipboard download DATA has no preceding remote offer');
          if (!foreignTransferIsLive(foreign)) return fail('clipboard download DATA has no live preceding remote offer');
          acceptForeignChunk(foreign, record);
          return;
        }
        if (offer.invalidated || offer.state.closed || offer.state.closeAcknowledged || !offer.state.connected || sessions.get(offer.state.sessionKey) !== offer.state) return fail('clipboard download DATA has no live preceding remote offer');
        if (offer.total === null) { offer.total = record.totalBytes; offer.parts = new Array(record.chunkCount); }
        if (offer.total > negotiatedMaxBytes) return fail('remote clipboard offer exceeds capability byte limit');
        acceptPayload(offer, record, 'remote'); incrementCount(offer.state, 'remoteDataRecords');
      } else if (direction === 'in' && record.flag === 4) {
        const request = requests.get(record.transferId.toLowerCase());
        if (!request) {
          const foreign = foreignTransfers.get(record.transferId.toLowerCase());
          if (!foreign || foreign.kind !== 'paste') return fail('clipboard upload ACK has no preceding paste request');
          if (!foreignTransferIsLive(foreign)) return fail('clipboard upload ACK targeted a closed or stale session transfer');
          if (!foreign.complete || foreign.acked) return fail('clipboard upload ACK preceded complete DATA or was duplicated');
          foreign.acked = true;
          if (foreign.accepted) foreignTransfers.delete(foreign.transferId);
          return;
        }
        if (!request?.complete || request.acked) return fail('clipboard upload ACK preceded complete DATA or was duplicated');
        if (request.invalidated || request.state.closed || request.state.closeAcknowledged || !request.state.connected || sessions.get(request.state.sessionKey) !== request.state) return fail('clipboard upload ACK targeted a closed/stale transfer');
        request.acked = true; incrementCount(request.state, 'pasteAck');
      } else if (direction === 'out' && record.flag === 4) {
        const offer = offers.get(record.transferId.toLowerCase());
        if (!offer) {
          const foreign = foreignTransfers.get(record.transferId.toLowerCase());
          if (!foreign || foreign.kind !== 'remote') return fail('remote clipboard ACK has no preceding remote offer');
          if (!foreignTransferIsLive(foreign)) return fail('remote clipboard ACK targeted a closed or stale session transfer');
          if (!foreign.complete || foreign.acked) return fail('remote clipboard ACK preceded complete DATA or was duplicated');
          foreign.acked = true;
          foreignTransfers.delete(foreign.transferId);
          return;
        }
        if (!offer?.complete || offer.acked) return fail('remote clipboard ACK preceded complete DATA or was duplicated');
        if (offer.invalidated || offer.state.closed || offer.state.closeAcknowledged || !offer.state.connected || sessions.get(offer.state.sessionKey) !== offer.state) return fail('remote clipboard ACK targeted a closed/stale transfer');
        offer.acked = true; incrementCount(offer.state, 'remoteAck');
      } else return fail('clipboard WIRE2 direction invalid');
    },
    assertHealthy() { if (error) throw new Error(error); },
  };
}
