// Strict, payload-minimizing WIRE2 observer for explicit browser/RDP text
// clipboard qualification. Clipboard bytes are compared in memory and erased;
// evidence contains only lengths, digests, and correlation outcomes.
import { createHash } from 'node:crypto';

const HEADER = 60;
const MAX_CLIPBOARD_BYTES = 1024 * 1024;
const CHUNK_BYTES = 256 * 1024;
const MAX_TRACKED_SESSION_INPUTS = 128;
const MAX_INPUT_DIAGNOSTIC_COUNT = 4096;
const CAPABILITIES = new Set(['ssh', 'telnet', 'rdp', 'gateway_terminal', 'saved_credentials', 'import', 'export', 'text_clipboard', 'search', 'control_transfer', 'secret_store', 'rdp_resize']);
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
const boundedIncrement = (value) => Math.min(MAX_INPUT_DIAGNOSTIC_COUNT, value + 1);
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

export function createClipboardObserver({ expectedPasteText, expectedRemoteText, connectionId, maxBytes = MAX_CLIPBOARD_BYTES, clock = () => globalThis.performance.now() } = {}) {
  if (typeof expectedPasteText !== 'string' || expectedPasteText.length === 0 || typeof expectedRemoteText !== 'string' || expectedRemoteText.length === 0 || expectedPasteText === expectedRemoteText || !Number.isInteger(maxBytes) || maxBytes < 1 || maxBytes > MAX_CLIPBOARD_BYTES
    || Buffer.byteLength(expectedPasteText, 'utf8') > maxBytes || Buffer.byteLength(expectedRemoteText, 'utf8') > maxBytes) throw new Error('invalid clipboard qualification fixture');
  if (typeof connectionId !== 'string' || !/^[1-9]\d{0,18}$/.test(connectionId) || BigInt(connectionId) > 9223372036854775807n) throw new Error('invalid clipboard profile fixture');
  const expectedPaste = Buffer.from(expectedPasteText, 'utf8'), expectedRemote = Buffer.from(expectedRemoteText, 'utf8');
  const sockets = new Set(), requests = new Map(), ready = new Map(), offers = new Map(), openRequests = new Map(), sessionStates = new Map(), challenges = new Map(), challengeRequests = new Map(), sessionInputRequests = new Map();
  const revisions = new Map();
  const counts = { pasteReady: 0, pasteDataRecords: 0, pasteAck: 0, pasteAccepted: 0, remoteOffers: 0, remoteDataRecords: 0, remoteAck: 0, certificateChallenges: 0, certificateAccepted: 0, sessionInputSent: 0, sessionInputReplied: 0, sessionInputAccepted: 0, sessionInputRejected: 0, sessionInputCorrelationMismatches: 0, sessionInputUntracked: 0 };
  const sessionInputErrorCodes = Object.create(null);
  const directions = { in: null, out: null };
  let activeRequestId = null, authenticated = false, authSent = false, epoch = null, lease = null, error = null;
  let sessionId = null, sessionGeneration = null, connected = false, controlState = null, negotiatedMaxBytes = maxBytes;
  let sessionInputPeakOutstanding = 0, sessionInputMaxRttMs = 0, sessionInputOutstandingAtClose = 0;
  let pasteProof = null, remoteProof = null, remoteCopyArmAfterOffer = null, remoteCopyCandidate = null;
  const fail = (reason) => { error ??= reason; };
  const readClock = () => {
    try {
      const value = clock();
      return Number.isFinite(value) && value >= 0 ? value : 0;
    } catch { return 0; }
  };
  const observeSessionInputRequest = (envelope) => {
    if (!validEnvelope(envelope) || !connected || controlState !== 'controlled_by_this_browser'
      || envelope.session_id !== sessionId || envelope.session_generation !== sessionGeneration
      || !UUID_RE.test(envelope.request_id ?? '')) return;
    if (sessionInputRequests.has(envelope.request_id) || sessionInputRequests.size >= MAX_TRACKED_SESSION_INPUTS) {
      counts.sessionInputUntracked = boundedIncrement(counts.sessionInputUntracked);
      return;
    }
    let startedAt;
    try { startedAt = clock(); } catch { startedAt = 0; }
    if (!Number.isFinite(startedAt) || startedAt < 0) startedAt = 0;
    sessionInputRequests.set(envelope.request_id, {
      epoch: envelope.gateway_epoch,
      lease: envelope.lease_generation,
      sessionId: envelope.session_id,
      generation: envelope.session_generation,
      startedAt,
    });
    counts.sessionInputSent = boundedIncrement(counts.sessionInputSent);
    sessionInputPeakOutstanding = Math.max(sessionInputPeakOutstanding, sessionInputRequests.size);
  };
  const observeSessionInputReply = (envelope) => {
    if (typeof envelope.request_id !== 'string') return;
    const pending = sessionInputRequests.get(envelope.request_id);
    if (!pending) return;
    if (envelope.gateway_epoch !== pending.epoch || envelope.lease_generation !== pending.lease) {
      counts.sessionInputCorrelationMismatches = boundedIncrement(counts.sessionInputCorrelationMismatches);
      return;
    }
    sessionInputRequests.delete(envelope.request_id);
    counts.sessionInputReplied = boundedIncrement(counts.sessionInputReplied);
    const finishedAt = readClock();
    if (finishedAt >= pending.startedAt) sessionInputMaxRttMs = Math.max(sessionInputMaxRttMs, finishedAt - pending.startedAt);
    if (envelope.result?.type === 'session_input_accepted' && !envelope.error) {
      counts.sessionInputAccepted = boundedIncrement(counts.sessionInputAccepted);
      return;
    }
    counts.sessionInputRejected = boundedIncrement(counts.sessionInputRejected);
    const code = WIRE_ERROR_CODES.has(envelope.error?.code) ? envelope.error.code : 'unknown';
    sessionInputErrorCodes[code] = boundedIncrement(sessionInputErrorCodes[code] ?? 0);
  };
  const validEnvelope = (item) => item?.gateway_epoch === epoch && item?.lease_generation === lease;
  const acceptPayload = (transfer, record, direction) => {
    if (!transfer || transfer.complete || transfer.parts.length !== record.chunkCount || transfer.total !== record.totalBytes || transfer.parts[record.chunkIndex]) return fail('clipboard transfer chunk identity invalid');
    const part = Buffer.from(record.payload);
    transfer.parts[record.chunkIndex] = part; transfer.received++; transfer.bytes += part.length;
    if (transfer.bytes > maxBytes || transfer.bytes > transfer.total) return fail('clipboard payload bound exceeded');
    if (transfer.received !== transfer.parts.length) return;
    if (transfer.bytes !== transfer.total) return fail('clipboard transfer byte total mismatch');
    const bytes = Buffer.concat(transfer.parts, transfer.bytes);
    try {
      if (bytes.includes(0)) return fail('clipboard payload contains NUL');
      new TextDecoder('utf-8', { fatal: true }).decode(bytes);
      const digest = createHash('sha256').update(bytes).digest('hex');
      const matchesFixtureMarker = bytes.equals(direction === 'paste' ? expectedPaste : expectedRemote);
      const proof = { transferId: transfer.transferId, ...(transfer.revision !== undefined ? { revision: transfer.revision } : {}), bytes: bytes.length, sha256: digest, matchesFixtureMarker, complete: true };
      if (direction === 'paste' && !matchesFixtureMarker) fail('clipboard payload did not match its non-secret fixture marker');
      if (direction === 'remote' && transfer.eligibleForRemoteCopy && !matchesFixtureMarker) fail('armed remote clipboard offer did not match its non-secret fixture marker');
      transfer.proof = proof; transfer.complete = true;
      if (direction === 'paste') pasteProof = proof;
      else if (transfer.eligibleForRemoteCopy) remoteProof = proof;
    } catch { fail('clipboard payload is not valid UTF-8'); }
    finally { bytes.fill(0); for (const part of transfer.parts) part?.fill(0); transfer.parts.fill(null); }
  };
  const recordSeq = (direction, record) => {
    if (record.epoch !== epoch) return fail('clipboard WIRE2 gateway epoch mismatch');
    const prior = directions[direction];
    if (prior !== null && record.sequence !== prior + 1) return fail(`WIRE2 ${direction} record sequence invalid`);
    directions[direction] = record.sequence;
  };
  return {
    get error() { return error; },
    get activeWs() { return authenticated ? activeRequestId : null; },
    get session() { return sessionId && { sessionId, generation: sessionGeneration, connectionId, connected, controlState }; },
    get certificatePending() { return [...challenges.values()].some((entry) => entry.sessionId === sessionId && entry.generation === sessionGeneration && !entry.resolved); },
    get certificateAccepted() { return [...challenges.values()].some((entry) => entry.sessionId === sessionId && entry.generation === sessionGeneration && entry.resolved && entry.accepted); },
    get pasteProof() { return pasteProof && { ...pasteProof }; },
    get remoteProof() { return remoteProof && { ...remoteProof }; },
    get evidence() { return { counts: { ...counts }, sessionInput: { outstanding: sessionInputRequests.size, outstandingAtClose: sessionInputOutstandingAtClose, peakOutstanding: sessionInputPeakOutstanding, maxRttMs: Number(sessionInputMaxRttMs.toFixed(3)), errorCodes: { ...sessionInputErrorCodes } }, sessionId, sessionGeneration, connectionId, connected, controlState, certificatePending: this.certificatePending, certificateAccepted: this.certificateAccepted, paste: pasteProof && { ...pasteProof, queueAdmission: requests.get(pasteProof.transferId)?.accepted === true, serverAck: requests.get(pasteProof.transferId)?.acked === true }, remote: remoteProof && { ...remoteProof, browserAck: offers.get(remoteProof.transferId)?.acked === true }, observerError: error }; },
    armRemoteCopy() {
      if (error) throw new Error(error);
      if (!authenticated || !connected || controlState !== 'controlled_by_this_browser' || remoteCopyArmAfterOffer !== null) throw new Error('remote clipboard copy proof cannot be armed in the current observer state');
      remoteCopyArmAfterOffer = counts.remoteOffers;
      return { afterOfferOrdinal: remoteCopyArmAfterOffer };
    },
    socketCreated(requestId, url, origin) {
      try { const parsed = new URL(url); if (parsed.origin !== origin || parsed.pathname !== '/api/v1/ws') return false; } catch { return false; }
      if (sockets.size >= 8) return fail('clipboard observer WebSocket bound exceeded'), false;
      sockets.add(requestId); return true;
    },
    socketHandshake(requestId, status) {
      if (!sockets.has(requestId) || status !== 101 || activeRequestId !== null) return fail('clipboard observer WebSocket handshake invalid'), false;
      activeRequestId = requestId; authenticated = false; authSent = false; epoch = null; lease = null; directions.in = null; directions.out = null; sessionInputRequests.clear(); sessionInputOutstandingAtClose = 0; return true;
    },
    socketClosed(requestId) {
      if (requestId !== activeRequestId) return;
      fail('clipboard WIRE2 socket closed during qualification');
      sessionInputOutstandingAtClose = sessionInputRequests.size;
      activeRequestId = null; authenticated = false; authSent = false; epoch = null; lease = null;
      for (const transfer of [...requests.values(), ...offers.values()]) for (const part of transfer.parts ?? []) part?.fill(0);
      requests.clear(); offers.clear(); ready.clear(); openRequests.clear(); sessionStates.clear(); challenges.clear(); challengeRequests.clear(); sessionInputRequests.clear(); expectedPaste.fill(0); expectedRemote.fill(0); sessionId = null; sessionGeneration = null; connected = false; controlState = null;
    },
    pushText(direction, payload) {
      if (error || !['in', 'out'].includes(direction) || typeof payload !== 'string' || payload.length > 1024 * 1024) return;
      let root; try { root = JSON.parse(payload); } catch { return; }
      const list = Array.isArray(root) ? root : [root];
      if (direction === 'out' && activeRequestId && !authenticated) {
        const auth = list[0]; if (typeof auth?.ticket === 'string' && auth.ticket.length >= 32 && typeof auth.build_id === 'string' && Number.isInteger(auth.schema)) authSent = true;
        return;
      }
      if (direction === 'in' && activeRequestId && !authenticated) {
        const bootstrap = list.find((value) => value?.bootstrap)?.bootstrap;
        const limit = bootstrap?.limits?.max_clipboard_bytes;
        if (authSent && bootstrap && UUID_RE.test(bootstrap.gateway_epoch ?? '') && decimal(bootstrap.lease_generation) !== null
          && UUID_RE.test(bootstrap.workspace_transfer_id ?? '') && Number.isInteger(bootstrap.schema) && typeof bootstrap.build_id === 'string'
          && positiveDecimal(bootstrap.lease_generation) && ['available', 'controlled_by_this_browser', 'read_only_other_browser'].includes(bootstrap.control_state)
          && Array.isArray(bootstrap.capabilities) && bootstrap.capabilities.length <= 64 && bootstrap.capabilities.every((cap) => CAPABILITIES.has(cap)) && bootstrap.capabilities.includes('text_clipboard') && new Set(bootstrap.capabilities).size === bootstrap.capabilities.length
          && Number.isInteger(limit) && limit > 0 && limit <= MAX_CLIPBOARD_BYTES) {
          authenticated = true; epoch = bootstrap.gateway_epoch.toLowerCase(); lease = bootstrap.lease_generation; controlState = bootstrap.control_state; negotiatedMaxBytes = Math.min(maxBytes, limit);
        }
        return;
      }
      if (!authenticated || activeRequestId === null) return;
      for (const envelope of list) {
        if (direction === 'out' && envelope.command?.type === 'session_input') observeSessionInputRequest(envelope);
        if (direction === 'in') observeSessionInputReply(envelope);
        if (direction === 'out' && envelope.command?.type === 'open_session') {
          const target = envelope.command.target;
          if (!validEnvelope(envelope) || envelope.session_id !== null || envelope.session_generation !== null || target?.type !== 'saved' || target.connection_id !== connectionId || !UUID_RE.test(envelope.request_id ?? '') || openRequests.size >= 4 || openRequests.has(envelope.request_id)) return fail('clipboard fixture RDP open request did not target its exact saved profile');
          openRequests.set(envelope.request_id, connectionId);
        }
        if (direction === 'in' && typeof envelope.request_id === 'string' && openRequests.has(envelope.request_id)) {
          const value = envelope.result?.type === 'session_opened' ? envelope.result.value : null;
          if (!validEnvelope(envelope) || !value || value.kind !== 'rdp' || !UUID_RE.test(value.id ?? '') || !positiveDecimal(value.generation) || typeof value.rdp_resize_ready !== 'boolean' || !['connecting', 'connected'].includes(value.status?.type) || sessionId !== null) return fail('clipboard fixture session-open result did not bind a fresh RDP generation');
          sessionId = value.id.toLowerCase(); sessionGeneration = value.generation;
          connected = value.status.type === 'connected' || sessionStates.get(`${sessionId}/${sessionGeneration}`) === 'connected';
          openRequests.delete(envelope.request_id);
        }
        if (direction === 'in' && envelope?.notification?.type === 'challenge_issued') {
          const challenge = envelope.notification.challenge;
          if (challenge?.kind?.type === 'rdp_certificate' && challenge.session_id?.toLowerCase() === sessionId && challenge.session_generation === sessionGeneration) {
            if (!validEnvelope(envelope) || !UUID_RE.test(challenge.challenge_id ?? '') || !Number.isInteger(challenge.remaining_ms) || challenge.remaining_ms < 1 || challenge.remaining_ms > 120000 || challenges.size >= 8 || challenges.has(challenge.challenge_id)) return fail('clipboard fixture certificate challenge identity or bound invalid');
            challenges.set(challenge.challenge_id, { sessionId, generation: sessionGeneration, resolved: false, accepted: false });
            counts.certificateChallenges++;
          }
        }
        if (direction === 'out' && envelope.command?.type === 'respond_challenge') {
          const challengeId = envelope.command.challenge_id, response = envelope.command.response?.type, challenge = challenges.get(challengeId);
          if (challenge && !challenge.resolved && response === 'accept_rdp_certificate') {
            if (!validEnvelope(envelope) || envelope.session_id !== sessionId || envelope.session_generation !== sessionGeneration || !UUID_RE.test(envelope.request_id ?? '') || challengeRequests.size >= 8 || challengeRequests.has(envelope.request_id)) return fail('clipboard fixture certificate accept did not target its exact session generation');
            challengeRequests.set(envelope.request_id, { challengeId, sessionId, generation: sessionGeneration });
          }
        }
        if (direction === 'in' && typeof envelope.request_id === 'string' && challengeRequests.has(envelope.request_id)) {
          const request = challengeRequests.get(envelope.request_id), challenge = challenges.get(request.challengeId);
          challengeRequests.delete(envelope.request_id);
          if (!validEnvelope(envelope) || envelope.result?.type !== 'challenge_responded' || !challenge || challenge.resolved) return fail('clipboard fixture certificate acceptance lacks exact ChallengeResponded result');
          challenge.resolved = true; challenge.accepted = true; counts.certificateAccepted++;
        }
        if (direction === 'in' && envelope?.notification?.type === 'session_changed') {
          const n = envelope.notification;
          if (!validEnvelope(envelope) || !UUID_RE.test(n.session_id ?? '') || !positiveDecimal(n.session_generation) || !['connecting', 'connected', 'disconnected', 'failed'].includes(n.status?.type)) continue;
          const key = `${n.session_id.toLowerCase()}/${n.session_generation}`;
          if (sessionStates.size < 8 || sessionStates.has(key)) sessionStates.set(key, n.status.type);
          if (sessionId === n.session_id.toLowerCase() && sessionGeneration === n.session_generation) connected = n.status.type === 'connected';
        }
        if (direction === 'in' && envelope?.notification?.type === 'control_changed') {
          const control = envelope.notification.control;
          if (validEnvelope(envelope) && ['available', 'controlled_by_this_browser', 'read_only_other_browser'].includes(control)) controlState = control;
        }
        if (direction === 'out' && envelope.command?.type === 'clipboard_paste_text') {
          if (!validEnvelope(envelope) || !connected || controlState !== 'controlled_by_this_browser' || envelope.session_id !== sessionId || envelope.session_generation !== sessionGeneration) return fail('clipboard paste request session/epoch/lease binding invalid');
          const id = envelope.command.transfer_id;
          if (!UUID_RE.test(envelope.request_id ?? '') || !UUID_RE.test(id ?? '') || requests.has(id) || requestsHasRequest(envelope.request_id, requests) || requests.size >= 4) return fail('clipboard paste request identity or bound invalid');
          requests.set(id, { transferId: id, requestId: envelope.request_id, sessionId, generation: sessionGeneration, parts: [], total: null, received: 0, bytes: 0, complete: false, acked: false, accepted: false });
        }
        if (direction === 'in' && envelope.notification?.type === 'clipboard_upload_ready') {
          const n = envelope.notification, request = requests.get(n.transfer_id);
          if (!validEnvelope(envelope) || !request || request.ready || !positiveDecimal(n.session_generation) || n.request_id !== request.requestId || n.session_id !== sessionId || n.session_generation !== sessionGeneration) return fail('clipboard upload-ready correlation invalid');
          request.ready = true; ready.set(n.transfer_id, request); counts.pasteReady++;
        }
        if (direction === 'in' && typeof envelope.request_id === 'string' && requestsHasRequest(envelope.request_id, requests)) {
          const request = [...requests.values()].find((entry) => entry.requestId === envelope.request_id);
          if (!validEnvelope(envelope) || envelope.result?.type !== 'clipboard_accepted' || !positiveDecimal(envelope.result.sequence) || request.accepted) return fail('ClipboardAccepted correlation invalid');
          request.accepted = true; request.sequence = envelope.result.sequence; counts.pasteAccepted++;
        }
        if (direction === 'in' && envelope.notification?.type === 'remote_clipboard_offered_text') {
          const n = envelope.notification, revision = decimal(n.revision);
          if (!validEnvelope(envelope) || !connected || controlState !== 'controlled_by_this_browser' || !UUID_RE.test(n.session_id ?? '') || n.session_id.toLowerCase() !== sessionId || n.session_generation !== sessionGeneration || !positiveDecimal(revision) || !UUID_RE.test(n.transfer_id ?? '')) return fail('remote clipboard offer session/revision identity invalid');
          const prior = revisions.get(sessionId) ?? '0';
          if (BigInt(revision) <= BigInt(prior) || offers.size >= 4 || offers.has(n.transfer_id)) return fail('remote clipboard offer revision or bound invalid');
          const offerOrdinal = ++counts.remoteOffers;
          const eligibleForRemoteCopy = remoteCopyArmAfterOffer !== null && offerOrdinal > remoteCopyArmAfterOffer && remoteCopyCandidate === null;
          revisions.set(sessionId, revision); offers.set(n.transfer_id, { transferId: n.transfer_id, revision, offerOrdinal, eligibleForRemoteCopy, sessionId, generation: sessionGeneration, parts: [], total: null, received: 0, bytes: 0, complete: false, acked: false });
          if (eligibleForRemoteCopy) remoteCopyCandidate = n.transfer_id;
        }
      }
    },
    pushBinary(direction, input) {
      if (error) return;
      if (!['in', 'out'].includes(direction)) return fail('clipboard WIRE2 direction invalid');
      if (!authenticated || activeRequestId === null) return fail('clipboard WIRE2 record arrived without authenticated socket');
      const record = parseRecord(input); if (!record) return fail('clipboard WIRE2 record malformed');
      recordSeq(direction, record); if (error || record.kind !== 3) return;
      if (record.flag === 2) return fail('clipboard transfer cancelled');
      if (direction === 'out' && (record.flag === 0 || record.flag === 1)) {
        const request = ready.get(record.transferId);
        if (!request?.ready) return fail('clipboard upload DATA arrived before its exact ready grant');
        if (request.total === null) { request.total = record.totalBytes; request.parts = new Array(record.chunkCount); }
        if (request.total > negotiatedMaxBytes) return fail('clipboard upload exceeds capability byte limit');
        acceptPayload(request, record, 'paste'); counts.pasteDataRecords++;
      } else if (direction === 'in' && (record.flag === 0 || record.flag === 1)) {
        const offer = offers.get(record.transferId);
        if (!offer) return fail('clipboard download DATA has no preceding remote offer');
        if (offer.total === null) { offer.total = record.totalBytes; offer.parts = new Array(record.chunkCount); }
        if (offer.total > negotiatedMaxBytes) return fail('remote clipboard offer exceeds capability byte limit');
        acceptPayload(offer, record, 'remote'); counts.remoteDataRecords++;
      } else if (direction === 'in' && record.flag === 4) {
        const request = requests.get(record.transferId);
        if (!request?.complete || request.acked) return fail('clipboard upload ACK preceded complete DATA or was duplicated');
        request.acked = true; counts.pasteAck++;
      } else if (direction === 'out' && record.flag === 4) {
        const offer = offers.get(record.transferId);
        if (!offer?.complete || offer.acked) return fail('remote clipboard ACK preceded complete DATA or was duplicated');
        offer.acked = true; counts.remoteAck++;
      } else return fail('clipboard WIRE2 direction invalid');
    },
    assertHealthy() { if (error) throw new Error(error); },
    hasPasteAdmission(transferId) { const value = requests.get(transferId); return !error && value?.complete === true && value.acked === true && value.accepted === true && value.proof?.matchesFixtureMarker === true; },
    hasRemoteTransferAcked(transferId) { const value = offers.get(transferId); return !error && value?.complete === true && value.acked === true && value.proof?.matchesFixtureMarker === true && remoteProof?.transferId === transferId; },
  };
}
function requestsHasRequest(requestId, requests) { return [...requests.values()].some((value) => value.requestId === requestId); }
