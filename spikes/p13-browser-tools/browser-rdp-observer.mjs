// Bounded, payload-minimizing observer for real WIRE2 RDP frame traffic.
// It validates CMW2/CMRF structure and identity correlation; it does not
// decode PNGs or claim that the application rendered them.
import { createHash } from 'node:crypto';

const CMW2_HEADER = 60;
const MAX_FRAME = 16 * 1024 * 1024;
const MAX_CHUNK = 64 * 1024;
const MAX_CHUNKS = 256;
const MAX_PENDING = 8;
const MAX_BUFFERED = 32 * 1024 * 1024;
const MAX_WORKSPACE_BYTES = 16 * 1024 * 1024;
const MAX_TRANSFER_BYTES = 16 * 1024 * 1024;
const MAX_SECRET_BYTES = 64 * 1024;
const MAX_CLIPBOARD_BYTES = 1024 * 1024;
const MAX_TRANSFER_CHUNK_BYTES = 256 * 1024;
const MAX_TRANSFER_CHUNKS = 64;
const MAX_TERMINAL_CHUNKS = 256;
const TRANSFER_RULES = Object.freeze({
  0x01: Object.freeze({ maxTotal: MAX_TRANSFER_BYTES, maxChunk: MAX_TRANSFER_CHUNK_BYTES, maxChunks: MAX_TRANSFER_CHUNKS, allowsEmpty: true }),
  0x02: Object.freeze({ maxTotal: MAX_TRANSFER_BYTES, maxChunk: MAX_TRANSFER_CHUNK_BYTES, maxChunks: MAX_TRANSFER_CHUNKS, allowsEmpty: false }),
  0x03: Object.freeze({ maxTotal: MAX_CLIPBOARD_BYTES, maxChunk: MAX_TRANSFER_CHUNK_BYTES, maxChunks: MAX_TRANSFER_CHUNKS, allowsEmpty: true }),
  0x04: Object.freeze({ maxTotal: MAX_SECRET_BYTES, maxChunk: MAX_TRANSFER_CHUNK_BYTES, maxChunks: MAX_TRANSFER_CHUNKS, allowsEmpty: true }),
  0x05: Object.freeze({ maxTotal: MAX_SECRET_BYTES, maxChunk: MAX_TRANSFER_CHUNK_BYTES, maxChunks: MAX_TRANSFER_CHUNKS, allowsEmpty: false }),
  0x06: Object.freeze({ maxTotal: MAX_SECRET_BYTES, maxChunk: MAX_TRANSFER_CHUNK_BYTES, maxChunks: MAX_TRANSFER_CHUNKS, allowsEmpty: true }),
  0x07: Object.freeze({ maxTotal: MAX_WORKSPACE_BYTES, maxChunk: MAX_TRANSFER_CHUNK_BYTES, maxChunks: MAX_TRANSFER_CHUNKS, allowsEmpty: false }),
  0x08: Object.freeze({ maxTotal: MAX_TRANSFER_BYTES, maxChunk: MAX_CHUNK, maxChunks: MAX_TERMINAL_CHUNKS, allowsEmpty: false }),
  0x09: Object.freeze({ maxTotal: MAX_FRAME, maxChunk: MAX_CHUNK, maxChunks: MAX_CHUNKS, allowsEmpty: false, minTotal: CMW2_HEADER }),
});
const MAX_CONTROL_BYTES = 1024 * 1024;
const MAX_COMMAND_DIAGNOSTICS = 32;
const MAX_PENDING_COMMAND_DIAGNOSTICS = 16;
const MAX_INPUT_DIAGNOSTICS = 32;
const MAX_PENDING_INPUT_DIAGNOSTICS = 16;
const RDP_INPUT_TYPES = new Set(['key_down', 'key_up', 'mouse_move', 'mouse_down', 'mouse_up', 'scroll']);
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const COMMAND_DIAGNOSTIC_TYPES = new Set(['open_session', 'close_session']);
const COMMAND_SUCCESS_TYPES = new Set(['session_opened', 'session_closed']);
const COMMAND_ERROR_CODES = new Set(['invalid_request', 'unsupported_schema', 'build_mismatch', 'auth_failed', 'unauthenticated', 'origin_denied', 'csrf_denied', 'ticket_invalid', 'rate_limited', 'lease_revoked', 'stale_epoch', 'stale_session', 'revision_conflict', 'duplicate_operation_mismatch', 'operation_cache_full', 'outcome_unknown', 'not_found', 'validation_failed', 'policy_denied', 'capability_unavailable', 'persistence_failed', 'secret_store_unavailable', 'secret_write_failed', 'secret_compensation_failed', 'import_too_large', 'import_invalid', 'preview_expired', 'queue_full', 'resource_limit', 'challenge_expired', 'challenge_already_answered', 'session_failed', 'service_stopping', 'transport_lost', 'revision_exhausted', 'internal_contract_error', 'internal_error']);
const SESSION_FAILURE_REASONS = new Set(['setup', 'authentication', 'trust_rejected', 'destination_denied', 'timeout', 'disconnected', 'resource_limit', 'cancelled']);
const BOOTSTRAP_CAPABILITIES = new Set(['ssh', 'telnet', 'rdp', 'gateway_terminal', 'saved_credentials', 'import', 'export', 'text_clipboard', 'search', 'control_transfer', 'secret_store', 'rdp_resize', 'quick_connect_password']);
const SESSION_KINDS = new Set(['rdp', 'ssh', 'telnet', 'gateway_terminal']);
const SESSION_STATUSES = new Set(['connecting', 'connected', 'disconnected', 'exited', 'failed']);
function validBootstrap(value) {
  if (!value || typeof value !== 'object' || typeof value.build_id !== 'string' || !value.build_id.length || value.schema !== 2 || !UUID_RE.test(value.gateway_epoch ?? '') || decimal(value.lease_generation) === null || !UUID_RE.test(value.workspace_transfer_id ?? '')) return false;
  if (!Array.isArray(value.capabilities) || value.capabilities.length > BOOTSTRAP_CAPABILITIES.size || value.capabilities.some((cap) => typeof cap !== 'string' || !BOOTSTRAP_CAPABILITIES.has(cap)) || new Set(value.capabilities).size !== value.capabilities.length) return false;
  if (!Array.isArray(value.sessions) || value.sessions.length > 8) return false;
  return value.sessions.every((session) => validSessionDto(session));
}
function validSessionDto(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value) || Object.keys(value).length !== 6 || !UUID_RE.test(value.id ?? '') || decimal(value.generation) === null || !SESSION_KINDS.has(value.kind) || !validSavedConnectionId(value.saved_connection_id) || typeof value.rdp_resize_ready !== 'boolean') return false;
  if (value.rdp_resize_ready && value.kind !== 'rdp') return false;
  const status = value.status;
  if (!status || typeof status !== 'object' || !SESSION_STATUSES.has(status.type)) return false;
  if (status.type === 'exited') return Object.keys(status).length === 3 && typeof status.success === 'boolean' && Number.isInteger(status.code) && status.code >= 0 && status.code <= 0xffffffff;
  if (status.type === 'failed') return Object.keys(status).length === 2 && SESSION_FAILURE_REASONS.has(status.reason);
  return Object.keys(status).length === 1;
}
function validSavedConnectionId(value) {
  if (value === null) return true;
  return typeof value === 'string' && /^[1-9][0-9]*$/.test(value)
    && (value.length < 19 || (value.length === 19 && value <= '9223372036854775807'));
}

export class SafeCommandDiagnostics {
  #records = [];
  #pending = new Map();
  #sendCount = 0;
  #counts = { open_session: 0, close_session: 0 };
  #truncated = false;

  sent({ commandType, requestId, sessionId = null, generation = null, targetConnectionId = null }) {
    if (!COMMAND_DIAGNOSTIC_TYPES.has(commandType) || !UUID_RE.test(requestId ?? '') || (sessionId !== null && !UUID_RE.test(sessionId)) || (generation !== null && !/^\d{1,20}$/.test(generation)) || (targetConnectionId !== null && !/^[1-9]\d{0,18}$/.test(targetConnectionId))) return false;
    this.#sendCount = Math.min(1_000_000, this.#sendCount + 1);
    this.#counts[commandType] = Math.min(1_000_000, this.#counts[commandType] + 1);
    if (this.#records.length >= MAX_COMMAND_DIAGNOSTICS || this.#pending.size >= MAX_PENDING_COMMAND_DIAGNOSTICS || this.#pending.has(requestId)) {
      this.#truncated = true;
      return false;
    }
    const record = { requestId, commandType, sessionId, generation, targetConnectionId, reply: null };
    this.#records.push(record);
    this.#pending.set(requestId, record);
    return true;
  }

  replied(requestId, envelope) {
    const record = this.#pending.get(requestId);
    if (!record) return false;
    this.#pending.delete(requestId);
    if (envelope?.result && typeof envelope.result === 'object') {
      const resultType = envelope.result.type;
      record.reply = COMMAND_SUCCESS_TYPES.has(resultType) ? { successType: resultType } : { unrecognizedResult: true };
    } else if (envelope?.error && typeof envelope.error === 'object') {
      const code = envelope.error.code;
      const reason = envelope.error.details?.type === 'session_failed' ? envelope.error.details.reason : null;
      record.reply = {
        errorCode: COMMAND_ERROR_CODES.has(code) ? code : null,
        detailReason: SESSION_FAILURE_REASONS.has(reason) ? reason : null,
      };
    } else {
      record.reply = { missing: true };
    }
    return true;
  }

  snapshot() {
    return { sendCount: this.#sendCount, counts: { ...this.#counts }, truncated: this.#truncated, records: this.#records.map((record) => ({ ...record, reply: record.reply && { ...record.reply } })) };
  }
}

export class SafeSessionInputDiagnostics {
  #records = [];
  #pending = new Map();
  #seen = new Set();
  #sendCount = 0;
  #truncated = false;

  sent({ requestId, sessionId, generation, events }) {
    if (!UUID_RE.test(requestId ?? '') || !UUID_RE.test(sessionId ?? '') || !/^\d{1,20}$/.test(generation ?? '') || !Array.isArray(events)) return false;
    if (this.#pending.size >= MAX_PENDING_INPUT_DIAGNOSTICS || this.#seen.has(requestId)) {
      this.#truncated = true;
      return false;
    }
    if (this.#records.length >= MAX_INPUT_DIAGNOSTICS) {
      const oldestCompleted = this.#records.findIndex((record) => !this.#pending.has(record.requestId));
      if (oldestCompleted < 0) {
        this.#truncated = true;
        return false;
      }
      const [evicted] = this.#records.splice(oldestCompleted, 1);
      this.#seen.delete(evicted.requestId);
      this.#truncated = true;
    }
    const eventCounts = {};
    for (const event of events) {
      const type = event?.type;
      if (RDP_INPUT_TYPES.has(type)) eventCounts[type] = Math.min(1_000_000, (eventCounts[type] ?? 0) + 1);
    }
    const record = { requestId, sessionId, generation, eventCounts, reply: null };
    this.#records.push(record);
    this.#pending.set(requestId, record);
    this.#seen.add(requestId);
    this.#sendCount = Math.min(1_000_000, this.#sendCount + 1);
    return true;
  }

  replied(requestId, envelope) {
    const record = this.#pending.get(requestId);
    if (!record) return null;
    this.#pending.delete(requestId);
    if (envelope?.result?.type === 'session_input_accepted' && decimal(envelope.result.sequence) !== null) {
      record.reply = { acceptedSequence: envelope.result.sequence };
    } else if (envelope?.error && typeof envelope.error === 'object') {
      const code = envelope.error.code;
      record.reply = { errorCode: COMMAND_ERROR_CODES.has(code) ? code : null };
    } else if (envelope?.result && typeof envelope.result === 'object') {
      record.reply = { unrecognizedResult: true };
    } else {
      record.reply = { missing: true };
    }
    return { sessionId: record.sessionId, generation: record.generation, eventCounts: { ...record.eventCounts }, reply: { ...record.reply } };
  }

  snapshot() {
    return { sendCount: this.#sendCount, truncated: this.#truncated, records: this.#records.map((record) => ({ ...record, eventCounts: { ...record.eventCounts }, reply: record.reply && { ...record.reply } })) };
  }
}

function uuidBytes(bytes) {
  const hex = Buffer.from(bytes).toString('hex');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

export function decodeRdpRecord(value) {
  const bytes = Buffer.isBuffer(value) ? value : Buffer.from(value);
  if (bytes.length < CMW2_HEADER || bytes.length > CMW2_HEADER + 256 * 1024 || bytes.toString('ascii', 0, 4) !== 'CMW2') return null;
  if (![1, 2, 3, 4, 5, 6, 7, 8, 9].includes(bytes[4]) || bytes.readUInt16LE(6) !== CMW2_HEADER || bytes.readUInt32LE(8) !== bytes.length - CMW2_HEADER) return null;
  const kind = bytes[4];
  const flag = bytes[5];
  if (![0, 1, 2, 4].includes(flag)) return null;
  const chunkIndex = bytes.readUInt32LE(48), chunkCount = bytes.readUInt32LE(52), totalBytes = bytes.readUInt32LE(56);
  const payload = bytes.subarray(CMW2_HEADER);
  const rule = TRANSFER_RULES[kind];
  if (flag === 0 || flag === 1) {
    if (!chunkCount || chunkCount > rule.maxChunks || chunkIndex >= chunkCount
        || totalBytes > rule.maxTotal || (totalBytes === 0 && !rule.allowsEmpty)
        || (rule.minTotal !== undefined && totalBytes < rule.minTotal)) return null;
    const expectedCount = Math.max(1, Math.ceil(totalBytes / rule.maxChunk));
    if (chunkCount !== expectedCount || (flag === 1) !== (chunkIndex + 1 === chunkCount)) return null;
    const expectedLength = chunkIndex + 1 === chunkCount
      ? totalBytes - rule.maxChunk * (chunkCount - 1) : rule.maxChunk;
    if (payload.length !== expectedLength) return null;
  } else if (payload.length || chunkIndex || chunkCount || totalBytes) return null;
  return {
    kind, flag, recordSequence: bytes.readUInt32LE(12), gatewayEpoch: uuidBytes(bytes.subarray(16, 32)),
    transferId: uuidBytes(bytes.subarray(32, 48)), chunkIndex, chunkCount, totalBytes, payload,
  };
}

export function inspectCmrf(bytes) {
  if (!Buffer.isBuffer(bytes) || bytes.length < 60 || bytes.length > MAX_FRAME || bytes.toString('ascii', 0, 4) !== 'CMRF') return null;
  if (bytes.readUInt16LE(4) !== 1 || bytes.readUInt16LE(6) !== 48 || bytes.readUInt16LE(10) || bytes.readUInt16LE(42)) return null;
  const flags = bytes.readUInt16LE(8);
  if (flags & ~1) return null;
  const epoch = bytes.readBigUInt64LE(12), sequence = bytes.readBigUInt64LE(20), rawBase = bytes.readBigUInt64LE(28);
  const width = bytes.readUInt16LE(36), height = bytes.readUInt16LE(38), rectCount = bytes.readUInt16LE(40), pngBytes = bytes.readUInt32LE(44);
  if (!epoch || !sequence || !width || width > 1920 || !height || height > 1080 || !rectCount || rectCount > 510) return null;
  const delta = (flags & 1) !== 0;
  if (delta !== (rawBase !== 0n) || (delta && rawBase >= sequence)) return null;
  const cols = Math.ceil(width / 64), rows = Math.ceil(height / 64);
  if (!delta && rectCount !== cols * rows) return null;
  let offset = 48, sum = 0, previous = -1;
  const tiles = [];
  for (let i = 0; i < rectCount; i++) {
    if (offset + 14 > bytes.length) return null;
    const tag = bytes[offset], reserved = bytes[offset + 1];
    const x = bytes.readUInt16LE(offset + 2), y = bytes.readUInt16LE(offset + 4);
    const w = bytes.readUInt16LE(offset + 6), h = bytes.readUInt16LE(offset + 8), len = bytes.readUInt32LE(offset + 10);
    if (tag !== 1 || reserved !== 0 || !w || !h || x % 64 || y % 64) return null;
    const tileX = x / 64, tileY = y / 64, index = tileY * cols + tileX;
    const expectedW = Math.min(64, width - x), expectedH = Math.min(64, height - y);
    if (x >= width || y >= height || w !== expectedW || h !== expectedH || index <= previous || len < 33 || len > 20 * 1024) return null;
    const end = offset + 14 + len;
    if (end > bytes.length) return null;
    const png = bytes.subarray(offset + 14, end);
    if (png.subarray(0, 8).toString('hex') !== '89504e470d0a1a0a' || png.readUInt32BE(8) !== 13 || png.toString('ascii', 12, 16) !== 'IHDR' || png.readUInt32BE(16) !== w || png.readUInt32BE(20) !== h || png[24] !== 8 || png[25] !== 6 || png[26] !== 0 || png[27] !== 0 || png[28] !== 0) return null;
    previous = index; sum += len;
    tiles.push({ x, y, width: w, height: h, pngBytes: len });
    offset = end;
  }
  if (offset + 12 !== bytes.length || sum !== pngBytes) return null;
  if (bytes[offset] !== 0xff || bytes[offset + 1] || bytes[offset + 2] || bytes[offset + 3] || bytes.readUInt16LE(offset + 4) !== rectCount || bytes.readUInt16LE(offset + 6) || bytes.readUInt32LE(offset + 8) !== pngBytes) return null;
  return { streamEpoch: epoch.toString(), frameSequence: sequence.toString(), baseSequence: delta ? rawBase.toString() : null, width, height, rectangleCount: rectCount, keyframe: !delta, tiles };
}

function decimal(v) { return typeof v === 'string' && /^\d{1,20}$/.test(v) ? v : null; }
function sessionKey(id, generation) { return `${id}/${generation}`; }

export function createRdpObserver({ profiles } = {}) {
  const validId = (value) => typeof value === 'string' && /^[1-9]\d{0,18}$/.test(value) && BigInt(value) <= 9223372036854775807n;
  if (!Array.isArray(profiles) || profiles.length < 1 || profiles.length > 2) throw new Error('expected one or two RDP profiles');
  const profileStates = new Map();
  for (const profile of profiles) {
    const expectedPort = profile?.expectedPort ?? 3389;
    if (!profile || !validId(profile.connectionId) || !validId(profile.credentialId)
      || typeof profile.expectedHost !== 'string' || !profile.expectedHost.trim()
      || !Number.isInteger(expectedPort) || expectedPort < 1 || expectedPort > 65535
      || profileStates.has(profile.connectionId)) throw new Error('RDP profile identity, credential, expected port/host, or uniqueness invalid');
    profileStates.set(profile.connectionId, {
      connectionId: profile.connectionId, credentialId: profile.credentialId, expectedHost: profile.expectedHost.toLowerCase(), expectedPort,
      marker: null, committed: false, visible: false, usesCredential: false, unlinked: false, hostMatched: false, snapshotObserved: false,
      username: null, mutationOrdinal: null,
    });
  }
  const profileFor = (id) => profileStates.get(id) ?? null;
  const counts = { rdpNotifications: 0, rdpDataRecords: 0, rdpAcks: 0, challengeIssued: 0, challengeRejected: 0, challengeAccepted: 0, sessionOpened: 0, sessionClosed: 0, connected: 0 };
  const pending = new Map();
  const notifications = new Map();
  const assembled = new Map();
  const sessions = new Map();
  const challenges = new Map();
  const workspacePartial = new Map();
  const profileMutationRequests = new Map();
  const openRequests = new Map();
  const closeRequests = new Map();
  const challengeRequests = new Map();
  const resizeRequests = new Map();
  const resizeAdmissions = new Map();
  const resizeProofs = [];
  const commandDiagnostics = new SafeCommandDiagnostics();
  const sessionInputDiagnostics = new SafeSessionInputDiagnostics();
  const inputRequests = new Map();
  const inputEvidence = new Map();
  let wireOrdinal = 0;

  const wsIds = new Set();
  const streamEpochs = new Map(), latestFrameSequences = new Map(), latestAcknowledgedSequences = new Map();
  const latestFrames = new Map(), latestAcknowledgedFrames = new Map(), epochDimensions = new Map();
  const acknowledgedKeyframes = new Map();
  let activeResizeQualification = null;
  let activeRequestId = null, authenticated = false, authRequestSent = false, gatewayEpoch = null, bootstrapCapabilities = null, error = null, buffered = 0, reservedBytes = 0, recordSequence = { in: null, out: null };
  const fail = (message) => { error ??= message; };
  const observeSession = (id, generation) => {
    if (!UUID_RE.test(id ?? '') || decimal(generation) === null) return null;
    return sessionKey(id.toLowerCase(), generation);
  };
  const bindFrame = (transferId, meta) => {
    if (!UUID_RE.test(transferId ?? '') || pending.size >= MAX_PENDING && !pending.has(transferId)) return fail('RDP transfer binding bound exceeded');
    const prior = notifications.get(transferId);
    if (prior && JSON.stringify(prior) !== JSON.stringify(meta)) return fail('RDP transfer notification identity changed');
    notifications.set(transferId, meta);
    const payload = pending.get(transferId)?.completeData;
    if (payload) validateBoundFrame(transferId, meta, payload);
  };
  const discardPartialTransfer = (transferId, recordKind, recordEpoch = null) => {
    const rdp = pending.get(transferId);
    if (recordKind === 0x09 && rdp && (recordEpoch === null || rdp.recordEpoch === recordEpoch)) {
      buffered = Math.max(0, buffered - rdp.bytes);
      reservedBytes = Math.max(0, reservedBytes - rdp.total);
      pending.delete(transferId);
    }
    const workspace = workspacePartial.get(transferId);
    if (recordKind === 0x07 && workspace && (recordEpoch === null || workspace.recordEpoch === recordEpoch)) {
      buffered = Math.max(0, buffered - workspace.bytes);
      reservedBytes = Math.max(0, reservedBytes - workspace.total);
      workspacePartial.delete(transferId);
    }
    if (recordKind === 0x09) notifications.delete(transferId);
  };
  const discardSocketBuffers = () => {
    for (const part of pending.values()) { buffered = Math.max(0, buffered - part.bytes); reservedBytes = Math.max(0, reservedBytes - part.total); }
    for (const part of workspacePartial.values()) { buffered = Math.max(0, buffered - part.bytes); reservedBytes = Math.max(0, reservedBytes - part.total); }
    pending.clear(); workspacePartial.clear(); notifications.clear();
    openRequests.clear(); closeRequests.clear(); challengeRequests.clear(); resizeRequests.clear(); inputRequests.clear(); profileMutationRequests.clear();
  };
  const validateBoundFrame = (id, meta, payload) => {
    const parsed = inspectCmrf(payload.bytes);
    if (!parsed) return fail('CMRF payload invalid');
    if (meta.sessionKey !== payload.sessionKey || meta.epoch !== parsed.streamEpoch || meta.sequence !== parsed.frameSequence || meta.base !== parsed.baseSequence) return fail('CMRF header disagrees with RDP notification/session');
    const session = meta.sessionKey;
    const previous = latestFrames.get(session);
    const previousEpoch = previous?.epoch ?? streamEpochs.get(session);
    const dimensions = `${parsed.width}x${parsed.height}`;
    if (previousEpoch !== undefined && parsed.streamEpoch !== previousEpoch) {
      if (BigInt(parsed.streamEpoch) <= BigInt(previousEpoch) || !parsed.keyframe || parsed.baseSequence !== null) return fail('RDP epoch transition requires a newer no-base keyframe');
      if (previous && !previous.acked) return fail('RDP epoch transition arrived before the prior frame ACK');
      const baseline = latestAcknowledgedFrames.get(session);
      if (baseline && baseline.width === parsed.width && baseline.height === parsed.height) return fail('RDP epoch transition did not change actual framebuffer dimensions');
    } else if (previous && (previous.width !== parsed.width || previous.height !== parsed.height)) {
      return fail('RDP framebuffer dimensions changed within one epoch');
    }
    const epochKey = `${session}:${parsed.streamEpoch}`;
    const epochSize = epochDimensions.get(epochKey);
    if (epochSize && epochSize !== dimensions) return fail('RDP framebuffer dimensions changed within one epoch');
    if (activeResizeQualification?.armed && activeResizeQualification.sessionKey === session && !activeResizeQualification.frame) {
      const admitted = activeResizeQualification.admission;
      if (admitted && admitted.requestWireOrdinal > activeResizeQualification.armedAtOrdinal && admitted.wireOrdinal > activeResizeQualification.armedAtOrdinal && meta.wireOrdinal > admitted.wireOrdinal && previous && BigInt(parsed.frameSequence) > BigInt(activeResizeQualification.baseline.sequence)
        && BigInt(parsed.streamEpoch) > BigInt(activeResizeQualification.baseline.epoch) && parsed.keyframe && parsed.baseSequence === null
        && (parsed.width !== activeResizeQualification.baseline.width || parsed.height !== activeResizeQualification.baseline.height)) {
        activeResizeQualification.frame = { requestId: admitted.requestId, requestedWidth: admitted.width, requestedHeight: admitted.height, sessionKey: session, sessionId: meta.sessionId, generation: meta.generation, epoch: parsed.streamEpoch, sequence: parsed.frameSequence, width: parsed.width, height: parsed.height, acked: false };
      }
    }
    const p = pending.get(id);
    if (p) { buffered = Math.max(0, buffered - p.bytes); reservedBytes = Math.max(0, reservedBytes - p.total); }
    pending.delete(id); notifications.delete(id);
    const frame = { ...meta, ...parsed, payloadSha256: createHash('sha256').update(payload.bytes).digest('hex'), bytes: payload.bytes.length, presented: false, acked: false };
    assembled.set(id, frame); latestFrames.set(session, frame); epochDimensions.set(epochKey, dimensions); streamEpochs.set(session, parsed.streamEpoch);
    if (assembled.size > 32) { const first = assembled.keys().next().value; assembled.delete(first); }
  };
  return {
    setProfileMarker(connectionId, marker) {
      const profile = profileFor(connectionId);
      if (!profile || typeof marker !== 'string' || marker.length < 1 || marker.length > 128 || profile.marker !== null) return false;
      profile.marker = marker;
      return true;
    },
    profileEvidence(connectionId) {
      const p = profileFor(connectionId);
      return p ? { connectionId: p.connectionId, credentialId: p.credentialId, expectedHost: p.expectedHost, expectedPort: p.expectedPort, committed: p.committed, visible: p.visible, usesCredential: p.usesCredential, unlinked: p.unlinked, hostMatched: p.hostMatched, snapshotObserved: p.snapshotObserved, username: p.username } : null;
    },
    counts,
    get error() { return error; },
    get activeWs() { return authenticated ? activeRequestId : null; },
    get bootstrapCapabilities() { return bootstrapCapabilities ? [...bootstrapCapabilities] : null; },
    get transportRequestId() { return activeRequestId; },
    get bufferedBytes() { return buffered; },
    get reservedTransferBytes() { return reservedBytes; },
    get evidence() {
      return { counts: { ...counts }, profiles: [...profileStates.values()].map((p) => this.profileEvidence(p.connectionId)), sessions: [...sessions.values()].map((s) => ({ ...s })), frames: [...assembled.values()].map((f) => ({ sessionId: f.sessionId, sessionGeneration: f.generation, frameEpoch: f.epoch, frameSequence: f.sequence, baseSequence: f.base, keyframe: f.keyframe, width: f.width, height: f.height, rectangleCount: f.rectangleCount, bytes: f.bytes, payloadSha256: f.payloadSha256, presented: f.presented, acked: f.acked })), resizeAdmissions: [...resizeAdmissions.values()].map(({ requestId, sessionId, generation, width, height }) => ({ requestId, sessionId, generation, width, height })), resizeProofs: this.resizeProofs(), commandDiagnostics: commandDiagnostics.snapshot(), sessionInputDiagnostics: sessionInputDiagnostics.snapshot(), currentAuthenticatedSocketObserved: authenticated && activeRequestId !== null, observerError: error };
    },
    socketCreated(requestId, url, origin) {
      try { const u = new URL(url); if (u.origin !== origin || u.pathname !== '/api/v1/ws') return false; } catch { return false; }
      if (wsIds.size >= 8) return fail('Observed WebSocket bound exceeded'), false;
      wsIds.add(requestId); return true;
    },
    socketHandshake(requestId, status) { if (!wsIds.has(requestId)) return false; if (status !== 101 || activeRequestId !== null) return fail('Authenticated WIRE2 socket handshake invalid'), false; activeRequestId = requestId; authenticated = false; authRequestSent = false; gatewayEpoch = null; bootstrapCapabilities = null; recordSequence = { in: null, out: null }; return true; },
    socketClosed(requestId) { if (activeRequestId === requestId) { discardSocketBuffers(); acknowledgedKeyframes.clear(); activeRequestId = null; authenticated = false; authRequestSent = false; gatewayEpoch = null; bootstrapCapabilities = null; recordSequence = { in: null, out: null }; } },
    pushText(direction, payload) {
      if (error || payload.length > MAX_CONTROL_BYTES) return;
      let root; try { root = JSON.parse(payload); } catch { return; }
      const textOrdinal = ++wireOrdinal;
      if (direction === 'out' && activeRequestId !== null && !authenticated) {
        const auth = Array.isArray(root) ? root[0] : root;
        if (typeof auth?.ticket === 'string' && auth.ticket.length >= 32 && typeof auth.build_id === 'string' && auth.schema === 2) authRequestSent = true;
      }
      if (direction === 'in' && activeRequestId !== null && !authenticated) {
        const bootstrap = (Array.isArray(root) ? root : [root]).find((value) => value?.bootstrap)?.bootstrap;
        if (authRequestSent && validBootstrap(bootstrap)) { authenticated = true; gatewayEpoch = bootstrap.gateway_epoch.toLowerCase(); bootstrapCapabilities = new Set(bootstrap.capabilities); }
      }
      if (!authenticated) return;
      for (const envelope of Array.isArray(root) ? root : [root]) {
        const visit = (item) => {
        if (!item || typeof item !== 'object' || error) return;
        if (direction === 'in' && item.type === 'rdp_frame') {
          const n = item;
          const session = observeSession(n.session_id, n.session_generation);
          const epoch = decimal(n.frame_epoch), sequence = decimal(n.frame_sequence);
          const base = n.base_sequence === null ? null : decimal(n.base_sequence);
          if (!session || epoch === null || sequence === null || (n.base_sequence !== null && base === null)) return fail('RDP notification fields invalid');
          const sessionState = sessions.get(session);
          if (!sessionState || sessionState.closed) return fail('RDP frame notification belongs to an unopened or closed session');
          const priorEpoch = streamEpochs.get(session), priorSequence = latestFrameSequences.get(session);
          if (priorEpoch !== undefined && BigInt(epoch) < BigInt(priorEpoch)) return fail('RDP stream epoch moved backwards');
          if (priorEpoch !== undefined && epoch !== priorEpoch && base !== null) return fail('RDP epoch transition notification must name a keyframe');
          if (priorSequence !== undefined && BigInt(sequence) <= BigInt(priorSequence)) return fail('RDP frame sequence did not advance');
          if (base !== null && latestAcknowledgedSequences.get(`${session}:${epoch}`) !== base) return fail('RDP delta notification does not name the last acknowledged base');
          latestFrameSequences.set(session, sequence);
          this.counts.rdpNotifications++;
          bindFrame(n.transfer_id, { sessionKey: session, sessionId: n.session_id, generation: n.session_generation, epoch, sequence, base, wireOrdinal: textOrdinal, inputOrdinal: inputEvidence.get(session)?.accepted ?? 0 });
        }
        if (direction === 'in' && item.type === 'challenge_issued') {
          const c = item.challenge;
          const key = observeSession(c?.session_id, c?.session_generation);
          if (c?.kind?.type === 'rdp_certificate' && key && sessions.has(key)) {
            if (!UUID_RE.test(c.challenge_id ?? '') || challenges.size >= 32 || challenges.has(c.challenge_id)) return fail('RDP certificate challenge identity or bound invalid');
            challenges.set(c.challenge_id, { sessionKey: key, resolved: false }); this.counts.challengeIssued++;
          }
        }
        if (direction === 'in' && item.type === 'session_changed') {
          const key = observeSession(item.session_id, item.session_generation);
          const prior = key && sessions.get(key);
          if (prior && profileFor(prior.connectionId) !== null && SESSION_STATUSES.has(item.status?.type)) {
            const status = item.status.type;
            if (['failed', 'disconnected', 'exited'].includes(prior.status) && status === 'connected') return fail('RDP terminal session state changed back to connected');
            const wasConnected = prior.connected;
            prior.status = status;
            prior.connected = status === 'connected';
            if (['failed', 'disconnected', 'exited'].includes(status)) acknowledgedKeyframes.delete(key);
            if (status === 'connected' && !wasConnected && !prior.closed && !prior.failed) this.counts.connected++;
            if (status === 'failed') {
              prior.failed = true;
              prior.failureReason = typeof item.status.reason === 'string' ? item.status.reason : null;
            }
          }
        }
        if (direction === 'in' && item.type === 'session_failed') {
          const key = observeSession(item.session_id, item.session_generation);
          const session = key && sessions.get(key);
          if (session && profileFor(session.connectionId) !== null && typeof item.reason === 'string') {
            session.failed = true;
            session.status = 'failed';
            session.failureReason = item.reason;
            acknowledgedKeyframes.delete(key);
          }
        }
        if (direction === 'in' && item.type === 'rdp_resize_ready') {
          const key = observeSession(item.session_id, item.session_generation);
          const session = key && sessions.get(key);
          if (!session || session.closed || session.connectionId === null) return fail('RDP resize readiness belongs to an unopened or closed session');
          session.resizeReady = true;
        }
        if (direction === 'out' && item.type === 'respond_challenge' && typeof item.challenge_id === 'string') {
          const challenge = challenges.get(item.challenge_id), response = item.response?.type;
          if (challenge && !challenge.resolved && ['accept_rdp_certificate', 'reject_rdp_certificate'].includes(response)) {
            const requestId = envelope.request_id;
            const requestSession = observeSession(envelope.session_id, envelope.session_generation);
            if (!UUID_RE.test(requestId ?? '') || requestSession !== challenge.sessionKey || challengeRequests.size >= 16 || challengeRequests.has(requestId)) return fail('RDP challenge response request identity or bound invalid');
            challengeRequests.set(requestId, { challengeId: item.challenge_id, sessionKey: challenge.sessionKey, accepted: response === 'accept_rdp_certificate' });
          }
        }
        if (direction === 'out' && item.type === 'close_session') {
          const key = observeSession(envelope.session_id, envelope.session_generation);
          if (typeof envelope.request_id === 'string' && UUID_RE.test(envelope.request_id) && UUID_RE.test(envelope.session_id ?? '') && decimal(envelope.session_generation) !== null) {
            if (closeRequests.size >= 16 || closeRequests.has(envelope.request_id)) return fail('RDP close request bound or identity invalid');
            if (!commandDiagnostics.sent({ commandType: 'close_session', requestId: envelope.request_id, sessionId: envelope.session_id, generation: envelope.session_generation })) return fail('RDP close diagnostic bound or identity invalid');
            closeRequests.set(envelope.request_id, key && sessions.has(key) ? key : null);
          }
        }
        if (direction === 'out' && item.type === 'session_input' && item.input?.type === 'rdp') {
          const key = observeSession(envelope.session_id, envelope.session_generation);
          if (key && sessions.has(key)) {
            if (inputRequests.size >= MAX_PENDING_INPUT_DIAGNOSTICS || !sessionInputDiagnostics.sent({ requestId: envelope.request_id, sessionId: envelope.session_id, generation: envelope.session_generation, events: item.input.events })) return fail('RDP input request bound or identity invalid');
            inputRequests.set(envelope.request_id, { key });
          }
        }
        if (direction === 'in' && typeof envelope.request_id === 'string' && inputRequests.has(envelope.request_id)) {
          const request = inputRequests.get(envelope.request_id);
          const diagnostic = sessionInputDiagnostics.replied(envelope.request_id, envelope);
          inputRequests.delete(envelope.request_id);
          if (diagnostic?.reply?.acceptedSequence !== undefined) {
            const record = inputEvidence.get(request.key) ?? { accepted: 0, pointer: 0, keyboard: 0 };
            record.accepted++;
            if (Object.keys(diagnostic.eventCounts).some((kind) => kind.startsWith('mouse_') || kind === 'scroll')) record.pointer++;
            if (Object.keys(diagnostic.eventCounts).some((kind) => kind.startsWith('key_'))) record.keyboard++;
            inputEvidence.set(request.key, record);
          }
        }
        for (const child of Object.values(item)) if (child && typeof child === 'object') visit(child);
        };
        visit(envelope);
        if (direction === 'in' && typeof envelope.request_id === 'string' && challengeRequests.has(envelope.request_id)) {
          const request = challengeRequests.get(envelope.request_id);
          challengeRequests.delete(envelope.request_id);
          const challenge = challenges.get(request.challengeId);
          const responseSession = envelope.session_id === undefined ? request.sessionKey : observeSession(envelope.session_id, envelope.session_generation);
          if (responseSession !== request.sessionKey || !challenge || challenge.resolved || envelope.result?.type !== 'challenge_responded') return fail('RDP challenge response lacked its exact correlated ChallengeResponded result');
          challenge.resolved = true;
          challenge.accepted = request.accepted;
          if (request.accepted) this.counts.challengeAccepted++; else this.counts.challengeRejected++;
        }
        if (direction === 'out' && typeof envelope.request_id === 'string' && envelope.command?.type === 'mutate'
          && envelope.command.operation?.type === 'upsert_connection') {
          const operation = envelope.command.operation, c = operation.value;
          const configured = profileFor(c?.id) ?? (c?.id === '0' ? [...profileStates.values()].find((candidate) => candidate.marker !== null && candidate.marker === c?.name) ?? null : null);
          if (configured && c.name === configured.marker && c.kind === 'rdp' && c.settings?.type === 'rdp') {
            const hostMatched = c.settings.value?.port === configured.expectedPort && String(c.settings.value?.host).toLowerCase() === configured.expectedHost;
            const source = c.credential_source;
            const usesCredential = source?.kind === 'object' && source.value === configured.credentialId;
            const keepsSecret = operation.secret_intent?.type === 'keep';
            const unlink = configured.committed && hostMatched && !usesCredential && ['prompt', undefined].includes(source?.kind) && [...sessions.values()].filter((session) => session.connectionId === configured.connectionId).every((session) => session.closed || session.failed);
            if (!hostMatched || (!unlink && (!usesCredential || !keepsSecret))) return fail('RDP profile must use its exact configured host and credential with Keep intent or a closed-session credential unlink');
            if (!unlink) configured.hostMatched = true;
            if (profileMutationRequests.size >= 8 || profileMutationRequests.has(envelope.request_id)) return fail('Profile mutation observer bound exceeded');
            profileMutationRequests.set(envelope.request_id, { unlink, connectionId: configured.connectionId });
          }
        }
        if (direction === 'in' && typeof envelope.request_id === 'string' && profileMutationRequests.has(envelope.request_id)) {
          const result = envelope.result;
          const request = profileMutationRequests.get(envelope.request_id);
          const configured = profileFor(request.connectionId);
          if (result?.type === 'mutation_committed' && result.result?.type === 'connection_id' && result.result.id === request.connectionId && request.unlink && configured) {
            configured.unlinked = true;
          } else if (result?.type === 'mutation_committed' && result.result?.type === 'connection_id' && result.result.id === request.connectionId && configured) {
            configured.committed = true; configured.mutationOrdinal = textOrdinal;
          } else {
            fail('RDP profile metadata mutation did not commit the expected connection ID');
          }
          profileMutationRequests.delete(envelope.request_id);
        }
        if (direction === 'out' && envelope.command?.type === 'resize_rdp_session') {
          const key = observeSession(envelope.session_id, envelope.session_generation);
          const width = envelope.command.width, height = envelope.command.height;
          if (!UUID_RE.test(envelope.request_id ?? '') || !key || !sessions.has(key) || !Number.isInteger(width) || width < 1 || width > 1920 || !Number.isInteger(height) || height < 1 || height > 1080 || resizeRequests.size >= 16 || resizeRequests.has(envelope.request_id)) return fail('RDP resize command identity, dimensions, or bound invalid');
          resizeRequests.set(envelope.request_id, { sessionKey: key, sessionId: envelope.session_id, generation: envelope.session_generation, width, height, wireOrdinal: textOrdinal });
        }
        if (direction === 'in' && typeof envelope.request_id === 'string' && resizeRequests.has(envelope.request_id)) {
          const request = resizeRequests.get(envelope.request_id); resizeRequests.delete(envelope.request_id);
          const responseSession = envelope.session_id === undefined ? request.sessionKey : observeSession(envelope.session_id, envelope.session_generation);
          if (responseSession !== request.sessionKey || envelope.result?.type !== 'rdp_resize_accepted' || envelope.result.width !== request.width || envelope.result.height !== request.height) return fail('RDP resize reply did not admit its exact session-bound pixel dimensions');
          const accepted = { requestId: envelope.request_id, sessionId: request.sessionId, generation: request.generation, sessionKey: request.sessionKey, width: request.width, height: request.height, wireOrdinal: textOrdinal };
          resizeAdmissions.set(request.sessionKey, accepted);
          if (activeResizeQualification?.armed && activeResizeQualification.sessionKey === request.sessionKey && !activeResizeQualification.admission && request.wireOrdinal > activeResizeQualification.armedAtOrdinal) {
            activeResizeQualification.admission = { ...accepted, requestWireOrdinal: request.wireOrdinal };
          }
        }
        if (direction === 'out' && typeof envelope.request_id === 'string' && envelope.command?.type === 'open_session') {
          const target = envelope.command.target;
          const configured = profileFor(target?.connection_id);
          if (target?.type === 'saved' && configured?.visible && configured.usesCredential && target.connection_id === configured.connectionId) {
            if (openRequests.size >= 16 || openRequests.has(envelope.request_id)) return fail('RDP open request bound or identity invalid');
            if (!commandDiagnostics.sent({ commandType: 'open_session', requestId: envelope.request_id, targetConnectionId: target.connection_id })) return fail('RDP open diagnostic bound or identity invalid');
            openRequests.set(envelope.request_id, target.connection_id);
          }
        }
        if (direction === 'in' && typeof envelope.request_id === 'string' && openRequests.has(envelope.request_id)) {
          commandDiagnostics.replied(envelope.request_id, envelope);
          const result = envelope.result;
          if (result?.type === 'session_opened') {
            const v = result.value;
            if (v?.kind !== 'rdp') return fail('RDP session-opened result kind invalid');
            if (!validSessionDto(v)) return fail('RDP session-opened readiness fields invalid');
            const key = observeSession(v.id, v.generation);
            if (key && (sessions.has(key) || sessions.size >= 8)) return fail('RDP session identity or bound invalid');
            if (key) { sessions.set(key, { sessionId: v.id, generation: v.generation, connectionId: openRequests.get(envelope.request_id), kind: v.kind, status: v.status.type, connected: v.status.type === 'connected', failed: v.status.type === 'failed', failureReason: v.status.type === 'failed' && typeof v.status.reason === 'string' ? v.status.reason : null, resizeReady: v.rdp_resize_ready, closed: false }); this.counts.sessionOpened++; }
          }
          openRequests.delete(envelope.request_id);
        }
        if (direction === 'in' && typeof envelope.request_id === 'string' && closeRequests.has(envelope.request_id)) {
          commandDiagnostics.replied(envelope.request_id, envelope);
          if (envelope.result?.type === 'session_closed') {
            const key = closeRequests.get(envelope.request_id), session = key && sessions.get(key);
            if (session && !session.closed) { session.closed = true; session.status = 'closed'; acknowledgedKeyframes.delete(key); this.counts.sessionClosed++; }
          }
          closeRequests.delete(envelope.request_id);
        }
      }
    },
    pushBinary(direction, bytes) {
      if (error) return;
      if (!authenticated || activeRequestId === null) return fail('WIRE2 binary record arrived without the current authenticated socket');
      const r = decodeRdpRecord(bytes); if (!r) return;
      if (recordSequence[direction] !== null && r.recordSequence !== recordSequence[direction] + 1) return fail(`WIRE2 ${direction} record sequence invalid`);
      recordSequence[direction] = r.recordSequence;
      if (r.gatewayEpoch !== gatewayEpoch) return fail('WIRE2 binary record gateway epoch changed');
      const binaryOrdinal = ++wireOrdinal;
      if (r.kind === 0x07 && direction === 'in' && (r.flag === 0 || r.flag === 1)) {
        let part = workspacePartial.get(r.transferId);
        if (!part) { if (workspacePartial.size >= 2 || reservedBytes + r.totalBytes > MAX_BUFFERED) return fail('Workspace transfer observer bound exceeded'); part = { count: r.chunkCount, total: r.totalBytes, chunks: new Array(r.chunkCount), receivedCount: 0, bytes: 0, recordEpoch: r.gatewayEpoch, startedOrdinal: binaryOrdinal }; workspacePartial.set(r.transferId, part); reservedBytes += r.totalBytes; }
        if (part.count !== r.chunkCount || part.total !== r.totalBytes || part.recordEpoch !== r.gatewayEpoch || part.chunks[r.chunkIndex]) return fail('Workspace snapshot chunk identity invalid');
        if (buffered + r.payload.length > MAX_BUFFERED) return fail('Workspace transfer buffered-byte bound exceeded');
        // The caller owns the WebSocket Buffer and may zero it immediately
        // after this synchronous observer call. Retained chunks must own bytes.
        part.chunks[r.chunkIndex] = Buffer.from(r.payload); part.receivedCount++; part.bytes += r.payload.length; buffered += r.payload.length;
        if (part.bytes > part.total) return fail('Workspace transfer byte bound exceeded');
        if (part.receivedCount === part.count) {
          if (part.bytes !== part.total) return fail('Workspace transfer byte total mismatch');
          const data = Buffer.concat(part.chunks, part.bytes); workspacePartial.delete(r.transferId); buffered = Math.max(0, buffered - part.bytes);
          reservedBytes = Math.max(0, reservedBytes - part.total);
          {
            try {
              const decoded = new TextDecoder('utf-8', { fatal: true }).decode(data), snap = JSON.parse(decoded), conns = snap?.workspace?.connections;
              if (Array.isArray(conns)) for (const configured of profileStates.values()) {
                configured.snapshotObserved = true;
                if (configured.mutationOrdinal !== null && part.startedOrdinal <= configured.mutationOrdinal) continue;
                const row = conns.find((c) => c?.id === configured.connectionId && c.kind === 'rdp'
                  && c.settings?.type === 'rdp' && c.settings.value?.port === configured.expectedPort
                  && String(c.settings.value?.host).toLowerCase() === configured.expectedHost);
                if (!row) continue;
                configured.visible = true;
                configured.hostMatched = true;
                const source = row.credential_source;
                const credential = snap.workspace.credentials?.find((c) => c?.id === configured.credentialId && c.kind === 'password' && typeof c.username === 'string' && c.username.trim().length > 0);
                if (source?.kind === 'object' && source.value === configured.credentialId && credential) {
                  configured.usesCredential = true;
                  configured.username = credential.username;
                }
              }
            } catch {}
          }
        }
        return;
      }
      if (r.flag === 2) { discardPartialTransfer(r.transferId, r.kind, r.gatewayEpoch); return; }
      if (r.kind !== 0x09) return;
      if (direction === 'in' && (r.flag === 0 || r.flag === 1)) {
        this.counts.rdpDataRecords++;
        let p = pending.get(r.transferId);
        if (!p) {
          if (pending.size >= MAX_PENDING || reservedBytes + r.totalBytes > MAX_BUFFERED) return fail('RDP transfer observer bound exceeded');
          p = { count: r.chunkCount, total: r.totalBytes, chunks: new Array(r.chunkCount), receivedCount: 0, bytes: 0, recordEpoch: r.gatewayEpoch, sessionKey: null }; pending.set(r.transferId, p); reservedBytes += r.totalBytes;
        }
        if (p.count !== r.chunkCount || p.total !== r.totalBytes || p.recordEpoch !== r.gatewayEpoch || p.chunks[r.chunkIndex]) return fail('RDP chunk metadata or uniqueness invalid');
        if (buffered + r.payload.length > MAX_BUFFERED) return fail('RDP transfer buffered-byte bound exceeded');
        // The caller owns the WebSocket Buffer and may zero it immediately
        // after this synchronous observer call. Retained chunks must own bytes.
        p.chunks[r.chunkIndex] = Buffer.from(r.payload); p.receivedCount++; p.bytes += r.payload.length; buffered += r.payload.length;
        if (p.bytes > p.total || p.bytes > MAX_FRAME) return fail('RDP transfer byte bound exceeded');
        if (p.receivedCount === p.count) {
          if (p.bytes !== p.total) return fail('RDP transfer byte total mismatch');
          const data = Buffer.concat(p.chunks, p.bytes); p.completeData = { bytes: data, payload: data, sessionKey: notifications.get(r.transferId)?.sessionKey ?? null };
          const meta = notifications.get(r.transferId);
          if (meta) validateBoundFrame(r.transferId, meta, p.completeData);
        }
      } else if (direction === 'out' && r.flag === 4) {
        this.counts.rdpAcks++;
        const frame = assembled.get(r.transferId);
        if (!frame || frame.awaitingNotification || frame.acked) return fail('RDP ACK preceded exact correlated reassembly');
        frame.acked = true;
        latestAcknowledgedSequences.set(`${frame.sessionKey}:${frame.epoch}`, frame.sequence);
        latestAcknowledgedFrames.set(frame.sessionKey, frame);
        if (frame.keyframe) {
          if (!acknowledgedKeyframes.has(frame.sessionKey) && acknowledgedKeyframes.size >= 8) return fail('RDP acknowledged-keyframe summary bound exceeded');
          acknowledgedKeyframes.set(frame.sessionKey, {
            sessionKey: frame.sessionKey, sessionId: frame.sessionId, generation: frame.generation,
            epoch: frame.epoch, sequence: frame.sequence, width: frame.width, height: frame.height,
          });
        }
        if (activeResizeQualification?.frame && activeResizeQualification.frame.sessionKey === frame.sessionKey
          && activeResizeQualification.frame.epoch === frame.epoch && activeResizeQualification.frame.sequence === frame.sequence) {
          activeResizeQualification.frame.acked = true;
          resizeProofs.push({ ...activeResizeQualification.frame, viewport: { ...activeResizeQualification.viewport }, baseline: { ...activeResizeQualification.baseline } });
          if (resizeProofs.length > 8) resizeProofs.shift();
        }
      }
    },
    presentation(sessionId, generation, epoch, sequence, screenshotHash) {
      const key = observeSession(sessionId, generation);
      const matches = (f) => f?.sessionKey === key && f.epoch === String(epoch) && f.sequence === String(sequence);
      const frame = [...assembled.values()].find(matches)
        ?? [latestFrames.get(key), latestAcknowledgedFrames.get(key)].find((candidate) => matches(candidate) && candidate.acked);
      if (!frame || !/^[0-9a-f]{64}$/.test(screenshotHash ?? '')) return fail('Presentation evidence did not name a fully assembled frame'), false;
      frame.presented = true; frame.screenshotSha256 = screenshotHash; return true;
    },
    hasAckedKeyframe(sessionKey) { return acknowledgedKeyframes.has(sessionKey) && sessions.get(sessionKey)?.closed !== true; },
    latestAckedVisibleFrame(sessionKey) {
      const latest = latestFrames.get(sessionKey), keyframe = acknowledgedKeyframes.get(sessionKey);
      if (!latest?.acked || sessions.get(sessionKey)?.closed === true || latest.sessionKey !== sessionKey
          || !keyframe || keyframe.sessionKey !== latest.sessionKey || keyframe.sessionId !== latest.sessionId
          || keyframe.generation !== latest.generation || keyframe.epoch !== latest.epoch
          || keyframe.width !== latest.width || keyframe.height !== latest.height
          || BigInt(keyframe.sequence) > BigInt(latest.sequence)) return null;
      return latest;
    },
    hasAckedDelta(sessionKey) { return [...assembled.values()].some((f) => f.sessionKey === sessionKey && !f.keyframe && f.acked && [...assembled.values()].some((base) => base.sessionKey === sessionKey && base.epoch === f.epoch && base.sequence === f.base && base.acked)); },

    sessionKeys() { return [...sessions.keys()]; },
    sessionLiveness(sessionKey) {
      const value = sessions.get(sessionKey);
      return value ? { status: value.status, failed: value.failed, closed: value.closed } : null;
    },
    sessionKeyForConnection(connectionId) { const entry = [...sessions.entries()].find(([, session]) => session.connectionId === connectionId && !session.closed); return entry?.[0] ?? null; },
    supportsCapability(name) { return bootstrapCapabilities?.has(name) === true; },
    session(sessionKey) { const value = sessions.get(sessionKey); return value ? { ...value } : null; },
    challengeCount(sessionKey, accepted) { return [...challenges.values()].filter((c) => c.sessionKey === sessionKey && c.resolved && c.accepted === accepted).length; },
    challengePending(sessionKey) { return [...challenges.values()].some((c) => c.sessionKey === sessionKey && !c.resolved); },
    challengeIssuedCount(sessionKey) { return [...challenges.values()].filter((c) => c.sessionKey === sessionKey).length; },
    hasFailedSession(sessionKey) { return sessions.get(sessionKey)?.failed === true; },
    latestFrame(sessionKey) { const frames = [...assembled.values()].filter((f) => f.sessionKey === sessionKey); return frames.at(-1) ?? null; },
    beginViewportResize(sessionKey, { width, height, dpr, baseline }) {
      const current = latestAcknowledgedFrames.get(sessionKey);
      if (!authenticated || !bootstrapCapabilities?.has('rdp_resize') || !sessions.has(sessionKey) || !current || !current.acked || baseline?.sessionKey !== sessionKey || baseline.epoch !== current.epoch || baseline.sequence !== current.sequence || baseline.width !== current.width || baseline.height !== current.height
        || !Number.isInteger(width) || width < 320 || width > 1920 || !Number.isInteger(height) || height < 240 || height > 1080 || !Number.isFinite(dpr) || dpr < 0.5 || dpr > 2 || width * height * dpr * dpr > 1920 * 1080 * 4) return false;
      if (activeResizeQualification && !activeResizeQualification.frame?.acked) return false;
      activeResizeQualification = { sessionKey, viewport: { width, height, dpr }, baseline: { epoch: current.epoch, sequence: current.sequence, width: current.width, height: current.height }, admission: null, frame: null };
      return true;
    },
    armViewportResize(sessionKey) {
      if (!activeResizeQualification || activeResizeQualification.sessionKey !== sessionKey || activeResizeQualification.armed || activeResizeQualification.frame) return false;
      activeResizeQualification.armed = true;
      activeResizeQualification.armedAtOrdinal = wireOrdinal;
      return true;
    },
    resizeAdmission(sessionKey) { const value = activeResizeQualification?.sessionKey === sessionKey ? activeResizeQualification.admission : null; return value ? { requestId: value.requestId, sessionId: value.sessionId, generation: value.generation, width: value.width, height: value.height } : null; },
    resizeFrame(sessionKey) { const value = activeResizeQualification?.sessionKey === sessionKey ? activeResizeQualification.frame : null; return value ? { ...value } : null; },
    resizeProofs() { return resizeProofs.map((value) => ({ ...value, viewport: { ...value.viewport }, baseline: { ...value.baseline } })); },
    inputSummary(sessionKey) { return { ...(inputEvidence.get(sessionKey) ?? { accepted: 0, pointer: 0, keyboard: 0 }) }; },
    latestAckedFrameAfterInputs(sessionKey, baselineSequence) { const record = inputEvidence.get(sessionKey); const frames = [...assembled.values()].filter((f) => f.sessionKey === sessionKey && f.acked && !f.keyframe && BigInt(f.sequence) > BigInt(baselineSequence) && f.inputOrdinal >= (record?.accepted ?? 0)); return frames.at(-1) ?? null; },
    assertHealthy() { if (error) throw new Error(error); },
  };
}
