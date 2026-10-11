#!/usr/bin/env node
// Opt-in WIRE2 ACK fault injection for a single live browser stream. The
// injected wrapper holds one correlated RDP ACK only; all evidence is labeled
// fault-injected and must not be used as normal GUI acceptance evidence.
import { spawn, execFileSync } from 'node:child_process';
import { createServer } from 'node:http';
import { createHash } from 'node:crypto';
import { chmod, lstat, mkdtemp, mkdir, readFile, realpath, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { decodeRdpRecord, inspectCmrf } from './browser-rdp-observer.mjs';
import { Cdp, createWebSocketTransportGate, dispatchTrustedAscii, observeWire, webSocketOrigin } from './browser-ssh-e2e.mjs';
import { click, evaluate, readGatewayPassword, waitFor } from './browser-rdp-e2e.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const HOLD_MS = 3000;
const FAIRNESS_ASCII_PACE_MS = 70;
const MAX_FAILURE_SCREENSHOT_BYTES = 8 * 1024 * 1024;
const MAX_FAILURE_SCREENSHOT_DIMENSION = 4096;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const CLOSE_RESULT_TYPES = new Set([
  'bootstrap', 'workspace', 'import_preview', 'export', 'session_opened', 'session_closed', 'session_detached',
  'session_attached', 'session_input_accepted', 'session_resized', 'rdp_resize_accepted', 'rdp_frame_resync',
  'viewport_set', 'search', 'clipboard_accepted', 'challenge_responded', 'control_transfer_requested',
  'mutation_committed', 'mutation_outcome',
]);
const WIRE_ERROR_CODES = new Set([
  'invalid_request', 'unsupported_schema', 'build_mismatch', 'auth_failed', 'unauthenticated', 'origin_denied',
  'csrf_denied', 'ticket_invalid', 'rate_limited', 'lease_revoked', 'stale_epoch', 'stale_session',
  'revision_conflict', 'duplicate_operation_mismatch', 'operation_cache_full', 'outcome_unknown', 'not_found',
  'validation_failed', 'policy_denied', 'capability_unavailable', 'persistence_failed', 'secret_store_unavailable',
  'secret_write_failed', 'secret_compensation_failed', 'import_too_large', 'import_invalid', 'preview_expired',
  'queue_full', 'resource_limit', 'challenge_expired', 'challenge_already_answered', 'session_failed',
  'service_stopping', 'transport_lost', 'revision_exhausted', 'internal_contract_error', 'internal_error',
]);

function projectCloseReply(envelope) {
  const result = envelope.result;
  const error = envelope.error;
  const resultType = result === null ? 'null' : typeof result?.type === 'string' && CLOSE_RESULT_TYPES.has(result.type) ? result.type : 'unknown';
  const errorCode = error === null ? null : typeof error?.code === 'string' && WIRE_ERROR_CODES.has(error.code) ? error.code : 'unknown';
  const replyStatus = result !== null ? 'result' : error !== null ? 'error' : 'invalid';
  return { replyStatus, resultType, errorCode };
}

export function createFailureProgressTracker() {
  let stepIndex = 0;
  let lastCondition = null;
  return {
    begin(index, action) {
      stepIndex = index + 1;
      if (action.type === 'wait-for') lastCondition = action.condition;
    },
    snapshot(rdpDataRecords) {
      return { stepIndex, lastCondition, rdpDataRecords };
    },
  };
}

export async function captureFailureScreenshot(cdp, outDir) {
  if (!cdp) throw new Error('browser unavailable');
  const directory = await realpath(outDir);
  const original = await lstat(outDir);
  const details = await lstat(directory);
  if (!original.isDirectory() || original.isSymbolicLink() || !details.isDirectory() || (details.mode & 0o077) !== 0) {
    throw new Error('failure evidence directory is not private');
  }
  const response = await cdp.send('Page.captureScreenshot', { format: 'png', fromSurface: true, captureBeyondViewport: false });
  const encoded = response?.data;
  if (typeof encoded !== 'string' || encoded.length === 0 || encoded.length > Math.ceil(MAX_FAILURE_SCREENSHOT_BYTES * 4 / 3)
      || !/^[A-Za-z0-9+/]+={0,2}$/.test(encoded)) throw new Error('failure screenshot exceeds its encoded bound');
  const bytes = Buffer.from(encoded, 'base64');
  try {
    if (bytes.length > MAX_FAILURE_SCREENSHOT_BYTES || bytes.length < 24
        || !bytes.subarray(0, 8).equals(Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]))
        || bytes.toString('ascii', 12, 16) !== 'IHDR') throw new Error('failure screenshot is not a bounded PNG');
    const width = bytes.readUInt32BE(16), height = bytes.readUInt32BE(20);
    if (width < 1 || height < 1 || width > MAX_FAILURE_SCREENSHOT_DIMENSION || height > MAX_FAILURE_SCREENSHOT_DIMENSION
        || width * height > MAX_FAILURE_SCREENSHOT_DIMENSION ** 2) throw new Error('failure screenshot dimensions exceed their bound');
    const file = path.join(directory, 'failure.png');
    await writeFile(file, bytes, { mode: 0o600, flag: 'wx' });
    return { file: 'failure.png', bytes: bytes.length, sha256: createHash('sha256').update(bytes).digest('hex') };
  } finally {
    bytes.fill(0);
  }
}

export function createRdpFairnessObserver({ rdpConnectionId, sshConnectionId }) {
  const expected = new Map([['rdp', String(rdpConnectionId)], ['ssh', String(sshConnectionId)]]);
  const opens = new Map(), sessions = new Map(), inputs = new Map(), closeRequests = new Map(), closeResults = [];
  const earlyRdpCertificateSessionKeys = new Set();
  const notifications = new Map(), transfers = new Map(), validFrames = new Map();
  const sockets = new Map();
  const counts = { opened: { rdp: 0, ssh: 0 }, connected: { rdp: 0, ssh: 0 }, rdpNotifications: 0, rdpRecords: 0, rdpAcks: 0, rdpInputSent: 0, rdpInputAccepted: 0, sessionsClosed: { rdp: 0, ssh: 0 } };
  let error = null, gatewayEpoch = null, leaseGeneration = null, controlled = false, nextFaultCandidate = null, reservedFaultTransferId = null;
  let designatedInputActive = false, designatedInputStarted = false, designatedKeyboardAccepted = 0, designatedFrameGateOpen = false;
  let apiSocketCount = 0;
  const sequences = { in: null, out: null };
  const fail = (message) => { error ??= message; return null; };
  const sessionFor = (id, generation) => sessions.get(`${id}/${String(generation)}`) ?? null;
  const exactKeys = (value, keys) => value && typeof value === 'object' && !Array.isArray(value) && Object.keys(value).sort().join(',') === [...keys].sort().join(',');
  const u16 = (value) => Number.isInteger(value) && value >= 0 && value <= 0xffff;
  const validRdpEvent = (event) => {
    if (!event || typeof event !== 'object' || Array.isArray(event)) return false;
    switch (event.type) {
      case 'key_down': case 'key_up': return exactKeys(event, ['type', 'scancode', 'extended']) && Number.isInteger(event.scancode) && event.scancode >= 0 && event.scancode <= 0xff && typeof event.extended === 'boolean';
      case 'mouse_move': return exactKeys(event, ['type', 'x', 'y']) && u16(event.x) && u16(event.y);
      case 'mouse_down': case 'mouse_up': return exactKeys(event, ['type', 'button', 'x', 'y']) && ['left', 'middle', 'right', 'x1', 'x2'].includes(event.button) && u16(event.x) && u16(event.y);
      case 'scroll': return exactKeys(event, ['type', 'delta', 'vertical', 'x', 'y']) && Number.isInteger(event.delta) && event.delta >= -0x8000 && event.delta <= 0x7fff && typeof event.vertical === 'boolean' && u16(event.x) && u16(event.y);
      default: return false;
    }
  };
  const parseEnvelope = (value, direction) => {
    const items = Array.isArray(value) ? value : [value];
    for (const envelope of items) {
      if (!envelope || typeof envelope !== 'object') continue;
      if (direction === 'in' && envelope.bootstrap) {
        const b = envelope.bootstrap;
        const limits = b.limits, prefs = b.preferences;
        const bootstrapKeys = ['build_id', 'schema', 'gateway_epoch', 'lease_generation', 'workspace_revision', 'capabilities', 'workspace_transfer_id', 'preferences', 'sessions', 'limits', 'control_state'];
        if (typeof b.build_id !== 'string' || !b.build_id || !Number.isInteger(b.schema) || !UUID_RE.test(b.gateway_epoch ?? '')
            || !/^\d{1,20}$/.test(String(b.lease_generation)) || !/^\d{1,20}$/.test(String(b.workspace_revision))
            || !UUID_RE.test(b.workspace_transfer_id ?? '') || !Array.isArray(b.capabilities) || !Array.isArray(b.sessions)
            || Object.keys(envelope).sort().join(',') !== 'bootstrap' || Object.keys(b).sort().join(',') !== bootstrapKeys.sort().join(',')
            || b.sessions.length !== 0 || !prefs || !limits || !['controlled_by_this_browser', 'read_only_other_browser', 'available'].includes(b.control_state)) return fail('authenticated bootstrap DTO invalid');
        const limitKeys = ['max_sessions', 'max_rdp_sessions', 'max_rdp_width', 'max_rdp_height', 'max_rdp_aggregate_pixels', 'max_terminal_cols', 'max_terminal_rows', 'max_terminal_history_bytes', 'max_import_bytes', 'max_clipboard_bytes', 'max_secret_bytes'];
        const preferenceKeys = ['theme', 'accent_color', 'density', 'terminal_theme', 'bundled_font', 'font_size', 'scrollback_limit', 'always_show_scrollbar', 'plain_copy_paste_shortcuts', 'copy_on_select', 'confirm_close_active_tab'];
        if (Object.keys(limits).sort().join(',') !== limitKeys.sort().join(',') || Object.keys(prefs).sort().join(',') !== preferenceKeys.sort().join(',')
            || limitKeys.some((key) => limits[key] === undefined) || preferenceKeys.some((key) => prefs[key] === undefined)) return fail('authenticated bootstrap DTO omitted required fields');
        gatewayEpoch = b.gateway_epoch.toLowerCase(); leaseGeneration = String(b.lease_generation); controlled = b.control_state === 'controlled_by_this_browser';
      }
      if (direction === 'in' && typeof envelope.request_id === 'string') {
        const replyKeys = ['request_id', 'gateway_epoch', 'lease_generation', 'result', 'error'];
        if (Object.keys(envelope).sort().join(',') !== replyKeys.sort().join(',') || !UUID_RE.test(envelope.request_id)
            || envelope.gateway_epoch?.toLowerCase() !== gatewayEpoch || String(envelope.lease_generation) !== leaseGeneration
            || (envelope.result === null) === (envelope.error === null)) return fail('reply envelope did not match the strict authenticated WIRE2 contract');
      }
      if (direction === 'in' && envelope.notification) {
        const notificationKeys = ['gateway_epoch', 'lease_generation', 'notification'];
        if (Object.keys(envelope).sort().join(',') !== notificationKeys.sort().join(',')
            || envelope.gateway_epoch?.toLowerCase() !== gatewayEpoch || String(envelope.lease_generation) !== leaseGeneration) return fail('notification envelope did not match the strict authenticated WIRE2 contract');
      }
      if (direction === 'out' && ['open_session', 'session_input', 'close_session'].includes(envelope.command?.type)) {
        const commandKeys = ['request_id', 'gateway_epoch', 'lease_generation', 'session_id', 'session_generation', 'expected_revision', 'idempotency_id', 'command'];
        if (Object.keys(envelope).sort().join(',') !== commandKeys.sort().join(',') || !UUID_RE.test(envelope.request_id ?? '')) return fail('command envelope did not match the strict authenticated WIRE2 contract');
      }
      if (direction === 'out' && envelope.command?.type === 'open_session') {
        if (envelope.gateway_epoch?.toLowerCase() !== gatewayEpoch || String(envelope.lease_generation) !== leaseGeneration
            || envelope.session_id !== null || envelope.session_generation !== null || envelope.expected_revision !== null || envelope.idempotency_id !== null) return fail('open-session command envelope did not match the authenticated WIRE2 contract');
        const kind = ['rdp', 'ssh'].find((name) => envelope.command.target?.type === 'saved' && String(envelope.command.target.connection_id) === expected.get(name));
        if (!kind || !UUID_RE.test(envelope.request_id ?? '') || opens.size >= 2 || sessions.size + opens.size >= 2 || opens.has(envelope.request_id) || [...opens.values()].some((item) => item.kind === kind) || [...sessions.values()].some((item) => item.kind === kind)) return fail('GUI session open did not use one distinct configured saved profile');
        opens.set(envelope.request_id, { kind, connectionId: expected.get(kind) });
      }
      if (direction === 'in' && typeof envelope.request_id === 'string' && opens.has(envelope.request_id)) {
        const open = opens.get(envelope.request_id); opens.delete(envelope.request_id);
        const result = envelope.result?.type === 'session_opened' ? envelope.result.value : null;
        if (!result || result.kind !== open.kind || !UUID_RE.test(result.id ?? '') || !/^\d{1,20}$/.test(String(result.generation))) return fail('GUI session result did not match its exact configured profile kind');
        const key = `${result.id}/${String(result.generation)}`;
        if (sessions.size >= 2 || sessions.has(key) || [...sessions.values()].some((item) => item.kind === open.kind)) return fail('more than one RDP or SSH session opened');
        sessions.set(key, { sessionId: result.id, generation: String(result.generation), kind: open.kind, connectionId: open.connectionId, connected: result.status?.type === 'connected', closed: false, rdpCertificatePending: open.kind === 'rdp' && open.connectionId === expected.get('rdp') && earlyRdpCertificateSessionKeys.has(key) });
        if (open.kind === 'rdp') earlyRdpCertificateSessionKeys.clear();
        counts.opened[open.kind]++;
      }
      const n = envelope.notification;
      if (direction === 'in' && n?.type === 'challenge_issued' && n.challenge?.kind?.type === 'rdp_certificate') {
        const challenge = n.challenge;
        const sessionId = challenge.session_id;
        const generation = String(challenge.session_generation);
        if (UUID_RE.test(sessionId ?? '') && /^\d{1,20}$/.test(generation) && BigInt(generation) > 0n
            && UUID_RE.test(challenge.challenge_id ?? '') && Number.isInteger(challenge.remaining_ms) && challenge.remaining_ms >= 1 && challenge.remaining_ms <= 120000) {
          const key = `${sessionId}/${generation}`;
          const session = sessions.get(key);
          if (session?.kind === 'rdp' && session.connectionId === expected.get('rdp') && !session.closed) {
            session.rdpCertificatePending = true;
          } else if ([...opens.values()].some((open) => open.kind === 'rdp' && open.connectionId === expected.get('rdp'))
              && earlyRdpCertificateSessionKeys.size < 8) {
            // A ChallengeIssued can precede SessionOpened. Keep only the session tuple,
            // bounded to the single configured RDP open; never retain challenge content.
            earlyRdpCertificateSessionKeys.add(key);
          }
        }
      }
      if (direction === 'in' && n?.type === 'session_changed') {
        const session = sessionFor(n.session_id, n.session_generation);
        if (session) {
          if (session.closed || !['connecting', 'connected', 'disconnected', 'failed'].includes(n.status?.type)) return fail('session state notification invalid');
          session.connected = n.status.type === 'connected';
          if (session.connected) counts.connected[session.kind]++;
        }
      }
      if (direction === 'in' && n?.type === 'control_changed') {
        controlled = n.control === 'controlled_by_this_browser';
      }
      if (direction === 'in' && n?.type === 'rdp_frame') {
        const session = sessionFor(n.session_id, n.session_generation);
        if (!session || session.kind !== 'rdp' || !session.connected || !UUID_RE.test(n.transfer_id ?? '') || !/^\d{1,20}$/.test(String(n.frame_epoch)) || !/^\d{1,20}$/.test(String(n.frame_sequence)) || (n.base_sequence !== null && !/^\d{1,20}$/.test(String(n.base_sequence)))) return fail('RDP frame notification did not bind a connected configured session');
        if (notifications.size >= 8 || notifications.has(n.transfer_id)) return fail('RDP frame notification bound or transfer identity invalid');
        const info = { transferId: n.transfer_id.toLowerCase(), sessionId: n.session_id, generation: String(n.session_generation), frameEpoch: String(n.frame_epoch), frameSequence: String(n.frame_sequence), baseSequence: n.base_sequence === null ? null : String(n.base_sequence), faultEligible: designatedFrameGateOpen && nextFaultCandidate === null && reservedFaultTransferId === null };
        notifications.set(info.transferId, info); counts.rdpNotifications++;
        if (info.faultEligible) reservedFaultTransferId = info.transferId;
      }
      if (direction === 'out' && envelope.command?.type === 'session_input' && envelope.command.input?.type === 'rdp') {
        const session = sessionFor(envelope.session_id, envelope.session_generation);
        const key = `${session?.sessionId}/${session?.generation}`;
        if (!session || session.kind !== 'rdp' || !session.connected) return fail('trusted RDP input did not bind to a connected configured RDP session');
        if (!UUID_RE.test(envelope.request_id ?? '')) return fail('trusted RDP input request id was invalid');
        if (envelope.gateway_epoch?.toLowerCase() !== gatewayEpoch) return fail('trusted RDP input gateway epoch did not match the authenticated bootstrap');
        if (String(envelope.lease_generation) !== leaseGeneration) return fail('trusted RDP input lease generation did not match the authenticated bootstrap');
        if (envelope.expected_revision !== null) return fail('trusted RDP input expected revision must be null');
        if (envelope.idempotency_id !== null) return fail('trusted RDP input idempotency id must be null');
        if (inputs.has(envelope.request_id)) return fail('trusted RDP input request id is already pending');
        if (inputs.size >= 8) return fail('RDP input correlation pending limit reached');
        if (!Array.isArray(envelope.command.input.events) || envelope.command.input.events.length < 1 || envelope.command.input.events.length > 16) return fail('trusted RDP input event count is outside its supported bound');
        if (!envelope.command.input.events.every(validRdpEvent)) return fail('trusted RDP input contained an unsupported or malformed event');
        const keyboard = envelope.command.input.events.some((event) => event?.type === 'key_down' || event?.type === 'key_up');
        inputs.set(envelope.request_id, { sessionId: session.sessionId, generation: session.generation, key, keyboard, designated: keyboard && designatedInputActive });
        if (keyboard) counts.rdpInputSent++;
      }
      if (direction === 'in' && typeof envelope.request_id === 'string' && inputs.has(envelope.request_id)) {
        const input = inputs.get(envelope.request_id); inputs.delete(envelope.request_id);
        if (envelope.result?.type !== 'session_input_accepted' || !/^\d{1,20}$/.test(String(envelope.result.sequence))) return fail('trusted RDP input request did not receive its exact acceptance result');
        if (input.keyboard) counts.rdpInputAccepted++;
        if (input.designated) {
          designatedKeyboardAccepted++;
          designatedFrameGateOpen = true;
          designatedInputActive = false;
        }
      }
      if (direction === 'out' && envelope.command?.type === 'close_session') {
        const session = sessionFor(envelope.session_id, envelope.session_generation);
        if (!session || session.closed || !UUID_RE.test(envelope.request_id ?? '') || closeRequests.has(envelope.request_id)
            || envelope.gateway_epoch?.toLowerCase() !== gatewayEpoch || String(envelope.lease_generation) !== leaseGeneration || envelope.expected_revision !== null || envelope.idempotency_id !== null) return fail('GUI close request did not match one exact open session tuple and authenticated command envelope');
        closeRequests.set(envelope.request_id, { sessionId: session.sessionId, generation: session.generation, key: `${session.sessionId}/${session.generation}` });
      }
      if (direction === 'in' && typeof envelope.request_id === 'string' && closeRequests.has(envelope.request_id)) {
        const expectedSession = closeRequests.get(envelope.request_id); closeRequests.delete(envelope.request_id);
        closeResults.push(projectCloseReply(envelope));
        if (closeResults.length > 4) closeResults.shift();
        const session = sessions.get(expectedSession.key);
        if (session && envelope.result?.type === 'session_closed') { session.closed = true; session.connected = false; counts.sessionsClosed[session.kind]++; }
        else return fail('GUI close result did not match exact RDP or SSH session');
      }
    }
  };
  return {
    counts,
    get error() { return error; },
    get pendingInputCount() { return inputs.size; },
    get designatedKeyboardAccepted() { return designatedKeyboardAccepted; },
    get controlled() { return controlled; },
    get rdpSession() { return [...sessions.values()].find((session) => session.kind === 'rdp') ?? null; },
    get sshSession() { return [...sessions.values()].find((session) => session.kind === 'ssh') ?? null; },
    hasPendingRdpCertificateChallenge() {
      return [...sessions.values()].some((session) => session.kind === 'rdp'
        && session.connectionId === expected.get('rdp') && !session.closed && session.rdpCertificatePending);
    },
    get faultCandidate() { return nextFaultCandidate ? { ...nextFaultCandidate } : null; },
    beginDesignatedInput() {
      if (error || designatedInputStarted || designatedInputActive || designatedFrameGateOpen) return false;
      designatedInputStarted = true;
      designatedInputActive = true;
      designatedFrameGateOpen = false;
      reservedFaultTransferId = null;
      nextFaultCandidate = null;
      for (const meta of notifications.values()) meta.faultEligible = false;
      for (const frame of validFrames.values()) frame.faultEligible = false;
      return true;
    },
    socketCreated(requestId, socketUrl, expectedOrigin) {
      if (error) return;
      if (typeof requestId !== 'string' || requestId.length < 1 || requestId.length > 256 || sockets.has(requestId)) return fail('API WebSocket creation identity invalid or duplicated');
      let actual, expected;
      try { actual = new URL(socketUrl); expected = new URL(expectedOrigin); } catch { return fail('API WebSocket URL invalid'); }
      if (!['ws:', 'wss:'].includes(actual.protocol) || actual.username || actual.password || actual.search || actual.hash
          || actual.origin !== expected.origin || actual.pathname !== '/api/v1/ws') return;
      if (++apiSocketCount !== 1) return fail('multiple API WebSockets created during fairness run');
      sockets.set(requestId, { url: actual.origin + actual.pathname, status: null, closed: false });
    },
    socketHandshake(requestId, status) {
      if (error) return;
      const socket = sockets.get(requestId);
      if (!socket) return;
      if (socket.status !== null || socket.closed || status !== 101) return fail('API WebSocket handshake was not a single 101 response');
      socket.status = status;
    },
    socketClosed(requestId) {
      if (error) return;
      const socket = sockets.get(requestId);
      if (!socket) return;
      if (socket.closed || socket.status !== 101) return fail('API WebSocket closed before a valid 101 handshake or closed twice');
      socket.closed = true;
    },
    hasAckedFrame(transferId) { return validFrames.get(transferId)?.acked === true; },
    pushText(direction, text) {
      if (error) return;
      if (typeof text !== 'string' || text.length > 4 * 1024 * 1024) return fail('WIRE2 text envelope exceeded its bound');
      let parsed; try { parsed = JSON.parse(text); } catch { return fail('WIRE2 text envelope malformed'); }
      parseEnvelope(parsed, direction);
    },
    pushBinary(direction, bytes) {
      if (error) return;
      if (!Buffer.isBuffer(bytes) || bytes.length > 256 * 1024 + 60 || !['in', 'out'].includes(direction)) return fail('WIRE2 RDP record size or direction invalid');
      const record = decodeRdpRecord(bytes);
      if (!record) return fail('WIRE2 record malformed');
      if (sequences[direction] !== null && record.recordSequence !== sequences[direction] + 1) return fail(`WIRE2 ${direction} record sequence invalid`);
      sequences[direction] = record.recordSequence;
      if (record.gatewayEpoch.toLowerCase() !== gatewayEpoch) return fail('WIRE2 record gateway epoch changed');
      if (record.kind !== 9) return;
      const id = record.transferId.toLowerCase();
      if (direction === 'in' && (record.flag === 0 || record.flag === 1)) {
        counts.rdpRecords++;
        const meta = notifications.get(id);
        if (!meta) return fail('RDP frame DATA lacks its exact session notification');
        let transfer = transfers.get(id);
        if (!transfer) {
          if (transfers.size >= 4 || record.totalBytes > 16 * 1024 * 1024) return fail('RDP frame reassembly bound exceeded');
          transfer = { total: record.totalBytes, count: record.chunkCount, chunks: new Array(record.chunkCount), received: 0, bytes: 0, meta };
          transfers.set(id, transfer);
        }
        if (transfer.total !== record.totalBytes || transfer.count !== record.chunkCount || transfer.chunks[record.chunkIndex]) return fail('RDP frame chunk identity invalid');
        transfer.chunks[record.chunkIndex] = Buffer.from(record.payload); transfer.received++; transfer.bytes += record.payload.length;
        if (transfer.bytes > transfer.total || transfer.bytes > 16 * 1024 * 1024) return fail('RDP frame byte bound exceeded');
        if (transfer.received === transfer.count) {
          if (transfer.bytes !== transfer.total) return fail('RDP frame byte total mismatch');
          const data = Buffer.concat(transfer.chunks, transfer.bytes), parsed = inspectCmrf(data);
          for (const chunk of transfer.chunks) chunk.fill(0);
          data.fill(0); transfers.delete(id); notifications.delete(id);
          if (!parsed || parsed.streamEpoch !== meta.frameEpoch || parsed.frameSequence !== meta.frameSequence || parsed.baseSequence !== meta.baseSequence) return fail('RDP frame payload did not match its validated notification');
          if (validFrames.size >= 16) return fail('validated RDP frame bound exceeded');
          validFrames.set(id, { ...meta, valid: true, acked: false });
          if (meta.faultEligible && reservedFaultTransferId === id && nextFaultCandidate === null) nextFaultCandidate = { ...meta, validated: true };
        }
      } else if (direction === 'out' && record.flag === 4) {
        if (!validFrames.has(id)) return fail('RDP ACK preceded a complete validated frame');
        if (validFrames.get(id).acked) return fail('duplicate RDP ACK');
        if (validFrames.get(id).faultEligible) {
          validFrames.get(id).acked = true; counts.rdpAcks++;
        } else validFrames.delete(id);
      }
    },
    assertHealthy() { if (error) throw new Error(error); },
    evidence() {
      return { counts, pendingInputCount: inputs.size, designatedKeyboardAccepted, designatedFrameGateOpen, controlled, gatewayEpoch, sockets: [...sockets.entries()].map(([requestId, socket]) => ({ requestId, ...socket })), sessions: [...sessions.values()].map(({ sessionId, generation, kind, connectionId, connected, closed }) => ({ sessionId, generation, kind, connectionId, connected, closed })), closeResults: closeResults.map((row) => ({ ...row })), faultCandidate: nextFaultCandidate ? { ...nextFaultCandidate } : null, validatedFrameCount: validFrames.size, error };
    },
  };
}

export function parseArgs(argv) {
  const allowed = new Set(['--scenario', '--base-url', '--tls-cert', '--out-dir', '--actions-file', '--rdp-connection-id', '--ssh-connection-id', '--ssh-profile-name', '--marker', '--browser']);
  const values = new Map();
  for (let i = 0; i < argv.length; i++) {
    const name = argv[i];
    if (name === '--help') return { help: true };
    if (!allowed.has(name) || !argv[i + 1] || argv[i + 1].startsWith('--')) throw new Error(`Invalid argument ${name}`);
    if (values.has(name)) throw new Error(`Duplicate argument ${name}`);
    values.set(name, argv[++i]);
  }
  for (const name of ['--scenario', '--base-url', '--out-dir', '--actions-file', '--rdp-connection-id', '--ssh-connection-id', '--ssh-profile-name', '--marker']) if (!values.has(name)) throw new Error(`Missing ${name}`);
  const scenario = values.get('--scenario');
  if (!['normal', 'ack-hold'].includes(scenario)) throw new Error('--scenario must be normal or ack-hold');
  const base = new URL(values.get('--base-url'));
  if (!['http:', 'https:'].includes(base.protocol) || base.username || base.password || base.search || base.hash || !['127.0.0.1', 'localhost', '[::1]'].includes(base.hostname)) throw new Error('--base-url must be a loopback HTTP(S) URL without credentials/query/fragment');
  if ((base.protocol === 'https:') !== values.has('--tls-cert')) throw new Error('HTTPS needs --tls-cert; HTTP must not use --tls-cert');
  const marker = values.get('--marker');
  try { splitMarkerCommand(marker); }
  catch { throw new Error('--marker must be 8..16 uppercase ASCII letters/digits/_/-, start with a letter, and fit the bounded trusted-input budget'); }
  for (const name of ['--rdp-connection-id', '--ssh-connection-id']) {
    const id = values.get(name);
    if (!/^[1-9]\d{0,18}$/.test(id) || BigInt(id) > 9223372036854775807n) throw new Error(`${name} must be a positive signed-64-bit decimal ID`);
  }
  if (values.get('--rdp-connection-id') === values.get('--ssh-connection-id')) throw new Error('RDP and SSH must use distinct saved profiles');
  if (!/^[A-Za-z0-9 _.-]{1,64}$/.test(values.get('--ssh-profile-name'))) throw new Error('--ssh-profile-name must be a safe 1..64 character saved-profile name');
  base.pathname = '/';
  return { scenario, base, outDir: path.resolve(values.get('--out-dir')), actionsFile: path.resolve(values.get('--actions-file')), rdpConnectionId: values.get('--rdp-connection-id'), sshConnectionId: values.get('--ssh-connection-id'), sshProfileName: values.get('--ssh-profile-name'), marker, browser: values.get('--browser') ?? process.env.P13_CHROMIUM ?? 'chromium-browser', tlsCert: values.has('--tls-cert') ? path.resolve(values.get('--tls-cert')) : null };
}

export function actionsFrom(text, scenario) {
  if (!['normal', 'ack-hold'].includes(scenario)) throw new Error('scenario must be normal or ack-hold');
  const actions = JSON.parse(text);
  if (!Array.isArray(actions) || actions.length < 1 || actions.length > 32) throw new Error('actions file must have 1..32 steps');
  const requiredConditions = scenario === 'normal'
    ? ['gateway-ready', 'rdp-connected', 'ssh-connected', 'rdp-frame-acked', 'ssh-marker-acked', 'rdp-session-closed', 'ssh-session-closed']
    : ['gateway-ready', 'rdp-connected', 'ssh-connected', 'fault-ack-held', 'ssh-marker-acked', 'fault-ack-released', 'rdp-frame-acked', 'rdp-session-closed', 'ssh-session-closed'];
  const conditions = new Set(['gateway-ready', 'rdp-certificate-pending', 'rdp-connected', 'ssh-connected', 'ssh-marker-acked', 'rdp-frame-acked', 'rdp-session-closed', 'ssh-session-closed', ...(scenario === 'ack-hold' ? ['fault-ack-held', 'fault-ack-released'] : [])]);
  let gatewayReady = false, rdpConnected = false, rdpInput = false, sshConnected = false;
  let rdpCertificateWaited = false, waitingForRdpCertificateClick = false, rdpCertificateSettleWaited = false, rdpCertificateClickSeen = false;
  let sawHeld = false, sawSshAck = false, sawReleased = false, sshCommand = false, rdpAcked = false, rdpClosed = false;
  for (const action of actions) {
    if (!action || typeof action !== 'object') throw new Error('invalid action');
    const keys = Object.keys(action);
    if (waitingForRdpCertificateClick) {
      if (!rdpCertificateSettleWaited) {
        if (action.type !== 'wait' || keys.length !== 2 || !keys.every((key) => ['type', 'ms'].includes(key))
            || !Number.isInteger(action.ms) || action.ms < 400 || action.ms > 1000) throw new Error('RDP certificate acceptance must follow a 400..1000 ms UI settle wait');
        rdpCertificateSettleWaited = true;
        continue;
      }
      if (action.type !== 'click') throw new Error('RDP certificate acceptance must use a trusted click after the UI settle wait');
      waitingForRdpCertificateClick = false;
      rdpCertificateClickSeen = true;
    }
    if (action.type === 'click' && keys.every((key) => ['type', 'x', 'y', 'clickCount'].includes(key)) && Number.isFinite(action.x) && action.x >= 0 && action.x <= 10000 && Number.isFinite(action.y) && action.y >= 0 && action.y <= 10000 && [1, 2].includes(action.clickCount ?? 1)) continue;
    if (action.type === 'key' && keys.every((key) => ['type', 'key'].includes(key)) && ['ENTER', 'TAB', 'ESCAPE', 'DOWNARROW'].includes(action.key)) continue;
    if (action.type === 'rdp-key' && keys.every((key) => ['type', 'key'].includes(key)) && typeof action.key === 'string' && /^[A-Za-z0-9]$/.test(action.key)) { if (!rdpConnected || !sshConnected || rdpInput) throw new Error('RDP trusted input must occur once after both GUI sessions open'); rdpInput = true; continue; }
    if (action.type === 'wait' && keys.length === 2 && keys.every((key) => ['type', 'ms'].includes(key)) && Number.isInteger(action.ms) && action.ms >= 50 && action.ms <= 10000) continue;
    if (action.type === 'ssh-marker-command' && keys.length === 1) { if ((scenario === 'ack-hold' && !sawHeld) || (scenario === 'normal' && !rdpAcked) || !sshConnected || sshCommand) throw new Error('SSH marker command must follow the required RDP frame ACK barrier and both GUI sessions'); sshCommand = true; continue; }
    if (action.type === 'wait-for' && keys.every((key) => ['type', 'condition', 'timeoutMs'].includes(key)) && conditions.has(action.condition) && Number.isInteger(action.timeoutMs) && action.timeoutMs >= 1000 && action.timeoutMs <= 60000) {
      if (action.condition === 'gateway-ready') gatewayReady = true;
      if (action.condition === 'rdp-certificate-pending') { if (!gatewayReady || rdpConnected || rdpCertificateWaited) throw new Error('RDP certificate wait must follow gateway readiness and precede the RDP connected wait'); rdpCertificateWaited = true; waitingForRdpCertificateClick = true; }
      if (action.condition === 'rdp-connected') { if (!gatewayReady || (rdpCertificateWaited && (!rdpCertificateClickSeen || waitingForRdpCertificateClick))) throw new Error('RDP GUI open must follow the trusted certificate decision'); rdpConnected = true; }
      if (action.condition === 'ssh-connected') { if (!rdpConnected) throw new Error('SSH GUI open must follow RDP GUI open'); sshConnected = true; }
      if (action.condition === 'fault-ack-held') { if (!rdpInput || !sshConnected) throw new Error('RDP ACK hold must follow both GUI sessions and RDP input'); sawHeld = true; }
      if (action.condition === 'ssh-marker-acked') { if ((scenario === 'ack-hold' && !sawHeld) || (scenario === 'normal' && !rdpAcked) || !sshCommand) throw new Error(scenario === 'normal' ? 'SSH marker ACK must follow trusted marker input and the RDP frame ACK' : 'SSH marker ACK must follow trusted marker input during the RDP ACK hold'); sawSshAck = true; }
      if (action.condition === 'fault-ack-released') { if (!sawHeld || !sawSshAck) throw new Error('RDP ACK release must follow SSH marker ACK while the hold is active'); sawReleased = true; }
      if (action.condition === 'rdp-frame-acked') { if (scenario === 'ack-hold' && !sawReleased) throw new Error('RDP frame ACK must follow the injected ACK release'); if (scenario === 'normal' && !rdpInput) throw new Error('RDP frame ACK must follow trusted RDP input'); rdpAcked = true; }
      if (action.condition === 'rdp-session-closed') { if (!rdpAcked) throw new Error('RDP session close must follow RDP ACK validation'); rdpClosed = true; }
      if (action.condition === 'ssh-session-closed' && !rdpClosed) throw new Error('SSH close wait must follow RDP close wait');
      continue;
    }
    throw new Error('invalid action; only trusted clicks/input, bounded waits, marker command, and named waits are allowed');
  }
  for (const condition of requiredConditions) {
  if (!actions.some((action) => action.type === 'wait-for' && action.condition === condition)) throw new Error(`actions file must wait for ${condition}`);
  }
  if (scenario === 'ack-hold' && !sawReleased) throw new Error('actions file must order the injected ACK hold, SSH marker ACK, and ACK release');
  if (!rdpInput) throw new Error('actions file must send trusted RDP keyboard input after both GUI sessions open');
  if (!sshCommand) throw new Error('actions file must send the SSH marker command during the RDP ACK hold');
  return actions;
}

export function splitMarkerCommand(marker) {
  if (typeof marker !== 'string' || !/^[A-Z][A-Z0-9_-]{7,15}$/.test(marker)) throw new Error('marker is outside the fixed trusted ASCII contract');
  const split = Math.floor(marker.length / 2);
  const first = marker.slice(0, split), second = marker.slice(split);
  const command = `printf '%s\\n' ${first}''${second}`;
  if (command.length * FAIRNESS_ASCII_PACE_MS > HOLD_MS - 750) throw new Error('split marker command exceeds the bounded ACK hold input budget');
  if (command.includes(marker)) throw new Error('split marker appeared literally in command input');
  return { command, output: marker };
}

// Keep this implementation intentionally parallel to the page-side parser:
// the fault gate considers only the fixed WIRE2 header of an empty kind-9 ACK.
export function exactRdpAck(bytes, transferId) {
  if (!Buffer.isBuffer(bytes) || bytes.length !== 60 || bytes.toString('ascii', 0, 4) !== 'CMW2' || bytes[4] !== 9 || bytes[5] !== 4 || bytes.readUInt16LE(6) !== 60 || bytes.readUInt32LE(8) !== 0) return false;
  const expected = Buffer.from(transferId.replaceAll('-', ''), 'hex');
  return expected.length === 16 && bytes.subarray(32, 48).equals(expected);
}

export function projectFaultSnapshot(state, targetTransfer) {
  if (!state || typeof state !== 'object') return {};
  const snapshot = {};
  for (const key of ['holdCount', 'releaseCount', 'forwardedBinaryDuringHold', 'sshAcksDuringHold']) {
    if (Number.isSafeInteger(state[key]) && state[key] >= 0) snapshot[key] = state[key];
  }
  for (const key of ['originalAckSequence', 'releaseWireSequence']) {
    if (state[key] === null || (Number.isSafeInteger(state[key]) && state[key] >= 0 && state[key] <= 0xffffffff)) snapshot[key] = state[key];
  }
  for (const [source, target] of [['startedAt', 'heldAt'], ['releasedAt', 'releasedAt']]) {
    if (Number.isFinite(state[source]) && state[source] > 0) snapshot[target] = new Date(state[source]).toISOString();
  }
  if (targetTransfer && UUID_RE.test(targetTransfer.transferId ?? '') && UUID_RE.test(targetTransfer.sessionId ?? '')
      && /^\d{1,20}$/.test(String(targetTransfer.generation)) && /^\d{1,20}$/.test(String(targetTransfer.frameEpoch))
      && /^\d{1,20}$/.test(String(targetTransfer.frameSequence))
      && (targetTransfer.baseSequence === null || /^\d{1,20}$/.test(String(targetTransfer.baseSequence)))) {
    Object.assign(snapshot, { transferId: targetTransfer.transferId, sessionId: targetTransfer.sessionId, generation: targetTransfer.generation, frameEpoch: targetTransfer.frameEpoch, frameSequence: targetTransfer.frameSequence, baseSequence: targetTransfer.baseSequence });
  }
  return snapshot;
}

export function ackFaultBootstrapSource(delayMs = HOLD_MS) {
  if (!Number.isInteger(delayMs) || delayMs < 1 || delayMs > 3000) throw new Error('ACK hold must be 1..3000 ms');
  return `(()=>{
    const HOLD=${delayMs};
    const NativeWebSocket=globalThis.WebSocket;
    const nativeSend=NativeWebSocket.prototype.send;
    const nativeAdd=NativeWebSocket.prototype.addEventListener;
    const apiSocket=(socket)=>socket.url===((location.protocol==='https:'?'wss:':'ws:')+'//'+location.host+'/api/v1/ws');
    const state={armed:false,held:false,released:false,holdCount:0,releaseCount:0,forwardedBinaryDuringHold:0,sshAcksDuringHold:0,startedAt:null,releasedAt:null,originalAckSequence:null,releaseWireSequence:null,transferId:null,sessionId:null,generation:null,error:null,socket:null,gatewayEpoch:null,leaseGeneration:null,inputGateActive:false,inputAccepted:false,pendingInputs:new Map(),candidate:null};
    let heldSocket=null,heldData=null,nextOriginalSequence=null,nextWireSequence=null,timer=null;
    const view=(data)=>data instanceof ArrayBuffer?new Uint8Array(data):ArrayBuffer.isView(data)?new Uint8Array(data.buffer,data.byteOffset,data.byteLength):null;
    const copy=(bytes)=>new Uint8Array(bytes);
    const fail=(socket,message)=>{state.error=message;state.armed=false;state.held=false;state.inputGateActive=false;if(timer!==null){clearTimeout(timer);timer=null}try{(socket||state.socket)?.close(1002,'ACK fault scheduler invalid')}catch{};heldSocket=null;heldData=null;return undefined};
    const uuid=(value)=>typeof value==='string'&&/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(value);
    const positive=(value)=>typeof value==='string'&&/^[1-9][0-9]{0,19}$/.test(value);
    const envelopes=(data)=>{if(typeof data!=='string')return [];let value;try{value=JSON.parse(data)}catch{return []}return Array.isArray(value)?value:[value]};
    const onMessage=(event)=>{
      if(state.error||typeof event.data!=='string')return;
      for(const envelope of envelopes(event.data)){
        if(envelope?.bootstrap){const b=envelope.bootstrap;if(uuid(b.gateway_epoch)&&positive(b.lease_generation)){state.gatewayEpoch=b.gateway_epoch.toLowerCase();state.leaseGeneration=b.lease_generation}continue}
        if(envelope?.request_id&&state.pendingInputs.has(envelope.request_id)){
          if(envelope.gateway_epoch!==state.gatewayEpoch||envelope.lease_generation!==state.leaseGeneration)return fail(state.socket,'designated RDP input reply epoch or lease mismatch');
          if(envelope.error||envelope.result?.type!=='session_input_accepted'||!positive(envelope.result.sequence))return fail(state.socket,'designated RDP input was not accepted');
          state.pendingInputs.delete(envelope.request_id);state.pendingInputs.clear();state.inputAccepted=true;state.inputGateActive=false;continue;
        }
        const n=envelope?.notification;
        if(n?.type!=='rdp_frame'||!state.inputAccepted||!state.sessionId||n.session_id!==state.sessionId)continue;
        if(String(n.session_generation)!==state.generation)continue;
        if(envelope.gateway_epoch!==state.gatewayEpoch||envelope.lease_generation!==state.leaseGeneration||!uuid(n.transfer_id)||!positive(String(n.frame_epoch))||!positive(String(n.frame_sequence))||(n.base_sequence!==null&&!positive(String(n.base_sequence))))return fail(state.socket,'selected RDP frame notification was malformed or unauthenticated');
        if(state.candidate)continue;
        state.transferId=n.transfer_id.replaceAll('-','').toLowerCase();state.armed=true;
        state.candidate={transferId:n.transfer_id.toLowerCase(),sessionId:state.sessionId,generation:state.generation,frameEpoch:String(n.frame_epoch),frameSequence:String(n.frame_sequence),baseSequence:n.base_sequence===null?null:String(n.base_sequence)};
      }
    };
    const wrapped=new Proxy(NativeWebSocket,{construct(target,args,newTarget){const socket=Reflect.construct(target,args,newTarget);if(apiSocket(socket)){if(state.socket&&state.socket!==socket){fail(state.socket,'ACK fault API socket changed');return socket}state.socket=socket;nativeAdd.call(socket,'message',onMessage,{capture:true})}return socket}});
    Object.defineProperty(globalThis,'WebSocket',{value:wrapped,writable:false,configurable:false});
    const release=()=>{
      if(!state.held||state.released)return false;
      clearTimeout(timer);
      if(nextWireSequence===null||nextWireSequence===0xffffffff){state.held=false;fail(heldSocket,'ACK fault scheduler sequence exhausted');heldSocket=null;heldData=null;return false}
      const bytes=copy(view(heldData));new DataView(bytes.buffer).setUint32(12,nextWireSequence,true);
      try{nativeSend.call(heldSocket,bytes);state.releaseWireSequence=nextWireSequence;state.releasedAt=Date.now();state.held=false;state.released=true;state.releaseCount++;nextWireSequence++}catch{state.held=false;state.error='held ACK release failed';try{heldSocket.close(1011,'held ACK release failed')}catch{}}
      heldSocket=null;heldData=null;return state.error===null;
    };
    WebSocket.prototype.send=function(data){
      if(!apiSocket(this))return nativeSend.call(this,data);
      if(this!==state.socket)return fail(state.socket,'ACK fault API socket is not the captured socket');
      if(state.inputGateActive&&!state.inputAccepted&&typeof data==='string'){
        for(const command of envelopes(data)){
          if(command?.command?.type!=='session_input'||command.session_id!==state.sessionId||String(command.session_generation)!==state.generation||command.command.input?.type!=='rdp')continue;
          const events=command.command.input.events;
          if(!Array.isArray(events)||!events.some((event)=>event?.type==='key_down'||event?.type==='key_up'))continue;
          if(!uuid(command.request_id)||command.gateway_epoch!==state.gatewayEpoch||command.lease_generation!==state.leaseGeneration||!Array.isArray(events)||events.length<1||events.length>16||state.pendingInputs.size>=4)return fail(this,'designated RDP input request was malformed or exceeded its bound');
          state.pendingInputs.set(command.request_id,true);
        }
      }
      const bytes=view(data);
      if(state.armed&&!state.held&&!state.released&&bytes&&bytes.length===60&&bytes[0]===67&&bytes[1]===77&&bytes[2]===87&&bytes[3]===50&&bytes[4]===9&&bytes[5]===4&&new DataView(bytes.buffer,bytes.byteOffset,bytes.byteLength).getUint16(6,true)===60&&new DataView(bytes.buffer,bytes.byteOffset,bytes.byteLength).getUint32(8,true)===0){
        let match=true;for(let i=0;i<16;i++){if(bytes[32+i]!==parseInt(state.transferId.slice(i*2,i*2+2),16)){match=false;break}}
        const sequence=new DataView(bytes.buffer,bytes.byteOffset,bytes.byteLength).getUint32(12,true);
        if(match){if(sequence===0xffffffff)return fail(this,'ACK fault scheduler sequence exhausted');state.armed=false;state.held=true;state.holdCount++;state.startedAt=Date.now();state.originalAckSequence=sequence;nextOriginalSequence=sequence+1;nextWireSequence=sequence;heldSocket=this;heldData=copy(bytes);timer=setTimeout(release,HOLD);return}
      }
      if(state.held&&this!==heldSocket)return fail(heldSocket,'ACK fault scheduler API socket changed during hold');
      if(state.held&&bytes){
        if(bytes.length<60||bytes[0]!==67||bytes[1]!==77||bytes[2]!==87||bytes[3]!==50||new DataView(bytes.buffer,bytes.byteOffset,bytes.byteLength).getUint16(6,true)!==60||new DataView(bytes.buffer,bytes.byteOffset,bytes.byteLength).getUint32(8,true)!==bytes.length-60)return fail(this,'ACK fault scheduler encountered malformed WIRE2 record');
        const dataView=new DataView(bytes.buffer,bytes.byteOffset,bytes.byteLength),original=dataView.getUint32(12,true);
        if(original!==nextOriginalSequence||nextOriginalSequence===0xffffffff||nextWireSequence===0xffffffff)return fail(this,'ACK fault scheduler sequence discontinuity');
        const out=copy(bytes);new DataView(out.buffer).setUint32(12,nextWireSequence,true);
        state.forwardedBinaryDuringHold++;if(bytes[4]===8&&bytes[5]===4)state.sshAcksDuringHold++;
        nextOriginalSequence++;nextWireSequence++;nativeSend.call(this,out);return;
      }
      return nativeSend.call(this,data);
    };
    Object.defineProperty(globalThis,'__conmanAckFault',{value:Object.freeze({
      configureRdpSession(sessionId,generation){if(!uuid(sessionId)||!positive(String(generation))||state.sessionId||state.socket===null)return false;state.sessionId=sessionId.toLowerCase();state.generation=String(generation);return true},
      beginInputGate(){if(!state.sessionId||state.inputGateActive||state.inputAccepted||state.pendingInputs.size||state.candidate||state.error)return false;state.inputGateActive=true;return true},
      release,flush:release,
      snapshot(){return {armed:state.armed,held:state.held,released:state.released,holdCount:state.holdCount,releaseCount:state.releaseCount,forwardedBinaryDuringHold:state.forwardedBinaryDuringHold,sshAcksDuringHold:state.sshAcksDuringHold,startedAt:state.startedAt,releasedAt:state.releasedAt,originalAckSequence:state.originalAckSequence,releaseWireSequence:state.releaseWireSequence,transferId:state.transferId,sessionId:state.sessionId,generation:state.generation,error:state.error,inputGateActive:state.inputGateActive,inputAccepted:state.inputAccepted,pendingInputCount:state.pendingInputs.size,candidate:state.candidate}}
    }),configurable:false});
    addEventListener('pagehide',release,{once:true});
  })()`;
}

export function bindRdpFrameToSession({ validatedFrame, session, observerError }) {
  const frame = validatedFrame;
  if (observerError || !frame || frame.validated !== true || !frame.faultEligible || !session || session.kind !== 'rdp' || !session.connected
      || frame.sessionId !== session.sessionId || String(frame.generation) !== session.generation || !UUID_RE.test(frame.transferId ?? '')
      || !/^\d{1,20}$/.test(String(frame.frameEpoch)) || !/^\d{1,20}$/.test(String(frame.frameSequence))
      || (frame.baseSequence !== null && !/^\d{1,20}$/.test(String(frame.baseSequence)))) return null;
  return { transferId: frame.transferId.toLowerCase(), sessionId: session.sessionId, generation: session.generation, frameEpoch: String(frame.frameEpoch), frameSequence: String(frame.frameSequence), baseSequence: frame.baseSequence === null ? null : String(frame.baseSequence) };
}

export function prepareRdpFrameFault({ notification, session, observerError, designatedInputAccepted }) {
  const n = notification;
  if (observerError || !n || n.type !== 'rdp_frame' || !session || session.kind !== 'rdp' || !session.connected
      || n.session_id !== session.sessionId || String(n.session_generation) !== session.generation || !UUID_RE.test(n.transfer_id ?? '')
      || !/^\d{1,20}$/.test(String(n.frame_epoch)) || !/^\d{1,20}$/.test(String(n.frame_sequence))
      || (n.base_sequence !== null && !/^\d{1,20}$/.test(String(n.base_sequence)))
      || designatedInputAccepted !== true) return null;
  return { transferId: n.transfer_id.toLowerCase(), sessionId: session.sessionId, generation: session.generation, frameEpoch: String(n.frame_epoch), frameSequence: String(n.frame_sequence), baseSequence: n.base_sequence === null ? null : String(n.base_sequence) };
}

function help() {
  return `Usage: node browser-stream-fairness-e2e.mjs --scenario normal|ack-hold --base-url https://localhost:PORT/ --tls-cert CERT --out-dir NEW_DIR --actions-file FLOW.json --rdp-connection-id ID --ssh-connection-id ID --ssh-profile-name NAME --marker MARKER [--browser PATH]\n\nReads only the gateway password from stdin. The private fixture must preseed both exact saved profiles plus the native-keyring credential. Actions use trusted browser input. The ack-hold scenario performs an exact-transfer WIRE2 RDP ACK hold capped at 3000 ms and is labeled FAULT_INJECTION; normal records unmodified mixed-session behavior.`;
}

export function faultHookSourceForScenario(scenario) {
  if (scenario === 'normal') return null;
  if (scenario === 'ack-hold') return ackFaultBootstrapSource(HOLD_MS);
  throw new Error('scenario must be normal or ack-hold');
}

export function qualificationEvidence(scenario, startedAt = new Date().toISOString()) {
  if (!['normal', 'ack-hold'].includes(scenario)) throw new Error('scenario must be normal or ack-hold');
  const evidence = { result: 'RUNNING', scenario, evidenceClass: scenario === 'normal' ? 'NORMAL_MIXED_MODE' : 'FAULT_INJECTION', checks: {}, wire: null, rdp: null, startedAt };
  if (scenario === 'ack-hold') evidence.faultInjection = { type: 'sequence-safe-single-rdp-ack-hold', delayMs: HOLD_MS, holdCount: 0, releaseCount: 0, forwardedBinaryDuringHold: 0, sshAcksDuringHold: 0, heldAt: null, releasedAt: null, sshMarkerCommandStartedAt: null, originalAckSequence: null, releaseWireSequence: null, transferId: null, sessionId: null, generation: null };
  return evidence;
}

function certPin(cert, host) {
  const flag = /^[0-9.]+$/.test(host) || host.includes(':') ? '-checkip' : '-checkhost';
  execFileSync('openssl', ['x509', '-in', cert, flag, host, '-noout'], { stdio: 'ignore' });
  const pub = execFileSync('openssl', ['x509', '-in', cert, '-pubkey', '-noout'], { maxBuffer: 65536 });
  return createHash('sha256').update(execFileSync('openssl', ['pkey', '-pubin', '-outform', 'DER'], { input: pub, maxBuffer: 65536 })).digest('base64');
}

function processExited(child) {
  return child.exitCode !== null || child.signalCode !== null;
}

async function waitForProcessExit(child, timeoutMs) {
  if (processExited(child)) return true;
  return new Promise((resolve) => {
    const finish = (didExit) => {
      clearTimeout(timer);
      child.removeListener('exit', onExit);
      resolve(didExit);
    };
    const onExit = () => finish(true);
    const timer = setTimeout(() => finish(false), timeoutMs);
    child.once('exit', onExit);
    if (processExited(child)) finish(true);
  });
}

function signalChild(child, signal) {
  try {
    if (process.platform !== 'win32') process.kill(-child.pid, signal);
    else child.kill(signal);
  } catch (error) {
    if (error?.code !== 'ESRCH') throw error;
  }
}

export async function stopProcess(child, { termTimeoutMs = 3000, killTimeoutMs = 3000 } = {}) {
  if (!child) return;
  if (!child.pid) {
    if (!processExited(child)) throw new Error('browser process has no PID and has not exited');
    return;
  }
  if (processExited(child)) return;
  let termError = null;
  try { signalChild(child, 'SIGTERM'); } catch (error) { termError = error; }
  if (await waitForProcessExit(child, termTimeoutMs)) return;

  try { signalChild(child, 'SIGKILL'); }
  catch (killError) {
    const termDetail = termError ? `; SIGTERM failed: ${termError.message}` : '';
    throw new Error(`failed to send SIGKILL to browser process: ${killError.message}${termDetail}`);
  }
  if (await waitForProcessExit(child, killTimeoutMs)) return;
  const termDetail = termError ? `; SIGTERM failed: ${termError.message}` : '';
  throw new Error(`browser process did not exit after SIGTERM and SIGKILL${termDetail}; profile directory retained`);
}

async function main() {
  const config = parseArgs(process.argv.slice(2));
  if (config.help) { console.log(help()); return; }
  await mkdir(path.dirname(config.outDir), { recursive: true, mode: 0o700 });
  const parent = await realpath(path.dirname(config.outDir));
  config.outDir = path.join(parent, path.basename(config.outDir));
  if (!path.relative(ROOT, config.outDir).startsWith('..')) throw new Error('evidence directory must be outside source tree');
  await mkdir(config.outDir, { mode: 0o700 });
  await chmod(config.outDir, 0o700);
  const actions = actionsFrom(await readFile(config.actionsFile, 'utf8'), config.scenario);
  const secret = await readGatewayPassword();
  const tmpBase = process.env.P13_BROWSER_TMPDIR ?? os.tmpdir(); await mkdir(tmpBase, { recursive: true, mode: 0o700 });
  const resolvedTmp = await realpath(tmpBase);
  if (!path.relative(ROOT, resolvedTmp).startsWith('..')) throw new Error('browser profile directory must be outside source tree');
  const profile = await mkdtemp(path.join(resolvedTmp, 'p13-stream-fairness-'));
  const server = createServer();
  await new Promise((resolve, reject) => { server.once('error', reject); server.listen(0, '127.0.0.1', resolve); });
  const port = server.address().port; await new Promise((resolve) => server.close(resolve));
  const browserArgs = ['--headless=new', '--no-sandbox', '--disable-dev-shm-usage', '--disable-background-networking', '--disable-extensions', '--window-size=1280,800', '--force-device-scale-factor=1', `--user-data-dir=${profile}`, `--remote-debugging-port=${port}`, '--remote-allow-origins=*', 'about:blank'];
  if (config.tlsCert) browserArgs.splice(1, 0, `--ignore-certificate-errors-spki-list=${certPin(config.tlsCert, config.base.hostname)}`);
  const browser = spawn(config.browser, browserArgs, { detached: process.platform !== 'win32', stdio: 'ignore' });
  const evidence = qualificationEvidence(config.scenario);
  let ws = null, cdp = null, wire = observeWire(), rdp = createRdpFairnessObserver({ rdpConnectionId: config.rdpConnectionId, sshConnectionId: config.sshConnectionId });
  let targetMarkerAckAt = null;
  let markerCommandSubmittedAt = null;
  let activeRequestId = null, targetTransfer = null, pendingTransfer = null, candidateError = null, faultScriptId = null;
  const progress = createFailureProgressTracker();
  const transportGate = createWebSocketTransportGate(webSocketOrigin(config.base));
  wire.profileName = config.sshProfileName;
  try {
    await waitFor(async () => { try { return (await fetch(`http://127.0.0.1:${port}/json/version`)).ok; } catch { return false; } }, 12000, 'isolated Chromium DevTools');
    const target = await (await fetch(`http://127.0.0.1:${port}/json/new?about:blank`, { method: 'PUT' })).json();
    ws = new WebSocket(target.webSocketDebuggerUrl); await new Promise((resolve, reject) => { ws.addEventListener('open', resolve, { once: true }); ws.addEventListener('error', reject, { once: true }); });
    cdp = new Cdp(ws);
    const socketOrigin = webSocketOrigin(config.base);
    cdp.on('Network.webSocketCreated', (p) => transportGate.observeCreated(p.requestId, p.url));
    cdp.on('Network.webSocketHandshakeResponseReceived', (p) => { if (transportGate.observeHandshake(p.requestId, p.response.status) === 'initial') { activeRequestId = p.requestId; wire.counts.wsResponses++; } });
    cdp.on('Network.webSocketClosed', (p) => { transportGate.observeClosed(p.requestId); rdp.socketClosed(p.requestId); });
    cdp.on('Network.webSocketCreated', (p) => rdp.socketCreated(p.requestId, p.url, socketOrigin));
    cdp.on('Network.webSocketHandshakeResponseReceived', (p) => rdp.socketHandshake(p.requestId, p.response.status));
    cdp.on('Network.webSocketFrameReceived', (p) => {
      if (!transportGate.acceptsFrame(p.requestId)) return;
      if (p.response.opcode === 1) {
        let parsed; try { parsed = JSON.parse(p.response.payloadData); } catch { parsed = null; }
        wire.pushText('in', p.response.payloadData);
        rdp.pushText('in', p.response.payloadData);
        const envelopes = Array.isArray(parsed) ? parsed : [parsed];
        const frameNotification = envelopes.find((envelope) => envelope?.notification?.type === 'rdp_frame')?.notification;
        if (!pendingTransfer && rdp.designatedKeyboardAccepted > 0 && frameNotification) {
          const binding = prepareRdpFrameFault({ notification: frameNotification, session: rdp.rdpSession, observerError: rdp.error, designatedInputAccepted: rdp.designatedKeyboardAccepted > 0 });
          if (binding) pendingTransfer = binding;
        }
      } else if (p.response.opcode === 2) {
        const bytes = Buffer.from(p.response.payloadData, 'base64');
        try {
          wire.push('in', p.response.payloadData, config.marker); rdp.pushBinary('in', bytes);
          if (pendingTransfer && !targetTransfer && rdp.faultCandidate) {
            const binding = bindRdpFrameToSession({ validatedFrame: rdp.faultCandidate, session: rdp.rdpSession, observerError: rdp.error });
            if (!binding || !pendingTransfer || binding.transferId !== pendingTransfer.transferId || binding.sessionId !== pendingTransfer.sessionId || binding.generation !== pendingTransfer.generation || binding.frameEpoch !== pendingTransfer.frameEpoch || binding.frameSequence !== pendingTransfer.frameSequence || rdp.faultCandidate.baseSequence !== pendingTransfer.baseSequence) candidateError = 'completed validated RDP frame did not match the exact provisionally armed notification';
            else targetTransfer = binding;
          }
        }
        finally { bytes.fill(0); }
      }
    });
    cdp.on('Network.webSocketFrameSent', (p) => {
      if (!transportGate.acceptsFrame(p.requestId)) return;
      if (p.response.opcode === 1) { wire.pushText('out', p.response.payloadData); rdp.pushText('out', p.response.payloadData); }
      else if (p.response.opcode === 2) {
        const hadMarkerAck = wire.hasTargetMarkerAck();
        wire.push('out', p.response.payloadData, config.marker);
        if (!hadMarkerAck && wire.hasTargetMarkerAck()) targetMarkerAckAt = Date.now();
        const bytes = Buffer.from(p.response.payloadData, 'base64'); try { rdp.pushBinary('out', bytes); } finally { bytes.fill(0); }
      }
    });
    await cdp.send('Page.enable'); await cdp.send('Runtime.enable'); await cdp.send('Network.enable');
    const faultHookSource = faultHookSourceForScenario(config.scenario);
    if (faultHookSource) faultScriptId = (await cdp.send('Page.addScriptToEvaluateOnNewDocument', { source: faultHookSource })).identifier;
    await cdp.send('Network.setCacheDisabled', { cacheDisabled: true });
    await cdp.send('Emulation.setDeviceMetricsOverride', { width: 1280, height: 800, deviceScaleFactor: 1, mobile: false });
    await cdp.send('Page.navigate', { url: config.base.href });
    await waitFor(() => evaluate(cdp, `(()=>{const p=document.querySelector('#gateway-password'),b=document.querySelector('#login-button');return document.documentElement.dataset.browserState==='login-required'&&p&&!p.disabled&&b&&!b.disabled})()`), 20000, 'visible gateway login form');
    const pw = await evaluate(cdp, `(()=>{const r=document.querySelector('#gateway-password').getBoundingClientRect();return{x:r.x+r.width/2,y:r.y+r.height/2}})()`);
    await click(cdp, pw.x, pw.y); await cdp.send('Input.insertText', { text: secret.gateway }); secret.gateway = '';
    const login = await evaluate(cdp, `(()=>{const r=document.querySelector('#login-button').getBoundingClientRect();return{x:r.x+r.width/2,y:r.y+r.height/2}})()`);
    await click(cdp, login.x, login.y); await waitFor(() => evaluate(cdp, `document.documentElement.dataset.browserState==='workspace-ready'`), 45000, 'authenticated workspace');
    evidence.checks.loginAndWorkspace = true;
    const waitConditions = {
      'gateway-ready': () => wire.counts.wsResponses === 1 && rdp.controlled,
      'rdp-certificate-pending': () => rdp.hasPendingRdpCertificateChallenge(),
      'rdp-connected': () => rdp.rdpSession?.connected && rdp.rdpSession.connectionId === config.rdpConnectionId,
      'ssh-connected': () => wire.hasTargetConnected() && String(wire.profileConnectionId) === config.sshConnectionId && rdp.sshSession?.connected && rdp.sshSession.connectionId === config.sshConnectionId && wire.targetSessionKey === `${rdp.sshSession.sessionId}:${rdp.sshSession.generation}`,
      'ssh-marker-acked': () => wire.hasTargetMarkerAck() && Number.isFinite(markerCommandSubmittedAt)
        && Number.isFinite(targetMarkerAckAt) && targetMarkerAckAt >= markerCommandSubmittedAt,
      'rdp-frame-acked': () => rdp.hasAckedFrame(targetTransfer?.transferId),
      'rdp-session-closed': () => rdp.rdpSession?.closed === true,
      'ssh-session-closed': () => wire.hasTargetSessionClosed(),
    };
    if (config.scenario === 'ack-hold') Object.assign(waitConditions, {
      'fault-ack-held': async () => {
        if (candidateError) throw new Error(candidateError);
        if (evidence.faultInjection.armError) throw new Error(evidence.faultInjection.armError);
        const state = await evaluate(cdp, 'window.__conmanAckFault.snapshot()');
        if (state?.error) throw new Error('ACK fault scheduler failed: ' + state.error);
        return rdp.rdpSession?.connected && rdp.sshSession?.connected && wire.hasTargetConnected() && state?.held === true
          && state.inputAccepted === true && state.pendingInputCount === 0
          && state.transferId === targetTransfer?.transferId.replaceAll('-', '').toLowerCase()
          && state.sessionId === targetTransfer?.sessionId.toLowerCase() && state.generation === targetTransfer?.generation
          && state.candidate?.frameEpoch === targetTransfer?.frameEpoch && state.candidate?.frameSequence === targetTransfer?.frameSequence
          && state.candidate?.baseSequence === (targetTransfer?.baseSequence === null ? null : String(targetTransfer?.baseSequence));
      },
      'ssh-marker-acked': async () => {
        if (candidateError) throw new Error(candidateError);
        if (evidence.faultInjection.armError) throw new Error(evidence.faultInjection.armError);
        const state = await evaluate(cdp, 'window.__conmanAckFault.snapshot()');
        if (state?.error) throw new Error('ACK fault scheduler failed: ' + state.error);
        const markerAckAt = targetMarkerAckAt;
        if (wire.hasTargetMarkerAck() && state?.held === true && state.sshAcksDuringHold > 0
            && Number.isFinite(markerCommandSubmittedAt) && Number.isFinite(markerAckAt)
            && markerAckAt >= markerCommandSubmittedAt && markerAckAt >= state.startedAt && markerAckAt <= Date.now()) {
          evidence.checks.sshContinuedDuringRdpAckHold = true; evidence.faultInjection.sshMarkerAckAt = new Date(markerAckAt).toISOString(); return true;
        }
        return false;
      },
      'fault-ack-released': async () => { const state = await evaluate(cdp, 'window.__conmanAckFault.snapshot()'); if (state?.error) throw new Error('ACK fault scheduler failed: ' + state.error); return state?.released === true; },
    });
    for (const [actionIndex, action] of actions.entries()) {
      progress.begin(actionIndex, action);
      if (action.type === 'click') await click(cdp, action.x, action.y, action.clickCount ?? 1);
      else if (action.type === 'text') await cdp.send('Input.insertText', { text: action.value });
      else if (action.type === 'key') await key(cdp, action.key);
      else if (action.type === 'wait') await delay(action.ms);
      else if (action.type === 'ssh-marker-command') {
        await dispatchTrustedAscii(cdp, splitMarkerCommand(config.marker).command, FAIRNESS_ASCII_PACE_MS);
        markerCommandSubmittedAt = Date.now();
        await key(cdp, 'ENTER');
        if (evidence.faultInjection) evidence.faultInjection.sshMarkerCommandStartedAt = new Date(markerCommandSubmittedAt).toISOString();
      }
      else if (action.type === 'rdp-key') {
        if (!rdp.rdpSession?.connected) throw new Error('designated RDP input requires the exact connected RDP session');
        await waitFor(() => { rdp.assertHealthy(); return rdp.pendingInputCount === 0; }, 5000, 'outstanding RDP input replies to drain before designated keyboard input');
        targetTransfer = null; pendingTransfer = null; candidateError = null;
        if (!rdp.beginDesignatedInput()) throw new Error('could not start the one-shot exact designated RDP frame gate');
        if (config.scenario === 'ack-hold') {
          const configured = await evaluate(cdp, `window.__conmanAckFault.configureRdpSession(${JSON.stringify(rdp.rdpSession.sessionId)},${JSON.stringify(rdp.rdpSession.generation)})`);
          const gateStarted = configured === true && await evaluate(cdp, 'window.__conmanAckFault.beginInputGate()');
          if (gateStarted !== true) throw new Error('could not start the bounded designated RDP input gate');
        }
        const acceptedBefore = rdp.counts.rdpInputAccepted;
        await trustedKey(cdp, action.key);
        await waitFor(() => { rdp.assertHealthy(); return rdp.counts.rdpInputAccepted > acceptedBefore && rdp.designatedKeyboardAccepted > 0; }, 5000, 'exact designated RDP key input acceptance');
        evidence.checks.designatedRdpKeyboardAccepted = true;
      }
      else if (action.type === 'wait-for') await waitFor(async () => { wire.assertHealthy(); rdp.assertHealthy(); return waitConditions[action.condition](); }, action.timeoutMs, action.condition);
      if (action.type === 'wait-for' && action.condition === 'fault-ack-held') evidence.faultInjection.heldAt = new Date().toISOString();
      if (action.type === 'wait-for' && action.condition === 'fault-ack-released') {
        const state = await evaluate(cdp, 'window.__conmanAckFault.snapshot()');
        evidence.faultInjection = { ...evidence.faultInjection, holdCount: state.holdCount, releaseCount: state.releaseCount, forwardedBinaryDuringHold: state.forwardedBinaryDuringHold, sshAcksDuringHold: state.sshAcksDuringHold, originalAckSequence: state.originalAckSequence, releaseWireSequence: state.releaseWireSequence, heldAt: state.startedAt, releasedAt: state.releasedAt, transferId: targetTransfer?.transferId ?? null, sessionId: targetTransfer?.sessionId ?? null, generation: targetTransfer?.generation ?? null, frameEpoch: targetTransfer?.frameEpoch ?? null, frameSequence: targetTransfer?.frameSequence ?? null };
        if (state.holdCount !== 1 || state.releaseCount !== 1 || state.sshAcksDuringHold < 1 || state.releasedAt - state.startedAt > HOLD_MS + 1000 || state.error || !state.released || state.transferId !== targetTransfer?.transferId.replaceAll('-', '').toLowerCase() || state.sessionId !== targetTransfer?.sessionId.toLowerCase() || state.generation !== targetTransfer?.generation || !evidence.checks.sshContinuedDuringRdpAckHold) throw new Error('exact RDP ACK was not released once within the bounded fault window after SSH progressed during the hold');
      }
      if (action.type === 'wait-for' && action.condition === 'rdp-frame-acked') evidence.checks.rdpFrameAcknowledged = true;
      if (action.type === 'wait-for' && action.condition === 'ssh-marker-acked') {
        evidence.checks.sshMarkerAcknowledged = true;
        evidence.checks.sshMarkerAckAt = new Date(targetMarkerAckAt).toISOString();
      }
      if (action.type === 'wait-for' && action.condition === 'rdp-session-closed') evidence.checks.rdpSessionClosed = true;
      if (action.type === 'wait-for' && action.condition === 'ssh-session-closed') evidence.checks.sshSessionClosed = true;
    }
    wire.assertHealthy(); rdp.assertHealthy();
    const apiSockets = rdp.evidence().sockets;
    if (apiSockets.length !== 1 || apiSockets[0].status !== 101 || apiSockets[0].closed) throw new Error('mixed-session qualification did not use one active API WebSocket with a successful 101 handshake');
    if (config.scenario === 'normal') {
      if (!targetTransfer || !evidence.checks.designatedRdpKeyboardAccepted || !evidence.checks.rdpFrameAcknowledged
          || !evidence.checks.sshMarkerAcknowledged || !evidence.checks.rdpSessionClosed || !evidence.checks.sshSessionClosed
          || rdp.counts.sessionsClosed.rdp !== 1 || rdp.counts.sessionsClosed.ssh !== 1) throw new Error('normal mixed-session RDP frame, SSH marker, or exact session closure was not proven');
    } else if (!targetTransfer || !evidence.checks.sshContinuedDuringRdpAckHold || evidence.faultInjection.holdCount !== 1
        || evidence.faultInjection.releaseCount !== 1 || evidence.faultInjection.sshAcksDuringHold < 1
        || !evidence.checks.rdpFrameAcknowledged || !evidence.checks.sshMarkerAcknowledged
        || !evidence.checks.rdpSessionClosed || !evidence.checks.sshSessionClosed
        || rdp.counts.sessionsClosed.rdp !== 1 || rdp.counts.sessionsClosed.ssh !== 1) {
      throw new Error('single-transfer RDP fault injection, concurrent SSH progress, or exact session closure was not proven');
    }
    evidence.transport = transportGate.evidence; evidence.wire = { counts: wire.counts, observerError: wire.observerError, targetSessionKey: wire.targetSessionKey, lifecycle: wire.lifecycleEvidence() }; evidence.rdp = rdp.evidence();
    evidence.result = 'PASS'; evidence.completedAt = new Date().toISOString();
  } catch (error) {
    evidence.result = 'FAIL'; evidence.failure = String(error?.message ?? error).slice(0, 240);
    evidence.diagnostics = { ...progress.snapshot(rdp.counts.rdpRecords), pendingRdpInputReplies: rdp.pendingInputCount };
    if (config.scenario === 'ack-hold') try {
      const state = await evaluate(cdp, 'window.__conmanAckFault?.snapshot?.()');
      evidence.faultInjection = { ...evidence.faultInjection, ...projectFaultSnapshot(state, targetTransfer) };
    } catch {}
    try { evidence.failureScreenshot = await captureFailureScreenshot(cdp, config.outDir); }
    catch { evidence.failureScreenshot = { status: 'unavailable' }; }
    if (config.scenario === 'ack-hold') {
      try { if (cdp) { const state = await evaluate(cdp, 'window.__conmanAckFault?.flush?.()'); evidence.cleanupAckFlushed = state === true; } } catch { evidence.cleanupAckFlushed = false; }
    }
    evidence.transport = transportGate.evidence; evidence.wire = { counts: wire.counts, observerError: wire.observerError, targetSessionKey: wire.targetSessionKey, lifecycle: wire.lifecycleEvidence() }; evidence.rdp = rdp.evidence(); process.exitCode = 1;
  } finally {
    secret.gateway = '';
    if (cdp) { if (faultScriptId) try { await cdp.send('Page.removeScriptToEvaluateOnNewDocument', { identifier: faultScriptId }); } catch {} try { cdp.close(); ws?.close(); } catch {} }
    let processStopped = false;
    try {
      await stopProcess(browser);
      processStopped = true;
    } catch (cleanupError) {
      const detail = String(cleanupError?.message ?? cleanupError).slice(0, 240);
      evidence.cleanupFailure = detail;
      evidence.failure ??= `browser cleanup failed: ${detail}`;
      evidence.result = 'FAIL';
      console.error(`Browser cleanup failed; retaining private profile: ${detail}`);
      process.exitCode = 1;
    }
    if (processStopped) {
      try { await rm(profile, { recursive: true, force: true }); }
      catch (cleanupError) {
        const detail = String(cleanupError?.message ?? cleanupError).slice(0, 240);
        evidence.cleanupFailure = `profile removal failed: ${detail}`;
        evidence.failure ??= evidence.cleanupFailure;
        evidence.result = 'FAIL';
        console.error(evidence.cleanupFailure);
        process.exitCode = 1;
      }
    }
    evidence.completedAt ??= new Date().toISOString();
    await writeFile(path.join(config.outDir, 'qualification.json'), `${JSON.stringify(evidence, null, 2)}\n`, { mode: 0o600, flag: 'wx' });
  }
}

export function keySequence(name) {
  const keys = { ENTER: ['Enter', 'Enter', 13], TAB: ['Tab', 'Tab', 9], ESCAPE: ['Escape', 'Escape', 27], DOWNARROW: ['ArrowDown', 'ArrowDown', 40] };
  const spec = keys[name];
  if (!spec) throw new Error('unsupported trusted key');
  const [key, code, windowsVirtualKeyCode] = spec;
  return ['keyDown', 'keyUp'].map((type) => ({ type, key, code, windowsVirtualKeyCode }));
}

async function key(cdp, name) {
  for (const event of keySequence(name)) await cdp.send('Input.dispatchKeyEvent', event);
}

async function trustedKey(cdp, char) {
  const upper = char.toUpperCase(), shifted = char === upper;
  if (shifted) await cdp.send('Input.dispatchKeyEvent', { type: 'rawKeyDown', key: 'Shift', code: 'ShiftLeft', location: 1, modifiers: 8, windowsVirtualKeyCode: 16 });
  const code = /^[A-Z]$/.test(upper) ? `Key${upper}` : `Digit${char}`;
  await cdp.send('Input.dispatchKeyEvent', { type: 'keyDown', key: char, code, modifiers: shifted ? 8 : 0, windowsVirtualKeyCode: upper.charCodeAt(0) });
  await cdp.send('Input.dispatchKeyEvent', { type: 'keyUp', key: char, code, modifiers: shifted ? 8 : 0, windowsVirtualKeyCode: upper.charCodeAt(0) });
  if (shifted) await cdp.send('Input.dispatchKeyEvent', { type: 'keyUp', key: 'Shift', code: 'ShiftLeft', location: 1, modifiers: 0, windowsVirtualKeyCode: 16 });
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main().catch((error) => { process.stderr.write(`stream fairness qualification failed: ${String(error?.message ?? error).slice(0, 240)}\n`); process.exitCode = 1; });
