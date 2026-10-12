#!/usr/bin/env node
// Real-browser SSH smoke driver for the integrated P13 package. It performs
// login and all SSH/terminal input through trusted CDP input and observes the
// actual WIRE2 terminal snapshot/ACK traffic; it has no fake gateway path.
import { spawn, execFileSync } from 'node:child_process';
import { createServer } from 'node:http';
import { mkdtemp, mkdir, readFile, realpath, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { createHash } from 'node:crypto';
import { setTimeout as delay } from 'node:timers/promises';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const MAX_CDP_MESSAGE = 32 * 1024 * 1024;
const MAX_TERMINAL_TRANSFER = 16 * 1024 * 1024;
const MAX_OBSERVER_BUFFER = 32 * 1024 * 1024;
const MAX_OBSERVER_SESSIONS = 8;
const MAX_RETAINED_TRANSFERS_PER_SESSION = 16;
const MAX_RETAINED_TRANSFERS = MAX_OBSERVER_SESSIONS * MAX_RETAINED_TRANSFERS_PER_SESSION;
const MAX_OBSERVED_API_WEBSOCKETS = 8;
const CDP_REQUEST_TIMEOUT_MS = 10000;
const WIRE_COMMAND_KINDS = ['bootstrap', 'list_workspace', 'query_outcome', 'request_control', 'mutate', 'import_preview', 'export_secret_free', 'open_session', 'close_session', 'detach_session', 'attach_session', 'session_input', 'resize_session', 'set_viewport', 'search_terminal', 'clipboard_paste_text', 'respond_challenge'];
const WIRE_RESULT_KINDS = ['bootstrap', 'workspace', 'import_preview', 'export', 'session_opened', 'session_closed', 'session_detached', 'session_attached', 'session_input_accepted', 'session_resized', 'viewport_set', 'search', 'clipboard_accepted', 'challenge_responded', 'control_transfer_requested', 'mutation_committed', 'mutation_outcome'];
const WIRE_ERROR_CODES = ['invalid_request', 'unsupported_schema', 'build_mismatch', 'auth_failed', 'unauthenticated', 'origin_denied', 'csrf_denied', 'ticket_invalid', 'rate_limited', 'lease_revoked', 'stale_epoch', 'stale_session', 'revision_conflict', 'duplicate_operation_mismatch', 'operation_cache_full', 'outcome_unknown', 'not_found', 'validation_failed', 'policy_denied', 'capability_unavailable', 'persistence_failed', 'secret_store_unavailable', 'secret_write_failed', 'secret_compensation_failed', 'import_too_large', 'import_invalid', 'preview_expired', 'queue_full', 'resource_limit', 'challenge_expired', 'challenge_already_answered', 'session_failed', 'service_stopping', 'transport_lost', 'revision_exhausted', 'internal_contract_error', 'internal_error'];

function args(argv) {
  const allowed = new Set(['--flow', '--base-url', '--out-dir', '--actions-file', '--terminal-marker', '--browser', '--tls-cert']);
  const values = new Map();
  for (let i = 0; i < argv.length; i++) {
    const name = argv[i];
    if (name === '--help') return { help: true };
    if (!allowed.has(name) || i + 1 >= argv.length || argv[i + 1].startsWith('--')) throw new Error(`Invalid argument ${name}`);
    if (values.has(name)) throw new Error(`Duplicate argument ${name}`);
    values.set(name, argv[++i]);
  }
  for (const name of ['--flow', '--base-url', '--out-dir', '--actions-file', '--terminal-marker']) {
    if (!values.has(name)) throw new Error(`Missing required argument ${name}`);
  }
  if (!['ssh-lifecycle', 'ssh-recovery'].includes(values.get('--flow'))) throw new Error('--flow must be ssh-lifecycle or ssh-recovery');
  const base = new URL(values.get('--base-url'));
  if (!['http:', 'https:'].includes(base.protocol) || base.username || base.password || base.search || base.hash || !['127.0.0.1', 'localhost', '[::1]'].includes(base.hostname)) throw new Error('base URL must be a loopback HTTP(S) URL without credentials/query/fragment');
  if (base.protocol === 'https:' && !values.has('--tls-cert')) throw new Error('HTTPS requires --tls-cert for exact isolated SPKI pinning');
  if (base.protocol === 'http:' && values.has('--tls-cert')) throw new Error('--tls-cert is valid only for HTTPS');
  base.pathname = '/';
  const marker = values.get('--terminal-marker');
  if (!/^[A-Z0-9_-]{8,48}$/.test(marker)) throw new Error('terminal marker must be 8..48 uppercase ASCII letters, digits, _ or -');
  return {
    flow: values.get('--flow'),
    base,
    outDir: path.resolve(values.get('--out-dir')),
    actionsFile: path.resolve(values.get('--actions-file')),
    marker,
    browser: values.get('--browser') ?? process.env.P13_CHROMIUM ?? 'chromium-browser',
    tlsCert: values.has('--tls-cert') ? path.resolve(values.get('--tls-cert')) : null,
  };
}

function help() {
  return `Usage: node browser-ssh-e2e.mjs --flow ssh-lifecycle|ssh-recovery --base-url https://localhost:PORT/ --tls-cert CERT --out-dir NEW_DIR --actions-file FLOW.json --terminal-marker MARKER [--browser PATH]

Reads the gateway password through a hidden terminal prompt or one stdin line.
The action file contains trusted CDP clicks, text, keys, waits, and screenshots
for creating/opening a saved SSH profile, host-key acceptance, and the marker
command. It intentionally does not click the terminal after session open.
No API call or DOM event is used to open an SSH session.`;
}

function certPin(cert, hostname) {
  const flag = /^[0-9.]+$/.test(hostname) || hostname.includes(':') ? '-checkip' : '-checkhost';
  execFileSync('openssl', ['x509', '-in', cert, flag, hostname, '-noout'], { stdio: 'ignore' });
  const key = execFileSync('openssl', ['x509', '-in', cert, '-pubkey', '-noout'], { maxBuffer: 65536 });
  const der = execFileSync('openssl', ['pkey', '-pubin', '-outform', 'DER'], { input: key, maxBuffer: 65536 });
  return createHash('sha256').update(der).digest('base64');
}

export function webSocketOrigin(base) {
  const socket = new URL(base);
  if (socket.protocol === 'https:') socket.protocol = 'wss:';
  else if (socket.protocol === 'http:') socket.protocol = 'ws:';
  else throw new Error('Browser gateway URL must use HTTP or HTTPS');
  return socket.origin;
}

export function createWebSocketTransportGate(expectedOrigin) {
  const origin = new URL(expectedOrigin).origin;
  const apiRequests = new Set();
  const observedRequests = new Set();
  const postReloadRequests = new Set();
  const closedRequests = new Set();
  const droppedFrames = { nonActive: 0 };
  let activeRequestId = null;
  let reconnectFrom = null;
  let reconnectExpected = false;
  let reloadAuthorized = false;
  let gateError = null;
  const fail = (message) => { gateError ??= message; };
  return {
    get activeRequestId() { return activeRequestId; },
    get reconnectFrom() { return reconnectFrom; },
    get gateError() { return gateError; },
    get reconnectReady() { return gateError === null && reconnectFrom !== null && activeRequestId !== null && activeRequestId !== reconnectFrom && closedRequests.has(reconnectFrom) && !reconnectExpected; },
    get evidence() { return { initialRequestId: this.initialRequestId ?? null, reconnectFrom, activeRequestId, oldTransportClosed: reconnectFrom !== null && closedRequests.has(reconnectFrom), reconnectReady: this.reconnectReady, droppedNonActiveFrames: droppedFrames.nonActive }; },
    initialRequestId: null,
    observeCreated(requestId, url) {
      let parsed;
      try { parsed = new URL(url); } catch { return false; }
      if (parsed.origin !== origin || parsed.pathname !== '/api/v1/ws' || typeof requestId !== 'string' || !requestId) return false;
      if (!apiRequests.has(requestId) && apiRequests.size >= MAX_OBSERVED_API_WEBSOCKETS) { fail('CDP API WebSocket bound exceeded'); return false; }
      if (!observedRequests.has(requestId) && observedRequests.size >= MAX_OBSERVED_API_WEBSOCKETS) { fail('CDP observed WebSocket bound exceeded'); return false; }
      apiRequests.add(requestId);
      observedRequests.add(requestId);
      if (reconnectExpected && reloadAuthorized) postReloadRequests.add(requestId);
      return true;
    },
    observeHandshake(requestId, status) {
      if (!apiRequests.has(requestId)) return 'unrelated';
      apiRequests.delete(requestId);
      if (status !== 101) return 'rejected';
      if (reconnectExpected) {
        if (!reloadAuthorized || !postReloadRequests.has(requestId)) {
          fail('Recovery WebSocket was created before the trusted reload action');
          return 'invalid';
        }
        if (!reconnectFrom || !closedRequests.has(reconnectFrom) || reconnectFrom === requestId) {
          fail('Recovery WebSocket did not follow closure of a different prior transport');
          return 'invalid';
        }
        postReloadRequests.delete(requestId);
        activeRequestId = requestId;
        reconnectExpected = false;
        return 'reconnected';
      }
      if (activeRequestId !== null || this.initialRequestId !== null) {
        fail('Unexpected additional authenticated API WebSocket');
        return 'invalid';
      }
      activeRequestId = requestId;
      this.initialRequestId = requestId;
      return 'initial';
    },
    observeClosed(requestId) {
      if (!observedRequests.has(requestId)) return;
      apiRequests.delete(requestId);
      if (closedRequests.size >= MAX_OBSERVED_API_WEBSOCKETS && !closedRequests.has(requestId)) { fail('CDP closed WebSocket bound exceeded'); return; }
      closedRequests.add(requestId);
      if (activeRequestId === requestId) activeRequestId = null;
    },
    isClosed(requestId) { return closedRequests.has(requestId); },
    expectReconnect() {
      if (gateError || reconnectExpected || reconnectFrom !== null || activeRequestId === null) {
        fail('A transport recovery was requested from an invalid WebSocket state');
        return false;
      }
      reconnectFrom = activeRequestId;
      reconnectExpected = true;
      return true;
    },
    authorizeReload() {
      if (gateError || !reconnectExpected || reloadAuthorized || !reconnectFrom || !closedRequests.has(reconnectFrom)) {
        fail('Trusted reload was not preceded by closure of the active WebSocket');
        return false;
      }
      reloadAuthorized = true;
      return true;
    },
    acceptsFrame(requestId) {
      if (gateError) return false;
      if (requestId === activeRequestId) return true;
      if (droppedFrames.nonActive < 1000000) droppedFrames.nonActive++;
      return false;
    },
    assertHealthy() { if (gateError) throw new Error(gateError); },
  };
}

export class Cdp {
  constructor(ws, requestTimeoutMs = CDP_REQUEST_TIMEOUT_MS) {
    this.ws = ws; this.requestTimeoutMs = requestTimeoutMs; this.nextId = 0; this.pending = new Map(); this.handlers = new Map(); this.closed = false;
    ws.addEventListener('message', (event) => {
      const raw = typeof event.data === 'string' ? event.data : '';
      if (raw.length > MAX_CDP_MESSAGE) return this.close(new Error('CDP message limit exceeded'));
      let msg; try { msg = JSON.parse(raw); } catch { return; }
      if (msg.id) {
        const p = this.pending.get(msg.id); if (!p) return;
        this.pending.delete(msg.id); clearTimeout(p.timer);
        msg.error ? p.reject(new Error(`CDP ${p.method} failed`)) : p.resolve(msg.result);
      } else if (msg.method) for (const fn of this.handlers.get(msg.method) ?? []) fn(msg.params);
    });
    ws.addEventListener('close', () => this.close(new Error('CDP socket closed')));
  }
  on(name, fn) { const set = this.handlers.get(name) ?? new Set(); set.add(fn); this.handlers.set(name, set); return () => set.delete(fn); }
  send(method, params = {}) {
    if (this.closed) return Promise.reject(new Error('CDP closed'));
    const id = ++this.nextId;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        if (!this.pending.has(id)) return;
        this.pending.delete(id);
        const error = new Error(`CDP ${method} timed out after ${this.requestTimeoutMs} ms`);
        reject(error);
        try { this.ws.close(); } catch {}
        this.close(error);
      }, this.requestTimeoutMs);
      this.pending.set(id, { resolve, reject, method, timer });
      try { this.ws.send(JSON.stringify({ id, method, params })); }
      catch (error) {
        clearTimeout(timer);
        this.pending.delete(id);
        reject(error);
      }
    });
  }
  close(error = new Error('CDP closed')) {
    if (this.closed) return;
    this.closed = true;
    for (const p of this.pending.values()) { clearTimeout(p.timer); p.reject(error); }
    this.pending.clear();
  }
}

async function password() {
  if (!process.stdin.isTTY) {
    const buffers = [];
    for await (const chunk of process.stdin) buffers.push(Buffer.from(chunk));
    const bytes = Buffer.concat(buffers);
    const i = bytes.indexOf(10);
    const value = bytes.subarray(0, i < 0 ? bytes.length : i).toString('utf8').replace(/\r$/, '');
    bytes.fill(0);
    if (!value) throw new Error('Password stdin was empty');
    return value;
  }
  process.stdout.write('Gateway password: ');
  try { execFileSync('stty', ['-echo'], { stdio: ['inherit', 'ignore', 'ignore'] }); } catch {}
  try {
    const parts = [];
    for await (const chunk of process.stdin) {
      const b = Buffer.from(chunk); const i = b.indexOf(10); parts.push(b.subarray(0, i < 0 ? b.length : i)); if (i >= 0) break;
    }
    return Buffer.concat(parts).toString('utf8').replace(/\r$/, '');
  } finally {
    try { execFileSync('stty', ['echo'], { stdio: ['inherit', 'ignore', 'ignore'] }); } catch {}
    process.stdout.write('\n');
  }
}

async function waitFor(fn, limitMs, description) {
  const end = Date.now() + limitMs;
  while (Date.now() < end) { const value = await fn(); if (value) return value; await delay(100); }
  throw new Error(`Timed out waiting for ${description}`);
}

async function evaluate(cdp, expression) {
  const result = await cdp.send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true, userGesture: true });
  if (result.exceptionDetails) throw new Error('Browser evaluation failed');
  return result.result?.value;
}

function decodeCmw2(frame) {
  if (frame.length < 60 || frame.toString('ascii', 0, 4) !== 'CMW2' || frame.readUInt16LE(6) !== 60 || frame.length !== 60 + frame.readUInt32LE(8)) return null;
  return { kind: frame[4], flag: frame[5], seq: frame.readUInt32LE(12), id: frame.subarray(32, 48).toString('hex'), index: frame.readUInt32LE(48), count: frame.readUInt32LE(52), total: frame.readUInt32LE(56), body: frame.subarray(60) };
}

function cmtsSummary(bytes, marker) {
  if (bytes.length < 40 || bytes.toString('ascii', 0, 4) !== 'CMTS' || bytes.readUInt16LE(4) !== 2
      || bytes.readBigUInt64LE(32) === 0n) return null;
  const rows = bytes.readUInt16LE(6), cols = bytes.readUInt16LE(8), count = bytes.readUInt32LE(24);
  const cursorRow = bytes.readUInt16LE(10), cursorCol = bytes.readUInt16LE(12);
  const scrollbackLen = bytes.readUInt32LE(16), scrollOffset = bytes.readUInt32LE(20);
  if (!rows || rows > 256 || !cols || cols > 512 || cursorRow >= rows || cursorCol >= cols || bytes[14] > 2 || (bytes[15] & ~3) !== 0 || scrollOffset > scrollbackLen || count !== rows * cols || bytes.length > MAX_TERMINAL_TRANSFER || bytes.readUInt32LE(28) !== 0) return null;
  let off = 40, row = '', found = false, sttySize = null, historyComplete = false;
  for (let i = 0; i < count; i++) {
    if (off + 14 > bytes.length) return null;
    const attr = bytes.readUInt16LE(off + 8), width = bytes[off + 10], len = bytes.readUInt16LE(off + 12);
    if (attr & ~0xff || (width !== 1 && width !== 2) || bytes[off + 11] !== 0) return null;
    for (const color of [off, off + 4]) {
      if (bytes[color] > 2 || (bytes[color] === 0 && bytes.subarray(color + 1, color + 4).some((v) => v !== 0)) || (bytes[color] === 1 && bytes.subarray(color + 2, color + 4).some((v) => v !== 0))) return null;
    }
    off += 14;
    if (len > 4096 || off + len > bytes.length) return null;
    const slice = bytes.subarray(off, off + len), grapheme = slice.toString('utf8');
    if (!Buffer.from(grapheme, 'utf8').equals(slice)) return null;
    off += len;
    row += grapheme;
    if ((i + 1) % cols === 0) {
      const trimmed = row.trim();
      if (trimmed === marker) found = true;
      if (trimmed === 'P13_HISTORY_COMPLETE') historyComplete = true;
      const size = /^(\d{1,3}) (\d{1,3})$/.exec(trimmed);
      if (size) sttySize = { rows: Number(size[1]), cols: Number(size[2]) };
      row = '';
    }
  }
  if (off !== bytes.length) return null;
  return { rows, cols, scrollbackLen, scrollOffset, foundMarker: found, sttySize, historyComplete };
}

function cmtsMarker(bytes, marker) {
  return cmtsSummary(bytes, marker)?.foundMarker === true;
}

export function observeWire() {
  const partial = new Map();
  const workspacePartial = new Map();
  const markerTransfers = new Map();
  const hostChallengeIds = new Map();
  const requestControlRequests = new Map();
  const requestControlReplies = new Map();
  let wireOrdinal = 0;
  const challengeSessions = new Set();
  const acceptedChallengeSessions = new Set();
  const openedSessions = new Set();
  const openedSessionLeaseGenerations = new Map();
  const connectedSessions = new Set();
  const sessionStatuses = new Map();
  const sessionKeys = new Set();
  const profileMutationRequests = new Set();
  const targetOpenRequests = new Set();
  const targetOpenRequestLeaseGenerations = new Map();
  const resizeRequests = new Map();
  const viewportRequests = new Map();
  const closeRequests = new Map();
  const closedSessions = new Set();
  const closedTransferIds = new Set();
  const terminalTransferSessions = new Map();
  const markerSnapshotSessions = new Set();
  const markerAckSessions = new Set();
  const pendingTargetTerminalTransfers = new Map();
  const terminalSurfaceSeen = new Set();
  const terminalReadySessions = new Set();
  const latestSurfaceSequences = new Map();
  const latestAcknowledgedSnapshots = new Map();
  const resizeResults = new Map();
  const viewportResults = new Map();
  const resizeProofs = new Map();
  const historyProofs = new Map();
  let targetSessionKey = null;
  let reopenedSessionKey = null;
  let profileConnectionId = null;
  let profileHost = null;
  let observerError = null;
  const diagnostics = {
    outgoingCommandKinds: Object.fromEntries([...WIRE_COMMAND_KINDS, 'other'].map((kind) => [kind, 0])),
    profileMutationReplyResults: Object.fromEntries([...WIRE_RESULT_KINDS, 'other'].map((kind) => [kind, 0])),
    profileMutationReplyErrors: Object.fromEntries([...WIRE_ERROR_CODES, 'other'].map((kind) => [kind, 0])),
  };
  const counts = { wsResponses: 0, incomingTerminalRecords: 0, outgoingTerminalAcks: 0, markerSnapshots: 0, markerSnapshotAcks: 0, hostKeyChallenges: 0, challengeResponses: 0, sessionOpened: 0, connectedNotifications: 0, terminalSurfaceNotifications: 0, targetTerminalTransfersReassembled: 0, targetTerminalTransfersAcked: 0, resizeRequests: 0, resizeResults: 0, viewportRequests: 0, viewportResults: 0, sessionCloseRequests: 0, sessionCloseResults: 0, reopenedSessions: 0, mutationCommitted: 0, profileMutationCommitted: 0, workspaceSnapshots: 0, profileSnapshots: 0, requestControlRequests: 0, requestControlReplies: 0, controlChangedNotifications: 0 };
  let observedControlChange = null;
  const recoveryControlEvidence = () => {
    const request = requestControlRequests.size === 1 ? [...requestControlRequests.values()][0] : null;
    const reply = request && requestControlReplies.get(request.requestId);
    const change = observedControlChange;
    return {
      requestId: request?.requestId ?? null,
      requestLeaseGeneration: request?.leaseGeneration ?? null,
      replyResult: reply?.result ?? null,
      replyLeaseGeneration: reply?.leaseGeneration ?? null,
      replyError: reply?.error ?? null,
      control: change?.control ?? null,
      controlLeaseGeneration: change?.leaseGeneration ?? null,
      observed: !!request && !!reply && !!change
        && reply.result === 'control_transfer_requested'
        && reply.error === null
        && BigInt(reply.leaseGeneration) === BigInt(change.leaseGeneration)
        && change.gatewayEpoch === request.gatewayEpoch
        && reply.ordinal > request.ordinal
        && change.ordinal > request.ordinal
        && change.control === 'controlled_by_this_browser'
        && BigInt(change.leaseGeneration) > BigInt(request.leaseGeneration),
    };
  };
  const countKind = (counts, allowed, value) => { counts[allowed.includes(value) ? value : 'other']++; };
  const makeSessionKey = (id, generation) => {
    if (typeof id !== 'string' || !id || !['string', 'number'].includes(typeof generation)
        || (typeof generation === 'number' && !Number.isSafeInteger(generation))) return null;
    return `${id}:${String(generation)}`;
  };
  const targetSession = (key) => key !== null && (key === targetSessionKey || key === reopenedSessionKey);
  const failClosed = (reason) => { observerError ??= reason; };
  const addSession = (set, key, label) => {
    if (set.has(key)) return true;
    if (!sessionKeys.has(key) && sessionKeys.size >= MAX_OBSERVER_SESSIONS) {
      failClosed('WIRE observer session bound exceeded');
      return false;
    }
    if (set.size >= MAX_OBSERVER_SESSIONS) {
      failClosed(`WIRE observer ${label} bound exceeded`);
      return false;
    }
    sessionKeys.add(key);
    set.add(key);
    return true;
  };
  const setProfileConnectionId = (id) => {
    if (typeof id !== 'string' && !(typeof id === 'number' && Number.isSafeInteger(id))) {
      failClosed('Profile connection identity was invalid');
      return;
    }
    const normalized = String(id);
    if (profileConnectionId !== null && profileConnectionId !== normalized) {
      failClosed('Profile connection identity changed');
      return;
    }
    profileConnectionId = normalized;
  };
  const targetHasChallenge = () => targetSessionKey !== null && challengeSessions.has(targetSessionKey);
  const targetChallengeAccepted = () => targetSessionKey !== null && acceptedChallengeSessions.has(targetSessionKey);
  const targetConnected = () => targetSessionKey !== null && connectedSessions.has(targetSessionKey);
  const targetMarkerObserved = () => targetSessionKey !== null && markerSnapshotSessions.has(targetSessionKey);
  const targetMarkerAcknowledged = () => targetSessionKey !== null && markerAckSessions.has(targetSessionKey);
  const terminalReadyFor = (key) => observerError === null && targetSession(key)
    && terminalSurfaceSeen.has(key) && terminalReadySessions.has(key);
  const targetTerminalReady = () => terminalReadyFor(targetSessionKey);
  const reopenedTerminalReady = () => terminalReadyFor(reopenedSessionKey);
  const targetSessionClosed = () => observerError === null && targetSessionKey !== null && closedSessions.has(targetSessionKey);
  const reopenedSessionOpened = () => observerError === null && reopenedSessionKey !== null && openedSessions.has(reopenedSessionKey);
  const reopenedConnected = () => observerError === null && reopenedSessionKey !== null && connectedSessions.has(reopenedSessionKey);
  const targetResized = () => observerError === null && targetSessionKey !== null && resizeResults.has(targetSessionKey);
  const targetResizeProof = () => {
    if (observerError !== null || targetSessionKey === null) return false;
    return resizeProofs.has(targetSessionKey);
  };
  const targetHistoryFilled = () => {
    if (observerError !== null || targetSessionKey === null) return false;
    const snapshot = latestAcknowledgedSnapshots.get(targetSessionKey);
    return !!snapshot && snapshot.summary.scrollbackLen > snapshot.summary.rows && snapshot.summary.scrollbackLen <= 1000000
      && snapshot.summary.historyComplete;
  };
  const targetHistoryVisible = () => {
    if (observerError !== null || targetSessionKey === null) return false;
    return historyProofs.has(targetSessionKey);
  };
  const captureResizeProof = (key, snapshot) => {
    const result = resizeResults.get(key);
    if (result && snapshot && snapshot.sequence > result.baseline
        && snapshot.summary.rows === result.rows && snapshot.summary.cols === result.cols
        && snapshot.summary.sttySize?.rows === result.rows && snapshot.summary.sttySize?.cols === result.cols) {
      resizeProofs.set(key, snapshot);
    }
  };
  const captureHistoryProof = (key, snapshot) => {
    const viewport = viewportResults.get(key);
    if (viewport && viewport.offset > 0 && snapshot && snapshot.sequence > viewport.baseline
        && snapshot.summary.scrollOffset > 0 && snapshot.summary.foundMarker) {
      historyProofs.set(key, snapshot);
    }
  };
  const reopenedMarkerObserved = () => observerError === null && reopenedSessionKey !== null && markerSnapshotSessions.has(reopenedSessionKey);
  const reopenedMarkerAcknowledged = () => observerError === null && reopenedSessionKey !== null && markerAckSessions.has(reopenedSessionKey);
  const lifecycleEvidence = () => {
    const resize = targetSessionKey === null ? null : resizeResults.get(targetSessionKey);
    const resizeSnapshot = targetSessionKey === null ? null : resizeProofs.get(targetSessionKey)?.summary;
    const historySnapshot = targetSessionKey === null ? null : historyProofs.get(targetSessionKey)?.summary;
    return {
      initialSessionClosed: targetSessionClosed(),
      reopenedSessionOpened: reopenedSessionOpened(),
      reopenedSessionIdentityChanged: targetSessionKey !== null && reopenedSessionKey !== null && targetSessionKey !== reopenedSessionKey,
      reopenedConnected: reopenedConnected(),
      reopenedTerminalReady: reopenedTerminalReady(),
      reopenedMarkerObserved: reopenedMarkerObserved(),
      reopenedMarkerAcknowledged: reopenedMarkerAcknowledged(),
      resizeResult: resize ? { rows: resize.rows, cols: resize.cols } : null,
      resizeSnapshot: resizeSnapshot ? { rows: resizeSnapshot.rows, cols: resizeSnapshot.cols, sttyRows: resizeSnapshot.sttySize?.rows ?? null, sttyCols: resizeSnapshot.sttySize?.cols ?? null } : null,
      historySnapshot: historySnapshot ? { rows: historySnapshot.rows, scrollbackLen: historySnapshot.scrollbackLen, scrollOffset: historySnapshot.scrollOffset, markerVisible: historySnapshot.foundMarker } : null,
      resizeViewportResults: counts.resizeResults,
      viewportResults: counts.viewportResults,
      closeResults: counts.sessionCloseResults,
      staleFrameAfterClose: observerError === 'Terminal data arrived after the exact session was closed' || observerError === 'Terminal surface arrived after the exact session was closed',
    };
  };
  const targetProofReady = () => observerError === null
    && targetSessionKey !== null
    && openedSessions.has(targetSessionKey)
    && targetHasChallenge()
    && targetChallengeAccepted()
    && targetConnected()
    && targetMarkerObserved()
    && targetMarkerAcknowledged();
  return {
    counts,
    diagnostics,
    buffers: 0,
    get observerError() { return observerError; },
    get profileConnectionId() { return profileConnectionId; },
    get profileHost() { return profileHost; },
    get targetSessionKey() { return targetSessionKey; },
    get reopenedSessionKey() { return reopenedSessionKey; },
    sessionLiveness(key) { return { status: sessionStatuses.get(key) ?? null, closed: closedSessions.has(key) }; },
    get recoveryControlEvidence() { return recoveryControlEvidence(); },
    hasRecoveryControlClaim: () => recoveryControlEvidence().observed,
    hasTargetSessionLease(leaseGeneration) {
      return targetSessionKey !== null && openedSessionLeaseGenerations.get(targetSessionKey) === String(leaseGeneration);
    },
    hasTargetChallenge: targetHasChallenge,
    hasTargetChallengeAccepted: targetChallengeAccepted,
    hasTargetConnected: targetConnected,
    hasTargetTerminalReady: targetTerminalReady,
    hasTargetResized: targetResized,
    hasTargetResizeProof: targetResizeProof,
    hasTargetHistoryFilled: targetHistoryFilled,
    hasTargetHistoryVisible: targetHistoryVisible,
    hasTargetSessionClosed: targetSessionClosed,
    hasReopenedSession: reopenedSessionOpened,
    hasReopenedConnected: reopenedConnected,
    hasReopenedTerminalReady: reopenedTerminalReady,
    hasReopenedMarker: reopenedMarkerObserved,
    hasReopenedMarkerAck: reopenedMarkerAcknowledged,
    lifecycleEvidence,
    hasTargetMarker: targetMarkerObserved,
    hasTargetMarkerAck: targetMarkerAcknowledged,
    isProofReady: targetProofReady,
    failClosed,
    assertHealthy() { if (observerError) throw new Error(observerError); },
    push(direction, data, marker) {
      if (observerError) return;
      for (const table of [partial, workspacePartial]) {
        for (const [id, value] of table) {
          if (Date.now() - value.createdAt > 30000) { this.buffers = Math.max(0, this.buffers - value.bytes); table.delete(id); }
        }
      }
      const frame = Buffer.from(data, 'base64'); const r = decodeCmw2(frame); if (!r) return;
      if (direction === 'in' && r.kind === 7 && (r.flag === 0 || r.flag === 1)) {
        if (!r.count || r.count > 64 || r.index >= r.count || r.total > MAX_TERMINAL_TRANSFER || r.flag !== (r.index + 1 === r.count ? 1 : 0) || r.count !== Math.max(1, Math.ceil(r.total / (256 * 1024))) || r.body.length !== (r.index + 1 === r.count ? r.total - (256 * 1024) * (r.count - 1) : 256 * 1024)) return;
        let p = workspacePartial.get(r.id);
        if (!p) { if (workspacePartial.size >= 2) { failClosed('WIRE workspace reassembly bound exceeded'); return; } const chunks = new Array(r.count).fill(null); p = { count: r.count, total: r.total, chunks, bytes: 0, createdAt: Date.now() }; workspacePartial.set(r.id, p); }
        if (p.count !== r.count || p.total !== r.total || p.chunks[r.index]) return;
        p.chunks[r.index] = r.body; p.bytes += r.body.length; this.buffers += r.body.length;
        if (p.bytes > MAX_TERMINAL_TRANSFER || this.buffers > MAX_OBSERVER_BUFFER) { failClosed('WIRE observer buffer bound exceeded'); workspacePartial.delete(r.id); this.buffers = Math.max(0, this.buffers - p.bytes); return; }
        if (p.chunks.every(Boolean)) {
          try {
            const body = Buffer.concat(p.chunks, p.bytes);
            if (body.length === p.total) {
              const json = body.toString('utf8');
              if (!Buffer.from(json, 'utf8').equals(body)) throw new Error('invalid UTF-8');
              const dto = JSON.parse(json);
              if (dto?.workspace && Array.isArray(dto.workspace.connections)) {
                this.counts.workspaceSnapshots++;
                const profile = dto.workspace.connections.find((connection) => connection?.name === this.profileName);
                if (profile) {
                  this.counts.profileSnapshots++; setProfileConnectionId(profile.id);
                  const host = profile.settings?.type === 'ssh' ? profile.settings.value?.host : null;
                  if (typeof host !== 'string' || !host.trim() || /[\s/\\]/.test(host) || host.length > 253) failClosed('Saved SSH profile host was invalid');
                  else profileHost = host.toLowerCase();
                }
              }
            }
          } catch {}
          this.buffers = Math.max(0, this.buffers - p.bytes);
          workspacePartial.delete(r.id);
        }
      }
        if (direction === 'in' && r.kind === 8 && (r.flag === 0 || r.flag === 1)) {
        this.counts.incomingTerminalRecords++;
        if (closedTransferIds.has(r.id)) { failClosed('Terminal data arrived after the exact session was closed'); return; }
        if (!r.count || r.count > 256 || r.index >= r.count || r.total > MAX_TERMINAL_TRANSFER || r.flag !== (r.index + 1 === r.count ? 1 : 0) || r.count !== Math.max(1, Math.ceil(r.total / (64 * 1024))) || r.body.length !== (r.index + 1 === r.count ? r.total - (64 * 1024) * (r.count - 1) : 64 * 1024)) return;
        let p = partial.get(r.id);
        if (!p) { if (partial.size >= 2) { failClosed('WIRE terminal reassembly bound exceeded'); return; } const chunks = new Array(r.count).fill(null); p = { count: r.count, total: r.total, chunks, bytes: 0, createdAt: Date.now() }; partial.set(r.id, p); }
        if (p.count !== r.count || p.total !== r.total || p.chunks[r.index]) return;
        p.chunks[r.index] = r.body; p.bytes += r.body.length; this.buffers += r.body.length;
        if (p.bytes > MAX_TERMINAL_TRANSFER || this.buffers > MAX_OBSERVER_BUFFER) { failClosed('WIRE observer buffer bound exceeded'); partial.delete(r.id); this.buffers = Math.max(0, this.buffers - p.bytes); return; }
        if (p.chunks.every(Boolean)) {
          const joined = Buffer.concat(p.chunks, p.bytes);
          const binding = terminalTransferSessions.get(r.id);
          const summary = joined.length === p.total ? cmtsSummary(joined, marker) : null;
          if (summary && binding && targetSession(binding.sessionKey) && summary.foundMarker) {
            const retainedForSession = [...markerTransfers.values()].filter((key) => key === binding.sessionKey).length;
            if ((markerTransfers.size >= MAX_RETAINED_TRANSFERS || retainedForSession >= MAX_RETAINED_TRANSFERS_PER_SESSION) && !markerTransfers.has(r.id)) failClosed('WIRE marker transfer bound exceeded');
            else if (markerTransfers.has(r.id) && markerTransfers.get(r.id) !== binding.sessionKey) failClosed('WIRE marker transfer identity changed');
            else {
              this.counts.markerSnapshots++;
              addSession(markerSnapshotSessions, binding.sessionKey, 'marker snapshot session');
              markerTransfers.set(r.id, binding.sessionKey);
            }
          }
          if (summary && binding && targetSession(binding.sessionKey) && !closedSessions.has(binding.sessionKey)) {
            const retainedForSession = [...pendingTargetTerminalTransfers.values()].filter((pending) => pending.sessionKey === binding.sessionKey).length;
            if (retainedForSession >= MAX_RETAINED_TRANSFERS_PER_SESSION && !pendingTargetTerminalTransfers.has(r.id)) failClosed('WIRE target terminal readiness bound exceeded');
            else if (!pendingTargetTerminalTransfers.has(r.id)) {
              pendingTargetTerminalTransfers.set(r.id, { sessionKey: binding.sessionKey, sequence: binding.sequence, summary });
              if (binding.sessionKey === targetSessionKey) this.counts.targetTerminalTransfersReassembled++;
            }
          }
          terminalTransferSessions.delete(r.id);
          this.buffers = Math.max(0, this.buffers - p.bytes); partial.delete(r.id);
        }
      }
      if (direction === 'out' && r.kind === 8 && r.flag === 4) {
        this.counts.outgoingTerminalAcks++;
        if (closedTransferIds.has(r.id)) { failClosed('Terminal ACK arrived after the exact session was closed'); return; }
        const pending = pendingTargetTerminalTransfers.get(r.id);
        if (pending) {
          pendingTargetTerminalTransfers.delete(r.id);
          terminalReadySessions.add(pending.sessionKey);
          const prior = latestAcknowledgedSnapshots.get(pending.sessionKey);
          if (!prior || pending.sequence > prior.sequence) {
            const snapshot = { sequence: pending.sequence, summary: pending.summary };
            latestAcknowledgedSnapshots.set(pending.sessionKey, snapshot);
            captureResizeProof(pending.sessionKey, snapshot);
            captureHistoryProof(pending.sessionKey, snapshot);
          }
          if (pending.sessionKey === targetSessionKey) this.counts.targetTerminalTransfersAcked++;
        }
        const key = markerTransfers.get(r.id);
        if (key) {
          markerTransfers.delete(r.id);
          this.counts.markerSnapshotAcks++;
          addSession(markerAckSessions, key, 'marker ACK session');
        }
      }
    },
    pushText(direction, payload) {
      if (observerError) return;
      if (typeof payload !== 'string' || payload.length > 1024 * 1024) { failClosed('WIRE control message bound exceeded'); return; }
      let value; try { value = JSON.parse(payload); } catch { return; }
      const envelopes = Array.isArray(value) ? value : [value];
      for (const envelope of envelopes) {
        if (!envelope || typeof envelope !== 'object') continue;
        const requestId = typeof envelope.request_id === 'string' ? envelope.request_id : null;
        if (direction === 'out' && typeof envelope.command?.type === 'string') {
          countKind(diagnostics.outgoingCommandKinds, WIRE_COMMAND_KINDS, envelope.command.type);
        }
        if (direction === 'out' && requestId && envelope.command?.type === 'request_control') {
          if (requestControlRequests.size >= 1 || requestControlRequests.has(requestId)
              || typeof envelope.lease_generation !== 'string' || !/^\d{1,20}$/.test(envelope.lease_generation)
              || typeof envelope.gateway_epoch !== 'string') {
            failClosed('WIRE request_control identity or bound was invalid');
          } else {
            requestControlRequests.set(requestId, { requestId, leaseGeneration: envelope.lease_generation, gatewayEpoch: envelope.gateway_epoch, ordinal: ++wireOrdinal });
            this.counts.requestControlRequests++;
          }
        }
        if (direction === 'in' && requestId && requestControlRequests.has(requestId)) {
          const request = requestControlRequests.get(requestId);
          if (requestControlReplies.has(requestId)) {
            failClosed('WIRE request_control received a duplicate reply');
          } else if (envelope.gateway_epoch !== request.gatewayEpoch
              || typeof envelope.lease_generation !== 'string' || !/^\d{1,20}$/.test(envelope.lease_generation)) {
            failClosed('WIRE request_control reply identity was invalid');
          } else if (envelope.result?.type === 'control_transfer_requested' || envelope.error) {
            requestControlReplies.set(requestId, {
              result: envelope.result?.type ?? null,
              leaseGeneration: typeof envelope.lease_generation === 'string' ? envelope.lease_generation : null,
              error: envelope.error?.code ?? null,
              ordinal: ++wireOrdinal,
            });
            this.counts.requestControlReplies++;
          }
        }
        if (direction === 'in' && envelope.notification?.type === 'control_changed') {
          const control = envelope.notification.control;
          const generation = envelope.lease_generation;
          if (typeof generation !== 'string' || !/^\d{1,20}$/.test(generation)
              || !['available', 'controlled_by_this_browser', 'read_only_other_browser'].includes(control)) {
            failClosed('WIRE ControlChanged authority state was invalid');
          } else {
            observedControlChange = { control, leaseGeneration: generation, gatewayEpoch: envelope.gateway_epoch, ordinal: ++wireOrdinal };
            this.counts.controlChangedNotifications++;
          }
        }
        const commandSessionKey = makeSessionKey(envelope.session_id, envelope.session_generation);
        if (direction === 'out' && requestId && targetSession(commandSessionKey)) {
          if (envelope.command?.type === 'resize_session') {
            if (resizeRequests.size >= MAX_OBSERVER_SESSIONS && !resizeRequests.has(requestId)) failClosed('WIRE resize request bound exceeded');
            else {
              resizeRequests.set(requestId, { sessionKey: commandSessionKey, baseline: latestSurfaceSequences.get(commandSessionKey) ?? 0n });
              this.counts.resizeRequests++;
            }
          } else if (envelope.command?.type === 'set_viewport' && Number.isSafeInteger(envelope.command.offset) && envelope.command.offset >= 0) {
            if (viewportRequests.size >= MAX_OBSERVER_SESSIONS && !viewportRequests.has(requestId)) failClosed('WIRE viewport request bound exceeded');
            else {
              viewportRequests.set(requestId, { sessionKey: commandSessionKey, offset: envelope.command.offset, baseline: latestSurfaceSequences.get(commandSessionKey) ?? 0n });
              this.counts.viewportRequests++;
            }
          } else if (envelope.command?.type === 'close_session') {
            if (closeRequests.size >= MAX_OBSERVER_SESSIONS && !closeRequests.has(requestId)) failClosed('WIRE session close request bound exceeded');
            else {
              closeRequests.set(requestId, { sessionKey: commandSessionKey });
              this.counts.sessionCloseRequests++;
            }
          }
        }
        if (direction === 'out' && requestId && envelope.command?.type === 'mutate'
            && envelope.command.operation?.type === 'upsert_connection'
            && envelope.command.operation.value?.name === this.profileName) {
          if (profileMutationRequests.size >= MAX_OBSERVER_SESSIONS && !profileMutationRequests.has(requestId)) failClosed('WIRE profile mutation bound exceeded');
          else profileMutationRequests.add(requestId);
        }
        if (direction === 'in' && requestId && profileMutationRequests.has(requestId)) {
          if (typeof envelope.result?.type === 'string') countKind(diagnostics.profileMutationReplyResults, WIRE_RESULT_KINDS, envelope.result.type);
          if (typeof envelope.error?.code === 'string') countKind(diagnostics.profileMutationReplyErrors, WIRE_ERROR_CODES, envelope.error.code);
          if (envelope.result?.type === 'mutation_committed' && envelope.result.result?.type === 'connection_id') {
            profileMutationRequests.delete(requestId);
            this.counts.profileMutationCommitted++;
            setProfileConnectionId(envelope.result.result.id);
          } else if (envelope.result || envelope.error) profileMutationRequests.delete(requestId);
        }
        if (direction === 'in' && requestId && resizeRequests.has(requestId)) {
          const request = resizeRequests.get(requestId);
          resizeRequests.delete(requestId);
          if (envelope.result?.type === 'session_resized'
              && Number.isInteger(envelope.result.cols) && Number.isInteger(envelope.result.rows)) {
            resizeResults.set(request.sessionKey, { cols: envelope.result.cols, rows: envelope.result.rows, baseline: request.baseline });
            captureResizeProof(request.sessionKey, latestAcknowledgedSnapshots.get(request.sessionKey));
            this.counts.resizeResults++;
          }
        }
        if (direction === 'in' && requestId && viewportRequests.has(requestId)) {
          const request = viewportRequests.get(requestId);
          viewportRequests.delete(requestId);
          if (envelope.result?.type === 'viewport_set') {
            viewportResults.set(request.sessionKey, { offset: request.offset, baseline: request.baseline });
            captureHistoryProof(request.sessionKey, latestAcknowledgedSnapshots.get(request.sessionKey));
            this.counts.viewportResults++;
          }
        }
        if (direction === 'in' && requestId && closeRequests.has(requestId)) {
          const request = closeRequests.get(requestId);
          closeRequests.delete(requestId);
          if (envelope.result?.type === 'session_closed') {
            if (closedSessions.size >= MAX_OBSERVER_SESSIONS && !closedSessions.has(request.sessionKey)) failClosed('WIRE closed session bound exceeded');
            else {
              closedSessions.add(request.sessionKey);
              sessionStatuses.set(request.sessionKey, 'closed');
              for (const [transferId, binding] of terminalTransferSessions) {
                if (binding.sessionKey === request.sessionKey && closedTransferIds.size < MAX_RETAINED_TRANSFERS) closedTransferIds.add(transferId);
              }
              for (const [transferId, pending] of pendingTargetTerminalTransfers) {
                if (pending.sessionKey === request.sessionKey && closedTransferIds.size < MAX_RETAINED_TRANSFERS) closedTransferIds.add(transferId);
              }
              this.counts.sessionCloseResults++;
            }
          }
        }
        if (direction === 'out' && requestId && envelope.command?.type === 'open_session'
            && profileConnectionId !== null && envelope.command.target?.type === 'saved'
            && String(envelope.command.target.connection_id) === profileConnectionId) {
          if (targetOpenRequests.size >= MAX_OBSERVER_SESSIONS && !targetOpenRequests.has(requestId)) failClosed('WIRE target open request bound exceeded');
          else if (typeof envelope.lease_generation !== 'string' || !/^\d{1,20}$/.test(envelope.lease_generation)) failClosed('WIRE target open lease generation was invalid');
          else {
            targetOpenRequests.add(requestId);
            targetOpenRequestLeaseGenerations.set(requestId, envelope.lease_generation);
          }
        }
        if (direction === 'in' && requestId && targetOpenRequests.has(requestId)
            && envelope.result?.type === 'session_opened') {
          targetOpenRequests.delete(requestId);
          const openLeaseGeneration = targetOpenRequestLeaseGenerations.get(requestId);
          targetOpenRequestLeaseGenerations.delete(requestId);
          const opened = envelope.result.value;
          const key = makeSessionKey(opened?.id, opened?.generation);
          if (!key || opened.kind !== 'ssh' || !addSession(openedSessions, key, 'opened session')) {
            if (!observerError) failClosed('Target SSH open result was invalid');
          } else if (targetSessionKey === null) {
            targetSessionKey = key;
            if (['connecting', 'connected', 'disconnected', 'exited', 'failed'].includes(opened.status?.type)) sessionStatuses.set(key, opened.status.type);
            openedSessionLeaseGenerations.set(key, openLeaseGeneration);
            this.counts.sessionOpened++;
          } else if (targetSessionKey !== key && reopenedSessionKey === null && closedSessions.has(targetSessionKey)) {
            if (key === targetSessionKey) failClosed('Reopened SSH session did not advance its generation');
            else {
              reopenedSessionKey = key;
              if (['connecting', 'connected', 'disconnected', 'exited', 'failed'].includes(opened.status?.type)) sessionStatuses.set(key, opened.status.type);
              openedSessionLeaseGenerations.set(key, openLeaseGeneration);
              this.counts.reopenedSessions++;
              this.counts.sessionOpened++;
            }
          } else {
            failClosed('Unexpected additional SSH session opened for the target profile');
          }
        }
      }
      const visit = (item) => {
        if (!item || typeof item !== 'object' || observerError) return;
        if (item.type === 'challenge_issued' && item.challenge?.kind?.type === 'ssh_host'
            && typeof item.challenge.challenge_id === 'string' && typeof item.challenge.session_id === 'string') {
          const key = makeSessionKey(item.challenge.session_id, item.challenge.session_generation);
          if (!key) { failClosed('SSH host challenge identity was invalid'); return; }
          if (key === reopenedSessionKey) { failClosed('Reopened SSH session unexpectedly required host-key verification'); return; }
          if (hostChallengeIds.size >= MAX_OBSERVER_SESSIONS && !hostChallengeIds.has(item.challenge.challenge_id)) { failClosed('WIRE host challenge bound exceeded'); return; }
          if (!addSession(challengeSessions, key, 'challenge session')) return;
          const prior = hostChallengeIds.get(item.challenge.challenge_id);
          if (prior && prior.sessionKey !== key) { failClosed('Host challenge identity changed'); return; }
          hostChallengeIds.set(item.challenge.challenge_id, { sessionKey: key, accepted: prior?.accepted ?? false });
          this.counts.hostKeyChallenges++;
        }
        if (direction === 'in' && item.type === 'session_changed') {
          const key = makeSessionKey(item.session_id, item.session_generation);
          const status = item.status?.type;
          if (!key || !['connecting', 'connected', 'disconnected', 'exited', 'failed'].includes(status)) failClosed('SSH session status identity was invalid');
          else if (sessionStatuses.size >= MAX_OBSERVER_SESSIONS && !sessionStatuses.has(key)) failClosed('WIRE observer session bound exceeded');
          else if (closedSessions.has(key) && status === 'connected') failClosed('Closed SSH session received a connected status');
          else {
            const prior = sessionStatuses.get(key);
            if (['disconnected', 'exited', 'failed'].includes(prior) && status === 'connected') failClosed('SSH terminal session state changed back to connected');
            sessionStatuses.set(key, status);
            if (status === 'connected' && addSession(connectedSessions, key, 'connected session')) this.counts.connectedNotifications++;
          }
        }
        if (direction === 'in' && item.type === 'session_failed') {
          const key = makeSessionKey(item.session_id, item.session_generation);
          if (!key) failClosed('SSH failed-session identity was invalid');
          else if (sessionStatuses.size >= MAX_OBSERVER_SESSIONS && !sessionStatuses.has(key)) failClosed('WIRE observer session bound exceeded');
          else sessionStatuses.set(key, 'failed');
        }
        if (direction === 'in' && item.type === 'terminal_surface' && typeof item.transfer_id === 'string'
            && typeof item.session_id === 'string') {
          const key = makeSessionKey(item.session_id, item.session_generation);
          const id = item.transfer_id.replaceAll('-', '').toLowerCase();
          if (!key) { failClosed('Terminal surface identity was invalid'); return; }
          if (closedSessions.has(key)) { failClosed('Terminal surface arrived after the exact session was closed'); return; }
          if (targetSession(key) && openedSessions.has(key) && typeof item.surface_sequence === 'string' && /^\d{1,20}$/.test(item.surface_sequence)) {
            const sequence = BigInt(item.surface_sequence);
            const previousSequence = latestSurfaceSequences.get(key);
            const priorBinding = terminalTransferSessions.get(id);
            if (previousSequence !== undefined && sequence <= previousSequence && (!priorBinding || priorBinding.sessionKey !== key || priorBinding.sequence !== sequence)) {
              failClosed('Target terminal surface sequence did not advance'); return;
            }
            if (priorBinding && (priorBinding.sessionKey !== key || priorBinding.sequence !== sequence)) { failClosed('Terminal transfer binding changed'); return; }
            const retainedForSession = [...terminalTransferSessions.values()].filter((binding) => binding.sessionKey === key).length;
            if ((terminalTransferSessions.size >= MAX_RETAINED_TRANSFERS || retainedForSession >= MAX_RETAINED_TRANSFERS_PER_SESSION) && !terminalTransferSessions.has(id)) { failClosed('WIRE terminal transfer binding bound exceeded'); return; }
            terminalTransferSessions.set(id, { sessionKey: key, sequence });
            terminalSurfaceSeen.add(key);
            latestSurfaceSequences.set(key, sequence);
            this.counts.terminalSurfaceNotifications++;
          }
        }
        if (direction === 'out' && item.type === 'respond_challenge' && item.response?.type === 'accept_ssh_host_key'
            && typeof item.challenge_id === 'string' && hostChallengeIds.has(item.challenge_id)) {
          const challenge = hostChallengeIds.get(item.challenge_id);
          if (!challenge.accepted) {
            challenge.accepted = true;
            addSession(acceptedChallengeSessions, challenge.sessionKey, 'accepted challenge session');
            this.counts.challengeResponses++;
          }
        }
        if (item.type === 'mutation_committed') this.counts.mutationCommitted++;
        for (const child of Object.values(item)) if (child && typeof child === 'object') visit(child);
      };
      for (const envelope of envelopes) visit(envelope);
    },
  };
}

function parseActions(json, marker, flow) {
  const list = JSON.parse(json);
  if (!Array.isArray(list) || list.length < 1 || list.length > 128) throw new Error('actions file must have 1..128 steps');
  const actions = list.map((a) => {
    if (!a || typeof a !== 'object') throw new Error('invalid action');
    if (a.type === 'click' && [1, 2].includes(a.clickCount ?? 1) && Number.isFinite(a.x) && Number.isFinite(a.y) && a.x >= 0 && a.y >= 0) return a;
    if (a.type === 'text' && typeof a.value === 'string' && a.value.length <= 256) return a;
    if (a.type === 'profile-name') return { type: 'profile-name' };
    if (a.type === 'command-marker') return { type: 'command-marker' };
    if (['reopened-command-marker', 'terminal-size-report', 'terminal-history-fill', 'recovery-password', 'recovery-login', 'recovery-command-marker', 'network-offline', 'network-online', 'fixture-transport-cut', 'reload-application'].includes(a.type)) return { type: a.type };
    if (a.type === 'request-control-click' && Number.isFinite(a.x) && Number.isFinite(a.y) && a.x >= 0 && a.y >= 0) return a;
    if (a.type === 'key' && ['ENTER', 'TAB', 'ESCAPE', 'BACKSPACE', 'CTRL+A'].includes(a.key)) return a;
    if (a.type === 'resize-viewport' && Number.isInteger(a.width) && a.width >= 640 && a.width <= 2560 && Number.isInteger(a.height) && a.height >= 480 && a.height <= 1600) return a;
    if (a.type === 'wheel' && Number.isFinite(a.x) && a.x >= 0 && a.x <= 10000 && Number.isFinite(a.y) && a.y >= 0 && a.y <= 10000 && Number.isInteger(a.deltaY) && a.deltaY !== 0 && Math.abs(a.deltaY) <= 2000) return a;
    if (a.type === 'wait' && Number.isInteger(a.ms) && a.ms >= 50 && a.ms <= 30000) return a;
    if (a.type === 'screenshot' && typeof a.name === 'string' && /^[a-z0-9-]{1,32}$/.test(a.name)) return a;
    if (a.type === 'wait-for' && ['profile-save-committed', 'profile-published', 'session-opened', 'host-key-challenge', 'challenge-accepted', 'session-connected', 'terminal-ready', 'terminal-marker', 'terminal-ack', 'session-resized', 'resize-proof', 'history-produced', 'history-visible', 'session-closed', 'reopened-session', 'reopened-connected', 'reopened-terminal-ready', 'reopened-terminal-marker', 'reopened-terminal-ack', 'transport-disconnected', 'login-form-visible', 'workspace-reloaded', 'recovery-control-granted', 'recovery-session-opened', 'recovery-connected', 'recovery-terminal-ready', 'recovery-terminal-marker', 'recovery-terminal-ack'].includes(a.condition) && Number.isInteger(a.timeoutMs) && a.timeoutMs >= 1000 && a.timeoutMs <= 120000) return a;
    throw new Error('step must be click, request-control-click, text, profile-name, command-marker, key, wait, screenshot, or wait-for');
  });
  const conditions = actions.filter((a) => a.type === 'wait-for').map((a) => a.condition);
  for (const condition of ['profile-save-committed', 'profile-published', 'session-opened', 'host-key-challenge', 'challenge-accepted', 'session-connected', 'terminal-ready', 'terminal-marker', 'terminal-ack', 'session-resized', 'resize-proof', 'history-produced', 'history-visible', 'session-closed', 'reopened-session', 'reopened-connected', 'reopened-terminal-ready', 'reopened-terminal-marker', 'reopened-terminal-ack']) {
    if (!conditions.includes(condition)) throw new Error(`actions file must wait for ${condition}`);
  }
  if (!actions.some((a) => a.type === 'profile-name') || !actions.some((a) => a.type === 'command-marker') || !actions.some((a) => a.type === 'key' && a.key === 'ENTER')) throw new Error('actions file must create a named SSH profile through the UI and send the marker command');
  if (!actions.some((a) => a.type === 'screenshot' && a.name === 'host-key-challenge') || !actions.some((a) => a.type === 'screenshot' && a.name === 'terminal-marker')) throw new Error('actions file must capture host-key challenge and terminal output screenshots');
  const connectedWait = actions.findIndex((a) => a.type === 'wait-for' && a.condition === 'session-connected');
  const position = (predicate) => actions.findIndex(predicate);
  const terminalReadyWait = position((a) => a.type === 'wait-for' && a.condition === 'terminal-ready');
  const challengeWait = position((a) => a.type === 'wait-for' && a.condition === 'host-key-challenge');
  const openedWait = position((a) => a.type === 'wait-for' && a.condition === 'session-opened');
  const challengeShot = position((a) => a.type === 'screenshot' && a.name === 'host-key-challenge');
  const acceptedWait = position((a) => a.type === 'wait-for' && a.condition === 'challenge-accepted');
  const profileName = position((a) => a.type === 'profile-name');
  const profileCommit = position((a) => a.type === 'wait-for' && a.condition === 'profile-save-committed');
  const profilePublished = position((a) => a.type === 'wait-for' && a.condition === 'profile-published');
  const command = position((a) => a.type === 'command-marker');
  const markerWait = position((a) => a.type === 'wait-for' && a.condition === 'terminal-marker');
  const ackWait = position((a) => a.type === 'wait-for' && a.condition === 'terminal-ack');
  const outputShot = position((a) => a.type === 'screenshot' && a.name === 'terminal-marker');
  const sessionResized = position((a) => a.type === 'wait-for' && a.condition === 'session-resized');
  const resizeAction = position((a) => a.type === 'resize-viewport');
  const sizeReport = position((a) => a.type === 'terminal-size-report');
  const resizeProof = position((a) => a.type === 'wait-for' && a.condition === 'resize-proof');
  const resizeShot = position((a) => a.type === 'screenshot' && a.name === 'resize-proof');
  const historyFill = position((a) => a.type === 'terminal-history-fill');
  const historyProduced = position((a) => a.type === 'wait-for' && a.condition === 'history-produced');
  const wheel = position((a) => a.type === 'wheel');
  const historyVisible = position((a) => a.type === 'wait-for' && a.condition === 'history-visible');
  const historyShot = position((a) => a.type === 'screenshot' && a.name === 'history-viewport');
  const closeClick = actions.findIndex((a, i) => i > historyShot && i < actions.findIndex((b) => b.type === 'wait-for' && b.condition === 'session-closed') && a.type === 'click');
  const sessionClosed = position((a) => a.type === 'wait-for' && a.condition === 'session-closed');
  const closeShot = position((a) => a.type === 'screenshot' && a.name === 'session-closed');
  const reopenClick = actions.findIndex((a, i) => i > closeShot && a.type === 'click' && (a.clickCount ?? 1) === 2);
  const reopened = position((a) => a.type === 'wait-for' && a.condition === 'reopened-session');
  const reopenedConnectedAt = position((a) => a.type === 'wait-for' && a.condition === 'reopened-connected');
  const reopenedReadyAt = position((a) => a.type === 'wait-for' && a.condition === 'reopened-terminal-ready');
  const reopenedCommand = position((a) => a.type === 'reopened-command-marker');
  const enterAfter = (index) => actions.findIndex((a, i) => i > index && a.type === 'key' && a.key === 'ENTER');
  const firstEnter = enterAfter(command);
  const sizeEnter = enterAfter(sizeReport);
  const historyEnter = enterAfter(historyFill);
  const reopenedEnter = enterAfter(reopenedCommand);
  const reopenedMarkerAt = position((a) => a.type === 'wait-for' && a.condition === 'reopened-terminal-marker');
  const reopenedAckAt = position((a) => a.type === 'wait-for' && a.condition === 'reopened-terminal-ack');
  const reopenedShot = position((a) => a.type === 'screenshot' && a.name === 'reopened-marker');
  if (!(profileName < profileCommit && profileCommit < profilePublished && profilePublished < openedWait && openedWait < challengeWait && challengeWait < challengeShot && challengeShot < acceptedWait && acceptedWait < connectedWait && connectedWait < terminalReadyWait && terminalReadyWait < command && command < firstEnter && firstEnter < markerWait && markerWait < ackWait && ackWait < outputShot && outputShot < resizeAction && resizeAction < sessionResized && sessionResized < sizeReport && sizeReport < sizeEnter && sizeEnter < resizeProof && resizeProof < resizeShot && resizeShot < historyFill && historyFill < historyEnter && historyEnter < historyProduced && historyProduced < wheel && wheel < historyVisible && historyVisible < historyShot && historyShot < closeClick && closeClick < sessionClosed && sessionClosed < closeShot && closeShot < reopenClick && reopenClick < reopened && reopened < reopenedConnectedAt && reopenedConnectedAt < reopenedReadyAt && reopenedReadyAt < reopenedCommand && reopenedCommand < reopenedEnter && reopenedEnter < reopenedMarkerAt && reopenedMarkerAt < reopenedAckAt && reopenedAckAt < reopenedShot)) throw new Error('actions file SSH lifecycle stages are out of order');
  if (actions.slice(connectedWait + 1, historyShot + 1).some((a) => a.type === 'click')) throw new Error('Do not click between initial session focus and the terminal history scroll');
  const recoveryActions = actions.filter((a) => ['network-offline', 'network-online', 'fixture-transport-cut', 'reload-application', 'recovery-password', 'recovery-login', 'request-control-click', 'recovery-command-marker'].includes(a.type));
  const recoveryConditions = ['transport-disconnected', 'login-form-visible', 'workspace-reloaded', 'recovery-control-granted', 'recovery-session-opened', 'recovery-connected', 'recovery-terminal-ready', 'recovery-terminal-marker', 'recovery-terminal-ack'];
  if (flow === 'ssh-recovery') {
    const networkOfflineActions = actions.filter((a) => a.type === 'network-offline');
    const fixtureCutActions = actions.filter((a) => a.type === 'fixture-transport-cut');
    const networkOnlineActions = actions.filter((a) => a.type === 'network-online');
    if (recoveryConditions.some((condition) => !conditions.includes(condition))
        || networkOfflineActions.length + fixtureCutActions.length !== 1
        || networkOnlineActions.length !== networkOfflineActions.length
        || recoveryActions.length !== (networkOfflineActions.length ? 7 : 6)) {
      throw new Error('ssh-recovery flow must select exactly one transport-cut mode and include the trusted control request and complete fresh-session recovery stages');
    }
    const recoveryLoss = position((a) => a.type === 'network-offline' || a.type === 'fixture-transport-cut');
    const disconnected = position((a) => a.type === 'wait-for' && a.condition === 'transport-disconnected');
    const online = position((a) => a.type === 'network-online');
    const disconnectedShot = position((a) => a.type === 'screenshot' && a.name === 'transport-disconnected');
    const loginVisible = position((a) => a.type === 'wait-for' && a.condition === 'login-form-visible');
    const reloadAction = position((a) => a.type === 'reload-application');
    const recoveryPassword = position((a) => a.type === 'recovery-password');
    const recoveryLogin = position((a) => a.type === 'recovery-login');
    const workspaceReloaded = position((a) => a.type === 'wait-for' && a.condition === 'workspace-reloaded');
    const recoveryWorkspaceShot = position((a) => a.type === 'screenshot' && a.name === 'recovery-workspace');
    const requestControlClick = position((a) => a.type === 'request-control-click');
    const controlGranted = position((a) => a.type === 'wait-for' && a.condition === 'recovery-control-granted');
    const controlGrantedShot = position((a) => a.type === 'screenshot' && a.name === 'recovery-control-granted');
    const recoveryOpenClick = actions.findIndex((a, i) => i > controlGrantedShot && a.type === 'click' && (a.clickCount ?? 1) === 2);
    const recoveryOpened = position((a) => a.type === 'wait-for' && a.condition === 'recovery-session-opened');
    const recoveryConnected = position((a) => a.type === 'wait-for' && a.condition === 'recovery-connected');
    const recoveryReady = position((a) => a.type === 'wait-for' && a.condition === 'recovery-terminal-ready');
    const recoveryCommand = position((a) => a.type === 'recovery-command-marker');
    const recoveryEnter = enterAfter(recoveryCommand);
    const recoveryMarker = position((a) => a.type === 'wait-for' && a.condition === 'recovery-terminal-marker');
    const recoveryAck = position((a) => a.type === 'wait-for' && a.condition === 'recovery-terminal-ack');
    const recoveryShot = position((a) => a.type === 'screenshot' && a.name === 'recovery-marker');
    const cdpOfflineMode = networkOfflineActions.length === 1;
    const recoveryOrderOkay = cdpOfflineMode
      ? disconnectedShot < online && online < reloadAction
      : disconnectedShot < reloadAction && online === -1;
    if (!(recoveryLoss > reopenedShot && recoveryLoss < disconnected && disconnected < disconnectedShot && recoveryOrderOkay && reloadAction < loginVisible && loginVisible < recoveryPassword && recoveryPassword < recoveryLogin && recoveryLogin < workspaceReloaded && workspaceReloaded < recoveryWorkspaceShot && recoveryWorkspaceShot + 1 === requestControlClick && requestControlClick + 1 === controlGranted && controlGranted + 1 === controlGrantedShot && controlGrantedShot + 1 === recoveryOpenClick && recoveryOpenClick < recoveryOpened && recoveryOpened < recoveryConnected && recoveryConnected < recoveryReady && recoveryReady < recoveryCommand && recoveryCommand < recoveryEnter && recoveryEnter < recoveryMarker && recoveryMarker < recoveryAck && recoveryAck < recoveryShot)) throw new Error('actions file transport-recovery stages are out of order');
  } else if (recoveryActions.length || recoveryConditions.some((condition) => conditions.includes(condition))) {
    throw new Error('ssh-lifecycle flow must not contain transport-recovery actions');
  }
  return actions;
}

async function recordPointerDiagnostic(cdp, evidence, x, y) {
  const info = await evaluate(cdp, `(()=>{const category=e=>{if(!e)return 'none';const tag=e.tagName.toLowerCase();return ['canvas','input','textarea','button','div'].includes(tag)?tag:'other'};const type=e=>{if(!e)return 'none';const v=(e.getAttribute('type')||'').toLowerCase();return ['text','password','number','button','submit','search'].includes(v)?v:'other'};const hit=document.elementFromPoint(${Number(x)},${Number(y)});const active=document.activeElement;const c=document.querySelector('#canvas');const r=c?.getBoundingClientRect();const ids=['canvas','gateway-password','login-button'];const id=e=>e&&ids.includes(e.id)?e.id:'other';const states=['login-required','inert-shell','authenticated-loading','workspace-ready','failed','context-lost'];return {hitTag:category(hit),hitId:id(hit),activeTag:category(active),activeType:type(active),canvasRect:r?{x:r.x,y:r.y,width:r.width,height:r.height}:null,canvasInert:c?!!c.inert:null,state:states.includes(document.documentElement.dataset.browserState)?document.documentElement.dataset.browserState:'other'}})()`);
  const clamp = (v) => Number.isFinite(v) ? Math.max(-10000, Math.min(10000, Math.round(v * 10) / 10)) : null;
  const rect = info?.canvasRect;
  evidence.pointerDiagnostics ??= [];
  evidence.pointerDiagnostics.push({ x: clamp(x), y: clamp(y), hitTag: info?.hitTag, hitId: info?.hitId, activeTag: info?.activeTag, activeType: info?.activeType, canvasRect: rect ? { x: clamp(rect.x), y: clamp(rect.y), width: clamp(rect.width), height: clamp(rect.height) } : null, canvasInert: typeof info?.canvasInert === 'boolean' ? info.canvasInert : null, state: info?.state });
  if (evidence.pointerDiagnostics.length > 16) evidence.pointerDiagnostics.shift();
}

async function installEventDiagnostics(cdp) {
  await evaluate(cdp, `(()=>{if(window.__conmanInputTrace)return true;const events=['pointerdown','pointerup','mousedown','mouseup','focusin','focusout','keydown','keyup','input','beforeinput'];const tags=['canvas','input','textarea','button','div'];const ids=['canvas','gateway-password','login-button'];const category=e=>{if(!e)return 'none';const tag=e.tagName.toLowerCase();return tags.includes(tag)?tag:'other'};const id=e=>e&&ids.includes(e.id)?e.id:'other';const clamp=n=>Number.isFinite(n)?Math.max(-10000,Math.min(10000,Math.round(n*10)/10)):null;const ring=[];window.__conmanInputTrace=ring;for(const type of events)document.addEventListener(type,e=>{const target=e.target;const canvas=document.querySelector('#canvas');ring.push({type,isTrusted:!!e.isTrusted,targetTag:category(target),targetId:id(target),x:clamp(e.clientX),y:clamp(e.clientY),activeTag:category(document.activeElement),canvasFocused:document.activeElement===canvas,documentFocused:document.hasFocus(),visible:document.visibilityState==='visible'});if(ring.length>32)ring.shift()},true);return true})()`);
}

export function asciiKeyboardStroke(char) {
  if (/^[a-z]$/i.test(char)) return { key: char, code: `Key${char.toUpperCase()}`, text: char, unmodifiedText: char.toLowerCase(), modifiers: char === char.toUpperCase() ? 8 : 0, windowsVirtualKeyCode: char.toUpperCase().charCodeAt(0) };
  if (/^[0-9]$/.test(char)) return { key: char, code: `Digit${char}`, text: char, unmodifiedText: char, modifiers: 0, windowsVirtualKeyCode: char.charCodeAt(0) };
  if (char === ' ') return { key: ' ', code: 'Space', text: ' ', unmodifiedText: ' ', modifiers: 0, windowsVirtualKeyCode: 32 };
  const keys = {
    '`': ['Backquote', 192, '`', 0], '~': ['Backquote', 192, '`', 8],
    '-': ['Minus', 189, '-', 0], '_': ['Minus', 189, '-', 8], '=': ['Equal', 187, '=', 0], '+': ['Equal', 187, '=', 8],
    '[': ['BracketLeft', 219, '[', 0], '{': ['BracketLeft', 219, '[', 8], ']': ['BracketRight', 221, ']', 0], '}': ['BracketRight', 221, ']', 8],
    '\\': ['Backslash', 220, '\\', 0], '|': ['Backslash', 220, '\\', 8], ';': ['Semicolon', 186, ';', 0], ':': ['Semicolon', 186, ';', 8],
    "'": ['Quote', 222, "'", 0], '"': ['Quote', 222, "'", 8], ',': ['Comma', 188, ',', 0], '<': ['Comma', 188, ',', 8],
    '.': ['Period', 190, '.', 0], '>': ['Period', 190, '.', 8], '/': ['Slash', 191, '/', 0], '?': ['Slash', 191, '/', 8],
    '!': ['Digit1', 49, '1', 8], '@': ['Digit2', 50, '2', 8], '#': ['Digit3', 51, '3', 8], '$': ['Digit4', 52, '4', 8], '%': ['Digit5', 53, '5', 8],
    '^': ['Digit6', 54, '6', 8], '&': ['Digit7', 55, '7', 8], '*': ['Digit8', 56, '8', 8], '(': ['Digit9', 57, '9', 8], ')': ['Digit0', 48, '0', 8],
  }[char];
  if (!keys) throw new Error('Command marker contains a character outside trusted ASCII keyboard input');
  return { key: char, code: keys[0], text: char, unmodifiedText: keys[2], modifiers: keys[3], windowsVirtualKeyCode: keys[1] };
}

export async function dispatchTrustedAscii(cdp, value, paceMs = 35) {
  if (!Number.isInteger(paceMs) || paceMs < 0 || paceMs > 1000) throw new Error('Trusted ASCII pace must be an integer from 0 to 1000 ms');
  for (const char of value) {
    const key = asciiKeyboardStroke(char);
    await cdp.send('Input.dispatchKeyEvent', { type: 'keyDown', ...key });
    await cdp.send('Input.dispatchKeyEvent', { type: 'keyUp', key: key.key, code: key.code, modifiers: key.modifiers, windowsVirtualKeyCode: key.windowsVirtualKeyCode });
    // Let the WASM-backed UI consume input before queueing the next character.
    if (paceMs > 0) await delay(paceMs);
  }
}

function recoveryMarker(marker) {
  return `P13R_${createHash('sha256').update(marker).digest('hex').slice(0, 24).toUpperCase()}`;
}

async function click(cdp, x, y, clickCount = 1, evidence) {
  if (evidence) await recordPointerDiagnostic(cdp, evidence, x, y);
  await cdp.send('Input.dispatchMouseEvent', { type: 'mouseMoved', x, y });
  const counts = clickCount === 2 ? [1, 2] : [1];
  for (let index = 0; index < counts.length; index++) {
    const count = counts[index];
    await cdp.send('Input.dispatchMouseEvent', { type: 'mousePressed', x, y, button: 'left', buttons: 1, clickCount: count });
    await cdp.send('Input.dispatchMouseEvent', { type: 'mouseReleased', x, y, button: 'left', buttons: 0, clickCount: count });
    if (index + 1 < counts.length) await delay(60);
  }
}

async function runActions(cdp, actions, outDir, evidence, wire, marker, options = {}) {
  const recoveryValue = recoveryMarker(marker);
  for (const action of actions) {
    if (action.type === 'click') await click(cdp, action.x, action.y, action.clickCount ?? 1, evidence);
    else if (action.type === 'request-control-click') {
      const hitsCanvas = await evaluate(cdp, `(()=>{const canvas=document.querySelector('#canvas');const hit=document.elementFromPoint(${Number(action.x)},${Number(action.y)});const r=canvas?.getBoundingClientRect();return document.documentElement.dataset.browserState==='workspace-ready'&&!!r&&r.width>0&&r.height>0&&hit===canvas})()`);
      if (!hitsCanvas) throw new Error('Request-control click must target the visible authenticated Slint canvas at the measured button point');
      await click(cdp, action.x, action.y, 1, evidence);
    }
    else if (action.type === 'text') await cdp.send('Input.insertText', { text: action.value });
    else if (action.type === 'profile-name') await cdp.send('Input.insertText', { text: marker });
    else if (action.type === 'command-marker') await dispatchTrustedAscii(cdp, `printf '%s\\n' '${marker}'`);
    else if (action.type === 'reopened-command-marker') await dispatchTrustedAscii(cdp, `printf '%s\\n' '${marker}'`);
    else if (action.type === 'recovery-command-marker') await dispatchTrustedAscii(cdp, `printf '%s\\n' '${recoveryValue}'`);
    else if (action.type === 'terminal-size-report') await dispatchTrustedAscii(cdp, `stty size; printf '%s\\n' '${marker}'`);
    else if (action.type === 'terminal-history-fill') await dispatchTrustedAscii(cdp, `printf '%s\\n' '${marker}'; /usr/bin/seq -f 'P13_HISTORY_%03g' 1 128; printf '%s\\n' 'P13_HISTORY_COMPLETE'`);
    else if (action.type === 'resize-viewport') await cdp.send('Emulation.setDeviceMetricsOverride', { width: action.width, height: action.height, deviceScaleFactor: 1, mobile: false });
    else if (action.type === 'wheel') await cdp.send('Input.dispatchMouseEvent', { type: 'mouseWheel', x: action.x, y: action.y, deltaX: 0, deltaY: action.deltaY });
    else if (action.type === 'network-offline' || action.type === 'fixture-transport-cut') {
      if (!options.transportGate?.expectReconnect()) throw new Error('Could not bind recovery to the current authenticated WebSocket');
      if (action.type === 'network-offline') {
        await cdp.send('Network.emulateNetworkConditions', { offline: true, latency: 0, downloadThroughput: 0, uploadThroughput: 0 });
      } else {
        const signalPath = path.join(outDir, 'transport-cut-request.json');
        await writeFile(signalPath, '{"type":"request_transport_cut","version":1}\n', { mode: 0o600, flag: 'wx' });
        evidence.fixtureTransportCutSignal = 'transport-cut-request.json';
      }
    } else if (action.type === 'network-online') {
      await cdp.send('Network.emulateNetworkConditions', { offline: false, latency: 0, downloadThroughput: -1, uploadThroughput: -1 });
    } else if (action.type === 'reload-application') {
      const point = await evaluate(cdp, `(()=>{const e=document.querySelector('#reload-button');if(document.documentElement.dataset.browserState!=='disconnected'||!e||e.hidden||e.disabled)return null;const r=e.getBoundingClientRect();if(!r.width||!r.height)return null;return {x:r.x+r.width/2,y:r.y+r.height/2}})()`);
      if (!point) throw new Error('Visible Reload control was unavailable after transport loss');
      if (!options.transportGate?.authorizeReload()) throw new Error('Reload was not authorized by the closed authenticated transport');
      await click(cdp, point.x, point.y, 1, evidence);
    } else if (action.type === 'recovery-password') {
      const point = await evaluate(cdp, `(()=>{const e=document.querySelector('#gateway-password');if(!e||e.hidden||e.disabled||document.documentElement.dataset.browserState!=='login-required')return null;const r=e.getBoundingClientRect();if(!r.width||!r.height)return null;return {x:r.x+r.width/2,y:r.y+r.height/2}})()`);
      if (!point || !options.secretRef?.value) throw new Error('Visible recovery login or process-held password was unavailable');
      await click(cdp, point.x, point.y, 1, evidence);
      await cdp.send('Input.insertText', { text: options.secretRef.value });
      options.secretRef.value = '';
      await waitFor(() => evaluate(cdp, `(()=>{const e=document.querySelector('#gateway-password');return !!e&&e.value.length>0})()`), 3000, 'recovery password input to receive trusted browser text');
    } else if (action.type === 'recovery-login') {
      const point = await evaluate(cdp, `(()=>{const e=document.querySelector('#login-button');if(!e||e.hidden||e.disabled||document.documentElement.dataset.browserState!=='login-required')return null;const r=e.getBoundingClientRect();if(!r.width||!r.height)return null;return {x:r.x+r.width/2,y:r.y+r.height/2}})()`);
      if (!point) throw new Error('Visible recovery login button was unavailable');
      await click(cdp, point.x, point.y, 1, evidence);
    }
    else if (action.type === 'wait') await delay(action.ms);
    else if (action.type === 'key') {
      if (action.key === 'CTRL+A') {
        await cdp.send('Input.dispatchKeyEvent', { type: 'rawKeyDown', key: 'Control', code: 'ControlLeft', windowsVirtualKeyCode: 17 });
        // rawKeyDown avoids synthesizing a printable "a" into Slint's hidden text input.
        await cdp.send('Input.dispatchKeyEvent', { type: 'rawKeyDown', key: 'a', code: 'KeyA', modifiers: 2, windowsVirtualKeyCode: 65 });
        await cdp.send('Input.dispatchKeyEvent', { type: 'keyUp', key: 'a', code: 'KeyA', modifiers: 2, windowsVirtualKeyCode: 65 });
        await cdp.send('Input.dispatchKeyEvent', { type: 'keyUp', key: 'Control', code: 'ControlLeft', windowsVirtualKeyCode: 17 });
      } else {
        const key = { ENTER: 'Enter', TAB: 'Tab', ESCAPE: 'Escape', BACKSPACE: 'Backspace' }[action.key];
        const windowsVirtualKeyCode = { ENTER: 13, TAB: 9, ESCAPE: 27, BACKSPACE: 8 }[action.key];
        await cdp.send('Input.dispatchKeyEvent', { type: 'keyDown', key, code: key, windowsVirtualKeyCode }); await cdp.send('Input.dispatchKeyEvent', { type: 'keyUp', key, code: key, windowsVirtualKeyCode });
      }
    } else if (action.type === 'screenshot') {
      const shot = await cdp.send('Page.captureScreenshot', { format: 'png', captureBeyondViewport: false });
      const data = Buffer.from(shot.data, 'base64'); const file = `${action.name}.png`;
      await writeFile(path.join(outDir, file), data, { mode: 0o600 }); evidence.screenshots[file] = createHash('sha256').update(data).digest('hex');
    } else if (action.type === 'wait-for') {
      const condition = {
        'profile-save-committed': () => wire.counts.profileMutationCommitted > 0,
        'profile-published': () => wire.counts.profileSnapshots > 0 && wire.profileConnectionId !== null,
        'session-opened': () => wire.targetSessionKey !== null,
        'host-key-challenge': () => wire.hasTargetChallenge(),
        'challenge-accepted': () => wire.hasTargetChallengeAccepted(),
        'session-connected': () => wire.hasTargetConnected(),
        'terminal-ready': () => wire.hasTargetTerminalReady(),
        'terminal-marker': () => wire.hasTargetMarker(),
        'terminal-ack': () => wire.hasTargetMarkerAck(),
        'session-resized': () => wire.hasTargetResized(),
        'resize-proof': () => wire.hasTargetResizeProof(),
        'history-produced': () => wire.hasTargetHistoryFilled(),
        'history-visible': () => wire.hasTargetHistoryVisible(),
        'session-closed': () => wire.hasTargetSessionClosed(),
        'reopened-session': () => wire.hasReopenedSession(),
        'reopened-connected': () => wire.hasReopenedConnected(),
        'reopened-terminal-ready': () => wire.hasReopenedTerminalReady(),
        'reopened-terminal-marker': () => wire.hasReopenedMarker(),
        'reopened-terminal-ack': () => wire.hasReopenedMarkerAck(),
        'transport-disconnected': () => options.transportGate?.reconnectFrom !== null && options.transportGate?.isClosed(options.transportGate.reconnectFrom)
          && evaluate(cdp, `document.documentElement.dataset.browserState==='disconnected'`),
        'login-form-visible': () => evaluate(cdp, `(()=>{const root=document.documentElement,p=document.querySelector('#gateway-password'),b=document.querySelector('#login-button');if(root.dataset.browserState!=='login-required'||!p||!b||p.disabled||b.disabled||p.hidden||b.hidden)return false;const v=e=>{const s=getComputedStyle(e),r=e.getBoundingClientRect();return s.display!=='none'&&s.visibility!=='hidden'&&r.width>0&&r.height>0};return v(p)&&v(b)})()`),
        'workspace-reloaded': () => evaluate(cdp, `document.documentElement.dataset.browserState==='workspace-ready'`)
          .then((ready) => ready && options.transportGate?.reconnectReady === true && options.getRecoveryWire()?.counts.wsResponses === 1),
        'recovery-control-granted': () => {
          const recovery = options.getRecoveryWire?.();
          if (!recovery) return false;
          if (recovery.recoveryControlEvidence.replyError) throw new Error(`Request control was rejected: ${recovery.recoveryControlEvidence.replyError}`);
          return recovery.hasRecoveryControlClaim();
        },
        'recovery-session-opened': () => {
          const recovery = options.getRecoveryWire?.();
          const control = recovery?.recoveryControlEvidence;
          return !!recovery && recovery.targetSessionKey !== null
            && !!control?.observed && recovery.hasTargetSessionLease(control.controlLeaseGeneration);
        },
        'recovery-connected': () => options.getRecoveryWire()?.hasTargetConnected() === true,
        'recovery-terminal-ready': () => options.getRecoveryWire()?.hasTargetTerminalReady() === true,
        'recovery-terminal-marker': () => options.getRecoveryWire()?.hasTargetMarker() === true,
        'recovery-terminal-ack': () => options.getRecoveryWire()?.hasTargetMarkerAck() === true,
      }[action.condition];
      await waitFor(() => {
        wire.assertHealthy();
        options.transportGate?.assertHealthy();
        const recovery = options.getRecoveryWire?.();
        if (recovery) recovery.assertHealthy();
        return condition();
      }, action.timeoutMs, action.condition);
      if (action.condition === 'workspace-reloaded') await installEventDiagnostics(cdp);
    }
  }
}

async function stopBrowser(browser) {
  if (!browser?.pid) return;
  try { if (process.platform !== 'win32') process.kill(-browser.pid, 'SIGTERM'); else browser.kill('SIGTERM'); } catch {}
  const exited = browser.exitCode !== null ? Promise.resolve() : new Promise((resolve) => browser.once('exit', resolve));
  await Promise.race([exited, delay(3000)]);
}

async function main() {
  const config = args(process.argv.slice(2)); if (config.help) { console.log(help()); return; }
  await mkdir(path.dirname(config.outDir), { recursive: true, mode: 0o700 });
  const outputParent = await realpath(path.dirname(config.outDir));
  config.outDir = path.join(outputParent, path.basename(config.outDir));
  if (path.relative(ROOT, config.outDir) === '' || !path.relative(ROOT, config.outDir).startsWith('..')) throw new Error('evidence directory must be outside source tree');
  await mkdir(config.outDir, { mode: 0o700 });
  const actions = parseActions(await readFile(config.actionsFile, 'utf8'), config.marker, config.flow);
  const secretRef = { value: await password() };
  const tempBase = process.env.P13_BROWSER_TMPDIR ?? tmpdir(); await mkdir(tempBase, { recursive: true, mode: 0o700 });
  const resolvedTempBase = await realpath(tempBase);
  if (path.relative(ROOT, resolvedTempBase) === '' || !path.relative(ROOT, resolvedTempBase).startsWith('..')) throw new Error('browser profile directory must be outside source tree');
  const profile = await mkdtemp(path.join(resolvedTempBase, 'p13-ssh-browser-'));
  const server = createServer();
  let port;
  await new Promise((resolve, reject) => { server.once('error', reject); server.listen(0, '127.0.0.1', resolve); });
  port = server.address().port;
  await new Promise((resolve) => server.close(resolve));
  const browserArgs = ['--headless=new', '--no-sandbox', '--disable-dev-shm-usage', '--disable-background-networking', '--disable-extensions', '--window-size=1280,800', '--force-device-scale-factor=1', `--user-data-dir=${profile}`, `--remote-debugging-port=${port}`, '--remote-allow-origins=*', 'about:blank'];
  if (config.tlsCert) browserArgs.splice(1, 0, `--ignore-certificate-errors-spki-list=${certPin(config.tlsCert, config.base.hostname)}`);
  const browser = spawn(config.browser, browserArgs, { detached: process.platform !== 'win32', stdio: 'ignore' });
  const evidence = { result: 'RUNNING', browserVersion: null, baseOrigin: config.base.origin, marker: config.marker, checks: {}, wire: null, screenshots: {}, startedAt: new Date().toISOString() };
  let ws, cdp; const wire = observeWire();
  const transportGate = createWebSocketTransportGate(webSocketOrigin(config.base));
  let activeWire = wire;
  let activeMarker = config.marker;
  let recoveryWire = null;
  const runtimeExceptions = { wasmUnreachableOrTimeUnsupported: 0, other: 0 };
  wire.profileName = config.marker;
  try { await waitFor(async () => { try { return (await fetch(`http://127.0.0.1:${port}/json/version`)).ok; } catch { return false; } }, 12000, 'isolated Chromium DevTools'); }
  catch (e) { await stopBrowser(browser); await rm(profile, { recursive: true, force: true }); throw e; }
  try {
    const version = await (await fetch(`http://127.0.0.1:${port}/json/version`)).json(); evidence.browserVersion = version.Browser;
    const target = await (await fetch(`http://127.0.0.1:${port}/json/new?about:blank`, { method: 'PUT' })).json();
    ws = new WebSocket(target.webSocketDebuggerUrl); await new Promise((resolve, reject) => { ws.addEventListener('open', resolve, { once: true }); ws.addEventListener('error', reject, { once: true }); });
    cdp = new Cdp(ws);
    cdp.on('Network.webSocketCreated', (p) => transportGate.observeCreated(p.requestId, p.url));
    cdp.on('Network.webSocketHandshakeResponseReceived', (p) => {
      const phase = transportGate.observeHandshake(p.requestId, p.response.status);
      if (phase === 'initial') wire.counts.wsResponses++;
      else if (phase === 'reconnected') {
        recoveryWire = observeWire();
        recoveryWire.profileName = config.marker;
        recoveryWire.counts.wsResponses++;
        activeWire = recoveryWire;
        activeMarker = recoveryMarker(config.marker);
      }
    });
    cdp.on('Network.webSocketClosed', (p) => transportGate.observeClosed(p.requestId));
    cdp.on('Network.webSocketFrameReceived', (p) => {
      if (!transportGate.acceptsFrame(p.requestId)) return;
      if (p.response.opcode === 2) activeWire.push('in', p.response.payloadData, activeMarker);
      else if (p.response.opcode === 1) activeWire.pushText('in', p.response.payloadData);
    });
    cdp.on('Network.webSocketFrameSent', (p) => {
      if (!transportGate.acceptsFrame(p.requestId)) return;
      if (p.response.opcode === 2) activeWire.push('out', p.response.payloadData, activeMarker);
      else if (p.response.opcode === 1) activeWire.pushText('out', p.response.payloadData);
    });
    await cdp.send('Page.enable'); await cdp.send('Runtime.enable'); await cdp.send('Network.enable');
    cdp.on('Runtime.exceptionThrown', (event) => {
      const details = event?.exceptionDetails;
      const diagnostic = `${typeof details?.text === 'string' ? details.text : ''} ${typeof details?.exception?.description === 'string' ? details.exception.description : ''}`;
      const category = /unreachable|systemtime|time.{0,24}unsupported|unsupported.{0,24}time/i.test(diagnostic)
        ? 'wasmUnreachableOrTimeUnsupported'
        : 'other';
      if (runtimeExceptions[category] < 1000000) runtimeExceptions[category]++;
    });
    await cdp.send('Network.setCacheDisabled', { cacheDisabled: true });
    await cdp.send('Emulation.setDeviceMetricsOverride', { width: 1280, height: 800, deviceScaleFactor: 1, mobile: false });
    await cdp.send('Page.navigate', { url: config.base.href });
    await waitFor(() => evaluate(cdp, `(()=>{const root=document.documentElement;const p=document.querySelector('#gateway-password');const b=document.querySelector('#login-button');if(root.dataset.browserState!=='login-required'||!p||!b||p.disabled||b.disabled||p.hidden||b.hidden)return false;const visible=e=>{const s=getComputedStyle(e),r=e.getBoundingClientRect();return s.display!=='none'&&s.visibility!=='hidden'&&Number(s.opacity)>0&&r.width>0&&r.height>0};return visible(p)&&visible(b)})()`), 20000, 'visible gateway login form');
    const passwordRect = await evaluate(cdp, `(()=>{const r=document.querySelector('#gateway-password').getBoundingClientRect();return {x:r.x+r.width/2,y:r.y+r.height/2}})()`);
    await click(cdp, passwordRect.x, passwordRect.y, 1, evidence);
    await cdp.send('Input.insertText', { text: secretRef.value });
    if (config.flow === 'ssh-lifecycle') secretRef.value = '';
    await waitFor(() => evaluate(cdp, `(()=>{const p=document.querySelector('#gateway-password');return !!p&&p.value.length>0})()`), 3000, 'password input to receive trusted browser text');
    // The login button is a real DOM control; click it through CDP pointer input.
    const rect = await evaluate(cdp, `(()=>{const r=document.querySelector('#login-button').getBoundingClientRect();return {x:r.x+r.width/2,y:r.y+r.height/2}})()`);
    await click(cdp, rect.x, rect.y, 1, evidence);
    await waitFor(() => evaluate(cdp, `document.documentElement.dataset.browserState==='workspace-ready'`), 45000, 'authenticated, mounted workspace');
    await installEventDiagnostics(cdp);
    evidence.checks.loginAndWorkspace = true;
    evidence.checks.websocket101 = wire.counts.wsResponses > 0;
    if (!evidence.checks.websocket101) throw new Error('Authenticated WSS 101 was not observed');
    const metrics = await evaluate(cdp, `(()=>{const c=document.querySelector('#canvas');const r=c?.getBoundingClientRect();return {dpr:devicePixelRatio,focused:document.hasFocus(),visible:document.visibilityState==='visible',canvas:c?{width:c.width,height:c.height,cssWidth:r.width,cssHeight:r.height,webgl2:!!c.getContext('webgl2')}:null}})()`);
    evidence.canvas = metrics;
    if (!metrics.canvas?.webgl2) throw new Error('Authenticated Slint canvas did not expose WebGL2');
    const pre = await cdp.send('Page.captureScreenshot', { format: 'png', captureBeyondViewport: false });
    const preBytes = Buffer.from(pre.data, 'base64'); await writeFile(path.join(config.outDir, 'workspace-before.png'), preBytes, { mode: 0o600 }); evidence.screenshots['workspace-before.png'] = createHash('sha256').update(preBytes).digest('hex');
    await runActions(cdp, actions, config.outDir, evidence, wire, config.marker, {
      transportGate,
      secretRef,
      getRecoveryWire: () => recoveryWire,
    });
    wire.assertHealthy();
    transportGate.assertHealthy();
    evidence.sessionLifecycle = wire.lifecycleEvidence();
    for (const [check, passed] of Object.entries({
      resizeResultMatchedSnapshotAndStty: wire.hasTargetResizeProof(),
      historyProducedAndScrolledToMarker: wire.hasTargetHistoryVisible(),
      initialSessionClosed: wire.hasTargetSessionClosed(),
      reopenedSessionObserved: wire.hasReopenedSession(),
      reopenedSessionConnected: wire.hasReopenedConnected(),
      reopenedTerminalReady: wire.hasReopenedTerminalReady(),
      reopenedMarkerObserved: wire.hasReopenedMarker(),
      reopenedMarkerAcknowledged: wire.hasReopenedMarkerAck(),
    })) {
      evidence.checks[check] = passed;
      if (!passed) throw new Error(`Required SSH lifecycle stage was not observed: ${check}`);
    }
    evidence.checks.profileSaveCommitted = wire.counts.profileMutationCommitted > 0;
    evidence.checks.profilePublishedInWorkspaceSnapshot = wire.counts.profileSnapshots > 0 && wire.profileConnectionId !== null;
    evidence.profileCreatedViaTrustedUi = evidence.checks.profileSaveCommitted && evidence.checks.profilePublishedInWorkspaceSnapshot;
    if (!evidence.profileCreatedViaTrustedUi) throw new Error('SSH profile was not both committed and observed in a fresh workspace snapshot');
    for (const [key, passed] of Object.entries({
      sessionOpenedForProfile: wire.targetSessionKey !== null,
      hostKeyChallenge: wire.hasTargetChallenge(),
      hostKeyAccepted: wire.hasTargetChallengeAccepted(),
      sessionConnected: wire.hasTargetConnected(),
    })) {
      evidence.checks[key] = passed;
      if (!passed) throw new Error(`Required SSH stage was not observed: ${key}`);
    }
    const terminalSnapshot = await waitFor(() => { wire.assertHealthy(); return wire.hasTargetMarker(); }, 60000, 'SSH terminal snapshot containing the command marker for the opened session');
    evidence.checks.markerObservedInTerminalSnapshot = !!terminalSnapshot;
    await waitFor(() => { wire.assertHealthy(); return wire.hasTargetMarkerAck(); }, 15000, 'browser ACK for the terminal snapshot containing the marker');
    if (!wire.isProofReady()) throw new Error('SSH proof events did not bind to one opened session');
    evidence.checks.terminalSnapshotAcknowledged = true;
    if (config.flow === 'ssh-recovery') {
      const expectedRecoveryMarker = recoveryMarker(config.marker);
      if (!recoveryWire) throw new Error('No fresh authenticated browser transport was observed after reload');
      recoveryWire.assertHealthy();
      if (!transportGate.reconnectReady) throw new Error('The replacement authenticated WebSocket was not bound to the closed prior transport');
      const freshIdentity = recoveryWire.targetSessionKey !== null && recoveryWire.targetSessionKey !== wire.reopenedSessionKey;
      const recoveryChecks = {
        oldTransportClosed: transportGate.isClosed(transportGate.reconnectFrom),
        newAuthenticatedWebSocket101: recoveryWire.counts.wsResponses === 1,
        requestControlObservedAfterTrustedClick: recoveryWire.hasRecoveryControlClaim(),
        freshSessionIdentityAfterTransportLoss: freshIdentity,
        freshSessionOpenedWithClaimedLease: recoveryWire.hasTargetSessionLease(recoveryWire.recoveryControlEvidence.controlLeaseGeneration),
        freshSessionConnected: recoveryWire.hasTargetConnected(),
        freshSessionTerminalReady: recoveryWire.hasTargetTerminalReady(),
        uniqueRecoveryMarkerObserved: recoveryWire.hasTargetMarker(),
        uniqueRecoveryMarkerAcknowledged: recoveryWire.hasTargetMarkerAck(),
      };
      for (const [check, passed] of Object.entries(recoveryChecks)) {
        evidence.checks[check] = passed;
        if (!passed) throw new Error(`Required browser transport recovery stage was not observed: ${check}`);
      }
      evidence.recovery = {
        marker: expectedRecoveryMarker,
        sessionKey: recoveryWire.targetSessionKey,
        previousSessionKey: wire.reopenedSessionKey,
        transport: transportGate.evidence,
        control: recoveryWire.recoveryControlEvidence,
        wire: recoveryWire.counts,
        wireDiagnostics: recoveryWire.diagnostics,
      };
    }
    await delay(400);
    const post = await cdp.send('Page.captureScreenshot', { format: 'png', captureBeyondViewport: false });
    const postBytes = Buffer.from(post.data, 'base64'); await writeFile(path.join(config.outDir, 'terminal-after.png'), postBytes, { mode: 0o600 }); evidence.screenshots['terminal-after.png'] = createHash('sha256').update(postBytes).digest('hex');
    wire.assertHealthy();
    if (config.flow === 'ssh-recovery') {
      transportGate.assertHealthy();
      recoveryWire.assertHealthy();
      if (!transportGate.reconnectReady || !recoveryWire.hasTargetConnected() || !recoveryWire.hasTargetTerminalReady()
          || !recoveryWire.hasRecoveryControlClaim()
          || !recoveryWire.hasTargetSessionLease(recoveryWire.recoveryControlEvidence.controlLeaseGeneration)
          || !recoveryWire.hasTargetMarker() || !recoveryWire.hasTargetMarkerAck()) {
        throw new Error('Browser transport or exact-session recovery proof was lost before qualification completed');
      }
    }
    evidence.wire = wire.counts; evidence.wireDiagnostics = wire.diagnostics; evidence.transport = transportGate.evidence; evidence.runtimeExceptions = runtimeExceptions; evidence.checks = { ...evidence.checks, sshMarkerRenderedAndAcknowledged: true };
    evidence.result = 'PASS'; evidence.completedAt = new Date().toISOString();
    await writeFile(path.join(config.outDir, 'qualification.json'), `${JSON.stringify(evidence, null, 2)}\n`, { mode: 0o600 });
    console.log(JSON.stringify({ result: evidence.result, checks: evidence.checks, browserVersion: evidence.browserVersion, wire: evidence.wire, outDir: config.outDir }));
  } catch (error) {
    evidence.result = 'FAIL'; evidence.wire = wire.counts; evidence.wireDiagnostics = wire.diagnostics; evidence.transport = transportGate.evidence; if (recoveryWire) evidence.recovery = { marker: recoveryMarker(config.marker), sessionKey: recoveryWire.targetSessionKey, control: recoveryWire.recoveryControlEvidence, wire: recoveryWire.counts, wireDiagnostics: recoveryWire.diagnostics }; evidence.runtimeExceptions = runtimeExceptions; evidence.sessionLifecycle = wire.lifecycleEvidence(); evidence.completedAt = new Date().toISOString(); evidence.error = error.message;
    if (cdp) {
      try {
        evidence.inputEvents = await evaluate(cdp, `Array.isArray(window.__conmanInputTrace)?window.__conmanInputTrace.slice(-32):[]`);
        await evaluate(cdp, `(()=>{const p=document.querySelector('#gateway-password');if(p)p.value='';return true})()`);
        const failed = await cdp.send('Page.captureScreenshot', { format: 'png', captureBeyondViewport: false });
        const failedBytes = Buffer.from(failed.data, 'base64');
        await writeFile(path.join(config.outDir, 'failure.png'), failedBytes, { mode: 0o600 });
        evidence.screenshots['failure.png'] = createHash('sha256').update(failedBytes).digest('hex');
      } catch {}
    }
    await writeFile(path.join(config.outDir, 'qualification.json'), `${JSON.stringify(evidence, null, 2)}\n`, { mode: 0o600 }).catch(() => {});
    throw error;
  } finally {
    secretRef.value = ''; cdp?.close(); ws?.close();
    await stopBrowser(browser);
    await rm(profile, { recursive: true, force: true });
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  main().catch((error) => { console.error(`${error.message}\n\n${help()}`); process.exitCode = 1; });
}
