#!/usr/bin/env node
// Integrated browser fault injection for three exact RDP ACK deadlines. The
// single loopback SSH session remains live as an independent progress witness.
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtemp, mkdir, readFile, realpath, rm, writeFile } from 'node:fs/promises';
import { isIP } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Cdp, click, evaluate, spkiPin, waitFor } from './browser-rdp-e2e.mjs';
import { createRdpFairnessObserver, stopProcess } from './browser-stream-fairness-e2e.mjs';
import { dispatchTrustedAscii, observeWire, webSocketOrigin } from './browser-ssh-e2e.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const MAX_ACK_DROPS = 3;
const ACK_DEADLINE_MS = 5000;
const MAX_OBSERVED_TARGET_FRAMES = 64;
const MAX_STDIN_BYTES = 1024;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const U64_MAX = 18_446_744_073_709_551_615n;
const MAX_BROWSER_DIAGNOSTIC_COUNT = 1_000_000;
const RDP_KEY_SCANCODES = Object.freeze({ A: 0x1e, B: 0x30, C: 0x2e, D: 0x20, E: 0x12, F: 0x21, G: 0x22, H: 0x23, I: 0x17, J: 0x24, K: 0x25, L: 0x26, M: 0x32, N: 0x31, O: 0x18, P: 0x19, Q: 0x10, R: 0x13, S: 0x1f, T: 0x14, U: 0x16, V: 0x2f, W: 0x11, X: 0x2d, Y: 0x15, Z: 0x2c, '1': 0x02, '2': 0x03, '3': 0x04, '4': 0x05, '5': 0x06, '6': 0x07, '7': 0x08, '8': 0x09, '9': 0x0a, '0': 0x0b });
const LOG_ERROR_LABELS = [
  'javascript', 'console_api', 'network_api', 'network_favicon', 'network_same_origin_other',
  'network_external', 'network_missing_url', 'storage', 'appcache', 'rendering', 'security',
  'deprecation', 'worker', 'violation', 'intervention', 'recommendation', 'other', 'unknown_source',
];
const AUTHENTICATED_WIRE_FAILURE_PREFIX = 'ConMan browser wire validation failed: ';
// These are the fixed labels emitted by classifyAuthenticatedWireFailure in
// crates/conman-web/assets/auth-protocol.mjs. Never copy console text to evidence.
const AUTHENTICATED_WIRE_FAILURE_CODES = [
  'rdp_surface_recovery_failed', 'transfer_record_too_large', 'transport_unavailable', 'transfer_record_invalid',
  'terminal_stream_budget_exhausted', 'rdp_stream_budget_exhausted', 'clipboard_stream_budget_exhausted', 'transfer_rejected',
  'rdp_surface_before_workspace', 'rdp_surface_binding_stale', 'rdp_decode_budget_exhausted', 'rdp_surface_session_invalid',
  'rdp_surface_presentation_failed', 'terminal_surface_before_workspace', 'terminal_surface_binding_stale',
  'terminal_decode_budget_exhausted', 'terminal_snapshot_malformed', 'terminal_surface_session_invalid',
  'terminal_surface_presentation_failed', 'clipboard_offer_before_workspace', 'clipboard_offer_binding_stale',
  'clipboard_offer_retention_failed', 'transfer_ack_prepare_failed', 'transfer_ack_send_failed', 'transfer_ack_failed',
  'transfer_handoff_failed', 'clipboard_handoff_binding_missing', 'clipboard_handoff_authority_changed',
  'transfer_authority_changed', 'workspace_transfer_permit_mismatch', 'workspace_snapshot_invalid',
  'control_message_too_large', 'gateway_authority_changed', 'gateway_application_unavailable',
  'gateway_control_changed_during_startup', 'workspace_not_ready', 'control_message_invalid',
];
const MAX_CLOSE_DIAGNOSTICS = 8;
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function logErrorLabel(entry, expectedOrigin) {
  const source = entry?.source;
  if (source === 'network') {
    if (typeof entry.url !== 'string' || entry.url.length > 4096) return 'network_missing_url';
    let url;
    try { url = new URL(entry.url); } catch { return 'network_missing_url'; }
    if (url.origin !== expectedOrigin) return 'network_external';
    if (url.pathname === '/api/v1/ws') return 'network_api';
    if (url.pathname === '/favicon.ico') return 'network_favicon';
    return 'network_same_origin_other';
  }
  const mapped = {
    javascript: 'javascript', 'console-api': 'console_api', storage: 'storage', appcache: 'appcache',
    rendering: 'rendering', security: 'security', deprecation: 'deprecation', worker: 'worker',
    violation: 'violation', intervention: 'intervention', recommendation: 'recommendation', other: 'other',
  }[source];
  return mapped ?? 'unknown_source';
}

export function createBrowserDiagnostics(expectedOrigin) {
  if (typeof expectedOrigin !== 'string') throw new Error('expected browser origin is required');
  const logErrorCounts = Object.fromEntries(LOG_ERROR_LABELS.map((label) => [label, 0]));
  const increment = (value) => Math.min(MAX_BROWSER_DIAGNOSTIC_COUNT, value + 1);
  const authenticatedWireFailureCounts = Object.fromEntries([...AUTHENTICATED_WIRE_FAILURE_CODES, 'unknown'].map((code) => [code, 0]));
  const websocketCloseFrames = { sent: 0, received: 0, malformed: 0, frames: [] };
  let consoleErrors = 0;
  let runtimeExceptions = 0, logErrors = 0;
  return {
    onRuntimeException() { runtimeExceptions = increment(runtimeExceptions); },
    onLogEntryAdded({ entry } = {}) {
      if (entry?.level !== 'error') return;
      logErrors = increment(logErrors);
      const label = logErrorLabel(entry, expectedOrigin);
      logErrorCounts[label] = increment(logErrorCounts[label]);
    },
    onConsoleApiCalled(params = {}) {
      if (params.type !== 'error') return;
      consoleErrors = increment(consoleErrors);
      const args = params.args;
      let code = 'unknown';
      if (Array.isArray(args) && args.length === 1 && args[0]?.type === 'string' && typeof args[0].value === 'string'
          && args[0].value.startsWith(AUTHENTICATED_WIRE_FAILURE_PREFIX)) {
        const candidate = args[0].value.slice(AUTHENTICATED_WIRE_FAILURE_PREFIX.length);
        if (AUTHENTICATED_WIRE_FAILURE_CODES.includes(candidate)) code = candidate;
      }
      authenticatedWireFailureCounts[code] = increment(authenticatedWireFailureCounts[code]);
    },
    onWebSocketCloseFrame(direction, response) {
      if (!['sent', 'received'].includes(direction) || response?.opcode !== 8) return;
      websocketCloseFrames[direction] = increment(websocketCloseFrames[direction]);
      const payload = response.payloadData;
      let frame = { direction, code: null, reasonBytes: null };
      if (typeof payload === 'string' && payload.length <= 168 && payload.length % 4 !== 1
          && /^[A-Za-z0-9+/]*={0,2}$/.test(payload)
          && (!payload.includes('=') || payload.length % 4 === 0)) {
        const bytes = Buffer.from(payload, 'base64');
        const canonical = bytes.toString('base64').replace(/=+$/, '');
        if (canonical === payload.replace(/=+$/, '') && bytes.length <= 125 && (bytes.length === 0 || bytes.length >= 2)) {
          frame = { direction, code: bytes.length >= 2 ? bytes.readUInt16BE(0) : null, reasonBytes: bytes.length >= 2 ? bytes.length - 2 : 0 };
        } else websocketCloseFrames.malformed = increment(websocketCloseFrames.malformed);
        bytes.fill(0);
      } else websocketCloseFrames.malformed = increment(websocketCloseFrames.malformed);
      if (websocketCloseFrames.frames.length < MAX_CLOSE_DIAGNOSTICS) websocketCloseFrames.frames.push(frame);
    },
    get runtimeExceptions() { return runtimeExceptions; },
    get logErrors() { return logErrors; },
    get hasErrors() { return runtimeExceptions > 0 || logErrors > 0 || consoleErrors > 0; },
    snapshot() {
      return { runtimeExceptions, logErrors, consoleErrors, logErrorCounts: { ...logErrorCounts },
        authenticatedWireFailureCounts: { ...authenticatedWireFailureCounts },
        websocketCloseFrames: { ...websocketCloseFrames, frames: websocketCloseFrames.frames.map((frame) => ({ ...frame })) } };
    },
  };
}

function closeReasonByteCount(reason) {
  if (typeof reason !== 'string') return 0;
  if (reason.length > 123) return 124;
  let bytes = 0;
  for (let index = 0; index < reason.length; index++) {
    const code = reason.charCodeAt(index);
    if (code <= 0x7f) bytes += 1;
    else if (code <= 0x7ff) bytes += 2;
    else if (code >= 0xd800 && code <= 0xdbff && index + 1 < reason.length
        && reason.charCodeAt(index + 1) >= 0xdc00 && reason.charCodeAt(index + 1) <= 0xdfff) { bytes += 4; index++; }
    else bytes += 3;
    if (bytes > 123) return 124;
  }
  return bytes;
}

export function parseArgs(argv) {
  const allowed = new Set(['--base-url', '--tls-cert', '--out-dir', '--actions-file', '--rdp-connection-id',
    '--ssh-connection-id', '--ssh-profile-name', '--marker', '--browser']);
  const values = new Map();
  for (let i = 0; i < argv.length; i++) {
    const name = argv[i];
    if (name === '--help' || name === '-h') return { help: true };
    if (!allowed.has(name) || i + 1 >= argv.length || argv[i + 1].startsWith('--') || values.has(name)) throw new Error(`Invalid argument ${name}`);
    values.set(name, argv[++i]);
  }
  for (const name of ['--base-url', '--out-dir', '--actions-file', '--rdp-connection-id', '--ssh-connection-id', '--ssh-profile-name', '--marker']) {
    if (!values.has(name)) throw new Error(`Missing ${name}`);
  }
  const base = new URL(values.get('--base-url'));
  if (!['http:', 'https:'].includes(base.protocol) || base.username || base.password || base.search || base.hash
      || !['localhost', '127.0.0.1', '[::1]'].includes(base.hostname)) throw new Error('base URL must be a loopback HTTP(S) URL');
  if ((base.protocol === 'https:') !== values.has('--tls-cert')) throw new Error('HTTPS needs --tls-cert; HTTP must not use --tls-cert');
  const rdpConnectionId = values.get('--rdp-connection-id'), sshConnectionId = values.get('--ssh-connection-id');
  for (const [name, value] of [['RDP', rdpConnectionId], ['SSH', sshConnectionId]]) {
    if (!/^[1-9]\d{0,18}$/.test(value) || BigInt(value) > 9_223_372_036_854_775_807n) throw new Error(`${name} profile ID must be positive signed-64-bit decimal`);
  }
  if (rdpConnectionId === sshConnectionId) throw new Error('RDP and SSH must use distinct saved profiles');
  const sshProfileName = values.get('--ssh-profile-name'), marker = values.get('--marker');
  if (!/^[A-Za-z0-9 _.-]{1,64}$/.test(sshProfileName)) throw new Error('SSH profile name must be safe and bounded');
  if (!/^[A-Z0-9_-]{8,48}$/.test(marker)) throw new Error('marker must be 8..48 uppercase ASCII letters/digits/_/-');
  if (values.has('--tls-cert') && !path.isAbsolute(values.get('--tls-cert'))) throw new Error('--tls-cert must be absolute');
  base.pathname = '/';
  return { base, outDir: path.resolve(values.get('--out-dir')), actionsFile: path.resolve(values.get('--actions-file')),
    rdpConnectionId, sshConnectionId, sshProfileName, marker, browser: values.get('--browser') ?? process.env.P13_CHROMIUM ?? 'chromium-browser',
    tlsCert: values.has('--tls-cert') ? path.resolve(values.get('--tls-cert')) : null };
}

export function isLoopbackHost(host) {
  if (typeof host !== 'string') return false;
  const normalized = host.trim().toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  if (normalized === 'localhost' || normalized.endsWith('.localhost') || normalized === '::1') return true;
  const family = isIP(normalized);
  return family === 4 ? Number(normalized.split('.')[0]) === 127 : false;
}

export function splitMarkerCommand(marker) {
  if (typeof marker !== 'string' || !/^[A-Z0-9_-]{8,48}$/.test(marker)) throw new Error('marker is outside the fixed trusted ASCII contract');
  const split = Math.floor(marker.length / 2);
  const first = marker.slice(0, split), second = marker.slice(split);
  const command = `printf '%s%s\\n' '${first}' '${second}'`;
  if (command.includes(marker)) throw new Error('split marker appeared literally in command input');
  return { command, output: marker };
}

export function createInputAcceptanceGate({ sessionId, generation, key }) {
  if (typeof sessionId !== 'string' || !UUID_RE.test(sessionId) || !validGeneration(String(generation))
      || typeof key !== 'string' || RDP_KEY_SCANCODES[key.toUpperCase()] === undefined) throw new Error('invalid exact RDP input identity');
  const pending = new Set();
  const exactId = sessionId.toLowerCase(), exactGeneration = String(generation);
  const expectedScancode = RDP_KEY_SCANCODES[key.toUpperCase()];
  let accepted = false, error = null;
  return {
    observeRequest(envelope) {
      const items = Array.isArray(envelope) ? envelope : [envelope];
      for (const item of items) {
        if (item?.command?.type !== 'session_input' || item.command.input?.type !== 'rdp') continue;
        if (!Array.isArray(item.command.input.events) || !item.command.input.events.some((event) => event?.type === 'key_down'
            && event.scancode === expectedScancode && event.extended === false)) continue;
        if (typeof item.session_id !== 'string' || item.session_id.toLowerCase() !== exactId || String(item.session_generation) !== exactGeneration
            || !UUID_RE.test(item.request_id ?? '') || pending.size >= 4 || pending.has(item.request_id)) {
          error = 'RDP input request did not bind to the configured session generation'; continue;
        }
        pending.add(item.request_id);
      }
    },
    observeReply(item) {
      if (typeof item?.request_id !== 'string' || !pending.has(item.request_id)) return;
      pending.delete(item.request_id);
      if (item.result?.type !== 'session_input_accepted' || !/^\d{1,20}$/.test(String(item.result.sequence))) {
        error = 'trusted RDP input request did not receive its exact acceptance result'; return;
      }
      accepted = true;
    },
    allowsFrame(notification) {
      return accepted && typeof notification?.session_id === 'string'
        && notification.session_id.toLowerCase() === exactId
        && String(notification.session_generation) === exactGeneration;
    },
    get accepted() { return accepted; },
    get error() { return error; },
    get pendingCount() { return pending.size; },
  };
}

export function createConnectedLifecycleGate() {
  const connectedSessions = new Set();
  return {
    observe(sessionKey, status) {
      if (typeof sessionKey !== 'string' || sessionKey.length < 1) throw new Error('exact session key is required');
      if (status === 'connected') connectedSessions.add(sessionKey);
    },
    shouldFail(sessionKey, { status, closed = false, expectedFailure = false } = {}) {
      return connectedSessions.has(sessionKey) && !closed && !expectedFailure && status !== 'connected';
    },
    hasObservedConnected(sessionKey) { return connectedSessions.has(sessionKey); },
  };
}

export function actionsFrom(text) {
  let actions;
  try { actions = JSON.parse(text); } catch { throw new Error('actions file must be valid JSON'); }
  if (!Array.isArray(actions) || actions.length < 1 || actions.length > 32) throw new Error('actions file must contain 1..32 actions');
  const conditions = new Set(['gateway-ready', 'rdp-certificate-pending', 'rdp-connected', 'ssh-connected', 'rdp-timeout-failed', 'ssh-marker-acked', 'rdp-session-closed', 'ssh-session-closed']);
  let gateway = false, rdp = false, ssh = false, input = false, timedOut = false, marker = false, closedRdp = false;
  let rdpCertificateWaited = false, waitingForRdpCertificateClick = false, rdpCertificateSettleWaited = false, rdpCertificateClickSeen = false;
  for (const action of actions) {
    if (!action || typeof action !== 'object' || Array.isArray(action)) throw new Error('invalid action');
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
    if (action.type === 'click' && keys.every((key) => ['type', 'x', 'y', 'clickCount'].includes(key))
        && Number.isFinite(action.x) && action.x >= 0 && action.x <= 10000 && Number.isFinite(action.y) && action.y >= 0 && action.y <= 10000
        && [1, 2].includes(action.clickCount ?? 1)) continue;
    if (action.type === 'key' && keys.every((key) => ['type', 'key'].includes(key)) && ['ENTER', 'TAB', 'ESCAPE', 'DOWNARROW'].includes(action.key)) {
      if (!input && (rdp || !['DOWNARROW', 'ENTER'].includes(action.key))) throw new Error('generic key actions may not precede the designated RDP input');
      continue;
    }
    if (action.type === 'wait' && keys.length === 2 && keys.includes('type') && keys.includes('ms') && Number.isInteger(action.ms) && action.ms >= 50 && action.ms <= 10000) continue;
    if (action.type === 'rdp-key' && keys.length === 2 && keys.includes('type') && keys.includes('key') && /^[A-Za-z0-9]$/.test(action.key)) {
      if (!rdp || !ssh || input) throw new Error('one trusted RDP key must follow both exact GUI opens');
      input = true; continue;
    }
    if (action.type === 'ssh-marker-command' && keys.length === 1) {
      if (!timedOut || !ssh || marker) throw new Error('SSH survivor marker command must follow the exact RDP timeout');
      marker = true; continue;
    }
    if (action.type === 'wait-for' && keys.length === 3 && keys.includes('type') && keys.includes('condition') && keys.includes('timeoutMs') && conditions.has(action.condition)
        && Number.isInteger(action.timeoutMs) && action.timeoutMs >= 1000 && action.timeoutMs <= 60000) {
      if (action.condition === 'gateway-ready') gateway = true;
      if (action.condition === 'rdp-certificate-pending') { if (!gateway || rdp || rdpCertificateWaited) throw new Error('RDP certificate wait must follow gateway readiness and precede the RDP connected wait'); rdpCertificateWaited = true; waitingForRdpCertificateClick = true; }
      if (action.condition === 'rdp-connected') { if (!gateway || (rdpCertificateWaited && (!rdpCertificateClickSeen || waitingForRdpCertificateClick))) throw new Error('RDP open must follow authenticated gateway and any certificate decision'); rdp = true; }
      if (action.condition === 'ssh-connected') { if (!rdp) throw new Error('SSH open must follow RDP open'); ssh = true; }
      if (action.condition === 'rdp-timeout-failed') { if (!input || !ssh) throw new Error('RDP timeout must follow trusted input and both opens'); timedOut = true; }
      if (action.condition === 'ssh-marker-acked') { if (!timedOut || !marker) throw new Error('SSH marker ACK must follow RDP timeout'); }
      if (action.condition === 'rdp-session-closed') { if (!timedOut) throw new Error('RDP close must follow timeout evidence'); closedRdp = true; }
      if (action.condition === 'ssh-session-closed' && !closedRdp) throw new Error('SSH close must follow exact RDP close');
      continue;
    }
    throw new Error('invalid action; use only trusted clicks, keys, bounded waits, and the fixed marker actions');
  }
  for (const condition of ['gateway-ready', 'rdp-connected', 'ssh-connected', 'rdp-timeout-failed', 'ssh-marker-acked', 'rdp-session-closed', 'ssh-session-closed']) if (!actions.some((action) => action.type === 'wait-for' && action.condition === condition)) throw new Error(`actions file must wait for ${condition}`);
  if (!input || !marker) throw new Error('actions file must input once on RDP and send one SSH marker after timeout');
  return actions;
}

function validGeneration(value) {
  return typeof value === 'string' && /^(0|[1-9]\d{0,19})$/.test(value) && BigInt(value) <= U64_MAX;
}

export function createTimeoutTracker(target) {
  const frames = new Map();
  let failure = null, unexpectedStatus = null;
  return {
    observe(envelope) {
      const items = Array.isArray(envelope) ? envelope : [envelope];
      for (const item of items) {
        const notification = item?.notification;
        if (!notification) continue;
        const id = notification.session_id, generation = String(notification.session_generation);
        const isTarget = typeof id === 'string' && id.toLowerCase() === target.sessionId.toLowerCase() && generation === target.generation;
        if (notification.type === 'rdp_frame' && isTarget) {
          if (!UUID_RE.test(notification.transfer_id ?? '') || !validGeneration(String(notification.frame_epoch))
              || !validGeneration(String(notification.frame_sequence))
              || (notification.base_sequence !== null && !validGeneration(String(notification.base_sequence)))) {
            unexpectedStatus = 'invalid target RDP frame notification'; continue;
          }
          const transfer = notification.transfer_id.toLowerCase();
          if (frames.has(transfer) || frames.size >= MAX_OBSERVED_TARGET_FRAMES) { unexpectedStatus = 'duplicate or excess target frame identity'; continue; }
          frames.set(transfer, { sessionId: id, generation, epoch: String(notification.frame_epoch), sequence: String(notification.frame_sequence), base: notification.base_sequence === null ? null : String(notification.base_sequence) });
        } else if (notification.type === 'session_failed') {
          if (!isTarget || notification.reason !== 'timeout' || failure) unexpectedStatus = 'session failure was not the one exact target timeout';
          else failure = { type: notification.type, reason: notification.reason, at: Date.now() };
        } else if (['session_changed', 'session_closed'].includes(notification.type) && isTarget) {
          if (notification.type === 'session_changed') {
            const status = notification.status?.type;
            if (status !== 'connected' && !(status === 'failed' && failure?.reason === 'timeout')) {
              unexpectedStatus = `target session changed to ${status ?? 'unknown'} before Timeout SessionFailed`;
            }
          } else unexpectedStatus = 'target session closed before explicit UI close after timeout';
        }
      }
    },
    get frames() { return new Map(frames); },
    get failure() { return failure; },
    get error() { return unexpectedStatus; },
  };
}

// Install before page load. The hook only discards ACKs armed by the Node-side
// exact session/transfer observer; all other binary records retain order with
// a contiguous forwarded sequence after intentional drops.
export function ackDropBootstrapSource(maxDrops = MAX_ACK_DROPS) {
  if (maxDrops !== MAX_ACK_DROPS) throw new Error('ACK fault is frozen to exactly three retries');
  return `(()=>{
    const MAX=${MAX_ACK_DROPS};
    const NativeWebSocket=globalThis.WebSocket;
    const nativeSend=NativeWebSocket.prototype.send;
    const nativeClose=NativeWebSocket.prototype.close;
    const nativeAdd=NativeWebSocket.prototype.addEventListener;
    const apiSocket=s=>s.url===((location.protocol==='https:'?'wss:':'ws:')+'//'+location.host+'/api/v1/ws');
    const uuid=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
    const positive=value=>/^[1-9]\\d{0,19}$/.test(String(value));
    const envelopes=data=>{if(typeof data!=='string')return [];let value;try{value=JSON.parse(data)}catch{return []}return Array.isArray(value)?value:[value]};
    const state={socket:null,target:null,armed:new Map(),targets:new Map(),used:new Set(),drops:[],closeRequests:[],error:null,nextOriginal:null,nextWire:null,gatewayEpoch:null,leaseGeneration:null,expectedScancode:null,pendingInputs:new Set(),inputGateActive:false,inputAccepted:false};
    const view=d=>d instanceof ArrayBuffer?new Uint8Array(d):ArrayBuffer.isView(d)?new Uint8Array(d.buffer,d.byteOffset,d.byteLength):null;
    const fail=(socket,message)=>{state.error=message;try{socket.close(1002,'ACK timeout injector invalid')}catch{};return undefined};
    const snapshot=()=>({drops:state.drops.map(x=>({...x})),error:state.error,armed:[...state.armed.values()].map(x=>({...x})),targets:state.targets.size,inputAccepted:state.inputAccepted,pendingInputs:state.pendingInputs.size,nextOriginal:state.nextOriginal,nextWire:state.nextWire,closeRequests:state.closeRequests.map(x=>({...x}))});
    const captureMessage=event=>{
      if(state.error||typeof event.data!=='string')return;
      for(const envelope of envelopes(event.data)){
        if(envelope?.bootstrap){const b=envelope.bootstrap;if(!uuid.test(b.gateway_epoch??'')||!positive(b.lease_generation))return fail(state.socket,'authenticated bootstrap identity was invalid');state.gatewayEpoch=b.gateway_epoch.toLowerCase();state.leaseGeneration=String(b.lease_generation);continue}
        if(envelope?.request_id&&state.pendingInputs.has(envelope.request_id)){
          if(envelope.gateway_epoch!==state.gatewayEpoch||String(envelope.lease_generation)!==state.leaseGeneration||envelope.error||envelope.result?.type!=='session_input_accepted'||!positive(envelope.result.sequence))return fail(state.socket,'designated RDP input reply did not match accepted epoch, lease, and tuple');
          state.pendingInputs.delete(envelope.request_id);state.pendingInputs.clear();state.inputAccepted=true;state.inputGateActive=false;continue;
        }
        const n=envelope?.notification;
        if(n?.type!=='rdp_frame'||!state.inputAccepted||!state.target||n.session_id?.toLowerCase()!==state.target.sessionId||String(n.session_generation)!==state.target.generation)continue;
        if(envelope.gateway_epoch?.toLowerCase()!==state.gatewayEpoch||String(envelope.lease_generation)!==state.leaseGeneration||!uuid.test(n.transfer_id??'')||!positive(n.frame_epoch)||!positive(n.frame_sequence)||(n.base_sequence!==null&&!positive(n.base_sequence)))return fail(state.socket,'selected RDP frame notification was malformed or unauthenticated');
        const id=n.transfer_id.replaceAll('-','').toLowerCase();
        if(state.used.has(id))return fail(state.socket,'selected RDP frame transfer was duplicated or exceeded the exact retry bound');
        // Select one frame at a time. Complete/retained frames can coexist
        // with an ACK-pending candidate, but they are ordinary traffic and
        // must not consume one of the three deadline attempts.
        if(state.armed.size>0)continue;
        const previous=state.drops.at(-1);
        if(previous&&(n.base_sequence!==null||BigInt(n.frame_epoch)<=BigInt(previous.frameEpoch)||BigInt(n.frame_sequence)<=BigInt(previous.frameSequence)))continue;
        if(state.used.size>=MAX||state.drops.length>=MAX)return fail(state.socket,'selected RDP frame transfer was duplicated or exceeded the exact retry bound');
        const binding={id,transferId:n.transfer_id.toLowerCase(),sessionId:state.target.sessionId,generation:state.target.generation,frameEpoch:String(n.frame_epoch),frameSequence:String(n.frame_sequence),baseSequence:n.base_sequence===null?null:String(n.base_sequence),at:Date.now()};
        state.used.add(id);state.targets.set(id,{sessionId:binding.sessionId,generation:binding.generation});state.armed.set(id,binding);
      }
    };
    const wrapped=new Proxy(NativeWebSocket,{construct(target,args,newTarget){const socket=Reflect.construct(target,args,newTarget);if(apiSocket(socket)){if(state.socket&&state.socket!==socket){fail(state.socket,'API WebSocket was replaced during ACK-timeout injection');return socket}state.socket=socket;nativeAdd.call(socket,'message',captureMessage,{capture:true})}return socket}});
    Object.defineProperty(globalThis,'WebSocket',{value:wrapped,writable:false,configurable:false});
    WebSocket.prototype.send=function(data){
      if(!apiSocket(this))return nativeSend.call(this,data);
      if(state.socket===null)state.socket=this;else if(state.socket!==this)return fail(this,'API WebSocket was replaced during ACK-timeout injection');
      if(typeof data==='string'){
        if(state.inputGateActive&&!state.inputAccepted){
          for(const command of envelopes(data)){
            if(command?.command?.type!=='session_input'||command.command.input?.type!=='rdp'||command.session_id?.toLowerCase()!==state.target?.sessionId||String(command.session_generation)!==state.target?.generation)continue;
            const events=command.command.input.events;
            if(!Array.isArray(events)||!events.some(event=>event?.type==='key_down'&&event.scancode===state.expectedScancode&&event.extended===false))continue;
            if(!uuid.test(command.request_id??'')||command.gateway_epoch?.toLowerCase()!==state.gatewayEpoch||String(command.lease_generation)!==state.leaseGeneration||events.length<1||events.length>16||state.pendingInputs.size>=4||state.pendingInputs.has(command.request_id))return fail(this,'designated RDP input request was malformed or exceeded its exact bound');
            state.pendingInputs.add(command.request_id);
          }
        }
        return nativeSend.call(this,data);
      }
      const bytes=view(data);if(!bytes)return nativeSend.call(this,data);
      if(bytes.length<60||bytes.length>262204||bytes[0]!==67||bytes[1]!==77||bytes[2]!==87||bytes[3]!==50)return fail(this,'outgoing WIRE2 record was malformed or exceeded bound');
      const dv=new DataView(bytes.buffer,bytes.byteOffset,bytes.byteLength);
      const kind=bytes[4],flag=bytes[5],payloadLength=dv.getUint32(8,true),chunkIndex=dv.getUint32(48,true),chunkCount=dv.getUint32(52,true),total=dv.getUint32(56,true);
      if(dv.getUint16(6,true)!==60||payloadLength!==bytes.length-60||kind<1||kind>9||![0,1,2,4].includes(flag))return fail(this,'outgoing WIRE2 record header was inconsistent');
      if(flag===0||flag===1){const chunkMax=kind===9?65536:262144,maxCount=kind===9?256:64,maxTotal=16777216,count=Math.max(1,Math.ceil(total/chunkMax)),expected=chunkIndex+1===chunkCount?total-chunkMax*(chunkCount-1):chunkMax;if(!chunkCount||chunkCount>maxCount||chunkIndex>=chunkCount||total>maxTotal||(kind===9&&total<60)||(kind===7&&total===0)||chunkCount!==count||(flag===1)!==(chunkIndex+1===chunkCount)||payloadLength!==expected)return fail(this,'outgoing WIRE2 chunk record was malformed');}
      else if(payloadLength||chunkIndex||chunkCount||total)return fail(this,'outgoing WIRE2 control record carried an invalid payload');
      const original=dv.getUint32(12,true);
      if(state.nextOriginal===null){state.nextOriginal=original;state.nextWire=original;}
      if(original!==state.nextOriginal||state.nextOriginal===0xffffffff||state.nextWire===0xffffffff)return fail(this,'outgoing WIRE2 sequence was discontinuous or exhausted');
      const isAck=kind===9&&flag===4;
      const id=Array.from(bytes.subarray(32,48),b=>b.toString(16).padStart(2,'0')).join('');
      const target=state.targets.get(id);
      if(isAck&&state.used.has(id)&&!target)return fail(this,'a later ACK arrived for a canceled target RDP transfer');
      if(isAck&&target){
        const armed=state.armed.get(id);
        if(!armed||armed.sessionId!==target.sessionId||armed.generation!==target.generation||state.drops.length>=MAX)return fail(this,'target RDP ACK was stale, ambiguous, or unexpectedly repeated');
        const acknowledgedAt=Date.now();
        state.drops.push({transferId:armed.transferId,sessionId:target.sessionId,generation:target.generation,frameEpoch:armed.frameEpoch,frameSequence:armed.frameSequence,baseSequence:armed.baseSequence,at:acknowledgedAt,notificationToAckMs:acknowledgedAt-armed.at,originalSequence:original});
        state.targets.delete(id);state.armed.delete(id);state.nextOriginal++;return;
      }
      const forwarded=new Uint8Array(bytes);new DataView(forwarded.buffer).setUint32(12,state.nextWire,true);
      state.nextOriginal++;state.nextWire++;return nativeSend.call(this,forwarded);
    };
    WebSocket.prototype.close=function(code,reason){
      if(apiSocket(this)&&state.closeRequests.length<8){
        let reasonBytes=0;
        if(typeof reason==='string'){
          if(reason.length>123)reasonBytes=124;
          else for(let i=0;i<reason.length;i++){
            const c=reason.charCodeAt(i);
            if(c<=127)reasonBytes++;
            else if(c<=2047)reasonBytes+=2;
            else if(c>=55296&&c<=56319&&i+1<reason.length&&reason.charCodeAt(i+1)>=56320&&reason.charCodeAt(i+1)<=57343){reasonBytes+=4;i++}
            else reasonBytes+=3;
            if(reasonBytes>123){reasonBytes=124;break}
          }
        }
        state.closeRequests.push({code:Number.isInteger(code)&&code>=0&&code<=65535?code:null,reasonBytes});
      }
      return nativeClose.apply(this,arguments);
    };
    Object.defineProperty(globalThis,'__conmanRdpAckTimeout',{value:Object.freeze({
      configure(sessionId,generation,scancode){if(state.target||!uuid.test(sessionId)||!/^(0|[1-9]\\d{0,19})$/.test(String(generation))||BigInt(generation)>18446744073709551615n||!Number.isInteger(scancode)||scancode<1||scancode>255||state.socket===null)return false;state.target={sessionId:sessionId.toLowerCase(),generation:String(generation)};state.expectedScancode=scancode;return true},
      beginInputGate(){if(!state.target||state.inputGateActive||state.inputAccepted||state.pendingInputs.size||state.error)return false;state.inputGateActive=true;return true},
      snapshot
    }),configurable:false});
  })()`;
}

export function validateTimeoutProof({ drops, frames, failure, elapsedMs }) {
  const canonicalId = (value) => String(value).replaceAll('-', '').toLowerCase();
  if (!Array.isArray(drops) || drops.length !== MAX_ACK_DROPS || new Set(drops.map((drop) => canonicalId(drop.transferId))).size !== MAX_ACK_DROPS
      || !(frames instanceof Map) || frames.size < MAX_ACK_DROPS || frames.size > MAX_OBSERVED_TARGET_FRAMES
      || !failure || failure.type !== 'session_failed' || failure.reason !== 'timeout'
      || !Number.isFinite(failure.at)
      || !Number.isFinite(elapsedMs) || elapsedMs < ACK_DEADLINE_MS * MAX_ACK_DROPS - 500 || elapsedMs > 22_500) {
    throw new Error('three distinct five-second RDP ACK deadlines and exact Timeout SessionFailed were not proven');
  }
  const firstDrop = drops[0];
  if (!UUID_RE.test(firstDrop?.sessionId ?? '') || !validGeneration(String(firstDrop?.generation))) throw new Error('RDP ACK drops lacked an exact session generation');
  for (let index = 0; index < drops.length; index++) {
    const drop = drops[index], frame = frames.get(drop.transferId);
    if (!validGeneration(String(drop.frameEpoch)) || BigInt(drop.frameEpoch) === 0n
        || !validGeneration(String(drop.frameSequence)) || BigInt(drop.frameSequence) === 0n
        || (drop.baseSequence !== null && (!validGeneration(String(drop.baseSequence)) || BigInt(drop.baseSequence) === 0n))
        || !frame || drop.sessionId !== frame.sessionId || String(drop.generation) !== String(frame.generation)
        || drop.frameEpoch !== String(frame.epoch) || drop.frameSequence !== String(frame.sequence)
        || drop.baseSequence !== frame.base || drop.sessionId !== firstDrop.sessionId || String(drop.generation) !== String(firstDrop.generation)) {
      throw new Error('RDP ACK drop did not match its exact observed frame tuple');
    }
    if (index > 0 && (drop.baseSequence !== null || BigInt(drop.frameEpoch) <= BigInt(drops[index - 1].frameEpoch)
        || BigInt(drop.frameSequence) <= BigInt(drops[index - 1].frameSequence))) {
      throw new Error('RDP ACK retries were not advancing keyframes');
    }
  }
  const times = drops.map((drop) => drop.at);
  if (times.some((time, index) => !Number.isFinite(time) || index > 0
      && (time - times[index - 1] < ACK_DEADLINE_MS - 500 || time - times[index - 1] > ACK_DEADLINE_MS + 2000))) {
    throw new Error('RDP ACK drops did not span three consecutive five-second deadlines');
  }
  const finalIntervalMs = failure.at - times.at(-1);
  if (finalIntervalMs < ACK_DEADLINE_MS - 500 || finalIntervalMs > ACK_DEADLINE_MS + 2000
      || elapsedMs !== failure.at - times[0]) {
    throw new Error('exact Timeout SessionFailed did not follow the third five-second ACK deadline');
  }
  return true;
}

const ACK_HOOK_ERROR_CODES = new Map([
  ['authenticated bootstrap identity was invalid', 'bootstrap_invalid'],
  ['designated RDP input reply did not match accepted epoch, lease, and tuple', 'input_reply_mismatch'],
  ['selected RDP frame notification was malformed or unauthenticated', 'frame_notification_invalid'],
  ['selected RDP frame transfer was duplicated or exceeded the exact retry bound', 'frame_transfer_duplicate_or_excess'],
  ['API WebSocket was replaced during ACK-timeout injection', 'socket_replaced'],
  ['outgoing WIRE2 record was malformed or exceeded bound', 'wire_record_invalid'],
  ['outgoing WIRE2 record header was inconsistent', 'wire_header_invalid'],
  ['outgoing WIRE2 chunk record was malformed', 'wire_chunk_invalid'],
  ['outgoing WIRE2 control record carried an invalid payload', 'wire_control_invalid'],
  ['outgoing WIRE2 sequence was discontinuous or exhausted', 'wire_sequence_invalid'],
  ['a later ACK arrived for a canceled target RDP transfer', 'target_ack_repeated'],
  ['target RDP ACK was stale, ambiguous, or unexpectedly repeated', 'target_ack_mismatch'],
]);

export function projectAckTimeoutSnapshot(snapshot) {
  const count = (value) => Number.isSafeInteger(value) && value >= 0 ? Math.min(value, 1_000_000) : null;
  const sequence = (value) => Number.isSafeInteger(value) && value >= 0 && value <= 0xffffffff ? value : null;
  const drops = Array.isArray(snapshot?.drops) ? snapshot.drops.slice(0, MAX_ACK_DROPS) : [];
  const times = drops.map((drop) => Number.isFinite(drop?.at) ? drop.at : null);
  const closeRequests = Array.isArray(snapshot?.closeRequests) ? snapshot.closeRequests.slice(0, MAX_CLOSE_DIAGNOSTICS).map((entry) => ({
    code: Number.isInteger(entry?.code) && entry.code >= 0 && entry.code <= 65535 ? entry.code : null,
    reasonBytes: Number.isInteger(entry?.reasonBytes) && entry.reasonBytes >= 0 && entry.reasonBytes <= 124 ? entry.reasonBytes : null,
  })) : [];
  return {
    status: snapshot && typeof snapshot === 'object' ? 'available' : 'unavailable',
    hookError: snapshot?.error == null ? null : ACK_HOOK_ERROR_CODES.get(snapshot.error) ?? 'other',
    inputAccepted: snapshot?.inputAccepted === true,
    pendingInputCount: count(snapshot?.pendingInputs),
    targetCount: count(snapshot?.targets),
    armedCount: Array.isArray(snapshot?.armed) ? Math.min(snapshot.armed.length, MAX_ACK_DROPS) : 0,
    droppedAckCount: drops.length,
    dropOriginalSequences: drops.map((drop) => sequence(drop?.originalSequence)),
    nextOriginalSequence: sequence(snapshot?.nextOriginal),
    nextWireSequence: sequence(snapshot?.nextWire),
    dropIntervalsMs: times.slice(1).map((time, index) => time === null || times[index] === null ? null : Math.min(120_000, Math.max(0, time - times[index]))),
    notificationToAckMs: drops.map((drop) => count(drop?.notificationToAckMs)),
    closeRequests,
  };
}

export async function readPassword(stream = process.stdin) {
  return await new Promise((resolve, reject) => {
    let chunks = [], bytes = 0, done = false, newlineSeen = false;
    const finish = (error, value) => {
      if (done) return; done = true;
      stream.off('data', onData); stream.off('end', onEnd); stream.off('error', onError); stream.pause();
      for (const chunk of chunks) chunk.fill(0); chunks = [];
      if (error) reject(error); else resolve(value);
    };
    const onData = (chunk) => {
      const data = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      if (newlineSeen) return data.length ? finish(new Error('password stdin contained trailing bytes after its line')) : undefined;
      const newline = data.indexOf(10);
      const part = newline < 0 ? data : data.subarray(0, newline);
      bytes += part.length;
      if (bytes > MAX_STDIN_BYTES || newline >= 0 && newline !== data.length - 1) return finish(new Error('password stdin exceeded its single-line bound or had trailing bytes'));
      chunks.push(Buffer.from(part));
      if (newline >= 0) newlineSeen = true;
    };
    const onEnd = () => {
      if (!newlineSeen) return finish(new Error('password stdin ended before a newline'));
      const joined = Buffer.concat(chunks, bytes);
      const value = joined.toString('utf8').replace(/\r$/, '');
      joined.fill(0);
      if (!value) return finish(new Error('password stdin line was empty'));
      finish(null, value);
    };
    const onError = () => finish(new Error('password stdin failed'));
    stream.on('data', onData); stream.once('end', onEnd); stream.once('error', onError); stream.resume();
  });
}

async function waitForDevTools(browser, profileDir) {
  const deadline = Date.now() + 15000;
  while (Date.now() < deadline) {
    try { const port = Number((await readFile(path.join(profileDir, 'DevToolsActivePort'), 'utf8')).split(/\r?\n/, 1)[0]); if (port > 0 && port <= 65535) return port; } catch {}
    if (browser.exitCode !== null) throw new Error('Chromium exited before opening DevTools');
    await sleep(100);
  }
  throw new Error('timed out waiting for isolated DevTools');
}

function outsideRoot(candidate) {
  const relative = path.relative(ROOT, candidate);
  return relative === '' || relative === '..' || relative.startsWith(`..${path.sep}`) || path.isAbsolute(relative);
}

async function preparePrivateDirectory(requested) {
  await mkdir(path.dirname(requested), { recursive: true, mode: 0o700 });
  const parent = await realpath(path.dirname(requested));
  const directory = path.join(parent, path.basename(requested));
  if (!outsideRoot(directory)) throw new Error('evidence directory must be outside the source tree');
  await mkdir(directory, { mode: 0o700 });
  await (await import('node:fs/promises')).chmod(directory, 0o700);
  return directory;
}

async function captureBoundedScreenshot(cdp, directory, name) {
  const response = await cdp.send('Page.captureScreenshot', { format: 'png', fromSurface: true, captureBeyondViewport: false });
  const encoded = response?.data;
  if (typeof encoded !== 'string' || encoded.length < 1 || encoded.length > 8 * 1024 * 1024
      || !/^[A-Za-z0-9+/]+={0,2}$/.test(encoded)) throw new Error('screenshot exceeded the encoded evidence bound');
  const bytes = Buffer.from(encoded, 'base64');
  try {
    if (bytes.length < 24 || bytes.length > 6 * 1024 * 1024
        || !bytes.subarray(0, 8).equals(Buffer.from([137,80,78,71,13,10,26,10])) || bytes.toString('ascii', 12, 16) !== 'IHDR') throw new Error('screenshot was not a bounded PNG');
    const width = bytes.readUInt32BE(16), height = bytes.readUInt32BE(20);
    if (!width || !height || width > 4096 || height > 4096 || width * height > 4096 ** 2) throw new Error('screenshot dimensions exceeded the evidence bound');
    await writeFile(path.join(directory, name), bytes, { mode: 0o600, flag: 'wx' });
    return { file: name, width, height, bytes: bytes.length, sha256: createHash('sha256').update(bytes).digest('hex') };
  } finally { bytes.fill(0); }
}

export async function dispatchKey(cdp, name) {
  const map = { ENTER: ['Enter', 'Enter', 13], TAB: ['Tab', 'Tab', 9], ESCAPE: ['Escape', 'Escape', 27], DOWNARROW: ['ArrowDown', 'ArrowDown', 40] };
  const [key, code, windowsVirtualKeyCode] = map[name];
  await cdp.send('Input.dispatchKeyEvent', { type: 'keyDown', key, code, windowsVirtualKeyCode });
  await cdp.send('Input.dispatchKeyEvent', { type: 'keyUp', key, code, windowsVirtualKeyCode });
}

async function dispatchRdpAsciiKey(cdp, character) {
  const upper = character.toUpperCase(), shifted = character === upper;
  if (shifted) await cdp.send('Input.dispatchKeyEvent', { type: 'rawKeyDown', key: 'Shift', code: 'ShiftLeft', location: 1, modifiers: 8, windowsVirtualKeyCode: 16 });
  const code = /^[A-Z]$/.test(upper) ? `Key${upper}` : `Digit${character}`;
  await cdp.send('Input.dispatchKeyEvent', { type: 'keyDown', key: character, code, modifiers: shifted ? 8 : 0, windowsVirtualKeyCode: upper.charCodeAt(0) });
  await cdp.send('Input.dispatchKeyEvent', { type: 'keyUp', key: character, code, modifiers: shifted ? 8 : 0, windowsVirtualKeyCode: upper.charCodeAt(0) });
  if (shifted) await cdp.send('Input.dispatchKeyEvent', { type: 'keyUp', key: 'Shift', code: 'ShiftLeft', location: 1, modifiers: 0, windowsVirtualKeyCode: 16 });
}

function help() {
  return `Usage: node browser-rdp-timeout-e2e.mjs --base-url http://127.0.0.1:PORT/ --out-dir NEW_DIR --actions-file FLOW.json --rdp-connection-id ID --ssh-connection-id ID --ssh-profile-name NAME --marker MARKER [--tls-cert CERT] [--browser PATH]\n\nRequires one saved RDP profile A and one loopback saved SSH survivor. Reads exactly one bounded gateway-password line followed by EOF on stdin. The result remains pending coordinator review of native actor retirement.`;
}

async function main() {
  const config = parseArgs(process.argv.slice(2));
  if (config.help) { process.stdout.write(`${help()}\n`); return; }
  const actions = actionsFrom(await readFile(config.actionsFile, 'utf8'));
  const outDir = await preparePrivateDirectory(config.outDir);
  let password = await readPassword();
  const tmpBase = path.resolve(process.env.P13_BROWSER_TMPDIR ?? os.tmpdir());
  await mkdir(tmpBase, { recursive: true, mode: 0o700 });
  const privateTmp = await realpath(tmpBase);
  if (!outsideRoot(privateTmp)) throw new Error('browser profile must be outside source tree');
  const profileDir = await mkdtemp(path.join(privateTmp, 'conman-rdp-timeout-'));
  let browser = null, ws = null, cdp = null, socketRequestId = null, socketCount = 0, transportError = null;
  let rdp = createRdpFairnessObserver({ rdpConnectionId: config.rdpConnectionId, sshConnectionId: config.sshConnectionId });
  let wire = observeWire(); wire.profileName = config.sshProfileName;
  let target = null, tracker = null, inputGate = null, campaignStarted = false, faultError = null;
  const lifecycle = createConnectedLifecycleGate();
  const diagnostics = createBrowserDiagnostics(config.base.origin);
  const evidence = { result: 'RUNNING', evidenceClass: 'FAULT_INJECTION', faultInjection: { type: 'three-exact-rdp-ack-drops', deadlineMs: ACK_DEADLINE_MS, droppedAckCount: 0, attempts: [] }, checks: {}, browserDiagnostics: diagnostics.snapshot(), nativeRetirementEvidence: 'coordinator review required; this driver does not claim actor retirement', startedAt: new Date().toISOString() };
  const browserArgs = ['--headless=new', '--no-sandbox', '--disable-dev-shm-usage', '--disable-background-networking', '--disable-extensions', '--window-size=1280,800', '--force-device-scale-factor=1', `--user-data-dir=${profileDir}`, '--remote-debugging-port=0', '--remote-allow-origins=*', 'about:blank'];
  if (config.tlsCert) browserArgs.splice(1, 0, `--ignore-certificate-errors-spki-list=${spkiPin(config.tlsCert, config.base.hostname.replace(/^\[|\]$/g, ''))}`);
  const health = () => {
    if (transportError || faultError || inputGate?.error || diagnostics.hasErrors) throw new Error(transportError ?? faultError ?? inputGate?.error ?? 'browser runtime or console error occurred');
    wire.assertHealthy(); rdp.assertHealthy();
    if (wire.targetSessionKey) {
      const live = wire.sessionLiveness(wire.targetSessionKey);
      const observedConnected = wire.hasTargetConnected() || live.status === 'connected';
      if (observedConnected) lifecycle.observe(wire.targetSessionKey, 'connected');
      if (lifecycle.shouldFail(wire.targetSessionKey, { status: live.status, closed: live.closed })) {
        throw new Error('SSH survivor left connected state before its exact close');
      }
    }
    if (rdp.rdpSession) {
      const session = rdp.rdpSession;
      const key = `${session.sessionId}:${session.generation}`;
      const connected = session.connected || rdp.counts.connected.rdp > 0;
      if (connected) lifecycle.observe(key, 'connected');
      const expectedTimeout = tracker?.failure?.reason === 'timeout'
        && target?.sessionId === session.sessionId.toLowerCase()
        && String(target?.generation) === String(session.generation);
      if (lifecycle.shouldFail(key, { status: session.connected ? 'connected' : 'disconnected', closed: session.closed, expectedFailure: expectedTimeout })) {
        throw new Error('RDP target left connected state before the exact timeout notification');
      }
    }
  };
  const waitHealthy = async (ms) => {
    const deadline = Date.now() + ms;
    while (Date.now() < deadline) { health(); await sleep(Math.min(250, deadline - Date.now())); }
    health();
  };
  try {
    browser = spawn(config.browser, browserArgs, { detached: process.platform !== 'win32', stdio: 'ignore' });
    const port = await waitForDevTools(browser, profileDir);
    await waitFor(() => fetch(`http://127.0.0.1:${port}/json/version`).then((r) => r.ok).catch(() => false), 5000, 'isolated Chromium DevTools');
    const targetInfo = await (await fetch(`http://127.0.0.1:${port}/json/new?about:blank`, { method: 'PUT' })).json();
    ws = new WebSocket(targetInfo.webSocketDebuggerUrl);
    await new Promise((resolve, reject) => { ws.addEventListener('open', resolve, { once: true }); ws.addEventListener('error', reject, { once: true }); });
    cdp = new Cdp(ws);
    cdp.on('Runtime.exceptionThrown', diagnostics.onRuntimeException);
    cdp.on('Runtime.consoleAPICalled', diagnostics.onConsoleApiCalled);
    cdp.on('Log.entryAdded', diagnostics.onLogEntryAdded);
    const origin = webSocketOrigin(config.base);
    cdp.on('Network.webSocketCreated', (event) => {
      let url; try { url = new URL(event.url); } catch { return; }
      if (url.origin !== origin || url.pathname !== '/api/v1/ws') return;
      if (++socketCount !== 1) transportError = 'API WebSocket was replaced or duplicated';
      socketRequestId = event.requestId;
    });
    cdp.on('Network.webSocketHandshakeResponseReceived', (event) => {
      if (event.requestId === socketRequestId && event.response.status !== 101) transportError = 'API WebSocket handshake was rejected';
    });
    cdp.on('Network.webSocketClosed', (event) => { if (event.requestId === socketRequestId) transportError ??= 'API WebSocket closed during qualification'; });
    cdp.on('Network.webSocketFrameReceived', (event) => {
      if (event.requestId !== socketRequestId) return;
      if (event.response.opcode === 8) diagnostics.onWebSocketCloseFrame('received', event.response);
      else if (event.response.opcode === 1) {
        const text = event.response.payloadData;
        rdp.pushText('in', text); wire.pushText('in', text);
        let parsed; try { parsed = JSON.parse(text); } catch { return; }
        const items = Array.isArray(parsed) ? parsed : [parsed];
        if (campaignStarted && target) {
          for (const item of items) {
            inputGate.observeReply(item);
            const n = item?.notification;
            if (n?.type === 'rdp_frame' && !inputGate.allowsFrame(n)) continue;
            tracker.observe(item);
            if (tracker.error) faultError = tracker.error;
            if (tracker.failure && !inputGate.accepted) faultError = 'RDP timed out before trusted input acceptance';
          }
        }
      } else if (event.response.opcode === 2) {
        const bytes = Buffer.from(event.response.payloadData, 'base64');
        try { rdp.pushBinary('in', bytes); wire.push('in', event.response.payloadData, config.marker); }
        finally { bytes.fill(0); }
      }
    });
    cdp.on('Network.webSocketFrameSent', (event) => {
      if (event.requestId !== socketRequestId) return;
      if (event.response.opcode === 8) diagnostics.onWebSocketCloseFrame('sent', event.response);
      else if (event.response.opcode === 1) {
        rdp.pushText('out', event.response.payloadData); wire.pushText('out', event.response.payloadData);
        if (inputGate) {
          let parsed; try { parsed = JSON.parse(event.response.payloadData); } catch { return; }
          inputGate.observeRequest(parsed);
          if (inputGate.error) faultError = inputGate.error;
        }
      }
      else if (event.response.opcode === 2) {
        const bytes = Buffer.from(event.response.payloadData, 'base64');
        try {
          rdp.pushBinary('out', bytes); wire.push('out', event.response.payloadData, config.marker);
        } finally { bytes.fill(0); }
      }
    });
    await cdp.send('Page.enable'); await cdp.send('Runtime.enable'); await cdp.send('Log.enable'); await cdp.send('Network.enable');
    await cdp.send('Emulation.setDeviceMetricsOverride', { width: 1280, height: 800, deviceScaleFactor: 1, mobile: false });
    const script = (await cdp.send('Page.addScriptToEvaluateOnNewDocument', { source: ackDropBootstrapSource() })).identifier;
    evidence.injectorScript = script;
    await cdp.send('Page.navigate', { url: config.base.href });
    await waitFor(() => evaluate(cdp, `(()=>{const p=document.querySelector('#gateway-password'),b=document.querySelector('#login-button');return document.documentElement.dataset.browserState==='login-required'&&p&&!p.disabled&&b&&!b.disabled})()`), 20000, 'visible gateway login');
    const pw = await evaluate(cdp, `(()=>{const r=document.querySelector('#gateway-password').getBoundingClientRect();return{x:r.x+r.width/2,y:r.y+r.height/2}})()`);
    await click(cdp, pw.x, pw.y); await cdp.send('Input.insertText', { text: password }); password = '';
    const login = await evaluate(cdp, `(()=>{const r=document.querySelector('#login-button').getBoundingClientRect();return{x:r.x+r.width/2,y:r.y+r.height/2}})()`);
    await click(cdp, login.x, login.y);
    await waitFor(() => evaluate(cdp, `document.documentElement.dataset.browserState==='workspace-ready'`), 45000, 'authenticated gateway workspace');
    let sshMarkerAckAfterTimeout = false;
    const waitConditions = {
      'gateway-ready': () => socketCount === 1 && rdp.controlled,
      'rdp-certificate-pending': () => rdp.hasPendingRdpCertificateChallenge(),
      'rdp-connected': () => rdp.rdpSession?.connected && rdp.rdpSession.connectionId === config.rdpConnectionId,
      'ssh-connected': () => rdp.sshSession?.connected && rdp.sshSession.connectionId === config.sshConnectionId
        && wire.profileConnectionId === config.sshConnectionId && isLoopbackHost(wire.profileHost)
        && wire.hasTargetConnected() && wire.targetSessionKey === `${rdp.sshSession.sessionId}:${rdp.sshSession.generation}`,
      'rdp-timeout-failed': async () => {
        if (!target || !tracker) return false;
        if (tracker.error) throw new Error(tracker.error);
        if (!tracker.failure) return false;
        const state = await evaluate(cdp, 'window.__conmanRdpAckTimeout.snapshot()');
        if (state?.error) throw new Error('page ACK injector failed');
        if (rdp.rdpSession?.closed) throw new Error('RDP session closed before exact Timeout SessionFailed notification');
        const drops = state.drops;
        validateTimeoutProof({ drops, frames: tracker.frames, failure: tracker.failure,
          elapsedMs: tracker.failure.at - drops[0]?.at });
        if (drops.some((drop) => drop.sessionId !== target.sessionId.toLowerCase() || drop.generation !== target.generation)) throw new Error('ACK drop escaped the exact RDP session generation');
        evidence.faultInjection = { ...evidence.faultInjection, droppedAckCount: drops.length, attempts: drops,
          injectorDiagnostics: projectAckTimeoutSnapshot(state), timeoutNotification: tracker.failure };
        return true;
      },
      'ssh-marker-acked': () => wire.hasTargetMarkerAck(),
      'rdp-session-closed': () => rdp.rdpSession?.closed === true,
      'ssh-session-closed': () => wire.hasTargetSessionClosed(),
    };
    for (const action of actions) {
      health();
      if (action.type === 'click') await click(cdp, action.x, action.y, action.clickCount ?? 1);
      else if (action.type === 'key') await dispatchKey(cdp, action.key);
      else if (action.type === 'wait') await waitHealthy(action.ms);
      else if (action.type === 'rdp-key') {
        await waitFor(() => { health(); return rdp.pendingInputCount === 0; }, 5000, 'RDP input replies to drain before designated timeout key');
        const prior = rdp.counts.rdpInputAccepted;
        const session = rdp.rdpSession;
        target = { sessionId: session.sessionId.toLowerCase(), generation: session.generation };
        tracker = createTimeoutTracker(target);
        inputGate = createInputAcceptanceGate({ ...target, key: action.key });
        const configured = await evaluate(cdp, `window.__conmanRdpAckTimeout.configure(${JSON.stringify(session.sessionId)},${JSON.stringify(session.generation)},${RDP_KEY_SCANCODES[action.key.toUpperCase()]})`);
        if (configured !== true) throw new Error('exact RDP timeout identity and designated input could not be fixed in the page injector');
        const gated = await evaluate(cdp, 'window.__conmanRdpAckTimeout.beginInputGate()');
        if (gated !== true) throw new Error('exact RDP designated input gate could not be armed');
        campaignStarted = true;
        await dispatchRdpAsciiKey(cdp, action.key);
        await waitFor(() => { health(); return inputGate.accepted && rdp.counts.rdpInputAccepted > prior; }, 5000, 'exact RDP keyboard input acceptance');
        const pageInput = await evaluate(cdp, 'window.__conmanRdpAckTimeout.snapshot()');
        if (pageInput?.error || pageInput?.inputAccepted !== true || pageInput.pendingInputs !== 0) throw new Error('page capture did not observe the exact designated input acceptance');
      } else if (action.type === 'ssh-marker-command') {
        await dispatchTrustedAscii(cdp, splitMarkerCommand(config.marker).command, 70);
        await dispatchKey(cdp, 'ENTER');
      } else if (action.type === 'wait-for') {
        await waitFor(async () => { health(); return await waitConditions[action.condition](); }, action.timeoutMs, action.condition);
        if (action.condition === 'ssh-marker-acked') {
          if (!tracker?.failure || !wire.hasTargetMarkerAck()) throw new Error('SSH survivor marker ACK was not observed after the exact RDP timeout');
          sshMarkerAckAfterTimeout = true;
        }
        if (action.condition === 'rdp-timeout-failed') {
          evidence.timeoutScreenshot = await captureBoundedScreenshot(cdp, outDir, 'rdp-timeout.png');
          evidence.checks.visibleTimeoutEvidenceCaptured = true;
        }
      }
    }
    health();
    const finalState = await evaluate(cdp, 'window.__conmanRdpAckTimeout.snapshot()');
    validateTimeoutProof({ drops: finalState.drops, frames: tracker.frames, failure: tracker.failure,
      elapsedMs: tracker.failure.at - finalState.drops[0]?.at });
    evidence.faultInjection.injectorDiagnostics = projectAckTimeoutSnapshot(finalState);
    evidence.browserDiagnostics = diagnostics.snapshot();
    evidence.rdp = rdp.evidence();
    evidence.ssh = { counts: wire.counts, lifecycle: wire.lifecycleEvidence() };
    const sshLiveness = wire.sessionLiveness(wire.targetSessionKey);
    if (!sshLiveness.closed || sshLiveness.status !== 'closed') throw new Error('SSH survivor did not close through its exact correlated close reply');
    evidence.checks = { ...evidence.checks, exactThreeAckDrops: true, timeoutReason: 'timeout', freshSshMarkerAckAfterTimeout: sshMarkerAckAfterTimeout,
      exactRdpClose: rdp.counts.sessionsClosed.rdp === 1, exactSshClose: rdp.counts.sessionsClosed.ssh === 1 };
    if (!evidence.checks.exactRdpClose || !evidence.checks.exactSshClose || !evidence.checks.freshSshMarkerAckAfterTimeout) throw new Error('exact session close or post-timeout SSH survivor progress was not proven');
    evidence.ssh.configuredProfileName = config.sshProfileName;
    evidence.ssh.configuredConnectionId = config.sshConnectionId;
    evidence.ssh.observedProfileHost = wire.profileHost;
    evidence.result = 'RUN_COMPLETE_AWAITING_NATIVE_RETIREMENT_REVIEW';
  } catch (error) {
    evidence.result = 'FAIL'; evidence.failure = String(error?.message ?? error).slice(0, 240); evidence.browserDiagnostics = diagnostics.snapshot();
    try { evidence.faultInjection.injectorDiagnostics = projectAckTimeoutSnapshot(await evaluate(cdp, 'window.__conmanRdpAckTimeout.snapshot()')); }
    catch { evidence.faultInjection.injectorDiagnostics = projectAckTimeoutSnapshot(null); }
    try { if (cdp) evidence.failureScreenshot = await captureBoundedScreenshot(cdp, outDir, 'failure.png'); } catch { evidence.failureScreenshot = { status: 'unavailable' }; }
    evidence.rdp = rdp.evidence(); evidence.ssh = { counts: wire.counts, lifecycle: wire.lifecycleEvidence() };
    process.exitCode = 1;
  } finally {
    password = '';
    if (cdp) { try { cdp.close(); ws?.close(); } catch {} }
    let stopped = false;
    try { await stopProcess(browser); stopped = true; }
    catch (error) { evidence.cleanupFailure = String(error?.message ?? error).slice(0, 200); evidence.result = 'FAIL'; evidence.failure ??= 'browser cleanup failed'; process.exitCode = 1; }
    if (stopped) { try { await rm(profileDir, { recursive: true, force: true }); } catch { evidence.result = 'FAIL'; evidence.failure ??= 'browser profile cleanup failed'; process.exitCode = 1; } }
    evidence.finishedAt = new Date().toISOString();
    await writeFile(path.join(outDir, 'qualification.json'), `${JSON.stringify(evidence, null, 2)}\n`, { mode: 0o600, flag: 'wx' });
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((error) => { process.stderr.write(`${String(error?.message ?? error).slice(0, 240)}\n`); process.exitCode = 1; });
}
