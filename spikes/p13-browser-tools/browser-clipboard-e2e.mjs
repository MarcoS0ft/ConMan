#!/usr/bin/env node
// Trusted-CDP qualification for the frozen browser/RDP text clipboard flow.
// Clipboard payloads are transiently compared by the WIRE observer; evidence
// contains IDs, byte lengths, hashes, and match flags, never clipboard text.
import { createHash } from 'node:crypto';
import { spawn } from 'node:child_process';
import { mkdtemp, mkdir, readFile, realpath, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { Cdp, click, evaluate, keyboardFocusAllowed, readGatewayPassword, spkiPin, trustedAsciiKeyEvents, trustedKeyEvents, waitFor } from './browser-rdp-e2e.mjs';
import { createClipboardObserver } from './browser-clipboard-observer.mjs';
import { createRdpObserver } from './browser-rdp-observer.mjs';
import { captureFailureScreenshot } from './browser-stream-fairness-e2e.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const MAX_ACTIONS = 48;
const MAX_ACTION_FILE_BYTES = 64 * 1024;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const ALLOWED_PURPOSES = new Set(['password-field', 'login', 'profile', 'certificate-accept', 'paste-menu', 'paste-text', 'remote-focus', 'copy-menu', 'copy-offered']);
const ALLOWED_KEYS = new Set(['WIN+R', 'WIN+UP', 'ENTER', 'CTRL+A', 'CTRL+V', 'CTRL+C']);
const ALLOWED_TEXT = new Set(['notepad', 'remote-marker']);
const ALLOWED_WAITS = new Set(['gateway-ready', 'profile-verified', 'certificate-pending', 'challenge-accepted', 'session-connected', 'session-frame-acked', 'paste-admitted', 'remote-offer-acked']);
const SCREENSHOTS = new Set(['notepad-open', 'browser-to-remote', 'remote-to-browser']);
const KEYBOARD_FOCUS_KEYS = new Set(['WIN+R', 'WIN+UP', 'ENTER', 'CTRL+A', 'CTRL+V', 'CTRL+C', 'TEXT']);
const MAX_DIAGNOSTIC_COUNT = 4096;
const MAX_DIAGNOSTIC_TEXT = 2048;
const MAX_DIAGNOSTIC_ARGS = 16;
const MAX_CLOSE_CODES = 8;
const MAX_STARTUP_DIAGNOSTIC_COUNT = 4096;
const FAILURE_PHASES = new Set(['preflight', 'devtools_startup', 'browser_attach', 'page_load', 'clipboard_action', 'qualification']);
const MAX_CLIPBOARD_BYTES = 1024 * 1024;
const MAX_ROUNDTRIP_LABEL = 'ascii_a_1mib';
export const DEVTOOLS_STARTUP_TIMEOUT_MS = 45_000;
export const MAX_DEVTOOLS_METADATA_BYTES = 16 * 1024;
const AUTH_ACTIONS = [
  { type: 'click', purpose: 'password-field' }, { type: 'gateway-password' }, { type: 'click', purpose: 'login' },
  { type: 'wait-for', condition: 'gateway-ready' }, { type: 'wait-for', condition: 'profile-verified' },
  { type: 'click', purpose: 'profile' }, { type: 'wait-for', condition: 'certificate-pending' },
  { type: 'click', purpose: 'certificate-accept' }, { type: 'wait-for', condition: 'challenge-accepted' },
  { type: 'wait-for', condition: 'session-connected' }, { type: 'wait-for', condition: 'session-frame-acked' },
];
const MAX_ROUNDTRIP_ACTIONS = [
  ...AUTH_ACTIONS, { type: 'key', key: 'WIN+R' }, { type: 'text', value: 'notepad' }, { type: 'key', key: 'ENTER' },
  { type: 'wait', ms: 2000 }, { type: 'key', key: 'WIN+UP' }, { type: 'wait', ms: 500 },
  { type: 'screenshot', name: 'notepad-open' }, { type: 'key', key: 'CTRL+A' },
  { type: 'seed-browser-clipboard' }, { type: 'click', purpose: 'paste-menu' }, { type: 'click', purpose: 'paste-text' },
  { type: 'wait-for', condition: 'paste-admitted' }, { type: 'click', purpose: 'remote-focus' },
  { type: 'key', key: 'CTRL+V' }, { type: 'wait', ms: 5000 }, { type: 'screenshot', name: 'browser-to-remote' },
  { type: 'key', key: 'CTRL+A' }, { type: 'key', key: 'CTRL+C' },
  { type: 'wait-for', condition: 'remote-offer-acked' }, { type: 'click', purpose: 'copy-menu' },
  { type: 'click', purpose: 'copy-offered' }, { type: 'clipboard-readback' },
  { type: 'screenshot', name: 'remote-to-browser' },
];

export function createRuntimeDiagnostics() {
  return { exceptionThrown: 0, consoleErrors: 0, classes: { borrow_conflict: 0, wasm_trap: 0, other: 0 }, websocketCloseCodes: [] };
}

export function createDevToolsStartupDiagnostics() {
  return { portFileReads: 0, readErrors: { ENOENT: 0, EACCES: 0, other: 0 }, malformedPorts: 0, validPorts: 0, metadataRejects: 0 };
}

function incrementStartupDiagnostic(diagnostics, key) {
  diagnostics[key] = Math.min(MAX_STARTUP_DIAGNOSTIC_COUNT, diagnostics[key] + 1);
}

export function recordDevToolsStartupDiagnostic(diagnostics, kind, error) {
  if (kind === 'readError') {
    const key = error?.code === 'ENOENT' || error?.code === 'EACCES' ? error.code : 'other';
    incrementStartupDiagnostic(diagnostics.readErrors, key);
  } else if (['portFileReads', 'malformedPorts', 'validPorts', 'metadataRejects'].includes(kind)) {
    incrementStartupDiagnostic(diagnostics, kind);
  }
}

export function safeClipboardFailureCode(error, progress = {}) {
  const message = typeof error?.message === 'string' ? error.message : '';
  if (message === 'Timed out waiting for isolated Chromium DevTools') {
    return progress.devtoolsStage === 'metadata_wait' ? 'chromium_devtools_metadata_timeout' : 'chromium_devtools_port_timeout';
  }
  if (message === 'Chromium exited before opening its isolated DevTools endpoint') return 'chromium_exited_before_devtools';
  return SAFE_FAILURE_MESSAGES.get(message) ?? 'driver_failure';
}

const SAFE_FAILURE_MESSAGES = new Map([
  ['remote clipboard offer session/revision identity invalid', 'remote_offer_identity_invalid'],
  ['remote clipboard offer revision or bound invalid', 'remote_offer_revision_invalid'],
  ['remote clipboard download DATA has no preceding offer', 'remote_data_without_offer'],
  ['remote clipboard ACK preceded complete DATA or was duplicated', 'remote_ack_invalid'],
  ['clipboard WIRE2 envelope invalid', 'clipboard_wire_observer_rejected'],
  ['clipboard WIRE2 direction invalid', 'clipboard_wire_observer_rejected'],
  ['clipboard WIRE2 bootstrap invalid for a fresh per-session qualification', 'clipboard_wire_observer_rejected'],
  ['clipboard WIRE2 record arrived without authenticated socket', 'clipboard_wire_observer_rejected'],
  ['clipboard WIRE2 record malformed', 'clipboard_wire_observer_rejected'],
  ['clipboard WIRE2 gateway epoch mismatch', 'clipboard_wire_observer_rejected'],
  ['clipboard WIRE2 socket closed during qualification', 'clipboard_wire_observer_rejected'],
  ['WIRE2 binary record arrived without the current authenticated socket', 'clipboard_wire_observer_rejected'],
  ['WIRE2 binary record gateway epoch changed', 'clipboard_wire_observer_rejected'],
  ['WIRE2 in record sequence invalid', 'clipboard_wire_observer_rejected'],
  ['WIRE2 out record sequence invalid', 'clipboard_wire_observer_rejected'],
  ['clipboard observer WebSocket bound or identity invalid', 'clipboard_observer_rejected'],
  ['clipboard observer WebSocket handshake invalid', 'clipboard_observer_rejected'],
  ['clipboard transfer chunk identity invalid', 'clipboard_observer_rejected'],
  ['clipboard payload bound exceeded', 'clipboard_observer_rejected'],
  ['clipboard transfer byte total mismatch', 'clipboard_observer_rejected'],
  ['clipboard payload contains NUL', 'clipboard_observer_rejected'],
  ['clipboard upload did not match its non-secret fixture marker', 'clipboard_observer_rejected'],
  ['armed remote clipboard offer did not match its non-secret fixture marker', 'remote_clipboard_observer_rejected'],
  ['clipboard fixture RDP open request did not target one exact configured saved profile', 'clipboard_observer_rejected'],
  ['clipboard fixture session-open result did not bind one fresh configured RDP generation', 'clipboard_observer_rejected'],
  ['session state notification epoch or identity invalid', 'clipboard_observer_rejected'],
  ['session state notification bound exceeded', 'clipboard_observer_rejected'],
  ['stale RDP session generation notification', 'clipboard_observer_rejected'],
  ['closed RDP session generation became connected again', 'clipboard_observer_rejected'],
  ['RDP input request bound or identity invalid', 'rdp_input_request_invalid'],
  ['RDP frame notification belongs to an unopened or closed session', 'rdp_frame_session_invalid'],
  ['RDP notification fields invalid', 'rdp_frame_notification_invalid'],
  ['RDP frame sequence did not advance', 'rdp_frame_sequence_invalid'],
  ['RDP delta notification does not name the last acknowledged base', 'rdp_frame_base_invalid'],
  ['RDP transfer notification identity changed', 'rdp_transfer_identity_invalid'],
  ['RDP chunk metadata or uniqueness invalid', 'rdp_transfer_chunk_invalid'],
  ['CMRF payload invalid', 'rdp_frame_payload_invalid'],
  ['CMRF header disagrees with RDP notification/session', 'rdp_frame_binding_invalid'],
  ['RDP transfer observer bound exceeded', 'rdp_transfer_bound_exceeded'],
  ['RDP transfer byte bound exceeded', 'rdp_transfer_byte_bound_exceeded'],
  ['RDP transfer byte total mismatch', 'rdp_transfer_byte_total_mismatch'],
  ['rdp_observer_rejected:rdp_input_request_invalid', 'rdp_input_request_invalid'],
  ['rdp_observer_rejected:rdp_frame_protocol_rejected', 'rdp_frame_protocol_rejected'],
  ['rdp_observer_rejected:rdp_transfer_protocol_rejected', 'rdp_transfer_protocol_rejected'],
  ['rdp_observer_rejected:rdp_session_protocol_rejected', 'rdp_session_protocol_rejected'],
  ['rdp_observer_rejected:rdp_observer_protocol_rejected', 'rdp_observer_protocol_rejected'],
]);

const SAFE_RDP_FRAME_FAILURE_CODES = new Set([
  'rdp_frame_session_invalid', 'rdp_frame_notification_invalid', 'rdp_frame_sequence_invalid',
  'rdp_frame_base_invalid', 'rdp_frame_payload_invalid', 'rdp_frame_binding_invalid',
]);
const SAFE_RDP_TRANSFER_FAILURE_CODES = new Set([
  'rdp_transfer_identity_invalid', 'rdp_transfer_chunk_invalid', 'rdp_transfer_bound_exceeded',
  'rdp_transfer_byte_bound_exceeded', 'rdp_transfer_byte_total_mismatch',
]);

function safeRdpObserverFailureCode(message) {
  const code = SAFE_FAILURE_MESSAGES.get(message);
  if (code === 'rdp_input_request_invalid') return code;
  if (SAFE_RDP_FRAME_FAILURE_CODES.has(code)) return 'rdp_frame_protocol_rejected';
  if (SAFE_RDP_TRANSFER_FAILURE_CODES.has(code)) return 'rdp_transfer_protocol_rejected';
  return 'rdp_observer_protocol_rejected';
}

export function createClipboardFailureProgress() {
  let phase = 'preflight';
  let actionIndex = null;
  let devtoolsStage = null;
  return {
    setPhase(next) {
      if (!FAILURE_PHASES.has(next)) throw new Error('invalid failure progress phase');
      phase = next; actionIndex = null; devtoolsStage = null;
    },
    setDevtoolsStage(next) {
      if (!['port_file_wait', 'metadata_wait'].includes(next)) throw new Error('invalid startup progress stage');
      phase = 'devtools_startup'; actionIndex = null; devtoolsStage = next;
    },
    beginAction(index) {
      if (!Number.isInteger(index) || index < 0 || index >= MAX_ACTIONS) throw new Error('invalid failure progress action index');
      phase = 'clipboard_action'; actionIndex = index + 1; devtoolsStage = null;
    },
    snapshot() { return devtoolsStage ? { phase, actionIndex, devtoolsStage } : { phase, actionIndex }; },
  };
}

export function parseDevToolsPortFile(text) {
  if (typeof text !== 'string' || text.length === 0 || text.length > 4096) return null;
  const newline = text.indexOf('\n');
  let firstLine = newline < 0 ? text : text.slice(0, newline);
  if (firstLine.endsWith('\r')) firstLine = firstLine.slice(0, -1);
  if (firstLine.length < 1 || firstLine.length > 5) return null;
  for (let i = 0; i < firstLine.length; i++) {
    const code = firstLine.charCodeAt(i);
    if (code < 48 || code > 57) return null;
  }
  const port = Number(firstLine);
  return port > 0 && port <= 65535 ? port : null;
}

function awaitAbortable(promise, signal) {
  if (signal.aborted) return Promise.reject(new Error('devtools_metadata_timeout'));
  return new Promise((resolve, reject) => {
    const onAbort = () => { signal.removeEventListener('abort', onAbort); reject(new Error('devtools_metadata_timeout')); };
    signal.addEventListener('abort', onAbort, { once: true });
    Promise.resolve(promise).then(
      (value) => { signal.removeEventListener('abort', onAbort); resolve(value); },
      (error) => { signal.removeEventListener('abort', onAbort); reject(error); },
    );
  });
}

export async function fetchDevToolsVersion(url, deadline, fetchImpl = fetch) {
  const remaining = deadline - Date.now();
  if (remaining <= 0) return null;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), Math.max(1, Math.min(250, remaining)));
  let reader;
  try {
    if (Date.now() >= deadline) return null;
    const response = await awaitAbortable(fetchImpl(url, { signal: controller.signal }), controller.signal);
    if (!response?.ok) return null;
    const contentLength = response.headers?.get?.('content-length');
    if (contentLength !== null && contentLength !== undefined
        && (!/^\d+$/.test(contentLength) || Number(contentLength) > MAX_DEVTOOLS_METADATA_BYTES)) return null;
    if (!response.body?.getReader) return null;
    reader = response.body.getReader();
    const chunks = [];
    let size = 0;
    while (true) {
      const part = await awaitAbortable(reader.read(), controller.signal);
      if (part.done) break;
      size += part.value?.byteLength ?? 0;
      if (size > MAX_DEVTOOLS_METADATA_BYTES) return null;
      chunks.push(Buffer.from(part.value));
    }
    if (Date.now() >= deadline) return null;
    let version;
    try { version = JSON.parse(Buffer.concat(chunks, size).toString('utf8')); } catch { return null; }
    if (!version || typeof version !== 'object' || Array.isArray(version)
        || typeof version.Browser !== 'string' || version.Browser.length < 1 || version.Browser.length > 256
        || typeof version.webSocketDebuggerUrl !== 'string' || version.webSocketDebuggerUrl.length > 2048) return null;
    return version;
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
    if (reader) {
      try { void reader.cancel().catch(() => {}); } catch {}
      try { reader.releaseLock(); } catch {}
    }
  }
}

function classifyRuntimeText(value) {
  if (typeof value !== 'string') return 'other';
  const sample = value.slice(0, MAX_DIAGNOSTIC_TEXT);
  if (/already borrowed|BorrowMutError|BorrowError/i.test(sample)) return 'borrow_conflict';
  if (/wasm.{0,32}trap|trap.{0,32}wasm|unreachable(?: executed)?|out of bounds memory access/i.test(sample)) return 'wasm_trap';
  return 'other';
}

export function recordRuntimeDiagnostic(diagnostics, kind, values) {
  if (!['exceptionThrown', 'consoleErrors'].includes(kind)) return;
  diagnostics[kind] = Math.min(MAX_DIAGNOSTIC_COUNT, diagnostics[kind] + 1);
  const strings = Array.isArray(values) ? values.slice(0, MAX_DIAGNOSTIC_ARGS) : [values];
  let classification = 'other';
  for (const value of strings) {
    const candidate = classifyRuntimeText(value);
    if (candidate === 'borrow_conflict') { classification = candidate; break; }
    if (candidate === 'wasm_trap') classification = candidate;
  }
  diagnostics.classes[classification] = Math.min(MAX_DIAGNOSTIC_COUNT, diagnostics.classes[classification] + 1);
}

export function recordWebSocketCloseCode(diagnostics, response) {
  if (response?.opcode !== 8 || diagnostics.websocketCloseCodes.length >= MAX_CLOSE_CODES) return;
  const payload = response.payloadData;
  if (typeof payload !== 'string' || payload.length < 4 || payload.length > 172 || !/^[A-Za-z0-9+/]*={0,2}$/.test(payload)) return;
  const bytes = Buffer.from(payload, 'base64');
  if (bytes.length < 2 || bytes.length > 125) return;
  diagnostics.websocketCloseCodes.push(bytes.readUInt16BE(0));
}

function exactKeys(value, allowed) {
  return Object.keys(value).every((key) => allowed.includes(key));
}

export function actionsFrom(text, scenario) {
  if (!['small-markers', 'max-roundtrip'].includes(scenario)) throw new Error('clipboard scenario must be explicit');
  let actions;
  try { actions = JSON.parse(text); } catch { throw new Error('actions file must be valid JSON'); }
  if (!Array.isArray(actions) || actions.length < 1 || actions.length > MAX_ACTIONS) throw new Error('actions file must have 1..48 steps');
  for (const action of actions) {
    if (!action || typeof action !== 'object' || Array.isArray(action)) throw new Error('invalid action');
    if (action.type === 'click' && exactKeys(action, ['type', 'purpose', 'x', 'y', 'clickCount']) && ALLOWED_PURPOSES.has(action.purpose)
      && Number.isFinite(action.x) && action.x >= 0 && action.x <= 1280 && Number.isFinite(action.y) && action.y >= 0 && action.y <= 800
      && [1, 2].includes(action.clickCount ?? 1) && ((action.purpose === 'profile') === ((action.clickCount ?? 1) === 2))) continue;
    if (action.type === 'gateway-password' && exactKeys(action, ['type'])) continue;
    if (action.type === 'key' && exactKeys(action, ['type', 'key']) && ALLOWED_KEYS.has(action.key)) continue;
    if (action.type === 'text' && exactKeys(action, ['type', 'value']) && ALLOWED_TEXT.has(action.value)) continue;
    if (action.type === 'seed-browser-clipboard' && exactKeys(action, ['type'])) continue;
    if (action.type === 'clipboard-readback' && exactKeys(action, ['type'])) continue;
    if (action.type === 'wait-for' && exactKeys(action, ['type', 'condition', 'timeoutMs']) && ALLOWED_WAITS.has(action.condition)
      && Number.isInteger(action.timeoutMs) && action.timeoutMs >= 1000 && action.timeoutMs <= 120000) continue;
    if (action.type === 'wait-for' && exactKeys(action, ['type', 'condition']) && ALLOWED_WAITS.has(action.condition)) continue;
    if (action.type === 'wait' && exactKeys(action, ['type', 'ms']) && Number.isInteger(action.ms) && action.ms >= 50 && action.ms <= 10000) continue;
    if (action.type === 'screenshot' && exactKeys(action, ['type', 'name']) && SCREENSHOTS.has(action.name)) continue;
    throw new Error('invalid clipboard action; see README for the action contract');
  }
  const expected = scenario === 'max-roundtrip' ? MAX_ROUNDTRIP_ACTIONS : smallMarkerActions();
  if (actions.length !== expected.length) throw new Error(`${scenario} action sequence has the wrong number of steps`);
  for (let i = 0; i < expected.length; i++) {
    const actual = { ...actions[i] }; delete actual.x; delete actual.y; delete actual.clickCount; delete actual.timeoutMs;
    if (JSON.stringify(actual) !== JSON.stringify(expected[i])) throw new Error(`${scenario} action sequence differs at step ${i + 1}`);
    if (expected[i].type === 'click') {
      if (!Number.isFinite(actions[i].x) || actions[i].x < 0 || actions[i].x > 1280 || !Number.isFinite(actions[i].y) || actions[i].y < 0 || actions[i].y > 800) throw new Error(`${scenario} click needs measured viewport coordinates`);
      const clickCount = actions[i].clickCount ?? 1;
      if (clickCount !== (expected[i].purpose === 'profile' ? 2 : 1)) throw new Error(`${scenario} click count is invalid`);
    }
    if (expected[i].type === 'wait-for') {
      const timeout = actions[i].timeoutMs ?? 30_000;
      if (!Number.isInteger(timeout) || timeout < 1000 || timeout > 120000) throw new Error(`${scenario} wait timeout is invalid`);
    }
  }
  if (scenario === 'small-markers') {
    const paste = actions.find((a) => a.type === 'seed-browser-clipboard');
    const remoteText = actions.find((a) => a.type === 'text' && a.value === 'remote-marker');
    if (!paste || !remoteText) throw new Error('small-markers requires the explicit marker round trip');
  }
  return actions;
}

function smallMarkerActions() {
  return [
    ...AUTH_ACTIONS, { type: 'key', key: 'WIN+R' }, { type: 'text', value: 'notepad' }, { type: 'key', key: 'ENTER' },
    { type: 'wait', ms: 2000 }, { type: 'key', key: 'WIN+UP' }, { type: 'wait', ms: 500 },
    { type: 'screenshot', name: 'notepad-open' }, { type: 'seed-browser-clipboard' }, { type: 'click', purpose: 'paste-menu' },
    { type: 'click', purpose: 'paste-text' }, { type: 'wait-for', condition: 'paste-admitted' }, { type: 'click', purpose: 'remote-focus' },
    { type: 'key', key: 'CTRL+V' }, { type: 'wait', ms: 500 }, { type: 'screenshot', name: 'browser-to-remote' },
    { type: 'key', key: 'CTRL+A' }, { type: 'text', value: 'remote-marker' }, { type: 'key', key: 'CTRL+A' }, { type: 'key', key: 'CTRL+C' },
    { type: 'wait-for', condition: 'remote-offer-acked' }, { type: 'click', purpose: 'copy-menu' }, { type: 'click', purpose: 'copy-offered' },
    { type: 'clipboard-readback' }, { type: 'screenshot', name: 'remote-to-browser' },
  ];
}

export function parseArgs(argv) {
  const allowed = new Set(['--scenario', '--base-url', '--tls-cert', '--out-dir', '--actions-file', '--connection-id', '--credential-id', '--expected-host', '--expected-port', '--paste-marker', '--remote-marker', '--browser']);
  const values = new Map();
  for (let i = 0; i < argv.length; i++) {
    const key = argv[i];
    if (key === '--help') return { help: true };
    if (!allowed.has(key) || !argv[i + 1] || argv[i + 1].startsWith('--')) throw new Error(`Invalid argument ${key}`);
    if (values.has(key)) throw new Error(`Duplicate argument ${key}`);
    values.set(key, argv[++i]);
  }
  for (const key of ['--scenario', '--base-url', '--tls-cert', '--out-dir', '--actions-file', '--connection-id', '--credential-id', '--expected-host', '--expected-port']) if (!values.has(key)) throw new Error(`Missing ${key}`);
  const scenario = values.get('--scenario');
  if (!['small-markers', 'max-roundtrip'].includes(scenario)) throw new Error('--scenario must be small-markers or max-roundtrip');
  const markerOptions = ['--paste-marker', '--remote-marker'];
  if (scenario === 'small-markers') {
    for (const key of markerOptions) if (!values.has(key)) throw new Error(`Missing ${key} for small-markers`);
  } else if (markerOptions.some((key) => values.has(key))) throw new Error('max-roundtrip does not accept marker options');
  const base = new URL(values.get('--base-url'));
  if (base.protocol !== 'https:' || base.username || base.password || base.search || base.hash || base.pathname !== '/' || !['localhost', '127.0.0.1', '[::1]'].includes(base.hostname)) throw new Error('--base-url must be HTTPS loopback without credentials/query/fragment');
  const expectedHost = values.get('--expected-host').toLowerCase();
  const expectedPort = Number(values.get('--expected-port'));
  if (expectedHost !== '10.200.0.103' || !/^[1-9]\d{0,4}$/.test(values.get('--expected-port')) || expectedPort !== 3389) throw new Error('RDP endpoint must be the authorized 10.200.0.103:3389 target');
  for (const name of ['--connection-id', '--credential-id']) if (!/^[1-9]\d{0,18}$/.test(values.get(name)) || BigInt(values.get(name)) > 9223372036854775807n) throw new Error(`--${name.slice(2)} must be a positive signed-64-bit decimal ID`);
  if (scenario === 'small-markers') {
    for (const name of markerOptions) if (!/^[A-Z0-9_-]{8,96}$/.test(values.get(name))) throw new Error(`${name} must be 8..96 uppercase ASCII letters/digits/_/-`);
    if (values.get('--paste-marker') === values.get('--remote-marker')) throw new Error('paste and remote markers must differ');
  }
  base.pathname = '/';
  return { scenario, base, tlsCert: path.resolve(values.get('--tls-cert')), outDir: path.resolve(values.get('--out-dir')), actionsFile: path.resolve(values.get('--actions-file')), connectionId: values.get('--connection-id'), credentialId: values.get('--credential-id'), expectedHost, expectedPort, pasteMarker: values.get('--paste-marker'), remoteMarker: values.get('--remote-marker'), browser: values.get('--browser') ?? process.env.P13_CHROMIUM ?? 'chromium-browser' };
}

function help() {
  return `Usage: node browser-clipboard-e2e.mjs --scenario small-markers|max-roundtrip --base-url https://localhost:PORT/ --tls-cert CERT --out-dir NEW_DIR --actions-file FLOW.json --connection-id ID --credential-id ID --expected-host 10.200.0.103 --expected-port 3389 [--paste-marker MARKER --remote-marker MARKER] [--browser PATH]\n\nReads only the gateway password from stdin. Requires one preseeded saved RDP profile for the exact host, port, and credential, and measured coordinates. ` +
    `small-markers requires distinct 8..96 character tokens. max-roundtrip sends and returns exactly 1 MiB of deterministic ASCII through the clipboard path without typing the payload.`;
}

async function stopProcess(proc) {
  if (!proc?.pid) return;
  try { process.kill(-proc.pid, 'SIGTERM'); } catch { try { proc.kill('SIGTERM'); } catch {} }
  await Promise.race([new Promise((resolve) => proc.once('exit', resolve)), delay(3000)]);
  if (proc.exitCode === null) { try { process.kill(-proc.pid, 'SIGKILL'); } catch {} }
}

function focusSnapshotSource() {
  return `(()=>{const e=document.activeElement,c=document.querySelector('#canvas'),s=e?getComputedStyle(e):null;return {documentFocused:document.hasFocus(),visibility:document.visibilityState,canvasFocused:!!c&&e===c,activeTag:e?.tagName?.toLowerCase()??null,activeType:e?.getAttribute?.('type')??null,nextSiblingIsCanvas:e?.nextElementSibling===c,inputAutocapitalize:e?.getAttribute?.('autocapitalize')??null,inputPosition:s?.position??null,inputZIndex:s?.zIndex??null,inputOpacity:s?.opacity??null,inputVisibility:s?.visibility??null}})()`;
}

async function assertClickTarget(cdp, purpose, x, y) {
  const target = purpose === 'password-field' ? "document.querySelector('#gateway-password')" : purpose === 'login' ? "document.querySelector('#login-button')" : "document.querySelector('#canvas')";
  const valid = await evaluate(cdp, `(()=>{const t=${target},r=t?.getBoundingClientRect(),e=document.elementFromPoint(${x},${y}),s=t?getComputedStyle(t):null;return !!t&&!!r&&r.width>0&&r.height>0&&s.display!=='none'&&s.visibility!=='hidden'&&${x}>=r.left&&${x}<=r.right&&${y}>=r.top&&${y}<=r.bottom&&e===t})()`);
  if (!valid) throw new Error(`Measured ${purpose} coordinate does not hit its visible target`);
}

export async function typeTrustedAscii(cdp, text, { waitForInputDrain, sleep = delay, delayMs = 150 } = {}) {
  if (typeof text !== 'string' || text.length < 1 || text.length > 96 || !/^[A-Za-z0-9_-]+$/.test(text)) throw new Error('RDP text must be a bounded non-secret ASCII fixture token');
  if (typeof waitForInputDrain !== 'function' || typeof sleep !== 'function' || !Number.isFinite(delayMs) || delayMs < 0) throw new Error('trusted ASCII input pacing requires a bounded drain waiter');
  for (const char of text) {
    for (const event of trustedAsciiKeyEvents(char)) await cdp.send('Input.dispatchKeyEvent', event);
    // Do not split Shift-modified characters: the entire balanced key sequence
    // is sent before waiting for the gateway's exact outstanding count to drain.
    await waitForInputDrain();
    await sleep(delayMs);
  }
}

async function runActions(cdp, actions, observer, rdpObserver, secrets, config, evidence, progress) {
  const sessionKey = () => observer.sessionKeyForOpenedConnection(config.connectionId);
  const sessionEvidence = () => { const key = sessionKey(); return key ? observer.sessionEvidence(key) : null; };
  const waitForInputDrain = () => waitFor(() => sessionEvidence()?.sessionInput.outstanding === 0, 5000, 'RDP session input queue drain');
  const waitCondition = async (condition) => {
    observer.assertHealthy();
    if (rdpObserver.error) throw new Error(`rdp_observer_rejected:${safeRdpObserverFailureCode(rdpObserver.error)}`);
    const current = sessionEvidence();
    switch (condition) {
      case 'gateway-ready': {
        const ready = observer.activeWs !== null && rdpObserver.activeWs !== null && await evaluate(cdp, `(()=>{const root=document.documentElement,c=document.querySelector('#canvas'),r=c?.getBoundingClientRect(),s=c?getComputedStyle(c):null;return root.dataset.browserState==='workspace-ready'&&!!r&&r.width>0&&r.height>0&&!c.inert&&c.getAttribute('aria-hidden')!=='true'&&s.display!=='none'&&s.visibility!=='hidden'&&Number(s.opacity)>0})()`);
        if (!ready) return false;
        const requiredBytes = config.scenario === 'max-roundtrip' ? MAX_CLIPBOARD_BYTES : Math.max(Buffer.byteLength(config.pasteMarker, 'utf8'), Buffer.byteLength(config.remoteMarker, 'utf8'));
        if (!rdpObserver.supportsCapability('rdp') || observer.maxClipboardBytes < requiredBytes) throw new Error('gateway capability/clipboard limit is below this scenario payload');
        if (config.scenario === 'max-roundtrip' && observer.maxClipboardBytes !== MAX_CLIPBOARD_BYTES) throw new Error('max-roundtrip requires exactly 1 MiB advertised clipboard capacity');
        evidence.checks.negotiatedClipboardBytes = observer.maxClipboardBytes;
        return true;
      }
      case 'profile-verified': {
        const profile = rdpObserver.profileEvidence(config.connectionId);
        const verified = profile?.snapshotObserved === true && profile.visible === true && profile.hostMatched === true && profile.usesCredential === true;
        if (verified) evidence.profileBinding = { connectionId: profile.connectionId, credentialId: profile.credentialId, host: profile.expectedHost, port: profile.expectedPort, verified: true };
        return verified;
      }
      case 'certificate-pending': return current?.certificatePending === true;
      case 'challenge-accepted': return current?.certificateAccepted === true;
      case 'session-connected': return current?.connected === true && current?.certificateAccepted === true;
      case 'session-frame-acked': return current?.connected === true && !!sessionKey() && rdpObserver.hasAckedKeyframe(sessionKey());
      case 'paste-admitted': return !!sessionKey() && observer.hasPasteAccepted(sessionKey());
      case 'remote-offer-acked': return !!sessionKey() && observer.hasRemoteTransferAcked(sessionKey());
      default: return false;
    }
  };
  const assertCanvasKeyboard = async (key) => {
    if (typeof key !== 'string' || !KEYBOARD_FOCUS_KEYS.has(key)) throw new Error('RDP keyboard action has an unsupported focus key');
    const focus = await evaluate(cdp, focusSnapshotSource());
    if (!keyboardFocusAllowed({ key, ...focus })) throw new Error('RDP keyboard action requires the focused, visible application canvas');
    if (!evidence.focus) evidence.focus = [];
    if (evidence.focus.length < 24) evidence.focus.push({ key, documentFocused: focus.documentFocused, visibility: focus.visibility, canvasFocused: focus.canvasFocused });
  };
  for (let index = 0; index < actions.length; index++) {
    const action = actions[index];
    progress.beginAction(index);
    if (action.type === 'click') {
      if (action.purpose === 'profile') {
        const profile = rdpObserver.profileEvidence(config.connectionId);
        if (!(profile?.snapshotObserved && profile.visible && profile.hostMatched && profile.usesCredential)) throw new Error('Saved RDP profile host, port, and credential were not verified before open');
      }
      if (action.purpose === 'certificate-accept' && sessionEvidence()?.certificatePending !== true) throw new Error('Certificate acceptance click requires the exact active session challenge to be pending');
      if (action.purpose === 'paste-menu') evidence.checks.pasteArmed = observer.armPaste(sessionKey());
      await assertClickTarget(cdp, action.purpose, action.x, action.y);
      await click(cdp, action.x, action.y, action.clickCount ?? 1);
      if (action.purpose === 'login') secrets.gateway = '';
    } else if (action.type === 'gateway-password') {
      let password = secrets.gateway;
      if (!password) throw new Error('Gateway password is unavailable');
      try { await cdp.send('Input.insertText', { text: password }); }
      finally { password = ''; secrets.gateway = ''; }
    } else if (action.type === 'key') {
      await assertCanvasKeyboard(action.key);
      await waitForInputDrain();
      if (action.key === 'CTRL+C') evidence.checks.remoteCopyArmed = observer.armRemoteCopy(sessionKey());
      const events = trustedKeyEvents(action.key);
      if (events) for (const event of events) await cdp.send('Input.dispatchKeyEvent', event);
      else if (action.key === 'ENTER') {
        await cdp.send('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13 });
        await cdp.send('Input.dispatchKeyEvent', { type: 'keyUp', key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13 });
      } else throw new Error('Unsupported trusted key action');
    } else if (action.type === 'text') {
      await assertCanvasKeyboard('TEXT');
      await waitForInputDrain();
      const value = action.value === 'notepad' ? 'notepad' : action.value === 'paste-marker' ? config.pasteMarker : config.remoteMarker;
      await typeTrustedAscii(cdp, value, { waitForInputDrain, sleep: delay, delayMs: 150 });
    } else if (action.type === 'seed-browser-clipboard') {
      const expression = config.scenario === 'max-roundtrip'
        ? `(async()=>{await navigator.clipboard.writeText('A'.repeat(${MAX_CLIPBOARD_BYTES}));return true})()`
        : `(async()=>{const value=${JSON.stringify(config.pasteMarker)};await navigator.clipboard.writeText(value);return await navigator.clipboard.readText()===value})()`;
      const seeded = await evaluate(cdp, expression);
      if (seeded !== true) throw new Error('Origin-scoped browser clipboard fixture seed did not read back');
      evidence.checks.browserClipboardSeeded = true;
    } else if (action.type === 'clipboard-readback') {
      const expression = config.scenario === 'max-roundtrip'
        ? `(async()=>{const value=await navigator.clipboard.readText();if(value.length!==${MAX_CLIPBOARD_BYTES})return {matches:false,length:value.length};for(let i=0;i<value.length;i++)if(value.charCodeAt(i)!==65)return {matches:false,length:${MAX_CLIPBOARD_BYTES}};return {matches:true,length:${MAX_CLIPBOARD_BYTES}}})()`
        : `(async()=>await navigator.clipboard.readText()===${JSON.stringify(config.remoteMarker)})()`;
      const result = await waitFor(() => evaluate(cdp, expression), 30_000, 'remote text copied into browser clipboard');
      const matched = config.scenario === 'max-roundtrip' ? result?.matches === true && result?.length === MAX_CLIPBOARD_BYTES : result === true;
      if (!matched) throw new Error('Browser clipboard readback did not match the scenario payload');
      if (config.scenario === 'max-roundtrip') evidence.checks.browserClipboardReadbackBytes = result.length;
      evidence.checks.remoteClipboardReadbackMatches = true;
    } else if (action.type === 'wait-for') {
      await waitFor(() => waitCondition(action.condition), action.timeoutMs ?? 30_000, action.condition);
      evidence.checks[action.condition] = true;
      if (action.condition === 'paste-admitted') evidence.checks.pasteWire = sessionEvidence()?.paste;
      if (action.condition === 'remote-offer-acked') evidence.checks.remoteWire = sessionEvidence()?.remote;
      if (action.condition === 'paste-admitted') await delay(1000);
    } else if (action.type === 'wait') await delay(action.ms);
    else if (action.type === 'screenshot') {
      const passwordPresent = await evaluate(cdp, `Array.from(document.querySelectorAll('input[type="password"]')).some((e)=>e.value.length>0)`);
      if (passwordPresent) throw new Error('Refusing screenshot while the gateway password field contains text');
      const result = await cdp.send('Page.captureScreenshot', { format: 'png', captureBeyondViewport: false });
      const bytes = Buffer.from(result.data, 'base64');
      if (bytes.length > 16 * 1024 * 1024) throw new Error('clipboard screenshot exceeds 16 MiB');
      const file = `${action.name}.png`;
      await writeFile(path.join(config.outDir, file), bytes, { mode: 0o600, flag: 'wx' });
      evidence.screenshots[file] = createHash('sha256').update(bytes).digest('hex');
      evidence.screenshotVisualReviewRequired = true;
    }
  }
}

async function main() {
  const config = parseArgs(process.argv.slice(2));
  if (config.help) { console.log(help()); return; }
  const actionsBuffer = await readFile(config.actionsFile);
  if (actionsBuffer.length > MAX_ACTION_FILE_BYTES) throw new Error('clipboard actions file exceeds 64 KiB');
  const actions = actionsFrom(actionsBuffer.toString('utf8'), config.scenario);
  const parent = path.dirname(config.outDir);
  await mkdir(parent, { recursive: true, mode: 0o700 });
  const realParent = await realpath(parent);
  config.outDir = path.join(realParent, path.basename(config.outDir));
  if (!path.relative(ROOT, config.outDir).startsWith('..')) throw new Error('evidence must be outside the source tree');
  await mkdir(config.outDir, { mode: 0o700 });
  const tempRoot = process.env.P13_BROWSER_TMPDIR ?? os.tmpdir();
  await mkdir(tempRoot, { recursive: true, mode: 0o700 });
  const realTemp = await realpath(tempRoot);
  if (!path.relative(ROOT, realTemp).startsWith('..')) throw new Error('browser profile must be outside the source tree');
  const browserProfile = await mkdtemp(path.join(realTemp, 'conman-clipboard-browser-'));
  const observer = createClipboardObserver({
    mode: config.scenario,
    maxBytes: MAX_CLIPBOARD_BYTES,
    profiles: [config.scenario === 'max-roundtrip' ? { connectionId: config.connectionId } : { connectionId: config.connectionId, pasteMarker: config.pasteMarker, remoteMarker: config.remoteMarker }],
  });
  const rdpObserver = createRdpObserver({ profiles: [{ connectionId: config.connectionId, credentialId: config.credentialId, expectedHost: config.expectedHost, expectedPort: config.expectedPort }] });
  const runtimeDiagnostics = createRuntimeDiagnostics();
  const devtoolsStartupDiagnostics = createDevToolsStartupDiagnostics();
  const progress = createClipboardFailureProgress();
  const evidence = { result: 'RUNNING', scenario: config.scenario, connectionId: config.connectionId, credentialId: config.credentialId, expectedEndpoint: { host: config.expectedHost, port: config.expectedPort }, baseOrigin: config.base.origin, browserVersion: null, viewport: null, checks: {}, screenshots: {}, wire: null, runtimeDiagnostics, devtoolsStartupDiagnostics, startedAt: new Date().toISOString(), screenshotVisualReviewRequired: false };
  const browserArgs = ['--headless=new', '--no-sandbox', '--disable-dev-shm-usage', '--disable-background-networking', '--disable-extensions', '--window-size=1280,800', '--force-device-scale-factor=1', `--user-data-dir=${browserProfile}`, '--remote-debugging-port=0', '--remote-allow-origins=*', 'about:blank'];
  browserArgs.splice(1, 0, `--ignore-certificate-errors-spki-list=${spkiPin(config.tlsCert, config.base.hostname.replace(/^\[|\]$/g, ''))}`);
  let browser, pageWs, browserWs, cdp, browserCdp, wireRequestId = null;
  let secrets = { gateway: '' };
  try {
    secrets = await readGatewayPassword();
    progress.setPhase('devtools_startup');
    browser = spawn(config.browser, browserArgs, { detached: process.platform !== 'win32', stdio: 'ignore' });
    let port = null, version = null;
    progress.setDevtoolsStage('port_file_wait');
    const deadline = Date.now() + DEVTOOLS_STARTUP_TIMEOUT_MS;
    while (Date.now() < deadline) {
      progress.setDevtoolsStage('port_file_wait');
      recordDevToolsStartupDiagnostic(devtoolsStartupDiagnostics, 'portFileReads');
      let portFile;
      try {
        portFile = await readFile(path.join(browserProfile, 'DevToolsActivePort'), 'utf8');
      } catch (error) {
        recordDevToolsStartupDiagnostic(devtoolsStartupDiagnostics, 'readError', error);
      }
      if (portFile !== undefined) {
        const candidate = parseDevToolsPortFile(portFile);
        if (candidate === null) recordDevToolsStartupDiagnostic(devtoolsStartupDiagnostics, 'malformedPorts');
        else {
          recordDevToolsStartupDiagnostic(devtoolsStartupDiagnostics, 'validPorts');
          progress.setDevtoolsStage('metadata_wait');
          const metadata = await fetchDevToolsVersion(`http://127.0.0.1:${candidate}/json/version`, deadline);
          if (metadata) { port = candidate; version = metadata; break; }
          recordDevToolsStartupDiagnostic(devtoolsStartupDiagnostics, 'metadataRejects');
        }
      }
      if (browser.exitCode !== null) throw new Error('Chromium exited before opening its isolated DevTools endpoint');
      const remaining = deadline - Date.now();
      if (remaining > 0) await delay(Math.min(100, remaining));
    }
    if (port === null) throw new Error('Timed out waiting for isolated Chromium DevTools');
    progress.setPhase('browser_attach');
    evidence.browserVersion = version.Browser;
    browserWs = new WebSocket(version.webSocketDebuggerUrl);
    await new Promise((resolve, reject) => { browserWs.addEventListener('open', resolve, { once: true }); browserWs.addEventListener('error', reject, { once: true }); });
    browserCdp = new Cdp(browserWs);
    await browserCdp.send('Browser.grantPermissions', { origin: config.base.origin, permissions: ['clipboardReadWrite', 'clipboardSanitizedWrite'] });
    evidence.checks.clipboardPermissionsOrigin = config.base.origin;
    const target = await (await fetch(`http://127.0.0.1:${port}/json/new?about:blank`, { method: 'PUT' })).json();
    pageWs = new WebSocket(target.webSocketDebuggerUrl);
    await new Promise((resolve, reject) => { pageWs.addEventListener('open', resolve, { once: true }); pageWs.addEventListener('error', reject, { once: true }); });
    cdp = new Cdp(pageWs);
    cdp.on('Runtime.exceptionThrown', (params) => {
      const details = params?.exceptionDetails;
      recordRuntimeDiagnostic(runtimeDiagnostics, 'exceptionThrown', [details?.text, details?.exception?.description, details?.exception?.value]);
    });
    cdp.on('Runtime.consoleAPICalled', (params) => {
      if (params?.type !== 'error') return;
      const args = Array.isArray(params.args) ? params.args.slice(0, MAX_DIAGNOSTIC_ARGS).flatMap((arg) => [arg?.description, typeof arg?.value === 'string' ? arg.value : undefined]) : [];
      recordRuntimeDiagnostic(runtimeDiagnostics, 'consoleErrors', args);
    });
    const socketOrigin = config.base.origin.replace(/^https:/, 'wss:');
    cdp.on('Network.webSocketCreated', (params) => {
      const clipboardAccepted = observer.socketCreated(params.requestId, params.url, socketOrigin);
      const rdpAccepted = rdpObserver.socketCreated(params.requestId, params.url, socketOrigin);
      if (clipboardAccepted && rdpAccepted) wireRequestId = params.requestId;
    });
    cdp.on('Network.webSocketHandshakeResponseReceived', (params) => { if (params.requestId === wireRequestId) { observer.socketHandshake(params.requestId, params.response.status); rdpObserver.socketHandshake(params.requestId, params.response.status); } });
    cdp.on('Network.webSocketClosed', (params) => { if (params.requestId === wireRequestId) { observer.socketClosed(params.requestId); rdpObserver.socketClosed(params.requestId); } });
    cdp.on('Network.webSocketFrameReceived', (params) => {
      if (params.requestId !== wireRequestId) return;
      if (params.response.opcode === 8) recordWebSocketCloseCode(runtimeDiagnostics, params.response);
      else if (params.response.opcode === 1) { observer.pushText('in', params.response.payloadData); rdpObserver.pushText('in', params.response.payloadData); }
      else if (params.response.opcode === 2) { const bytes = Buffer.from(params.response.payloadData, 'base64'); observer.pushBinary('in', bytes); rdpObserver.pushBinary('in', bytes); bytes.fill(0); }
    });
    cdp.on('Network.webSocketFrameSent', (params) => {
      if (params.requestId !== wireRequestId) return;
      if (params.response.opcode === 8) recordWebSocketCloseCode(runtimeDiagnostics, params.response);
      else if (params.response.opcode === 1) { observer.pushText('out', params.response.payloadData); rdpObserver.pushText('out', params.response.payloadData); }
      else if (params.response.opcode === 2) { const bytes = Buffer.from(params.response.payloadData, 'base64'); observer.pushBinary('out', bytes); rdpObserver.pushBinary('out', bytes); bytes.fill(0); }
    });
    await cdp.send('Page.enable'); await cdp.send('Runtime.enable'); await cdp.send('Network.enable');
    await cdp.send('Network.setCacheDisabled', { cacheDisabled: true });
    await cdp.send('Emulation.setDeviceMetricsOverride', { width: 1280, height: 800, deviceScaleFactor: 1, mobile: false });
    progress.setPhase('page_load');
    await cdp.send('Page.navigate', { url: config.base.href });
    await waitFor(() => evaluate(cdp, `(()=>{const root=document.documentElement,p=document.querySelector('#gateway-password'),b=document.querySelector('#login-button');return root.dataset.browserState==='login-required'&&!!p&&!!b&&!p.disabled&&!b.disabled&&p.offsetWidth>0&&b.offsetWidth>0})()`), 20_000, 'visible gateway login form');
    const viewport = await evaluate(cdp, '({innerWidth,innerHeight,devicePixelRatio,hasFocus:document.hasFocus(),visibility:document.visibilityState})');
    if (viewport.innerWidth !== 1280 || viewport.innerHeight !== 800 || viewport.devicePixelRatio !== 1) throw new Error('Chromium viewport must be 1280x800 at DPR 1');
    evidence.viewport = viewport;
    evidence.checks.loginFormVisible = true;
    await runActions(cdp, actions, observer, rdpObserver, secrets, config, evidence, progress);
    progress.setPhase('qualification');
    observer.assertHealthy();
    if (rdpObserver.error) throw new Error('RDP workspace/session observer rejected qualification traffic');
    const sessionKey = observer.sessionKeyForConnection(config.connectionId);
    const sessionWire = sessionKey ? observer.sessionEvidence(sessionKey) : null;
    if (!sessionWire?.connected || sessionWire.controlState !== 'controlled_by_this_browser' || sessionWire.connectionId !== config.connectionId) throw new Error('Clipboard proof was not bound to the connected, controlled configured RDP profile');
    const verifiedProfile = rdpObserver.profileEvidence(config.connectionId);
    if (!(verifiedProfile?.snapshotObserved && verifiedProfile.visible && verifiedProfile.hostMatched && verifiedProfile.usesCredential && verifiedProfile.expectedHost === config.expectedHost && verifiedProfile.expectedPort === config.expectedPort && verifiedProfile.credentialId === config.credentialId)) throw new Error('Final profile binding did not match the exact configured host, port, and credential');
    if (sessionWire.counts.certificateChallenges !== 1 || sessionWire.counts.certificateAccepted !== 1 || !sessionWire.certificateAccepted) throw new Error('The exact fresh-session RDP certificate challenge was not accepted through trusted UI input and correlated WIRE reply');
    if (!sessionWire.paste?.matchesFixtureMarker || !sessionWire.paste?.queueAdmission || !sessionWire.paste?.serverAck) throw new Error('Browser-to-remote path lacks exact clipboard payload, WIRE2 ACK, and ClipboardAccepted admission');
    if (!sessionWire.remote?.matchesFixtureMarker || !sessionWire.remote?.browserAck || !evidence.checks.remoteClipboardReadbackMatches) throw new Error('Remote-to-browser path lacks exact offer, acknowledged transfer, and marker readback');
    if (config.scenario === 'max-roundtrip') {
      if (observer.maxClipboardBytes !== MAX_CLIPBOARD_BYTES || sessionWire.paste.bytes !== MAX_CLIPBOARD_BYTES || sessionWire.remote.bytes !== MAX_CLIPBOARD_BYTES
        || sessionWire.paste.payloadLabel !== MAX_ROUNDTRIP_LABEL || sessionWire.remote.payloadLabel !== MAX_ROUNDTRIP_LABEL
        || sessionWire.counts.pasteDataRecords !== 4 || sessionWire.counts.remoteDataRecords !== 4 || evidence.checks.browserClipboardReadbackBytes !== MAX_CLIPBOARD_BYTES) {
        throw new Error('Maximum clipboard round trip did not prove exact 1 MiB payloads and four DATA records per direction');
      }
      evidence.checks.maxClipboardRoundtrip = { bytes: MAX_CLIPBOARD_BYTES, payloadLabel: MAX_ROUNDTRIP_LABEL, pasteDataRecords: 4, remoteDataRecords: 4 };
    }
    if (evidence.screenshots['notepad-open.png'] === undefined || evidence.screenshots['browser-to-remote.png'] === undefined || evidence.screenshots['remote-to-browser.png'] === undefined) throw new Error('Clipboard evidence screenshots are incomplete');
    evidence.wire = sessionWire;
    evidence.profileBinding = { connectionId: verifiedProfile.connectionId, credentialId: verifiedProfile.credentialId, host: verifiedProfile.expectedHost, port: verifiedProfile.expectedPort, verified: true };
    evidence.checks.clipboardTransfersCorrelated = true;
    evidence.checks.queueAdmissionOnly = 'ClipboardAccepted indicates native actor admission; visible Notepad screenshot requires human review';
    evidence.result = 'PASS_AUTOMATED_VISUAL_REVIEW_REQUIRED';
  } catch (error) {
    const failureProgress = progress.snapshot();
    evidence.result = 'FAIL'; evidence.failure = safeClipboardFailureCode(error, failureProgress);
    Object.assign(evidence, { failureProgress });
    const sessionKey = observer.sessionKeyForOpenedConnection(config.connectionId);
    evidence.wire = (sessionKey && observer.sessionEvidence(sessionKey)) ?? observer.evidence.profiles[0] ?? observer.evidence;
    const failureProfile = rdpObserver.profileEvidence(config.connectionId);
    if (failureProfile) evidence.profileBinding = { connectionId: failureProfile.connectionId, credentialId: failureProfile.credentialId, host: failureProfile.expectedHost, port: failureProfile.expectedPort, snapshotObserved: failureProfile.snapshotObserved, hostMatched: failureProfile.hostMatched, credentialMatched: failureProfile.usesCredential };
    if (cdp) {
      try {
        const passwordPresent = await evaluate(cdp, `Array.from(document.querySelectorAll('input[type="password"]')).some((e)=>e.value.length>0)`);
        if (!passwordPresent) {
          const screenshot = await captureFailureScreenshot(cdp, config.outDir);
          evidence.failureScreenshot = screenshot;
          evidence.screenshots['failure.png'] = screenshot.sha256;
        } else evidence.failureScreenshot = { status: 'suppressed_password_present' };
      } catch { evidence.failureScreenshot = { status: 'unavailable' }; }
    }
    process.exitCode = 1;
  } finally {
    secrets.gateway = '';
    if (browserCdp) { try { await browserCdp.send('Browser.resetPermissions'); } catch {} }
    if (cdp) { try { cdp.close(); pageWs.close(); } catch {} }
    if (browserCdp) { try { browserCdp.close(); browserWs.close(); } catch {} }
    if (browser) await stopProcess(browser);
    await rm(browserProfile, { recursive: true, force: true });
    evidence.finishedAt = new Date().toISOString();
    await writeFile(path.join(config.outDir, 'qualification.json'), `${JSON.stringify(evidence, null, 2)}\n`, { mode: 0o600, flag: 'wx' });
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  if (process.argv.includes('--help')) console.log(help());
  else main().catch(() => { process.stderr.write('clipboard driver setup or qualification failed\n'); process.exitCode = 1; });
}
