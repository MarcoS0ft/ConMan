#!/usr/bin/env node
// Fixed 8-session packaged resource soak. One browser/CDP owner drives the
// real UI; observers receive the same validated gateway WebSocket records.
import { createHash } from 'node:crypto';
import { spawn } from 'node:child_process';
import { mkdtemp, mkdir, readFile, realpath, rm, stat, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  Cdp, evaluate, spkiPin, waitFor,
} from './browser-rdp-e2e.mjs';
import {
  captureScreenshotHash, dispatchAscii, dispatchChord,
  dispatchEnter, focusCanvas, parseArgs as parseTwoRdpArgs, pointClick, openSavedProfile,
  prepareTwoRdpSessions, qualifySession, coordinatesFrom as rdpCoordinatesFrom,
  RDP_CLIPBOARD_FIXTURE_MARKERS,
} from './browser-rdp-two-session-e2e.mjs';
import { createRdpObserver } from './browser-rdp-observer.mjs';
import { createClipboardObserver } from './browser-clipboard-observer.mjs';
import { dispatchTrustedAscii, observeWire, webSocketOrigin } from './browser-ssh-e2e.mjs';
import { stopProcess } from './browser-stream-fairness-e2e.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const SOAK_SECONDS = 1800;
const PERIOD_SECONDS = 60;
const PROFILE_COUNT = 6;
const MAX_STDIN_BUFFER_BYTES = 1152;
const RESOURCE_LIMITS = Object.freeze({ gatewayRssBytes: 768 * 1024 * 1024,
  chromiumTreeRssBytes: 2 * 1024 * 1024 * 1024, driverRssBytes: 1024 * 1024 * 1024,
  browserStagingBytes: 128 * 1024 * 1024,
  sampleIntervalSeconds: 5, driftWindowSeconds: 300, driftAbsoluteBytes: 32 * 1024 * 1024,
  driftRelative: 0.2 });
const ID_RE = /^[1-9]\d{0,18}$/;
const LABEL_RE = /^[a-f]$/;
const MARKER_RE = /^[A-Z0-9_-]{1,20}$/;
const SESSION_UUID = '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}';
const SESSION_GENERATION = '(0|[1-9]\\d{0,19})';
const MAX_SESSION_GENERATION = 18_446_744_073_709_551_615n;
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const exactKeys = (value, keys) => value && typeof value === 'object' && !Array.isArray(value)
  && Object.keys(value).sort().join(',') === [...keys].sort().join(',');

export function canonicalRdpSessionIdentity(key) {
  if (typeof key !== 'string') throw new Error('RDP observer session identity was invalid');
  const match = new RegExp(`^(${SESSION_UUID})/${SESSION_GENERATION}$`, 'i').exec(key);
  if (!match || BigInt(match[2]) > MAX_SESSION_GENERATION) throw new Error('RDP observer session identity was invalid');
  return `${match[1].toLowerCase()}/${BigInt(match[2])}`;
}

export function canonicalSshSessionIdentity(key) {
  if (typeof key !== 'string') throw new Error('SSH observer session identity was invalid');
  const match = new RegExp(`^(${SESSION_UUID}):${SESSION_GENERATION}$`, 'i').exec(key);
  if (!match || BigInt(match[2]) > MAX_SESSION_GENERATION) throw new Error('SSH observer session identity was invalid');
  return `${match[1].toLowerCase()}/${BigInt(match[2])}`;
}

export function assertSoakHealth({ observer, clipboard, keys, fixture, wires, runtimeDiagnostics }) {
  for (const wire of wires) wire.assertHealthy();
  observer.assertHealthy(); clipboard.assertHealthy();
  for (const label of ['a', 'b']) {
    const sessionKey = keys[label === 'a' ? 'keyA' : 'keyB'];
    const state = observer.sessionLiveness(sessionKey);
    if (!state || state.status !== 'connected' || state.failed || state.closed) throw new Error(`RDP ${label} left its connected state during the soak`);
  }
  for (let index = 0; index < fixture.profiles.length; index++) {
    const profile = fixture.profiles[index], wire = wires[index];
    const state = wire.sessionLiveness(wire.targetSessionKey);
    if (!state || state.status !== 'connected' || state.closed) throw new Error(`SSH ${profile.label} left its connected state during the soak`);
  }
  assertNoBrowserDiagnostics(runtimeDiagnostics);
}

export function assertNoBrowserDiagnostics(runtimeDiagnostics) {
  if (runtimeDiagnostics.runtimeExceptions || runtimeDiagnostics.logErrors
      || runtimeDiagnostics.unexpectedResume401Responses || runtimeDiagnostics.unexpectedResumeRequests) {
    throw new Error('browser runtime or console error occurred');
  }
}

export async function waitUntilHealthy(targetMs, healthCheck, { now = () => performance.now(), pause = sleep, intervalMs = 250 } = {}) {
  while (true) {
    healthCheck();
    const remaining = targetMs - now();
    if (remaining <= 0) { healthCheck(); return; }
    await pause(Math.min(intervalMs, remaining));
  }
}

function point(value) {
  return exactKeys(value, ['x', 'y']) && Number.isFinite(value.x) && Number.isFinite(value.y)
    && value.x >= 0 && value.x <= 10000 && value.y >= 0 && value.y <= 10000;
}

export function fixtureFrom(text) {
  let value;
  try { value = JSON.parse(text); } catch { throw new Error('SSH fixture must be valid JSON'); }
  if (!exactKeys(value, ['profiles']) || !Array.isArray(value.profiles)
      || value.profiles.length !== PROFILE_COUNT) {
    throw new Error('SSH fixture must contain exactly six profiles');
  }
  const labels = new Set(), connections = new Set(), names = new Set(), prefixes = new Set();
  const profiles = value.profiles.map((profile) => {
    const keys = ['label', 'connectionId', 'expectedHost', 'profileName', 'open', 'challengeAccept', 'tab', 'canvas', 'close', 'markerPrefix'];
    if (!exactKeys(profile, keys) || !LABEL_RE.test(profile.label) || !ID_RE.test(profile.connectionId)
        || BigInt(profile.connectionId) > 9223372036854775807n
        || typeof profile.expectedHost !== 'string' || !profile.expectedHost.trim()
        || profile.expectedHost.length > 253 || /[\s/\\]/.test(profile.expectedHost)
        || typeof profile.profileName !== 'string' || !profile.profileName.trim() || profile.profileName.length > 128
        || !['open', 'challengeAccept', 'tab', 'canvas', 'close'].every((key) => point(profile[key]))
        || !MARKER_RE.test(profile.markerPrefix)) throw new Error('SSH fixture contains an invalid profile');
    const host = profile.expectedHost.toLowerCase();
    if (labels.has(profile.label) || connections.has(profile.connectionId)
        || names.has(profile.profileName) || prefixes.has(profile.markerPrefix)) {
      throw new Error('SSH fixture saved profile IDs, names, and marker prefixes must be unique');
    }
    labels.add(profile.label); connections.add(profile.connectionId);
    names.add(profile.profileName); prefixes.add(profile.markerPrefix);
    return { ...profile, expectedHost: host };
  });
  if ([...labels].sort().join('') !== 'abcdef') throw new Error('SSH fixture labels must be a through f');
  return { profiles };
}

export function csrfFromLoginResponse(body, manifest) {
  if (typeof body !== 'string' || Buffer.byteLength(body, 'utf8') > 1024) {
    throw new Error('same-origin login response exceeded its fixed bound');
  }
  let value;
  try { value = JSON.parse(body); } catch { throw new Error('same-origin login response was invalid'); }
  if (!exactKeys(value, ['csrf_token', 'build_id', 'schema'])
      || typeof manifest?.build_id !== 'string' || !Number.isInteger(manifest?.schema)
      || value.build_id !== manifest.build_id || value.schema !== manifest.schema
      || typeof value.csrf_token !== 'string' || !/^[0-9a-f]{64}$/.test(value.csrf_token)) {
    throw new Error('same-origin login response did not match the current manifest');
  }
  return value.csrf_token;
}

function safeNetworkUrl(value) {
  try {
    const url = new URL(value);
    const path = url.pathname.split('/').map((segment) => {
      if (!segment) return '';
      if (segment.length > 24 || /^\d+$/.test(segment) || /^[0-9a-f]{16,}$/i.test(segment)
          || /[A-Z]/.test(segment) && /\d/.test(segment) || !/^[a-zA-Z0-9._~-]+$/.test(segment)) return '<redacted>';
      return segment;
    }).join('/').slice(0, 160);
    return { origin: url.origin.slice(0, 160), path };
  } catch {
    return { origin: null, path: '<invalid>' };
  }
}

export function createTransportDiagnostics(expectedOrigin) {
  const httpOrigin = expectedOrigin.replace(/^wss:/, 'https:').replace(/^ws:/, 'http:');
  const resumeUrl = new URL('/api/v1/session/resume', httpOrigin).href;
  const state = {
    expected: { origin: expectedOrigin, path: '/api/v1/ws' },
    created: 0, sameOriginCreated: 0, expectedEndpointCreated: 0, rejectedByObservers: 0,
    handshakeResponses: 0, handshake101: 0, handshakeOther: 0, handshakeStatusCounts: {}, closed: 0,
    sentFrames: { text: 0, binary: 0, other: 0 }, receivedFrames: { text: 0, binary: 0, other: 0 },
    logErrors: 0, expectedResume401LogErrors: 0, sockets: [], logSources: [],
  };
  const resumeRequests = new Map();
  let mainFrameId = null;
  let mainLoaderId = null;
  let loginStarted = false;
  let logoutRecoveryArmed = false;
  let logoutLoaderId = null;
  let explicitReloadArmed = false;
  let explicitReloadLoaderId = null;
  let startupResumeCount = 0;
  let logoutRecoveryCount = 0;
  let explicitReloadCount = 0;
  const bump = (value) => Math.min(1_000_000, value + 1);
  const observeSocket = (url, accepted) => {
    state.created = bump(state.created);
    const safe = safeNetworkUrl(url);
    if (safe.origin === expectedOrigin) state.sameOriginCreated = bump(state.sameOriginCreated);
    if (safe.origin === expectedOrigin && safe.path === '/api/v1/ws') state.expectedEndpointCreated = bump(state.expectedEndpointCreated);
    if (!accepted) state.rejectedByObservers = bump(state.rejectedByObservers);
    if (state.sockets.length < 8) state.sockets.push({ ...safe, accepted: accepted === true });
  };
  const observeHandshake = (status) => {
    state.handshakeResponses = bump(state.handshakeResponses);
    const key = Number.isInteger(status) && status >= 100 && status <= 599 ? String(status) : 'invalid';
    state.handshakeStatusCounts[key] = bump(state.handshakeStatusCounts[key] ?? 0);
    if (status === 101) state.handshake101 = bump(state.handshake101);
    else state.handshakeOther = bump(state.handshakeOther);
  };
  const observeFrame = (direction, opcode) => {
    const table = direction === 'sent' ? state.sentFrames : state.receivedFrames;
    const kind = opcode === 1 ? 'text' : opcode === 2 ? 'binary' : 'other';
    table[kind] = bump(table[kind]);
  };
  const observeLogError = (entry, runtimeDiagnostics) => {
    state.logErrors = bump(state.logErrors);
    const safe = entry?.url ? safeNetworkUrl(entry.url) : { origin: null, path: null };
    const requestId = typeof entry?.networkRequestId === 'string' ? entry.networkRequestId : null;
    const request = entry?.source === 'network' && entry?.url === resumeUrl && requestId
      ? resumeRequests.get(requestId)
      : null;
    if (request) {
      if (request.logSeen) return;
      request.logSeen = true;
      if (request.verified) {
        creditExpectedResumeLog(request, runtimeDiagnostics);
      } else {
        request.logPending = true;
      }
    }
    if (state.logSources.length < 8) {
      const sources = new Set(['xml', 'javascript', 'network', 'storage', 'appcache', 'rendering', 'security', 'other']);
      state.logSources.push({ source: sources.has(entry?.source) ? entry.source : 'other', ...safe });
    }
  };
  const creditExpectedResumeLog = (request, runtimeDiagnostics) => {
    if (request.credited || !request.verified || !request.logSeen) return;
    request.credited = true;
    state.expectedResume401LogErrors = bump(state.expectedResume401LogErrors);
    runtimeDiagnostics.expectedResume401LogErrors = bump(runtimeDiagnostics.expectedResume401LogErrors ?? 0);
    runtimeDiagnostics.logErrors = Math.max(0, runtimeDiagnostics.logErrors - 1);
  };
  const observeMainFrame = (event) => {
    const frame = event?.frame;
    if (!frame || frame.parentId) return;
    if (explicitReloadArmed && typeof frame.loaderId === 'string' && frame.loaderId
        && frame.loaderId !== logoutLoaderId && explicitReloadLoaderId === null) {
      explicitReloadLoaderId = frame.loaderId;
    }
    mainFrameId = frame.id;
    if (typeof frame.loaderId === 'string' && frame.loaderId) mainLoaderId = frame.loaderId;
  };
  const observeRequest = (event, runtimeDiagnostics) => {
    if (event.request?.url === new URL('/api/v1/login', httpOrigin).href && event.request?.method === 'POST') loginStarted = true;
    if (event.redirectResponse) {
      const redirected = resumeRequests.get(event.requestId);
      if (redirected) redirected.redirected = true;
      return;
    }
    if (event.request?.url !== resumeUrl || event.request?.method !== 'POST' || !event.requestId) return;
    if (resumeRequests.has(event.requestId)) return;
    if (resumeRequests.size >= 4) {
      state.unexpectedResumeRequests = bump(state.unexpectedResumeRequests ?? 0);
      if (runtimeDiagnostics) runtimeDiagnostics.unexpectedResumeRequests = bump(runtimeDiagnostics.unexpectedResumeRequests ?? 0);
      return;
    }
    let phase = null;
    const exactMainLoader = event.frameId === mainFrameId && !!event.loaderId && event.loaderId === mainLoaderId;
    if (exactMainLoader && !event.redirectResponse && !loginStarted && startupResumeCount === 0) {
      startupResumeCount++;
      phase = 'startup';
    } else if (exactMainLoader && !event.redirectResponse && logoutRecoveryArmed && logoutRecoveryCount === 0 && event.loaderId === logoutLoaderId) {
      logoutRecoveryCount++;
      phase = 'logout-recovery';
    } else if (exactMainLoader && !event.redirectResponse && explicitReloadArmed && explicitReloadCount === 0
        && explicitReloadLoaderId && event.loaderId === explicitReloadLoaderId) {
      explicitReloadCount++;
      phase = 'explicit-reload';
    }
    resumeRequests.set(event.requestId, { phase, logPending: false, logSeen: false, verified: false, redirected: !!event.redirectResponse, credited: false });
  };
  const observeResponse = (event, runtimeDiagnostics) => {
    const request = resumeRequests.get(event.requestId);
    if (!request) return;
    const response = event.response;
    if (!request.phase) {
      if (!request.redirected && response?.url === resumeUrl && response?.status === 401) {
        state.unexpectedResume401Responses = bump(state.unexpectedResume401Responses ?? 0);
        runtimeDiagnostics.unexpectedResume401Responses = bump(runtimeDiagnostics.unexpectedResume401Responses ?? 0);
      }
      resumeRequests.delete(event.requestId);
      return;
    }
    const verified = !request.redirected && response?.url === resumeUrl && response?.status === 401;
    request.verified = verified;
    if (verified && request.logPending && request.logSeen) creditExpectedResumeLog(request, runtimeDiagnostics);
    if (!verified) request.logPending = false;
  };
  return { state, observeSocket, observeHandshake, observeFrame, observeLogError,
    observeRequest, observeResponse, observeMainFrame,
    armExpectedLogoutResume() {
      if (!loginStarted || logoutRecoveryArmed || explicitReloadArmed || !mainFrameId || !mainLoaderId) return false;
      logoutLoaderId = mainLoaderId;
      logoutRecoveryArmed = true;
      return true;
    },
    armExpectedExplicitReload() {
      if (!logoutRecoveryArmed || explicitReloadArmed || !logoutLoaderId) return false;
      explicitReloadArmed = true;
      return true;
    },
    observeClosed() { state.closed = bump(state.closed); }, snapshot() { return JSON.parse(JSON.stringify(state)); } };
}

function captureLoginCsrf(cdp, origin) {
  const loginUrl = new URL('/api/v1/login', origin).href;
  const requests = new Set(), responses = new Set();
  let token = null, failed = false, seen = false;
  cdp.on('Network.requestWillBeSent', (event) => {
    if (event.request?.url !== loginUrl || event.request?.method !== 'POST') return;
    if (seen || event.redirectResponse) { failed = true; token = null; return; }
    seen = true;
    requests.add(event.requestId);
  });
  cdp.on('Network.responseReceived', (event) => {
    if (!requests.has(event.requestId)) return;
    requests.delete(event.requestId);
    const response = event.response;
    const contentLength = Object.entries(response?.headers ?? {}).find(([name]) => name.toLowerCase() === 'content-length')?.[1];
    const boundedLength = contentLength === undefined || (typeof contentLength === 'string'
      && /^(0|[1-9]\d{0,3})$/.test(contentLength) && Number(contentLength) <= 1024);
    if (response?.url !== loginUrl || response.status !== 200 || response.mimeType !== 'application/json' || !boundedLength) {
      failed = true; token = null; return;
    }
    responses.add(event.requestId);
  });
  cdp.on('Network.loadingFinished', (event) => {
    if (!responses.delete(event.requestId)) return;
    void (async () => {
      const result = await cdp.send('Network.getResponseBody', { requestId: event.requestId });
      let body = result?.base64Encoded === true
        ? new TextDecoder('utf-8', { fatal: true }).decode(Buffer.from(result.body ?? '', 'base64'))
        : result?.body;
      const manifest = await evaluate(cdp, 'window.__conmanManifest');
      const capturedToken = csrfFromLoginResponse(body, manifest);
      body = '';
      if (failed || token !== null) { failed = true; token = null; return; }
      token = capturedToken;
    })().catch(() => { failed = true; token = null; });
  });
  cdp.on('Network.loadingFailed', (event) => {
    if (requests.delete(event.requestId) || responses.delete(event.requestId)) { failed = true; token = null; }
  });
  return {
    value() { if (failed || !seen || token === null) throw new Error('same-origin login CSRF capture was unavailable'); return token; },
    clear() { token = null; failed = true; },
  };
}

export function parseArgs(argv) {
  const allowed = new Set(['--base-url', '--tls-cert', '--out-dir', '--coordinates-file', '--ssh-profiles-file',
    '--connection-id-a', '--credential-id-a', '--expected-host-a', '--connection-id-b', '--credential-id-b',
    '--expected-host-b', '--browser']);
  const values = new Map();
  for (let i = 0; i < argv.length; i++) {
    const key = argv[i];
    if (key === '--help' || key === '-h') return { help: true };
    if (!allowed.has(key) || values.has(key) || i + 1 >= argv.length) throw new Error(`Invalid or duplicate argument: ${key}`);
    values.set(key, argv[++i]);
  }
  for (const key of ['--base-url', '--out-dir', '--coordinates-file', '--ssh-profiles-file', '--connection-id-a',
    '--credential-id-a', '--expected-host-a', '--connection-id-b', '--credential-id-b', '--expected-host-b']) {
    if (!values.has(key)) throw new Error(`Missing ${key}`);
  }
  let base;
  try { base = new URL(values.get('--base-url')); } catch { throw new Error('--base-url must be a loopback HTTPS origin'); }
  if (base.protocol !== 'https:' || !['localhost', '127.0.0.1', '[::1]'].includes(base.hostname)
      || base.username || base.password || base.search || base.hash) throw new Error('--base-url must be a loopback HTTPS origin');
  if (values.has('--tls-cert') && !path.isAbsolute(values.get('--tls-cert'))) throw new Error('--tls-cert must be an absolute path');
  const rdpArgs = ['--base-url', base.href, '--out-dir', values.get('--out-dir'), '--coordinates-file', values.get('--coordinates-file')];
  if (values.has('--tls-cert')) rdpArgs.push('--tls-cert', values.get('--tls-cert'));
  for (const suffix of ['a', 'b']) for (const key of [`--connection-id-${suffix}`, `--credential-id-${suffix}`, `--expected-host-${suffix}`]) rdpArgs.push(key, values.get(key));
  if (values.has('--browser')) rdpArgs.push('--browser', values.get('--browser'));
  const rdp = parseTwoRdpArgs(rdpArgs);
  return {
    base,
    outDir: path.resolve(values.get('--out-dir')),
    coordinatesFile: path.resolve(values.get('--coordinates-file')),
    sshProfilesFile: path.resolve(values.get('--ssh-profiles-file')),
    browser: values.get('--browser') ?? process.env.P13_CHROMIUM ?? 'chromium-browser',
    tlsCert: values.has('--tls-cert') ? path.resolve(values.get('--tls-cert')) : null,
    rdp,
    profiles: rdp.profiles,
  };
}

export function createLineReader(stream) {
  let buffered = Buffer.alloc(0);
  let ended = false;
  let error = null;
  const waiters = [];
  const deliver = () => {
    while (waiters.length) {
      const newline = buffered.indexOf(10);
      if (newline >= 0) {
        const line = buffered.subarray(0, newline);
        buffered = buffered.subarray(newline + 1);
        waiters.shift().resolve(line);
      } else if (error || ended) waiters.shift().reject(error ?? new Error('stdin closed'));
      else break;
    }
  };
  let closed = false;
  const onData = (chunk) => {
    if (closed) return;
    const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    if (bytes.length > MAX_STDIN_BUFFER_BYTES - buffered.length) {
      error ??= new Error('stdin buffer exceeds fixed limit');
      buffered.fill(0); buffered = Buffer.alloc(0); deliver(); return;
    }
    buffered = Buffer.concat([buffered, bytes]); deliver();
  };
  const onEnd = () => { ended = true; deliver(); };
  const onError = (cause) => { error = cause; deliver(); };
  stream.on('data', onData); stream.on('end', onEnd); stream.on('error', onError); stream.resume();
  return {
    async readLine(maxBytes) {
      if (buffered.length > maxBytes && buffered.indexOf(10) < 0) throw new Error('stdin line exceeds limit');
      let line;
      if (buffered.includes(10)) {
        const newline = buffered.indexOf(10); line = buffered.subarray(0, newline); buffered = buffered.subarray(newline + 1);
      } else {
        line = await new Promise((resolve, reject) => { waiters.push({ resolve, reject }); deliver(); });
      }
      if (line.length > maxBytes) throw new Error('stdin line exceeds limit');
      return line.at(-1) === 13 ? line.subarray(0, line.length - 1) : line;
    },
    hasTrailingBytes() { return buffered.length > 0; },
    close() {
      if (closed) return;
      closed = true; stream.pause(); stream.off('data', onData); stream.off('end', onEnd); stream.off('error', onError);
      error ??= new Error('stdin reader closed');
      buffered.fill(0); buffered = Buffer.alloc(0); deliver();
    },
  };
}

async function readStartupSecret(reader) {
  const bytes = await reader.readLine(1024);
  const secret = bytes.toString('utf8'); bytes.fill(0);
  if (!secret || reader.hasTrailingBytes()) throw new Error('stdin must contain only the gateway password line before READY');
  return secret;
}

export async function waitForGo(reader) {
  let timeout;
  let line;
  try {
    line = await Promise.race([
      reader.readLine(128),
      new Promise((_, reject) => { timeout = setTimeout(() => reject(new Error('timed out waiting for external sampler GO')), 5 * 60 * 1000); }),
    ]);
  } finally { clearTimeout(timeout); }
  if (reader.hasTrailingBytes()) throw new Error('stdin must contain one GO line with no trailing bytes');
  let message;
  try { message = JSON.parse(line.toString('utf8')); } catch { throw new Error('stdin GO line must be JSON'); }
  if (!exactKeys(message, ['command']) || message.command !== 'GO') throw new Error('stdin GO line was invalid');
}

export function commandFor(profile, cycle) {
  if (!profile || typeof profile.markerPrefix !== 'string' || !MARKER_RE.test(profile.markerPrefix)
      || !Number.isInteger(cycle) || cycle < 0 || cycle > 30) throw new Error('cycle marker is outside the fixed trusted ASCII contract');
  const suffix = cycle === 0 ? 'INIT' : `C${String(cycle).padStart(2, '0')}`;
  const output = `${profile.markerPrefix}${suffix}`;
  const command = `printf '%s%s\\n' '${profile.markerPrefix}' '${suffix}'`;
  if (command.includes(output)) throw new Error('split marker appeared literally in command input');
  return { output, command };
}

async function waitForDevTools(browser, profileDir) {
  const deadline = Date.now() + 15000;
  while (Date.now() < deadline) {
    try {
      const line = (await readFile(path.join(profileDir, 'DevToolsActivePort'), 'utf8')).split(/\r?\n/, 1)[0];
      if (/^\d{1,5}$/.test(line) && Number(line) > 0 && Number(line) <= 65535) return Number(line);
    } catch {}
    if (browser.exitCode !== null) throw new Error('Chromium exited before opening isolated DevTools');
    await sleep(100);
  }
  throw new Error('timed out waiting for isolated Chromium DevTools');
}

async function openSshProfiles({ cdp, fixture, wires, evidence, rdpKeys }) {
  const sessionKeys = new Set([canonicalRdpSessionIdentity(rdpKeys.keyA), canonicalRdpSessionIdentity(rdpKeys.keyB)]);
  for (let index = 0; index < fixture.profiles.length; index++) {
    const profile = fixture.profiles[index];
    const wire = wires[index];
    await waitFor(() => wire.profileConnectionId === profile.connectionId && wire.profileHost, 30000, `exact SSH workspace profile ${profile.label}`);
    if (wire.profileHost !== profile.expectedHost) throw new Error(`SSH ${profile.label} saved host did not match its declared fixture host`);
    await openSavedProfile(cdp, profile.open);
    const key = await waitFor(() => wire.targetSessionKey, 45000, `SSH ${profile.label} open identity`);
    if (wire.profileConnectionId !== profile.connectionId || wire.observerError) throw new Error(`SSH ${profile.label} profile/session identity mismatch`);
    const canonicalKey = canonicalSshSessionIdentity(key);
    if (sessionKeys.has(canonicalKey)) throw new Error(`SSH ${profile.label} reused an existing exact session identity`);
    sessionKeys.add(canonicalKey);
    await waitFor(() => wire.hasTargetChallenge() || wire.hasTargetConnected(), 60000, `SSH ${profile.label} trust decision or connection`);
    if (wire.hasTargetChallenge() && !wire.hasTargetChallengeAccepted()) {
      await pointClick(cdp, profile.challengeAccept);
      await waitFor(() => wire.hasTargetChallengeAccepted(), 30000, `SSH ${profile.label} exact host-key acceptance`);
    }
    await waitFor(() => wire.hasTargetConnected() && wire.hasTargetTerminalReady(), 90000, `SSH ${profile.label} connected and initial terminal snapshot ACK`);
    const baseline = { snapshots: wire.counts.markerSnapshots, acks: wire.counts.markerSnapshotAcks };
    const { output, command } = commandFor(profile, 0);
    await pointClick(cdp, profile.tab);
    await focusCanvas(cdp, profile.canvas);
    await dispatchTrustedAscii(cdp, command);
    await dispatchEnter(cdp);
    await waitFor(() => wire.counts.markerSnapshots > baseline.snapshots
      && wire.counts.markerSnapshotAcks > baseline.acks, 30000, `SSH ${profile.label} initial output marker ACK`);
    evidence.sessions[`ssh-${profile.label}`] = {
      kind: 'ssh', connectionId: profile.connectionId, sessionKey: key,
      configuredExpectedHost: profile.expectedHost, observedProfileHost: wire.profileHost,
      initialOutputAck: output, perInputAcceptance: 'inferred from exact-session execution output and terminal transfer ACK',
      cyclesCompleted: 0,
    };
  }
}

async function waitForSteady(predicate, timeoutMs, label, healthCheck) {
  const deadline = performance.now() + timeoutMs;
  while (performance.now() < deadline) {
    healthCheck();
    const result = await predicate();
    healthCheck();
    if (result) return result;
    await sleep(100);
  }
  healthCheck();
  throw new Error(`timed out waiting for ${label}`);
}

async function qualifyRdpInitial({ cdp, coords, observer, clipboard, config, outDir, evidence, transportHealth }) {
  const keys = await prepareTwoRdpSessions({ cdp, observer, clipboardObserver: clipboard,
    coords, config, evidence, secrets: config.secrets, transportHealth });
  await qualifySession({ label: 'a', key: keys.keyA, cdp, coords, rdp: observer, clipboard, outDir, evidence });
  await qualifySession({ label: 'b', key: keys.keyB, cdp, coords, rdp: observer, clipboard, outDir, evidence });
  evidence.sessions.a.cyclesCompleted = 0;
  evidence.sessions.b.cyclesCompleted = 0;
  return keys;
}

async function runRdpCycle({ label, key, cdp, coords, observer, clipboard, cycle, healthCheck }) {
  healthCheck();
  const tab = coords[`tab${label.toUpperCase()}`], canvas = coords[`canvas${label.toUpperCase()}`];
  await pointClick(cdp, tab);
  await focusCanvas(cdp, canvas);
  const baseline = await waitForSteady(() => {
    const candidate = observer.latestAckedVisibleFrame(key);
    return candidate?.acked ? candidate : false;
  }, 30000, `RDP ${label} exact ACKed reactivated baseline`, healthCheck);
  const before = clipboard.sessionEvidence(key)?.counts.sessionInputAccepted ?? 0;
  const marker = `${label.toUpperCase()}${String(cycle).padStart(2, '0')}`;
  await dispatchChord(cdp, 'CTRL+A');
  await dispatchAscii(cdp, marker, clipboard, key);
  healthCheck();
  const frame = await waitForSteady(() => {
    const candidate = observer.latestAckedFrameAfterInputs(key, baseline.sequence);
    return candidate?.acked && BigInt(candidate.sequence) > BigInt(baseline.sequence) ? candidate : false;
  }, 30000, `RDP ${label} cycle ${cycle} newer input frame ACK`, healthCheck);
  const hash = await captureScreenshotHash(cdp);
  if (!observer.presentation(frame.sessionId, frame.generation, frame.epoch, frame.sequence, hash)) {
    throw new Error(`RDP ${label} cycle ${cycle} screenshot did not bind to exact ACKed frame`);
  }
  if ((clipboard.sessionEvidence(key)?.counts.sessionInputAccepted ?? 0) <= before) {
    throw new Error(`RDP ${label} cycle ${cycle} had no correlated accepted input`);
  }
  return { sequence: frame.sequence, epoch: frame.epoch, acceptedDelta: (clipboard.sessionEvidence(key)?.counts.sessionInputAccepted ?? 0) - before, screenshotSha256: hash };
}

async function captureWarmupRdpVisual({ label, key, cdp, coords, observer, clipboard, healthCheck, outDir }) {
  const cycleEvidence = await runRdpCycle({ label, key, cdp, coords, observer, clipboard, cycle: 0, healthCheck });
  await sleep(800);
  healthCheck();
  const result = await cdp.send('Page.captureScreenshot', { format: 'png', captureBeyondViewport: false });
  const png = Buffer.from(result?.data ?? '', 'base64');
  result.data = '';
  if (png.length < 64 || png.length > 2 * 1024 * 1024
      || png.subarray(0, 8).toString('hex') !== '89504e470d0a1a0a') {
    png.fill(0);
    throw new Error(`RDP ${label} warmup screenshot was not a bounded PNG`);
  }
  const file = `warmup-rdp-${label}.png`;
  const sha256 = createHash('sha256').update(png).digest('hex');
  const bytes = png.length;
  try {
    await writeFile(path.join(outDir, file), png, { mode: 0o600, flag: 'wx' });
  } finally {
    png.fill(0);
  }
  healthCheck();
  return { ...cycleEvidence, file, bytes, sha256, settleDelayMs: 800 };
}

async function runSshCycle({ cdp, profile, wire, cycle, markerIndex, healthCheck }) {
  healthCheck();
  const baseline = { snapshots: wire.counts.markerSnapshots, acks: wire.counts.markerSnapshotAcks };
  const { output, command } = commandFor(profile, cycle);
  activeMarkers[markerIndex] = output;
  await pointClick(cdp, profile.tab);
  await focusCanvas(cdp, profile.canvas);
  await dispatchTrustedAscii(cdp, command);
  healthCheck();
  await dispatchEnter(cdp);
  healthCheck();
  await waitForSteady(() => wire.counts.markerSnapshots > baseline.snapshots
    && wire.counts.markerSnapshotAcks > baseline.acks, 30000, `SSH ${profile.label} cycle ${cycle} exact output ACK`, healthCheck);
  return { outputAck: output, snapshotDelta: wire.counts.markerSnapshots - baseline.snapshots,
    ackDelta: wire.counts.markerSnapshotAcks - baseline.acks };
}

async function runSoak({ cdp, coords, fixture, wires, observer, clipboard, keys, evidence, healthCheck }) {
  const started = performance.now();
  const rows = [];
  for (let cycle = 1; cycle <= 30; cycle++) {
    const slot = started + (cycle - 1) * PERIOD_SECONDS * 1000;
    await waitUntilHealthy(slot, healthCheck);
    const cycleStart = performance.now();
    const presentations = {};
    for (const label of ['a', 'b']) {
      const result = await runRdpCycle({ label, key: keys[label === 'a' ? 'keyA' : 'keyB'], cdp, coords, observer, clipboard, cycle, healthCheck });
      presentations[`rdp-${label}`] = result;
      evidence.sessions[label].cyclesCompleted++;
    }
    for (let i = 0; i < fixture.profiles.length; i++) {
      const profile = fixture.profiles[i];
      presentations[`ssh-${profile.label}`] = await runSshCycle({ cdp, profile, wire: wires[i], cycle, markerIndex: i, healthCheck });
      evidence.sessions[`ssh-${profile.label}`].cyclesCompleted++;
    }
    const elapsed = performance.now() - cycleStart;
    if (elapsed > PERIOD_SECONDS * 1000) throw new Error(`soak action cycle ${cycle} exceeded its fixed 60-second cadence`);
    rows.push({ cycle, elapsedMs: Math.round(elapsed), completedSessions: 8, sessions: presentations });
  }
  await waitUntilHealthy(started + SOAK_SECONDS * 1000, healthCheck);
  healthCheck();
  evidence.soak = { durationSeconds: SOAK_SECONDS, cadenceSeconds: PERIOD_SECONDS, cycles: rows };
}

async function closeAll({ cdp, coords, fixture, wires, observer, keys }) {
  for (let i = fixture.profiles.length - 1; i >= 0; i--) {
    const profile = fixture.profiles[i];
    const wire = wires[i];
    await pointClick(cdp, profile.close);
    await waitFor(() => wire.hasTargetSessionClosed(), 30000, `SSH ${profile.label} exact close result`);
  }
  await pointClick(cdp, coords.closeB);
  await waitFor(() => observer.session(keys.keyB)?.closed === true, 30000, 'RDP B exact close result');
  await pointClick(cdp, coords.closeA);
  await waitFor(() => observer.session(keys.keyA)?.closed === true, 30000, 'RDP A exact close result');
  const ledger = await readBrowserStagingLedger(cdp);
  return ledger;
}

async function readBrowserStagingLedger(cdp) {
  return await evaluate(cdp, `import('/assets/pkg/conman_web.js').then(m=>{
    const peak=typeof m.browser_staging_peak_bytes==='function'?m.browser_staging_peak_bytes():undefined;
    const used=typeof m.browser_staging_used_bytes==='function'?m.browser_staging_used_bytes():undefined;
    return {available:typeof peak==='number'&&Number.isInteger(peak)&&typeof used==='number'&&Number.isInteger(used),
      peakBytes:Number.isInteger(peak)?peak:null,usedBytes:Number.isInteger(used)?used:null};
  }).catch(()=>({available:false,peakBytes:null,usedBytes:null}))`);
}

async function logoutAfterLedgerRead({ cdp, csrfCapture, origin, transportDiagnostics }) {
  const token = csrfCapture.value();
  let result;
  try {
    result = await evaluate(cdp, `(async()=>{const r=await fetch('/api/v1/logout',{method:'POST',credentials:'same-origin',cache:'no-store',redirect:'error',headers:{'X-CSRF-Token':${JSON.stringify(token)}}});return {status:r.status,redirected:r.redirected,url:r.url,origin:new URL(r.url).origin}})()`);
  } finally {
    csrfCapture.clear();
  }
  if (!result || ![200, 204].includes(result.status) || result.redirected || result.origin !== origin) {
    throw new Error('same-origin gateway logout did not return HTTP 200 or 204');
  }
  if (!transportDiagnostics?.armExpectedLogoutResume()) throw new Error('post-logout resume 401 expectation could not be armed');
  await waitFor(() => evaluate(cdp, `document.documentElement.dataset.browserState==='login-required'`), 30000, 'gateway logout and browser session cleanup');
  if (!transportDiagnostics.armExpectedExplicitReload()) throw new Error('explicit-reload resume 401 expectation could not be armed');
  await cdp.send('Page.reload', { ignoreCache: false });
  await waitFor(() => evaluate(cdp, `document.documentElement.dataset.browserState==='login-required'`), 30000, 'explicit reload and browser session cleanup');
}

async function captureFailureScreenshot(cdp, outDir) {
  if (!cdp) return { available: false };
  try {
    await evaluate(cdp, `(()=>{const e=document.querySelector('#gateway-password');if(e instanceof HTMLInputElement&&e.type==='password')e.value='';return true})()`);
    const result = await cdp.send('Page.captureScreenshot', { format: 'png', captureBeyondViewport: false });
    const png = Buffer.from(result?.data ?? '', 'base64');
    result.data = '';
    if (png.length < 64 || png.length > 2 * 1024 * 1024 || png.subarray(0, 8).toString('hex') !== '89504e470d0a1a0a') {
      png.fill(0);
      return { available: false };
    }
    const file = 'resource-soak-failure.png';
    await writeFile(path.join(outDir, file), png, { mode: 0o600, flag: 'wx' });
    const bytes = png.length;
    png.fill(0);
    return { available: true, file, bytes };
  } catch {
    return { available: false };
  }
}

function usage() {
  return `Usage: node browser-resource-soak-e2e.mjs --base-url https://localhost:PORT/ --out-dir NEW_DIR --coordinates-file RDP_COORDS.json --ssh-profiles-file SSH_PROFILES.json --connection-id-a ID --credential-id-a ID --expected-host-a HOST --connection-id-b ID --credential-id-b ID --expected-host-b HOST [--tls-cert CERT] [--browser PATH]\n\nReads the gateway password line on stdin, then emits RESOURCE_SOAK_READY with only this driver PID. Start the external RSS sampler as a sibling process and send one JSON line {"command":"GO"} to begin the fixed 30-minute phase.\n`;
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.help) { console.log(usage()); return; }
  const coordsText = await readFile(args.coordinatesFile, 'utf8');
  if (Buffer.byteLength(coordsText) > 32 * 1024) throw new Error('RDP coordinate file exceeds byte limit');
  const coords = rdpCoordinatesFrom(coordsText);
  const fixtureInfo = await stat(args.sshProfilesFile);
  if (fixtureInfo.size > 32 * 1024) throw new Error('SSH fixture exceeds byte limit');
  const fixture = fixtureFrom(await readFile(args.sshProfilesFile, 'utf8'));
  const rdpConnectionIds = new Set(args.profiles.map((profile) => profile.connectionId));
  if (fixture.profiles.some((profile) => rdpConnectionIds.has(profile.connectionId))) {
    throw new Error('all eight saved profiles must have distinct connection IDs');
  }
  const startupReader = createLineReader(process.stdin);
  let secret;
  try { secret = await readStartupSecret(startupReader); }
  finally { startupReader.close(); }
  const secrets = { gateway: secret };
  secret = '';
  const outputDir = args.outDir;
  if (outputDir === ROOT || outputDir.startsWith(`${ROOT}${path.sep}`)) throw new Error('evidence must be outside the checkout');
  await mkdir(path.dirname(outputDir), { recursive: true, mode: 0o700 });
  const resolvedOutput = path.join(await realpath(path.dirname(outputDir)), path.basename(outputDir));
  if (resolvedOutput === ROOT || resolvedOutput.startsWith(`${ROOT}${path.sep}`)) throw new Error('evidence must be outside the checkout');
  await mkdir(resolvedOutput, { mode: 0o700 });
  const tmpBase = process.env.P13_BROWSER_TMPDIR ?? os.tmpdir();
  const requestedTmp = path.resolve(tmpBase);
  if (requestedTmp === ROOT || requestedTmp.startsWith(`${ROOT}${path.sep}`)) throw new Error('browser profile must be outside the checkout');
  await mkdir(tmpBase, { recursive: true, mode: 0o700 });
  const realTmpBase = await realpath(tmpBase);
  if (realTmpBase === ROOT || realTmpBase.startsWith(`${ROOT}${path.sep}`)) throw new Error('browser profile must be outside the checkout');
  const profileDir = await mkdtemp(path.join(realTmpBase, 'conman-resource-soak-'));
  const browserArgs = ['--headless=new', '--no-sandbox', '--disable-dev-shm-usage', '--disable-background-networking', '--disable-extensions', '--window-size=1280,800', '--force-device-scale-factor=1', `--user-data-dir=${profileDir}`, '--remote-debugging-port=0', '--remote-allow-origins=*', 'about:blank'];
  if (args.tlsCert) browserArgs.splice(1, 0, `--ignore-certificate-errors-spki-list=${spkiPin(args.tlsCert, args.base.hostname)}`);
  const rdpObserver = createRdpObserver({ profiles: args.profiles });
  const clipboard = createClipboardObserver({ profiles: args.profiles.map((profile, i) => ({
    connectionId: profile.connectionId,
    pasteMarker: RDP_CLIPBOARD_FIXTURE_MARKERS[i ? 'b' : 'a'].paste,
    remoteMarker: RDP_CLIPBOARD_FIXTURE_MARKERS[i ? 'b' : 'a'].remote,
  })) });
  const wires = fixture.profiles.map((profile) => { const wire = observeWire(); wire.profileName = profile.profileName; return wire; });
  for (let i = 0; i < fixture.profiles.length; i++) activeMarkers[i] = commandFor(fixture.profiles[i], 0).output;
  const evidence = { result: 'RUNNING', durationSeconds: SOAK_SECONDS, cadenceSeconds: PERIOD_SECONDS,
    frozenResourceLimits: RESOURCE_LIMITS,
    rdpProfiles: args.profiles.map(({ connectionId, expectedHost }) => ({ connectionId, expectedHost })),
    sshProfiles: fixture.profiles.map(({ label, connectionId, expectedHost }) => ({ label, connectionId, configuredExpectedHost: expectedHost })),
    sessions: {}, observerInstances: 6, observerBufferScope: 'six independent bounded WIRE observers; measured process RSS includes their duplicate work',
    nativeRetirementEvidence: 'must be verified from packaged gateway teardown summary after logout; session close replies alone are insufficient',
    startedAt: new Date().toISOString(), resourceReviewRequired: true, visualReviewRequired: true };
  const runtimeDiagnostics = { runtimeExceptions: 0, logErrors: 0, expectedResume401LogErrors: 0,
    unexpectedResume401Responses: 0, unexpectedResumeRequests: 0 };
  const increment = (key) => { runtimeDiagnostics[key] = Math.min(1_000_000, runtimeDiagnostics[key] + 1); };
  const reader = createLineReader(process.stdin);
  let browser, ws, cdp, keys, csrfCapture, transportDiagnostics;
  try {
    browser = spawn(args.browser, browserArgs, { detached: process.platform !== 'win32', stdio: 'ignore' });
    const port = await waitForDevTools(browser, profileDir);
    await waitFor(() => fetch(`http://127.0.0.1:${port}/json/version`).then((r) => r.ok).catch(() => false), 5000, 'isolated Chromium DevTools');
    const version = await (await fetch(`http://127.0.0.1:${port}/json/version`)).json(); evidence.browserVersion = version.Browser;
    const target = await (await fetch(`http://127.0.0.1:${port}/json/new?about:blank`, { method: 'PUT' })).json();
    ws = new WebSocket(target.webSocketDebuggerUrl);
    await new Promise((resolve, reject) => { ws.addEventListener('open', resolve, { once: true }); ws.addEventListener('error', reject, { once: true }); });
    cdp = new Cdp(ws);
    cdp.on('Runtime.exceptionThrown', () => increment('runtimeExceptions'));
    cdp.on('Log.entryAdded', ({ entry }) => {
      if (entry?.level === 'error') { increment('logErrors'); transportDiagnostics?.observeLogError(entry, runtimeDiagnostics); }
    });
    const socketOrigin = webSocketOrigin(args.base);
    transportDiagnostics = createTransportDiagnostics(socketOrigin);
    cdp.on('Network.requestWillBeSent', (event) => transportDiagnostics.observeRequest(event, runtimeDiagnostics));
    cdp.on('Network.responseReceived', (event) => transportDiagnostics.observeResponse(event, runtimeDiagnostics));
    cdp.on('Page.frameNavigated', (event) => transportDiagnostics.observeMainFrame(event));
    cdp.on('Network.webSocketCreated', (p) => {
      const rdpAccepted = rdpObserver.socketCreated(p.requestId, p.url, socketOrigin);
      const clipboardAccepted = clipboard.socketCreated(p.requestId, p.url, socketOrigin);
      transportDiagnostics.observeSocket(p.url, rdpAccepted && clipboardAccepted);
    });
    cdp.on('Network.webSocketHandshakeResponseReceived', (p) => {
      transportDiagnostics.observeHandshake(p.response?.status);
      rdpObserver.socketHandshake(p.requestId, p.response.status);
      clipboard.socketHandshake(p.requestId, p.response.status);
    });
    cdp.on('Network.webSocketClosed', (p) => { transportDiagnostics.observeClosed(); rdpObserver.socketClosed(p.requestId); clipboard.socketClosed(p.requestId); });
    cdp.on('Network.webSocketFrameReceived', (p) => {
      transportDiagnostics.observeFrame('received', p.response?.opcode);
      if (p.requestId !== rdpObserver.transportRequestId) return;
      if (p.response.opcode === 1) {
        rdpObserver.pushText('in', p.response.payloadData); clipboard.pushText('in', p.response.payloadData);
        for (const wire of wires) wire.pushText('in', p.response.payloadData);
      } else if (p.response.opcode === 2) {
        const bytes = Buffer.from(p.response.payloadData, 'base64');
        rdpObserver.pushBinary('in', bytes); clipboard.pushBinary('in', bytes);
        for (let i = 0; i < wires.length; i++) wires[i].push('in', p.response.payloadData, activeMarkers[i]);
      }
    });
    cdp.on('Network.webSocketFrameSent', (p) => {
      transportDiagnostics.observeFrame('sent', p.response?.opcode);
      if (p.requestId !== rdpObserver.transportRequestId) return;
      if (p.response.opcode === 1) {
        rdpObserver.pushText('out', p.response.payloadData); clipboard.pushText('out', p.response.payloadData);
        for (const wire of wires) wire.pushText('out', p.response.payloadData);
      } else if (p.response.opcode === 2) {
        const bytes = Buffer.from(p.response.payloadData, 'base64');
        rdpObserver.pushBinary('out', bytes); clipboard.pushBinary('out', bytes);
        for (let i = 0; i < wires.length; i++) wires[i].push('out', p.response.payloadData, activeMarkers[i]);
      }
    });
    await cdp.send('Page.enable'); await cdp.send('Runtime.enable'); await cdp.send('Log.enable'); await cdp.send('Network.enable');
    csrfCapture = captureLoginCsrf(cdp, args.base.origin);
    await cdp.send('Network.setCacheDisabled', { cacheDisabled: true });
    await cdp.send('Emulation.setDeviceMetricsOverride', { width: 1280, height: 800, deviceScaleFactor: 1, mobile: false });
    await cdp.send('Page.navigate', { url: args.base.href });
    await waitFor(() => evaluate(cdp, `(()=>{const p=document.querySelector('#gateway-password'),b=document.querySelector('#login-button');return !!p&&!!b&&!p.disabled&&!b.disabled})()`), 20000, 'visible login form');
    args.secrets = secrets;
    const transportHealth = () => {
      if (rdpObserver.error || clipboard.error) throw new Error('gateway WebSocket observer rejected the current transport');
      const diagnostics = transportDiagnostics.state;
      if (diagnostics.sameOriginCreated > 0 && diagnostics.expectedEndpointCreated === 0) {
        throw new Error('same-origin gateway WebSocket path did not match /api/v1/ws');
      }
    };
    keys = await qualifyRdpInitial({ cdp, coords, observer: rdpObserver, clipboard, config: args,
      outDir: resolvedOutput, evidence, transportHealth });
    await openSshProfiles({ cdp, fixture, wires, evidence, rdpKeys: keys });
    // Each RDP was independently exercised during prepareTwoRdpSessions.
    for (const wire of wires) wire.assertHealthy();
    rdpObserver.assertHealthy(); clipboard.assertHealthy();
    evidence.checks = { eightConnectedConcurrently: true, initialTrustedInputAndOutputAckPerSession: true,
      twoRdpClipboardRoundTrips: true, explicitSshSessionInputAcceptedReply: false,
      sshInputProof: 'trusted UI command produced a fresh exact-session terminal transfer and ACK' };
    const healthCheck = () => assertSoakHealth({ observer: rdpObserver, clipboard, keys, fixture, wires, runtimeDiagnostics });
    healthCheck();
    evidence.warmupRdpVisuals = {};
    for (const label of ['a', 'b']) {
      const result = await captureWarmupRdpVisual({ label,
        key: keys[label === 'a' ? 'keyA' : 'keyB'], cdp, coords,
        observer: rdpObserver, clipboard, healthCheck, outDir: resolvedOutput });
      evidence.warmupRdpVisuals[label] = result;
    }
    healthCheck();
    process.stdout.write(`${JSON.stringify({ event: 'RESOURCE_SOAK_READY', driver_pid: process.pid })}\n`);
    await waitForGo(reader);
    reader.close();
    healthCheck();
    evidence.soakStartedAt = new Date().toISOString();
    process.stdout.write(`${JSON.stringify({ event: 'RESOURCE_SOAK_STARTED', driver_pid: process.pid, at: evidence.soakStartedAt })}\n`);
    await runSoak({ cdp, coords, fixture, wires, observer: rdpObserver, clipboard, keys, evidence, healthCheck });
    evidence.browserStagingAfterSessionClose = await closeAll({ cdp, coords, fixture, wires, observer: rdpObserver, keys });
    if (!clipboard.expectSocketCloseAfterRetirement()) clipboard.assertHealthy();
    if (evidence.browserStagingAfterSessionClose.available) {
      evidence.browserStagingAfterSessionClose.withinFrozenLimit = evidence.browserStagingAfterSessionClose.peakBytes <= RESOURCE_LIMITS.browserStagingBytes
        && evidence.browserStagingAfterSessionClose.usedBytes <= RESOURCE_LIMITS.browserStagingBytes;
    }
    await logoutAfterLedgerRead({ cdp, csrfCapture, origin: args.base.origin, transportDiagnostics });
    assertNoBrowserDiagnostics(runtimeDiagnostics);
    for (const wire of wires) wire.assertHealthy();
    rdpObserver.assertHealthy(); clipboard.assertHealthy();
    evidence.browserDiagnostics = { ...runtimeDiagnostics };
    evidence.checks.exactSessionClosesAndLogout = true;
    evidence.result = 'RUN_COMPLETE_AWAITING_RESOURCE_AND_VISUAL_REVIEW';
    if (evidence.browserStagingAfterSessionClose.available && !evidence.browserStagingAfterSessionClose.withinFrozenLimit) {
      evidence.result = 'FAIL';
      evidence.failure = 'browser credited staging exceeded the frozen 128 MiB limit';
      process.exitCode = 1;
    }
  } catch (error) {
    evidence.result = 'FAIL'; evidence.failure = String(error?.message ?? error).slice(0, 240);
    evidence.failureScreenshot = await captureFailureScreenshot(cdp, resolvedOutput);
    if (transportDiagnostics) evidence.transportDiagnostics = transportDiagnostics.snapshot();
    evidence.browserDiagnostics = { ...runtimeDiagnostics };
    evidence.rdp = rdpObserver.evidence; evidence.clipboard = clipboard.evidence;
    evidence.sshObservers = wires.map((wire) => ({ counts: wire.counts, lifecycle: wire.lifecycleEvidence() }));
    process.exitCode = 1;
  } finally {
    reader.close();
    secrets.gateway = '';
    csrfCapture?.clear();
    if (cdp) { try { cdp.close(); ws.close(); } catch {} }
    let removeProfile = true;
    if (browser) {
      try { await stopProcess(browser); }
      catch { removeProfile = false; process.exitCode = 1; evidence.browserProcessExitedBeforeProfileRemoval = false; }
    }
    if (removeProfile) await rm(profileDir, { recursive: true, force: true });
    evidence.finishedAt = new Date().toISOString();
    await writeFile(path.join(resolvedOutput, 'qualification.json'), `${JSON.stringify(evidence, null, 2)}\n`, { mode: 0o600, flag: 'wx' });
  }
}

const activeMarkers = [];

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((error) => { console.error(String(error?.message ?? error)); process.exitCode = 1; });
}
