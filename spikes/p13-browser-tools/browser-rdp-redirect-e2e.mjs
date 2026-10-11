#!/usr/bin/env node
// Browser proof that an active RDP redirect fails closed on its exact session.
// This deliberately stops at native actor-retirement and peer review.
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { chmod, mkdtemp, mkdir, readFile, realpath, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Cdp, click, evaluate, spkiPin, waitFor } from './browser-rdp-e2e.mjs';
import { createRdpObserver } from './browser-rdp-observer.mjs';
import { captureFailureScreenshot, stopProcess } from './browser-stream-fairness-e2e.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const MAX_ACTIONS_BYTES = 16 * 1024;
const MAX_STDIN_BYTES = 4096;
const MAX_SCREENSHOT_BYTES = 8 * 1024 * 1024;
const MAX_SCREENSHOT_DIMENSION = 4096;
const MAX_REDIRECT_ACTIONS = 14;
const REDIRECT_WAIT_CONDITIONS = new Set([
  'gateway-ready', 'profile-ready', 'rdp-certificate-pending', 'rdp-connected', 'rdp-frame-acked',
  'rdp-redirect-failed', 'rdp-session-closed',
]);
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

export function parseArgs(argv) {
  const allowed = new Set(['--base-url', '--tls-cert', '--out-dir', '--actions-file', '--rdp-connection-id', '--rdp-credential-id', '--rdp-port', '--browser']);
  const values = new Map();
  for (let i = 0; i < argv.length; i++) {
    const key = argv[i];
    if (key === '--help' || key === '-h') return { help: true };
    if (!allowed.has(key) || !argv[i + 1] || argv[i + 1].startsWith('--') || values.has(key)) throw new Error(`Invalid argument ${key}`);
    values.set(key, argv[++i]);
  }
  for (const key of ['--base-url', '--out-dir', '--actions-file', '--rdp-connection-id', '--rdp-credential-id', '--rdp-port']) if (!values.has(key)) throw new Error(`Missing ${key}`);
  const base = new URL(values.get('--base-url'));
  if (!['http:', 'https:'].includes(base.protocol) || base.username || base.password || base.search || base.hash
      || !['localhost', '127.0.0.1', '[::1]'].includes(base.hostname)) throw new Error('--base-url must be a loopback HTTP(S) URL without credentials/query/fragment');
  if ((base.protocol === 'https:') !== values.has('--tls-cert')) throw new Error('HTTPS needs --tls-cert; HTTP must not use --tls-cert');
  if (values.has('--tls-cert') && !path.isAbsolute(values.get('--tls-cert'))) throw new Error('--tls-cert must be absolute');
  const connectionId = values.get('--rdp-connection-id'), credentialId = values.get('--rdp-credential-id');
  for (const [name, value] of [['--rdp-connection-id', connectionId], ['--rdp-credential-id', credentialId]]) {
    if (!/^[1-9]\d{0,18}$/.test(value) || BigInt(value) > 9223372036854775807n) throw new Error(`${name} must be a positive signed-64-bit decimal ID`);
  }
  if (!/^\d{1,5}$/.test(values.get('--rdp-port')) || Number(values.get('--rdp-port')) < 1 || Number(values.get('--rdp-port')) > 65535) throw new Error('--rdp-port must be 1..65535');
  base.pathname = '/';
  const outDir = path.resolve(values.get('--out-dir'));
  if (!path.isAbsolute(outDir) || !path.isAbsolute(values.get('--actions-file'))) throw new Error('evidence and action paths must be absolute');
  return { base, outDir, actionsFile: path.resolve(values.get('--actions-file')), connectionId, credentialId, port: Number(values.get('--rdp-port')), browser: values.get('--browser') ?? process.env.P13_CHROMIUM ?? 'chromium-browser', tlsCert: values.has('--tls-cert') ? path.resolve(values.get('--tls-cert')) : null };
}

export function actionsFrom(text) {
  const actions = JSON.parse(text);
  if (!Array.isArray(actions) || actions.length < 7 || actions.length > 14) throw new Error('redirect actions must contain 7..14 steps');
  let index = 0, certificate = false;
  const exact = (action, type, fields) => action?.type === type && Object.keys(action).length === fields.length && fields.every((key) => Object.hasOwn(action, key));
  const wait = (condition) => {
    const action = actions[index++];
    if (!exact(action, 'wait-for', ['type', 'condition', 'timeoutMs']) || action.condition !== condition || !Number.isInteger(action.timeoutMs) || action.timeoutMs < 500 || action.timeoutMs > 120000) throw new Error(`expected ${condition} wait`);
  };
  wait('gateway-ready'); wait('profile-ready');
  const profileClick = actions[index++];
  if (!exact(profileClick, 'click', ['type', 'name', 'x', 'y', 'clickCount']) || profileClick.name !== 'profile'
      || profileClick.clickCount !== 2 || !validPoint(profileClick)) throw new Error('expected measured trusted double-click on the configured profile row');
  const profileSettle = actions[index++];
  if (!exact(profileSettle, 'wait', ['type', 'ms']) || profileSettle.ms !== 500) throw new Error('profile double-click must settle for exactly 500 ms');
  if (actions[index]?.condition === 'rdp-certificate-pending') {
    wait('rdp-certificate-pending');
    const settle = actions[index++];
    if (!exact(settle, 'wait', ['type', 'ms']) || !Number.isInteger(settle.ms) || settle.ms < 400 || settle.ms > 1000) throw new Error('certificate prompt needs a 400..1000 ms settle wait');
    const accept = actions[index++];
    if (!exact(accept, 'click', ['type', 'name', 'x', 'y']) || accept.name !== 'certificate-accept' || !validPoint(accept)) throw new Error('certificate prompt needs a trusted acceptance click');
    certificate = true;
  }
  wait('rdp-connected');
  wait('rdp-frame-acked');
  const pointer = actions[index++];
  if (!exact(pointer, 'pointer', ['type', 'x', 'y']) || !validPoint(pointer)) throw new Error('expected one measured trusted pointer action inside the RDP surface');
  wait('rdp-redirect-failed');
  const screenshot = actions[index++];
  if (!exact(screenshot, 'screenshot', ['type', 'name']) || screenshot.name !== 'redirect-rejected') throw new Error('failure overlay screenshot must precede GUI close');
  const close = actions[index++];
  if (!exact(close, 'click', ['type', 'name', 'x', 'y']) || close.name !== 'session-close' || !validPoint(close)) throw new Error('expected measured trusted click on the exact session close control');
  wait('rdp-session-closed');
  if (index !== actions.length) throw new Error('unexpected actions after exact session close');
  return { actions, certificate };
}

function validPoint(action) { return Number.isFinite(action?.x) && Number.isFinite(action?.y) && action.x >= 0 && action.x <= 1280 && action.y >= 0 && action.y <= 800; }

export function createFailureProgressTracker() {
  let stepIndex = 0;
  let lastCondition = null;
  return {
    begin(index, action) {
      stepIndex = Number.isInteger(index) ? Math.max(0, Math.min(MAX_REDIRECT_ACTIONS, index + 1)) : 0;
      if (action?.type === 'wait-for') {
        lastCondition = REDIRECT_WAIT_CONDITIONS.has(action.condition) ? action.condition : null;
      }
    },
    snapshot() { return { stepIndex, lastCondition }; },
  };
}

export async function captureRedirectFailureEvidence(cdp, outDir) {
  try {
    const screenshot = await captureFailureScreenshot(cdp, outDir);
    return { status: 'captured', file: screenshot.file, bytes: screenshot.bytes, sha256: screenshot.sha256 };
  } catch {
    return { status: 'capture_failed' };
  }
}

export async function dispatchTrustedPointerMove(cdp, x, y) {
  if (!Number.isFinite(x) || !Number.isFinite(y) || x < 0 || x > 1280 || y < 0 || y > 800) throw new Error('pointer point outside bounded viewport');
  await cdp.send('Input.dispatchMouseEvent', { type: 'mouseMoved', x, y, button: 'none', buttons: 0 });
}

export async function readGatewaySecret(stream = process.stdin) {
  const buffers = []; let all = null;
  let total = 0;
  try {
    for await (const chunk of stream) {
      const bytes = Buffer.from(chunk); total += bytes.length;
      if (total > MAX_STDIN_BYTES) throw new Error('stdin secret input exceeds limit');
      buffers.push(bytes);
    }
    all = Buffer.concat(buffers); const newline = all.indexOf(10);
    if (newline < 0 || all.indexOf(10, newline + 1) >= 0 || all.subarray(newline + 1).length) throw new Error('stdin must contain exactly one gateway-password line followed by EOF');
    const line = all.subarray(0, newline - (newline > 0 && all[newline - 1] === 13 ? 1 : 0));
    const password = new TextDecoder('utf-8', { fatal: true }).decode(line);
    if (!password) throw new Error('gateway password must not be empty');
    return { password };
  } catch (error) {
    throw new Error(error?.message?.startsWith('stdin ') || error?.message?.startsWith('gateway password') ? error.message : 'gateway password input is invalid');
  } finally { all?.fill(0); for (const bytes of buffers) bytes.fill(0); }
}

export function createRedirectProofGate({ connectionId, credentialId, port }) {
  const expected = { connectionId: String(connectionId), credentialId: String(credentialId), host: '127.0.0.1', port };
  let error = null, profileVerified = false, session = null, connected = false, pointerAccepted = false, failed = false, closed = false;
  let activeSocket = null, socketCount = 0, socketClosed = false;
  const reject = (code) => { error ??= code; return false; };
  return {
    observeProfile(value) {
      if (value?.snapshotObserved !== true) return false;
      if (!value || value.connectionId !== expected.connectionId || value.credentialId !== expected.credentialId
          || value.expectedHost !== expected.host || value.expectedPort !== expected.port
          || value.visible !== true || value.hostMatched !== true || value.usesCredential !== true) return reject('stale_profile');
      profileVerified = true; return true;
    },
    bindSession(value) {
      if (!profileVerified || !value || value.connectionId !== expected.connectionId || value.kind !== 'rdp'
          || !UUID_RE.test(value.sessionId ?? '') || !/^\d{1,20}$/.test(String(value.generation))) return reject('session_identity_mismatch');
      if (session && (session.sessionId !== value.sessionId || session.generation !== String(value.generation))) return reject('session_identity_mismatch');
      session = { sessionId: value.sessionId.toLowerCase(), generation: String(value.generation) };
      if (value.connected === true || value.status === 'connected') connected = true;
      if (value.failed === true || value.status === 'failed') return this.observeSession(value);
      return true;
    },
    observeSession(value) {
      if (!session || !value || value.connectionId !== expected.connectionId || value.kind !== 'rdp'
          || value.sessionId?.toLowerCase() !== session.sessionId || String(value.generation) !== session.generation) return reject('session_identity_mismatch');
      const status = value.status;
      if (status === 'connected' || value.connected === true) { if (failed) return reject('session_reconnected'); connected = true; }
      if (status === 'failed' || value.failed === true) {
        if (!connected || !pointerAccepted || value.failureReason !== 'setup') return reject('failure_before_pointer_or_wrong_reason');
        failed = true;
      }
      if (value.closed === true || status === 'closed') {
        if (!failed) return reject('closed_before_redirect_failure');
        closed = true;
      }
      return true;
    },
    observePointerInput(value) {
      if (!session || !connected || failed || !value || value.sessionId?.toLowerCase() !== session.sessionId || String(value.generation) !== session.generation) return reject('pointer_session_mismatch');
      if (Number.isSafeInteger(value.pointer) && value.pointer >= 1) pointerAccepted = true;
      return pointerAccepted;
    },
    socketOpened(requestId, status) {
      if (typeof requestId !== 'string' || !requestId || status !== 101) return reject('socket_handshake_rejected');
      if (activeSocket !== null && activeSocket !== requestId) return reject('socket_replaced');
      if (activeSocket === null) { activeSocket = requestId; socketCount++; }
      if (socketCount !== 1) return reject('socket_replaced');
      socketClosed = false; return true;
    },
    socketWasClosed(requestId) {
      if (requestId !== activeSocket) return true;
      const proofComplete = this.complete;
      socketClosed = true;
      return proofComplete ? true : reject('socket_closed_before_proof');
    },
    get profileVerified() { return profileVerified; },
    get connected() { return connected; },
    get pointerAccepted() { return pointerAccepted; },
    get failed() { return failed; },
    get closed() { return closed; },
    get healthySocket() { return activeSocket !== null && !socketClosed && socketCount === 1; },
    get error() { return error; },
    get redirectProofReady() { return !error && profileVerified && session !== null && connected && pointerAccepted && failed && this.healthySocket; },
    get complete() { return this.redirectProofReady && closed; },
    snapshot() { return { profileVerified, session: session ? { ...session } : null, connected, pointerAccepted, failed, failureReason: failed ? 'setup' : null, closed, socketCount, healthySocket: this.healthySocket, error }; },
  };
}

export function validateRedirectProof(gate) {
  return Boolean(gate?.redirectProofReady && !gate.error);
}

export async function captureRedirectScreenshot(cdp, outDir) {
  const response = await cdp.send('Page.captureScreenshot', { format: 'png', fromSurface: true, captureBeyondViewport: false });
  if (typeof response?.data !== 'string' || response.data.length > Math.ceil(MAX_SCREENSHOT_BYTES * 4 / 3)) throw new Error('redirect screenshot exceeded its bound');
  const bytes = Buffer.from(response.data, 'base64');
  try {
  if (bytes.length < 24 || bytes.length > MAX_SCREENSHOT_BYTES || !bytes.subarray(0, 8).equals(Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]))
      || bytes.toString('ascii', 12, 16) !== 'IHDR') throw new Error('redirect screenshot is not a bounded PNG');
    const width = bytes.readUInt32BE(16), height = bytes.readUInt32BE(20);
    if (!width || !height || width > MAX_SCREENSHOT_DIMENSION || height > MAX_SCREENSHOT_DIMENSION) throw new Error('redirect screenshot dimensions exceeded the bound');
    await writeFile(path.join(outDir, 'redirect-rejected.png'), bytes, { mode: 0o600, flag: 'wx' });
    return { file: 'redirect-rejected.png', bytes: bytes.length, sha256: createHash('sha256').update(bytes).digest('hex'), humanReviewRequired: true };
  } finally { bytes.fill(0); }
}

function assertHealthy(observer, gate) {
  if (observer.error) throw new Error('wire_observer_rejected');
  if (gate.error) throw new Error(gate.error);
}

async function main() {
  if (process.argv.includes('--help') || process.argv.includes('-h')) {
    process.stdout.write('Usage: browser-rdp-redirect-e2e.mjs --base-url LOOPBACK --out-dir DIR --actions-file FILE --rdp-connection-id ID --rdp-credential-id ID --rdp-port PORT [--tls-cert PEM] [--browser CHROMIUM]\nPassword is read from stdin as one newline-terminated line followed by EOF.\n'); return;
  }
  const config = parseArgs(process.argv.slice(2));
  await mkdir(path.dirname(config.outDir), { recursive: true, mode: 0o700 });
  const outParent = await realpath(path.dirname(config.outDir));
  config.outDir = path.join(outParent, path.basename(config.outDir));
  if (!path.relative(ROOT, config.outDir).startsWith('..')) throw new Error('evidence directory must be outside source tree');
  await mkdir(config.outDir, { mode: 0o700 }); await chmod(config.outDir, 0o700);
  const actionsStat = await (await import('node:fs/promises')).lstat(config.actionsFile);
  if (!actionsStat.isFile() || actionsStat.isSymbolicLink() || actionsStat.size > MAX_ACTIONS_BYTES) throw new Error('actions file must be a bounded regular file');
  const actions = actionsFrom(await readFile(config.actionsFile, 'utf8')).actions;
  const secrets = await readGatewaySecret(process.stdin);
  const evidence = { result: 'RUNNING', connectionId: config.connectionId, expectedEndpoint: { host: '127.0.0.1', port: config.port }, baseOrigin: config.base.origin, checks: {}, screenshot: null, failureScreenshot: null, failureProgress: null, redirect: null, startedAt: new Date().toISOString() };
  const observer = createRdpObserver({ profiles: [{ connectionId: config.connectionId, credentialId: config.credentialId, expectedHost: '127.0.0.1', expectedPort: config.port }] });
  const gate = createRedirectProofGate(config);
  let browser, ws, cdp, profileDir, rdpSessionKey = null, pointerAcceptances = 0, apiSocketRequestId = null, apiSocketCount = 0, transportError = null;
  const progress = createFailureProgressTracker();
  const browserArgs = ['--headless=new', '--no-sandbox', '--disable-dev-shm-usage', '--disable-background-networking', '--disable-extensions', '--window-size=1280,800', '--force-device-scale-factor=1', '--remote-debugging-port=0', '--remote-allow-origins=*'];
  if (config.tlsCert) browserArgs.push(`--ignore-certificate-errors-spki-list=${spkiPin(config.tlsCert, config.base.hostname)}`);
  try {
    profileDir = await mkdtemp(path.join(os.tmpdir(), 'conman-redirect-cdp-'));
    browserArgs.push(`--user-data-dir=${profileDir}`, 'about:blank');
    browser = spawn(config.browser, browserArgs, { detached: process.platform !== 'win32', stdio: 'ignore' });
    let debugPort = null;
    await waitFor(async () => {
      try { const line = (await readFile(path.join(profileDir, 'DevToolsActivePort'), 'utf8')).split(/\r?\n/, 1)[0]; if (/^\d{1,5}$/.test(line) && Number(line) > 0 && Number(line) <= 65535) { debugPort = Number(line); return true; } } catch {}
      if (browser.exitCode !== null) throw new Error('Chromium exited before opening isolated DevTools'); return false;
    }, 15000, 'isolated Chromium DevTools port');
    await waitFor(() => fetch(`http://127.0.0.1:${debugPort}/json/version`).then((r) => r.ok).catch(() => false), 5000, 'isolated Chromium DevTools');
    const target = await (await fetch(`http://127.0.0.1:${debugPort}/json/new?about:blank`, { method: 'PUT' })).json();
    ws = new WebSocket(target.webSocketDebuggerUrl);
    await new Promise((resolve, reject) => { ws.addEventListener('open', resolve, { once: true }); ws.addEventListener('error', reject, { once: true }); });
    cdp = new Cdp(ws);
    const wsOrigin = new URL(config.base.href); wsOrigin.protocol = wsOrigin.protocol === 'https:' ? 'wss:' : 'ws:';
    cdp.on('Network.webSocketCreated', (event) => {
      let url; try { url = new URL(event.url); } catch { return; }
      if (url.origin !== wsOrigin.origin || url.pathname !== '/api/v1/ws') return;
      apiSocketCount++; apiSocketRequestId = event.requestId;
      if (apiSocketCount > 1) transportError = 'socket_replaced';
      observer.socketCreated(event.requestId, event.url, wsOrigin.origin);
    });
    cdp.on('Network.webSocketHandshakeResponseReceived', (event) => {
      if (event.requestId !== apiSocketRequestId) return;
      if (!observer.socketHandshake(event.requestId, event.response.status)) transportError = 'socket_handshake_rejected';
      if (!gate.socketOpened(event.requestId, event.response.status)) transportError = gate.error;
    });
    cdp.on('Network.webSocketClosed', (event) => { if (event.requestId === apiSocketRequestId) { observer.socketClosed(event.requestId); gate.socketWasClosed(event.requestId); transportError = gate.error; } });
    cdp.on('Network.webSocketFrameReceived', (event) => {
      if (event.requestId !== apiSocketRequestId) return;
      if (event.response.opcode === 1) {
        const text = event.response.payloadData; let parsed;
        try { parsed = JSON.parse(text); } catch { observer.pushText('in', text); return; }
        const entries = Array.isArray(parsed) ? parsed : [parsed];
        for (const entry of entries) {
          observer.pushText('in', JSON.stringify(entry));
          const key = observer.sessionKeyForConnection(config.connectionId);
          if (key) rdpSessionKey = key;
          if (!rdpSessionKey) continue;
          const current = observer.session(rdpSessionKey);
          const summary = observer.inputSummary(rdpSessionKey);
          gate.bindSession(current); gate.observeSession(current);
          if (summary.pointer > pointerAcceptances) {
            pointerAcceptances = summary.pointer;
            gate.observePointerInput({ ...summary, sessionId: current.sessionId, generation: current.generation });
          }
        }
      } else if (event.response.opcode === 2) {
        const bytes = Buffer.from(event.response.payloadData, 'base64'); try { observer.pushBinary('in', bytes); } finally { bytes.fill(0); }
      }
      if (observer.error) transportError = 'wire_observer_rejected';
    });
    cdp.on('Network.webSocketFrameSent', (event) => {
      if (event.requestId !== apiSocketRequestId) return;
      if (event.response.opcode === 1) observer.pushText('out', event.response.payloadData);
      else if (event.response.opcode === 2) { const bytes = Buffer.from(event.response.payloadData, 'base64'); try { observer.pushBinary('out', bytes); } finally { bytes.fill(0); } }
      if (observer.error) transportError = 'wire_observer_rejected';
    });
    await cdp.send('Page.enable'); await cdp.send('Runtime.enable'); await cdp.send('Network.enable');
    await cdp.send('Network.setCacheDisabled', { cacheDisabled: true });
    await cdp.send('Emulation.setDeviceMetricsOverride', { width: 1280, height: 800, deviceScaleFactor: 1, mobile: false });
    await cdp.send('Page.navigate', { url: config.base.href });
    await waitFor(() => evaluate(cdp, `(()=>{const p=document.querySelector('#gateway-password'),b=document.querySelector('#login-button');return document.documentElement.dataset.browserState==='login-required'&&p&&!p.disabled&&b&&!b.disabled})()`), 20000, 'visible login form');
    const input = await evaluate(cdp, `(()=>{const r=document.querySelector('#gateway-password').getBoundingClientRect();return{x:r.x+r.width/2,y:r.y+r.height/2}})()`);
    await click(cdp, input.x, input.y); await cdp.send('Input.insertText', { text: secrets.password }); secrets.password = '';
    const login = await evaluate(cdp, `(()=>{const r=document.querySelector('#login-button').getBoundingClientRect();return{x:r.x+r.width/2,y:r.y+r.height/2}})()`);
    await click(cdp, login.x, login.y); await waitFor(() => evaluate(cdp, "document.documentElement.dataset.browserState==='workspace-ready'"), 45000, 'authenticated workspace');
    const conditions = {
      'gateway-ready': () => observer.activeWs !== null && gate.healthySocket && apiSocketCount === 1,
      'profile-ready': () => { const profile = observer.profileEvidence(config.connectionId); if (!profile?.snapshotObserved) return false; const ok = gate.observeProfile(profile); if (!ok && gate.error) throw new Error(gate.error); evidence.checks.profileMatchesFixtureEndpoint = true; return ok; },
      'rdp-certificate-pending': () => rdpSessionKey !== null && observer.challengePending(rdpSessionKey),
      'rdp-connected': () => { const s = rdpSessionKey && observer.session(rdpSessionKey); if (s) gate.observeSession(s); return s?.connected === true && gate.healthySocket; },
      'rdp-frame-acked': () => {
        const s = rdpSessionKey && observer.session(rdpSessionKey);
        return s?.kind === 'rdp' && s.connected === true && s.failed !== true && s.closed !== true
          && gate.healthySocket && observer.hasAckedKeyframe(rdpSessionKey);
      },
      'rdp-redirect-failed': () => { const s = rdpSessionKey && observer.session(rdpSessionKey); if (s) gate.observeSession(s); if (gate.error) throw new Error(gate.error); return gate.redirectProofReady; },
      'rdp-session-closed': () => { const s = rdpSessionKey && observer.session(rdpSessionKey); if (s) gate.observeSession(s); if (gate.error) throw new Error(gate.error); return gate.closed && observer.activeWs !== null && gate.healthySocket; },
    };
    for (const [actionIndex, action] of actions.entries()) {
      progress.begin(actionIndex, action);
      if (transportError) throw new Error(transportError);
      if (action.type === 'wait-for') await waitFor(() => { assertHealthy(observer, gate); if (transportError) throw new Error(transportError); return conditions[action.condition](); }, action.timeoutMs, action.condition);
      else if (action.type === 'click') await click(cdp, action.x, action.y, action.clickCount ?? 1);
      else if (action.type === 'wait') await new Promise((resolve) => setTimeout(resolve, action.ms));
      else if (action.type === 'pointer') {
        const canvas = await evaluate(cdp, `(()=>{const c=document.querySelector('#canvas');if(!c)return null;const r=c.getBoundingClientRect(),s=getComputedStyle(c);return{x:r.x,y:r.y,width:r.width,height:r.height,visible:s.display!=='none'&&s.visibility!=='hidden'&&Number(s.opacity)>0}})()`);
        if (!canvas?.visible || canvas.width <= 0 || canvas.height <= 0 || action.x < canvas.x || action.y < canvas.y || action.x >= canvas.x + canvas.width || action.y >= canvas.y + canvas.height) throw new Error('pointer point is outside the visible RDP canvas');
        await dispatchTrustedPointerMove(cdp, action.x, action.y);
      }
      else if (action.type === 'screenshot') evidence.screenshot = await captureRedirectScreenshot(cdp, config.outDir);
      if (action.condition === 'rdp-redirect-failed') evidence.redirect = gate.snapshot();
      if (action.name === 'session-close') evidence.checks.closeRequestedAfterScreenshot = evidence.screenshot !== null;
    }
    assertHealthy(observer, gate);
    if (!validateRedirectProof(gate) || !gate.closed || !gate.healthySocket || !evidence.screenshot) throw new Error('redirect failure, trusted pointer, screenshot, exact close, or healthy socket proof incomplete');
    evidence.redirect = gate.snapshot(); evidence.checks = { ...evidence.checks, exactConnectedThenSetupFailure: true, acceptedPointerBeforeFailure: true, exactSessionClosed: true, oneApiSocketStayedHealthy: true, screenshotBeforeUiClose: true, nativeRetirementReviewRequired: true, peerResultReviewRequired: true };
    evidence.result = 'RUN_COMPLETE_AWAITING_NATIVE_RETIREMENT_AND_PEER_REVIEW';
  } catch {
    evidence.result = 'FAIL'; evidence.failure = gate.error ?? transportError ?? (observer.error ? 'wire_observer_rejected' : 'browser_automation_failed'); evidence.redirect = gate.snapshot();
    evidence.failureProgress = progress.snapshot();
    if (cdp) evidence.failureScreenshot = await captureRedirectFailureEvidence(cdp, config.outDir);
    if (transportError) evidence.transportFailure = transportError;
    process.exitCode = 1;
  } finally {
    secrets.password = '';
    if (cdp) { try { cdp.close(); ws?.close(); } catch {} }
    let stopped = false;
    try { if (browser) await stopProcess(browser); stopped = true; }
    catch { evidence.result = 'FAIL'; evidence.failure ??= 'browser_cleanup_failed'; evidence.cleanupFailure = 'browser_process_cleanup_failed'; process.exitCode = 1; }
    if (stopped && profileDir) await rm(profileDir, { recursive: true, force: true }).catch(() => { evidence.result = 'FAIL'; evidence.failure ??= 'browser_profile_cleanup_failed'; process.exitCode = 1; });
    evidence.finishedAt = new Date().toISOString();
    await writeFile(path.join(config.outDir, 'qualification.json'), `${JSON.stringify(evidence, null, 2)}\n`, { mode: 0o600, flag: 'wx' });
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch(() => { process.stderr.write('redirect driver argument or setup validation failed\n'); process.exitCode = 1; });
}
