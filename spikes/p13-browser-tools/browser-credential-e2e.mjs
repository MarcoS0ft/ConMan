#!/usr/bin/env node
// Real Chromium UI credential CRUD and RDP proof. Secret values are supplied
// on stdin, inserted only through trusted CDP into the secure UI field, and
// never serialized to action/evidence files or printed.
import { spawn, execFileSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { mkdtemp, mkdir, readFile, realpath, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { credentialActionsFrom } from './browser-credential-actions.mjs';
import { SecretUploadObserver } from './browser-credential-observer.mjs';
import { createRdpObserver, decodeRdpRecord } from './browser-rdp-observer.mjs';
import { verifyCredential } from './browser-credential-verifier.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const MAX_CDP_MESSAGE = 32 * 1024 * 1024;
const MAX_STDIN = 128 * 1024;

export function parseArgs(argv) {
  const allowed = new Set(['--base-url', '--tls-cert', '--out-dir', '--actions-file', '--marker', '--connection-id', '--expected-credential-id', '--credential-name', '--credential-username', '--workspace', '--credential-verifier', '--browser']);
  const values = new Map();
  for (let i = 0; i < argv.length; i++) {
    const key = argv[i];
    if (key === '--help') return { help: true };
    if (!allowed.has(key) || !argv[i + 1] || argv[i + 1].startsWith('--')) throw new Error(`Invalid argument ${key}`);
    if (values.has(key)) throw new Error(`Duplicate argument ${key}`);
    values.set(key, argv[++i]);
  }
  for (const key of ['--base-url', '--out-dir', '--actions-file', '--marker', '--connection-id', '--expected-credential-id', '--credential-name', '--credential-username', '--workspace', '--credential-verifier']) if (!values.has(key)) throw new Error(`Missing ${key}`);
  const base = new URL(values.get('--base-url'));
  if (!['http:', 'https:'].includes(base.protocol) || base.username || base.password || base.search || base.hash || !['127.0.0.1', 'localhost', '[::1]'].includes(base.hostname)) throw new Error('--base-url must be a loopback HTTP(S) URL without credentials/query/fragment');
  if ((base.protocol === 'https:') !== values.has('--tls-cert')) throw new Error('HTTPS needs --tls-cert; HTTP must not use --tls-cert');
  if (!/^[A-Z0-9_-]{8,48}$/.test(values.get('--marker'))) throw new Error('--marker must be 8..48 uppercase ASCII letters/digits/_/-');
  if (!/^[1-9]\d{0,18}$/.test(values.get('--connection-id')) || BigInt(values.get('--connection-id')) > 9223372036854775807n) throw new Error('--connection-id must be a positive signed-64-bit decimal ID');
  const expectedId = values.get('--expected-credential-id');
  if (!/^[1-9]\d{0,18}$/.test(expectedId) || BigInt(expectedId) < (1n << 40n) || BigInt(expectedId) >= (1n << 48n)) throw new Error('--expected-credential-id must be in the reserved fixture ID range');
  if (!values.get('--credential-name').trim() || values.get('--credential-name').length > 128 || !values.get('--credential-username').trim() || values.get('--credential-username').length > 128) throw new Error('Credential name and username must be 1..128 characters');
  if (!path.isAbsolute(values.get('--workspace'))) throw new Error('--workspace must be absolute');
  base.pathname = '/';
  return { base, outDir: path.resolve(values.get('--out-dir')), actionsFile: path.resolve(values.get('--actions-file')), marker: values.get('--marker'), connectionId: values.get('--connection-id'), expectedCredentialId: expectedId, credentialName: values.get('--credential-name'), credentialUsername: values.get('--credential-username'), workspace: path.resolve(values.get('--workspace')), verifier: path.resolve(values.get('--credential-verifier')), browser: values.get('--browser') ?? process.env.P13_CHROMIUM ?? 'chromium-browser', tlsCert: values.has('--tls-cert') ? path.resolve(values.get('--tls-cert')) : null };
}

export function credentialLoginPageReady(snapshot, expectedOrigin) {
  return snapshot?.origin === expectedOrigin && snapshot.readyState === 'complete'
    && snapshot.passwordVisible === true && snapshot.passwordDisabled === false
    && snapshot.buttonVisible === true && snapshot.buttonDisabled === false;
}

export function gatewayPasswordTargetReady(snapshot, expectedOrigin) {
  return snapshot?.origin === expectedOrigin && snapshot.activeElementIsPassword === true
    && snapshot.passwordVisible === true && snapshot.passwordType === 'password'
    && snapshot.passwordDisabled === false && snapshot.passwordEmpty === true;
}

export function committedCredentialUpload(wire, credentialId, operation, occurrence) {
  if (!Number.isInteger(occurrence) || occurrence < 1) return false;
  if (!['create', 'replace'].includes(operation)) return false;
  if (!wire?.workspace?.credentials?.some((row) => row.id === credentialId)) return false;
  const mutations = wire?.mutations?.filter((row) => row.operation === operation
    && row.id === credentialId && row.committed === true) ?? [];
  const mutation = mutations[occurrence - 1];
  return Boolean(mutation && wire?.records?.some((row) => row.requestId === mutation.requestId
    && row.purpose === operation && row.binaryRecords > 0
    && row.acknowledged === true && row.committed === true));
}

function help() {
  return `Usage: node browser-credential-e2e.mjs --base-url https://localhost:PORT/ --tls-cert CERT --out-dir NEW_DIR --actions-file FLOW.json --marker UNIQUE_MARKER --connection-id ID --expected-credential-id RESERVED_ID --credential-name NAME --credential-username USER --workspace ABSOLUTE_PATH --credential-verifier PRIVATE_TOOL [--browser PATH]\n\nReads two hidden stdin lines: gateway password, then target RDP password. A random initial password is generated in memory. All credential creation, replacement, clear, assignment, and deletion occurs through trusted UI actions. The private verifier is invoked only as --credential-verifier and receives its JSON request on stdin.`;
}

function certPin(cert, host) {
  const flag = /^[0-9.]+$/.test(host) || host.includes(':') ? '-checkip' : '-checkhost';
  execFileSync('openssl', ['x509', '-in', cert, flag, host, '-noout'], { stdio: 'ignore' });
  const pub = execFileSync('openssl', ['x509', '-in', cert, '-pubkey', '-noout'], { maxBuffer: 65536 });
  const der = execFileSync('openssl', ['pkey', '-pubin', '-outform', 'DER'], { input: pub, maxBuffer: 65536 });
  return createHash('sha256').update(der).digest('base64');
}

export async function readSecrets(input = process.stdin) {
  const chunks = [];
  let size = 0;
  const interactive = input === process.stdin && input.isTTY;
  if (interactive) { process.stdout.write('Gateway password: '); try { execFileSync('stty', ['-echo'], { stdio: ['inherit', 'ignore', 'ignore'] }); } catch { throw new Error('Could not disable terminal echo for secret input'); } }
  try {
    for await (const chunk of input) {
      const bytes = Buffer.from(chunk); size += bytes.length;
      if (size > MAX_STDIN) { bytes.fill(0); for (const item of chunks) item.fill(0); throw new Error('Secret stdin exceeded its limit'); }
      chunks.push(bytes);
      if (interactive) {
        const joined = Buffer.concat(chunks);
        const lineCount = [...joined].filter((byte) => byte === 10).length;
        joined.fill(0);
        if (lineCount === 1) process.stdout.write('\nTarget RDP password: ');
        if (lineCount >= 2) break;
      }
    }
  } finally {
    if (interactive) { try { execFileSync('stty', ['echo'], { stdio: ['inherit', 'ignore', 'ignore'] }); } catch {} process.stdout.write('\n'); }
  }
  const bytes = Buffer.concat(chunks); for (const item of chunks) item.fill(0);
  try {
    const lines = bytes.toString('utf8').split(/\r?\n/);
    if (lines.length < 2 || !lines[0] || !lines[1] || lines.slice(2).some((line) => line.length > 0)) throw new Error('Secret stdin must contain gateway and target passwords on separate lines');
    return { gateway: lines[0], target: lines[1] };
  } finally { bytes.fill(0); }
}

class Cdp {
  constructor(socket) {
    this.socket = socket; this.nextId = 1; this.pending = new Map(); this.handlers = new Map(); this.closed = false;
    socket.addEventListener('message', (event) => {
      const raw = typeof event.data === 'string' ? event.data : '';
      if (raw.length > MAX_CDP_MESSAGE) return this.close(new Error('CDP message exceeded limit'));
      let message; try { message = JSON.parse(raw); } catch { return; }
      if (message.id) { const pending = this.pending.get(message.id); if (!pending) return; this.pending.delete(message.id); if (message.error) pending.reject(new Error(`CDP ${pending.method} failed (${message.error.code})`)); else pending.resolve(message.result); }
      else if (message.method) for (const handler of this.handlers.get(message.method) ?? []) handler(message.params);
    });
    socket.addEventListener('close', () => this.close(new Error('CDP socket closed')));
  }
  on(name, handler) { const handlers = this.handlers.get(name) ?? new Set(); handlers.add(handler); this.handlers.set(name, handlers); }
  send(method, params = {}) {
    if (this.closed) return Promise.reject(new Error('CDP closed'));
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => { this.pending.delete(id); reject(new Error(`CDP ${method} timed out`)); }, 10_000);
      this.pending.set(id, { resolve: (v) => { clearTimeout(timer); resolve(v); }, reject: (e) => { clearTimeout(timer); reject(e); }, method });
      this.socket.send(JSON.stringify({ id, method, params }));
    });
  }
  close(error = new Error('CDP closed')) { if (this.closed) return; this.closed = true; for (const pending of this.pending.values()) pending.reject(error); this.pending.clear(); }
}

export async function waitFor(predicate, timeoutMs, label) {
  const end = Date.now() + timeoutMs;
  while (Date.now() < end) { const result = await predicate(); if (result) return result; await delay(100); }
  throw new Error(`Timed out waiting for ${label}`);
}

async function evaluate(cdp, expression) {
  const value = await cdp.send('Runtime.evaluate', { expression, returnByValue: true, userGesture: true });
  if (value.exceptionDetails) throw new Error('Page-state evaluation failed');
  return value.result?.value;
}

export async function trustedClick(cdp, action) {
  const button = action.button ?? 'left';
  const pressedButtons = button === 'right' ? 2 : 1;
  await cdp.send('Input.dispatchMouseEvent', { type: 'mouseMoved', x: action.x, y: action.y });
  for (let index = 1; index <= (action.clickCount ?? 1); index++) {
    await cdp.send('Input.dispatchMouseEvent', { type: 'mousePressed', x: action.x, y: action.y, button, buttons: pressedButtons, clickCount: index });
    await cdp.send('Input.dispatchMouseEvent', { type: 'mouseReleased', x: action.x, y: action.y, button, buttons: 0, clickCount: index });
    if (index < (action.clickCount ?? 1)) await delay(60);
  }
}

function currentCredentialId(secretObserver) { return secretObserver.snapshot().credentialIds.at(-1) ?? null; }

async function condition(name, secretObserver, rdpObserver, state, config) {
  secretObserver.assertHealthy(); rdpObserver.assertHealthy();
  const wire = secretObserver.snapshot(), credId = state.credentialId ?? currentCredentialId(secretObserver);
  const credentialExists = Boolean(credId && wire.workspace?.credentials.some((row) => row.id === credId));
  const mutation = (operation) => wire.mutations.some((row) => row.operation === operation && row.id === credId && row.committed);
  const connection = wire.workspace?.connections.find((row) => row.id === config.connectionId);
  const sessions = rdpObserver.sessionKeys();
  const first = sessions[0] ?? null;
  switch (name) {
    case 'gateway-ready': return secretObserver.activeWs !== null;
    case 'credential-created': return credentialExists && credId && mutation('create');
    case 'create-upload-committed': return committedCredentialUpload(wire, credId, 'create', 1);
    case 'create-verified': return committedCredentialUpload(wire, credId, 'create', 1);
    case 'credential-replaced': return credentialExists && mutation('replace');
    case 'replace-upload-committed': return committedCredentialUpload(wire, credId, 'replace', 1);
    case 'replace-verified': return committedCredentialUpload(wire, credId, 'replace', 1);
    case 'profile-saved': return rdpObserver.profileEvidence(config.connectionId)?.committed && rdpObserver.profileEvidence(config.connectionId)?.hostMatched && connection?.credentialId === credId;
    case 'profile-visible': return rdpObserver.profileEvidence(config.connectionId)?.visible && rdpObserver.profileEvidence(config.connectionId)?.usesCredential && connection?.credentialId === credId;
    case 'certificate-pending': return first && (rdpObserver.challengePending(first) || rdpObserver.session(first)?.connected);
    case 'challenge-accepted': return first && !rdpObserver.challengePending(first)
      && (rdpObserver.challengeIssuedCount(first) === 0
        ? Boolean(rdpObserver.session(first)?.connected)
        : rdpObserver.challengeCount(first, true) > 0);
    case 'session-connected': return first && rdpObserver.session(first)?.connected;
    case 'keyframe-acked': return first && rdpObserver.hasAckedKeyframe(first);
    case 'session-closed': return first && rdpObserver.session(first)?.closed;
    case 'credential-cleared': return mutation('clear') && credentialExists;
    case 'clear-verified': return mutation('clear');
    case 'credential-replaced-again': return committedCredentialUpload(wire, credId, 'replace', 2);
    case 'replace-again-verified': return committedCredentialUpload(wire, credId, 'replace', 2);
    case 'credential-deleted': return mutation('delete');
    case 'profile-unlinked': return Boolean(rdpObserver.profileEvidence(config.connectionId)?.unlinked && connection && connection.credentialId !== credId && wire.mutations.some((row) => row.operation === 'connection_upsert' && row.id === config.connectionId && row.credentialId === null && row.committed));
    case 'delete-verified': return mutation('delete');
    case 'metadata-clean': return !wire.workspace?.credentials.some((row) => row.id === credId) && !wire.workspace?.connections.some((row) => row.credentialId === credId);
    default: return false;
  }
}

async function saveScreenshot(cdp, outDir, name, evidence) {
  const hasPassword = await evaluate(cdp, `Array.from(document.querySelectorAll('input[type="password"]')).some((e)=>e.value.length>0)`);
  if (hasPassword) throw new Error('Refusing screenshot while a password field contains text');
  const capture = await cdp.send('Page.captureScreenshot', { format: 'png', captureBeyondViewport: false });
  const bytes = Buffer.from(capture.data, 'base64'), filename = `${name}.png`;
  await writeFile(path.join(outDir, filename), bytes, { mode: 0o600, flag: 'wx' });
  evidence.screenshots[filename] = createHash('sha256').update(bytes).digest('hex'); bytes.fill(0);
}

async function runActions(cdp, actions, secrets, config, outDir, evidence, secretObserver, rdpObserver, state) {
  let initialSecret = randomBytes(32).toString('base64url');
  for (const action of actions) {
    if (state.transportRequestId && secretObserver.activeWs !== state.transportRequestId) throw new Error('Credential and RDP proof left the authenticated WebSocket request observed at gateway-ready');
    if (action.type === 'certificate-accept') {
      const key = rdpObserver.sessionKeys()[0];
      if (!key) throw new Error('Certificate acceptance needs the exact active RDP session');
      if (rdpObserver.challengePending(key)) await trustedClick(cdp, action);
    }
    else if (action.type === 'click') await trustedClick(cdp, action);
    else if (action.type === 'wheel') await cdp.send('Input.dispatchMouseEvent', {
      type: 'mouseWheel', x: action.x, y: action.y, deltaX: 0, deltaY: action.deltaY,
    });
    else if (action.type === 'wait') await delay(action.ms);
    else if (action.type === 'gateway-password') {
      const target = await evaluate(cdp, `(()=>{const e=document.querySelector('#gateway-password'),s=e?getComputedStyle(e):null;return {origin:location.origin,activeElementIsPassword:document.activeElement===e,passwordVisible:!!e&&!!e.getClientRects().length&&s?.visibility==='visible'&&s?.display!=='none',passwordType:e?.type??null,passwordDisabled:e?.disabled??true,passwordEmpty:e?.value==='' }})()`);
      if (!gatewayPasswordTargetReady(target, config.base.origin)) throw new Error('Gateway password requires the focused, visible, enabled, empty password field on the expected origin');
      const value = secrets.gateway; secrets.gateway = ''; await cdp.send('Input.insertText', { text: value });
    }
    else if (action.type === 'credential-name') await cdp.send('Input.insertText', { text: config.credentialName });
    else if (action.type === 'credential-username') await cdp.send('Input.insertText', { text: config.credentialUsername });
    else if (action.type === 'profile-name') await cdp.send('Input.insertText', { text: config.marker });
    else if (action.type === 'target-host') await cdp.send('Input.insertText', { text: '10.200.0.103' });
    else if (action.type === 'target-port') await cdp.send('Input.insertText', { text: '3389' });
    else if (action.type === 'secret-slot') {
      const secure = await evaluate(cdp, `(()=>{const e=document.activeElement,c=document.querySelector('#canvas'),s=e?getComputedStyle(e):null,r=e?.getBoundingClientRect();return document.hasFocus()&&document.visibilityState==='visible'&&e?.tagName==='INPUT'&&e.type==='password'&&e.nextElementSibling===c&&s?.position==='absolute'&&s?.zIndex==='-1'&&s?.opacity==='0'&&s?.visibility==='visible'&&r?.width>0&&r?.height>0&&e.value.length===0})()`);
      if (!secure) throw new Error('Secret slot requires a visible, empty, focused secure password field');
      let value;
      if (action.slot === 'initial-create') value = initialSecret;
      else if (action.slot === 'target-replace') { value = secrets.target; state.pendingTargetForVerify = value; secrets.target = ''; }
      else { value = state.pendingTargetForVerify; state.pendingTargetForVerifyAgain = value; }
      if (!value) throw new Error('Protected secret slot is unavailable');
      try { await cdp.send('Input.insertText', { text: value }); }
      finally { value = ''; }
      state.secretSlotActive = true;
    } else if (action.type === 'key') {
      const key = { ENTER: 'Enter', TAB: 'Tab', ESCAPE: 'Escape', BACKSPACE: 'Backspace', 'CTRL+A': 'a' }[action.key];
      if (action.key === 'CTRL+A') {
        await cdp.send('Input.dispatchKeyEvent', { type: 'rawKeyDown', key: 'Control', code: 'ControlLeft', modifiers: 2, windowsVirtualKeyCode: 17 });
        await cdp.send('Input.dispatchKeyEvent', { type: 'rawKeyDown', key: 'a', code: 'KeyA', modifiers: 2, windowsVirtualKeyCode: 65 });
        await cdp.send('Input.dispatchKeyEvent', { type: 'keyUp', key: 'a', code: 'KeyA', modifiers: 2, windowsVirtualKeyCode: 65 });
        await cdp.send('Input.dispatchKeyEvent', { type: 'keyUp', key: 'Control', code: 'ControlLeft', windowsVirtualKeyCode: 17 });
      } else {
        await cdp.send('Input.dispatchKeyEvent', { type: 'keyDown', key, code: key });
        await cdp.send('Input.dispatchKeyEvent', { type: 'keyUp', key, code: key });
      }
    } else if (action.type === 'screenshot') {
      if (state.secretSlotActive) throw new Error('Refusing screenshot before secret save has been observed');
      await saveScreenshot(cdp, outDir, action.name, evidence);
      if (action.name === 'credential-rdp-connected') {
        const key = rdpObserver.sessionKeys()[0], frame = key && rdpObserver.latestAckedVisibleFrame(key);
        if (!key || !rdpObserver.hasAckedKeyframe(key) || !frame) throw new Error('Credential RDP screenshot needs a current acknowledged frame for the connected session');
        if (!rdpObserver.presentation(frame.sessionId, frame.generation, frame.epoch, frame.sequence, evidence.screenshots[`${action.name}.png`])) throw new Error('RDP screenshot could not be bound to exact acknowledged frame');
        evidence.connectedFrame = { sessionId: frame.sessionId, sessionGeneration: frame.generation, frameEpoch: frame.epoch, frameSequence: frame.sequence, keyframe: frame.keyframe, acked: frame.acked };
      }
    } else if (action.type === 'wait-for') {
      await waitFor(() => condition(action.condition, secretObserver, rdpObserver, state, config), action.timeoutMs, action.condition);
      if (action.condition === 'gateway-ready') state.transportRequestId = secretObserver.activeWs;
      if (action.condition === 'credential-created') {
        state.credentialId = currentCredentialId(secretObserver);
        if (!state.credentialId || state.credentialId !== config.expectedCredentialId) throw new Error('Committed credential ID did not match the reserved fixture ID or could not be bound to the RDP observer exactly once');
      }
      if (action.condition === 'create-verified') {
        const result = await verifyCredential({ executable: config.verifier, workspace: config.workspace, credentialId: state.credentialId, operation: 'verify', expectedPassword: initialSecret });
        state.verifiedCreate = result.match; initialSecret = '';
      }
      if (action.condition === 'replace-verified') {
        const result = await verifyCredential({ executable: config.verifier, workspace: config.workspace, credentialId: state.credentialId, operation: 'verify', expectedPassword: state.targetForVerify });
        state.verifiedReplace = result.match; state.targetForVerify = '';
      }
      if (action.condition === 'clear-verified') {
        state.verifiedClear = !(await verifyCredential({ executable: config.verifier, workspace: config.workspace, credentialId: state.credentialId, operation: 'absent' })).exists;
      }
      if (action.condition === 'replace-again-verified') {
        const result = await verifyCredential({ executable: config.verifier, workspace: config.workspace, credentialId: state.credentialId, operation: 'verify', expectedPassword: state.targetForVerifyAgain });
        state.verifiedReplaceAgain = result.match; state.targetForVerifyAgain = '';
      }
      if (action.condition === 'delete-verified') {
        state.verifiedDelete = !(await verifyCredential({ executable: config.verifier, workspace: config.workspace, credentialId: state.credentialId, operation: 'absent' })).exists;
      }
      if (action.condition === 'credential-created' || action.condition === 'credential-replaced' || action.condition === 'credential-cleared' || action.condition === 'credential-replaced-again' || action.condition === 'credential-deleted') state.secretSlotActive = false;
      if (action.condition === 'credential-replaced') state.targetForVerify = state.pendingTargetForVerify;
      if (action.condition === 'credential-replaced-again') state.targetForVerifyAgain = state.pendingTargetForVerifyAgain;
    }
  }
  initialSecret = '';
}

async function stop(proc) {
  if (!proc?.pid) return;
  try { process.kill(-proc.pid, 'SIGTERM'); } catch { try { proc.kill('SIGTERM'); } catch {} }
  await Promise.race([new Promise((resolve) => proc.once('exit', resolve)), delay(3000)]);
  if (proc.exitCode === null) { try { process.kill(-proc.pid, 'SIGKILL'); } catch {} }
}

async function main() {
  const config = parseArgs(process.argv.slice(2)); if (config.help) { console.log(help()); return; }
  const actions = credentialActionsFrom(await readFile(config.actionsFile, 'utf8'));
  const secrets = await readSecrets();
  const parent = path.dirname(config.outDir); await mkdir(parent, { recursive: true, mode: 0o700 });
  const outDir = path.join(await realpath(parent), path.basename(config.outDir));
  if (!path.relative(ROOT, outDir).startsWith('..')) throw new Error('evidence must be outside the source tree');
  await mkdir(outDir, { mode: 0o700 });
  const temp = process.env.P13_BROWSER_TMPDIR ?? os.tmpdir(); await mkdir(temp, { recursive: true, mode: 0o700 });
  const realTemp = await realpath(temp); if (!path.relative(ROOT, realTemp).startsWith('..')) throw new Error('browser profile must be outside source tree');
  const profile = await mkdtemp(path.join(realTemp, 'conman-credential-browser-'));
  const args = ['--headless=new', '--no-sandbox', '--disable-dev-shm-usage', '--disable-background-networking', '--disable-extensions', '--window-size=1280,800', '--force-device-scale-factor=1', `--user-data-dir=${profile}`, '--remote-debugging-port=0', '--remote-allow-origins=*', 'about:blank'];
  if (config.tlsCert) args.splice(1, 0, `--ignore-certificate-errors-spki-list=${certPin(config.tlsCert, config.base.hostname)}`);
  const evidence = { result: 'RUNNING', marker: config.marker, connectionId: config.connectionId, baseOrigin: config.base.origin, browserVersion: null, checks: {}, screenshots: {}, secretTransfers: [], startedAt: new Date().toISOString() };
  const secretObserver = new SecretUploadObserver();
  const rdpObserver = createRdpObserver({ profiles: [{ connectionId: config.connectionId, credentialId: config.expectedCredentialId, expectedHost: '10.200.0.103' }] }); rdpObserver.setProfileMarker(config.connectionId, config.marker);
  const state = { credentialId: null, verifiedCreate: false, verifiedReplace: false, verifiedClear: false, verifiedReplaceAgain: false, verifiedDelete: false, secretSlotActive: false, targetForVerify: '', targetForVerifyAgain: '', pendingTargetForVerify: '', pendingTargetForVerifyAgain: '' };
  let browser, ws, cdp;
  try {
    browser = spawn(config.browser, args, { detached: process.platform !== 'win32', stdio: 'ignore' });
    let port = null; const until = Date.now() + 15000;
    while (Date.now() < until) {
      try { const line = (await readFile(path.join(profile, 'DevToolsActivePort'), 'utf8')).split(/\r?\n/, 1)[0]; if (/^\d{1,5}$/.test(line) && Number(line) > 0 && Number(line) <= 65535) { port = Number(line); break; } } catch {}
      if (browser.exitCode !== null) throw new Error('Chromium exited before opening its isolated DevTools endpoint');
      await delay(100);
    }
    if (!port) throw new Error('Timed out waiting for isolated Chromium DevTools');
    await waitFor(() => fetch(`http://127.0.0.1:${port}/json/version`).then((r) => r.ok).catch(() => false), 5000, 'isolated DevTools');
    const versionInfo = await (await fetch(`http://127.0.0.1:${port}/json/version`)).json(); evidence.browserVersion = versionInfo.Browser;
    const target = await (await fetch(`http://127.0.0.1:${port}/json/new?about:blank`, { method: 'PUT' })).json();
    ws = new WebSocket(target.webSocketDebuggerUrl); await new Promise((resolve, reject) => { ws.addEventListener('open', resolve, { once: true }); ws.addEventListener('error', reject, { once: true }); }); cdp = new Cdp(ws);
    const socketOrigin = new URL(config.base.href); socketOrigin.protocol = socketOrigin.protocol === 'https:' ? 'wss:' : 'ws:';
    cdp.on('Network.webSocketCreated', (p) => { secretObserver.socketCreated(p.requestId, p.url, socketOrigin.origin); rdpObserver.socketCreated(p.requestId, p.url, socketOrigin.origin); });
    cdp.on('Network.webSocketHandshakeResponseReceived', (p) => { secretObserver.socketHandshake(p.requestId, p.response.status); rdpObserver.socketHandshake(p.requestId, p.response.status); });
    cdp.on('Network.webSocketClosed', (p) => { secretObserver.socketClosed(p.requestId); rdpObserver.socketClosed(p.requestId); });
    cdp.on('Network.webSocketFrameReceived', (p) => { if (p.requestId !== secretObserver.transportRequestId) return; if (p.response.opcode === 1) { secretObserver.pushText('in', p.response.payloadData); rdpObserver.pushText('in', p.response.payloadData); } else if (p.response.opcode === 2) { secretObserver.pushBinary('in', p.response.payloadData); const bytes = Buffer.from(p.response.payloadData, 'base64'); try { rdpObserver.pushBinary('in', bytes); } finally { bytes.fill(0); } } });
    cdp.on('Network.webSocketFrameSent', (p) => { if (p.requestId !== secretObserver.transportRequestId) return; if (p.response.opcode === 1) { secretObserver.pushText('out', p.response.payloadData); rdpObserver.pushText('out', p.response.payloadData); } else if (p.response.opcode === 2) { secretObserver.pushBinary('out', p.response.payloadData); const bytes = Buffer.from(p.response.payloadData, 'base64'); try { rdpObserver.pushBinary('out', bytes); } finally { bytes.fill(0); } } });
    await cdp.send('Page.enable'); await cdp.send('Runtime.enable'); await cdp.send('Network.enable'); await cdp.send('Network.setCacheDisabled', { cacheDisabled: true });
    await cdp.send('Emulation.setDeviceMetricsOverride', { width: 1280, height: 800, deviceScaleFactor: 1, mobile: false }); await cdp.send('Page.navigate', { url: config.base.href });
    await waitFor(async () => {
      const snapshot = await evaluate(cdp, `(()=>{const p=document.querySelector('#gateway-password'),b=document.querySelector('#login-button'),v=e=>!!e&&!!e.getClientRects().length&&getComputedStyle(e).visibility==='visible'&&getComputedStyle(e).display!=='none';return {origin:location.origin,readyState:document.readyState,passwordVisible:v(p),passwordDisabled:p?.disabled??true,buttonVisible:v(b),buttonDisabled:b?.disabled??true}})()`);
      return credentialLoginPageReady(snapshot, config.base.origin);
    }, 20000, 'loaded same-origin visible login form');
    evidence.viewport = await evaluate(cdp, '({innerWidth,innerHeight,devicePixelRatio,hasFocus:document.hasFocus()})');
    if (evidence.viewport.innerWidth !== 1280 || evidence.viewport.innerHeight !== 800 || evidence.viewport.devicePixelRatio !== 1) throw new Error('Chromium viewport must be 1280x800 at DPR 1');
    await runActions(cdp, actions, secrets, config, outDir, evidence, secretObserver, rdpObserver, state);
    secretObserver.assertHealthy(); rdpObserver.assertHealthy();
    const finalWire = secretObserver.snapshot(), rdp = rdpObserver.evidence;
    if (!state.verifiedCreate || !state.verifiedReplace || !state.verifiedClear || !state.verifiedReplaceAgain || !state.verifiedDelete) throw new Error('Private native credential verification is incomplete');
    if (!rdp.currentAuthenticatedSocketObserved || !rdpObserver.profileEvidence(config.connectionId)?.committed || !rdpObserver.profileEvidence(config.connectionId)?.visible || !rdpObserver.profileEvidence(config.connectionId)?.usesCredential || !rdpObserver.profileEvidence(config.connectionId)?.hostMatched) throw new Error('Exact RDP profile metadata was not committed and observed in a later workspace snapshot');
    const active = rdp.sessions[0];
    if (!active?.connected || !rdpObserver.hasAckedKeyframe(`${active.sessionId}/${active.sessionGeneration ?? active.generation}`)) throw new Error('Connected RDP session and acknowledged keyframe proof is incomplete');
    if (finalWire.workspace?.credentials.some((row) => row.id === state.credentialId) || finalWire.workspace?.connections.some((row) => row.credentialId === state.credentialId)) throw new Error('Deleted credential or reference remains in the final metadata snapshot');
    evidence.checks = { createSecretVerified: true, replaceSecretVerified: true, clearAbsentVerified: true, replaceAgainVerified: true, deleteAbsentVerified: true, profileUsesCreatedCredential: true, connectedRdpKeyframeAcked: true, finalMetadataHasNoCredentialOrReference: true, windowsVisualReviewRequired: true };
    evidence.credentialId = state.credentialId;
    evidence.transportRequestId = state.transportRequestId;
    evidence.secretTransfers = finalWire.records;
    evidence.secretObserver = { truncated: finalWire.truncated, mutations: finalWire.mutations };
    evidence.rdp = rdp;
    evidence.result = 'PASS';
  } catch (error) {
    evidence.result = 'FAIL'; evidence.failure = String(error?.message ?? error).slice(0, 240);
    evidence.secretTransfers = secretObserver.snapshot().records;
    evidence.secretObserver = secretObserver.snapshot(); evidence.rdp = rdpObserver.evidence;
    process.exitCode = 1;
  } finally {
    secrets.gateway = ''; secrets.target = ''; state.targetForVerify = ''; state.targetForVerifyAgain = ''; state.pendingTargetForVerify = ''; state.pendingTargetForVerifyAgain = '';
    if (cdp) { try { cdp.close(); ws.close(); } catch {} }
    if (browser) await stop(browser);
    await rm(profile, { recursive: true, force: true });
    evidence.finishedAt = new Date().toISOString();
    await writeFile(path.join(outDir, 'qualification.json'), `${JSON.stringify(evidence, null, 2)}\n`, { mode: 0o600, flag: 'wx' });
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((error) => { console.error(String(error?.message ?? error)); process.exitCode = 1; });
}
