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

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const MAX_ACTIONS = 48;
const MAX_ACTION_FILE_BYTES = 64 * 1024;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const ALLOWED_PURPOSES = new Set(['password-field', 'login', 'profile', 'certificate-accept', 'paste-menu', 'paste-text', 'remote-focus', 'copy-menu', 'copy-offered']);
const ALLOWED_KEYS = new Set(['WIN+R', 'WIN+UP', 'ENTER', 'CTRL+A', 'CTRL+V', 'CTRL+C']);
const ALLOWED_TEXT = new Set(['notepad', 'remote-marker']);
const ALLOWED_WAITS = new Set(['gateway-ready', 'certificate-pending', 'challenge-accepted', 'session-connected', 'paste-admitted', 'remote-offer-acked']);
const SCREENSHOTS = new Set(['notepad-open', 'browser-to-remote', 'remote-to-browser']);
const KEYBOARD_FOCUS_KEYS = new Set(['WIN+R', 'WIN+UP', 'ENTER', 'CTRL+A', 'CTRL+V', 'CTRL+C', 'TEXT']);
const MAX_DIAGNOSTIC_COUNT = 4096;
const MAX_DIAGNOSTIC_TEXT = 2048;
const MAX_DIAGNOSTIC_ARGS = 16;
const MAX_CLOSE_CODES = 8;

export function createRuntimeDiagnostics() {
  return { exceptionThrown: 0, consoleErrors: 0, classes: { borrow_conflict: 0, wasm_trap: 0, other: 0 }, websocketCloseCodes: [] };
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

export function actionsFrom(text) {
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
    if (action.type === 'wait' && exactKeys(action, ['type', 'ms']) && Number.isInteger(action.ms) && action.ms >= 50 && action.ms <= 10000) continue;
    if (action.type === 'screenshot' && exactKeys(action, ['type', 'name']) && SCREENSHOTS.has(action.name)) continue;
    throw new Error('invalid clipboard action; see README for the action contract');
  }

  const at = (type, value) => actions.findIndex((action) => action.type === type && (value === undefined || action[type === 'click' ? 'purpose' : type === 'key' ? 'key' : type === 'text' ? 'value' : type === 'wait-for' ? 'condition' : type === 'screenshot' ? 'name' : undefined] === value));
  const indexes = {
    passwordField: at('click', 'password-field'), password: at('gateway-password'), login: at('click', 'login'), gateway: at('wait-for', 'gateway-ready'),
    profile: at('click', 'profile'), certificatePending: at('wait-for', 'certificate-pending'), certificateAccept: at('click', 'certificate-accept'), challengeAccepted: at('wait-for', 'challenge-accepted'), connected: at('wait-for', 'session-connected'), winR: at('key', 'WIN+R'), notepad: at('text', 'notepad'),
    seed: at('seed-browser-clipboard'), pasteMenu: at('click', 'paste-menu'), pasteAction: at('click', 'paste-text'), pasteWire: at('wait-for', 'paste-admitted'),
    ctrlV: at('key', 'CTRL+V'), pasteShot: at('screenshot', 'browser-to-remote'), remoteFocus: at('click', 'remote-focus'), ctrlA1: -1, remoteText: at('text', 'remote-marker'), ctrlA2: -1,
    ctrlC: at('key', 'CTRL+C'), remoteOffer: at('wait-for', 'remote-offer-acked'), copyMenu: at('click', 'copy-menu'),
    copyAction: at('click', 'copy-offered'), readback: at('clipboard-readback'), copyShot: at('screenshot', 'remote-to-browser'), notepadShot: at('screenshot', 'notepad-open'), winUp: at('key', 'WIN+UP'),
  };
  indexes.ctrlA1 = actions.findIndex((action, i) => i > indexes.pasteShot && action.type === 'key' && action.key === 'CTRL+A');
  indexes.ctrlA2 = actions.findIndex((action, i) => i > indexes.remoteText && action.type === 'key' && action.key === 'CTRL+A');
  indexes.enter = actions.findIndex((a, i) => i > indexes.notepad && a.type === 'key' && a.key === 'ENTER');
  const ordered = [indexes.passwordField, indexes.password, indexes.login, indexes.gateway, indexes.profile, indexes.certificatePending, indexes.certificateAccept, indexes.challengeAccepted, indexes.connected, indexes.winR, indexes.notepad, indexes.enter, indexes.winUp, indexes.notepadShot, indexes.seed, indexes.pasteMenu, indexes.pasteAction, indexes.pasteWire, indexes.remoteFocus, indexes.ctrlV, indexes.pasteShot, indexes.ctrlA1, indexes.remoteText, indexes.ctrlA2, indexes.ctrlC, indexes.remoteOffer, indexes.copyMenu, indexes.copyAction, indexes.readback, indexes.copyShot];
  if (ordered.some((value) => value < 0) || ordered.some((value, index) => index > 0 && value <= ordered[index - 1])) throw new Error('clipboard actions must follow login, saved RDP open, Notepad, Paste, remote Copy, and readback order');
  if (actions.filter((a) => a.type === 'seed-browser-clipboard').length !== 1 || actions.filter((a) => a.type === 'clipboard-readback').length !== 1 || actions.filter((a) => a.type === 'gateway-password').length !== 1) throw new Error('clipboard flow requires one password, fixture seed, and readback action');
  if (actions[indexes.profile].clickCount !== 2) throw new Error('saved RDP profile must open with one trusted double-click');
  if (actions.some((a) => a.type === 'text' && !ALLOWED_TEXT.has(a.value))) throw new Error('clipboard action text must use a fixed marker token');
  const count = (type, value) => actions.filter((a) => a.type === type && a[type === 'click' ? 'purpose' : type === 'key' ? 'key' : type === 'text' ? 'value' : type === 'wait-for' ? 'condition' : 'name'] === value).length;
  for (const [purpose, expected] of Object.entries({ 'password-field': 1, login: 1, profile: 1, 'certificate-accept': 1, 'paste-menu': 1, 'paste-text': 1, 'remote-focus': 1, 'copy-menu': 1, 'copy-offered': 1 })) if (count('click', purpose) !== expected) throw new Error(`clipboard flow requires exactly ${expected} ${purpose} click`);
  for (const [key, expected] of Object.entries({ 'WIN+R': 1, 'WIN+UP': 1, ENTER: 1, 'CTRL+A': 2, 'CTRL+V': 1, 'CTRL+C': 1 })) if (count('key', key) !== expected) throw new Error(`clipboard flow requires exactly ${expected} ${key} key action`);
  for (const [value, expected] of Object.entries({ notepad: 1, 'remote-marker': 1 })) if (count('text', value) !== expected) throw new Error(`clipboard flow requires exactly ${expected} ${value} text action`);
  for (const name of SCREENSHOTS) if (count('screenshot', name) !== 1) throw new Error(`clipboard flow requires one ${name} screenshot`);
  for (const condition of ALLOWED_WAITS) if (count('wait-for', condition) !== 1) throw new Error(`clipboard flow requires one ${condition} wait`);
  return actions;
}

export function parseArgs(argv) {
  const allowed = new Set(['--base-url', '--tls-cert', '--out-dir', '--actions-file', '--connection-id', '--paste-marker', '--remote-marker', '--browser']);
  const values = new Map();
  for (let i = 0; i < argv.length; i++) {
    const key = argv[i];
    if (key === '--help') return { help: true };
    if (!allowed.has(key) || !argv[i + 1] || argv[i + 1].startsWith('--')) throw new Error(`Invalid argument ${key}`);
    if (values.has(key)) throw new Error(`Duplicate argument ${key}`);
    values.set(key, argv[++i]);
  }
  for (const key of ['--base-url', '--tls-cert', '--out-dir', '--actions-file', '--connection-id', '--paste-marker', '--remote-marker']) if (!values.has(key)) throw new Error(`Missing ${key}`);
  const base = new URL(values.get('--base-url'));
  if (base.protocol !== 'https:' || base.username || base.password || base.search || base.hash || base.pathname !== '/' || !['localhost', '127.0.0.1', '[::1]'].includes(base.hostname)) throw new Error('--base-url must be HTTPS loopback without credentials/query/fragment');
  for (const name of ['--paste-marker', '--remote-marker']) if (!/^[A-Z0-9_-]{8,96}$/.test(values.get(name))) throw new Error(`${name} must be 8..96 uppercase ASCII letters/digits/_/-`);
  if (values.get('--paste-marker') === values.get('--remote-marker')) throw new Error('paste and remote markers must differ');
  const connectionId = values.get('--connection-id');
  if (!/^[1-9]\d{0,18}$/.test(connectionId) || BigInt(connectionId) > 9223372036854775807n) throw new Error('--connection-id must be a positive signed-64-bit decimal ID');
  base.pathname = '/';
  return { base, tlsCert: path.resolve(values.get('--tls-cert')), outDir: path.resolve(values.get('--out-dir')), actionsFile: path.resolve(values.get('--actions-file')), connectionId, pasteMarker: values.get('--paste-marker'), remoteMarker: values.get('--remote-marker'), browser: values.get('--browser') ?? process.env.P13_CHROMIUM ?? 'chromium-browser' };
}

function help() {
  return `Usage: node browser-clipboard-e2e.mjs --base-url https://localhost:PORT/ --tls-cert CERT --out-dir NEW_DIR --actions-file FLOW.json --connection-id ID --paste-marker MARKER --remote-marker MARKER [--browser PATH]\n\nReads only the gateway password from stdin. Requires a fixture with TextClipboard capability, a preseeded saved RDP profile, and measured coordinates. Clipboard seed/readback are explicit fixture operations; Slint Paste/Copy, Notepad, and RDP keyboard actions use trusted CDP input.`;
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

async function runActions(cdp, actions, observer, secrets, config, evidence) {
  const sessionKey = () => observer.sessionKeyForConnection(config.connectionId);
  const sessionEvidence = () => { const key = sessionKey(); return key ? observer.sessionEvidence(key) : null; };
  const waitForInputDrain = () => waitFor(() => sessionEvidence()?.sessionInput.outstanding === 0, 5000, 'RDP session input queue drain');
  const waitCondition = async (condition) => {
    observer.assertHealthy();
    const current = sessionEvidence();
    switch (condition) {
      case 'gateway-ready': return observer.activeWs !== null && await evaluate(cdp, `(()=>{const root=document.documentElement,c=document.querySelector('#canvas'),r=c?.getBoundingClientRect(),s=c?getComputedStyle(c):null;return root.dataset.browserState==='workspace-ready'&&!!r&&r.width>0&&r.height>0&&!c.inert&&c.getAttribute('aria-hidden')!=='true'&&s.display!=='none'&&s.visibility!=='hidden'&&Number(s.opacity)>0})()`);
      case 'certificate-pending': return current?.certificatePending === true;
      case 'challenge-accepted': return current?.certificateAccepted === true;
      case 'session-connected': return current?.connected === true && current?.certificateAccepted === true;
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
  for (const action of actions) {
    if (action.type === 'click') {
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
      const encoded = JSON.stringify(config.pasteMarker);
      const seeded = await evaluate(cdp, `(async()=>{await navigator.clipboard.writeText(${encoded});return await navigator.clipboard.readText()===${encoded}})()`);
      if (seeded !== true) throw new Error('Origin-scoped browser clipboard fixture seed did not read back');
      evidence.checks.browserClipboardSeeded = true;
    } else if (action.type === 'clipboard-readback') {
      const expected = JSON.stringify(config.remoteMarker);
      const matched = await waitFor(() => evaluate(cdp, `(async()=>await navigator.clipboard.readText()===${expected})()`), 10_000, 'remote text copied into browser clipboard');
      if (matched !== true) throw new Error('Browser clipboard did not match the remote fixture marker');
      evidence.checks.remoteClipboardReadbackMatches = true;
    } else if (action.type === 'wait-for') {
      await waitFor(() => waitCondition(action.condition), action.timeoutMs, action.condition);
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
  const actions = actionsFrom(actionsBuffer.toString('utf8'));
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
  const profile = await mkdtemp(path.join(realTemp, 'conman-clipboard-browser-'));
  const observer = createClipboardObserver({ profiles: [{ connectionId: config.connectionId, pasteMarker: config.pasteMarker, remoteMarker: config.remoteMarker }] });
  const runtimeDiagnostics = createRuntimeDiagnostics();
  const evidence = { result: 'RUNNING', connectionId: config.connectionId, baseOrigin: config.base.origin, browserVersion: null, viewport: null, checks: {}, screenshots: {}, wire: null, runtimeDiagnostics, startedAt: new Date().toISOString(), screenshotVisualReviewRequired: false };
  const browserArgs = ['--headless=new', '--no-sandbox', '--disable-dev-shm-usage', '--disable-background-networking', '--disable-extensions', '--window-size=1280,800', '--force-device-scale-factor=1', `--user-data-dir=${profile}`, '--remote-debugging-port=0', '--remote-allow-origins=*', 'about:blank'];
  browserArgs.splice(1, 0, `--ignore-certificate-errors-spki-list=${spkiPin(config.tlsCert, config.base.hostname.replace(/^\[|\]$/g, ''))}`);
  let browser, pageWs, browserWs, cdp, browserCdp, wireRequestId = null;
  let secrets = { gateway: '' };
  try {
    secrets = await readGatewayPassword();
    browser = spawn(config.browser, browserArgs, { detached: process.platform !== 'win32', stdio: 'ignore' });
    let port = null;
    const deadline = Date.now() + 15_000;
    while (Date.now() < deadline) {
      try {
        const line = (await readFile(path.join(profile, 'DevToolsActivePort'), 'utf8')).split(/\r?\n/, 1)[0];
        if (/^\d{1,5}$/.test(line) && Number(line) > 0 && Number(line) <= 65535) { port = Number(line); break; }
      } catch {}
      if (browser.exitCode !== null) throw new Error('Chromium exited before opening its isolated DevTools endpoint');
      await delay(100);
    }
    if (port === null) throw new Error('Timed out waiting for isolated Chromium DevTools');
    const versionUrl = `http://127.0.0.1:${port}/json/version`;
    await waitFor(() => fetch(versionUrl).then((response) => response.ok).catch(() => false), 5000, 'isolated Chromium DevTools');
    const version = await (await fetch(versionUrl)).json();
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
    cdp.on('Network.webSocketCreated', (params) => { if (observer.socketCreated(params.requestId, params.url, socketOrigin)) wireRequestId = params.requestId; });
    cdp.on('Network.webSocketHandshakeResponseReceived', (params) => { if (params.requestId === wireRequestId) observer.socketHandshake(params.requestId, params.response.status); });
    cdp.on('Network.webSocketClosed', (params) => { if (params.requestId === wireRequestId) observer.socketClosed(params.requestId); });
    cdp.on('Network.webSocketFrameReceived', (params) => { if (params.requestId !== wireRequestId) return; if (params.response.opcode === 8) recordWebSocketCloseCode(runtimeDiagnostics, params.response); else if (params.response.opcode === 1) observer.pushText('in', params.response.payloadData); else if (params.response.opcode === 2) observer.pushBinary('in', Buffer.from(params.response.payloadData, 'base64')); });
    cdp.on('Network.webSocketFrameSent', (params) => { if (params.requestId !== wireRequestId) return; if (params.response.opcode === 8) recordWebSocketCloseCode(runtimeDiagnostics, params.response); else if (params.response.opcode === 1) observer.pushText('out', params.response.payloadData); else if (params.response.opcode === 2) observer.pushBinary('out', Buffer.from(params.response.payloadData, 'base64')); });
    await cdp.send('Page.enable'); await cdp.send('Runtime.enable'); await cdp.send('Network.enable');
    await cdp.send('Network.setCacheDisabled', { cacheDisabled: true });
    await cdp.send('Emulation.setDeviceMetricsOverride', { width: 1280, height: 800, deviceScaleFactor: 1, mobile: false });
    await cdp.send('Page.navigate', { url: config.base.href });
    await waitFor(() => evaluate(cdp, `(()=>{const root=document.documentElement,p=document.querySelector('#gateway-password'),b=document.querySelector('#login-button');return root.dataset.browserState==='login-required'&&!!p&&!!b&&!p.disabled&&!b.disabled&&p.offsetWidth>0&&b.offsetWidth>0})()`), 20_000, 'visible gateway login form');
    const viewport = await evaluate(cdp, '({innerWidth,innerHeight,devicePixelRatio,hasFocus:document.hasFocus(),visibility:document.visibilityState})');
    if (viewport.innerWidth !== 1280 || viewport.innerHeight !== 800 || viewport.devicePixelRatio !== 1) throw new Error('Chromium viewport must be 1280x800 at DPR 1');
    evidence.viewport = viewport;
    evidence.checks.loginFormVisible = true;
    await runActions(cdp, actions, observer, secrets, config, evidence);
    observer.assertHealthy();
    const sessionKey = observer.sessionKeyForConnection(config.connectionId);
    const sessionWire = sessionKey ? observer.sessionEvidence(sessionKey) : null;
    if (!sessionWire?.connected || sessionWire.controlState !== 'controlled_by_this_browser' || sessionWire.connectionId !== config.connectionId) throw new Error('Clipboard proof was not bound to the connected, controlled configured RDP profile');
    if (sessionWire.counts.certificateChallenges !== 1 || sessionWire.counts.certificateAccepted !== 1 || !sessionWire.certificateAccepted) throw new Error('The exact fresh-session RDP certificate challenge was not accepted through trusted UI input and correlated WIRE reply');
    if (!sessionWire.paste?.matchesFixtureMarker || !sessionWire.paste?.queueAdmission || !sessionWire.paste?.serverAck) throw new Error('Browser-to-remote path lacks exact clipboard payload, WIRE2 ACK, and ClipboardAccepted admission');
    if (!sessionWire.remote?.matchesFixtureMarker || !sessionWire.remote?.browserAck || !evidence.checks.remoteClipboardReadbackMatches) throw new Error('Remote-to-browser path lacks exact offer, acknowledged transfer, and marker readback');
    if (evidence.screenshots['notepad-open.png'] === undefined || evidence.screenshots['browser-to-remote.png'] === undefined || evidence.screenshots['remote-to-browser.png'] === undefined) throw new Error('Clipboard evidence screenshots are incomplete');
    evidence.wire = sessionWire;
    evidence.checks.clipboardTransfersCorrelated = true;
    evidence.checks.queueAdmissionOnly = 'ClipboardAccepted indicates native actor admission; visible Notepad screenshot requires human review';
    evidence.result = 'PASS_AUTOMATED_VISUAL_REVIEW_REQUIRED';
  } catch (error) {
    evidence.result = 'FAIL'; evidence.failure = String(error?.message ?? error).slice(0, 240);
    const sessionKey = observer.sessionKeyForConnection(config.connectionId);
    evidence.wire = (sessionKey && observer.sessionEvidence(sessionKey)) ?? observer.evidence.profiles[0] ?? observer.evidence;
    if (cdp) {
      try {
        const passwordPresent = await evaluate(cdp, `Array.from(document.querySelectorAll('input[type="password"]')).some((e)=>e.value.length>0)`);
        if (!passwordPresent) {
          const shot = await cdp.send('Page.captureScreenshot', { format: 'png', captureBeyondViewport: false });
          const bytes = Buffer.from(shot.data, 'base64');
          if (bytes.length > 16 * 1024 * 1024) throw new Error('failure screenshot exceeds 16 MiB');
          await writeFile(path.join(config.outDir, 'failure.png'), bytes, { mode: 0o600, flag: 'wx' });
          evidence.screenshots['failure.png'] = createHash('sha256').update(bytes).digest('hex');
        }
      } catch {}
    }
    process.exitCode = 1;
  } finally {
    secrets.gateway = '';
    if (browserCdp) { try { await browserCdp.send('Browser.resetPermissions'); } catch {} }
    if (cdp) { try { cdp.close(); pageWs.close(); } catch {} }
    if (browserCdp) { try { browserCdp.close(); browserWs.close(); } catch {} }
    if (browser) await stopProcess(browser);
    await rm(profile, { recursive: true, force: true });
    evidence.finishedAt = new Date().toISOString();
    await writeFile(path.join(config.outDir, 'qualification.json'), `${JSON.stringify(evidence, null, 2)}\n`, { mode: 0o600, flag: 'wx' });
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  if (process.argv.includes('--help')) console.log(help());
  else main().catch((error) => { console.error(String(error?.message ?? error)); process.exitCode = 1; });
}
