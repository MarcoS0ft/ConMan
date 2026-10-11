#!/usr/bin/env node
// Trusted-CDP live RDP qualification. The observer sees only bounded WIRE2
// metadata and hashes; it never records secret text or binary secret payloads.
import { spawn, execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtemp, mkdir, readFile, realpath, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { createRdpObserver, decodeRdpRecord } from './browser-rdp-observer.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const CDP_TIMEOUT = 10_000;
const MAX_CDP_MESSAGE = 32 * 1024 * 1024;
const MAX_ACTIONS = 128;

export function parseArgs(argv) {
  const allowed = new Set(['--base-url', '--tls-cert', '--out-dir', '--actions-file', '--marker', '--connection-id', '--credential-id', '--browser']);
  const values = new Map();
  for (let i = 0; i < argv.length; i++) {
    const key = argv[i];
    if (key === '--help') return { help: true };
    if (!allowed.has(key) || !argv[i + 1] || argv[i + 1].startsWith('--')) throw new Error(`Invalid argument ${key}`);
    if (values.has(key)) throw new Error(`Duplicate argument ${key}`);
    values.set(key, argv[++i]);
  }
  for (const key of ['--base-url', '--out-dir', '--actions-file', '--marker', '--connection-id', '--credential-id']) if (!values.has(key)) throw new Error(`Missing ${key}`);
  const base = new URL(values.get('--base-url'));
  if (!['http:', 'https:'].includes(base.protocol) || base.username || base.password || base.search || base.hash || !['127.0.0.1', 'localhost', '[::1]'].includes(base.hostname)) throw new Error('--base-url must be a loopback HTTP(S) URL without credentials/query/fragment');
  if ((base.protocol === 'https:') !== values.has('--tls-cert')) throw new Error('HTTPS needs --tls-cert; HTTP must not use --tls-cert');
  if (!/^[A-Z0-9_-]{8,48}$/.test(values.get('--marker'))) throw new Error('--marker must be 8..48 uppercase ASCII letters/digits/_/-');
  for (const name of ['--connection-id', '--credential-id']) {
    const id = values.get(name);
    if (!/^[1-9]\d{0,18}$/.test(id) || BigInt(id) > 9223372036854775807n) throw new Error(`${name} must be a positive signed-64-bit decimal ID`);
  }
  base.pathname = '/';
  return { base, outDir: path.resolve(values.get('--out-dir')), actionsFile: path.resolve(values.get('--actions-file')), marker: values.get('--marker'), connectionId: values.get('--connection-id'), credentialId: values.get('--credential-id'), browser: values.get('--browser') ?? process.env.P13_CHROMIUM ?? 'chromium-browser', tlsCert: values.has('--tls-cert') ? path.resolve(values.get('--tls-cert')) : null };
}

function help() {
  return `Usage: node browser-rdp-e2e.mjs --base-url https://localhost:PORT/ --tls-cert CERT --out-dir NEW_DIR --actions-file FLOW.json --marker UNIQUE_MARKER --connection-id ID --credential-id ID [--browser PATH]\n\nReads only the gateway password from stdin. Fixture setup must preseed the existing saved RDP profile and native-keyring credential identified by the required IDs. Actions edit that profile through trusted browser input and retain its credential reference. The driver observes the authenticated same-origin WIRE2 socket and CMRF structure; it does not inject API messages or decode PNGs.`;
}

export function spkiPin(cert, host) {
  const flag = /^[0-9.]+$/.test(host) || host.includes(':') ? '-checkip' : '-checkhost';
  execFileSync('openssl', ['x509', '-in', cert, flag, host, '-noout'], { stdio: 'ignore' });
  const pub = execFileSync('openssl', ['x509', '-in', cert, '-pubkey', '-noout'], { maxBuffer: 65536 });
  const der = execFileSync('openssl', ['pkey', '-pubin', '-outform', 'DER'], { input: pub, maxBuffer: 65536 });
  return createHash('sha256').update(der).digest('base64');
}

export function actionsFrom(text) {
  const actions = JSON.parse(text);
  if (!Array.isArray(actions) || actions.length < 1 || actions.length > MAX_ACTIONS) throw new Error('actions file must have 1..128 steps');
  const waitFor = new Set(['gateway-ready', 'profile-saved', 'profile-visible', 'first-session-opened', 'first-certificate', 'first-trust-rejected', 'first-session-closed', 'second-session-opened', 'second-certificate', 'session-connected', 'keyframe-acked', 'rdp-resize-admitted', 'rdp-resize-frame-acked', 'delta-acked', 'session-closed', 'reopened-session', 'reopened-connected', 'reopened-keyframe-acked']);
  let viewportCount = 0;
  for (const a of actions) {
    if (!a || typeof a !== 'object') throw new Error('invalid action');
    if (a.type === 'click' && Number.isFinite(a.x) && a.x >= 0 && a.x <= 10000 && Number.isFinite(a.y) && a.y >= 0 && a.y <= 10000 && [1, 2].includes(a.clickCount ?? 1) && ['left', 'right'].includes(a.button ?? 'left') && !((a.button ?? 'left') === 'right' && (a.clickCount ?? 1) !== 1)) continue;
    if (a.type === 'text' && typeof a.value === 'string' && a.value.length <= 256) continue;
    if (a.type === 'profile-name' || a.type === 'gateway-password') continue;
    if (a.type === 'key' && ['ENTER', 'TAB', 'ESCAPE', 'BACKSPACE', 'CTRL+A', 'CTRL+ESC'].includes(a.key)) continue;
    if (a.type === 'wait' && Number.isInteger(a.ms) && a.ms >= 50 && a.ms <= 30000) continue;
    if (a.type === 'screenshot' && typeof a.name === 'string' && /^[a-z0-9-]{1,32}$/.test(a.name)) continue;
    if (a.type === 'pointer' && Number.isFinite(a.x) && a.x >= 0 && a.x <= 10000 && Number.isFinite(a.y) && a.y >= 0 && a.y <= 10000 && ['click', 'move', 'down', 'up'].includes(a.action)) continue;
    if (a.type === 'viewport' && Number.isInteger(a.width) && a.width >= 320 && a.width <= 1920 && Number.isInteger(a.height) && a.height >= 240 && a.height <= 1080 && Number.isFinite(a.dpr) && a.dpr >= 0.5 && a.dpr <= 2 && a.width * a.height * a.dpr * a.dpr <= 1920 * 1080 * 4 && ++viewportCount <= 4) continue;
    if (a.type === 'wait-for' && waitFor.has(a.condition) && Number.isInteger(a.timeoutMs) && a.timeoutMs >= 1000 && a.timeoutMs <= 120000) continue;
    throw new Error('invalid action; see README for the RDP action file contract');
  }
  const required = ['gateway-password', 'profile-name', 'gateway-ready', 'profile-saved', 'profile-visible', 'first-session-opened', 'first-trust-rejected', 'first-certificate', 'first-session-closed', 'second-session-opened', 'second-certificate', 'session-connected', 'keyframe-acked', 'delta-acked', 'session-closed', 'reopened-session', 'reopened-connected', 'reopened-keyframe-acked'];
  const names = new Set(actions.filter((a) => a.type === 'wait-for').map((a) => a.condition));
  for (const condition of required.filter((x) => !['gateway-password', 'profile-name'].includes(x))) if (!names.has(condition)) throw new Error(`actions file must wait for ${condition}`);
  for (const type of ['gateway-password', 'profile-name']) if (!actions.some((a) => a.type === type)) throw new Error(`actions file must contain ${type}`);
  if (!actions.some((a) => a.type === 'screenshot' && a.name === 'certificate-reject') || !actions.some((a) => a.type === 'screenshot' && a.name === 'certificate-accept') || !actions.some((a) => a.type === 'screenshot' && a.name === 'rdp-before-input') || !actions.some((a) => a.type === 'screenshot' && a.name === 'rdp-after-input') || !actions.some((a) => a.type === 'screenshot' && a.name === 'rdp-reopened')) throw new Error('actions file must capture both certificate paths, pre/post input, and reopened desktop');
  const at = (type, nameOrCondition) => actions.findIndex((a) => a.type === type && (type === 'wait-for' ? a.condition === nameOrCondition : type === 'screenshot' ? a.name === nameOrCondition : true));
  const rejectShot = at('screenshot', 'certificate-reject'), rejectWait = at('wait-for', 'first-trust-rejected'), firstClosed = at('wait-for', 'first-session-closed');
  const secondChallenge = at('wait-for', 'second-certificate'), acceptShot = at('screenshot', 'certificate-accept'), connected = at('wait-for', 'session-connected');
  const keyframe = at('wait-for', 'keyframe-acked'), before = at('screenshot', 'rdp-before-input'), delta = at('wait-for', 'delta-acked'), after = at('screenshot', 'rdp-after-input');
  const closed = at('wait-for', 'session-closed'), reopened = at('wait-for', 'reopened-session'), reopenedFrame = at('wait-for', 'reopened-keyframe-acked'), reopenedShot = at('screenshot', 'rdp-reopened');
  const profileSaved = at('wait-for', 'profile-saved'), profileVisible = at('wait-for', 'profile-visible'), firstOpened = at('wait-for', 'first-session-opened'), firstCert = at('wait-for', 'first-certificate');
  const reopenedConnected = at('wait-for', 'reopened-connected');
  const secondOpened = at('wait-for', 'second-session-opened');
  const reapPause = actions.findIndex((a, i) => i > firstClosed && a.type === 'wait' && a.ms >= 1500 && a.ms <= 5000);
  const gatewayPassword = at('gateway-password'), gatewayReady = at('wait-for', 'gateway-ready'), profileName = at('profile-name');
  const editActions = actions.slice(gatewayReady + 1, profileName);
  const profileSaveActions = actions.slice(profileName + 1, profileSaved);
  const rightMenuAt = editActions.findIndex((a) => a.type === 'click' && a.button === 'right');
  const leftEditAt = editActions.findIndex((a, i) => i > rightMenuAt && a.type === 'click' && (a.button ?? 'left') === 'left');
  if (!(gatewayPassword < gatewayReady && actions.slice(gatewayPassword + 1, gatewayReady).some((a) => a.type === 'click') && gatewayReady < profileName && rightMenuAt >= 0 && leftEditAt > rightMenuAt && editActions.slice(leftEditAt + 1).some((a) => a.type === 'key' && a.key === 'CTRL+A') && profileName < profileSaved && profileSaveActions.some((a) => a.type === 'click' && (a.button ?? 'left') === 'left') && profileSaved < profileVisible && profileVisible < firstOpened && firstOpened < firstCert && firstCert < rejectShot && rejectShot < rejectWait && rejectWait < firstClosed && firstClosed < reapPause && reapPause < secondOpened && secondOpened < secondChallenge && secondChallenge < acceptShot && acceptShot < connected && connected < keyframe && keyframe < before && before < delta && delta < after && after < closed && closed < reopened && reopened < reopenedConnected && reopenedConnected < reopenedFrame && reopenedFrame < reopenedShot)) throw new Error('RDP action stages must reject and close the first failed session, wait for actor reap, then use right-click + left Edit and left double-click session opens');
  if (!actions.slice(rejectWait + 1, firstClosed).some((a) => a.type === 'click' && (a.button ?? 'left') === 'left')) throw new Error('The failed first session must be explicitly closed through the UI before its SessionClosed wait');
  const hasDoubleClick = (from, to) => actions.slice(from + 1, to).some((a) => a.type === 'click' && (a.clickCount ?? 1) === 2 && (a.button ?? 'left') === 'left');
  if (!hasDoubleClick(profileVisible, firstOpened) || !hasDoubleClick(rejectWait, secondOpened) || !hasDoubleClick(closed, reopened)) throw new Error('Each RDP session must open by double-clicking the saved profile row');
  if (!actions.slice(rejectShot + 1, rejectWait).some((a) => a.type === 'click') || !actions.slice(acceptShot + 1, connected).some((a) => a.type === 'click')) throw new Error('Certificate reject and accept must use explicit trusted UI clicks');
  if (viewportCount) {
    const keyframeWait = at('wait-for', 'keyframe-acked'), beforeInputShot = at('screenshot', 'rdp-before-input');
    let prior = keyframeWait;
    for (const [index, action] of actions.entries()) {
      if (action.type !== 'viewport') continue;
      const admitted = actions.findIndex((candidate, i) => i > index && candidate.type === 'wait-for' && candidate.condition === 'rdp-resize-admitted');
      const frameAcked = actions.findIndex((candidate, i) => i > admitted && candidate.type === 'wait-for' && candidate.condition === 'rdp-resize-frame-acked');
      const nextViewport = actions.findIndex((candidate, i) => i > index && candidate.type === 'viewport');
      if (!(index > prior && index < beforeInputShot && admitted > index && frameAcked > admitted && frameAcked < beforeInputShot && (nextViewport < 0 || frameAcked < nextViewport))) throw new Error('Each viewport change must follow the accepted session keyframe and wait for exact resize admission plus an acknowledged changed-dimension keyframe before the next viewport or pre-input screenshot');
      prior = frameAcked;
    }
  }
  const postInput = actions.slice(before + 1, delta);
  if (!postInput.some((a) => a.type === 'pointer') || !postInput.some((a) => a.type === 'key')) throw new Error('The active RDP session needs trusted pointer and keyboard input between screenshots');
  return actions;
}

// Session evidence records expose `generation` (the wire DTO field is only
// named `session_generation` on messages). Keep all final proof lookups tied
// to that one record shape.
export function sessionEvidenceKey(session) {
  if (!session || typeof session.sessionId !== 'string' || typeof session.generation !== 'string') {
    throw new Error('RDP session evidence is missing its session ID or generation');
  }
  return `${session.sessionId}/${session.generation}`;
}

export function postInputDeltaFrame(observer, sessionKey, baselineSequence) {
  if (!sessionKey || typeof baselineSequence !== 'string') return null;
  const input = observer.inputSummary(sessionKey);
  if (!input.pointer || !input.keyboard) return null;
  return observer.latestAckedFrameAfterInputs(sessionKey, baselineSequence);
}

export function takeGatewayPassword(secrets) {
  if (!secrets || typeof secrets.gateway !== 'string' || secrets.gateway.length === 0) {
    throw new Error('Gateway password is unavailable');
  }
  const password = secrets.gateway;
  secrets.gateway = '';
  return password;
}

export function trustedKeyEvents(key) {
  const controlDown = { type: 'rawKeyDown', key: 'Control', code: 'ControlLeft', location: 1, modifiers: 2, windowsVirtualKeyCode: 17 };
  const controlUp = { type: 'keyUp', key: 'Control', code: 'ControlLeft', location: 1, modifiers: 0, windowsVirtualKeyCode: 17 };
  if (key === 'CTRL+A') return [
    controlDown,
    { type: 'rawKeyDown', key: 'a', code: 'KeyA', modifiers: 2, windowsVirtualKeyCode: 65 },
    { type: 'keyUp', key: 'a', code: 'KeyA', modifiers: 2, windowsVirtualKeyCode: 65 },
    controlUp,
  ];
  if (key === 'CTRL+ESC') return [
    controlDown,
    { type: 'rawKeyDown', key: 'Escape', code: 'Escape', modifiers: 2, windowsVirtualKeyCode: 27 },
    { type: 'keyUp', key: 'Escape', code: 'Escape', modifiers: 2, windowsVirtualKeyCode: 27 },
    controlUp,
  ];
  for (const [chord, letter, code, vk] of [['CTRL+C', 'c', 'KeyC', 67], ['CTRL+V', 'v', 'KeyV', 86]]) {
    if (key === chord) return [controlDown, { type: 'rawKeyDown', key: letter, code, modifiers: 2, windowsVirtualKeyCode: vk }, { type: 'keyUp', key: letter, code, modifiers: 2, windowsVirtualKeyCode: vk }, controlUp];
  }
  if (key === 'WIN+R') return [
    { type: 'rawKeyDown', key: 'Meta', code: 'MetaLeft', location: 1, modifiers: 4, windowsVirtualKeyCode: 91 },
    { type: 'rawKeyDown', key: 'r', code: 'KeyR', modifiers: 4, windowsVirtualKeyCode: 82 },
    { type: 'keyUp', key: 'r', code: 'KeyR', modifiers: 4, windowsVirtualKeyCode: 82 },
    { type: 'keyUp', key: 'Meta', code: 'MetaLeft', location: 1, modifiers: 0, windowsVirtualKeyCode: 91 },
  ];
  if (key === 'WIN+UP') return [
    { type: 'rawKeyDown', key: 'Meta', code: 'MetaLeft', location: 1, modifiers: 4, windowsVirtualKeyCode: 91 },
    { type: 'rawKeyDown', key: 'ArrowUp', code: 'ArrowUp', modifiers: 4, windowsVirtualKeyCode: 38 },
    { type: 'keyUp', key: 'ArrowUp', code: 'ArrowUp', modifiers: 4, windowsVirtualKeyCode: 38 },
    { type: 'keyUp', key: 'Meta', code: 'MetaLeft', location: 1, modifiers: 0, windowsVirtualKeyCode: 91 },
  ];
  return null;
}

// One printable US-keyboard character for paths that target a focused RDP
// canvas. Send one character per trusted key pair so the RDP physical-key
// mapper does not collapse a multi-character Slint text event to its first key.
export function trustedAsciiKeyEvents(char) {
  if (typeof char !== 'string' || [...char].length !== 1 || !/^[A-Za-z0-9_-]$/.test(char)) {
    throw new Error('Trusted ASCII input accepts one letter, digit, hyphen, or underscore');
  }
  let key, code, unmodifiedText, windowsVirtualKeyCode, modifiers = 0;
  if (/^[A-Za-z]$/.test(char)) {
    const upper = char.toUpperCase();
    key = char; code = `Key${upper}`; unmodifiedText = char.toLowerCase(); windowsVirtualKeyCode = upper.charCodeAt(0);
    if (char === upper) modifiers = 8;
  } else if (/^[0-9]$/.test(char)) {
    key = char; code = `Digit${char}`; unmodifiedText = char; windowsVirtualKeyCode = char.charCodeAt(0);
  } else {
    key = char; code = 'Minus'; unmodifiedText = '-'; windowsVirtualKeyCode = 189;
    if (char === '_') modifiers = 8;
  }
  const shift = modifiers === 8;
  return [
    ...(shift ? [{ type: 'rawKeyDown', key: 'Shift', code: 'ShiftLeft', location: 1, modifiers: 8, windowsVirtualKeyCode: 16 }] : []),
    { type: 'keyDown', key, code, text: char, unmodifiedText, modifiers, windowsVirtualKeyCode },
    { type: 'keyUp', key, code, modifiers, windowsVirtualKeyCode },
    ...(shift ? [{ type: 'keyUp', key: 'Shift', code: 'ShiftLeft', location: 1, modifiers: 0, windowsVirtualKeyCode: 16 }] : []),
  ];
}

export function isSlintImeInput({ activeTag, activeType, nextSiblingIsCanvas, inputAutocapitalize, inputPosition, inputZIndex, inputOpacity, inputVisibility }) {
  return activeTag === 'input' && activeType === null && nextSiblingIsCanvas === true && inputAutocapitalize === 'none' && inputPosition === 'absolute' && inputZIndex === '-1' && inputOpacity === '0' && inputVisibility === 'visible';
}

export function keyboardFocusAllowed({ key, profileEditActive, profileSaved, profileSelectAllUsed, documentFocused, visibility, canvasFocused, ...focus }) {
  if (!documentFocused || visibility !== 'visible') return false;
  if (key === 'CTRL+A' && profileEditActive && !profileSaved && !profileSelectAllUsed) {
    return isSlintImeInput(focus);
  }
  return canvasFocused;
}

export async function readGatewayPassword() {
  const buffers = [];
  for await (const chunk of process.stdin) {
    const b = Buffer.from(chunk); buffers.push(b);
    if (Buffer.concat(buffers).includes(10)) break;
    if (buffers.reduce((n, x) => n + x.length, 0) > 1024 * 1024) throw new Error('stdin secret input exceeds limit');
  }
  const all = Buffer.concat(buffers); for (const b of buffers) b.fill(0);
  const newline = all.indexOf(10);
  const trailing = newline < 0 ? Buffer.alloc(0) : all.subarray(newline + 1);
  if (trailing.length) { all.fill(0); throw new Error('stdin accepts only one gateway-password line'); }
  let line = all.subarray(0, newline < 0 ? all.length : newline);
  if (line.at(-1) === 13) line = line.subarray(0, line.length - 1);
  let gateway;
  try { gateway = new TextDecoder('utf-8', { fatal: true }).decode(line); }
  catch { all.fill(0); throw new Error('gateway password must be valid UTF-8'); }
  all.fill(0);
  if (!gateway) throw new Error('stdin must contain the gateway password on one line');
  return { gateway };
}

export class Cdp {
  constructor(ws) { this.ws = ws; this.id = 0; this.pending = new Map(); this.handlers = new Map(); this.closed = false; ws.addEventListener('message', (e) => { const raw = typeof e.data === 'string' ? e.data : ''; if (raw.length > MAX_CDP_MESSAGE) return this.close(new Error('CDP message limit exceeded')); let m; try { m = JSON.parse(raw); } catch { return; } if (m.id) { const p = this.pending.get(m.id); if (!p) return; this.pending.delete(m.id); clearTimeout(p.timer); m.error ? p.reject(new Error(`CDP ${p.method} failed`)) : p.resolve(m.result); } else if (m.method) for (const fn of this.handlers.get(m.method) ?? []) fn(m.params); }); ws.addEventListener('close', () => this.close(new Error('CDP socket closed'))); }
  on(name, fn) { const set = this.handlers.get(name) ?? new Set(); set.add(fn); this.handlers.set(name, set); }
  send(method, params = {}) { if (this.closed) return Promise.reject(new Error('CDP closed')); const id = ++this.id; return new Promise((resolve, reject) => { const timer = setTimeout(() => { this.pending.delete(id); reject(new Error(`CDP ${method} timed out after ${CDP_TIMEOUT} ms`)); try { this.ws.close(); } catch {} }, CDP_TIMEOUT); this.pending.set(id, { resolve, reject, timer, method }); try { this.ws.send(JSON.stringify({ id, method, params })); } catch (e) { clearTimeout(timer); this.pending.delete(id); reject(e); } }); }
  close(error = new Error('CDP closed')) { if (this.closed) return; this.closed = true; for (const p of this.pending.values()) { clearTimeout(p.timer); p.reject(error); } this.pending.clear(); }
}

export async function waitFor(fn, ms, label) { const end = Date.now() + ms; while (Date.now() < end) { const v = await fn(); if (v) return v; await delay(100); } throw new Error(`Timed out waiting for ${label}`); }
export async function evaluate(cdp, expression) { const out = await cdp.send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true, userGesture: true }); if (out.exceptionDetails) throw new Error('Page state evaluation failed'); return out.result?.value; }
export async function click(cdp, x, y, count = 1, button = 'left') {
  if (!['left', 'right'].includes(button) || (button === 'right' && count !== 1)) throw new Error('Right mouse input must be a single click');
  const buttons = button === 'right' ? 2 : 1;
  await cdp.send('Input.dispatchMouseEvent', { type: 'mouseMoved', x, y });
  for (let n = 1; n <= count; n++) {
    await cdp.send('Input.dispatchMouseEvent', { type: 'mousePressed', x, y, button, buttons, clickCount: n });
    await cdp.send('Input.dispatchMouseEvent', { type: 'mouseReleased', x, y, button, buttons: 0, clickCount: n });
    if (n < count) await delay(60);
  }
}

function sessionAt(observer, index) { return observer.sessionKeys()[index] ?? null; }

async function runActions(cdp, actions, observer, secrets, outDir, evidence) {
  let baselineHash = null;
  let profileContextMenuOpen = false;
  let profileEditActive = false;
  let profileSaved = false;
  let profileSelectAllUsed = false;
  let activeViewportProof = null;
  const waitCondition = (condition) => {
    observer.assertHealthy();
    const sessions = observer.sessionKeys();
    const first = sessionAt(observer, 0), accepted = sessionAt(observer, 1), reopened = sessionAt(observer, 2);
    switch (condition) {
      case 'gateway-ready': return observer.activeWs !== null;
      case 'profile-saved': return observer.profileEvidence(config.connectionId)?.committed && observer.profileEvidence(config.connectionId)?.hostMatched;
      case 'profile-visible': return observer.profileEvidence(config.connectionId)?.visible && observer.profileEvidence(config.connectionId)?.usesCredential;
      case 'first-session-opened': return sessions.length >= 1 && first;
      case 'first-certificate': return first && observer.challengePending(first);
      case 'first-trust-rejected': return first && observer.hasFailedSession(first) && observer.challengeCount(first, false) > 0;
      case 'first-session-closed': return first && observer.session(first)?.closed === true;
      case 'second-session-opened': return sessions.length >= 2 && accepted !== first;
      case 'second-certificate': return accepted && observer.challengePending(accepted);
      case 'session-connected': return accepted && observer.session(accepted)?.connected && observer.challengeCount(accepted, true) > 0;
      case 'keyframe-acked': return accepted && observer.hasAckedKeyframe(accepted);
      case 'rdp-resize-admitted': return accepted && observer.resizeAdmission(accepted) !== null;
      case 'rdp-resize-frame-acked': return accepted && observer.resizeFrame(accepted)?.acked === true;
      case 'delta-acked': return accepted && postInputDeltaFrame(observer, accepted, evidence.beforeInputFrame?.frameSequence) !== null;
      case 'session-closed': return accepted && observer.session(accepted)?.closed;
      case 'reopened-session': return sessions.length >= 3 && reopened !== accepted;
      case 'reopened-connected': return reopened && observer.session(reopened)?.connected;
      case 'reopened-keyframe-acked': return reopened && observer.hasAckedKeyframe(reopened) && observer.challengeIssuedCount(reopened) === 0;
      default: return false;
    }
  };
  for (const a of actions) {
    if (a.type === 'click') {
      await click(cdp, a.x, a.y, a.clickCount ?? 1, a.button ?? 'left');
      if ((a.button ?? 'left') === 'right' && !profileSaved && !observer.profileEvidence(config.connectionId)?.committed) profileContextMenuOpen = true;
      else if ((a.button ?? 'left') === 'left' && profileContextMenuOpen && !profileSaved && !observer.profileEvidence(config.connectionId)?.committed) { profileEditActive = true; profileContextMenuOpen = false; }
    }
    else if (a.type === 'pointer') {
      const onCanvas = await evaluate(cdp, `(()=>{const c=document.querySelector('#canvas'),r=c?.getBoundingClientRect(),e=document.elementFromPoint(${Number(a.x)},${Number(a.y)});return !!c&&!!r&&r.width>0&&r.height>0&&${Number(a.x)}>=r.left&&${Number(a.x)}<=r.right&&${Number(a.y)}>=r.top&&${Number(a.y)}<=r.bottom&&e===c})()`);
      if (!onCanvas) throw new Error('RDP pointer action must hit the visible application canvas at its measured coordinate');
      if (a.action === 'move') await cdp.send('Input.dispatchMouseEvent', { type: 'mouseMoved', x: a.x, y: a.y });
      else if (a.action === 'down' || a.action === 'up') await cdp.send('Input.dispatchMouseEvent', { type: a.action === 'down' ? 'mousePressed' : 'mouseReleased', x: a.x, y: a.y, button: 'left', buttons: a.action === 'down' ? 1 : 0 });
      else await click(cdp, a.x, a.y);
    } else if (a.type === 'viewport') {
      const sessionKey = sessionAt(observer, 1), session = sessionKey && observer.session(sessionKey);
      const baselineFrame = sessionKey && observer.latestAckedVisibleFrame(sessionKey);
      if (!sessionKey || !session?.connected || !baselineFrame?.acked) throw new Error('Viewport changes require the exact connected RDP session and its latest acknowledged frame');
      const before = await evaluate(cdp, '({width:innerWidth,height:innerHeight,dpr:devicePixelRatio})');
      const baseline = { sessionKey, epoch: baselineFrame.epoch, sequence: baselineFrame.sequence, width: baselineFrame.width, height: baselineFrame.height };
      if (!observer.beginViewportResize(sessionKey, { width: a.width, height: a.height, dpr: a.dpr, baseline })) throw new Error('RDP observer rejected the exact session resize baseline');
      activeViewportProof = { viewport: { width: a.width, height: a.height, dpr: a.dpr }, before, baseline: { sessionId: baselineFrame.sessionId, sessionGeneration: baselineFrame.generation, frameEpoch: baselineFrame.epoch, frameSequence: baselineFrame.sequence, width: baselineFrame.width, height: baselineFrame.height, acked: baselineFrame.acked } };
      (evidence.rdpResize ??= []).push(activeViewportProof);
      if (!observer.armViewportResize(sessionKey)) throw new Error('RDP resize observer could not arm before Chromium viewport dispatch');
      await cdp.send('Emulation.setDeviceMetricsOverride', { width: a.width, height: a.height, deviceScaleFactor: a.dpr, mobile: false });
      activeViewportProof.after = await waitFor(() => evaluate(cdp, `(()=>({width:innerWidth,height:innerHeight,dpr:devicePixelRatio}))()`)
        .then((v) => v.width === a.width && v.height === a.height && Math.abs(v.dpr - a.dpr) < 0.01 ? v : false), 5000, 'requested Chromium viewport geometry');
    } else if (a.type === 'text') await cdp.send('Input.insertText', { text: a.value });
    else if (a.type === 'profile-name') { await cdp.send('Input.insertText', { text: evidence.marker }); }
    else if (a.type === 'gateway-password') {
      let password = takeGatewayPassword(secrets);
      try { await cdp.send('Input.insertText', { text: password }); }
      finally { password = ''; }
    } else if (a.type === 'key') {
      const focus = await evaluate(cdp, `(()=>{const e=document.activeElement,c=document.querySelector('#canvas'),s=e?getComputedStyle(e):null;return {documentFocused:document.hasFocus(),visibility:document.visibilityState,activeTag:e?.tagName?.toLowerCase()??null,activeType:e?.getAttribute?.('type')??null,activeIdPresent:!!e?.id,nextSiblingIsCanvas:e?.nextElementSibling===c,inputAutocapitalize:e?.getAttribute?.('autocapitalize')??null,inputPosition:s?.position??null,inputZIndex:s?.zIndex??null,inputOpacity:s?.opacity??null,inputVisibility:s?.visibility??null,canvasFocused:!!c&&document.activeElement===c}})()`);
      focus.slintImeInput = isSlintImeInput(focus);
      evidence.keyboardFocus ??= [];
      if (evidence.keyboardFocus.length < 32) evidence.keyboardFocus.push({ key: a.key, documentFocused: focus.documentFocused, visibility: focus.visibility, activeTag: focus.activeTag, activeType: focus.activeType, activeIdPresent: focus.activeIdPresent, nextSiblingIsCanvas: focus.nextSiblingIsCanvas, inputAutocapitalize: focus.inputAutocapitalize, inputPosition: focus.inputPosition, inputZIndex: focus.inputZIndex, inputOpacity: focus.inputOpacity, inputVisibility: focus.inputVisibility, slintImeInput: focus.slintImeInput, canvasFocused: focus.canvasFocused });
      if (!keyboardFocusAllowed({ key: a.key, ...focus, profileEditActive, profileSaved: profileSaved || observer.profileEvidence(config.connectionId)?.committed, profileSelectAllUsed })) {
        throw new Error(a.key === 'CTRL+A' && profileEditActive ? 'Profile editor select-all requires the visible focused non-password input within the application canvas' : 'RDP keyboard action requires the visible application canvas to have focus');
      }
      if (a.key === 'CTRL+A') {
        if (profileEditActive && !profileSaved && !observer.profileEvidence(config.connectionId)?.committed) profileSelectAllUsed = true;
        for (const event of trustedKeyEvents(a.key)) await cdp.send('Input.dispatchKeyEvent', event);
      } else if (a.key === 'CTRL+ESC') {
        for (const event of trustedKeyEvents(a.key)) await cdp.send('Input.dispatchKeyEvent', event);
      } else { const key = { ENTER: 'Enter', TAB: 'Tab', ESCAPE: 'Escape', BACKSPACE: 'Backspace' }[a.key]; const code = { Enter: 'Enter', Tab: 'Tab', Escape: 'Escape', Backspace: 'Backspace' }[key]; await cdp.send('Input.dispatchKeyEvent', { type: 'keyDown', key, code, windowsVirtualKeyCode: { ENTER: 13, TAB: 9, ESCAPE: 27, BACKSPACE: 8 }[a.key] }); await cdp.send('Input.dispatchKeyEvent', { type: 'keyUp', key, code }); }
    } else if (a.type === 'wait') await delay(a.ms);
    else if (a.type === 'wait-for') {
      await waitFor(() => waitCondition(a.condition), a.timeoutMs, a.condition);
      if (a.condition === 'rdp-resize-admitted') {
        const admitted = observer.resizeAdmission(sessionAt(observer, 1));
        if (!activeViewportProof || !admitted) throw new Error('RDP resize admission was not correlated to the active viewport action');
        activeViewportProof.admission = admitted;
      }
      if (a.condition === 'rdp-resize-frame-acked') {
        const frame = observer.resizeFrame(sessionAt(observer, 1));
        if (!activeViewportProof || !frame?.acked) throw new Error('No exact ACKed changed-dimension keyframe followed the viewport resize');
        activeViewportProof.frame = frame;
        activeViewportProof.resizeProof = observer.resizeProofs().at(-1) ?? null;
        if (!activeViewportProof.resizeProof) throw new Error('RDP resize frame ACK did not produce a session-bound resize proof');
        activeViewportProof = null;
      }
      if (a.condition === 'profile-saved') { profileSaved = true; profileEditActive = false; profileContextMenuOpen = false; }
    }
    else if (a.type === 'screenshot') {
      const hasPassword = await evaluate(cdp, `Array.from(document.querySelectorAll('input[type="password"]')).some((e)=>e.value.length>0)`);
      if (hasPassword) throw new Error(`Refusing ${a.name} screenshot while a password field contains text`);
      const result = await cdp.send('Page.captureScreenshot', { format: 'png', captureBeyondViewport: false });
      const bytes = Buffer.from(result.data, 'base64'), filename = `${a.name}.png`, hash = createHash('sha256').update(bytes).digest('hex');
      await writeFile(path.join(outDir, filename), bytes, { mode: 0o600, flag: 'wx' }); evidence.screenshots[filename] = hash;
      if (a.name === 'rdp-before-input') {
        baselineHash = hash;
        const sessionKey = sessionAt(observer, 1), frame = observer.latestAckedVisibleFrame(sessionKey);
        if (!observer.hasAckedKeyframe(sessionKey) || !frame) throw new Error('Pre-input screenshot requires an acknowledged keyframe and the latest acknowledged same-epoch, same-size frame for the accepted session');
        if (!observer.presentation(frame.sessionId, frame.generation, frame.epoch, frame.sequence, hash)) throw new Error('Pre-input screenshot could not be bound to its exact acknowledged RDP frame');
        evidence.beforeInputFrame = { sessionId: frame.sessionId, sessionGeneration: frame.generation, frameEpoch: frame.epoch, frameSequence: frame.sequence, keyframe: frame.keyframe, width: frame.width, height: frame.height, acked: frame.acked };
      }
      if (a.name === 'rdp-after-input') {
        if (!baselineHash || hash === baselineHash) throw new Error('Trusted pointer/key input did not produce a different desktop screenshot');
        const acceptedSession = sessionAt(observer, 1), baselineSequence = evidence.beforeInputFrame?.frameSequence;
        const input = observer.inputSummary(acceptedSession);
        const frame = postInputDeltaFrame(observer, acceptedSession, baselineSequence);
        if (!frame) throw new Error('No acknowledged post-input delta frame follows admitted pointer and keyboard input after the pre-input frame');
        observer.presentation(frame.sessionId, frame.generation, frame.epoch, frame.sequence, hash);
        evidence.checks.pointerKeyVisibleChange = { screenshotChanged: true, admittedInput: input, afterInputFrame: { frameEpoch: frame.epoch, frameSequence: frame.sequence, baseSequence: frame.base, acknowledged: frame.acked, screenshotSha256: hash } };
      }
      if (a.name === 'rdp-reopened') {
        const sessionKey = sessionAt(observer, 2), frame = observer.latestAckedVisibleFrame(sessionKey);
        if (!observer.hasAckedKeyframe(sessionKey) || !frame || observer.challengeIssuedCount(sessionKey) !== 0) throw new Error('Reopen screenshot requires an acknowledged keyframe, the latest acknowledged same-epoch, same-size frame, and remembered certificate trust');
        if (!observer.presentation(frame.sessionId, frame.generation, frame.epoch, frame.sequence, hash)) throw new Error('Reopened screenshot could not be bound to its exact acknowledged RDP frame');
      }
    }
  }
}

async function stopProcess(proc) {
  if (!proc.pid) return;
  try { process.kill(-proc.pid, 'SIGTERM'); } catch { try { proc.kill('SIGTERM'); } catch {} }
  await Promise.race([new Promise((resolve) => proc.once('exit', resolve)), delay(3000)]);
  if (proc.exitCode === null) { try { process.kill(-proc.pid, 'SIGKILL'); } catch {} }
}

async function main() {
  const config = parseArgs(process.argv.slice(2)); if (config.help) { console.log(help()); return; }
  const actions = actionsFrom(await readFile(config.actionsFile, 'utf8'));
  const secrets = await readGatewayPassword();
  const parent = path.dirname(config.outDir); await mkdir(parent, { recursive: true, mode: 0o700 });
  const realParent = await realpath(parent); config.outDir = path.join(realParent, path.basename(config.outDir));
  if (!path.relative(ROOT, config.outDir).startsWith('..')) throw new Error('evidence must be outside the source tree');
  await mkdir(config.outDir, { mode: 0o700 });
  const temp = process.env.P13_BROWSER_TMPDIR ?? os.tmpdir(); await mkdir(temp, { recursive: true, mode: 0o700 });
  const realTemp = await realpath(temp); if (!path.relative(ROOT, realTemp).startsWith('..')) throw new Error('browser profile must be outside source tree');
  const profile = await mkdtemp(path.join(realTemp, 'conman-rdp-browser-'));
  const browserArgs = ['--headless=new', '--no-sandbox', '--disable-dev-shm-usage', '--disable-background-networking', '--disable-extensions', '--window-size=1280,800', '--force-device-scale-factor=1', `--user-data-dir=${profile}`, '--remote-debugging-port=0', '--remote-allow-origins=*', 'about:blank'];
  if (config.tlsCert) browserArgs.splice(1, 0, `--ignore-certificate-errors-spki-list=${spkiPin(config.tlsCert, config.base.hostname)}`);
  const evidence = { result: 'RUNNING', marker: config.marker, connectionId: config.connectionId, credentialId: config.credentialId, baseOrigin: config.base.origin, browserVersion: null, checks: {}, screenshots: {}, wire: null, startedAt: new Date().toISOString() };
  const observer = createRdpObserver({ profiles: [{ connectionId: config.connectionId, credentialId: config.credentialId, expectedHost: '10.200.0.103' }] }); observer.setProfileMarker(config.connectionId, config.marker);
  let browser, ws, cdp;
  try {
    browser = spawn(config.browser, browserArgs, { detached: process.platform !== 'win32', stdio: 'ignore' });
    let port = null;
    const devtoolsDeadline = Date.now() + 15_000;
    while (Date.now() < devtoolsDeadline) {
      try {
        const line = (await readFile(path.join(profile, 'DevToolsActivePort'), 'utf8')).split(/\r?\n/, 1)[0];
        if (/^\d{1,5}$/.test(line) && Number(line) > 0 && Number(line) <= 65535) { port = Number(line); break; }
      } catch {}
      if (browser.exitCode !== null) throw new Error('Chromium exited before opening its isolated DevTools endpoint');
      await delay(100);
    }
    if (port === null) throw new Error('Timed out waiting for isolated Chromium DevTools');
    await waitFor(() => fetch(`http://127.0.0.1:${port}/json/version`).then((r) => r.ok).catch(() => false), 5000, 'isolated Chromium DevTools');
    const version = await (await fetch(`http://127.0.0.1:${port}/json/version`)).json(); evidence.browserVersion = version.Browser;
    const target = await (await fetch(`http://127.0.0.1:${port}/json/new?about:blank`, { method: 'PUT' })).json();
    ws = new WebSocket(target.webSocketDebuggerUrl); await new Promise((resolve, reject) => { ws.addEventListener('open', resolve, { once: true }); ws.addEventListener('error', reject, { once: true }); }); cdp = new Cdp(ws);
    const socketOrigin = new URL(config.base.href); socketOrigin.protocol = socketOrigin.protocol === 'https:' ? 'wss:' : 'ws:';
    cdp.on('Network.webSocketCreated', (p) => observer.socketCreated(p.requestId, p.url, socketOrigin.origin));
    cdp.on('Network.webSocketHandshakeResponseReceived', (p) => observer.socketHandshake(p.requestId, p.response.status));
    cdp.on('Network.webSocketClosed', (p) => observer.socketClosed(p.requestId));
    cdp.on('Network.webSocketFrameReceived', (p) => { if (p.requestId !== observer.transportRequestId) return; if (p.response.opcode === 1) observer.pushText('in', p.response.payloadData); else if (p.response.opcode === 2) observer.pushBinary('in', Buffer.from(p.response.payloadData, 'base64')); });
    cdp.on('Network.webSocketFrameSent', (p) => { if (p.requestId !== observer.transportRequestId) return; if (p.response.opcode === 1) observer.pushText('out', p.response.payloadData); else if (p.response.opcode === 2) observer.pushBinary('out', Buffer.from(p.response.payloadData, 'base64')); });
    cdp.on('Runtime.exceptionThrown', () => { evidence.checks.runtimeExceptions = (evidence.checks.runtimeExceptions ?? 0) + 1; });
    await cdp.send('Page.enable'); await cdp.send('Runtime.enable'); await cdp.send('Network.enable');
    await cdp.send('Network.setCacheDisabled', { cacheDisabled: true });
    await cdp.send('Emulation.setDeviceMetricsOverride', { width: 1280, height: 800, deviceScaleFactor: 1, mobile: false });
    await cdp.send('Page.navigate', { url: config.base.href });
    await waitFor(() => evaluate(cdp, `(()=>{const root=document.documentElement,p=document.querySelector('#gateway-password'),b=document.querySelector('#login-button');if(root.dataset.browserState!=='login-required'||!p||!b||p.disabled||b.disabled||p.hidden||b.hidden)return false;const visible=e=>{const s=getComputedStyle(e),r=e.getBoundingClientRect();return s.display!=='none'&&s.visibility!=='hidden'&&Number(s.opacity)>0&&r.width>0&&r.height>0};return visible(p)&&visible(b)})()`), 20_000, 'visible gateway login form');
    evidence.checks.loginFormVisible = true;
    const viewport = await evaluate(cdp, '({innerWidth,innerHeight,devicePixelRatio,hasFocus:document.hasFocus(),visibility:document.visibilityState})');
    if (viewport.innerWidth !== 1280 || viewport.innerHeight !== 800 || viewport.devicePixelRatio !== 1) throw new Error('Chromium CSS viewport must be exactly 1280x800 at DPR 1');
    evidence.viewport = viewport;
    evidence.checks.firstCertificateRejected = false; evidence.checks.secondCertificateAccepted = false;
    await runActions(cdp, actions, observer, secrets, config.outDir, evidence);
    observer.assertHealthy();
    const all = observer.evidence;
    const accepted = all.sessions[1], reopened = all.sessions[2];
    evidence.checks.inputWasAdmitted = accepted ? observer.inputSummary(sessionEvidenceKey(accepted)) : null;
    if (!all.currentAuthenticatedSocketObserved || all.counts.challengeRejected < 1 || all.counts.challengeAccepted < 1) throw new Error('Authenticated socket and both explicit RDP certificate decisions were not observed');
    if (!!observer.profileEvidence(config.connectionId)?.committed || !observer.profileEvidence(config.connectionId)?.visible || !observer.profileEvidence(config.connectionId)?.usesCredential || !observer.profileEvidence(config.connectionId)?.hostMatched) throw new Error('The existing target profile Keep mutation, exact preseeded password credential reference, and later snapshot were not correlated');
    if (!accepted || !reopened || sessionEvidenceKey(accepted) === sessionEvidenceKey(reopened)) throw new Error('Close/reopen did not create a fresh RDP session identity and generation');
    if (accepted.connectionId !== config.connectionId || reopened.connectionId !== config.connectionId || !accepted.connected || !reopened.connected) throw new Error('NLA connection was not correlated to the exact preseeded profile on both session identities');
    if (!observer.hasAckedKeyframe(sessionEvidenceKey(accepted)) || !observer.hasAckedDelta(sessionEvidenceKey(accepted)) || !observer.hasAckedKeyframe(sessionEvidenceKey(reopened))) throw new Error('Keyframe/delta/reopen presentation ACK proof incomplete');
    if (actions.some((action) => action.type === 'viewport') && (!Array.isArray(evidence.rdpResize) || evidence.rdpResize.length !== actions.filter((action) => action.type === 'viewport').length || evidence.rdpResize.some((proof) => !proof.admission || !proof.frame?.acked || !proof.resizeProof))) throw new Error('Not every viewport action has exact resize admission and changed-dimension keyframe ACK evidence');
    evidence.checks.firstCertificateRejected = true; evidence.checks.secondCertificateAccepted = true; evidence.checks.keyframeAndDeltaAcked = true; evidence.checks.reopenFreshKeyframeAcked = true;
    evidence.checks.preseededCredential = { profileCredentialReferenceMatched: true, credentialId: config.credentialId, usernameFromMetadata: observer.profileEvidence(config.connectionId)?.username, connectedSessionId: accepted.sessionId, connectedSessionGeneration: accepted.generation, windowsDesktopScreenshots: ['rdp-before-input.png', 'rdp-after-input.png', 'rdp-reopened.png'], secretPresenceProvenBySnapshot: false, windowsVisualReviewRequired: true };
    evidence.wire = all; evidence.result = 'PASS'; evidence.finishedAt = new Date().toISOString();
  } catch (error) {
    evidence.result = 'FAIL'; evidence.failure = String(error?.message ?? error).slice(0, 240); evidence.wire = observer.evidence;
    if (cdp) { try { const passwordField = await evaluate(cdp, `Array.from(document.querySelectorAll('input[type="password"]')).some((e)=>e.value.length>0)`); if (!passwordField) { const shot = await cdp.send('Page.captureScreenshot', { format: 'png', captureBeyondViewport: false }); const bytes = Buffer.from(shot.data, 'base64'); await writeFile(path.join(config.outDir, 'failure.png'), bytes, { mode: 0o600, flag: 'wx' }); evidence.screenshots['failure.png'] = createHash('sha256').update(bytes).digest('hex'); } } catch {} }
    process.exitCode = 1;
  } finally {
    secrets.gateway = '';
    if (cdp) { try { cdp.close(); ws.close(); } catch {} }
    if (browser) await stopProcess(browser);
    await rm(profile, { recursive: true, force: true });
    evidence.finishedAt ??= new Date().toISOString();
    await writeFile(path.join(config.outDir, 'qualification.json'), `${JSON.stringify(evidence, null, 2)}\n`, { mode: 0o600, flag: 'wx' });
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((error) => { console.error(String(error?.message ?? error)); process.exitCode = 1; });
}
