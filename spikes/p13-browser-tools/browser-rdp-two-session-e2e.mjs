// Browser qualification for two overlapping saved RDP sessions. The private
// coordinate file describes measured UI targets; all interaction remains a
// trusted CDP click/key event. WIRE2 observers retain only bounded metadata.
import { createHash } from 'node:crypto';
import { spawn } from 'node:child_process';
import { mkdtemp, mkdir, readFile, realpath, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Cdp, click, evaluate, readGatewayPassword, spkiPin, trustedAsciiKeyEvents, trustedKeyEvents, waitFor } from './browser-rdp-e2e.mjs';
import { createRdpObserver } from './browser-rdp-observer.mjs';
import { createClipboardObserver } from './browser-clipboard-observer.mjs';
import { stopProcess } from './browser-stream-fairness-e2e.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
export const RDP_CLIPBOARD_FIXTURE_MARKERS = Object.freeze({
  a: { paste: 'TWO_RDP_A_PASTE_01', remote: 'TWO_RDP_A_REMOTE_01' },
  b: { paste: 'TWO_RDP_B_PASTE_01', remote: 'TWO_RDP_B_REMOTE_01' },
});
const COORDINATES = ['profileA', 'profileB', 'certificateA', 'certificateB', 'tabA', 'tabB', 'canvasA', 'canvasB', 'pasteMenu', 'pasteText', 'copyMenu', 'copyOffered', 'closeA', 'closeB'];
const VIEWPORTS = ['a', 'b'];

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const exactKeys = (value, keys) => value && typeof value === 'object' && !Array.isArray(value) && Object.keys(value).sort().join(',') === [...keys].sort().join(',');

export function parseArgs(argv) {
  const allowed = new Set(['--base-url', '--tls-cert', '--out-dir', '--coordinates-file', '--connection-id-a', '--credential-id-a', '--expected-host-a', '--connection-id-b', '--credential-id-b', '--expected-host-b', '--browser']);
  const values = new Map();
  for (let i = 0; i < argv.length; i++) {
    const key = argv[i];
    if (key === '--help' || key === '-h') return { help: true };
    if (!allowed.has(key) || values.has(key) || i + 1 >= argv.length) throw new Error(`Invalid or duplicate argument: ${key}`);
    values.set(key, argv[++i]);
  }
  for (const key of ['--base-url', '--out-dir', '--coordinates-file', '--connection-id-a', '--credential-id-a', '--expected-host-a', '--connection-id-b', '--credential-id-b', '--expected-host-b']) if (!values.has(key)) throw new Error(`Missing ${key}`);
  let base;
  try { base = new URL(values.get('--base-url')); } catch { throw new Error('--base-url must be a loopback HTTPS origin'); }
  if (base.protocol !== 'https:' || !['localhost', '127.0.0.1', '::1'].includes(base.hostname) || base.username || base.password || base.search || base.hash) throw new Error('--base-url must be a loopback HTTPS origin');
  const profile = (suffix) => {
    const connectionId = values.get(`--connection-id-${suffix}`), credentialId = values.get(`--credential-id-${suffix}`), expectedHost = values.get(`--expected-host-${suffix}`).trim();
    for (const [name, id] of [['connection', connectionId], ['credential', credentialId]]) if (!/^[1-9]\d{0,18}$/.test(id) || BigInt(id) > 9223372036854775807n) throw new Error(`profile ${suffix} ${name} ID must be a positive signed-64-bit decimal`);
    if (!expectedHost || expectedHost.length > 253 || /[\s/\\]/.test(expectedHost)) throw new Error(`profile ${suffix} expected host is invalid`);
    return { connectionId, credentialId, expectedHost };
  };
  const profiles = [profile('a'), profile('b')];
  if (profiles[0].connectionId === profiles[1].connectionId || profiles[0].credentialId === profiles[1].credentialId || profiles[0].expectedHost.toLowerCase() === profiles[1].expectedHost.toLowerCase()) throw new Error('two RDP profiles require distinct connection IDs, credential IDs, and expected hosts');
  if (values.has('--tls-cert') && !path.isAbsolute(values.get('--tls-cert'))) throw new Error('--tls-cert must be an absolute path');
  return { base, tlsCert: values.has('--tls-cert') ? path.resolve(values.get('--tls-cert')) : null, outDir: path.resolve(values.get('--out-dir')), coordinatesFile: path.resolve(values.get('--coordinates-file')), profiles, browser: values.get('--browser') ?? process.env.P13_CHROMIUM ?? 'chromium-browser' };
}

export function coordinatesFrom(text) {
  let value;
  try { value = JSON.parse(text); } catch { throw new Error('coordinates file must be valid JSON'); }
  if (!exactKeys(value, ['profileA', 'profileB', 'certificateA', 'certificateB', 'tabA', 'tabB', 'canvasA', 'canvasB', 'pasteMenu', 'pasteText', 'copyMenu', 'copyOffered', 'closeA', 'closeB', 'viewports'])) throw new Error('coordinates file has an invalid shape');
  for (const key of COORDINATES) {
    const point = value[key];
    if (!exactKeys(point, ['x', 'y']) || !Number.isFinite(point.x) || !Number.isFinite(point.y) || point.x < 0 || point.x > 10000 || point.y < 0 || point.y > 10000) throw new Error(`coordinates file has an invalid ${key} point`);
  }
  if (!exactKeys(value.viewports, VIEWPORTS)) throw new Error('coordinates file requires separate resize geometry for both RDP profiles');
  for (const key of VIEWPORTS) {
    const viewport = value.viewports[key];
    if (!exactKeys(viewport, ['width', 'height', 'dpr']) || !Number.isInteger(viewport.width) || viewport.width < 320 || viewport.width > 1920 || !Number.isInteger(viewport.height) || viewport.height < 240 || viewport.height > 1080 || !Number.isFinite(viewport.dpr) || viewport.dpr < 0.5 || viewport.dpr > 2 || viewport.width * viewport.height * viewport.dpr * viewport.dpr > 1920 * 1080 * 4) throw new Error(`coordinates file has invalid ${key} resize geometry`);
  }
  return value;
}

function help() {
  return `Usage: node browser-rdp-two-session-e2e.mjs --base-url https://localhost:PORT/ --tls-cert CERT --out-dir NEW_DIR --coordinates-file PRIVATE.json --connection-id-a ID --credential-id-a ID --expected-host-a HOST --connection-id-b ID --credential-id-b ID --expected-host-b HOST [--browser PATH]\n\nReads only the gateway password from stdin. The fixture must preseed two distinct RDP profiles and credentials and advertise RDP resize and text clipboard. The coordinate file contains measured trusted UI targets and per-session resize geometry. Evidence requires later visual review.`;
}

export async function pointClick(cdp, point, count = 1) {
  if (count === 2) {
    await click(cdp, point.x, point.y, 1);
    await sleep(120);
    await click(cdp, point.x, point.y, 1);
    return;
  }
  await click(cdp, point.x, point.y, count);
}
export async function openSavedProfile(cdp, point) {
  await sleep(200);
  await cdp.send('Input.dispatchMouseEvent', {
    type: 'mousePressed', x: point.x, y: point.y, button: 'right', clickCount: 1,
  });
  await cdp.send('Input.dispatchMouseEvent', {
    type: 'mouseReleased', x: point.x, y: point.y, button: 'right', clickCount: 1,
  });
  await sleep(200);
  await click(cdp, point.x + 60, point.y + 21, 1, 'left');
}
async function clickVisibleLoginControl(cdp, selector, expectedTag, expectedType = null) {
  const control = await waitFor(async () => {
    const sample = await evaluate(cdp, `(()=>{const selector=${JSON.stringify(selector)},e=document.querySelector(selector);if(!e)return null;const r=e.getBoundingClientRect(),s=getComputedStyle(e),x=r.left+r.width/2,y=r.top+r.height/2,h=document.elementFromPoint(x,y);return {tag:e.tagName.toLowerCase(),type:e.getAttribute('type'),disabled:e.disabled===true,ariaDisabled:e.getAttribute('aria-disabled'),visible:document.visibilityState==='visible'&&s.display!=='none'&&s.visibility==='visible'&&Number(s.opacity)>0,hitTestOwnsControl:h===e||e.contains(h),rect:{left:r.left,top:r.top,right:r.right,bottom:r.bottom,width:r.width,height:r.height},viewport:{width:innerWidth,height:innerHeight}}})()`);
    const rect = sample?.rect, viewport = sample?.viewport;
    return sample && sample.tag === expectedTag && (expectedType === null || sample.type === expectedType)
      && !sample.disabled && sample.ariaDisabled !== 'true' && sample.visible && sample.hitTestOwnsControl
      && rect && viewport && [rect.left, rect.top, rect.right, rect.bottom, rect.width, rect.height, viewport.width, viewport.height].every(Number.isFinite)
      && rect.width > 0 && rect.height > 0 && rect.left >= 0 && rect.top >= 0 && rect.right <= viewport.width && rect.bottom <= viewport.height
      ? sample : false;
  }, 30_000, `visible enabled ${selector}`);
  const rect = control.rect;
  await pointClick(cdp, { x: rect.left + rect.width / 2, y: rect.top + rect.height / 2 });
}
export async function screenshot(cdp, outDir, name) {
  const result = await cdp.send('Page.captureScreenshot', { format: 'png', captureBeyondViewport: false });
  const bytes = Buffer.from(result.data, 'base64');
  await writeFile(path.join(outDir, `${name}.png`), bytes, { mode: 0o600, flag: 'wx' });
  return createHash('sha256').update(bytes).digest('hex');
}
export async function dispatchChord(cdp, key) {
  const events = trustedKeyEvents(key);
  if (!events) throw new Error('unsupported fixed RDP input chord');
  for (const event of events) await cdp.send('Input.dispatchKeyEvent', event);
}
export async function dispatchEnter(cdp) {
  await cdp.send('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13 });
  await cdp.send('Input.dispatchKeyEvent', { type: 'keyUp', key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13 });
}
export async function chordAndDrain(cdp, clipboard, sessionKey, chord) {
  const before = clipboard.sessionEvidence(sessionKey)?.counts.sessionInputAccepted ?? 0;
  await dispatchChord(cdp, chord);
  await waitForDrainedInput(cdp, clipboard, sessionKey, before);
}

export async function dispatchAscii(cdp, value, clipboardObserver, sessionKey) {
  for (const char of value) {
    for (const event of trustedAsciiKeyEvents(char)) await cdp.send('Input.dispatchKeyEvent', event);
    await waitFor(() => clipboardObserver.sessionEvidence(sessionKey)?.sessionInput.outstanding === 0, 5000, 'exact RDP input drain');
    await sleep(150);
  }
}
export async function dispatchAsciiTrusted(cdp, value) {
  for (const char of value) {
    for (const event of trustedAsciiKeyEvents(char)) await cdp.send('Input.dispatchKeyEvent', event);
    await sleep(150);
  }
}
export async function captureScreenshotHash(cdp) {
  const result = await cdp.send('Page.captureScreenshot', { format: 'png', captureBeyondViewport: false });
  return createHash('sha256').update(Buffer.from(result.data, 'base64')).digest('hex');
}
export async function focusCanvas(cdp, point) {
  const focused = await evaluate(cdp, `(()=>{const c=document.querySelector('#canvas'),r=c?.getBoundingClientRect(),e=document.elementFromPoint(${point.x},${point.y});if(!c||!r||${point.x}<r.left||${point.x}>r.right||${point.y}<r.top||${point.y}>r.bottom)return false;c.focus?.();return e===c||c.contains(e)})()`);
  if (!focused) throw new Error('trusted RDP input target was not the visible application canvas');
  await pointClick(cdp, point);
}
export async function waitForDrainedInput(cdp, clipboardObserver, sessionKey, beforeAccepted) {
  await waitFor(() => clipboardObserver.sessionEvidence(sessionKey)?.sessionInput.outstanding === 0
    && clipboardObserver.sessionEvidence(sessionKey)?.counts.sessionInputAccepted > beforeAccepted, 10000, 'exact accepted RDP input');
}

async function grantClipboardPermissions(cdp) {
  const origin = await evaluate(cdp, 'location.origin');
  let parsed;
  try { parsed = new URL(origin); } catch { throw new Error('clipboard permission origin was invalid'); }
  if (parsed.origin !== origin || parsed.protocol !== 'https:' || parsed.username || parsed.password) {
    throw new Error('clipboard permissions require the exact secure page origin');
  }
  await cdp.send('Browser.grantPermissions', {
    origin,
    permissions: ['clipboardReadWrite', 'clipboardSanitizedWrite'],
  });
}

async function seedBrowserClipboard(cdp, marker, failureLabel) {
  await grantClipboardPermissions(cdp);
  await evaluate(cdp, `(async()=>{await navigator.clipboard.writeText(${JSON.stringify(marker)});return true})()`);
  await grantClipboardPermissions(cdp);
  const matched = await evaluate(cdp, `(async()=>await navigator.clipboard.readText()===${JSON.stringify(marker)})()`);
  if (matched !== true) throw new Error(failureLabel);
}

async function qualifyPostCloseClipboardA({ cdp, coords, observer, clipboard, outDir, evidence, key }) {
  const fixture = RDP_CLIPBOARD_FIXTURE_MARKERS.a;
  const beforePaste = clipboard.sessionEvidence(key)?.paste;
  const beforePasteAckCount = clipboard.sessionEvidence(key)?.counts.pasteAck ?? 0;
  await seedBrowserClipboard(cdp, fixture.paste, 'profile A post-close origin-scoped clipboard seed failed');
  await grantClipboardPermissions(cdp);
  await pointClick(cdp, coords.pasteMenu);
  const pasteArm = clipboard.armPaste(key);
  await pointClick(cdp, coords.pasteText);
  await waitFor(() => clipboard.hasPasteAccepted(key), 45_000, 'profile A fresh post-close clipboard paste acceptance');
  const freshPaste = clipboard.sessionEvidence(key)?.paste;
  if (!freshPaste || freshPaste.transferId === beforePaste?.transferId || freshPaste.matchesFixtureMarker !== true
      || clipboard.sessionEvidence(key)?.counts.pasteAck <= beforePasteAckCount) {
    throw new Error('profile A post-close clipboard paste did not produce a fresh accepted transfer');
  }
  await pointClick(cdp, coords.tabA);
  await focusCanvas(cdp, coords.canvasA);
  const pasteBaseline = observer.latestAckedVisibleFrame(key);
  if (!pasteBaseline?.acked) throw new Error('profile A post-close paste has no ACKed frame baseline');
  const inputBefore = clipboard.sessionEvidence(key)?.counts.sessionInputAccepted ?? 0;
  await dispatchChord(cdp, 'CTRL+V');
  await waitForDrainedInput(cdp, clipboard, key, inputBefore);
  const pasteFrame = await waitFor(() => {
    const frame = observer.latestAckedFrameAfterInputs(key, pasteBaseline.sequence);
    return frame?.acked && BigInt(frame.sequence) > BigInt(pasteBaseline.sequence) ? frame : false;
  }, 45_000, 'profile A post-close paste frame ACK');
  const pasteHash = await screenshot(cdp, outDir, 'session-a-post-close-clipboard-paste');
  if (!observer.presentation(pasteFrame.sessionId, pasteFrame.generation, pasteFrame.epoch, pasteFrame.sequence, pasteHash)) {
    throw new Error('profile A post-close paste screenshot did not bind to its exact ACKed frame');
  }

  await chordAndDrain(cdp, clipboard, key, 'CTRL+A');
  await dispatchAscii(cdp, fixture.remote, clipboard, key);
  await chordAndDrain(cdp, clipboard, key, 'CTRL+A');
  const beforeRemote = clipboard.sessionEvidence(key)?.remote;
  const remoteArm = clipboard.armRemoteCopy(key);
  await chordAndDrain(cdp, clipboard, key, 'CTRL+C');
  await waitFor(() => clipboard.hasRemoteTransferAcked(key), 45_000, 'profile A fresh post-close remote clipboard ACK');
  const freshRemote = clipboard.sessionEvidence(key)?.remote;
  if (!freshRemote || freshRemote.transferId === beforeRemote?.transferId || freshRemote.matchesFixtureMarker !== true) {
    throw new Error('profile A post-close remote clipboard did not produce a fresh ACKed offer');
  }
  await grantClipboardPermissions(cdp);
  await pointClick(cdp, coords.copyMenu);
  await pointClick(cdp, coords.copyOffered);
  await grantClipboardPermissions(cdp);
  const readback = await waitFor(() => evaluate(cdp, `(async()=>await navigator.clipboard.readText()===${JSON.stringify(fixture.remote)})()`), 15_000, 'profile A post-close exact browser clipboard readback');
  if (readback !== true) throw new Error('profile A post-close browser clipboard readback did not match its fixture marker');
  const copyHash = await screenshot(cdp, outDir, 'session-a-post-close-clipboard-copy');
  evidence.sessions.a.afterBClosed.clipboard = {
    paste: { armedAfterOrdinal: pasteArm.afterPasteOrdinal, transferAcked: true, screenshotSha256: pasteHash },
    remoteCopy: { armedAfterOrdinal: remoteArm.afterOfferOrdinal, offerAcked: true, readbackMatched: true, screenshotSha256: copyHash },
  };
}

export async function qualifySession({ label, key, cdp, coords, rdp, clipboard, outDir, evidence }) {
  const session = () => rdp.session(key);
  await pointClick(cdp, coords[`tab${label.toUpperCase()}`]);
  await waitFor(() => session()?.connected && rdp.challengeCount(key, true) >= 0, 90_000, `${label} RDP connected`);
  await waitFor(() => rdp.hasAckedKeyframe(key) && rdp.latestAckedVisibleFrame(key), 90_000, `${label} acknowledged keyframe`);
  const beforeHash = await screenshot(cdp, outDir, `session-${label}-before-input`);
  const baseline = rdp.latestAckedVisibleFrame(key);
  if (!baseline?.acked || !rdp.presentation(baseline.sessionId, baseline.generation, baseline.epoch, baseline.sequence, beforeHash)) throw new Error(`${label} baseline screenshot was not bound to its exact ACKed frame`);
  evidence.sessions[label].beforeFrame = { epoch: baseline.epoch, sequence: baseline.sequence, width: baseline.width, height: baseline.height, acked: baseline.acked, screenshotSha256: beforeHash };

  await focusCanvas(cdp, coords[`canvas${label.toUpperCase()}`]);
  await chordAndDrain(cdp, clipboard, key, 'WIN+R');
  await dispatchAscii(cdp, 'notepad', clipboard, key);
  await dispatchEnter(cdp);
  await waitFor(() => clipboard.sessionEvidence(key)?.sessionInput.outstanding === 0, 10000, 'Notepad launch input drain');
  await sleep(1500);
  await chordAndDrain(cdp, clipboard, key, 'WIN+UP');
  await sleep(500);
  await waitFor(() => {
    const frame = rdp.latestAckedFrameAfterInputs(key, baseline.sequence);
    return frame && !frame.keyframe && BigInt(frame.sequence) > BigInt(baseline.sequence) ? frame : false;
  }, 45_000, `${label} post-input acknowledged delta`);
  const afterHash = await screenshot(cdp, outDir, `session-${label}-after-input`);
  const after = rdp.latestAckedFrameAfterInputs(key, baseline.sequence);
  if (!after || afterHash === beforeHash || !rdp.presentation(after.sessionId, after.generation, after.epoch, after.sequence, afterHash)) throw new Error(`${label} trusted input did not produce a changed screenshot bound to its newer ACKed delta`);
  evidence.sessions[label].inputFrame = { epoch: after.epoch, sequence: after.sequence, base: after.base, acked: after.acked, screenshotSha256: afterHash };

  if (!rdp.supportsCapability('rdp_resize')) throw new Error(`${label} RDP resize capability was not advertised for qualification`);
  await waitFor(() => session()?.resizeReady === true, 20_000, `${label} RDP surface resize readiness`);
  const geometry = coords.viewports[label];
  const resizeBaseline = rdp.latestAckedVisibleFrame(key);
  if (!resizeBaseline?.acked || !rdp.beginViewportResize(key, { ...geometry, baseline: { sessionKey: key, epoch: resizeBaseline.epoch, sequence: resizeBaseline.sequence, width: resizeBaseline.width, height: resizeBaseline.height } }) || !rdp.armViewportResize(key)) throw new Error(`${label} resize observer could not arm from the exact ACKed baseline`);
  await cdp.send('Emulation.setDeviceMetricsOverride', { width: geometry.width, height: geometry.height, deviceScaleFactor: geometry.dpr, mobile: false });
  await waitFor(() => rdp.resizeAdmission(key), 45_000, `${label} exact resize admission`);
  const resizeFrame = await waitFor(() => { const frame = rdp.resizeFrame(key); return frame?.acked ? frame : false; }, 90_000, `${label} changed-dimension keyframe ACK`);
  if (resizeFrame.sessionKey !== key || resizeFrame.width === resizeBaseline.width && resizeFrame.height === resizeBaseline.height) throw new Error(`${label} resize lacked exact changed-dimension keyframe evidence`);
  evidence.sessions[label].resize = { admission: rdp.resizeAdmission(key), frame: { epoch: resizeFrame.epoch, sequence: resizeFrame.sequence, width: resizeFrame.width, height: resizeFrame.height, acked: true } };

  if (!rdp.supportsCapability('text_clipboard')) throw new Error('TextClipboard capability was not advertised for qualification');
  const fixture = RDP_CLIPBOARD_FIXTURE_MARKERS[label];
  await seedBrowserClipboard(cdp, fixture.paste, `${label} origin-scoped clipboard seed failed`);
  await grantClipboardPermissions(cdp);
  await pointClick(cdp, coords.pasteMenu);
  clipboard.armPaste(key);
  await pointClick(cdp, coords.pasteText);
  await waitFor(() => clipboard.hasPasteAccepted(key), 45_000, `${label} clipboard paste acceptance`);
  await pointClick(cdp, coords[`tab${label.toUpperCase()}`]);
  await focusCanvas(cdp, coords[`canvas${label.toUpperCase()}`]);
  await chordAndDrain(cdp, clipboard, key, 'CTRL+V');
  await sleep(500);
  const pastedHash = await screenshot(cdp, outDir, `session-${label}-paste`);
  evidence.sessions[label].clipboardPaste = { accepted: true, screenshotSha256: pastedHash };

  await chordAndDrain(cdp, clipboard, key, 'CTRL+A');
  await dispatchAscii(cdp, fixture.remote, clipboard, key);
  await chordAndDrain(cdp, clipboard, key, 'CTRL+A');
  clipboard.armRemoteCopy(key);
  await chordAndDrain(cdp, clipboard, key, 'CTRL+C');
  await waitFor(() => clipboard.hasRemoteTransferAcked(key), 45_000, `${label} remote clipboard transfer ACK`);
  await grantClipboardPermissions(cdp);
  await pointClick(cdp, coords.copyMenu);
  await pointClick(cdp, coords.copyOffered);
  await grantClipboardPermissions(cdp);
  const readback = await waitFor(() => evaluate(cdp, `(async()=>await navigator.clipboard.readText()===${JSON.stringify(fixture.remote)})()`), 15_000, `${label} browser clipboard readback`);
  if (readback !== true) throw new Error(`${label} browser clipboard readback did not match its fixture marker`);
  evidence.sessions[label].clipboardCopy = { transferAcked: true, readbackMatched: true };
}

export async function prepareTwoRdpSessions({ cdp, observer, clipboardObserver, coords, config, evidence, secrets, transportHealth = () => {} }) {
  const profileA = config.profiles[0], profileB = config.profiles[1];
  await clickVisibleLoginControl(cdp, '#gateway-password', 'input', 'password');
  let password = secrets.gateway;
  if (!password) throw new Error('gateway password is unavailable');
  try { await cdp.send('Input.insertText', { text: password }); } finally { password = ''; secrets.gateway = ''; }
  await clickVisibleLoginControl(cdp, '#login-button', 'button');
  await waitFor(() => {
    transportHealth();
    observer.assertHealthy(); clipboardObserver.assertHealthy();
    const controlState = clipboardObserver.evidence.controlState;
    if (controlState !== null && controlState !== 'controlled_by_this_browser') throw new Error('gateway socket did not obtain browser control');
    return observer.activeWs !== null && controlState === 'controlled_by_this_browser';
  }, 30_000, 'authenticated controlled gateway socket');
  if (!observer.supportsCapability('rdp') || !observer.supportsCapability('rdp_resize') || !observer.supportsCapability('text_clipboard')) throw new Error('fixture did not advertise the required RDP, RDP resize, and TextClipboard capabilities');

  let stableCanvasSamples = 0;
  await waitFor(async () => {
    const ready = await evaluate(cdp, `(()=>{const p=${JSON.stringify(coords.canvasA)},root=document.documentElement,c=document.querySelector('#canvas'),r=c?.getBoundingClientRect(),s=c?getComputedStyle(c):null,h=document.elementFromPoint(p.x,p.y);return root.dataset.browserState==='workspace-ready'&&!!r&&r.width>0&&r.height>0&&!c.inert&&c.getAttribute('aria-hidden')!=='true'&&s.display!=='none'&&s.visibility==='visible'&&Number(s.opacity)>0&&p.x>=r.left&&p.x<=r.right&&p.y>=r.top&&p.y<=r.bottom&&(h===c||c.contains(h))})()`) === true;
    stableCanvasSamples = ready ? stableCanvasSamples + 1 : 0;
    return stableCanvasSamples >= 2;
  }, 45_000, 'authenticated interactive workspace canvas');

  await openSavedProfile(cdp, coords.profileA);
  const keyA = await waitFor(() => observer.sessionKeyForConnection(profileA.connectionId), 45_000, 'profile A session-opened identity');
  if (!UUID_RE.test(keyA.split('/')[0]) || observer.session(keyA)?.connectionId !== profileA.connectionId) throw new Error('profile A did not open with its exact configured profile identity');
  await waitFor(() => observer.challengePending(keyA) || observer.session(keyA)?.connected, 60_000, 'profile A certificate decision or connection');
  if (observer.challengePending(keyA)) { await pointClick(cdp, coords.certificateA); await waitFor(() => observer.challengeCount(keyA, true) > 0, 30_000, 'profile A exact certificate acceptance reply'); }
  await waitFor(() => observer.session(keyA)?.connected && clipboardObserver.sessionKeyForConnection(profileA.connectionId) === keyA, 90_000, 'profile A NLA connection');

  await openSavedProfile(cdp, coords.profileB);
  const keyB = await waitFor(() => observer.sessionKeyForConnection(profileB.connectionId), 45_000, 'profile B session-opened identity');
  if (!UUID_RE.test(keyB.split('/')[0]) || keyB === keyA || observer.session(keyB)?.connectionId !== profileB.connectionId) throw new Error('profile B did not open with a distinct exact session identity');
  await waitFor(() => observer.challengePending(keyB) || observer.session(keyB)?.connected, 60_000, 'profile B certificate decision or connection');
  if (observer.challengePending(keyB)) { await pointClick(cdp, coords.certificateB); await waitFor(() => observer.challengeCount(keyB, true) > 0, 30_000, 'profile B exact certificate acceptance reply'); }
  await waitFor(() => observer.session(keyB)?.connected && clipboardObserver.sessionKeyForConnection(profileB.connectionId) === keyB, 90_000, 'profile B NLA connection');
  if (!observer.session(keyA)?.connected || observer.session(keyA)?.closed || observer.session(keyB)?.closed) throw new Error('both exact saved-profile RDP sessions did not remain connected concurrently');
  evidence.sessions.a = { sessionId: keyA.split('/')[0], generation: keyA.split('/')[1], connectionId: profileA.connectionId, expectedHost: profileA.expectedHost };
  evidence.sessions.b = { sessionId: keyB.split('/')[0], generation: keyB.split('/')[1], connectionId: profileB.connectionId, expectedHost: profileB.expectedHost };

  return { keyA, keyB };
}

export async function runTwoSessionQualification({ cdp, observer, clipboardObserver, coords, config, outDir, evidence, secrets }) {
  const { keyA, keyB } = await prepareTwoRdpSessions({ cdp, observer, clipboardObserver, coords, config, evidence, secrets });
  const profileA = config.profiles[0], profileB = config.profiles[1];
  await qualifySession({ label: 'a', key: keyA, cdp, coords, rdp: observer, clipboard: clipboardObserver, outDir, evidence });
  await qualifySession({ label: 'b', key: keyB, cdp, coords, rdp: observer, clipboard: clipboardObserver, outDir, evidence });
  await pointClick(cdp, coords.closeB);
  await waitFor(() => observer.session(keyB)?.closed === true, 30_000, 'profile B exact SessionClosed reply');
  if (observer.session(keyA)?.closed !== false || !observer.session(keyA)?.connected) throw new Error('profile A closed or lost connection when profile B closed');
  await pointClick(cdp, coords.tabA);
  await focusCanvas(cdp, coords.canvasA);
  const aBefore = observer.latestAckedVisibleFrame(keyA);
  if (!aBefore?.acked) throw new Error('profile A latest frame was unavailable after profile B closed');
  const inputBefore = clipboardObserver.sessionEvidence(keyA)?.counts.sessionInputAccepted ?? 0;
  await dispatchChord(cdp, 'CTRL+ESC');
  await waitForDrainedInput(cdp, clipboardObserver, keyA, inputBefore);
  const survivedFrame = await waitFor(() => { const frame = observer.latestAckedFrameAfterInputs(keyA, aBefore.sequence); return frame && frame.acked ? frame : false; }, 45_000, 'profile A post-close input and ACKed frame');
  const survivedHash = await screenshot(cdp, outDir, 'session-a-after-b-close');
  if (survivedHash === evidence.sessions.a.inputFrame.screenshotSha256) throw new Error('profile A input after profile B close did not change its visible desktop');
  if (!observer.presentation(survivedFrame.sessionId, survivedFrame.generation, survivedFrame.epoch, survivedFrame.sequence, survivedHash)) throw new Error('profile A post-close screenshot did not bind to its exact newer acknowledged frame');
  evidence.sessions.a.afterBClosed = { inputAccepted: true, frameEpoch: survivedFrame.epoch, frameSequence: survivedFrame.sequence, screenshotSha256: survivedHash };
  await qualifyPostCloseClipboardA({ cdp, coords, observer, clipboard: clipboardObserver, outDir, evidence, key: keyA });
  await pointClick(cdp, coords.closeA);
  await waitFor(() => observer.session(keyA)?.closed === true, 30_000, 'profile A exact SessionClosed reply');
  if (observer.challengePending(keyA) || observer.challengePending(keyB)) throw new Error('an RDP certificate decision remained unresolved at close');
  evidence.checks = { bothConnectedConcurrently: true, bothResized: true, clipboardPasteAndCopyPerSession: true, profileARemainedUsableAfterBClosed: true, bothClosedByCorrelatedReply: true, windowsVisualReviewRequired: true };
}

async function main() {
  const config = parseArgs(process.argv.slice(2));
  if (config.help) { console.log(help()); return; }
  const coords = coordinatesFrom(await readFile(config.coordinatesFile, 'utf8'));
  const secrets = await readGatewayPassword();
  const parent = path.dirname(config.outDir); await mkdir(parent, { recursive: true, mode: 0o700 });
  const realParent = await realpath(parent); config.outDir = path.join(realParent, path.basename(config.outDir));
  if (!path.relative(ROOT, config.outDir).startsWith('..')) throw new Error('evidence must be outside the source tree');
  await mkdir(config.outDir, { mode: 0o700 });
  const temp = process.env.P13_BROWSER_TMPDIR ?? os.tmpdir(); await mkdir(temp, { recursive: true, mode: 0o700 });
  const realTemp = await realpath(temp); if (!path.relative(ROOT, realTemp).startsWith('..')) throw new Error('browser profile must be outside source tree');
  const profileDir = await mkdtemp(path.join(realTemp, 'conman-rdp-two-session-'));
  const browserArgs = ['--headless=new', '--no-sandbox', '--disable-dev-shm-usage', '--disable-background-networking', '--disable-extensions', '--window-size=1280,800', '--force-device-scale-factor=1', `--user-data-dir=${profileDir}`, '--remote-debugging-port=0', '--remote-allow-origins=*', 'about:blank'];
  if (config.tlsCert) browserArgs.splice(1, 0, `--ignore-certificate-errors-spki-list=${spkiPin(config.tlsCert, config.base.hostname)}`);
  const evidence = { result: 'RUNNING', baseOrigin: config.base.origin, browserVersion: null, profiles: config.profiles.map(({ connectionId, expectedHost }) => ({ connectionId, expectedHost })), sessions: {}, checks: {}, screenshots: {}, startedAt: new Date().toISOString(), visualReviewRequired: true };
  const observer = createRdpObserver({ profiles: config.profiles });
  const clipboardObserver = createClipboardObserver({ profiles: config.profiles.map((profile, index) => ({ connectionId: profile.connectionId, pasteMarker: RDP_CLIPBOARD_FIXTURE_MARKERS[index ? 'b' : 'a'].paste, remoteMarker: RDP_CLIPBOARD_FIXTURE_MARKERS[index ? 'b' : 'a'].remote })) });
  let browser, ws, cdp;
  try {
    browser = spawn(config.browser, browserArgs, { detached: process.platform !== 'win32', stdio: 'ignore' });
    let port = null; const deadline = Date.now() + 15_000;
    while (Date.now() < deadline) {
      try { const line = (await readFile(path.join(profileDir, 'DevToolsActivePort'), 'utf8')).split(/\r?\n/, 1)[0]; if (/^\d{1,5}$/.test(line) && Number(line) > 0 && Number(line) <= 65535) { port = Number(line); break; } } catch {}
      if (browser.exitCode !== null) throw new Error('Chromium exited before opening isolated DevTools');
      await sleep(100);
    }
    if (port === null) throw new Error('timed out waiting for isolated Chromium DevTools');
    await waitFor(() => fetch(`http://127.0.0.1:${port}/json/version`).then((r) => r.ok).catch(() => false), 5000, 'isolated Chromium DevTools');
    const version = await (await fetch(`http://127.0.0.1:${port}/json/version`)).json(); evidence.browserVersion = version.Browser;
    const target = await (await fetch(`http://127.0.0.1:${port}/json/new?about:blank`, { method: 'PUT' })).json();
    ws = new WebSocket(target.webSocketDebuggerUrl);
    await new Promise((resolve, reject) => { ws.addEventListener('open', resolve, { once: true }); ws.addEventListener('error', reject, { once: true }); });
    cdp = new Cdp(ws);
    const socketOrigin = new URL(config.base.href); socketOrigin.protocol = socketOrigin.protocol === 'https:' ? 'wss:' : 'ws:';
    cdp.on('Network.webSocketCreated', (p) => observer.socketCreated(p.requestId, p.url, socketOrigin.origin) && clipboardObserver.socketCreated(p.requestId, p.url, socketOrigin.origin));
    cdp.on('Network.webSocketHandshakeResponseReceived', (p) => { observer.socketHandshake(p.requestId, p.response.status); clipboardObserver.socketHandshake(p.requestId, p.response.status); });
    cdp.on('Network.webSocketClosed', (p) => { observer.socketClosed(p.requestId); clipboardObserver.socketClosed(p.requestId); });
    cdp.on('Network.webSocketFrameReceived', (p) => { if (p.requestId !== observer.transportRequestId) return; if (p.response.opcode === 1) { observer.pushText('in', p.response.payloadData); clipboardObserver.pushText('in', p.response.payloadData); } else if (p.response.opcode === 2) { const bytes = Buffer.from(p.response.payloadData, 'base64'); observer.pushBinary('in', bytes); clipboardObserver.pushBinary('in', bytes); } });
    cdp.on('Network.webSocketFrameSent', (p) => { if (p.requestId !== observer.transportRequestId) return; if (p.response.opcode === 1) { observer.pushText('out', p.response.payloadData); clipboardObserver.pushText('out', p.response.payloadData); } else if (p.response.opcode === 2) { const bytes = Buffer.from(p.response.payloadData, 'base64'); observer.pushBinary('out', bytes); clipboardObserver.pushBinary('out', bytes); } });
    await cdp.send('Page.enable'); await cdp.send('Runtime.enable'); await cdp.send('Network.enable'); await cdp.send('Network.setCacheDisabled', { cacheDisabled: true });
    await cdp.send('Emulation.setDeviceMetricsOverride', { width: 1280, height: 800, deviceScaleFactor: 1, mobile: false });
    await cdp.send('Page.navigate', { url: config.base.href });
    await waitFor(() => evaluate(cdp, `(()=>{const p=document.querySelector('#gateway-password'),b=document.querySelector('#login-button');return !!p&&!!b&&!p.disabled&&!b.disabled&&getComputedStyle(p).display!=='none'&&getComputedStyle(b).display!=='none'})()`), 20_000, 'visible gateway login form');
    await runTwoSessionQualification({ cdp, observer, clipboardObserver, coords, config, outDir: config.outDir, evidence, secrets });
    observer.assertHealthy(); clipboardObserver.assertHealthy();
    evidence.rdp = observer.evidence; evidence.clipboard = clipboardObserver.evidence;
    evidence.result = 'PASS_AUTOMATED_VISUAL_REVIEW_REQUIRED';
  } catch (error) {
    evidence.result = 'FAIL'; evidence.failure = String(error?.message ?? error).slice(0, 240);
    evidence.rdp = observer.evidence; evidence.clipboard = clipboardObserver.evidence;
    process.exitCode = 1;
  } finally {
    secrets.gateway = '';
    if (cdp) { try { cdp.close(); ws.close(); } catch {} }
    let removeProfile = true;
    if (browser) {
      try { await stopProcess(browser); }
      catch { removeProfile = false; process.exitCode = 1; evidence.browserProcessExitedBeforeProfileRemoval = false; }
    }
    if (removeProfile) await rm(profileDir, { recursive: true, force: true });
    evidence.finishedAt = new Date().toISOString();
    await writeFile(path.join(config.outDir, 'qualification.json'), `${JSON.stringify(evidence, null, 2)}\n`, { mode: 0o600, flag: 'wx' });
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((error) => { console.error(String(error?.message ?? error)); process.exitCode = 1; });
}
