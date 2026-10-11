import test from 'node:test';
import assert from 'node:assert/strict';
import { actionsFrom, evaluate, isSlintImeInput, keyboardFocusAllowed, parseArgs, takeGatewayPassword, trustedKeyEvents, waitFor } from './browser-rdp-e2e.mjs';

function flow() {
  return [
    { type: 'gateway-password' }, { type: 'click', x: 10, y: 10 },
    { type: 'wait-for', condition: 'gateway-ready', timeoutMs: 10000 },
    { type: 'click', x: 100, y: 100, button: 'right' }, { type: 'click', x: 130, y: 140 },
    { type: 'key', key: 'CTRL+A' }, { type: 'profile-name' }, { type: 'click', x: 700, y: 700 },
    { type: 'wait-for', condition: 'profile-saved', timeoutMs: 10000 },
    { type: 'wait-for', condition: 'profile-visible', timeoutMs: 10000 },
    { type: 'click', x: 100, y: 100, clickCount: 2 },
    { type: 'wait-for', condition: 'first-session-opened', timeoutMs: 10000 },
    { type: 'wait-for', condition: 'first-certificate', timeoutMs: 10000 },
    { type: 'screenshot', name: 'certificate-reject' }, { type: 'click', x: 500, y: 400 },
    { type: 'wait-for', condition: 'first-trust-rejected', timeoutMs: 10000 },
    { type: 'click', x: 760, y: 30 }, { type: 'wait-for', condition: 'first-session-closed', timeoutMs: 10000 }, { type: 'wait', ms: 1500 },
    { type: 'click', x: 100, y: 100, clickCount: 2 },
    { type: 'wait-for', condition: 'second-session-opened', timeoutMs: 10000 },
    { type: 'wait-for', condition: 'second-certificate', timeoutMs: 10000 },
    { type: 'screenshot', name: 'certificate-accept' }, { type: 'click', x: 500, y: 400 },
    { type: 'wait-for', condition: 'session-connected', timeoutMs: 10000 },
    { type: 'wait-for', condition: 'keyframe-acked', timeoutMs: 10000 },
    { type: 'screenshot', name: 'rdp-before-input' }, { type: 'pointer', x: 400, y: 400, action: 'click' },
    { type: 'key', key: 'ENTER' }, { type: 'wait-for', condition: 'delta-acked', timeoutMs: 10000 },
    { type: 'screenshot', name: 'rdp-after-input' }, { type: 'wait-for', condition: 'session-closed', timeoutMs: 10000 },
    { type: 'click', x: 100, y: 100, clickCount: 2 },
    { type: 'wait-for', condition: 'reopened-session', timeoutMs: 10000 },
    { type: 'wait-for', condition: 'reopened-connected', timeoutMs: 10000 },
    { type: 'wait-for', condition: 'reopened-keyframe-acked', timeoutMs: 10000 },
    { type: 'screenshot', name: 'rdp-reopened' },
  ];
}

function viewportFlow({ width = 1280, height = 800, dpr = 2 } = {}) {
  const actions = flow();
  const keyframe = actions.findIndex((a) => a.type === 'wait-for' && a.condition === 'keyframe-acked');
  actions.splice(keyframe + 1, 0,
    { type: 'viewport', width, height, dpr },
    { type: 'wait-for', condition: 'rdp-resize-admitted', timeoutMs: 30000 },
    { type: 'wait-for', condition: 'rdp-resize-frame-acked', timeoutMs: 30000 });
  return actions;
}

test('RDP action flow uses right-click context menu, left Edit, and left double-click opens', () => {
  const parsed = actionsFrom(JSON.stringify(flow()));
  assert.equal(parsed.find((a) => a.button === 'right').clickCount ?? 1, 1);
  assert.equal(parsed.filter((a) => a.clickCount === 2).every((a) => (a.button ?? 'left') === 'left'), true);
});

test('RDP action flow rejects a left-only profile edit path', () => {
  const actions = flow();
  actions[3].button = 'left';
  assert.throws(() => actionsFrom(JSON.stringify(actions)), /right-click \+ left Edit/);
});

test('right-click double-click is invalid and cannot open a saved RDP session', () => {
  const actions = flow();
  actions[10].button = 'right'; actions[10].clickCount = 2;
  assert.throws(() => actionsFrom(JSON.stringify(actions)), /invalid action/);
});

test('RDP retry requires exact first-session close and bounded actor-reap pause before second open', () => {
  const actions = flow();
  const closeWait = actions.findIndex((a) => a.type === 'wait-for' && a.condition === 'first-session-closed');
  assert.ok(closeWait > 0);
  const noClose = flow().filter((a) => !(a.type === 'wait-for' && a.condition === 'first-session-closed'));
  assert.throws(() => actionsFrom(JSON.stringify(noClose)), /first-session-closed/);
  const noPause = flow().filter((a) => !(a.type === 'wait' && a.ms === 1500));
  assert.throws(() => actionsFrom(JSON.stringify(noPause)), /actor reap/);
  const tooShort = flow(); tooShort[closeWait + 1].ms = 1000;
  assert.throws(() => actionsFrom(JSON.stringify(tooShort)), /actor reap/);
  const outOfOrder = flow(); outOfOrder.splice(closeWait, 1); outOfOrder.splice(outOfOrder.findIndex((a) => a.type === 'wait-for' && a.condition === 'second-session-opened'), 0, { type: 'wait-for', condition: 'first-session-closed', timeoutMs: 10000 });
  assert.throws(() => actionsFrom(JSON.stringify(outOfOrder)), /actor reap/);
  assert.equal(actions[closeWait - 1].type, 'click');
  assert.equal(actions[closeWait + 1].ms, 1500);
});

test('RDP viewport action requires session resize admission and changed-dimension frame ACK gates', () => {
  const actions = viewportFlow();
  assert.equal(actionsFrom(JSON.stringify(actions)).find((a) => a.type === 'viewport').dpr, 2);
  const noAdmission = viewportFlow().filter((a) => a.condition !== 'rdp-resize-admitted');
  assert.throws(() => actionsFrom(JSON.stringify(noAdmission)), /Each viewport change/);
  const noFrameAck = viewportFlow().filter((a) => a.condition !== 'rdp-resize-frame-acked');
  assert.throws(() => actionsFrom(JSON.stringify(noFrameAck)), /Each viewport change/);
  const beforeKeyframe = flow(), keyframe = beforeKeyframe.findIndex((a) => a.type === 'wait-for' && a.condition === 'keyframe-acked');
  beforeKeyframe.splice(keyframe, 0, { type: 'viewport', width: 1280, height: 800, dpr: 2 }, { type: 'wait-for', condition: 'rdp-resize-admitted', timeoutMs: 30000 }, { type: 'wait-for', condition: 'rdp-resize-frame-acked', timeoutMs: 30000 });
  assert.throws(() => actionsFrom(JSON.stringify(beforeKeyframe)), /Each viewport change/);
  const reversed = viewportFlow();
  const admission = reversed.findIndex((a) => a.condition === 'rdp-resize-admitted'), frameAck = reversed.findIndex((a) => a.condition === 'rdp-resize-frame-acked');
  [reversed[admission], reversed[frameAck]] = [reversed[frameAck], reversed[admission]];
  assert.throws(() => actionsFrom(JSON.stringify(reversed)), /Each viewport change/);
  const secondBeforeFirstAck = flow(), base = secondBeforeFirstAck.findIndex((a) => a.type === 'wait-for' && a.condition === 'keyframe-acked');
  secondBeforeFirstAck.splice(base + 1, 0,
    { type: 'viewport', width: 1280, height: 800, dpr: 2 },
    { type: 'wait-for', condition: 'rdp-resize-admitted', timeoutMs: 30000 },
    { type: 'viewport', width: 1280, height: 800, dpr: 1.5 },
    { type: 'wait-for', condition: 'rdp-resize-frame-acked', timeoutMs: 30000 },
    { type: 'wait-for', condition: 'rdp-resize-admitted', timeoutMs: 30000 },
    { type: 'wait-for', condition: 'rdp-resize-frame-acked', timeoutMs: 30000 });
  assert.throws(() => actionsFrom(JSON.stringify(secondBeforeFirstAck)), /Each viewport change/);
  const sequential = flow(), sequentialKeyframe = sequential.findIndex((a) => a.type === 'wait-for' && a.condition === 'keyframe-acked');
  sequential.splice(sequentialKeyframe + 1, 0,
    { type: 'viewport', width: 1280, height: 800, dpr: 2 },
    { type: 'wait-for', condition: 'rdp-resize-admitted', timeoutMs: 30000 },
    { type: 'wait-for', condition: 'rdp-resize-frame-acked', timeoutMs: 30000 },
    { type: 'viewport', width: 1280, height: 800, dpr: 1.5 },
    { type: 'wait-for', condition: 'rdp-resize-admitted', timeoutMs: 30000 },
    { type: 'wait-for', condition: 'rdp-resize-frame-acked', timeoutMs: 30000 });
  assert.equal(actionsFrom(JSON.stringify(sequential)).filter((a) => a.type === 'viewport').length, 2);
});

test('viewport action supports DPR-only changes and bounds Chromium geometry', () => {
  assert.equal(actionsFrom(JSON.stringify(viewportFlow({ width: 1280, height: 800, dpr: 2 }))).some((a) => a.type === 'viewport'), true);
  for (const invalid of [
    { width: 319, height: 800, dpr: 1 },
    { width: 1280, height: 1081, dpr: 1 },
    { width: 1280, height: 800, dpr: 2.01 },
  ]) assert.throws(() => actionsFrom(JSON.stringify(viewportFlow(invalid))), /invalid action/);
  assert.doesNotThrow(() => actionsFrom(JSON.stringify(viewportFlow({ width: 1920, height: 1080, dpr: 2 }))));
});

test('driver requires explicit preseeded profile and credential IDs', () => {
  assert.throws(() => parseArgs(['--base-url', 'http://localhost:8787', '--out-dir', '/tmp/evidence', '--actions-file', '/tmp/flow.json', '--marker', 'RDP_PROFILE']), /Missing --connection-id/);
  const parsed = parseArgs(['--base-url', 'https://localhost:8787', '--tls-cert', '/tmp/test-cert.pem', '--out-dir', '/tmp/evidence', '--actions-file', '/tmp/flow.json', '--marker', 'RDP_PROFILE', '--connection-id', '123', '--credential-id', '456']);
  assert.equal(parsed.connectionId, '123'); assert.equal(parsed.credentialId, '456');
});

test('profile editor permits only pre-save select-all on a visible focused non-password input', () => {
  const editor = { key: 'CTRL+A', profileEditActive: true, profileSaved: false, profileSelectAllUsed: false, documentFocused: true, visibility: 'visible', activeTag: 'input', activeType: null, nextSiblingIsCanvas: true, inputAutocapitalize: 'none', inputPosition: 'absolute', inputZIndex: '-1', inputOpacity: '0', inputVisibility: 'visible', canvasFocused: false };
  assert.equal(keyboardFocusAllowed(editor), true);
  assert.equal(keyboardFocusAllowed({ ...editor, activeType: 'password' }), false);
  assert.equal(keyboardFocusAllowed({ ...editor, nextSiblingIsCanvas: false }), false);
  assert.equal(keyboardFocusAllowed({ ...editor, inputAutocapitalize: 'sentences' }), false);
  assert.equal(keyboardFocusAllowed({ ...editor, inputPosition: 'static' }), false);
  assert.equal(keyboardFocusAllowed({ ...editor, inputZIndex: '0' }), false);
  assert.equal(keyboardFocusAllowed({ ...editor, inputOpacity: '1' }), false);
  assert.equal(keyboardFocusAllowed({ ...editor, inputVisibility: 'hidden' }), false);
  assert.equal(keyboardFocusAllowed({ ...editor, profileSaved: true }), false);
  assert.equal(keyboardFocusAllowed({ ...editor, profileSelectAllUsed: true }), false);
  assert.equal(keyboardFocusAllowed({ ...editor, documentFocused: false }), false);
  assert.equal(keyboardFocusAllowed({ ...editor, visibility: 'hidden' }), false);
});

test('Slint IME identity requires the pinned hidden input relationship and style signature', () => {
  const signature = { activeTag: 'input', activeType: null, nextSiblingIsCanvas: true, inputAutocapitalize: 'none', inputPosition: 'absolute', inputZIndex: '-1', inputOpacity: '0', inputVisibility: 'visible' };
  assert.equal(isSlintImeInput(signature), true);
  assert.equal(isSlintImeInput({ ...signature, activeType: 'password' }), false);
  assert.equal(isSlintImeInput({ ...signature, nextSiblingIsCanvas: false }), false);
  assert.equal(isSlintImeInput({ ...signature, inputPosition: 'fixed' }), false);
  assert.equal(isSlintImeInput({ ...signature, inputZIndex: 'auto' }), false);
  assert.equal(isSlintImeInput({ ...signature, inputOpacity: '1' }), false);
});

test('RDP keyboard actions remain restricted to the visible focused canvas', () => {
  const rdp = { key: 'ENTER', profileEditActive: false, profileSaved: true, profileSelectAllUsed: true, documentFocused: true, visibility: 'visible', activeTag: 'input', activeType: null, slintImeInput: true, canvasFocused: false };
  assert.equal(keyboardFocusAllowed(rdp), false);
  assert.equal(keyboardFocusAllowed({ ...rdp, canvasFocused: true }), true);
  assert.equal(keyboardFocusAllowed({ ...rdp, canvasFocused: true, documentFocused: false }), false);
  assert.equal(keyboardFocusAllowed({ ...rdp, canvasFocused: true, visibility: 'hidden' }), false);
});

test('trusted Ctrl chords preserve modifier state and explicit virtual-key transitions', () => {
  const controlA = trustedKeyEvents('CTRL+A');
  assert.deepEqual(controlA.map(({ key, type, location, modifiers, windowsVirtualKeyCode }) => ({ key, type, ...(location === undefined ? {} : { location }), modifiers, windowsVirtualKeyCode })), [
    { key: 'Control', type: 'rawKeyDown', location: 1, modifiers: 2, windowsVirtualKeyCode: 17 },
    { key: 'a', type: 'rawKeyDown', modifiers: 2, windowsVirtualKeyCode: 65 },
    { key: 'a', type: 'keyUp', modifiers: 2, windowsVirtualKeyCode: 65 },
    { key: 'Control', type: 'keyUp', location: 1, modifiers: 0, windowsVirtualKeyCode: 17 },
  ]);
  const controlEscape = trustedKeyEvents('CTRL+ESC');
  assert.deepEqual(controlEscape.map(({ key, type, location, modifiers, windowsVirtualKeyCode }) => ({ key, type, ...(location === undefined ? {} : { location }), modifiers, windowsVirtualKeyCode })), [
    { key: 'Control', type: 'rawKeyDown', location: 1, modifiers: 2, windowsVirtualKeyCode: 17 },
    { key: 'Escape', type: 'rawKeyDown', modifiers: 2, windowsVirtualKeyCode: 27 },
    { key: 'Escape', type: 'keyUp', modifiers: 2, windowsVirtualKeyCode: 27 },
    { key: 'Control', type: 'keyUp', location: 1, modifiers: 0, windowsVirtualKeyCode: 17 },
  ]);
  assert.equal(trustedKeyEvents('ENTER'), null);
});

test('driver readiness wait awaits asynchronous page predicates', async () => {
  let checks = 0;
  const result = await waitFor(async () => ++checks >= 2, 500, 'test page state');
  assert.equal(result, true);
  assert.equal(checks, 2);
});

test('CDP evaluate awaits asynchronous page results and returns their value', async () => {
  let request;
  const cdp = {
    async send(method, params) {
      request = { method, params };
      return params.awaitPromise
        ? { result: { type: 'boolean', value: true } }
        : { result: { type: 'object', subtype: 'promise', className: 'Promise' } };
    },
  };
  assert.equal(await evaluate(cdp, '(async()=>true)()'), true);
  assert.equal(request.method, 'Runtime.evaluate');
  assert.equal(request.params.awaitPromise, true);
  assert.equal(request.params.returnByValue, true);
});

test('gateway password handoff gives CDP a one-shot string and clears its source', () => {
  const secrets = { gateway: 'non-secret-test-marker' };
  const value = takeGatewayPassword(secrets);
  assert.equal(typeof value, 'string');
  assert.equal(value, 'non-secret-test-marker');
  assert.equal(secrets.gateway, '');
  assert.throws(() => takeGatewayPassword(secrets), /unavailable/);
});
