import test from 'node:test';
import assert from 'node:assert/strict';
import { credentialActionsFrom } from './browser-credential-actions.mjs';
import { credentialLoginPageReady, gatewayPasswordTargetReady, trustedClick } from './browser-credential-e2e.mjs';

function flow() {
  return [
    { type: 'click', x: 2, y: 2 }, { type: 'wait', ms: 250 }, { type: 'gateway-password' },
    { type: 'click', x: 1, y: 1 }, { type: 'wait-for', condition: 'gateway-ready', timeoutMs: 10000 },
    { type: 'credential-name' }, { type: 'credential-username' },
    { type: 'secret-slot', slot: 'initial-create' },
    { type: 'wait-for', condition: 'credential-created', timeoutMs: 10000 },
    { type: 'wait-for', condition: 'create-upload-committed', timeoutMs: 10000 },
    { type: 'wait-for', condition: 'create-verified', timeoutMs: 10000 },
    { type: 'secret-slot', slot: 'target-replace' },
    { type: 'wait-for', condition: 'credential-replaced', timeoutMs: 10000 },
    { type: 'wait-for', condition: 'replace-upload-committed', timeoutMs: 10000 },
    { type: 'wait-for', condition: 'replace-verified', timeoutMs: 10000 },
    { type: 'profile-name' }, { type: 'target-host' }, { type: 'target-port' },
    { type: 'wait-for', condition: 'profile-saved', timeoutMs: 10000 },
    { type: 'wait-for', condition: 'profile-visible', timeoutMs: 10000 },
    { type: 'wait-for', condition: 'certificate-pending', timeoutMs: 10000 },
    { type: 'certificate-accept', x: 640, y: 320 },
    { type: 'wait-for', condition: 'challenge-accepted', timeoutMs: 10000 },
    { type: 'wait-for', condition: 'session-connected', timeoutMs: 10000 },
    { type: 'wait-for', condition: 'keyframe-acked', timeoutMs: 10000 },
    { type: 'screenshot', name: 'credential-rdp-connected' },
    { type: 'wait-for', condition: 'session-closed', timeoutMs: 10000 },
    { type: 'wait-for', condition: 'credential-cleared', timeoutMs: 10000 },
    { type: 'wait-for', condition: 'clear-verified', timeoutMs: 10000 },
    { type: 'secret-slot', slot: 'target-replace-again' },
    { type: 'wait-for', condition: 'credential-replaced-again', timeoutMs: 10000 },
    { type: 'wait-for', condition: 'replace-again-verified', timeoutMs: 10000 },
    { type: 'wait-for', condition: 'profile-unlinked', timeoutMs: 10000 },
    { type: 'wait-for', condition: 'credential-deleted', timeoutMs: 10000 },
    { type: 'wait-for', condition: 'delete-verified', timeoutMs: 10000 },
    { type: 'wait-for', condition: 'metadata-clean', timeoutMs: 10000 },
  ];
}

test('credential action schema requires ordered create, replace, connected RDP, clear, unlink, replace and delete stages', () => {
  assert.equal(credentialActionsFrom(JSON.stringify(flow())).length, 36);
  const broken = flow().filter((a) => !(a.type === 'wait-for' && a.condition === 'delete-verified'));
  assert.throws(() => credentialActionsFrom(JSON.stringify(broken)), /delete-verified/);
  const duplicate = flow(); duplicate.splice(4, 0, { type: 'secret-slot', slot: 'initial-create' });
  assert.throws(() => credentialActionsFrom(JSON.stringify(duplicate)), /exactly one initial-create/);
});

test('certificate acceptance is a single conditional trusted click between pending and accepted gates', () => {
  const missing = flow().filter((action) => action.type !== 'certificate-accept');
  assert.throws(() => credentialActionsFrom(JSON.stringify(missing)), /certificate acceptance/);
  const misplaced = flow();
  const clickIndex = misplaced.findIndex((action) => action.type === 'certificate-accept');
  misplaced.splice(clickIndex, 1);
  misplaced.splice(misplaced.findIndex((action) => action.condition === 'session-connected'), 0, { type: 'certificate-accept', x: 640, y: 320 });
  assert.throws(() => credentialActionsFrom(JSON.stringify(misplaced)), /certificate acceptance/);
  const malformed = flow();
  malformed.find((action) => action.type === 'certificate-accept').x = -1;
  assert.throws(() => credentialActionsFrom(JSON.stringify(malformed)), /invalid credential action/);
});

test('credential startup waits for the completed configured origin and visible enabled login controls', () => {
  const ready = { origin: 'https://localhost:19443', readyState: 'complete', passwordVisible: true, passwordDisabled: false, buttonVisible: true, buttonDisabled: false };
  assert.equal(credentialLoginPageReady(ready, 'https://localhost:19443'), true);
  assert.equal(credentialLoginPageReady({ ...ready, origin: 'about:blank' }, 'https://localhost:19443'), false);
  assert.equal(credentialLoginPageReady({ ...ready, readyState: 'loading' }, 'https://localhost:19443'), false);
  assert.equal(credentialLoginPageReady({ ...ready, passwordVisible: false }, 'https://localhost:19443'), false);
  assert.equal(credentialLoginPageReady({ ...ready, buttonDisabled: true }, 'https://localhost:19443'), false);
});

test('gateway password insertion requires the exact focused visible empty password field at the expected origin', () => {
  const target = { origin: 'https://localhost:19443', activeElementIsPassword: true, passwordVisible: true, passwordType: 'password', passwordDisabled: false, passwordEmpty: true };
  assert.equal(gatewayPasswordTargetReady(target, 'https://localhost:19443'), true);
  for (const change of [
    { origin: 'about:blank' }, { activeElementIsPassword: false }, { passwordVisible: false },
    { passwordType: 'text' }, { passwordDisabled: true }, { passwordEmpty: false },
  ]) assert.equal(gatewayPasswordTargetReady({ ...target, ...change }, 'https://localhost:19443'), false);
});

test('credential action flow rejects gateway password entry without a preceding trusted click', () => {
  const noClick = flow(); noClick.splice(0, 1, { type: 'wait', ms: 250 });
  assert.throws(() => credentialActionsFrom(JSON.stringify(noClick)), /focus the gateway password with a trusted click/);
});

test('credential flow accepts only bounded trusted viewport wheel actions', () => {
  assert.equal(credentialActionsFrom(JSON.stringify([...flow(), { type: 'wheel', x: 1279, y: 799, deltaY: -4096 }])).length, 37);
  for (const action of [
    { type: 'wheel', x: -1, y: 0, deltaY: 20 },
    { type: 'wheel', x: 1280, y: 0, deltaY: 20 },
    { type: 'wheel', x: 0, y: 800, deltaY: 20 },
    { type: 'wheel', x: 0, y: 0, deltaY: 4097 },
    { type: 'wheel', x: 0, y: 0, deltaY: 0 },
    { type: 'wheel', x: 0, y: 0, deltaY: Number.NaN },
  ]) assert.throws(() => credentialActionsFrom(JSON.stringify([...flow(), action])), /invalid credential action/);
});

test('credential clicks support right-click context menus but reject right double-clicks', async () => {
  assert.equal(credentialActionsFrom(JSON.stringify([...flow(), { type: 'click', x: 140, y: 97, button: 'right' }])).length, 37);
  assert.equal(credentialActionsFrom(JSON.stringify([...flow(), { type: 'click', x: 140, y: 97, button: 'left', clickCount: 2 }])).length, 37);
  for (const click of [
    { type: 'click', x: 140, y: 97, button: 'right', clickCount: 2 },
    { type: 'click', x: 140, y: 97, button: 'middle' },
  ]) assert.throws(() => credentialActionsFrom(JSON.stringify([...flow(), click])), /invalid credential action/);

  const sent = [];
  const cdp = { send: async (method, params) => sent.push({ method, params }) };
  await trustedClick(cdp, { x: 140, y: 97, button: 'right' });
  assert.deepEqual(sent.map((row) => row.params), [
    { type: 'mouseMoved', x: 140, y: 97 },
    { type: 'mousePressed', x: 140, y: 97, button: 'right', buttons: 2, clickCount: 1 },
    { type: 'mouseReleased', x: 140, y: 97, button: 'right', buttons: 0, clickCount: 1 },
  ]);
});

test('secret values cannot be embedded in action JSON; only fixed symbolic secret slots are accepted', () => {
  const embedded = flow(); embedded.splice(2, 1, { type: 'secret-slot', slot: 'super-secret-value' });
  assert.throws(() => credentialActionsFrom(JSON.stringify(embedded)), /invalid credential action/);
  const malformed = flow(); malformed.splice(2, 1, { type: 'text', value: 'secret-never-allowed-here' });
  assert.throws(() => credentialActionsFrom(JSON.stringify(malformed)), /invalid credential action/);
});
