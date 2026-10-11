import test from 'node:test';
import assert from 'node:assert/strict';
import { Readable } from 'node:stream';
import { mkdtemp, readFile, rm, stat } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { actionsFrom, captureRedirectFailureEvidence, createFailureProgressTracker, createRedirectProofGate, dispatchTrustedPointerMove, parseArgs, readGatewaySecret, validateRedirectProof } from './browser-rdp-redirect-e2e.mjs';
import { createRdpObserver } from './browser-rdp-observer.mjs';

const connectionId = '73';
const credentialId = '74';
const sessionId = '22222222-2222-4222-8222-222222222222';
const profile = { connectionId, credentialId, expectedHost: '127.0.0.1', expectedPort: 45671, snapshotObserved: true, visible: true, hostMatched: true, usesCredential: true };
const connecting = { sessionId, generation: '9', connectionId, kind: 'rdp', status: 'connecting', connected: false, failed: false, failureReason: null, closed: false };
const connected = { ...connecting, status: 'connected', connected: true };
const failed = { ...connecting, status: 'failed', connected: false, failed: true, failureReason: 'setup' };
const pointer = { sessionId, generation: '9', pointer: 1 };
const gatewayEpoch = '33333333-3333-4333-8333-333333333333';
const workspaceTransferId = '66666666-6666-4666-8666-666666666666';
const workspaceRecordId = '55555555-5555-4555-8555-555555555555';

function workspaceRecord(payload) {
  const transfer = Buffer.alloc(16); Buffer.from(workspaceRecordId.replaceAll('-', ''), 'hex').copy(transfer);
  const epoch = Buffer.alloc(16); Buffer.from(gatewayEpoch.replaceAll('-', ''), 'hex').copy(epoch);
  const bytes = Buffer.alloc(60 + payload.length);
  bytes.write('CMW2'); bytes[4] = 7; bytes[5] = 1; bytes.writeUInt16LE(60, 6); bytes.writeUInt32LE(payload.length, 8);
  bytes.writeUInt32LE(1, 12); epoch.copy(bytes, 16); transfer.copy(bytes, 32); bytes.writeUInt32LE(0, 48);
  bytes.writeUInt32LE(1, 52); bytes.writeUInt32LE(payload.length, 56); payload.copy(bytes, 60);
  return bytes;
}

function actions({ certificate = true } = {}) {
  return [
    { type: 'wait-for', condition: 'gateway-ready', timeoutMs: 5000 },
    { type: 'wait-for', condition: 'profile-ready', timeoutMs: 5000 },
    { type: 'click', name: 'profile', x: 190, y: 260, clickCount: 2 },
    { type: 'wait', ms: 500 },
    ...(certificate ? [
      { type: 'wait-for', condition: 'rdp-certificate-pending', timeoutMs: 5000 },
      { type: 'wait', ms: 500 },
      { type: 'click', name: 'certificate-accept', x: 800, y: 497 },
    ] : []),
    { type: 'wait-for', condition: 'rdp-connected', timeoutMs: 30000 },
    { type: 'wait-for', condition: 'rdp-frame-acked', timeoutMs: 30000 },
    { type: 'pointer', x: 640, y: 400 },
    { type: 'wait-for', condition: 'rdp-redirect-failed', timeoutMs: 20000 },
    { type: 'screenshot', name: 'redirect-rejected' },
    { type: 'click', name: 'session-close', x: 1260, y: 12 },
    { type: 'wait-for', condition: 'rdp-session-closed', timeoutMs: 10000 },
  ];
}

function readyGate() {
  const gate = createRedirectProofGate({ connectionId, credentialId, port: 45671 });
  assert.equal(gate.observeProfile(profile), true);
  assert.equal(gate.socketOpened('socket-1', 101), true);
  assert.equal(gate.bindSession(connecting), true);
  assert.equal(gate.observeSession(connected), true);
  assert.equal(gate.observePointerInput(pointer), true);
  assert.equal(gate.observeSession(failed), true);
  return gate;
}

test('CLI requires loopback gateway and exact positive profile IDs plus ephemeral port', () => {
  const parsed = parseArgs(['--base-url', 'https://127.0.0.1:8443', '--tls-cert', '/tmp/gateway.pem', '--out-dir', '/tmp/proof', '--actions-file', '/tmp/actions.json', '--rdp-connection-id', '73', '--rdp-credential-id', '74', '--rdp-port', '45671']);
  assert.equal(parsed.port, 45671);
  for (const base of ['https://example.com', 'https://127.0.0.2']) assert.throws(() => parseArgs(['--base-url', base, '--tls-cert', '/tmp/cert', '--out-dir', '/tmp/proof', '--actions-file', '/tmp/a', '--rdp-connection-id', '73', '--rdp-credential-id', '74', '--rdp-port', '45671']), /loopback/);
  for (const port of ['0', '65536', '3389x']) assert.throws(() => parseArgs(['--base-url', 'http://127.0.0.1', '--out-dir', '/tmp/proof', '--actions-file', '/tmp/a', '--rdp-connection-id', '73', '--rdp-credential-id', '74', '--rdp-port', port]), /rdp-port/);
  assert.throws(() => parseArgs(['--base-url', 'http://127.0.0.1', '--out-dir', '/tmp/proof', '--actions-file', '/tmp/a', '--rdp-connection-id', '73', '--rdp-credential-id', '74', '--rdp-port', '45671', '--tls-cert', '/tmp/cert']), /HTTPS needs/);
});

test('action contract requires profile validation, Connected, ACKed first frame, pointer, screenshot, then exact close', () => {
  assert.deepEqual(actionsFrom(JSON.stringify(actions())), { actions: actions(), certificate: true });
  const pretrusted = actions({ certificate: false });
  assert.deepEqual(actionsFrom(JSON.stringify(pretrusted)), { actions: pretrusted, certificate: false });
  const premature = actions().filter((action) => action.condition !== 'rdp-redirect-failed');
  assert.throws(() => actionsFrom(JSON.stringify(premature)), /rdp-redirect-failed/);
  const profileClickIndex = actions().findIndex((action) => action.type === 'click' && action.name === 'profile');
  const profileSettleIndex = profileClickIndex + 1;
  const singleClick = actions(); delete singleClick[profileClickIndex].clickCount;
  assert.throws(() => actionsFrom(JSON.stringify(singleClick)), /trusted double-click/);
  const immediateOpen = actions(); immediateOpen.splice(profileSettleIndex, 1);
  assert.throws(() => actionsFrom(JSON.stringify(immediateOpen)), /exactly 500 ms/);
  const oldClickThenEnter = actions();
  oldClickThenEnter[profileClickIndex] = { type: 'click', name: 'profile', x: 190, y: 260 };
  oldClickThenEnter.splice(profileSettleIndex + 1, 0, { type: 'key', key: 'ENTER' });
  assert.throws(() => actionsFrom(JSON.stringify(oldClickThenEnter)));
  const doubleClickThenEnter = actions({ certificate: false });
  doubleClickThenEnter.splice(profileSettleIndex + 1, 0, { type: 'key', key: 'ENTER' });
  assert.throws(() => actionsFrom(JSON.stringify(doubleClickThenEnter)), /expected rdp-connected wait/);
  const noFrameGate = actions({ certificate: false }).filter((action) => action.condition !== 'rdp-frame-acked');
  assert.throws(() => actionsFrom(JSON.stringify(noFrameGate)), /expected rdp-frame-acked wait/);
  const frameBeforeConnected = actions({ certificate: false });
  const connectedIndex = frameBeforeConnected.findIndex((action) => action.condition === 'rdp-connected');
  [frameBeforeConnected[connectedIndex], frameBeforeConnected[connectedIndex + 1]] = [frameBeforeConnected[connectedIndex + 1], frameBeforeConnected[connectedIndex]];
  assert.throws(() => actionsFrom(JSON.stringify(frameBeforeConnected)), /expected rdp-connected wait/);
  const wrongSettle = actions(); wrongSettle[profileSettleIndex] = { type: 'wait', ms: 400 };
  assert.throws(() => actionsFrom(JSON.stringify(wrongSettle)), /exactly 500 ms/);
  const wrongScreenshot = actions(); wrongScreenshot.splice(wrongScreenshot.findIndex((action) => action.type === 'screenshot'), 1);
  assert.throws(() => actionsFrom(JSON.stringify(wrongScreenshot)), /failure overlay screenshot/);
  const validActions = actions();
  const certificateWaitIndex = validActions.findIndex((action) => action.type === 'wait-for' && action.condition === 'rdp-certificate-pending');
  const certificateSettleIndex = certificateWaitIndex + 1;
  const extraField = validActions.slice(); extraField[certificateSettleIndex] = { ...extraField[certificateSettleIndex], ignored: true };
  assert.throws(() => actionsFrom(JSON.stringify(extraField)), /settle wait/);
});

test('failure progress retains only a bounded step index and fixed named wait condition', () => {
  const progress = createFailureProgressTracker();
  progress.begin(0, { type: 'wait-for', condition: 'gateway-ready' });
  assert.deepEqual(progress.snapshot(), { stepIndex: 1, lastCondition: 'gateway-ready' });
  progress.begin(4, { type: 'click', name: 'private profile label', x: 120, y: 200 });
  assert.deepEqual(progress.snapshot(), { stepIndex: 5, lastCondition: 'gateway-ready' });
  progress.begin(14, { type: 'wait-for', condition: 'private condition' });
  assert.deepEqual(progress.snapshot(), { stepIndex: 14, lastCondition: null });
  progress.begin(1000, { type: 'screenshot', name: 'private screenshot name' });
  assert.deepEqual(progress.snapshot(), { stepIndex: 14, lastCondition: null });
  progress.begin(-8, { type: 'wait-for', condition: 'rdp-redirect-failed' });
  assert.deepEqual(progress.snapshot(), { stepIndex: 0, lastCondition: 'rdp-redirect-failed' });
  assert.deepEqual(Object.keys(progress.snapshot()).sort(), ['lastCondition', 'stepIndex']);
});

test('failed redirect automation captures only a bounded private PNG projection', async () => {
  const directory = await mkdtemp(path.join(os.tmpdir(), 'redirect-failure-'));
  try {
    const png = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+/p3sAAAAASUVORK5CYII=', 'base64');
    const captured = await captureRedirectFailureEvidence({ send: async (method, params) => {
      assert.equal(method, 'Page.captureScreenshot');
      assert.deepEqual(params, { format: 'png', fromSurface: true, captureBeyondViewport: false });
      return { data: png.toString('base64') };
    } }, directory);
    assert.deepEqual(captured, {
      status: 'captured', file: 'failure.png', bytes: png.length,
      sha256: (await import('node:crypto')).createHash('sha256').update(png).digest('hex'),
    });
    assert.deepEqual(await readFile(path.join(directory, 'failure.png')), png);
    assert.equal((await stat(path.join(directory, 'failure.png'))).mode & 0o777, 0o600);

    const failed = await captureRedirectFailureEvidence({ send: async () => { throw new Error('private URL and payload'); } }, directory);
    assert.deepEqual(failed, { status: 'capture_failed' });
    assert.deepEqual(Object.keys(failed), ['status']);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test('redirect trigger is one bounded trusted pointer move in the RDP canvas', async () => {
  const events = [];
  await dispatchTrustedPointerMove({ send: async (method, params) => events.push({ method, params }) }, 640, 400);
  assert.deepEqual(events, [{ method: 'Input.dispatchMouseEvent', params: { type: 'mouseMoved', x: 640, y: 400, button: 'none', buttons: 0 } }]);
  await assert.rejects(dispatchTrustedPointerMove({ send: async () => {} }, 1281, 400), /outside bounded viewport/);
});

test('the ACKed-frame gate is retained as a fixed failure-progress condition', () => {
  const progress = createFailureProgressTracker();
  progress.begin(8, { type: 'wait-for', condition: 'rdp-frame-acked' });
  assert.deepEqual(progress.snapshot(), { stepIndex: 9, lastCondition: 'rdp-frame-acked' });
});

test('redirect proof requires exact profile, connected session, accepted pointer, setup failure and a healthy single socket', () => {
  const gate = readyGate();
  assert.equal(validateRedirectProof(gate), true);
  assert.equal(gate.redirectProofReady, true);
  assert.equal(gate.socketOpened('socket-2', 101), false);
  assert.equal(gate.error, 'socket_replaced');
  assert.equal(validateRedirectProof(gate), false);
});

test('authenticated SessionOpened kind from the shared WIRE observer binds the redirect gate', () => {
  const observer = createRdpObserver({ profiles: [{ connectionId, credentialId, expectedHost: '127.0.0.1', expectedPort: 45671 }] });
  assert.equal(observer.socketCreated('redirect-ws', 'ws://localhost/api/v1/ws', 'ws://localhost'), true);
  assert.equal(observer.socketHandshake('redirect-ws', 101), true);
  observer.pushText('out', JSON.stringify({ ticket: 'a'.repeat(64), build_id: 'fixture-build-id', schema: 1 }));
  observer.pushText('in', JSON.stringify({ bootstrap: { build_id: 'fixture-build-id', schema: 1, gateway_epoch: gatewayEpoch, lease_generation: '1', workspace_transfer_id: workspaceTransferId, capabilities: ['rdp'], sessions: [] } }));

  const snapshot = Buffer.from(JSON.stringify({ workspace: {
    connections: [{ id: connectionId, name: 'Redirect fixture', kind: 'rdp', settings: { type: 'rdp', value: { host: '127.0.0.1', port: 45671 } }, credential_source: { kind: 'object', value: credentialId } }],
    credentials: [{ id: credentialId, kind: 'password', username: 'fixture' }],
  } }));
  observer.pushBinary('in', workspaceRecord(snapshot));
  const openRequestId = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
  observer.pushText('out', JSON.stringify({ request_id: openRequestId, gateway_epoch: gatewayEpoch, lease_generation: '1', session_id: null,
    session_generation: null, expected_revision: null, idempotency_id: null,
    command: { type: 'open_session', target: { type: 'saved', connection_id: connectionId }, size: { rows: 24, cols: 80 } } }));
  observer.pushText('in', JSON.stringify({ request_id: openRequestId, gateway_epoch: gatewayEpoch, lease_generation: '1',
    result: { type: 'session_opened', value: { id: sessionId, generation: '9', kind: 'rdp', status: { type: 'connecting' }, rdp_resize_ready: false } }, error: null }));

  assert.equal(observer.error, null);
  const session = observer.session(observer.sessionKeyForConnection(connectionId));
  assert.equal(session.kind, 'rdp');
  const gate = createRedirectProofGate({ connectionId, credentialId, port: 45671 });
  assert.equal(gate.observeProfile(observer.profileEvidence(connectionId)), true);
  assert.equal(gate.socketOpened('redirect-ws', 101), true);
  assert.equal(gate.bindSession(session), true);
  assert.equal(gate.error, null);
});

test('premature failure is rejected before Connected and accepted pointer input', () => {
  const gate = createRedirectProofGate({ connectionId, credentialId, port: 45671 });
  gate.observeProfile(profile); gate.socketOpened('socket-1', 101); gate.bindSession(connecting);
  assert.equal(gate.observeSession(failed), false);
  assert.equal(gate.error, 'failure_before_pointer_or_wrong_reason');
  assert.equal(validateRedirectProof(gate), false);
});

test('failure with a wrong session tuple or without accepted pointer input is rejected', () => {
  const wrongTuple = createRedirectProofGate({ connectionId, credentialId, port: 45671 });
  wrongTuple.observeProfile(profile); wrongTuple.socketOpened('socket-1', 101); wrongTuple.bindSession(connecting); wrongTuple.observeSession(connected); wrongTuple.observePointerInput(pointer);
  assert.equal(wrongTuple.observeSession({ ...failed, generation: '10' }), false);
  assert.equal(wrongTuple.error, 'session_identity_mismatch');

  const noPointer = createRedirectProofGate({ connectionId, credentialId, port: 45671 });
  noPointer.observeProfile(profile); noPointer.socketOpened('socket-1', 101); noPointer.bindSession(connecting); noPointer.observeSession(connected);
  assert.equal(noPointer.observeSession(failed), false);
  assert.equal(noPointer.error, 'failure_before_pointer_or_wrong_reason');
});

test('stale profile endpoints fail closed before opening', () => {
  const gate = createRedirectProofGate({ connectionId, credentialId, port: 45671 });
  assert.equal(gate.observeProfile({ ...profile, expectedPort: 3389 }), false);
  assert.equal(gate.error, 'stale_profile');
  assert.equal(gate.profileVerified, false);
});

test('exact close reply completes browser proof while peer and native review remain pending', () => {
  const gate = readyGate();
  assert.equal(gate.observeSession({ ...failed, status: 'closed', closed: true }), true);
  assert.equal(gate.complete, true);
  assert.equal(gate.socketWasClosed('socket-1'), true, 'socket may close only after browser proof is complete');
});

test('gateway password input requires one bounded newline-terminated line and EOF', async () => {
  assert.deepEqual(await readGatewaySecret(Readable.from(['secret\n'])), { password: 'secret' });
  await assert.rejects(readGatewaySecret(Readable.from(['secret\nextra'])), /exactly one/);
  await assert.rejects(readGatewaySecret(Readable.from(['secret'])), /followed by EOF/);
  await assert.rejects(readGatewaySecret(Readable.from(['\n'])), /must not be empty/);
  await assert.rejects(readGatewaySecret(Readable.from(['x'.repeat(5000), '\n'])), /exceeds limit/);
});
