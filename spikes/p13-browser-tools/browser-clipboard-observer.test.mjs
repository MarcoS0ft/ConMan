import test from 'node:test';
import assert from 'node:assert/strict';
import { createClipboardObserver, safeClipboardObserverErrorCode } from './browser-clipboard-observer.mjs';

const EPOCH = '11111111-1111-4111-8111-111111111111';
const SESSION = '22222222-2222-4222-8222-222222222222';
const SESSION_B = '22222222-2222-4222-8222-222222222223';
const REQUEST = '33333333-3333-4333-8333-333333333333';
const INPUT_REQUEST = '33333333-3333-4333-8333-333333333334';
const REJECTED_INPUT_REQUEST = '33333333-3333-4333-8333-333333333335';
const OPEN_REQUEST = '88888888-8888-4888-8888-888888888888';
const CHALLENGE_REQUEST = '99999999-9999-4999-8999-999999999999';
const CHALLENGE = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const CONNECTION = '73';
const SESSION_KEY = `${SESSION}/7`;
const PASTE_TRANSFER = '44444444-4444-4444-8444-444444444444';
const REMOTE_TRANSFER = '55555555-5555-4555-8555-555555555555';
const ORIGIN = 'https://127.0.0.1:8787';
const PASTE_MARKER = 'CONMAN_BROWSER_CLIPBOARD_PASTE_20261010';
const REMOTE_MARKER = 'CONMAN_WIN11_CLIPBOARD_COPY_20261010';

function sessionOpened(value, status = 'connected') {
  openProfile(value, { connectionId: CONNECTION, sessionId: SESSION, generation: '7', requestId: OPEN_REQUEST, status });
}
function openProfile(value, { connectionId, sessionId, generation = '7', requestId, status = 'connected' }) {
  value.pushText('out', JSON.stringify({ request_id: requestId, gateway_epoch: EPOCH, lease_generation: '9', session_id: null, session_generation: null, command: { type: 'open_session', target: { type: 'saved', connection_id: connectionId }, size: { cols: 80, rows: 24 } } }));
  value.pushText('in', JSON.stringify({ request_id: requestId, gateway_epoch: EPOCH, lease_generation: '9', result: { type: 'session_opened', value: { id: sessionId, generation, kind: 'rdp', status: { type: status }, rdp_resize_ready: false } } }));
  value.pushText('in', notify({ type: 'session_changed', session_id: sessionId, session_generation: generation, status: { type: status } }));
}

function observer({ sessionStatus = 'connected' } = {}) {
  const value = createClipboardObserver({ profiles: [{ connectionId: CONNECTION, pasteMarker: PASTE_MARKER, remoteMarker: REMOTE_MARKER }] });
  assert.equal(value.socketCreated('ws1', `${ORIGIN}/api/v1/ws`, ORIGIN), true);
  assert.equal(value.socketHandshake('ws1', 101), true);
  value.pushText('out', JSON.stringify({ ticket: 'a'.repeat(64), build_id: 'build', schema: 2 }));
  value.pushText('in', JSON.stringify({ bootstrap: { build_id: 'build', schema: 2, gateway_epoch: EPOCH, lease_generation: '9', workspace_transfer_id: '66666666-6666-4666-8666-666666666666', capabilities: ['rdp', 'text_clipboard', 'quick_connect_password'], sessions: [], control_state: 'controlled_by_this_browser', limits: { max_clipboard_bytes: 1024 * 1024 } } }));
  assert.equal(value.activeWs, 'ws1');
  sessionOpened(value, sessionStatus);
  assert.equal(sessionEvidence(value).connected, sessionStatus === 'connected');
  return value;
}
function maxRoundtripObserver(clipboardLimit = 1024 * 1024) {
  const value = createClipboardObserver({ mode: 'max-roundtrip', maxBytes: 1024 * 1024, profiles: [{ connectionId: CONNECTION }] });
  value.socketCreated('ws1', `${ORIGIN}/api/v1/ws`, ORIGIN); value.socketHandshake('ws1', 101);
  value.pushText('out', JSON.stringify({ ticket: 'a'.repeat(64), build_id: 'build', schema: 2 }));
  value.pushText('in', JSON.stringify({ bootstrap: { build_id: 'build', schema: 2, gateway_epoch: EPOCH, lease_generation: '9', workspace_transfer_id: '66666666-6666-4666-8666-666666666666', capabilities: ['rdp', 'text_clipboard', 'quick_connect_password'], sessions: [], control_state: 'controlled_by_this_browser', limits: { max_clipboard_bytes: clipboardLimit } } }));
  return value;
}
function sessionEvidence(value, sessionKey = SESSION_KEY) { return value.sessionEvidence(sessionKey); }
function pasteProof(value) { return sessionEvidence(value)?.paste; }
function remoteProof(value) { return sessionEvidence(value)?.remote; }
function hasRemoteTransferAcked(value, transferId = REMOTE_TRANSFER) { return value.hasRemoteTransferAcked(SESSION_KEY) && remoteProof(value)?.transferId === transferId; }
function envelope(type, fields = {}) { return { gateway_epoch: EPOCH, lease_generation: '9', [type]: fields }; }
function notify(notification) { return JSON.stringify({ gateway_epoch: EPOCH, lease_generation: '9', notification }); }
function command(observer, requestId = REQUEST, transferId = PASTE_TRANSFER, session = SESSION, generation = '7') {
  observer.pushText('out', JSON.stringify({ request_id: requestId, gateway_epoch: EPOCH, lease_generation: '9', session_id: session, session_generation: generation, command: { type: 'clipboard_paste_text', transfer_id: transferId } }));
}
function closeProfile(observer, requestId, session, generation = '7') {
  observer.pushText('out', JSON.stringify({ request_id: requestId, gateway_epoch: EPOCH, lease_generation: '9', session_id: session, session_generation: generation, command: { type: 'close_session' } }));
  observer.pushText('in', JSON.stringify({ request_id: requestId, gateway_epoch: EPOCH, lease_generation: '9', result: { type: 'session_closed' } }));
}
function twoProfileObserver() {
  const connectionB = '74';
  const value = createClipboardObserver({ profiles: [
    { connectionId: CONNECTION, pasteMarker: 'CONMAN_PROFILE_A_PASTE_20261010', remoteMarker: 'CONMAN_PROFILE_A_REMOTE_20261010' },
    { connectionId: connectionB, pasteMarker: 'CONMAN_PROFILE_B_PASTE_20261010', remoteMarker: 'CONMAN_PROFILE_B_REMOTE_20261010' },
  ] });
  value.socketCreated('ws1', `${ORIGIN}/api/v1/ws`, ORIGIN); value.socketHandshake('ws1', 101);
  value.pushText('out', JSON.stringify({ ticket: 'a'.repeat(64), build_id: 'build', schema: 2 }));
  value.pushText('in', JSON.stringify({ bootstrap: { build_id: 'build', schema: 2, gateway_epoch: EPOCH, lease_generation: '9', workspace_transfer_id: '66666666-6666-4666-8666-666666666666', capabilities: ['rdp', 'text_clipboard', 'quick_connect_password'], sessions: [], control_state: 'controlled_by_this_browser', limits: { max_clipboard_bytes: 1024 * 1024 } } }));
  openProfile(value, { connectionId: CONNECTION, sessionId: SESSION, generation: '7', requestId: '88888888-8888-4888-8888-888888888881' });
  openProfile(value, { connectionId: connectionB, sessionId: SESSION_B, generation: '11', requestId: '88888888-8888-4888-8888-888888888882' });
  return { value, keyA: `${SESSION}/7`, keyB: `${SESSION_B}/11`, connectionB };
}
function ready(observer, { requestId = REQUEST, transferId = PASTE_TRANSFER, session = SESSION, generation = '7', epoch = EPOCH, lease = '9' } = {}) {
  observer.pushText('in', JSON.stringify({ gateway_epoch: epoch, lease_generation: lease, notification: { type: 'clipboard_upload_ready', request_id: requestId, transfer_id: transferId, session_id: session, session_generation: generation } }));
}
function offer(observer, { transferId = REMOTE_TRANSFER, revision = '1', session = SESSION, generation = '7', epoch = EPOCH, lease = '9' } = {}) {
  observer.pushText('in', JSON.stringify({ gateway_epoch: epoch, lease_generation: lease, notification: { type: 'remote_clipboard_offered_text', transfer_id: transferId, revision, session_id: session, session_generation: generation } }));
}
function record({ kind = 3, flag = 1, sequence, transferId, bytes = Buffer.alloc(0), index = 0, count = 1, total = bytes.length, epoch = EPOCH }) {
  const out = Buffer.alloc(60 + bytes.length); out.write('CMW2'); out[4] = kind; out[5] = flag; out.writeUInt16LE(60, 6); out.writeUInt32LE(bytes.length, 8); out.writeUInt32LE(sequence, 12);
  Buffer.from(epoch.replaceAll('-', ''), 'hex').copy(out, 16); Buffer.from(transferId.replaceAll('-', ''), 'hex').copy(out, 32); out.writeUInt32LE(index, 48); out.writeUInt32LE(count, 52); out.writeUInt32LE(flag === 0 || flag === 1 ? total : 0, 56); if (flag === 2 || flag === 4) { out.writeUInt32LE(0, 48); out.writeUInt32LE(0, 52); } bytes.copy(out, 60); return out;
}
function accepted(observer, { requestId = REQUEST, sequence = '42', epoch = EPOCH, lease = '9' } = {}) {
  observer.pushText('in', JSON.stringify({ request_id: requestId, gateway_epoch: epoch, lease_generation: lease, result: { type: 'clipboard_accepted', sequence } }));
}
function sessionInput(observer, requestId, { session = SESSION, generation = '7', epoch = EPOCH, lease = '9' } = {}) {
  observer.pushText('out', JSON.stringify({ request_id: requestId, gateway_epoch: epoch, lease_generation: lease, session_id: session, session_generation: generation, command: { type: 'session_input', input: { type: 'rdp', events: [{ type: 'key_down', key: { type: 'char', value: 'fixture-only' } }] } } }));
}
function sessionInputReply(observer, requestId, { epoch = EPOCH, lease = '9', error = null } = {}) {
  observer.pushText('in', JSON.stringify({ request_id: requestId, gateway_epoch: epoch, lease_generation: lease, ...(error ? { error } : { result: { type: 'session_input_accepted', sequence: '7' } }) }));
}

test('clipboard observer joins trusted paste request, upload-ready, exact transfer ACK and queue admission', () => {
  const value = observer(); value.armPaste(SESSION_KEY); command(value);
  ready(value);
  value.pushBinary('out', record({ sequence: 1, transferId: PASTE_TRANSFER, bytes: Buffer.from(PASTE_MARKER) }));
  value.pushBinary('in', record({ flag: 4, sequence: 1, transferId: PASTE_TRANSFER }));
  accepted(value);
  assert.equal(value.error, null);
  assert.equal(value.hasPasteAccepted(SESSION_KEY), true);
  assert.equal(pasteProof(value).matchesFixtureMarker, true);
  assert.deepEqual(sessionEvidence(value).paste, { sessionKey: SESSION_KEY, transferId: PASTE_TRANSFER, bytes: Buffer.byteLength(PASTE_MARKER), sha256: pasteProof(value).sha256, matchesFixtureMarker: true, complete: true, queueAdmission: true, serverAck: true });
  assert.equal(JSON.stringify(value.evidence).includes(PASTE_MARKER), false);
});

test('clipboard qualification ignores foreign SSH lifecycle/input while retaining the configured RDP proof', () => {
  const value = observer();
  const sshSession = '77777777-7777-4777-8777-777777777777';
  const sshOpenRequest = '88888888-8888-4888-8888-888888888889';
  value.pushText('out', JSON.stringify({ request_id: sshOpenRequest, gateway_epoch: EPOCH, lease_generation: '9', session_id: null, session_generation: null,
    command: { type: 'open_session', target: { type: 'saved', connection_id: '75' }, size: { cols: 80, rows: 24 } } }));
  value.pushText('in', JSON.stringify({ request_id: sshOpenRequest, gateway_epoch: EPOCH, lease_generation: '9', result: { type: 'session_opened', value: {
    id: sshSession, generation: '1', kind: 'ssh', status: { type: 'connected' }, rdp_resize_ready: false,
  } } }));
  value.pushText('in', notify({ type: 'session_changed', session_id: sshSession, session_generation: '1', status: { type: 'connected' } }));
  sessionInput(value, '88888888-8888-4888-8888-888888888891', { session: sshSession, generation: '1' });
  sessionInputReply(value, '88888888-8888-4888-8888-888888888891');
  assert.equal(value.error, null);

  const foreignPasteRequest = '99999999-9999-4999-8999-999999999980';
  const foreignPasteTransfer = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaa80';
  command(value, foreignPasteRequest, foreignPasteTransfer, sshSession, '1');
  ready(value, { requestId: foreignPasteRequest, transferId: foreignPasteTransfer, session: sshSession, generation: '1' });
  value.pushBinary('out', record({ sequence: 1, transferId: foreignPasteTransfer, bytes: Buffer.from('foreign paste') }));
  value.pushBinary('in', record({ flag: 4, sequence: 1, transferId: foreignPasteTransfer }));
  accepted(value, { requestId: foreignPasteRequest });

  const foreignPasteRequest2 = '99999999-9999-4999-8999-999999999981';
  const foreignPasteTransfer2 = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaa81';
  command(value, foreignPasteRequest2, foreignPasteTransfer2, sshSession, '1');
  ready(value, { requestId: foreignPasteRequest2, transferId: foreignPasteTransfer2, session: sshSession, generation: '1' });
  value.pushBinary('out', record({ sequence: 2, transferId: foreignPasteTransfer2, bytes: Buffer.from('foreign paste accepted first') }));
  accepted(value, { requestId: foreignPasteRequest2, sequence: '43' });
  value.pushBinary('in', record({ flag: 4, sequence: 2, transferId: foreignPasteTransfer2 }));

  for (let index = 0; index < 5; index++) {
    const foreignRemoteTransfer = `bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb${index}`;
    const sequence = index + 3;
    offer(value, { transferId: foreignRemoteTransfer, revision: String(index + 1), session: sshSession, generation: '1' });
    value.pushBinary('in', record({ sequence, transferId: foreignRemoteTransfer, bytes: Buffer.from('foreign remote text') }));
    value.pushBinary('out', record({ flag: 4, sequence, transferId: foreignRemoteTransfer }));
  }
  assert.equal(value.error, null);
  assert.equal(JSON.stringify(value.evidence).includes('foreign paste'), false);
  assert.equal(JSON.stringify(value.evidence).includes('foreign remote text'), false);

  const closeRequest = '88888888-8888-4888-8888-888888888890';
  value.pushText('out', JSON.stringify({ request_id: closeRequest, gateway_epoch: EPOCH, lease_generation: '9', session_id: sshSession, session_generation: '1', command: { type: 'close_session' } }));
  value.pushText('in', JSON.stringify({ request_id: closeRequest, gateway_epoch: EPOCH, lease_generation: '9', result: { type: 'session_closed' } }));

  value.armPaste(SESSION_KEY);
  const requestId = '99999999-9999-4999-8999-999999999990', transferId = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa0';
  command(value, requestId, transferId);
  ready(value, { requestId, transferId });
  value.pushBinary('out', record({ sequence: 8, transferId, bytes: Buffer.from(PASTE_MARKER) }));
  value.pushBinary('in', record({ flag: 4, sequence: 8, transferId }));
  accepted(value, { requestId });
  assert.equal(value.error, null);
  assert.equal(value.hasPasteAccepted(SESSION_KEY), true);
});

test('expected WebSocket close can be armed only after every configured RDP generation retires', () => {
  const premature = observer();
  assert.equal(premature.expectSocketCloseAfterRetirement(), false);
  assert.match(premature.error, /cannot be expected before all configured RDP sessions and transfers retire/);

  const retired = observer();
  closeProfile(retired, '88888888-8888-4888-8888-888888888892', SESSION, '7');
  assert.equal(retired.expectSocketCloseAfterRetirement(), true);
  retired.socketClosed('ws1');
  assert.equal(retired.error, null);
  retired.assertHealthy();

  const unexpected = observer();
  unexpected.socketClosed('ws1');
  assert.match(unexpected.error, /socket closed during qualification/);
});

test('A/B profile clipboard proofs stay session-bound and A pastes again after B closes', () => {
  const connectionB = '74';
  const pasteA = 'CONMAN_PROFILE_A_PASTE_20261010', remoteA = 'CONMAN_PROFILE_A_REMOTE_20261010';
  const pasteB = 'CONMAN_PROFILE_B_PASTE_20261010', remoteB = 'CONMAN_PROFILE_B_REMOTE_20261010';
  const value = createClipboardObserver({ profiles: [
    { connectionId: CONNECTION, pasteMarker: pasteA, remoteMarker: remoteA },
    { connectionId: connectionB, pasteMarker: pasteB, remoteMarker: remoteB },
  ] });
  value.socketCreated('ws1', `${ORIGIN}/api/v1/ws`, ORIGIN); value.socketHandshake('ws1', 101);
  value.pushText('out', JSON.stringify({ ticket: 'a'.repeat(64), build_id: 'build', schema: 2 }));
  value.pushText('in', JSON.stringify({ bootstrap: { build_id: 'build', schema: 2, gateway_epoch: EPOCH, lease_generation: '9', workspace_transfer_id: '66666666-6666-4666-8666-666666666666', capabilities: ['rdp', 'text_clipboard', 'quick_connect_password'], sessions: [], control_state: 'controlled_by_this_browser', limits: { max_clipboard_bytes: 1024 * 1024 } } }));
  const requestA = '88888888-8888-4888-8888-888888888881', requestB = '88888888-8888-4888-8888-888888888882';
  openProfile(value, { connectionId: CONNECTION, sessionId: SESSION, generation: '7', requestId: requestA });
  openProfile(value, { connectionId: connectionB, sessionId: SESSION_B, generation: '11', requestId: requestB });
  const keyA = `${SESSION}/7`, keyB = `${SESSION_B}/11`;
  assert.equal(value.sessionKeyForConnection(CONNECTION), keyA);
  assert.equal(value.sessionKeyForConnection(connectionB), keyB);

  const pasteA1 = '99999999-9999-4999-8999-999999999991', transferA1 = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1';
  value.armPaste(keyA); command(value, pasteA1, transferA1, SESSION, '7');
  ready(value, { requestId: pasteA1, transferId: transferA1, session: SESSION, generation: '7' });
  value.pushBinary('out', record({ sequence: 1, transferId: transferA1, bytes: Buffer.from(pasteA) }));
  value.pushBinary('in', record({ flag: 4, sequence: 1, transferId: transferA1 }));
  accepted(value, { requestId: pasteA1 });
  assert.equal(value.hasPasteAccepted(keyA), true);
  assert.equal(value.hasPasteAccepted(keyB), false);
  assert.equal(sessionEvidence(value, keyA).paste.sessionKey, keyA);
  assert.equal(sessionEvidence(value, keyB).paste, null);

  value.armRemoteCopy(keyA);
  const transferB1 = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb1';
  offer(value, { transferId: transferB1, revision: '1', session: SESSION_B, generation: '11' });
  value.pushBinary('in', record({ sequence: 2, transferId: transferB1, bytes: Buffer.from(remoteB) }));
  value.pushBinary('out', record({ flag: 4, sequence: 2, transferId: transferB1 }));
  assert.equal(value.hasRemoteTransferAcked(keyA), false, 'A arm cannot bind B offer/ACK');
  assert.equal(value.hasRemoteTransferAcked(keyB), false, 'B offer before B arm cannot qualify');

  value.armRemoteCopy(keyB);
  const transferB2 = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb2';
  offer(value, { transferId: transferB2, revision: '2', session: SESSION_B, generation: '11' });
  value.pushBinary('in', record({ sequence: 3, transferId: transferB2, bytes: Buffer.from(remoteB) }));
  value.pushBinary('out', record({ flag: 4, sequence: 3, transferId: transferB2 }));
  assert.equal(value.hasRemoteTransferAcked(keyB), true);
  assert.equal(value.hasRemoteTransferAcked(keyA), false);
  assert.equal(sessionEvidence(value, keyA).remote, null);
  assert.equal(sessionEvidence(value, keyB).remote.transferId, transferB2);

  closeProfile(value, '88888888-8888-4888-8888-888888888883', SESSION_B, '11');
  assert.equal(value.sessionKeyForConnection(connectionB), null);
  assert.equal(value.sessionKeyForOpenedConnection(connectionB), null);
  assert.equal(sessionEvidence(value, keyB).closed, true);
  const pasteA2 = '99999999-9999-4999-8999-999999999992', transferA2 = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa2';
  value.armPaste(keyA); command(value, pasteA2, transferA2, SESSION, '7');
  ready(value, { requestId: pasteA2, transferId: transferA2, session: SESSION, generation: '7' });
  value.pushBinary('out', record({ sequence: 4, transferId: transferA2, bytes: Buffer.from(pasteA) }));
  value.pushBinary('in', record({ flag: 4, sequence: 4, transferId: transferA2 }));
  accepted(value, { requestId: pasteA2 });
  assert.equal(value.error, null);
  assert.equal(value.hasPasteAccepted(keyA), true);
  assert.equal(sessionEvidence(value, keyA).paste.transferId, transferA2);

  command(value, '99999999-9999-4999-8999-999999999993', 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa3', SESSION_B, '11');
  assert.match(value.error, /session\/epoch\/lease binding invalid/);
  assert.equal(value.hasPasteAccepted(keyA), false, 'any stale/foreign operation invalidates qualification');
});

test('clipboard observer accepts one or two distinct profiles only', () => {
  assert.throws(() => createClipboardObserver({ profiles: [] }), /invalid clipboard qualification profiles/);
  assert.throws(() => createClipboardObserver({ profiles: [
    { connectionId: CONNECTION, pasteMarker: 'a', remoteMarker: 'b' },
    { connectionId: CONNECTION, pasteMarker: 'c', remoteMarker: 'd' },
  ] }), /duplicate/);
  assert.throws(() => createClipboardObserver({ profiles: [
    { connectionId: CONNECTION, pasteMarker: 'same', remoteMarker: 'different' },
    { connectionId: '74', pasteMarker: 'same', remoteMarker: 'another' },
  ] }), /invalid or duplicate/);
});

test('a correlated close permanently retires that generation and delayed transfers cannot mutate proof', () => {
  const connected = twoProfileObserver();
  closeProfile(connected.value, '88888888-8888-4888-8888-888888888883', SESSION_B, '11');
  connected.value.pushText('in', notify({ type: 'session_changed', session_id: SESSION_B, session_generation: '11', status: { type: 'connected' } }));
  assert.match(connected.value.error, /closed RDP session generation became connected again/);
  assert.equal(sessionEvidence(connected.value, connected.keyB).connected, false);
  assert.equal(connected.value.sessionKeyForConnection(connected.connectionB), null);

  const delayedData = twoProfileObserver();
  const bRequest = '99999999-9999-4999-8999-999999999981', bTransfer = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb1';
  delayedData.value.armPaste(delayedData.keyB); command(delayedData.value, bRequest, bTransfer, SESSION_B, '11');
  ready(delayedData.value, { requestId: bRequest, transferId: bTransfer, session: SESSION_B, generation: '11' });
  closeProfile(delayedData.value, '88888888-8888-4888-8888-888888888883', SESSION_B, '11');
  delayedData.value.pushBinary('out', record({ sequence: 1, transferId: bTransfer, bytes: Buffer.from('CONMAN_PROFILE_B_PASTE_20261010') }));
  assert.match(delayedData.value.error, /closed or stale session transfer/);
  assert.equal(sessionEvidence(delayedData.value, delayedData.keyB).paste, null);
  assert.equal(sessionEvidence(delayedData.value, delayedData.keyA).connected, true, 'closing B leaves A live until an invalid late frame fails the run');

  const delayedAck = twoProfileObserver();
  delayedAck.value.armPaste(delayedAck.keyB); command(delayedAck.value, bRequest, bTransfer, SESSION_B, '11');
  ready(delayedAck.value, { requestId: bRequest, transferId: bTransfer, session: SESSION_B, generation: '11' });
  delayedAck.value.pushBinary('out', record({ sequence: 1, transferId: bTransfer, bytes: Buffer.from('CONMAN_PROFILE_B_PASTE_20261010') }));
  closeProfile(delayedAck.value, '88888888-8888-4888-8888-888888888883', SESSION_B, '11');
  delayedAck.value.pushBinary('in', record({ flag: 4, sequence: 1, transferId: bTransfer }));
  assert.match(delayedAck.value.error, /closed\/stale transfer/);
  assert.equal(sessionEvidence(delayedAck.value, delayedAck.keyB).paste, null);
  assert.equal(delayedAck.value.hasPasteAccepted(delayedAck.keyB), false);
});

test('remote clipboard offer requires exact session generation, increasing revision, full text and browser ACK', () => {
  const value = observer(); value.armRemoteCopy(SESSION_KEY); offer(value);
  value.pushBinary('in', record({ sequence: 1, transferId: REMOTE_TRANSFER, bytes: Buffer.from(REMOTE_MARKER) }));
  value.pushBinary('out', record({ flag: 4, sequence: 1, transferId: REMOTE_TRANSFER }));
  assert.equal(value.error, null);
  assert.equal(hasRemoteTransferAcked(value, REMOTE_TRANSFER), true);
  assert.equal(remoteProof(value).matchesFixtureMarker, true);
  assert.deepEqual(sessionEvidence(value).remote, { sessionKey: SESSION_KEY, transferId: REMOTE_TRANSFER, revision: '1', bytes: Buffer.byteLength(REMOTE_MARKER), sha256: remoteProof(value).sha256, matchesFixtureMarker: true, complete: true, browserAck: true });
  assert.equal(JSON.stringify(value.evidence).includes(REMOTE_MARKER), false);
});

test('remote offer revisions must increase for each exact session offer', () => {
  const value = observer(); offer(value);
  offer(value, { transferId: '77777777-7777-4777-8777-777777777777', revision: '2' });
  assert.equal(value.error, null);
  assert.equal(sessionEvidence(value).counts.remoteOffers, 2);
});

test('ClipboardAccepted may precede WIRE ACK but cannot qualify until both arrive', () => {
  const value = observer(); value.armPaste(SESSION_KEY); command(value); ready(value);
  value.pushBinary('out', record({ sequence: 1, transferId: PASTE_TRANSFER, bytes: Buffer.from(PASTE_MARKER) }));
  accepted(value);
  assert.equal(value.hasPasteAccepted(SESSION_KEY), false);
  value.pushBinary('in', record({ flag: 4, sequence: 1, transferId: PASTE_TRANSFER }));
  assert.equal(value.hasPasteAccepted(SESSION_KEY), true);
});

test('max-roundtrip observes exact 1 MiB ASCII in both directions using four DATA records each', () => {
  const value = maxRoundtripObserver();
  assert.equal(value.maxClipboardBytes, 1024 * 1024);
  sessionOpened(value);
  const chunkSize = 256 * 1024, chunkCount = 4, total = chunkSize * chunkCount;
  const pushFourChunks = (direction, transferId, startingSequence) => {
    for (let index = 0; index < chunkCount; index++) {
      const payload = Buffer.alloc(chunkSize, 0x41);
      const bytes = record({ flag: index === chunkCount - 1 ? 1 : 0, sequence: startingSequence + index, transferId, bytes: payload, index, count: chunkCount, total });
      value.pushBinary(direction, bytes); bytes.fill(0); payload.fill(0);
    }
  };

  value.armPaste(SESSION_KEY); command(value); ready(value);
  pushFourChunks('out', PASTE_TRANSFER, 1);
  accepted(value);
  value.pushBinary('in', record({ flag: 4, sequence: 1, transferId: PASTE_TRANSFER }));
  assert.equal(value.hasPasteAccepted(SESSION_KEY), true);
  assert.equal(pasteProof(value)?.bytes, total);

  value.armRemoteCopy(SESSION_KEY); offer(value);
  pushFourChunks('in', REMOTE_TRANSFER, 2);
  value.pushBinary('out', record({ flag: 4, sequence: 5, transferId: REMOTE_TRANSFER }));
  assert.equal(value.hasRemoteTransferAcked(SESSION_KEY), true);
  assert.equal(remoteProof(value)?.bytes, total);
  assert.equal(sessionEvidence(value).counts.pasteDataRecords, 4);
  assert.equal(sessionEvidence(value).counts.remoteDataRecords, 4);
  assert.equal(pasteProof(value).payloadLabel, 'ascii_a_1mib');
  assert.equal(remoteProof(value).payloadLabel, 'ascii_a_1mib');
  assert.equal(pasteProof(value).sha256, remoteProof(value).sha256);
  assert.equal(JSON.stringify(value.evidence).includes('AAAAAAAA'), false);
  assert.equal(value.error, null);
});

test('max-roundtrip refuses any bootstrap clipboard cap other than exactly 1 MiB', () => {
  const value = maxRoundtripObserver(1024 * 1024 - 1);
  assert.match(value.error, /exact 1 MiB/);
  assert.equal(value.activeWs, null);
});

test('incomplete transfers and unaccepted paste never produce session proof', () => {
  const incompletePaste = observer(); incompletePaste.armPaste(SESSION_KEY); command(incompletePaste); ready(incompletePaste);
  const firstChunk = Buffer.alloc(256 * 1024, 65);
  incompletePaste.pushBinary('out', record({ flag: 0, sequence: 1, transferId: PASTE_TRANSFER, bytes: firstChunk, count: 2, total: firstChunk.length + 1 }));
  assert.equal(incompletePaste.error, null);
  assert.equal(incompletePaste.hasPasteAccepted(SESSION_KEY), false);

  const notAccepted = observer(); notAccepted.armPaste(SESSION_KEY); command(notAccepted); ready(notAccepted);
  notAccepted.pushBinary('out', record({ sequence: 1, transferId: PASTE_TRANSFER, bytes: Buffer.from(PASTE_MARKER) }));
  notAccepted.pushBinary('in', record({ flag: 4, sequence: 1, transferId: PASTE_TRANSFER }));
  assert.equal(notAccepted.hasPasteAccepted(SESSION_KEY), false, 'complete DATA and ACK still need correlated ClipboardAccepted');

  const missingRemoteAck = observer(); missingRemoteAck.armRemoteCopy(SESSION_KEY); offer(missingRemoteAck);
  missingRemoteAck.pushBinary('in', record({ sequence: 1, transferId: REMOTE_TRANSFER, bytes: Buffer.from(REMOTE_MARKER) }));
  assert.equal(missingRemoteAck.hasRemoteTransferAcked(SESSION_KEY), false);
});

test('multi-chunk remote clipboard text assembles reordered chunks and ACKs only after the full payload', () => {
  const marker = 'M'.repeat(300 * 1024 + 17);
  const value = createClipboardObserver({ profiles: [{ connectionId: CONNECTION, pasteMarker: 'paste', remoteMarker: marker }] });
  value.socketCreated('ws1', `${ORIGIN}/api/v1/ws`, ORIGIN); value.socketHandshake('ws1', 101);
  value.pushText('out', JSON.stringify({ ticket: 'a'.repeat(64), build_id: 'build', schema: 2 }));
  value.pushText('in', JSON.stringify({ bootstrap: { build_id: 'build', schema: 2, gateway_epoch: EPOCH, lease_generation: '9', workspace_transfer_id: '66666666-6666-4666-8666-666666666666', capabilities: ['text_clipboard', 'quick_connect_password'], sessions: [], control_state: 'controlled_by_this_browser', limits: { max_clipboard_bytes: 1024 * 1024 } } }));
  sessionOpened(value); value.armRemoteCopy(SESSION_KEY);
  offer(value);
  const bytes = Buffer.from(marker), chunkSize = 256 * 1024, total = bytes.length;
  const first = bytes.subarray(0, chunkSize), last = bytes.subarray(chunkSize);
  value.pushBinary('in', record({ flag: 1, sequence: 1, transferId: REMOTE_TRANSFER, bytes: last, index: 1, count: 2, total }));
  assert.equal(value.error, null); assert.equal(remoteProof(value), null);
  value.pushBinary('in', record({ flag: 0, sequence: 2, transferId: REMOTE_TRANSFER, bytes: first, index: 0, count: 2, total }));
  assert.equal(value.error, null); assert.equal(remoteProof(value).matchesFixtureMarker, true);
  value.pushBinary('out', record({ flag: 4, sequence: 1, transferId: REMOTE_TRANSFER }));
  assert.equal(hasRemoteTransferAcked(value, REMOTE_TRANSFER), true);
});

test('clipboard upload DATA before exact ready grant fails closed', () => {
  const value = observer(); command(value);
  value.pushBinary('out', record({ sequence: 1, transferId: PASTE_TRANSFER, bytes: Buffer.from(PASTE_MARKER) }));
  assert.match(value.error, /before its exact ready grant/);
  assert.equal(pasteProof(value), null);
});

test('clipboard upload-ready must match the original request, transfer, session, generation, epoch and lease', () => {
  for (const fields of [
    { requestId: '77777777-7777-4777-8777-777777777777' },
    { transferId: '77777777-7777-4777-8777-777777777777' },
    { session: '77777777-7777-4777-8777-777777777777' },
    { generation: '8' },
    { epoch: '77777777-7777-4777-8777-777777777777' },
    { lease: '10' },
  ]) {
    const value = observer(); command(value); ready(value, fields);
    assert.match(value.error, /upload-ready correlation invalid/);
  }
});

test('clipboard command rejects disconnected, wrong-session, stale-epoch and stale-lease requests', () => {
  for (const fields of [
    { session: '77777777-7777-4777-8777-777777777777' },
    { generation: '8' },
  ]) {
    const value = observer(); command(value, REQUEST, PASTE_TRANSFER, fields.session ?? SESSION, fields.generation ?? '7');
    assert.match(value.error, /request session\/epoch\/lease binding invalid/);
  }
  for (const outer of [{ gateway_epoch: '77777777-7777-4777-8777-777777777777' }, { lease_generation: '10' }]) {
    const value = observer();
    value.pushText('out', JSON.stringify({ request_id: REQUEST, gateway_epoch: outer.gateway_epoch ?? EPOCH, lease_generation: outer.lease_generation ?? '9', session_id: SESSION, session_generation: '7', command: { type: 'clipboard_paste_text', transfer_id: PASTE_TRANSFER } }));
    assert.match(value.error, /request session\/epoch\/lease binding invalid/);
  }
});

test('remote offer rejects stale generation, stale session, old revision and duplicate transfer', () => {
  for (const fields of [{ generation: '8' }, { session: '77777777-7777-4777-8777-777777777777' }]) {
    const value = observer(); offer(value, fields); assert.match(value.error, /offer session\/revision identity invalid/);
  }
  const stale = observer(); offer(stale, { revision: '0' }); assert.match(stale.error, /offer session\/revision identity invalid/);
  const duplicate = observer(); offer(duplicate); offer(duplicate); assert.match(duplicate.error, /revision or bound invalid/);
});

test('clipboard paste is rejected when workspace control is not held', () => {
  const value = createClipboardObserver({ profiles: [{ connectionId: CONNECTION, pasteMarker: PASTE_MARKER, remoteMarker: REMOTE_MARKER }] });
  value.socketCreated('ws1', `${ORIGIN}/api/v1/ws`, ORIGIN); value.socketHandshake('ws1', 101);
  value.pushText('out', JSON.stringify({ ticket: 'a'.repeat(64), build_id: 'build', schema: 2 }));
  value.pushText('in', JSON.stringify({ bootstrap: { build_id: 'build', schema: 2, gateway_epoch: EPOCH, lease_generation: '9', workspace_transfer_id: '66666666-6666-4666-8666-666666666666', capabilities: ['text_clipboard', 'quick_connect_password'], sessions: [], control_state: 'read_only_other_browser', limits: { max_clipboard_bytes: 1048576 } } }));
  sessionOpened(value);
  command(value); assert.match(value.error, /session\/epoch\/lease binding invalid/);
});

test('remote clipboard DATA cannot arrive without a preceding offer or use another transfer ID', () => {
  const noOffer = observer(); noOffer.pushBinary('in', record({ sequence: 1, transferId: REMOTE_TRANSFER, bytes: Buffer.from(REMOTE_MARKER) })); assert.match(noOffer.error, /no preceding remote offer/);
  const wrongId = observer(); offer(wrongId); wrongId.pushBinary('in', record({ sequence: 1, transferId: PASTE_TRANSFER, bytes: Buffer.from(REMOTE_MARKER) })); assert.match(wrongId.error, /no preceding remote offer/);
});

test('valid preexisting clipboard text is protocol-checked but only the armed copy offer qualifies', () => {
  const value = observer();
  offer(value, { revision: '1' });
  value.pushBinary('in', record({ sequence: 1, transferId: REMOTE_TRANSFER, bytes: Buffer.from('old Windows clipboard text') }));
  value.pushBinary('out', record({ flag: 4, sequence: 1, transferId: REMOTE_TRANSFER }));
  assert.equal(value.error, null);
  assert.equal(remoteProof(value), null);

  value.armRemoteCopy(SESSION_KEY);
  const transferId = '77777777-7777-4777-8777-777777777777';
  offer(value, { transferId, revision: '2' });
  value.pushBinary('in', record({ sequence: 2, transferId, bytes: Buffer.from(REMOTE_MARKER) }));
  value.pushBinary('out', record({ flag: 4, sequence: 2, transferId }));
  assert.equal(value.error, null);
  assert.equal(remoteProof(value).matchesFixtureMarker, true);
  assert.equal(remoteProof(value).transferId, transferId);
  assert.equal(hasRemoteTransferAcked(value, transferId), true);
  assert.equal(hasRemoteTransferAcked(value, REMOTE_TRANSFER), false);
});

test('a pre-arm offer whose DATA is delayed until after arming cannot qualify', () => {
  const value = observer();
  offer(value, { revision: '1' });
  value.armRemoteCopy(SESSION_KEY);
  value.pushBinary('in', record({ sequence: 1, transferId: REMOTE_TRANSFER, bytes: Buffer.from(REMOTE_MARKER) }));
  value.pushBinary('out', record({ flag: 4, sequence: 1, transferId: REMOTE_TRANSFER }));
  assert.equal(value.error, null);
  assert.equal(remoteProof(value), null);
  assert.equal(hasRemoteTransferAcked(value, REMOTE_TRANSFER), false);

  const nextTransferId = '77777777-7777-4777-8777-777777777777';
  offer(value, { transferId: nextTransferId, revision: '2' });
  value.pushBinary('in', record({ sequence: 2, transferId: nextTransferId, bytes: Buffer.from(REMOTE_MARKER) }));
  value.pushBinary('out', record({ flag: 4, sequence: 2, transferId: nextTransferId }));
  assert.equal(value.error, null);
  assert.equal(hasRemoteTransferAcked(value, nextTransferId), true);
});

test('ClipboardAccepted correlates by exact original request and validates its queue sequence', () => {
  const unrelated = observer(); command(unrelated); ready(unrelated); accepted(unrelated, { requestId: '77777777-7777-4777-8777-777777777777' });
  assert.equal(unrelated.error, null); assert.equal(unrelated.hasPasteAccepted(SESSION_KEY), false);
  for (const fields of [{ sequence: 'bad' }, { epoch: '77777777-7777-4777-8777-777777777777' }, { lease: '10' }]) {
    const value = observer(); command(value); ready(value); accepted(value, fields); assert.match(value.error, /ClipboardAccepted correlation invalid/);
  }
});

test('session input diagnostics correlate exact session authority, retire replies, and retain only bounded enums', () => {
  let now = 10;
  const value = createClipboardObserver({ profiles: [{ connectionId: CONNECTION, pasteMarker: PASTE_MARKER, remoteMarker: REMOTE_MARKER }], clock: () => now });
  value.socketCreated('ws1', `${ORIGIN}/api/v1/ws`, ORIGIN);
  value.socketHandshake('ws1', 101);
  value.pushText('out', JSON.stringify({ ticket: 'a'.repeat(64), build_id: 'build', schema: 2 }));
  value.pushText('in', JSON.stringify({ bootstrap: { build_id: 'build', schema: 2, gateway_epoch: EPOCH, lease_generation: '9', workspace_transfer_id: '66666666-6666-4666-8666-666666666666', capabilities: ['rdp', 'text_clipboard', 'quick_connect_password'], sessions: [], control_state: 'controlled_by_this_browser', limits: { max_clipboard_bytes: 1024 * 1024 } } }));
  sessionOpened(value);

  sessionInput(value, INPUT_REQUEST);
  const foreignSession = '77777777-7777-4777-8777-777777777778';
  value.pushText('in', notify({ type: 'session_changed', session_id: foreignSession, session_generation: '1', status: { type: 'connected' } }));
  sessionInput(value, '77777777-7777-4777-8777-777777777777', { session: foreignSession, generation: '1' });
  assert.equal(sessionEvidence(value).counts.sessionInputSent, 1);
  assert.equal(sessionEvidence(value).counts.sessionInputReplied, 0);
  assert.equal(sessionEvidence(value).counts.sessionInputAccepted, 0);
  assert.equal(sessionEvidence(value).counts.sessionInputRejected, 0);
  assert.equal(sessionEvidence(value).sessionInput.outstanding, 1);
  assert.equal(sessionEvidence(value).sessionInput.peakOutstanding, 1);

  sessionInputReply(value, INPUT_REQUEST, { lease: '10' });
  assert.equal(sessionEvidence(value).counts.sessionInputCorrelationMismatches, 1);
  assert.equal(sessionEvidence(value).sessionInput.outstanding, 1);
  now = 42.125;
  sessionInputReply(value, INPUT_REQUEST);
  assert.equal(sessionEvidence(value).counts.sessionInputReplied, 1);
  assert.equal(sessionEvidence(value).counts.sessionInputAccepted, 1);
  assert.equal(sessionEvidence(value).sessionInput.outstanding, 0);
  assert.equal(sessionEvidence(value).sessionInput.maxRttMs, 32.125);

  sessionInput(value, REJECTED_INPUT_REQUEST);
  sessionInputReply(value, REJECTED_INPUT_REQUEST, { error: { code: 'queue_full', message: 'sensitive text is never retained' } });
  assert.equal(sessionEvidence(value).counts.sessionInputReplied, 2);
  assert.equal(sessionEvidence(value).counts.sessionInputRejected, 1);
  assert.deepEqual(sessionEvidence(value).sessionInput.errorCodes, { queue_full: 1 });
  assert.equal(sessionEvidence(value).sessionInput.outstanding, 0);
  assert.equal(JSON.stringify(value.evidence).includes('sensitive text'), false);
  assert.equal(JSON.stringify(value.evidence).includes('fixture-only'), false);
  assert.equal(value.error, null);
});

test('session input diagnostics cap retained correlation identities at 128', () => {
  const value = observer();
  for (let index = 0; index < 129; index++) {
    const requestId = `33333333-3333-4333-8333-${(BigInt(index) + 1000n).toString(16).padStart(12, '0')}`;
    sessionInput(value, requestId);
  }
  assert.equal(sessionEvidence(value).counts.sessionInputSent, 128);
  assert.equal(sessionEvidence(value).counts.sessionInputUntracked, 1);
  assert.equal(sessionEvidence(value).sessionInput.outstanding, 128);
  assert.equal(sessionEvidence(value).sessionInput.peakOutstanding, 128);
  assert.equal(JSON.stringify(value.evidence).includes('33333333-'), false);
});

test('clipboard record validation rejects duplicate ACK, early ACK, malformed UTF-8, wrong marker and bound overflow', () => {
  const early = observer(); offer(early); early.pushBinary('out', record({ flag: 4, sequence: 1, transferId: REMOTE_TRANSFER })); assert.match(early.error, /ACK preceded complete DATA/);
  const duplicate = observer(); offer(duplicate); duplicate.pushBinary('in', record({ sequence: 1, transferId: REMOTE_TRANSFER, bytes: Buffer.from(REMOTE_MARKER) })); duplicate.pushBinary('out', record({ flag: 4, sequence: 1, transferId: REMOTE_TRANSFER })); duplicate.pushBinary('out', record({ flag: 4, sequence: 2, transferId: REMOTE_TRANSFER })); assert.match(duplicate.error, /ACK preceded complete DATA or was duplicated/);
  const utf8 = observer(); offer(utf8); utf8.pushBinary('in', record({ sequence: 1, transferId: REMOTE_TRANSFER, bytes: Buffer.from([0xff]) })); assert.match(utf8.error, /valid UTF-8/);
  const mismatch = observer(); mismatch.armRemoteCopy(SESSION_KEY); offer(mismatch); mismatch.pushBinary('in', record({ sequence: 1, transferId: REMOTE_TRANSFER, bytes: Buffer.from('unexpected') })); assert.match(mismatch.error, /armed remote clipboard offer.*fixture marker/);
  const nul = observer(); offer(nul); nul.pushBinary('in', record({ sequence: 1, transferId: REMOTE_TRANSFER, bytes: Buffer.from('text\0tail') })); assert.match(nul.error, /NUL/);
  const bounded = createClipboardObserver({ profiles: [{ connectionId: CONNECTION, pasteMarker: 'x', remoteMarker: 'y' }], maxBytes: 1 });
  bounded.socketCreated('ws1', `${ORIGIN}/api/v1/ws`, ORIGIN); bounded.socketHandshake('ws1', 101); bounded.pushText('out', JSON.stringify({ ticket: 'a'.repeat(64), build_id: 'build', schema: 2 }));
  bounded.pushText('in', JSON.stringify({ bootstrap: { build_id: 'build', schema: 2, gateway_epoch: EPOCH, lease_generation: '9', workspace_transfer_id: '66666666-6666-4666-8666-666666666666', capabilities: ['text_clipboard', 'quick_connect_password'], sessions: [], control_state: 'controlled_by_this_browser', limits: { max_clipboard_bytes: 1048576 } } }));
  sessionOpened(bounded); command(bounded); ready(bounded);
  bounded.pushBinary('out', record({ sequence: 1, transferId: PASTE_TRANSFER, bytes: Buffer.from('xx') })); assert.match(bounded.error, /capability byte limit/);
});


test('certificate acceptance follows an opened connecting session before connected state', () => {
  const value = observer({ sessionStatus: 'connecting' });
  assert.equal(value.sessionKeyForOpenedConnection(CONNECTION), SESSION_KEY);
  assert.equal(value.sessionKeyForConnection(CONNECTION), null);
  assert.throws(() => value.armPaste(SESSION_KEY), /live controlled session/);
  value.pushText('in', notify({ type: 'challenge_issued', challenge: { challenge_id: CHALLENGE, session_id: SESSION, session_generation: '7', remaining_ms: 120000, kind: { type: 'rdp_certificate' } } }));
  assert.equal(sessionEvidence(value)?.certificatePending, true);
  value.pushText('out', JSON.stringify({ request_id: CHALLENGE_REQUEST, gateway_epoch: EPOCH, lease_generation: '9', session_id: SESSION, session_generation: '7', command: { type: 'respond_challenge', challenge_id: CHALLENGE, response: { type: 'accept_rdp_certificate' } } }));
  value.pushText('in', JSON.stringify({ request_id: CHALLENGE_REQUEST, gateway_epoch: EPOCH, lease_generation: '9', result: { type: 'challenge_responded' } }));
  assert.equal(value.error, null);
  assert.equal(sessionEvidence(value)?.certificatePending, false);
  assert.equal(sessionEvidence(value)?.certificateAccepted, true);
  assert.equal(sessionEvidence(value).counts.certificateAccepted, 1);
  assert.equal(sessionEvidence(value).connected, false);
  assert.equal(value.sessionKeyForConnection(CONNECTION), null);
  value.pushText('in', notify({ type: 'session_changed', session_id: SESSION, session_generation: '7', status: { type: 'connected' } }));
  assert.equal(value.error, null);
  assert.equal(sessionEvidence(value).connected, true);
  assert.equal(value.sessionKeyForConnection(CONNECTION), SESSION_KEY);
  assert.doesNotThrow(() => value.armPaste(SESSION_KEY));
});

test('challenge reply arriving after exact session close is rejected and never counted as accepted', () => {
  const value = observer({ sessionStatus: 'connecting' });
  value.pushText('in', notify({ type: 'challenge_issued', challenge: { challenge_id: CHALLENGE, session_id: SESSION, session_generation: '7', remaining_ms: 120000, kind: { type: 'rdp_certificate' } } }));
  value.pushText('out', JSON.stringify({ request_id: CHALLENGE_REQUEST, gateway_epoch: EPOCH, lease_generation: '9', session_id: SESSION, session_generation: '7', command: { type: 'respond_challenge', challenge_id: CHALLENGE, response: { type: 'accept_rdp_certificate' } } }));
  closeProfile(value, '88888888-8888-4888-8888-888888888883', SESSION);
  value.pushText('in', JSON.stringify({ request_id: CHALLENGE_REQUEST, gateway_epoch: EPOCH, lease_generation: '9', result: { type: 'challenge_responded' } }));
  assert.match(value.error, /live-session ChallengeResponded/);
  assert.equal(sessionEvidence(value)?.certificateAccepted, false);
  assert.equal(sessionEvidence(value).counts.certificateAccepted, 0);
});

test('challenge issued for a stale session and accept commands for the wrong generation cannot qualify', () => {
  const stale = observer();
  stale.pushText('in', notify({ type: 'challenge_issued', challenge: { challenge_id: CHALLENGE, session_id: '77777777-7777-4777-8777-777777777777', session_generation: '7', remaining_ms: 120000, kind: { type: 'rdp_certificate' } } }));
  assert.equal(sessionEvidence(stale)?.certificatePending, false);
  assert.equal(sessionEvidence(stale).counts.certificateChallenges, 0);

  const wrongGeneration = observer();
  wrongGeneration.pushText('in', notify({ type: 'challenge_issued', challenge: { challenge_id: CHALLENGE, session_id: SESSION, session_generation: '7', remaining_ms: 120000, kind: { type: 'rdp_certificate' } } }));
  wrongGeneration.pushText('out', JSON.stringify({ request_id: CHALLENGE_REQUEST, gateway_epoch: EPOCH, lease_generation: '9', session_id: SESSION, session_generation: '8', command: { type: 'respond_challenge', challenge_id: CHALLENGE, response: { type: 'accept_rdp_certificate' } } }));
  assert.match(wrongGeneration.error, /exact session generation/);
});

test('clipboard observer requires authenticated same-origin WIRE2 and TextClipboard capability', () => {
  const wrongOrigin = createClipboardObserver({ profiles: [{ connectionId: CONNECTION, pasteMarker: 'x', remoteMarker: 'y' }] });
  assert.equal(wrongOrigin.socketCreated('ws1', 'wss://evil.invalid/api/v1/ws', ORIGIN), false);
  const noCapability = createClipboardObserver({ profiles: [{ connectionId: CONNECTION, pasteMarker: 'x', remoteMarker: 'y' }] });
  noCapability.socketCreated('ws1', `${ORIGIN}/api/v1/ws`, ORIGIN); noCapability.socketHandshake('ws1', 101); noCapability.pushText('out', JSON.stringify({ ticket: 'a'.repeat(64), build_id: 'build', schema: 2 }));
  noCapability.pushText('in', JSON.stringify({ bootstrap: { build_id: 'build', schema: 2, gateway_epoch: EPOCH, lease_generation: '9', workspace_transfer_id: '66666666-6666-4666-8666-666666666666', capabilities: ['rdp'], sessions: [], control_state: 'controlled_by_this_browser', limits: { max_clipboard_bytes: 1048576 } } }));
  assert.equal(noCapability.activeWs, null);
});

test('observer evidence keeps secret-bearing unknown input out of the pre-registered profile report', () => {
  const secret = 'fixture-secret-observer-input-91';
  const value = observer();
  value.pushBinary(secret, Buffer.from(secret));
  assert.match(value.error, /direction invalid/);
  assert.equal(value.evidence.profiles.length, 1);
  assert.equal(value.evidence.observerError, 'clipboard_wire_observer_rejected');
  assert.equal(JSON.stringify(value.evidence).includes(secret), false);
  assert.equal(safeClipboardObserverErrorCode(secret), 'clipboard_observer_rejected');
  assert.equal(safeClipboardObserverErrorCode(null), null);
  assert.equal(JSON.stringify({ observerError: safeClipboardObserverErrorCode(secret) }).includes(secret), false);
});
