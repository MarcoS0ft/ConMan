import assert from 'node:assert/strict';
import test from 'node:test';
import { Cdp, createWebSocketTransportGate, observeWire, webSocketOrigin } from './browser-ssh-e2e.mjs';

const MARKER = 'P13MARKER';
const EPOCH = '49d2f963-2bc2-4b47-95f0-7dce77e973f0';
const SESSION_A = '00000000-0000-4000-8000-00000000000a';
const SESSION_B = '00000000-0000-4000-8000-00000000000b';
const TRANSFER_B = '0000000000004000800000000000000b';

function commandEnvelope(requestId, command, sessionId = null, sessionGeneration = null, expectedRevision = null, idempotencyId = null) {
  return {
    request_id: requestId,
    gateway_epoch: EPOCH,
    lease_generation: '3',
    session_id: sessionId,
    session_generation: sessionGeneration,
    expected_revision: expectedRevision,
    idempotency_id: idempotencyId,
    command,
  };
}

function replyEnvelope(requestId, result) {
  return { request_id: requestId, gateway_epoch: EPOCH, lease_generation: '3', result, error: null };
}

function notificationEnvelope(notification) {
  return { gateway_epoch: EPOCH, lease_generation: '3', notification };
}

function connectionDto(id, name) {
  return {
    id: String(id), group_id: null, name, kind: 'ssh',
    settings: { type: 'ssh', value: { host: '127.0.0.1', port: 54181, username: 'fixture-user', auth_method: { method: 'agent' } } },
    credential_source: null, sort: '0', created_at: '0', updated_at: '0',
  };
}

function cmw2({ kind, flag, id, body = Buffer.alloc(0), seq = 0, index = 0, count = 0, total = 0 }) {
  const header = Buffer.alloc(60);
  header.write('CMW2', 0, 'ascii');
  header[4] = kind;
  header[5] = flag;
  header.writeUInt16LE(60, 6);
  header.writeUInt32LE(body.length, 8);
  header.writeUInt32LE(seq, 12);
  Buffer.from(EPOCH.replaceAll('-', ''), 'hex').copy(header, 16);
  Buffer.from(id, 'hex').copy(header, 32);
  header.writeUInt32LE(index, 48);
  header.writeUInt32LE(count, 52);
  header.writeUInt32LE(total, 56);
  return Buffer.concat([header, body]).toString('base64');
}

function terminalMarkerSnapshot(marker) {
  const header = Buffer.alloc(40);
  header.write('CMTS', 0, 'ascii');
  header.writeUInt16LE(2, 4);
  header.writeUInt16LE(1, 6);
  header.writeUInt16LE(marker.length, 8);
  header.writeUInt16LE(0, 10);
  header.writeUInt16LE(0, 12);
  header[14] = 0;
  header[15] = 0;
  header.writeUInt32LE(1, 16);
  header.writeUInt32LE(1, 20);
  header.writeUInt32LE(marker.length, 24);
  header.writeBigUInt64LE(1n, 32);
  const cells = [];
  for (const char of marker) {
    const cell = Buffer.alloc(15);
    cell[10] = 1;
    cell.writeUInt16LE(1, 12);
    cell[14] = char.charCodeAt(0);
    cells.push(cell);
  }
  return Buffer.concat([header, ...cells]);
}

function terminalSnapshot({ rows, cols, textRows = [], scrollbackLen = rows, scrollOffset = 0 }) {
  const header = Buffer.alloc(40);
  header.write('CMTS', 0, 'ascii'); header.writeUInt16LE(2, 4);
  header.writeUInt16LE(rows, 6); header.writeUInt16LE(cols, 8);
  header.writeUInt16LE(0, 10); header.writeUInt16LE(0, 12);
  header.writeUInt32LE(scrollbackLen, 16); header.writeUInt32LE(scrollOffset, 20);
  header.writeUInt32LE(rows * cols, 24);
  header.writeBigUInt64LE(1n, 32);
  const cells = [];
  for (let row = 0; row < rows; row++) {
    const value = [...(textRows[row] ?? '')].slice(0, cols);
    for (let col = 0; col < cols; col++) {
      const cell = Buffer.alloc(15);
      const grapheme = value[col] ?? ' ';
      cell[10] = 1; cell.writeUInt16LE(Buffer.byteLength(grapheme), 12);
      Buffer.from(grapheme).copy(cell, 14); cells.push(cell);
    }
  }
  return Buffer.concat([header, ...cells]);
}

function sendTerminalSurface(wire, sessionId, generation, transferHex, sequence, snapshot) {
  const transferUuid = `${transferHex.slice(0, 8)}-${transferHex.slice(8, 12)}-${transferHex.slice(12, 16)}-${transferHex.slice(16, 20)}-${transferHex.slice(20)}`;
  wire.pushText('in', JSON.stringify(notificationEnvelope({
    type: 'terminal_surface', transfer_id: transferUuid, session_id: sessionId,
    session_generation: generation, surface_sequence: String(sequence),
  })));
  wire.push('in', cmw2({ kind: 8, flag: 1, id: transferHex, body: snapshot, count: 1, total: snapshot.length }), MARKER);
  wire.push('out', cmw2({ kind: 8, flag: 4, id: transferHex }), MARKER);
}

function setupSavedTarget(wire, openRequest = 'open-target') {
  wire.profileName = MARKER;
  wire.pushText('out', JSON.stringify(commandEnvelope('save-profile', {
    type: 'mutate', operation: { type: 'upsert_connection', value: connectionDto('0', MARKER), secret_intent: { type: 'keep' } },
  })));
  wire.pushText('in', JSON.stringify(replyEnvelope('save-profile', {
    type: 'mutation_committed', revision: '2', result: { type: 'connection_id', id: '77' },
  })));
  const workspace = Buffer.from(JSON.stringify({ workspace: { revision: '2', connections: [connectionDto('77', MARKER)], groups: [], credentials: [], credential_folders: [] } }));
  wire.push('in', cmw2({ kind: 7, flag: 1, id: '00000000000040008000000000000001', body: workspace, count: 1, total: workspace.length }), MARKER);
  wire.pushText('out', JSON.stringify(commandEnvelope(openRequest, { type: 'open_session', target: { type: 'saved', connection_id: '77' }, size: { rows: 24, cols: 80 } })));
  wire.pushText('in', JSON.stringify(replyEnvelope(openRequest, { type: 'session_opened', value: { id: SESSION_A, generation: '1', kind: 'ssh', status: { type: 'connecting' } } })));
  return wire.targetSessionKey;
}

function issueHostChallenge(wire, sessionId, challengeId) {
  wire.pushText('in', JSON.stringify(notificationEnvelope({
    type: 'challenge_issued',
    challenge: {
      challenge_id: challengeId,
      session_id: sessionId,
      session_generation: '1',
      remaining_ms: 120000,
      kind: { type: 'ssh_host', host: '127.0.0.1', fingerprint: 'SHA256:observer-test', changed: false },
    },
  })));
}

function acceptHostChallenge(wire, challengeId, sessionId) {
  wire.pushText('out', JSON.stringify(commandEnvelope('00000000-0000-4000-8000-000000000099', {
    type: 'respond_challenge',
    challenge_id: challengeId,
    response: { type: 'accept_ssh_host_key' },
  }, sessionId, '1')));
}

test('observer rejects cross-session challenge and terminal-marker evidence', () => {
  const wire = observeWire();
  wire.profileName = MARKER;
  wire.pushText('out', JSON.stringify(commandEnvelope('00000000-0000-4000-8000-000000000011', {
    type: 'mutate', operation: {
      type: 'upsert_connection', value: connectionDto('0', MARKER), secret_intent: { type: 'keep' },
    },
  }, null, null, '1', '00000000-0000-4000-8000-000000000014')));
  wire.pushText('in', JSON.stringify(replyEnvelope('00000000-0000-4000-8000-000000000011', {
    type: 'mutation_committed', revision: '2', result: { type: 'connection_id', id: '77' },
  })));
  const workspace = Buffer.from(JSON.stringify({ workspace: {
    revision: '2', connections: [connectionDto('77', MARKER)], groups: [], credentials: [], credential_folders: [],
  } }));
  wire.push('in', cmw2({ kind: 7, flag: 1, id: '00000000000040008000000000000001', body: workspace, count: 1, total: workspace.length }), MARKER);
  wire.pushText('out', JSON.stringify(commandEnvelope('00000000-0000-4000-8000-000000000012', {
    type: 'open_session', target: { type: 'saved', connection_id: '77' }, size: { rows: 24, cols: 80 },
  })));
  wire.pushText('in', JSON.stringify(replyEnvelope('00000000-0000-4000-8000-000000000012', {
    type: 'session_opened', value: { id: SESSION_A, generation: '1', kind: 'ssh', status: { type: 'connecting' } },
  })));

  wire.pushText('out', JSON.stringify(commandEnvelope('00000000-0000-4000-8000-000000000013', {
    type: 'open_session', target: { type: 'saved', connection_id: '88' }, size: { rows: 24, cols: 80 },
  })));
  wire.pushText('in', JSON.stringify(replyEnvelope('00000000-0000-4000-8000-000000000013', {
    type: 'session_opened', value: { id: SESSION_B, generation: '1', kind: 'ssh', status: { type: 'connecting' } },
  })));
  issueHostChallenge(wire, SESSION_B, '00000000-0000-4000-8000-000000000021');
  acceptHostChallenge(wire, '00000000-0000-4000-8000-000000000021', SESSION_B);
  wire.pushText('in', JSON.stringify(notificationEnvelope({
    type: 'session_changed', session_id: SESSION_B, session_generation: '1', status: { type: 'connected' },
  })));
  wire.pushText('in', JSON.stringify(notificationEnvelope({
    type: 'terminal_surface', transfer_id: '00000000-0000-4000-8000-00000000000b',
    session_id: SESSION_B, session_generation: '1', surface_sequence: '1',
  })));

  const snapshot = terminalMarkerSnapshot(MARKER);
  wire.push('in', cmw2({ kind: 8, flag: 1, id: TRANSFER_B, body: snapshot, index: 0, count: 1, total: snapshot.length }), MARKER);
  wire.push('out', cmw2({ kind: 8, flag: 4, id: TRANSFER_B }), MARKER);

  assert.equal(wire.targetSessionKey, `${SESSION_A}:1`);
  assert.equal(wire.hasTargetChallenge(), false);
  assert.equal(wire.hasTargetChallengeAccepted(), false);
  assert.equal(wire.hasTargetConnected(), false);
  assert.equal(wire.hasTargetTerminalReady(), false);
  assert.equal(wire.hasTargetMarker(), false);
  assert.equal(wire.hasTargetMarkerAck(), false);
  assert.equal(wire.isProofReady(), false);
  assert.equal(wire.observerError, null);
});

test('observer keeps a two-chunk terminal transfer incomplete until its second chunk arrives', () => {
  const wire = observeWire();
  const transferId = '0000000000004000800000000000002b';
  const first = Buffer.alloc(64 * 1024, 0x41);
  const last = Buffer.from([0x42]);

  assert.doesNotThrow(() => wire.push('in', cmw2({
    kind: 8, flag: 0, id: transferId, body: first, index: 0, count: 2, total: first.length + last.length,
  }), MARKER));
  assert.equal(wire.observerError, null);
  assert.equal(wire.buffers, first.length, 'first chunk remains buffered while the transfer has a hole');
  assert.equal(wire.counts.targetTerminalTransfersReassembled, 0);

  assert.doesNotThrow(() => wire.push('in', cmw2({
    kind: 8, flag: 1, id: transferId, body: last, index: 1, count: 2, total: first.length + last.length,
  }), MARKER));
  assert.equal(wire.observerError, null);
  assert.equal(wire.buffers, 0, 'complete transfer releases its buffered bytes');
  assert.equal(wire.counts.targetTerminalTransfersReassembled, 0);
});

test('recovery control grant requires the exact request reply and a newer authoritative notification', () => {
  const wire = observeWire();
  const requestId = '00000000-0000-4000-8000-000000000041';
  wire.pushText('out', JSON.stringify(commandEnvelope(requestId, { type: 'request_control' })));
  wire.pushText('in', JSON.stringify({
    request_id: requestId,
    gateway_epoch: EPOCH,
    lease_generation: '4',
    result: { type: 'control_transfer_requested' },
    error: null,
  }));

  assert.equal(wire.recoveryControlEvidence.replyResult, 'control_transfer_requested');
  assert.equal(wire.hasRecoveryControlClaim(), false, 'the request result alone cannot grant browser authority');

  wire.pushText('in', JSON.stringify({
    gateway_epoch: EPOCH,
    lease_generation: '4',
    notification: { type: 'control_changed', control: 'controlled_by_this_browser' },
  }));

  assert.equal(wire.hasRecoveryControlClaim(), true);
  assert.deepEqual(wire.recoveryControlEvidence, {
    requestId,
    requestLeaseGeneration: '3',
    replyResult: 'control_transfer_requested',
    replyLeaseGeneration: '4',
    replyError: null,
    control: 'controlled_by_this_browser',
    controlLeaseGeneration: '4',
    observed: true,
  });
});

test('recovery control grant rejects a claim result without matching newer control state', () => {
  const wire = observeWire();
  const requestId = '00000000-0000-4000-8000-000000000042';
  wire.pushText('out', JSON.stringify(commandEnvelope(requestId, { type: 'request_control' })));
  wire.pushText('in', JSON.stringify({
    request_id: requestId,
    gateway_epoch: EPOCH,
    lease_generation: '4',
    result: { type: 'control_transfer_requested' },
    error: null,
  }));
  wire.pushText('in', JSON.stringify({
    gateway_epoch: EPOCH,
    lease_generation: '3',
    notification: { type: 'control_changed', control: 'controlled_by_this_browser' },
  }));

  assert.equal(wire.hasRecoveryControlClaim(), false, 'an old-generation notification cannot grant authority');
  assert.equal(wire.observerError, null);
});

test('recovery control notification may precede its correlated successful result', () => {
  const wire = observeWire();
  const requestId = '00000000-0000-4000-8000-000000000043';
  wire.pushText('out', JSON.stringify(commandEnvelope(requestId, { type: 'request_control' })));
  wire.pushText('in', JSON.stringify({
    gateway_epoch: EPOCH,
    lease_generation: '5',
    notification: { type: 'control_changed', control: 'controlled_by_this_browser' },
  }));
  assert.equal(wire.hasRecoveryControlClaim(), false, 'notification alone cannot grant authority');

  wire.pushText('in', JSON.stringify({
    request_id: requestId,
    gateway_epoch: EPOCH,
    lease_generation: '5',
    result: { type: 'control_transfer_requested' },
    error: null,
  }));

  assert.equal(wire.hasRecoveryControlClaim(), true);
});

test('recovery control ignores a result that does not match its request id', () => {
  const wire = observeWire();
  const requestId = '00000000-0000-4000-8000-000000000044';
  wire.pushText('out', JSON.stringify(commandEnvelope(requestId, { type: 'request_control' })));
  wire.pushText('in', JSON.stringify({
    request_id: '00000000-0000-4000-8000-000000000045',
    gateway_epoch: EPOCH,
    lease_generation: '4',
    result: { type: 'control_transfer_requested' },
    error: null,
  }));
  wire.pushText('in', JSON.stringify({
    gateway_epoch: EPOCH,
    lease_generation: '4',
    notification: { type: 'control_changed', control: 'controlled_by_this_browser' },
  }));

  assert.equal(wire.hasRecoveryControlClaim(), false, 'a different request result cannot satisfy this click');
});

test('observer revokes an exact-session proof if a later bound is exceeded', () => {
  const wire = observeWire();
  wire.profileName = MARKER;
  wire.pushText('out', JSON.stringify(commandEnvelope('00000000-0000-4000-8000-000000000031', {
    type: 'mutate', operation: {
      type: 'upsert_connection', value: connectionDto('0', MARKER), secret_intent: { type: 'keep' },
    },
  }, null, null, '1', '00000000-0000-4000-8000-000000000034')));
  wire.pushText('in', JSON.stringify(replyEnvelope('00000000-0000-4000-8000-000000000031', {
    type: 'mutation_committed', revision: '2', result: { type: 'connection_id', id: '77' },
  })));
  const workspace = Buffer.from(JSON.stringify({ workspace: {
    revision: '2', connections: [connectionDto('77', MARKER)], groups: [], credentials: [], credential_folders: [],
  } }));
  wire.push('in', cmw2({ kind: 7, flag: 1, id: '00000000000040008000000000000001', body: workspace, count: 1, total: workspace.length }), MARKER);
  wire.pushText('out', JSON.stringify(commandEnvelope('00000000-0000-4000-8000-000000000032', {
    type: 'open_session', target: { type: 'saved', connection_id: '77' }, size: { rows: 24, cols: 80 },
  })));
  wire.pushText('in', JSON.stringify(replyEnvelope('00000000-0000-4000-8000-000000000032', {
    type: 'session_opened', value: { id: SESSION_A, generation: '1', kind: 'ssh', status: { type: 'connecting' } },
  })));
  const targetChallenge = '00000000-0000-4000-8000-000000000033';
  issueHostChallenge(wire, SESSION_A, targetChallenge);
  acceptHostChallenge(wire, targetChallenge, SESSION_A);
  wire.pushText('in', JSON.stringify(notificationEnvelope({
    type: 'session_changed', session_id: SESSION_A, session_generation: '1', status: { type: 'connected' },
  })));
  const transferId = '0000000000004000800000000000000c';
  wire.pushText('in', JSON.stringify(notificationEnvelope({
    type: 'terminal_surface', transfer_id: '00000000-0000-4000-8000-00000000000c',
    session_id: SESSION_A, session_generation: '1', surface_sequence: '1',
  })));
  const snapshot = terminalMarkerSnapshot(MARKER);
  wire.push('in', cmw2({ kind: 8, flag: 1, id: transferId, body: snapshot, index: 0, count: 1, total: snapshot.length }), MARKER);
  wire.push('out', cmw2({ kind: 8, flag: 4, id: transferId }), MARKER);
  assert.equal(wire.isProofReady(), true);
  assert.equal(wire.hasTargetTerminalReady(), true);

  for (let i = 1; i <= 8; i++) {
    const sessionId = `00000000-0000-4000-8000-${i.toString(16).padStart(12, '0')}`;
    wire.pushText('in', JSON.stringify(notificationEnvelope({
      type: 'session_changed', session_id: sessionId, session_generation: '1', status: { type: 'connected' },
    })));
  }
  assert.equal(wire.observerError, 'WIRE observer session bound exceeded');
  assert.equal(wire.isProofReady(), false);
  assert.throws(() => wire.assertHealthy(), /session bound exceeded/);
});

test('observer fails closed when more than eight distinct sessions arrive', () => {
  const wire = observeWire();
  for (let i = 1; i <= 9; i++) {
    const sessionId = `00000000-0000-4000-8000-${i.toString(16).padStart(12, '0')}`;
    wire.pushText('in', JSON.stringify(notificationEnvelope({
      type: 'session_changed', session_id: sessionId, session_generation: '1', status: { type: 'connected' },
    })));
  }
  assert.equal(wire.observerError, 'WIRE observer session bound exceeded');
  assert.equal(wire.isProofReady(), false);
  assert.throws(() => wire.assertHealthy(), /session bound exceeded/);
});

test('SSH liveness retains exact connected, terminal, and closed states after open', () => {
  for (const status of [
    { type: 'failed', reason: 'setup' },
    { type: 'disconnected' },
    { type: 'exited', success: false, code: 1 },
  ]) {
    const wire = observeWire(), key = setupSavedTarget(wire);
    wire.pushText('in', JSON.stringify(notificationEnvelope({ type: 'session_changed', session_id: SESSION_A, session_generation: '1', status: { type: 'connected' } })));
    wire.pushText('in', JSON.stringify(notificationEnvelope({ type: 'session_changed', session_id: SESSION_A, session_generation: '1', status })));
    assert.deepEqual(wire.sessionLiveness(key), { status: status.type, closed: false });
  }
  const failed = observeWire(), failedKey = setupSavedTarget(failed);
  failed.pushText('in', JSON.stringify(notificationEnvelope({ type: 'session_failed', session_id: SESSION_A, session_generation: '1', reason: 'timeout' })));
  assert.deepEqual(failed.sessionLiveness(failedKey), { status: 'failed', closed: false });

  const closed = observeWire(), closedKey = setupSavedTarget(closed);
  closed.pushText('out', JSON.stringify(commandEnvelope('close-live', { type: 'close_session' }, SESSION_A, '1')));
  closed.pushText('in', JSON.stringify(replyEnvelope('close-live', { type: 'session_closed' })));
  assert.deepEqual(closed.sessionLiveness(closedKey), { status: 'closed', closed: true });
});

test('lifecycle proof binds resize, viewport, close, and reopened marker to exact generations', () => {
  const wire = observeWire();
  const originalKey = setupSavedTarget(wire);
  const opened = (sessionId, generation) => ({ type: 'session_opened', value: { id: sessionId, generation, kind: 'ssh', status: { type: 'connecting' } } });
  const sizeSnapshot = terminalSnapshot({ rows: 5, cols: 80, scrollbackLen: 5, textRows: ['5 80', MARKER] });
  sendTerminalSurface(wire, SESSION_A, '1', '00000000000040008000000000000011', 1, sizeSnapshot);
  assert.equal(wire.hasTargetTerminalReady(), true);

  wire.pushText('out', JSON.stringify(commandEnvelope('resize-1', { type: 'resize_session', rows: 5, cols: 80 }, SESSION_A, '1')));
  wire.pushText('in', JSON.stringify(replyEnvelope('resize-1', { type: 'session_resized', rows: 5, cols: 80 })));
  sendTerminalSurface(wire, SESSION_A, '1', '00000000000040008000000000000012', 2, sizeSnapshot);
  assert.equal(wire.hasTargetResizeProof(), true);

  const historySnapshot = terminalSnapshot({ rows: 5, cols: 80, scrollbackLen: 60, scrollOffset: 12, textRows: [MARKER, 'P13_HISTORY_COMPLETE'] });
  wire.pushText('out', JSON.stringify(commandEnvelope('viewport-1', { type: 'set_viewport', offset: 12 }, SESSION_A, '1')));
  wire.pushText('in', JSON.stringify(replyEnvelope('viewport-1', { type: 'viewport_set' })));
  sendTerminalSurface(wire, SESSION_A, '1', '00000000000040008000000000000013', 3, historySnapshot);
  assert.equal(wire.hasTargetHistoryFilled(), true);
  assert.equal(wire.hasTargetHistoryVisible(), true);

  // Later acknowledged frames may no longer contain the size-report row or
  // the scrolled marker. Once proven at the matching ACK, retain that evidence.
  sendTerminalSurface(wire, SESSION_A, '1', '00000000000040008000000000000016', 4,
    terminalSnapshot({ rows: 5, cols: 80, scrollbackLen: 60, scrollOffset: 0 }));
  assert.equal(wire.hasTargetResizeProof(), true);
  assert.equal(wire.hasTargetHistoryVisible(), true);
  assert.deepEqual(wire.lifecycleEvidence().resizeSnapshot, { rows: 5, cols: 80, sttyRows: 5, sttyCols: 80 });
  assert.deepEqual(wire.lifecycleEvidence().historySnapshot, { rows: 5, scrollbackLen: 60, scrollOffset: 12, markerVisible: true });

  wire.pushText('out', JSON.stringify(commandEnvelope('close-1', { type: 'close_session' }, SESSION_A, '1')));
  wire.pushText('in', JSON.stringify(replyEnvelope('close-1', { type: 'session_closed' })));
  assert.equal(wire.hasTargetSessionClosed(), true);
  wire.pushText('out', JSON.stringify(commandEnvelope('reopen-1', { type: 'open_session', target: { type: 'saved', connection_id: '77' }, size: { rows: 24, cols: 80 } })));
  wire.pushText('in', JSON.stringify(replyEnvelope('reopen-1', opened(SESSION_A, '2'))));
  assert.equal(wire.reopenedSessionKey, `${SESSION_A}:2`);
  assert.notEqual(wire.reopenedSessionKey, originalKey);
  assert.equal(wire.hasReopenedTerminalReady(), false);
  assert.equal(wire.hasReopenedMarkerAck(), false);
  wire.pushText('in', JSON.stringify(notificationEnvelope({ type: 'session_changed', session_id: SESSION_A, session_generation: '2', status: { type: 'connected' } })));
  sendTerminalSurface(wire, SESSION_A, '2', '00000000000040008000000000000014', 1, terminalMarkerSnapshot(MARKER));
  assert.equal(wire.hasReopenedConnected(), true);
  assert.equal(wire.hasReopenedTerminalReady(), true);
  assert.equal(wire.hasReopenedMarker(), true);
  assert.equal(wire.hasReopenedMarkerAck(), true);
  assert.equal(wire.observerError, null);

  wire.pushText('in', JSON.stringify(notificationEnvelope({
    type: 'terminal_surface', transfer_id: '00000000-0000-4000-8000-000000000015',
    session_id: SESSION_A, session_generation: '1', surface_sequence: '4',
  })));
  assert.equal(wire.observerError, 'Terminal surface arrived after the exact session was closed');
  assert.equal(wire.hasReopenedTerminalReady(), false);
});

test('transport recovery gate selects exact-origin WSS and prevents old transport evidence from satisfying recovery', () => {
  assert.equal(webSocketOrigin('https://localhost:5443/path'), 'wss://localhost:5443');
  assert.equal(webSocketOrigin('http://127.0.0.1:5443/'), 'ws://127.0.0.1:5443');
  const gate = createWebSocketTransportGate('wss://localhost:5443');
  assert.equal(gate.observeCreated('old-socket', 'wss://localhost:5443/api/v1/ws'), true);
  assert.equal(gate.observeHandshake('old-socket', 101), 'initial');
  assert.equal(gate.acceptsFrame('old-socket'), true);

  assert.equal(gate.expectReconnect(), true);
  gate.observeClosed('old-socket');
  assert.equal(gate.activeRequestId, null);
  assert.equal(gate.observeCreated('foreign-socket', 'wss://other.example/api/v1/ws'), false);
  assert.equal(gate.observeHandshake('foreign-socket', 101), 'unrelated');
  assert.equal(gate.authorizeReload(), true);
  assert.equal(gate.observeCreated('new-socket', 'wss://localhost:5443/api/v1/ws'), true);
  assert.equal(gate.observeHandshake('new-socket', 101), 'reconnected');
  assert.equal(gate.reconnectReady, true);

  const recoveryWire = observeWire();
  setupSavedTarget(recoveryWire);
  const routeConnected = (requestId) => {
    const payload = JSON.stringify(notificationEnvelope({ type: 'session_changed', session_id: SESSION_A, session_generation: '1', status: { type: 'connected' } }));
    if (gate.acceptsFrame(requestId)) recoveryWire.pushText('in', payload);
  };
  routeConnected('old-socket');
  assert.equal(recoveryWire.hasTargetConnected(), false);
  routeConnected('new-socket');
  assert.equal(recoveryWire.hasTargetConnected(), true);
  assert.equal(gate.evidence.oldTransportClosed, true);
  assert.equal(gate.evidence.reconnectReady, true);
  assert.equal(gate.evidence.droppedNonActiveFrames, 1);
  assert.equal(gate.gateError, null);
});

test('transport gate rejects a replacement handshake that predates the trusted reload', () => {
  const gate = createWebSocketTransportGate('wss://localhost:5443');
  gate.observeCreated('old-socket', 'wss://localhost:5443/api/v1/ws');
  assert.equal(gate.observeHandshake('old-socket', 101), 'initial');
  gate.expectReconnect();
  gate.observeClosed('old-socket');
  gate.observeCreated('premature-socket', 'wss://localhost:5443/api/v1/ws');
  assert.equal(gate.observeHandshake('premature-socket', 101), 'invalid');
  assert.match(gate.gateError, /trusted reload/);
  assert.equal(gate.reconnectReady, false);
});

test('transport gate revokes recovery when its single replacement closes and rejects a third handshake', () => {
  const gate = createWebSocketTransportGate('wss://localhost:5443');
  gate.observeCreated('old-socket', 'wss://localhost:5443/api/v1/ws');
  assert.equal(gate.observeHandshake('old-socket', 101), 'initial');
  gate.expectReconnect();
  gate.observeClosed('old-socket');
  gate.authorizeReload();
  gate.observeCreated('replacement-socket', 'wss://localhost:5443/api/v1/ws');
  assert.equal(gate.observeHandshake('replacement-socket', 101), 'reconnected');
  assert.equal(gate.reconnectReady, true);
  gate.observeClosed('replacement-socket');
  assert.equal(gate.reconnectReady, false);
  gate.observeCreated('third-socket', 'wss://localhost:5443/api/v1/ws');
  assert.equal(gate.observeHandshake('third-socket', 101), 'invalid');
  assert.match(gate.gateError, /additional authenticated API WebSocket/);
  assert.equal(gate.acceptsFrame('third-socket'), false);
  assert.equal(gate.reconnectReady, false);
});

test('CDP request deadline rejects and closes pending work when Chromium stops responding', async () => {
  const listeners = new Map();
  let socketClosed = false;
  const socket = {
    addEventListener(name, fn) { listeners.set(name, fn); },
    send() {},
    close() { socketClosed = true; },
  };
  const cdp = new Cdp(socket, 5);
  await assert.rejects(cdp.send('Page.reload'), /timed out after 5 ms/);
  assert.equal(cdp.closed, true);
  assert.equal(cdp.pending.size, 0);
  assert.equal(socketClosed, true);
  await assert.rejects(cdp.send('Runtime.evaluate'), /CDP closed/);
  assert.equal(listeners.has('message'), true);
});
