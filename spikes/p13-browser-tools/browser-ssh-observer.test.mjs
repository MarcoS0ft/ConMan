import assert from 'node:assert/strict';
import test from 'node:test';
import { observeWire } from './browser-ssh-e2e.mjs';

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
  const header = Buffer.alloc(32);
  header.write('CMTS', 0, 'ascii');
  header.writeUInt16LE(1, 4);
  header.writeUInt16LE(1, 6);
  header.writeUInt16LE(marker.length, 8);
  header.writeUInt16LE(0, 10);
  header.writeUInt16LE(0, 12);
  header[14] = 0;
  header[15] = 0;
  header.writeUInt32LE(1, 16);
  header.writeUInt32LE(1, 20);
  header.writeUInt32LE(marker.length, 24);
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
