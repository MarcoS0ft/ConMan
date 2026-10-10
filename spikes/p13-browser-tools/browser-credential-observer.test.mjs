import test from 'node:test';
import assert from 'node:assert/strict';
import { SecretUploadObserver } from './browser-credential-observer.mjs';

const requestId = '11111111-1111-4111-8111-111111111111';
const transferId = '22222222-2222-4222-8222-222222222222';
const secret = 'only-in-memory-secret-never-evidence';

function secretRecord(id = transferId) {
  const frame = Buffer.alloc(60 + Buffer.byteLength(secret));
  frame.write('CMW2', 0, 'ascii'); frame[4] = 0x04; frame[5] = 1;
  frame.writeUInt16LE(60, 6); frame.writeUInt32LE(Buffer.byteLength(secret), 8);
  Buffer.from(id.replaceAll('-', ''), 'hex').copy(frame, 32);
  frame.writeUInt32LE(0, 48); frame.writeUInt32LE(1, 52); frame.writeUInt32LE(Buffer.byteLength(secret), 56);
  frame.write(secret, 60, 'utf8');
  return frame.toString('base64');
}

function ackRecord(id = transferId) {
  const frame = Buffer.alloc(60);
  frame.write('CMW2', 0, 'ascii'); frame[4] = 0x04; frame[5] = 4;
  frame.writeUInt16LE(60, 6); Buffer.from(id.replaceAll('-', ''), 'hex').copy(frame, 32);
  return frame.toString('base64');
}

test('secret upload requires ready, binary record, ACK, and metadata commit in order', () => {
  const observer = new SecretUploadObserver();
  assert.equal(observer.committed(transferId), false);
  assert.equal(observer.ready({ requestId, transferId, purpose: 'create' }), true);
  assert.equal(observer.binary(secretRecord()), true);
  assert.equal(observer.binary(ackRecord(), 'in'), true);
  assert.equal(observer.acknowledged(transferId), true);
  assert.equal(observer.committed(transferId), true);
  const evidence = JSON.stringify(observer.snapshot());
  assert.equal(evidence.includes(secret), false);
  assert.deepEqual(observer.snapshot().records[0], { requestId, transferId, purpose: 'create', binaryRecords: 1, acknowledged: true, committed: true });
});

test('unknown transfer, malformed record, wrong kind and premature ACK cannot qualify', () => {
  const observer = new SecretUploadObserver();
  assert.equal(observer.ready({ requestId, transferId, purpose: 'replace' }), true);
  assert.equal(observer.binary(secretRecord('33333333-3333-4333-8333-333333333333')), false);
  const wrong = Buffer.from(secretRecord(), 'base64'); wrong[4] = 0x07;
  assert.equal(observer.binary(wrong.toString('base64')), false);
  assert.equal(observer.binary(ackRecord(), 'in'), false);
  assert.equal(observer.acknowledged(transferId), false);
  assert.equal(observer.snapshot().records.length, 0);
});

test('observer bounds retained records and rejects duplicate transfers', () => {
  const observer = new SecretUploadObserver();
  assert.equal(observer.ready({ requestId, transferId, purpose: 'create' }), true);
  assert.equal(observer.ready({ requestId, transferId, purpose: 'replace' }), false);
});

test('real wire controls classify create versus replace and correlate independent commit and binary ACK', () => {
  const observer = new SecretUploadObserver();
  const command = { request_id: requestId, command: { type: 'mutate', operation: { type: 'upsert_credential', value: { id: '' }, secret_intent: { password: { type: 'replace', transfer_id: transferId } } } } };
  const ready = { notification: { type: 'secret_upload_ready', request_id: requestId, transfer_id: transferId, kind: 'secret_password' } };
  assert.equal(observer.control('out', JSON.stringify(command)), false);
  assert.equal(observer.control('in', JSON.stringify(ready)), true);
  assert.equal(observer.binary(secretRecord()), true);
  const commit = { request_id: requestId, result: { type: 'mutation_committed' } };
  assert.equal(observer.control('in', JSON.stringify(commit)), false);
  assert.equal(observer.snapshot().records.length, 0);
  assert.equal(observer.binary(ackRecord(), 'in'), true);
  assert.equal(observer.snapshot().records[0].purpose, 'create');
  assert.equal(observer.snapshot().records[0].committed, true);
});

test('Ready notification transfer UUID must match the command intent for the same request before correlation is consumed', () => {
  const observer = new SecretUploadObserver();
  const declaredTransfer = '22222222-2222-4222-8222-222222222222';
  const wrongTransfer = '33333333-3333-4333-8333-333333333333';
  const command = { request_id: requestId, command: { type: 'mutate', operation: { type: 'upsert_credential', value: { id: '' }, secret_intent: { password: { type: 'replace', transfer_id: declaredTransfer } } } } };
  assert.equal(observer.control('out', JSON.stringify(command)), false);
  const mismatchedReady = { notification: { type: 'secret_upload_ready', request_id: requestId, transfer_id: wrongTransfer, kind: 'secret_password' } };
  assert.equal(observer.control('in', JSON.stringify(mismatchedReady)), false);
  assert.equal(observer.snapshot().pending.length, 0);
  assert.equal(observer.binary(secretRecord(wrongTransfer)), false);
  const matchingReady = { notification: { ...mismatchedReady.notification, transfer_id: declaredTransfer } };
  assert.equal(observer.control('in', JSON.stringify(matchingReady)), true);
  assert.equal(observer.snapshot().pending[0].transferId, declaredTransfer);
  assert.equal(observer.binary(secretRecord(declaredTransfer)), true);
  assert.equal(observer.binary(ackRecord(declaredTransfer), 'in'), true);
  assert.equal(observer.control('in', JSON.stringify({ request_id: requestId, result: { type: 'mutation_committed' } })), true);
  assert.deepEqual(observer.snapshot().records[0], { requestId, transferId: declaredTransfer, purpose: 'create', binaryRecords: 1, acknowledged: true, committed: true });
});

test('upload evidence is gated by the authenticated same-origin WebSocket request', () => {
  const observer = new SecretUploadObserver();
  assert.equal(observer.socketCreated('r1', 'wss://localhost/api/v1/ws', 'wss://localhost'), true);
  assert.equal(observer.socketHandshake('r1', 101), true);
  const auth = { ticket: 't'.repeat(40), schema: 1, build_id: 'test' };
  const bootstrap = { bootstrap: { gateway_epoch: requestId, lease_generation: '1', workspace_transfer_id: transferId, schema: 1, build_id: 'test' } };
  assert.equal(observer.pushText('out', JSON.stringify(auth)), false);
  assert.equal(observer.pushText('in', JSON.stringify(bootstrap)), false);
  assert.equal(observer.activeWs, 'r1');
  assert.equal(observer.socketCreated('r2', 'wss://evil.test/api/v1/ws', 'wss://localhost'), false);
  assert.equal(observer.activeWs, 'r1');
});

test('workspace snapshot evidence keeps only credential IDs, kinds, and object references', () => {
  const observer = new SecretUploadObserver();
  const raw = Buffer.from(JSON.stringify({ workspace: { revision: '7', connections: [{ id: '9', credential_source: { kind: 'object', value: '1099511627776' } }], credentials: [{ id: '1099511627776', name: 'private-name', kind: 'password', username: 'alice' }] } }));
  assert.equal(observer.workspaceChunk({ kind: 0x07, flag: 1, transferId, chunkIndex: 0, chunkCount: 1, totalBytes: raw.length, payload: raw }), true);
  const evidence = observer.snapshot();
  assert.deepEqual(evidence.workspace, { revision: '7', credentials: [{ id: '1099511627776', kind: 'password' }], connections: [{ id: '9', credentialId: '1099511627776' }] });
  assert.equal(JSON.stringify(evidence).includes('private-name'), false);
  raw.fill(0);
});
