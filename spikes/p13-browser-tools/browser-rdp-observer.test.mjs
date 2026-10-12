import test from 'node:test';
import assert from 'node:assert/strict';
import { postInputDeltaFrame } from './browser-rdp-e2e.mjs';
import { createRdpObserver, decodeRdpRecord, inspectCmrf, SafeCommandDiagnostics, SafeSessionInputDiagnostics } from './browser-rdp-observer.mjs';

test('observer requires one or two explicit unique RDP profiles', () => {
  assert.throws(() => createRdpObserver(), /one or two RDP profiles/);
  assert.throws(() => createRdpObserver({ profiles: [] }), /one or two RDP profiles/);
  assert.throws(() => createRdpObserver({ profiles: [{ connectionId: '0', credentialId: '74', expectedHost: 'host' }] }), /profile identity/);
  assert.throws(() => createRdpObserver({ profiles: [{ connectionId: '73', credentialId: '74', expectedHost: 'host' }, { connectionId: '73', credentialId: '75', expectedHost: 'other' }] }), /uniqueness/);
  assert.throws(() => createRdpObserver({ profiles: [{ connectionId: '73', credentialId: '74', expectedHost: '127.0.0.1', expectedPort: 0 }] }), /expected port/);
  assert.throws(() => createRdpObserver({ profiles: [{ connectionId: '73', credentialId: '74', expectedHost: '127.0.0.1', expectedPort: 65536 }] }), /expected port/);
});

const epoch = '11111111-1111-4111-8111-111111111111';
const sessionId = '22222222-2222-4222-8222-222222222222';
const gatewayEpoch = '33333333-3333-4333-8333-333333333333';
const transferId = '44444444-4444-4444-8444-444444444444';
const connectionId = '73';
const credentialId = '74';

function uuidBytes(value) { return Buffer.from(value.replaceAll('-', ''), 'hex'); }
function png(width = 64, height = 64, length = 33) {
  const bytes = Buffer.alloc(length); Buffer.from('89504e470d0a1a0a', 'hex').copy(bytes);
  bytes.writeUInt32BE(13, 8); bytes.write('IHDR', 12, 'ascii'); bytes.writeUInt32BE(width, 16); bytes.writeUInt32BE(height, 20); bytes[24] = 8; bytes[25] = 6; return bytes;
}
function cmrf({ frame = 1n, base = 0n, streamEpoch = 7n, width = 64, height = 64 } = {}) {
  const tiles = [];
  let pngBytes = 0, count = 0;
  for (let y = 0; y < Math.ceil(height / 64); y++) for (let x = 0; x < Math.ceil(width / 64); x++) {
    const tileWidth = Math.min(64, width - x * 64), tileHeight = Math.min(64, height - y * 64), image = png(tileWidth, tileHeight);
    const rect = Buffer.alloc(14 + image.length); rect[0] = 1; rect.writeUInt16LE(x * 64, 2); rect.writeUInt16LE(y * 64, 4); rect.writeUInt16LE(tileWidth, 6); rect.writeUInt16LE(tileHeight, 8); rect.writeUInt32LE(image.length, 10); image.copy(rect, 14);
    tiles.push(rect); pngBytes += image.length; count++;
  }
  const header = Buffer.alloc(48), end = Buffer.alloc(12);
  header.write('CMRF', 0); header.writeUInt16LE(1, 4); header.writeUInt16LE(48, 6); header.writeUInt16LE(base === 0n ? 0 : 1, 8);
  header.writeBigUInt64LE(streamEpoch, 12); header.writeBigUInt64LE(frame, 20); header.writeBigUInt64LE(base, 28); header.writeUInt16LE(width, 36); header.writeUInt16LE(height, 38); header.writeUInt16LE(count, 40); header.writeUInt32LE(pngBytes, 44);
  end[0] = 0xff; end.writeUInt16LE(count, 4); end.writeUInt32LE(pngBytes, 8);
  return Buffer.concat([header, ...tiles, end]);
}
function record({ kind = 9, flag = 1, sequence = 0, id = transferId, body = cmrf(), chunkIndex = 0, chunkCount = 1, totalBytes = body.length } = {}) {
  const bytes = Buffer.alloc(60 + body.length); bytes.write('CMW2', 0); bytes[4] = kind; bytes[5] = flag; bytes.writeUInt16LE(60, 6); bytes.writeUInt32LE(body.length, 8); bytes.writeUInt32LE(sequence, 12); uuidBytes(gatewayEpoch).copy(bytes, 16); uuidBytes(id).copy(bytes, 32); bytes.writeUInt32LE(chunkIndex, 48); bytes.writeUInt32LE(chunkCount, 52); bytes.writeUInt32LE(totalBytes, 56); body.copy(bytes, 60); return bytes;
}
function chunkRecords({ kind, body, id, firstSequence = 2, chunkMax }) {
  const count = Math.ceil(body.length / chunkMax);
  return Array.from({ length: count }, (_, index) => {
    const payload = body.subarray(index * chunkMax, Math.min(body.length, (index + 1) * chunkMax));
    return record({ kind, id, sequence: firstSequence + index, flag: index + 1 === count ? 1 : 0, chunkIndex: index, chunkCount: count, totalBytes: body.length, body: payload });
  });
}
function largeCmrf() {
  const width = 1920, height = 1080, cols = 30, rows = 17, count = cols * rows;
  const tiles = [];
  let pngBytes = 0;
  for (let y = 0; y < rows; y++) for (let x = 0; x < cols; x++) {
    const tileWidth = Math.min(64, width - x * 64), tileHeight = Math.min(64, height - y * 64);
    const image = png(tileWidth, tileHeight, 160);
    const tile = Buffer.alloc(14 + image.length); tile[0] = 1;
    tile.writeUInt16LE(x * 64, 2); tile.writeUInt16LE(y * 64, 4); tile.writeUInt16LE(tileWidth, 6); tile.writeUInt16LE(tileHeight, 8); tile.writeUInt32LE(image.length, 10); image.copy(tile, 14);
    tiles.push(tile); pngBytes += image.length;
  }
  const end = Buffer.alloc(12); end[0] = 0xff; end.writeUInt16LE(count, 4); end.writeUInt32LE(pngBytes, 8);
  const header = Buffer.alloc(48); header.write('CMRF'); header.writeUInt16LE(1, 4); header.writeUInt16LE(48, 6); header.writeBigUInt64LE(7n, 12); header.writeBigUInt64LE(1n, 20); header.writeUInt16LE(width, 36); header.writeUInt16LE(height, 38); header.writeUInt16LE(count, 40); header.writeUInt32LE(pngBytes, 44);
  return Buffer.concat([header, ...tiles, end]);
}
function ackRecord({ kind = 9, sequence = 0, id = transferId } = {}) {
  const bytes = Buffer.alloc(60); bytes.write('CMW2'); bytes[4] = kind; bytes[5] = 4; bytes.writeUInt16LE(60, 6); bytes.writeUInt32LE(sequence, 12); uuidBytes(gatewayEpoch).copy(bytes, 16); uuidBytes(id).copy(bytes, 32); return bytes;
}
function textRecord(value) { return JSON.stringify(value); }
function commandEnvelope({ requestId, session = null, generation = null, command }) {
  return { request_id: requestId, gateway_epoch: gatewayEpoch, lease_generation: '1', session_id: session, session_generation: generation, expected_revision: null, idempotency_id: null, command };
}
function replyEnvelope({ requestId, result = null, error = null }) {
  return { request_id: requestId, gateway_epoch: gatewayEpoch, lease_generation: '1', result, error };
}
function prepareObserver({ capabilities = ['rdp', 'rdp_resize'] } = {}) {
  const observer = createRdpObserver({ profiles: [{ connectionId, credentialId, expectedHost: '10.200.0.103' }] }); observer.setProfileMarker(connectionId, 'RDP_PROFILE_TEST');
  assert.equal(observer.socketCreated('ws1', 'wss://localhost/api/v1/ws', 'wss://localhost'), true);
  assert.equal(observer.socketHandshake('ws1', 101), true);
  observer.pushText('out', textRecord({ ticket: 'a'.repeat(64), build_id: 'fixture-build-id', schema: 2 }));
  observer.pushText('in', textRecord({ bootstrap: { build_id: 'fixture-build-id', schema: 2, gateway_epoch: gatewayEpoch, lease_generation: '1', workspace_transfer_id: '66666666-6666-4666-8666-666666666666', capabilities, sessions: [] } }));
  assert.equal(observer.activeWs, 'ws1');
  observer.pushText('out', textRecord({ request_id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', command: { type: 'mutate', operation: { type: 'upsert_connection', value: { id: connectionId, name: 'RDP_PROFILE_TEST', kind: 'rdp', settings: { type: 'rdp', value: { host: '10.200.0.103', port: 3389 } }, credential_source: { kind: 'object', value: credentialId } }, secret_intent: { type: 'keep' } } } }));
  observer.pushText('in', textRecord({ request_id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', result: { type: 'mutation_committed', result: { type: 'connection_id', id: connectionId } } }));
  const snapshot = Buffer.from(JSON.stringify({ workspace: { connections: [{ id: connectionId, name: 'RDP_PROFILE_TEST', kind: 'rdp', settings: { type: 'rdp', value: { host: '10.200.0.103', port: 3389 } }, credential_source: { kind: 'object', value: credentialId } }], credentials: [{ id: credentialId, kind: 'password', name: 'fixture credential', username: 'fixture-user' }] } }));
  observer.pushBinary('in', record({ kind: 7, sequence: 1, id: '55555555-5555-4555-8555-555555555555', body: snapshot }));
  observer.pushText('out', textRecord(commandEnvelope({ requestId: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb', command: { type: 'open_session', target: { type: 'saved', connection_id: connectionId }, size: { cols: 80, rows: 24 } } })));
  observer.pushText('in', textRecord(replyEnvelope({ requestId: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb', result: { type: 'session_opened', value: { id: sessionId, generation: '1', kind: 'rdp', saved_connection_id: connectionId, status: { type: 'connecting' }, rdp_resize_ready: false } } })));
  return observer;
}

function preparePreseededObserver({ expectedPort, snapshotPort }) {
  const observer = createRdpObserver({ profiles: [{ connectionId, credentialId, expectedHost: '127.0.0.1', expectedPort }] });
  observer.socketCreated('ws1', 'ws://localhost/api/v1/ws', 'ws://localhost');
  observer.socketHandshake('ws1', 101);
  observer.pushText('out', textRecord({ ticket: 'a'.repeat(64), build_id: 'fixture-build-id', schema: 2 }));
  observer.pushText('in', textRecord({ bootstrap: { build_id: 'fixture-build-id', schema: 2, gateway_epoch: gatewayEpoch, lease_generation: '1', workspace_transfer_id: '66666666-6666-4666-8666-666666666666', capabilities: ['rdp'], sessions: [] } }));
  const snapshot = Buffer.from(JSON.stringify({ workspace: { connections: [{ id: connectionId, name: 'Redirect fixture', kind: 'rdp', settings: { type: 'rdp', value: { host: '127.0.0.1', port: snapshotPort } }, credential_source: { kind: 'object', value: credentialId } }], credentials: [{ id: credentialId, kind: 'password', username: 'fixture' }] } }));
  observer.pushBinary('in', record({ kind: 7, sequence: 1, id: '55555555-5555-4555-8555-555555555555', body: snapshot }));
  return observer;
}

test('preseeded redirect profile binds exact ephemeral port before opening its exact session', () => {
  const port = 45671;
  const observer = preparePreseededObserver({ expectedPort: port, snapshotPort: port });
  const profile = observer.profileEvidence(connectionId);
  assert.equal(profile.visible, true);
  assert.equal(profile.hostMatched, true);
  assert.equal(profile.expectedPort, port);
  assert.equal(profile.usesCredential, true);

  const requestId = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
  observer.pushText('out', textRecord(commandEnvelope({ requestId, command: { type: 'open_session', target: { type: 'saved', connection_id: connectionId }, size: { rows: 24, cols: 80 } } })));
  observer.pushText('in', textRecord(replyEnvelope({ requestId, result: { type: 'session_opened', value: { id: sessionId, generation: '1', kind: 'rdp', saved_connection_id: connectionId, status: { type: 'connecting' }, rdp_resize_ready: false } } })));
  assert.equal(observer.error, null);
  assert.deepEqual(observer.sessionKeyForConnection(connectionId), `${sessionId}/1`);
});

test('preseeded redirect profile rejects a stale port and cannot bind an open reply', () => {
  const observer = preparePreseededObserver({ expectedPort: 45671, snapshotPort: 3389 });
  assert.equal(observer.profileEvidence(connectionId).visible, false);
  const requestId = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
  observer.pushText('out', textRecord(commandEnvelope({ requestId, command: { type: 'open_session', target: { type: 'saved', connection_id: connectionId }, size: { rows: 24, cols: 80 } } })));
  observer.pushText('in', textRecord(replyEnvelope({ requestId, result: { type: 'session_opened', value: { id: sessionId, generation: '1', kind: 'rdp', saved_connection_id: connectionId, status: { type: 'connecting' }, rdp_resize_ready: false } } })));
  assert.equal(observer.sessionKeyForConnection(connectionId), null);
});
test('bootstrap readiness rejects unknown or duplicate capabilities and incomplete session DTOs', () => {
  const validSession = { id: sessionId, generation: '1', kind: 'rdp', status: { type: 'connecting' }, saved_connection_id: null, rdp_resize_ready: false };
  for (const bootstrap of [
    { capabilities: ['rdp', 'unknown_capability'] },
    { capabilities: ['rdp', 'rdp'] },
    { sessions: [{ id: sessionId, generation: '1', kind: 'rdp', saved_connection_id: null, status: { type: 'connecting' } }] },
    { sessions: [{ id: sessionId, generation: '1', kind: 'ssh', saved_connection_id: null, status: { type: 'connected' }, rdp_resize_ready: true }] },
    ...[0, '0', '01', '-1', '9223372036854775808'].map((saved_connection_id) => ({ sessions: [{ ...validSession, saved_connection_id }] })),
  ]) {
    const observer = createRdpObserver({ profiles: [{ connectionId, credentialId, expectedHost: '10.200.0.103' }] });
    observer.socketCreated('ws1', 'wss://localhost/api/v1/ws', 'wss://localhost'); observer.socketHandshake('ws1', 101);
    observer.pushText('out', textRecord({ ticket: 'a'.repeat(64), build_id: 'fixture-build-id', schema: 2 }));
    observer.pushText('in', textRecord({ bootstrap: { build_id: 'fixture-build-id', schema: 2, gateway_epoch: gatewayEpoch, lease_generation: '1', workspace_transfer_id: '66666666-6666-4666-8666-666666666666', capabilities: ['rdp', 'rdp_resize'], sessions: [], ...bootstrap } }));
    assert.equal(observer.activeWs, null);
  }
});

test('two configured profiles retain exact saved-profile and session identity bindings', () => {
  const profiles = [
    { connectionId: '73', credentialId: '74', expectedHost: '10.200.0.103' },
    { connectionId: '75', credentialId: '76', expectedHost: '10.200.0.102' },
  ];
  const observer = createRdpObserver({ profiles });
  for (const [index, profile] of profiles.entries()) assert.equal(observer.setProfileMarker(profile.connectionId, `RDP_PROFILE_${index + 1}`), true);
  observer.socketCreated('ws1', 'wss://localhost/api/v1/ws', 'wss://localhost');
  observer.socketHandshake('ws1', 101);
  observer.pushText('out', textRecord({ ticket: 'a'.repeat(64), build_id: 'fixture-build-id', schema: 2 }));
  observer.pushText('in', textRecord({ bootstrap: { build_id: 'fixture-build-id', schema: 2, gateway_epoch: gatewayEpoch, lease_generation: '1', workspace_transfer_id: '66666666-6666-4666-8666-666666666666', capabilities: ['rdp', 'rdp_resize'], sessions: [] } }));
  for (const profile of profiles) {
    const requestId = profile.connectionId === '73' ? 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa' : 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaab';
    observer.pushText('out', textRecord({ request_id: requestId, command: { type: 'mutate', operation: { type: 'upsert_connection', value: { id: profile.connectionId, name: profile.connectionId === '73' ? 'RDP_PROFILE_1' : 'RDP_PROFILE_2', kind: 'rdp', settings: { type: 'rdp', value: { host: profile.expectedHost, port: 3389 } }, credential_source: { kind: 'object', value: profile.credentialId } }, secret_intent: { type: 'keep' } } } }));
    observer.pushText('in', textRecord({ request_id: requestId, result: { type: 'mutation_committed', result: { type: 'connection_id', id: profile.connectionId } } }));
  }
  const snapshot = Buffer.from(JSON.stringify({ workspace: { connections: profiles.map((profile, index) => ({ id: profile.connectionId, name: `RDP_PROFILE_${index + 1}`, kind: 'rdp', settings: { type: 'rdp', value: { host: profile.expectedHost, port: 3389 } }, credential_source: { kind: 'object', value: profile.credentialId } })), credentials: profiles.map((profile) => ({ id: profile.credentialId, kind: 'password', username: `fixture-${profile.connectionId}` })) } }));
  observer.pushBinary('in', record({ kind: 7, sequence: 1, id: '55555555-5555-4555-8555-555555555555', body: snapshot }));
  for (const [index, profile] of profiles.entries()) {
    const requestId = index === 0 ? 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb' : 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbc';
    observer.pushText('out', textRecord(commandEnvelope({ requestId, command: { type: 'open_session', target: { type: 'saved', connection_id: profile.connectionId }, size: { cols: 80, rows: 24 } } })));
    observer.pushText('in', textRecord(replyEnvelope({ requestId, result: { type: 'session_opened', value: { id: index === 0 ? sessionId : '99999999-9999-4999-8999-999999999999', generation: '1', kind: 'rdp', saved_connection_id: profile.connectionId, status: { type: 'connecting' }, rdp_resize_ready: true } } })));
  }
  assert.equal(observer.error, null);
  assert.equal(observer.sessionKeys().length, 2);
  assert.deepEqual(observer.evidence.sessions.map((session) => session.connectionId), ['73', '75']);
  assert.deepEqual(observer.evidence.profiles.map(({ connectionId, credentialId, hostMatched, visible, usesCredential }) => ({ connectionId, credentialId, hostMatched, visible, usesCredential })), [
    { connectionId: '73', credentialId: '74', hostMatched: true, visible: true, usesCredential: true },
    { connectionId: '75', credentialId: '76', hostMatched: true, visible: true, usesCredential: true },
  ]);
});

test('session-opened rejects missing or non-boolean RDP resize readiness', () => {
  for (const readiness of [undefined, 'false']) {
    const observer = prepareObserver();
    // The common fixture already opened one session. A second correlated open
    // result must carry the same canonical SessionDto readiness field.
    const requestId = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbc';
    observer.pushText('out', textRecord(commandEnvelope({ requestId, command: { type: 'open_session', target: { type: 'saved', connection_id: connectionId }, size: { cols: 80, rows: 24 } } })));
    const value = { id: '99999999-9999-4999-8999-999999999999', generation: '2', kind: 'rdp', saved_connection_id: null, status: { type: 'connecting' } };
    if (readiness !== undefined) value.rdp_resize_ready = readiness;
    observer.pushText('in', textRecord(replyEnvelope({ requestId, result: { type: 'session_opened', value } })));
    assert.match(observer.error, /readiness fields invalid/);
  }
});

test('fixed-size RDP may authenticate without resize capability but cannot arm viewport qualification', () => {
  const observer = prepareObserver({ capabilities: ['rdp'] });
  const key = `${sessionId}/1`;
  assert.deepEqual(observer.bootstrapCapabilities, ['rdp']);
  notify(observer); observer.pushBinary('in', record({ sequence: 2 })); observer.pushBinary('out', ackRecord({ sequence: 1 }));
  const frame = observer.latestAckedVisibleFrame(key);
  const baseline = { sessionKey: key, epoch: frame.epoch, sequence: frame.sequence, width: frame.width, height: frame.height };
  assert.equal(observer.beginViewportResize(key, { width: 1280, height: 800, dpr: 1, baseline }), false);
});

test('schema-2 bootstrap accepts the quick-connect password capability', () => {
  const observer = prepareObserver({ capabilities: ['rdp', 'quick_connect_password'] });
  assert.equal(observer.error, null);
  assert.deepEqual(observer.bootstrapCapabilities, ['rdp', 'quick_connect_password']);
});

function notify(observer, { id = transferId, frame = '1', base = null, epochValue = '7' } = {}) {
  observer.pushText('in', textRecord({ notification: { type: 'rdp_frame', session_id: sessionId, session_generation: '1', frame_epoch: epochValue, frame_sequence: frame, base_sequence: base, transfer_id: id } }));
}
function acknowledge(observer, sequence = 0, id = transferId) {
  const bytes = Buffer.alloc(60); bytes.write('CMW2'); bytes[4] = 9; bytes[5] = 4; bytes.writeUInt16LE(60, 6); bytes.writeUInt32LE(sequence, 12); uuidBytes(gatewayEpoch).copy(bytes, 16); uuidBytes(id).copy(bytes, 32); observer.pushBinary('out', bytes);
}
function issueCertificateChallenge(observer, { id = '99999999-9999-4999-8999-999999999999', session = sessionId, generation = '1' } = {}) {
  observer.pushText('in', textRecord({ notification: { type: 'challenge_issued', challenge: { challenge_id: id, session_id: session, session_generation: generation, kind: { type: 'rdp_certificate' } } } }));
}
function respondToChallenge(observer, { challengeId = '99999999-9999-4999-8999-999999999999', requestId = 'aaaaaaaa-bbbb-4aaa-8aaa-aaaaaaaaaaab', session = sessionId, generation = '1', accepted = false } = {}) {
  observer.pushText('out', textRecord(commandEnvelope({ requestId, session, generation, command: { type: 'respond_challenge', challenge_id: challengeId, response: { type: accepted ? 'accept_rdp_certificate' : 'reject_rdp_certificate' } } })));
  return requestId;
}

test('RDP observer correlates actual notification, complete keyframe, and ACK', () => {
  const observer = prepareObserver();
  assert.equal(observer.profileEvidence(connectionId)?.visible, true);
  assert.equal(observer.profileEvidence(connectionId)?.usesCredential, true);
  assert.equal(observer.evidence.profiles[0].username, 'fixture-user');
  notify(observer);
  const keyframeRecord = record({ sequence: 2 });
  assert.ok(inspectCmrf(keyframeRecord.subarray(60)));
  observer.pushBinary('in', keyframeRecord);
  assert.equal(observer.error, null);
  assert.equal(observer.hasAckedKeyframe(`${sessionId}/1`), false);
  observer.pushBinary('out', ackRecord({ sequence: 1 }));
  assert.equal(observer.hasAckedKeyframe(`${sessionId}/1`), true);
  assert.equal(observer.evidence.frames[0].rectangleCount, 1);
  assert.equal(observer.evidence.frames[0].payloadSha256.length, 64);
});

test('viewport resize requires exact admission, then a newer-epoch changed-size keyframe and its ACK', () => {
  const observer = prepareObserver(), key = `${sessionId}/1`;
  notify(observer);
  observer.pushBinary('in', record({ sequence: 2, body: cmrf() }));
  observer.pushBinary('out', ackRecord({ sequence: 1 }));
  const baseline = observer.latestAckedVisibleFrame(key);
  assert.ok(baseline?.acked);
  assert.equal(observer.beginViewportResize(key, { width: 1280, height: 800, dpr: 2, baseline: { sessionKey: key, epoch: baseline.epoch, sequence: baseline.sequence, width: baseline.width, height: baseline.height } }), true);

  const staleRequestId = 'aaaaaaaa-bbbb-4aaa-8bbb-aaaaaaaaaaab';
  observer.pushText('out', textRecord({ request_id: staleRequestId, session_id: sessionId, session_generation: '1', command: { type: 'resize_rdp_session', width: 128, height: 64 } }));
  observer.pushText('in', textRecord({ request_id: staleRequestId, result: { type: 'rdp_resize_accepted', width: 128, height: 64 } }));
  assert.equal(observer.resizeAdmission(key), null);
  assert.equal(observer.armViewportResize(key), true);

  const requestId = 'aaaaaaaa-bbbb-4aaa-8bbb-aaaaaaaaaaac';
  observer.pushText('out', textRecord({ request_id: requestId, session_id: sessionId, session_generation: '1', command: { type: 'resize_rdp_session', width: 128, height: 64 } }));
  observer.pushText('in', textRecord({ request_id: requestId, session_id: sessionId, session_generation: '1', result: { type: 'rdp_resize_accepted', width: 128, height: 64 } }));
  assert.deepEqual(observer.resizeAdmission(key), { requestId, sessionId, generation: '1', width: 128, height: 64 });
  assert.equal(observer.resizeFrame(key), null);

  const resizedTransfer = '44444444-4444-4444-8444-444444444445';
  notify(observer, { id: resizedTransfer, frame: '2', base: null, epochValue: '8' });
  observer.pushBinary('in', record({ sequence: 3, id: resizedTransfer, body: cmrf({ frame: 2n, streamEpoch: 8n, width: 128, height: 64 }) }));
  assert.equal(observer.error, null);
  assert.equal(observer.latestFrame(key)?.keyframe, true);
  assert.equal(observer.resizeFrame(key)?.acked, false);
  observer.pushBinary('out', ackRecord({ sequence: 2, id: resizedTransfer }));
  assert.equal(observer.resizeFrame(key)?.acked, true);
  assert.deepEqual(observer.resizeProofs().at(-1), { requestId, requestedWidth: 128, requestedHeight: 64, sessionKey: key, sessionId, generation: '1', epoch: '8', sequence: '2', width: 128, height: 64, acked: true, viewport: { width: 1280, height: 800, dpr: 2 }, baseline: { epoch: '7', sequence: '1', width: 64, height: 64 } });
});

test('RDP resize admission rejects wrong session and mismatched accepted dimensions', () => {
  for (const reply of [
    { session_id: '99999999-9999-4999-8999-999999999999', session_generation: '1', result: { type: 'rdp_resize_accepted', width: 128, height: 64 } },
    { session_id: sessionId, session_generation: '1', result: { type: 'rdp_resize_accepted', width: 127, height: 64 } },
  ]) {
    const observer = prepareObserver(), key = `${sessionId}/1`;
    notify(observer); observer.pushBinary('in', record({ sequence: 2 })); observer.pushBinary('out', ackRecord({ sequence: 1 }));
    const frame = observer.latestAckedVisibleFrame(key);
    assert.equal(observer.beginViewportResize(key, { width: 1280, height: 800, dpr: 1, baseline: { sessionKey: key, epoch: frame.epoch, sequence: frame.sequence, width: frame.width, height: frame.height } }), true);
    const requestId = 'aaaaaaaa-bbbb-4aaa-8bbb-aaaaaaaaaaac';
    observer.pushText('out', textRecord({ request_id: requestId, session_id: sessionId, session_generation: '1', command: { type: 'resize_rdp_session', width: 128, height: 64 } }));
    observer.pushText('in', textRecord({ request_id: requestId, ...reply }));
    assert.match(observer.error, /exact session-bound pixel dimensions/);
    assert.equal(observer.resizeAdmission(key), null);
  }
});

test('a pre-arm resize stays unqualified even when its acceptance, changed frame, and ACK arrive after arming', () => {
  const observer = prepareObserver(), key = `${sessionId}/1`;
  notify(observer); observer.pushBinary('in', record({ sequence: 2 })); observer.pushBinary('out', ackRecord({ sequence: 1 }));
  const frame = observer.latestAckedVisibleFrame(key);
  const baseline = { sessionKey: key, epoch: frame.epoch, sequence: frame.sequence, width: frame.width, height: frame.height };
  assert.equal(observer.beginViewportResize(key, { width: 1280, height: 800, dpr: 2, baseline }), true);
  const requestId = 'aaaaaaaa-bbbb-4aaa-8bbb-aaaaaaaaaaad';
  observer.pushText('out', textRecord({ request_id: requestId, session_id: sessionId, session_generation: '1', command: { type: 'resize_rdp_session', width: 128, height: 64 } }));
  assert.equal(observer.armViewportResize(key), true);
  observer.pushText('in', textRecord({ request_id: requestId, result: { type: 'rdp_resize_accepted', width: 128, height: 64 } }));
  assert.equal(observer.resizeAdmission(key), null);

  const resizedTransfer = '44444444-4444-4444-8444-444444444446';
  notify(observer, { id: resizedTransfer, frame: '2', base: null, epochValue: '8' });
  observer.pushBinary('in', record({ sequence: 3, id: resizedTransfer, body: cmrf({ frame: 2n, streamEpoch: 8n, width: 128, height: 64 }) }));
  observer.pushBinary('out', ackRecord({ sequence: 2, id: resizedTransfer }));
  assert.equal(observer.error, null);
  assert.equal(observer.latestAckedVisibleFrame(key)?.width, 128);
  assert.equal(observer.resizeFrame(key), null);
  assert.equal(observer.resizeProofs().length, 0);
});

test('direct viewport-resize admission applies the action geometry and DPR bounds', () => {
  const observer = prepareObserver(), key = `${sessionId}/1`;
  notify(observer); observer.pushBinary('in', record({ sequence: 2 })); observer.pushBinary('out', ackRecord({ sequence: 1 }));
  const frame = observer.latestAckedVisibleFrame(key), baseline = { sessionKey: key, epoch: frame.epoch, sequence: frame.sequence, width: frame.width, height: frame.height };
  for (const viewport of [
    { width: 319, height: 800, dpr: 1 }, { width: 1280, height: 239, dpr: 1 },
    { width: 1280, height: 800, dpr: 2.01 }, { width: 1920, height: 1080, dpr: 2.01 },
  ]) assert.equal(observer.beginViewportResize(key, { ...viewport, baseline }), false);
  assert.equal(observer.beginViewportResize(key, { width: 1280, height: 800, dpr: 2, baseline }), true);
});

test('RDP dimension changes require a newer-epoch full keyframe and strictly advance sequence', () => {
  const sameEpoch = prepareObserver(); notify(sameEpoch);
  sameEpoch.pushBinary('in', record({ sequence: 2 })); sameEpoch.pushBinary('out', ackRecord({ sequence: 1 }));
  notify(sameEpoch, { id: '44444444-4444-4444-8444-444444444445', frame: '2', base: null, epochValue: '7' });
  sameEpoch.pushBinary('in', record({ sequence: 3, id: '44444444-4444-4444-8444-444444444445', body: cmrf({ frame: 2n, width: 128, height: 64 }) }));
  assert.match(sameEpoch.error, /dimensions changed within one epoch/);

  const deltaEpoch = prepareObserver(); notify(deltaEpoch);
  deltaEpoch.pushBinary('in', record({ sequence: 2 })); deltaEpoch.pushBinary('out', ackRecord({ sequence: 1 }));
  notify(deltaEpoch, { id: '44444444-4444-4444-8444-444444444445', frame: '2', base: '1', epochValue: '8' });
  assert.match(deltaEpoch.error, /must name a keyframe/);

  const staleSequence = prepareObserver(); notify(staleSequence);
  staleSequence.pushBinary('in', record({ sequence: 2 })); staleSequence.pushBinary('out', ackRecord({ sequence: 1 }));
  notify(staleSequence, { id: '44444444-4444-4444-8444-444444444445', frame: '1', base: null, epochValue: '8' });
  assert.match(staleSequence.error, /did not advance/);
});

test('RDP delta names the last ACKed base and follows admitted pointer and keyboard input', () => {
  const observer = prepareObserver();
  const keyframeId = transferId;
  notify(observer, { id: keyframeId, frame: '1' });
  observer.pushBinary('in', record({ sequence: 2, id: keyframeId, body: cmrf({ frame: 1n }) }));
  observer.pushBinary('out', ackRecord({ sequence: 1, id: keyframeId }));

  const requestId = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
  observer.pushText('out', textRecord(commandEnvelope({ requestId, session: sessionId, generation: '1', command: { type: 'session_input', input: { type: 'rdp', events: [{ type: 'mouse_move' }, { type: 'key_down' }] } } })));
  observer.pushText('in', textRecord(replyEnvelope({ requestId, result: { type: 'session_input_accepted', sequence: '1' } })));
  assert.deepEqual(observer.inputSummary(`${sessionId}/1`), { accepted: 1, pointer: 1, keyboard: 1 });
  const inputDiagnostics = observer.evidence.sessionInputDiagnostics;
  assert.deepEqual(inputDiagnostics.records[0].eventCounts, { mouse_move: 1, key_down: 1 });
  assert.deepEqual(inputDiagnostics.records[0].reply, { acceptedSequence: '1' });
  assert.equal(JSON.stringify(inputDiagnostics).includes('scancode'), false);
  assert.equal(JSON.stringify(inputDiagnostics).includes('x'), false);

  const deltaId = '88888888-8888-4888-8888-888888888888';
  notify(observer, { id: deltaId, frame: '2', base: '1' });
  observer.pushBinary('in', record({ sequence: 3, id: deltaId, body: cmrf({ frame: 2n, base: 1n }) }));
  observer.pushBinary('out', ackRecord({ sequence: 2, id: deltaId }));
  assert.equal(observer.error, null);
  assert.equal(observer.hasAckedDelta(`${sessionId}/1`), true);
  assert.equal(observer.latestAckedFrameAfterInputs(`${sessionId}/1`, '1')?.sequence, '2');
  assert.equal(observer.latestAckedVisibleFrame(`${sessionId}/1`)?.sequence, '2');
  assert.equal(observer.latestAckedVisibleFrame(`${sessionId}/1`)?.keyframe, false);
  assert.equal(observer.latestAckedVisibleFrame(`${sessionId}/2`), null);
});

test('latest visible frame requires its own ACK and a same-epoch keyframe for the exact session', () => {
  const observer = prepareObserver();
  notify(observer);
  observer.pushBinary('in', record({ sequence: 2 }));
  assert.equal(observer.hasAckedKeyframe(`${sessionId}/1`), false);
  assert.equal(observer.latestAckedVisibleFrame(`${sessionId}/1`), null);
  observer.pushBinary('out', ackRecord({ sequence: 1 }));
  assert.equal(observer.latestAckedVisibleFrame(`${sessionId}/1`)?.keyframe, true);
  const deltaId = '88888888-8888-4888-8888-888888888888';
  notify(observer, { id: deltaId, frame: '2', base: '1' });
  observer.pushBinary('in', record({ sequence: 3, id: deltaId, body: cmrf({ frame: 2n, base: 1n }) }));
  assert.equal(observer.latestAckedVisibleFrame(`${sessionId}/1`), null);
  observer.pushBinary('out', ackRecord({ sequence: 2, id: deltaId }));
  assert.equal(observer.latestAckedVisibleFrame(`${sessionId}/1`)?.sequence, '2');
});

test('acknowledged keyframe baseline survives bounded frame-history eviction and clears on retirement', () => {
  const observer = prepareObserver(), key = `${sessionId}/1`;
  notify(observer, { frame: '1' });
  observer.pushBinary('in', record({ sequence: 2, body: cmrf({ frame: 1n }) }));
  observer.pushBinary('out', ackRecord({ sequence: 1 }));
  assert.equal(observer.hasAckedKeyframe(key), true);

  for (let frame = 2; frame <= 34; frame++) {
    const id = `88888888-8888-4888-8888-${BigInt(frame).toString(16).padStart(12, '0')}`;
    notify(observer, { id, frame: String(frame), base: String(frame - 1) });
    observer.pushBinary('in', record({ sequence: frame + 1, id, body: cmrf({ frame: BigInt(frame), base: BigInt(frame - 1) }) }));
    observer.pushBinary('out', ackRecord({ sequence: frame, id }));
  }
  assert.equal(observer.error, null);
  assert.equal(observer.evidence.frames.length, 32);
  assert.equal(observer.evidence.frames.some((frame) => frame.keyframe), false, 'the original keyframe has aged out of retained history');
  assert.equal(observer.latestAckedVisibleFrame(key)?.sequence, '34');
  assert.equal(observer.latestAckedVisibleFrame(key)?.keyframe, false);
  assert.equal(observer.presentation(sessionId, '1', '7', '34', 'b'.repeat(64)), true);

  const closeRequest = 'cccccccc-cccc-4ccc-8ccc-cccccccccccc';
  observer.pushText('out', textRecord(commandEnvelope({ requestId: closeRequest, session: sessionId, generation: '1', command: { type: 'close_session' } })));
  observer.pushText('in', textRecord(replyEnvelope({ requestId: closeRequest, result: { type: 'session_closed' } })));
  assert.equal(observer.hasAckedKeyframe(key), false);
  assert.equal(observer.latestAckedVisibleFrame(key), null);

  const socketClose = prepareObserver(), socketKey = `${sessionId}/1`;
  notify(socketClose);
  socketClose.pushBinary('in', record({ sequence: 2 }));
  socketClose.pushBinary('out', ackRecord({ sequence: 1 }));
  assert.equal(socketClose.hasAckedKeyframe(socketKey), true);
  socketClose.socketClosed('ws1');
  assert.equal(socketClose.hasAckedKeyframe(socketKey), false);
});

test('startup delta cannot satisfy the post-input wait without later admitted pointer and keyboard input', () => {
  const observer = prepareObserver();
  const keyId = transferId;
  notify(observer, { id: keyId, frame: '1' });
  observer.pushBinary('in', record({ sequence: 2, id: keyId, body: cmrf({ frame: 1n }) }));
  observer.pushBinary('out', ackRecord({ sequence: 1, id: keyId }));
  const startupDeltaId = '77777777-7777-4777-8777-777777777777';
  notify(observer, { id: startupDeltaId, frame: '2', base: '1' });
  observer.pushBinary('in', record({ sequence: 3, id: startupDeltaId, body: cmrf({ frame: 2n, base: 1n }) }));
  observer.pushBinary('out', ackRecord({ sequence: 2, id: startupDeltaId }));
  const key = `${sessionId}/1`;
  assert.equal(observer.hasAckedDelta(key), true);
  assert.equal(postInputDeltaFrame(observer, key, '1'), null);

  const pointerRequest = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
  const keyboardRequest = 'cccccccc-cccc-4ccc-8ccc-cccccccccccc';
  for (const [requestId, type] of [[pointerRequest, 'mouse_move'], [keyboardRequest, 'key_down']]) {
    observer.pushText('out', textRecord(commandEnvelope({ requestId, session: sessionId, generation: '1', command: { type: 'session_input', input: { type: 'rdp', events: [{ type }] } } })));
    observer.pushText('in', textRecord(replyEnvelope({ requestId, result: { type: 'session_input_accepted', sequence: type === 'mouse_move' ? '1' : '2' } })));
  }
  assert.equal(postInputDeltaFrame(observer, key, '1'), null);
  const afterInputId = '88888888-8888-4888-8888-888888888888';
  notify(observer, { id: afterInputId, frame: '3', base: '2' });
  observer.pushBinary('in', record({ sequence: 4, id: afterInputId, body: cmrf({ frame: 3n, base: 2n }) }));
  observer.pushBinary('out', ackRecord({ sequence: 3, id: afterInputId }));
  assert.equal(postInputDeltaFrame(observer, key, '1')?.sequence, '3');
});

test('input diagnostics count canonical scroll and only correlate exact accepted replies', () => {
  const observer = prepareObserver();
  const requestId = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
  const outbound = (rid) => observer.pushText('out', textRecord(commandEnvelope({ requestId: rid, session: sessionId, generation: '1', command: { type: 'session_input', input: { type: 'rdp', events: [{ type: 'scroll', delta: 120, vertical: true, x: 50, y: 60 }, { type: 'key_up', scancode: 31, extended: false }] } } })));
  outbound(requestId);
  observer.pushText('in', textRecord(replyEnvelope({ requestId: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', result: { type: 'session_input_accepted', sequence: '9' } })));
  assert.deepEqual(observer.inputSummary(`${sessionId}/1`), { accepted: 0, pointer: 0, keyboard: 0 });
  observer.pushText('in', textRecord(replyEnvelope({ requestId, result: { type: 'session_input_accepted', sequence: '9' } })));
  assert.equal(observer.error, null);
  assert.deepEqual(observer.inputSummary(`${sessionId}/1`), { accepted: 1, pointer: 1, keyboard: 1 });
  assert.deepEqual(observer.evidence.sessionInputDiagnostics.records[0].eventCounts, { scroll: 1, key_up: 1 });
  assert.deepEqual(observer.evidence.sessionInputDiagnostics.records[0].reply, { acceptedSequence: '9' });
  const serialized = JSON.stringify(observer.evidence.sessionInputDiagnostics);
  for (const secret of ['scancode', 'delta', 'vertical', 'x', 'y']) assert.equal(serialized.includes(`"${secret}"`), false);
});

test('input diagnostics retain allowlisted errors and do not count rejected or incomplete replies', () => {
  const observer = prepareObserver();
  const send = (requestId) => observer.pushText('out', textRecord(commandEnvelope({ requestId, session: sessionId, generation: '1', command: { type: 'session_input', input: { type: 'rdp', events: [{ type: 'scroll' }] } } })));
  const failedId = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
  send(failedId);
  observer.pushText('in', textRecord(replyEnvelope({ requestId: failedId, error: { code: 'stale_session', message: 'discarded' } })));
  const missingId = 'cccccccc-cccc-4ccc-8ccc-cccccccccccc';
  send(missingId);
  observer.pushText('in', textRecord(replyEnvelope({ requestId: missingId })));
  assert.deepEqual(observer.inputSummary(`${sessionId}/1`), { accepted: 0, pointer: 0, keyboard: 0 });
  assert.deepEqual(observer.evidence.sessionInputDiagnostics.records.map((record) => record.reply), [{ errorCode: 'stale_session' }, { missing: true }]);
  assert.equal(JSON.stringify(observer.evidence.sessionInputDiagnostics).includes('discarded'), false);
});

test('RDP delta naming a merely queued frame instead of the last ACK fails closed', () => {
  const observer = prepareObserver();
  const keyframeId = transferId;
  notify(observer, { id: keyframeId, frame: '1' });
  observer.pushBinary('in', record({ sequence: 2, id: keyframeId, body: cmrf({ frame: 1n }) }));
  const deltaId = '88888888-8888-4888-8888-888888888888';
  notify(observer, { id: deltaId, frame: '2', base: '1' });
  assert.match(observer.error, /last acknowledged base/);
});

test('RDP observer rejects notification and CMRF header identity mismatch', () => {
  const observer = prepareObserver();
  notify(observer, { epochValue: '8' });
  observer.pushBinary('in', record({ sequence: 2 }));
  assert.match(observer.error, /header disagrees/);
  assert.equal(observer.hasAckedKeyframe(`${sessionId}/1`), false);
});

test('RDP ACK before complete correlated assembly fails closed', () => {
  const observer = prepareObserver();
  notify(observer);
  observer.pushBinary('out', ackRecord({ sequence: 1 }));
  assert.match(observer.error, /ACK preceded/);
});

test('CMRF parser requires a keyframe to cover every tile and rejects malformed PNG dimensions', () => {
  assert.equal(inspectCmrf(cmrf())?.keyframe, true);
  const bad = cmrf(); bad.writeUInt16LE(63, 54); // rect width disagrees with IHDR.
  assert.equal(inspectCmrf(bad), null);
  const recordBytes = record(); recordBytes.writeUInt32LE(0, 48);
  assert.ok(decodeRdpRecord(recordBytes));
  assert.ok(inspectCmrf(recordBytes.subarray(60)));
});

test('multi-chunk 1080p CMRF waits for every chunk before reassembly or ACK', () => {
  const body = largeCmrf();
  assert.ok(body.length > 64 * 1024);
  assert.ok(inspectCmrf(body));
  const chunks = chunkRecords({ kind: 9, body, id: transferId, chunkMax: 64 * 1024 });
  assert.equal(chunks.length, 2);
  const observer = prepareObserver(); notify(observer);
  observer.pushBinary('in', chunks[0]);
  assert.equal(observer.error, null);
  assert.equal(observer.bufferedBytes, chunks[0].length - 60);
  assert.equal(observer.reservedTransferBytes, body.length);
  assert.equal(observer.latestFrame(`${sessionId}/1`), null);
  observer.pushBinary('in', chunks[1]);
  assert.equal(observer.error, null);
  assert.equal(observer.bufferedBytes, 0);
  assert.equal(observer.reservedTransferBytes, 0);
  assert.equal(observer.hasAckedKeyframe(`${sessionId}/1`), false);
  observer.pushBinary('out', ackRecord({ sequence: 1 }));
  assert.equal(observer.hasAckedKeyframe(`${sessionId}/1`), true);

  const earlyAck = prepareObserver(); notify(earlyAck);
  earlyAck.pushBinary('in', chunks[0]);
  earlyAck.pushBinary('out', ackRecord({ sequence: 1 }));
  assert.match(earlyAck.error, /ACK preceded/);
});

test('multi-chunk reassembly accepts reordered indices but rejects duplicate chunks', () => {
  const body = largeCmrf(), ordered = chunkRecords({ kind: 9, body, id: transferId, chunkMax: 64 * 1024 });
  const finalFirst = Buffer.from(ordered[1]); finalFirst.writeUInt32LE(2, 12);
  const firstLast = Buffer.from(ordered[0]); firstLast.writeUInt32LE(3, 12);
  const observer = prepareObserver(); notify(observer);
  observer.pushBinary('in', finalFirst);
  assert.equal(observer.error, null);
  assert.equal(observer.latestFrame(`${sessionId}/1`), null);
  assert.equal(observer.bufferedBytes, finalFirst.length - 60);
  observer.pushBinary('in', firstLast);
  assert.equal(observer.error, null);
  assert.equal(observer.latestFrame(`${sessionId}/1`)?.keyframe, true);

  const duplicate = prepareObserver();
  duplicate.pushBinary('in', Buffer.from(finalFirst));
  const repeated = Buffer.from(finalFirst); repeated.writeUInt32LE(3, 12);
  duplicate.pushBinary('in', repeated);
  assert.match(duplicate.error, /chunk metadata or uniqueness/);
});

test('multi-chunk workspace snapshot stays reserved until its exact byte total arrives', () => {
  const snapshot = Buffer.from(JSON.stringify({ workspace: { connections: [], padding: 'x'.repeat(300_000) } }));
  const chunks = chunkRecords({ kind: 7, body: snapshot, id: '55555555-5555-4555-8555-555555555556', firstSequence: 2, chunkMax: 256 * 1024 });
  assert.equal(chunks.length, 2);
  const observer = prepareObserver();
  observer.pushBinary('in', chunks[0]);
  assert.equal(observer.error, null);
  assert.equal(observer.bufferedBytes, chunks[0].length - 60);
  assert.equal(observer.reservedTransferBytes, snapshot.length);
  observer.pushBinary('in', chunks[1]);
  assert.equal(observer.error, null);
  assert.equal(observer.bufferedBytes, 0);
  assert.equal(observer.reservedTransferBytes, 0);
});

test('multi-chunk retained workspace and RDP payloads survive caller buffer zeroing', () => {
  const workspaceObserver = prepareObserver();
  const workspace = Buffer.from(JSON.stringify({ workspace: {
    connections: [{ id: connectionId, name: 'RDP_PROFILE_TEST', kind: 'rdp', settings: { type: 'rdp', value: { host: '10.200.0.103', port: 3389 } }, credential_source: { kind: 'object', value: credentialId } }],
    credentials: [{ id: credentialId, kind: 'password', username: 'owned-buffer-user' }], padding: 'x'.repeat(300_000),
  } }));
  const workspaceChunks = chunkRecords({ kind: 7, body: workspace, id: '55555555-5555-4555-8555-555555555558', firstSequence: 2, chunkMax: 256 * 1024 });
  assert.ok(workspaceChunks.length > 1);
  for (const chunk of workspaceChunks) {
    workspaceObserver.pushBinary('in', chunk);
    chunk.fill(0);
  }
  assert.equal(workspaceObserver.error, null);
  assert.equal(workspaceObserver.profileEvidence(connectionId)?.visible, true);
  assert.equal(workspaceObserver.profileEvidence(connectionId)?.usesCredential, true);
  assert.equal(workspaceObserver.evidence.profiles[0].username, 'owned-buffer-user');

  const frameObserver = prepareObserver(); notify(frameObserver);
  const frameChunks = chunkRecords({ kind: 9, body: largeCmrf(), id: transferId, chunkMax: 64 * 1024 });
  assert.ok(frameChunks.length > 1);
  for (const chunk of frameChunks) {
    frameObserver.pushBinary('in', chunk);
    chunk.fill(0);
  }
  assert.equal(frameObserver.error, null);
  assert.equal(frameObserver.latestFrame(`${sessionId}/1`)?.keyframe, true);
  assert.equal(frameObserver.bufferedBytes, 0);
  assert.equal(frameObserver.reservedTransferBytes, 0);
  frameObserver.pushBinary('out', ackRecord({ sequence: 1 }));
  assert.equal(frameObserver.hasAckedKeyframe(`${sessionId}/1`), true);
});

test('multi-chunk terminal data and its ACK advance strict binary sequences before RDP data', () => {
  const observer = prepareObserver();
  notify(observer);
  const terminalId = '55555555-5555-4555-8555-555555555559';
  const terminal = Buffer.alloc(64 * 1024 + 17, 0x74);
  const chunks = chunkRecords({ kind: 8, body: terminal, id: terminalId, firstSequence: 2, chunkMax: 64 * 1024 });
  assert.equal(chunks.length, 2);
  for (const chunk of chunks) observer.pushBinary('in', chunk);
  assert.equal(observer.error, null);
  observer.pushBinary('out', ackRecord({ kind: 8, sequence: 1, id: terminalId }));
  assert.equal(observer.error, null);

  observer.pushBinary('in', record({ kind: 9, sequence: 4 }));
  assert.equal(observer.error, null);
  observer.pushBinary('out', ackRecord({ sequence: 2 }));
  assert.equal(observer.error, null);
  assert.equal(observer.hasAckedKeyframe(`${sessionId}/1`), true);
});

test('CMW2 cancel releases only the matching partial transfer and socket close releases remaining buffers', () => {
  const body = largeCmrf(), chunks = chunkRecords({ kind: 9, body, id: transferId, chunkMax: 64 * 1024 });
  const observer = prepareObserver(); notify(observer);
  observer.pushBinary('in', chunks[0]);
  const before = observer.bufferedBytes;
  observer.pushBinary('in', record({ kind: 9, flag: 2, sequence: 3, id: '88888888-8888-4888-8888-888888888888', body: Buffer.alloc(0), chunkCount: 0, totalBytes: 0 }));
  assert.equal(observer.bufferedBytes, before);
  assert.equal(observer.reservedTransferBytes, body.length);
  observer.pushBinary('in', record({ kind: 9, flag: 2, sequence: 4, id: transferId, body: Buffer.alloc(0), chunkCount: 0, totalBytes: 0 }));
  assert.equal(observer.error, null);
  assert.equal(observer.bufferedBytes, 0);
  assert.equal(observer.reservedTransferBytes, 0);

  const socketClose = prepareObserver(); socketClose.pushBinary('in', chunks[0]);
  assert.ok(socketClose.bufferedBytes > 0);
  socketClose.socketClosed('ws1');
  assert.equal(socketClose.activeWs, null);
  assert.equal(socketClose.bufferedBytes, 0);
  assert.equal(socketClose.reservedTransferBytes, 0);
});

test('pending aggregate transfer reservations never exceed the observer bound', () => {
  const observer = prepareObserver();
  const workspaceBody = Buffer.alloc(256 * 1024);
  observer.pushBinary('in', record({ kind: 7, flag: 0, sequence: 2, id: '55555555-5555-4555-8555-555555555557', body: workspaceBody, chunkCount: 64, totalBytes: 16 * 1024 * 1024 }));
  observer.pushBinary('in', record({ kind: 9, flag: 0, sequence: 3, id: '88888888-8888-4888-8888-888888888887', body: Buffer.alloc(64 * 1024), chunkCount: 256, totalBytes: 16 * 1024 * 1024 }));
  assert.equal(observer.error, null);
  assert.equal(observer.reservedTransferBytes, 32 * 1024 * 1024);
  observer.pushBinary('in', record({ kind: 9, flag: 1, sequence: 4, id: '88888888-8888-4888-8888-888888888886', body: Buffer.alloc(60), totalBytes: 60 }));
  assert.match(observer.error, /observer bound exceeded/);
  assert.equal(observer.reservedTransferBytes, 32 * 1024 * 1024);
});

test('RDP profile proof rejects a different credential reference and non-Keep secret mutation', () => {
  for (const [credentialSource, secretIntent] of [
    [{ kind: 'object', value: '75' }, { type: 'keep' }],
    [{ kind: 'object', value: credentialId }, { type: 'replace', transfer_id: transferId }],
    [{ kind: 'inline', value: { username: 'fixture-user', has_secret: true } }, { type: 'keep' }],
  ]) {
    const observer = createRdpObserver({ profiles: [{ connectionId, credentialId, expectedHost: '10.200.0.103' }] }); observer.setProfileMarker(connectionId, 'RDP_PROFILE_TEST');
    observer.socketCreated('ws1', 'wss://localhost/api/v1/ws', 'wss://localhost'); observer.socketHandshake('ws1', 101);
    observer.pushText('out', textRecord({ ticket: 'a'.repeat(64), build_id: 'fixture-build-id', schema: 2 }));
    observer.pushText('in', textRecord({ bootstrap: { build_id: 'fixture-build-id', schema: 2, gateway_epoch: gatewayEpoch, lease_generation: '1', workspace_transfer_id: '66666666-6666-4666-8666-666666666666', capabilities: ['rdp', 'rdp_resize'], sessions: [] } }));
    observer.pushText('out', textRecord({ request_id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', command: { type: 'mutate', operation: { type: 'upsert_connection', value: { id: connectionId, name: 'RDP_PROFILE_TEST', kind: 'rdp', settings: { type: 'rdp', value: { host: '10.200.0.103', port: 3389 } }, credential_source: credentialSource }, secret_intent: secretIntent } } }));
    assert.equal(observer.profileEvidence(connectionId)?.committed, false);
    assert.equal(observer.profileEvidence(connectionId)?.usesCredential, false);
  }
});

test('RDP observer binds canonical unsaved ID 0 only to the exact committed reserved connection ID', () => {
  const fresh = createRdpObserver({ profiles: [{ connectionId, credentialId, expectedHost: '10.200.0.103' }] }); fresh.setProfileMarker(connectionId, 'RDP_PROFILE_TEST');
  fresh.socketCreated('ws1', 'wss://localhost/api/v1/ws', 'wss://localhost'); fresh.socketHandshake('ws1', 101);
  fresh.pushText('out', textRecord({ ticket: 'a'.repeat(64), build_id: 'fixture-build-id', schema: 2 }));
  fresh.pushText('in', textRecord({ bootstrap: { build_id: 'fixture-build-id', schema: 2, gateway_epoch: gatewayEpoch, lease_generation: '1', workspace_transfer_id: '66666666-6666-4666-8666-666666666666', capabilities: ['rdp', 'rdp_resize'], sessions: [] } }));
  const requestId = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
  fresh.pushText('out', textRecord({ request_id: requestId, command: { type: 'mutate', operation: { type: 'upsert_connection', value: { id: '0', name: 'RDP_PROFILE_TEST', kind: 'rdp', settings: { type: 'rdp', value: { host: '10.200.0.103', port: 3389 } }, credential_source: { kind: 'object', value: credentialId } }, secret_intent: { type: 'keep' } } } }));
  assert.equal(fresh.profileEvidence(connectionId)?.committed, false);
  fresh.pushText('in', textRecord({ request_id: requestId, result: { type: 'mutation_committed', result: { type: 'connection_id', id: connectionId } } }));
  assert.equal(fresh.profileEvidence(connectionId)?.committed, true);
  assert.equal(fresh.profileEvidence(connectionId)?.hostMatched, true);
  const snapshot = Buffer.from(JSON.stringify({ workspace: { connections: [{ id: connectionId, name: 'RDP_PROFILE_TEST', kind: 'rdp', settings: { type: 'rdp', value: { host: '10.200.0.103', port: 3389 } }, credential_source: { kind: 'object', value: credentialId } }], credentials: [{ id: credentialId, kind: 'password', name: 'fixture credential', username: 'fixture-user' }] } }));
  fresh.pushBinary('in', record({ kind: 7, sequence: 1, id: '55555555-5555-4555-8555-555555555555', body: snapshot }));
  assert.equal(fresh.profileEvidence(connectionId)?.visible, true);
  assert.equal(fresh.profileEvidence(connectionId)?.usesCredential, true);
});

test('RDP observer does not treat an unrelated existing ID as a new profile', () => {
  const observer = createRdpObserver({ profiles: [{ connectionId, credentialId, expectedHost: '10.200.0.103' }] }); observer.setProfileMarker(connectionId, 'RDP_PROFILE_TEST');
  observer.socketCreated('ws1', 'wss://localhost/api/v1/ws', 'wss://localhost'); observer.socketHandshake('ws1', 101);
  observer.pushText('out', textRecord({ ticket: 'a'.repeat(64), build_id: 'fixture-build-id', schema: 2 }));
  observer.pushText('in', textRecord({ bootstrap: { build_id: 'fixture-build-id', schema: 2, gateway_epoch: gatewayEpoch, lease_generation: '1', workspace_transfer_id: '66666666-6666-4666-8666-666666666666', capabilities: ['rdp', 'rdp_resize'], sessions: [] } }));
  const requestId = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
  observer.pushText('out', textRecord({ request_id: requestId, command: { type: 'mutate', operation: { type: 'upsert_connection', value: { id: '74', name: 'RDP_PROFILE_TEST', kind: 'rdp', settings: { type: 'rdp', value: { host: '10.200.0.103', port: 3389 } }, credential_source: { kind: 'object', value: credentialId } }, secret_intent: { type: 'keep' } } } }));
  assert.equal(observer.error, null);
  assert.equal(observer.profileEvidence(connectionId)?.committed, false);
  assert.equal(observer.profileEvidence(connectionId)?.hostMatched, false);
});

test('RDP observer rejects a new profile commit that returns a different connection ID', () => {
  const observer = createRdpObserver({ profiles: [{ connectionId, credentialId, expectedHost: '10.200.0.103' }] }); observer.setProfileMarker(connectionId, 'RDP_PROFILE_TEST');
  observer.socketCreated('ws1', 'wss://localhost/api/v1/ws', 'wss://localhost'); observer.socketHandshake('ws1', 101);
  observer.pushText('out', textRecord({ ticket: 'a'.repeat(64), build_id: 'fixture-build-id', schema: 2 }));
  observer.pushText('in', textRecord({ bootstrap: { build_id: 'fixture-build-id', schema: 2, gateway_epoch: gatewayEpoch, lease_generation: '1', workspace_transfer_id: '66666666-6666-4666-8666-666666666666', capabilities: ['rdp', 'rdp_resize'], sessions: [] } }));
  const requestId = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
  observer.pushText('out', textRecord({ request_id: requestId, command: { type: 'mutate', operation: { type: 'upsert_connection', value: { id: '0', name: 'RDP_PROFILE_TEST', kind: 'rdp', settings: { type: 'rdp', value: { host: '10.200.0.103', port: 3389 } }, credential_source: { kind: 'object', value: credentialId } }, secret_intent: { type: 'keep' } } } }));
  observer.pushText('in', textRecord({ request_id: requestId, result: { type: 'mutation_committed', result: { type: 'connection_id', id: '74' } } }));
  assert.match(observer.error, /expected connection ID/);
  assert.equal(observer.profileEvidence(connectionId)?.committed, false);
});

test('RDP observer permits only a committed credential unlink after sessions are closed', () => {
  const observer = prepareObserver();
  const closeRequest = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
  observer.pushText('out', textRecord(commandEnvelope({ requestId: closeRequest, session: sessionId, generation: '1', command: { type: 'close_session' } })));
  observer.pushText('in', textRecord(replyEnvelope({ requestId: closeRequest, result: { type: 'session_closed' } })));
  const requestId = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaab';
  observer.pushText('out', textRecord({ request_id: requestId, command: { type: 'mutate', operation: { type: 'upsert_connection', value: { id: connectionId, name: 'RDP_PROFILE_TEST', kind: 'rdp', settings: { type: 'rdp', value: { host: '10.200.0.103', port: 3389 } }, credential_source: { kind: 'prompt' } }, secret_intent: { type: 'keep' } } } }));
  observer.pushText('in', textRecord({ request_id: requestId, result: { type: 'mutation_committed', result: { type: 'connection_id', id: connectionId } } }));
  assert.equal(observer.error, null);
  assert.equal(observer.profileEvidence(connectionId)?.unlinked, true);
});

test('observer requires explicit positive IDs', () => {
  assert.throws(() => createRdpObserver(), /one or two RDP profiles/);
  assert.throws(() => createRdpObserver({ profiles: [{ connectionId: '0', credentialId, expectedHost: 'host' }] }), /profile identity/);
});

test('typed failed session status requires the exact session identity and does not imply close', () => {
  const observer = prepareObserver();
  const wrongGeneration = textRecord({ notification: { type: 'session_changed', session_id: sessionId, session_generation: '2', status: { type: 'failed', reason: 'setup' } } });
  const wrongSession = textRecord({ notification: { type: 'session_changed', session_id: gatewayEpoch, session_generation: '1', status: { type: 'failed', reason: 'setup' } } });
  observer.pushText('in', wrongGeneration);
  observer.pushText('in', wrongSession);
  assert.deepEqual(observer.session(`${sessionId}/1`), { sessionId, generation: '1', connectionId, kind: 'rdp', status: 'connecting', connected: false, failed: false, failureReason: null, resizeReady: false, closed: false });
  observer.pushText('in', textRecord({ notification: { type: 'session_changed', session_id: sessionId, session_generation: '1', status: { type: 'failed', reason: 'trust_rejected' } } }));
  assert.equal(observer.hasFailedSession(`${sessionId}/1`), true);
  assert.equal(observer.session(`${sessionId}/1`)?.failureReason, 'trust_rejected');
  assert.equal(observer.session(`${sessionId}/1`)?.closed, false);
});

test('SessionFailed marks failure while only its correlated close result marks closed', () => {
  const observer = prepareObserver();
  observer.pushText('in', textRecord({ notification: { type: 'session_failed', session_id: sessionId, session_generation: '1', reason: 'trust_rejected' } }));
  assert.equal(observer.hasFailedSession(`${sessionId}/1`), true);
  assert.equal(observer.session(`${sessionId}/1`)?.closed, false);
  const closeRequest = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
  observer.pushText('out', textRecord(commandEnvelope({ requestId: closeRequest, session: sessionId, generation: '1', command: { type: 'close_session' } })));
  observer.pushText('in', textRecord(replyEnvelope({ requestId: closeRequest, result: { type: 'session_closed' } })));
  assert.equal(observer.session(`${sessionId}/1`)?.failed, true);
  assert.equal(observer.session(`${sessionId}/1`)?.closed, true);
  const close = observer.evidence.commandDiagnostics.records.find((entry) => entry.commandType === 'close_session');
  assert.deepEqual(close, { requestId: closeRequest, commandType: 'close_session', sessionId, generation: '1', targetConnectionId: null, reply: { successType: 'session_closed' } });
});

test('RDP liveness retains exact failed, disconnected, exited, and closed states', () => {
  for (const status of [
    { type: 'failed', reason: 'setup' },
    { type: 'disconnected' },
    { type: 'exited', success: false, code: 1 },
  ]) {
    const observer = prepareObserver();
    observer.pushText('in', textRecord({ notification: { type: 'session_changed', session_id: sessionId, session_generation: '1', status } }));
    assert.deepEqual(observer.sessionLiveness(`${sessionId}/1`), { status: status.type, failed: status.type === 'failed', closed: false });
  }
  const observer = prepareObserver(), closeId = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaac';
  observer.pushText('in', textRecord({ notification: { type: 'session_changed', session_id: sessionId, session_generation: '1', status: { type: 'connected' } } }));
  observer.pushText('out', textRecord(commandEnvelope({ requestId: closeId, session: sessionId, generation: '1', command: { type: 'close_session' } })));
  observer.pushText('in', textRecord(replyEnvelope({ requestId: closeId, result: { type: 'session_closed' } })));
  assert.deepEqual(observer.sessionLiveness(`${sessionId}/1`), { status: 'closed', failed: false, closed: true });
});

test('certificate decision counts only after the exact session challenge gets ChallengeResponded', () => {
  const observer = prepareObserver(); issueCertificateChallenge(observer);
  const requestId = respondToChallenge(observer);
  assert.equal(observer.counts.challengeRejected, 0);
  observer.pushText('in', textRecord(replyEnvelope({ requestId, result: { type: 'challenge_responded' } })));
  assert.equal(observer.error, null);
  assert.equal(observer.counts.challengeRejected, 1);

  issueCertificateChallenge(observer, { id: 'aaaaaaaa-cccc-4aaa-8aaa-aaaaaaaaaaac' });
  const acceptId = 'aaaaaaaa-bbbb-4aaa-8aaa-aaaaaaaaaaac';
  respondToChallenge(observer, { challengeId: 'aaaaaaaa-cccc-4aaa-8aaa-aaaaaaaaaaac', requestId: acceptId, accepted: true });
  assert.equal(observer.counts.challengeAccepted, 0);
  observer.pushText('in', textRecord(replyEnvelope({ requestId: acceptId, result: { type: 'challenge_responded' } })));
  assert.equal(observer.counts.challengeAccepted, 1);
});

test('certificate decision with wrong session or generation fails closed without counting', () => {
  for (const mismatch of [{ session: gatewayEpoch, generation: '1' }, { session: sessionId, generation: '2' }]) {
    const observer = prepareObserver(); issueCertificateChallenge(observer);
    respondToChallenge(observer, mismatch);
    assert.match(observer.error, /challenge response request identity/);
    assert.equal(observer.counts.challengeRejected, 0);
    assert.equal(observer.counts.challengeAccepted, 0);
  }
});

test('challenge errors and missing results never count as resolved certificate decisions', () => {
  const errorObserver = prepareObserver(); issueCertificateChallenge(errorObserver);
  const errorId = respondToChallenge(errorObserver);
  errorObserver.pushText('in', textRecord(replyEnvelope({ requestId: errorId, error: { code: 'validation_failed' } })));
  assert.match(errorObserver.error, /lacked its exact correlated ChallengeResponded/);
  assert.equal(errorObserver.counts.challengeRejected, 0);

  const missingObserver = prepareObserver(); issueCertificateChallenge(missingObserver);
  const missingId = respondToChallenge(missingObserver);
  missingObserver.pushText('in', textRecord({ ...replyEnvelope({ requestId: missingId }), notification: { type: 'session_changed', session_id: sessionId, session_generation: '1', status: { type: 'failed', reason: 'setup' } } }));
  assert.match(missingObserver.error, /lacked its exact correlated ChallengeResponded/);
  assert.equal(missingObserver.counts.challengeRejected, 0);
});

test('safe command diagnostics correlate open/close requests and retain only canonical fields', () => {
  const observer = prepareObserver();
  const openId = 'bbbbbbbb-cccc-4bbb-8bbb-bbbbbbbbbbbc';
  observer.pushText('out', textRecord(commandEnvelope({ requestId: openId, command: { type: 'open_session', target: { type: 'saved', connection_id: connectionId }, size: { cols: 80, rows: 24 } } })));
  observer.pushText('in', textRecord(replyEnvelope({ requestId: openId, result: { type: 'session_opened', value: { id: gatewayEpoch, generation: '2', kind: 'rdp', saved_connection_id: null, status: { type: 'connecting' }, rdp_resize_ready: false } } })));
  const closeId = 'bbbbbbbb-cccc-4bbb-8bbb-bbbbbbbbbbbd';
  observer.pushText('out', textRecord(commandEnvelope({ requestId: closeId, session: sessionId, generation: '1', command: { type: 'close_session' } })));
  observer.pushText('in', textRecord(replyEnvelope({ requestId: closeId, error: { code: 'session_failed', message: 'PRIVATE RAW ERROR TEXT', details: { type: 'session_failed', reason: 'setup', private: 'DO_NOT_KEEP' } } })));
  const evidence = observer.evidence.commandDiagnostics;
  assert.equal(evidence.sendCount, 3);
  assert.equal(evidence.records[1].commandType, 'open_session');
  assert.equal(evidence.records[1].targetConnectionId, connectionId);
  assert.deepEqual(evidence.records[1].reply, { successType: 'session_opened' });
  assert.deepEqual(evidence.records[2], { requestId: closeId, commandType: 'close_session', sessionId, generation: '1', targetConnectionId: null, reply: { errorCode: 'session_failed', detailReason: 'setup' } });
  assert.equal(JSON.stringify(evidence).includes('PRIVATE RAW ERROR TEXT'), false);
  assert.equal(JSON.stringify(evidence).includes('DO_NOT_KEEP'), false);
  assert.equal(observer.session(`${sessionId}/1`)?.closed, false);
});

test('safe command diagnostics are bounded and unknown error text stays discarded', () => {
  const diagnostics = new SafeCommandDiagnostics();
  const requestIds = [];
  for (let index = 0; index < 17; index++) {
    const requestId = `bbbbbbbb-cccc-4bbb-8bbb-${String(index).padStart(12, '0')}`;
    if (diagnostics.sent({ commandType: 'close_session', requestId, sessionId, generation: '1' })) requestIds.push(requestId);
  }
  diagnostics.replied(requestIds[0], { error: { code: 'unrecognized_private_code', message: 'SECRET STRING', details: { type: 'session_failed', reason: 'invented_reason' } } });
  const evidence = diagnostics.snapshot();
  assert.equal(evidence.sendCount, 17);
  assert.equal(evidence.records.length, 16);
  assert.equal(evidence.truncated, true);
  assert.deepEqual(evidence.records[0].reply, { errorCode: null, detailReason: null });
  assert.equal(JSON.stringify(evidence).includes('SECRET STRING'), false);
  assert.equal(JSON.stringify(evidence).includes('invented_reason'), false);
});

test('safe session input diagnostics evict completed history while preserving recent duplicate detection', () => {
  const diagnostics = new SafeSessionInputDiagnostics();
  const requestIds = Array.from({ length: 48 }, (_, index) => `bbbbbbbb-cccc-4bbb-8bbb-${String(index).padStart(12, '0')}`);
  for (let index = 0; index < requestIds.length; index++) {
    assert.equal(diagnostics.sent({ requestId: requestIds[index], sessionId, generation: '1', events: [{ type: 'key_down', scancode: 42 }] }), true);
    assert.notEqual(diagnostics.replied(requestIds[index], { result: { type: 'session_input_accepted', sequence: String(index + 1) } }), null);
  }
  const snapshot = diagnostics.snapshot();
  assert.equal(snapshot.sendCount, 48);
  assert.equal(snapshot.records.length, 32);
  assert.equal(snapshot.truncated, true);
  assert.equal(snapshot.records[0].requestId, requestIds[16]);
  assert.equal(snapshot.records.at(-1).requestId, requestIds[47]);
  assert.equal(diagnostics.sent({ requestId: requestIds[47], sessionId, generation: '1', events: [] }), false);
  assert.equal(diagnostics.sent({ requestId: requestIds[0], sessionId, generation: '1', events: [] }), true, 'evicted IDs leave the bounded duplicate-detection window');
  assert.equal(diagnostics.sent({ requestId: 'invalid', sessionId, generation: '1', events: [] }), false);
  assert.equal(JSON.stringify(snapshot).includes('scancode'), false);
});

test('safe session input diagnostics still enforce the exact in-flight bound', () => {
  const diagnostics = new SafeSessionInputDiagnostics();
  const requestIds = Array.from({ length: 17 }, (_, index) => `bbbbbbbb-cccc-4bbb-8bbb-${String(index).padStart(12, '0')}`);
  for (let index = 0; index < 16; index++) assert.equal(diagnostics.sent({ requestId: requestIds[index], sessionId, generation: '1', events: [] }), true);
  assert.equal(diagnostics.sent({ requestId: requestIds[16], sessionId, generation: '1', events: [] }), false);
  assert.equal(diagnostics.snapshot().records.length, 16);
  assert.equal(diagnostics.snapshot().sendCount, 16);
});

test('more than 32 sequential accepted WIRE inputs do not fail when diagnostic history rolls over', () => {
  const observer = prepareObserver();
  for (let index = 0; index < 48; index++) {
    const requestId = `bbbbbbbb-cccc-4bbb-8bbb-${String(index).padStart(12, '0')}`;
    observer.pushText('out', textRecord(commandEnvelope({ requestId, session: sessionId, generation: '1', command: { type: 'session_input', input: { type: 'rdp', events: [{ type: 'key_down', scancode: index }] } } })));
    observer.pushText('in', textRecord(replyEnvelope({ requestId, result: { type: 'session_input_accepted', sequence: String(index + 1) } })));
    assert.equal(observer.error, null);
  }
  assert.deepEqual(observer.inputSummary(`${sessionId}/1`), { accepted: 48, pointer: 0, keyboard: 48 });
  const snapshot = observer.evidence.sessionInputDiagnostics;
  assert.equal(snapshot.sendCount, 48);
  assert.equal(snapshot.records.length, 32);
  assert.equal(snapshot.truncated, true);
  assert.equal(snapshot.records[0].requestId, 'bbbbbbbb-cccc-4bbb-8bbb-000000000016');
  assert.equal(JSON.stringify(snapshot).includes('scancode'), false);
});
