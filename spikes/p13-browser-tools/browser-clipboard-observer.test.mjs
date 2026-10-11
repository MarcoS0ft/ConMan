import test from 'node:test';
import assert from 'node:assert/strict';
import { createClipboardObserver } from './browser-clipboard-observer.mjs';

const EPOCH = '11111111-1111-4111-8111-111111111111';
const SESSION = '22222222-2222-4222-8222-222222222222';
const REQUEST = '33333333-3333-4333-8333-333333333333';
const INPUT_REQUEST = '33333333-3333-4333-8333-333333333334';
const REJECTED_INPUT_REQUEST = '33333333-3333-4333-8333-333333333335';
const OPEN_REQUEST = '88888888-8888-4888-8888-888888888888';
const CHALLENGE_REQUEST = '99999999-9999-4999-8999-999999999999';
const CHALLENGE = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const CONNECTION = '73';
const PASTE_TRANSFER = '44444444-4444-4444-8444-444444444444';
const REMOTE_TRANSFER = '55555555-5555-4555-8555-555555555555';
const ORIGIN = 'https://127.0.0.1:8787';
const PASTE_MARKER = 'CONMAN_BROWSER_CLIPBOARD_PASTE_20261010';
const REMOTE_MARKER = 'CONMAN_WIN11_CLIPBOARD_COPY_20261010';

function sessionOpened(value) {
  value.pushText('out', JSON.stringify({ request_id: OPEN_REQUEST, gateway_epoch: EPOCH, lease_generation: '9', session_id: null, session_generation: null, command: { type: 'open_session', target: { type: 'saved', connection_id: CONNECTION }, size: { cols: 80, rows: 24 } } }));
  value.pushText('in', JSON.stringify({ request_id: OPEN_REQUEST, gateway_epoch: EPOCH, lease_generation: '9', result: { type: 'session_opened', value: { id: SESSION, generation: '7', kind: 'rdp', status: { type: 'connected' }, rdp_resize_ready: false } } }));
  value.pushText('in', notify({ type: 'session_changed', session_id: SESSION, session_generation: '7', status: { type: 'connected' } }));
}

function observer() {
  const value = createClipboardObserver({ expectedPasteText: PASTE_MARKER, expectedRemoteText: REMOTE_MARKER, connectionId: CONNECTION });
  assert.equal(value.socketCreated('ws1', `${ORIGIN}/api/v1/ws`, ORIGIN), true);
  assert.equal(value.socketHandshake('ws1', 101), true);
  value.pushText('out', JSON.stringify({ ticket: 'x'.repeat(64), build_id: 'build', schema: 1 }));
  value.pushText('in', JSON.stringify({ bootstrap: { build_id: 'build', schema: 1, gateway_epoch: EPOCH, lease_generation: '9', workspace_transfer_id: '66666666-6666-4666-8666-666666666666', capabilities: ['rdp', 'text_clipboard'], sessions: [], control_state: 'controlled_by_this_browser', limits: { max_clipboard_bytes: 1024 * 1024 } } }));
  assert.equal(value.activeWs, 'ws1');
  sessionOpened(value);
  assert.equal(value.session.connected, true);
  return value;
}
function envelope(type, fields = {}) { return { gateway_epoch: EPOCH, lease_generation: '9', [type]: fields }; }
function notify(notification) { return JSON.stringify({ gateway_epoch: EPOCH, lease_generation: '9', notification }); }
function command(observer, requestId = REQUEST, transferId = PASTE_TRANSFER, session = SESSION, generation = '7') {
  observer.pushText('out', JSON.stringify({ request_id: requestId, gateway_epoch: EPOCH, lease_generation: '9', session_id: session, session_generation: generation, command: { type: 'clipboard_paste_text', transfer_id: transferId } }));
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
  const value = observer(); command(value);
  ready(value);
  value.pushBinary('out', record({ sequence: 1, transferId: PASTE_TRANSFER, bytes: Buffer.from(PASTE_MARKER) }));
  value.pushBinary('in', record({ flag: 4, sequence: 1, transferId: PASTE_TRANSFER }));
  accepted(value);
  assert.equal(value.error, null);
  assert.equal(value.hasPasteAdmission(PASTE_TRANSFER), true);
  assert.equal(value.pasteProof.matchesFixtureMarker, true);
  assert.deepEqual(value.evidence.paste, { transferId: PASTE_TRANSFER, bytes: Buffer.byteLength(PASTE_MARKER), sha256: value.pasteProof.sha256, matchesFixtureMarker: true, complete: true, queueAdmission: true, serverAck: true });
  assert.equal(JSON.stringify(value.evidence).includes(PASTE_MARKER), false);
});

test('remote clipboard offer requires exact session generation, increasing revision, full text and browser ACK', () => {
  const value = observer(); value.armRemoteCopy(); offer(value);
  value.pushBinary('in', record({ sequence: 1, transferId: REMOTE_TRANSFER, bytes: Buffer.from(REMOTE_MARKER) }));
  value.pushBinary('out', record({ flag: 4, sequence: 1, transferId: REMOTE_TRANSFER }));
  assert.equal(value.error, null);
  assert.equal(value.hasRemoteTransferAcked(REMOTE_TRANSFER), true);
  assert.equal(value.remoteProof.matchesFixtureMarker, true);
  assert.deepEqual(value.evidence.remote, { transferId: REMOTE_TRANSFER, revision: '1', bytes: Buffer.byteLength(REMOTE_MARKER), sha256: value.remoteProof.sha256, matchesFixtureMarker: true, complete: true, browserAck: true });
  assert.equal(JSON.stringify(value.evidence).includes(REMOTE_MARKER), false);
});

test('remote offer revisions must increase for each exact session offer', () => {
  const value = observer(); offer(value);
  offer(value, { transferId: '77777777-7777-4777-8777-777777777777', revision: '2' });
  assert.equal(value.error, null);
  assert.equal(value.evidence.counts.remoteOffers, 2);
});

test('ClipboardAccepted may precede WIRE ACK but cannot qualify until both arrive', () => {
  const value = observer(); command(value); ready(value);
  value.pushBinary('out', record({ sequence: 1, transferId: PASTE_TRANSFER, bytes: Buffer.from(PASTE_MARKER) }));
  accepted(value);
  assert.equal(value.hasPasteAdmission(PASTE_TRANSFER), false);
  value.pushBinary('in', record({ flag: 4, sequence: 1, transferId: PASTE_TRANSFER }));
  assert.equal(value.hasPasteAdmission(PASTE_TRANSFER), true);
});

test('multi-chunk remote clipboard text assembles reordered chunks and ACKs only after the full payload', () => {
  const marker = 'M'.repeat(300 * 1024 + 17);
  const value = createClipboardObserver({ expectedPasteText: 'paste', expectedRemoteText: marker, connectionId: CONNECTION });
  value.socketCreated('ws1', `${ORIGIN}/api/v1/ws`, ORIGIN); value.socketHandshake('ws1', 101);
  value.pushText('out', JSON.stringify({ ticket: 'x'.repeat(64), build_id: 'build', schema: 1 }));
  value.pushText('in', JSON.stringify({ bootstrap: { build_id: 'build', schema: 1, gateway_epoch: EPOCH, lease_generation: '9', workspace_transfer_id: '66666666-6666-4666-8666-666666666666', capabilities: ['text_clipboard'], sessions: [], control_state: 'controlled_by_this_browser', limits: { max_clipboard_bytes: 1024 * 1024 } } }));
  sessionOpened(value); value.armRemoteCopy();
  offer(value);
  const bytes = Buffer.from(marker), chunkSize = 256 * 1024, total = bytes.length;
  const first = bytes.subarray(0, chunkSize), last = bytes.subarray(chunkSize);
  value.pushBinary('in', record({ flag: 1, sequence: 1, transferId: REMOTE_TRANSFER, bytes: last, index: 1, count: 2, total }));
  assert.equal(value.error, null); assert.equal(value.remoteProof, null);
  value.pushBinary('in', record({ flag: 0, sequence: 2, transferId: REMOTE_TRANSFER, bytes: first, index: 0, count: 2, total }));
  assert.equal(value.error, null); assert.equal(value.remoteProof.matchesFixtureMarker, true);
  value.pushBinary('out', record({ flag: 4, sequence: 1, transferId: REMOTE_TRANSFER }));
  assert.equal(value.hasRemoteTransferAcked(REMOTE_TRANSFER), true);
});

test('clipboard upload DATA before exact ready grant fails closed', () => {
  const value = observer(); command(value);
  value.pushBinary('out', record({ sequence: 1, transferId: PASTE_TRANSFER, bytes: Buffer.from(PASTE_MARKER) }));
  assert.match(value.error, /before its exact ready grant/);
  assert.equal(value.pasteProof, null);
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
  const value = createClipboardObserver({ expectedPasteText: PASTE_MARKER, expectedRemoteText: REMOTE_MARKER, connectionId: CONNECTION });
  value.socketCreated('ws1', `${ORIGIN}/api/v1/ws`, ORIGIN); value.socketHandshake('ws1', 101);
  value.pushText('out', JSON.stringify({ ticket: 'x'.repeat(64), build_id: 'build', schema: 1 }));
  value.pushText('in', JSON.stringify({ bootstrap: { build_id: 'build', schema: 1, gateway_epoch: EPOCH, lease_generation: '9', workspace_transfer_id: '66666666-6666-4666-8666-666666666666', capabilities: ['text_clipboard'], sessions: [], control_state: 'read_only_other_browser', limits: { max_clipboard_bytes: 1048576 } } }));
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
  assert.equal(value.remoteProof, null);

  value.armRemoteCopy();
  const transferId = '77777777-7777-4777-8777-777777777777';
  offer(value, { transferId, revision: '2' });
  value.pushBinary('in', record({ sequence: 2, transferId, bytes: Buffer.from(REMOTE_MARKER) }));
  value.pushBinary('out', record({ flag: 4, sequence: 2, transferId }));
  assert.equal(value.error, null);
  assert.equal(value.remoteProof.matchesFixtureMarker, true);
  assert.equal(value.remoteProof.transferId, transferId);
  assert.equal(value.hasRemoteTransferAcked(transferId), true);
  assert.equal(value.hasRemoteTransferAcked(REMOTE_TRANSFER), false);
});

test('a pre-arm offer whose DATA is delayed until after arming cannot qualify', () => {
  const value = observer();
  offer(value, { revision: '1' });
  value.armRemoteCopy();
  value.pushBinary('in', record({ sequence: 1, transferId: REMOTE_TRANSFER, bytes: Buffer.from(REMOTE_MARKER) }));
  value.pushBinary('out', record({ flag: 4, sequence: 1, transferId: REMOTE_TRANSFER }));
  assert.equal(value.error, null);
  assert.equal(value.remoteProof, null);
  assert.equal(value.hasRemoteTransferAcked(REMOTE_TRANSFER), false);

  const nextTransferId = '77777777-7777-4777-8777-777777777777';
  offer(value, { transferId: nextTransferId, revision: '2' });
  value.pushBinary('in', record({ sequence: 2, transferId: nextTransferId, bytes: Buffer.from(REMOTE_MARKER) }));
  value.pushBinary('out', record({ flag: 4, sequence: 2, transferId: nextTransferId }));
  assert.equal(value.error, null);
  assert.equal(value.hasRemoteTransferAcked(nextTransferId), true);
});

test('ClipboardAccepted correlates by exact original request and validates its queue sequence', () => {
  const unrelated = observer(); command(unrelated); ready(unrelated); accepted(unrelated, { requestId: '77777777-7777-4777-8777-777777777777' });
  assert.equal(unrelated.error, null); assert.equal(unrelated.hasPasteAdmission(PASTE_TRANSFER), false);
  for (const fields of [{ sequence: 'bad' }, { epoch: '77777777-7777-4777-8777-777777777777' }, { lease: '10' }]) {
    const value = observer(); command(value); ready(value); accepted(value, fields); assert.match(value.error, /ClipboardAccepted correlation invalid/);
  }
});

test('session input diagnostics correlate exact session authority, retire replies, and retain only bounded enums', () => {
  let now = 10;
  const value = createClipboardObserver({ expectedPasteText: PASTE_MARKER, expectedRemoteText: REMOTE_MARKER, connectionId: CONNECTION, clock: () => now });
  value.socketCreated('ws1', `${ORIGIN}/api/v1/ws`, ORIGIN);
  value.socketHandshake('ws1', 101);
  value.pushText('out', JSON.stringify({ ticket: 'x'.repeat(64), build_id: 'build', schema: 1 }));
  value.pushText('in', JSON.stringify({ bootstrap: { build_id: 'build', schema: 1, gateway_epoch: EPOCH, lease_generation: '9', workspace_transfer_id: '66666666-6666-4666-8666-666666666666', capabilities: ['rdp', 'text_clipboard'], sessions: [], control_state: 'controlled_by_this_browser', limits: { max_clipboard_bytes: 1024 * 1024 } } }));
  sessionOpened(value);

  sessionInput(value, INPUT_REQUEST);
  sessionInput(value, '77777777-7777-4777-8777-777777777777', { session: '77777777-7777-4777-8777-777777777778' });
  assert.equal(value.evidence.counts.sessionInputSent, 1);
  assert.equal(value.evidence.counts.sessionInputReplied, 0);
  assert.equal(value.evidence.counts.sessionInputAccepted, 0);
  assert.equal(value.evidence.counts.sessionInputRejected, 0);
  assert.equal(value.evidence.sessionInput.outstanding, 1);
  assert.equal(value.evidence.sessionInput.peakOutstanding, 1);

  sessionInputReply(value, INPUT_REQUEST, { lease: '10' });
  assert.equal(value.evidence.counts.sessionInputCorrelationMismatches, 1);
  assert.equal(value.evidence.sessionInput.outstanding, 1);
  now = 42.125;
  sessionInputReply(value, INPUT_REQUEST);
  assert.equal(value.evidence.counts.sessionInputReplied, 1);
  assert.equal(value.evidence.counts.sessionInputAccepted, 1);
  assert.equal(value.evidence.sessionInput.outstanding, 0);
  assert.equal(value.evidence.sessionInput.maxRttMs, 32.125);

  sessionInput(value, REJECTED_INPUT_REQUEST);
  sessionInputReply(value, REJECTED_INPUT_REQUEST, { error: { code: 'queue_full', message: 'sensitive text is never retained' } });
  assert.equal(value.evidence.counts.sessionInputReplied, 2);
  assert.equal(value.evidence.counts.sessionInputRejected, 1);
  assert.deepEqual(value.evidence.sessionInput.errorCodes, { queue_full: 1 });
  assert.equal(value.evidence.sessionInput.outstanding, 0);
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
  assert.equal(value.evidence.counts.sessionInputSent, 128);
  assert.equal(value.evidence.counts.sessionInputUntracked, 1);
  assert.equal(value.evidence.sessionInput.outstanding, 128);
  assert.equal(value.evidence.sessionInput.peakOutstanding, 128);
  assert.equal(JSON.stringify(value.evidence).includes('33333333-'), false);
});

test('clipboard record validation rejects duplicate ACK, early ACK, malformed UTF-8, wrong marker and bound overflow', () => {
  const early = observer(); offer(early); early.pushBinary('out', record({ flag: 4, sequence: 1, transferId: REMOTE_TRANSFER })); assert.match(early.error, /ACK preceded complete DATA/);
  const duplicate = observer(); offer(duplicate); duplicate.pushBinary('in', record({ sequence: 1, transferId: REMOTE_TRANSFER, bytes: Buffer.from(REMOTE_MARKER) })); duplicate.pushBinary('out', record({ flag: 4, sequence: 1, transferId: REMOTE_TRANSFER })); duplicate.pushBinary('out', record({ flag: 4, sequence: 2, transferId: REMOTE_TRANSFER })); assert.match(duplicate.error, /ACK preceded complete DATA or was duplicated/);
  const utf8 = observer(); offer(utf8); utf8.pushBinary('in', record({ sequence: 1, transferId: REMOTE_TRANSFER, bytes: Buffer.from([0xff]) })); assert.match(utf8.error, /valid UTF-8/);
  const mismatch = observer(); mismatch.armRemoteCopy(); offer(mismatch); mismatch.pushBinary('in', record({ sequence: 1, transferId: REMOTE_TRANSFER, bytes: Buffer.from('unexpected') })); assert.match(mismatch.error, /armed remote clipboard offer.*fixture marker/);
  const nul = observer(); offer(nul); nul.pushBinary('in', record({ sequence: 1, transferId: REMOTE_TRANSFER, bytes: Buffer.from('text\0tail') })); assert.match(nul.error, /NUL/);
  const bounded = createClipboardObserver({ expectedPasteText: 'x', expectedRemoteText: 'y', maxBytes: 1, connectionId: CONNECTION });
  bounded.socketCreated('ws1', `${ORIGIN}/api/v1/ws`, ORIGIN); bounded.socketHandshake('ws1', 101); bounded.pushText('out', JSON.stringify({ ticket: 'x'.repeat(64), build_id: 'build', schema: 1 }));
  bounded.pushText('in', JSON.stringify({ bootstrap: { build_id: 'build', schema: 1, gateway_epoch: EPOCH, lease_generation: '9', workspace_transfer_id: '66666666-6666-4666-8666-666666666666', capabilities: ['text_clipboard'], sessions: [], control_state: 'controlled_by_this_browser', limits: { max_clipboard_bytes: 1048576 } } }));
  sessionOpened(bounded); command(bounded); ready(bounded);
  bounded.pushBinary('out', record({ sequence: 1, transferId: PASTE_TRANSFER, bytes: Buffer.from('xx') })); assert.match(bounded.error, /capability byte limit/);
});


test('certificate acceptance requires the pending RDP challenge, exact session generation, and correlated reply', () => {
  const value = observer();
  value.pushText('in', notify({ type: 'challenge_issued', challenge: { challenge_id: CHALLENGE, session_id: SESSION, session_generation: '7', remaining_ms: 120000, kind: { type: 'rdp_certificate' } } }));
  assert.equal(value.certificatePending, true);
  value.pushText('out', JSON.stringify({ request_id: CHALLENGE_REQUEST, gateway_epoch: EPOCH, lease_generation: '9', session_id: SESSION, session_generation: '7', command: { type: 'respond_challenge', challenge_id: CHALLENGE, response: { type: 'accept_rdp_certificate' } } }));
  value.pushText('in', JSON.stringify({ request_id: CHALLENGE_REQUEST, gateway_epoch: EPOCH, lease_generation: '9', result: { type: 'challenge_responded' } }));
  assert.equal(value.error, null);
  assert.equal(value.certificatePending, false);
  assert.equal(value.certificateAccepted, true);
  assert.equal(value.evidence.counts.certificateAccepted, 1);
});

test('challenge issued for a stale session and accept commands for the wrong generation cannot qualify', () => {
  const stale = observer();
  stale.pushText('in', notify({ type: 'challenge_issued', challenge: { challenge_id: CHALLENGE, session_id: '77777777-7777-4777-8777-777777777777', session_generation: '7', remaining_ms: 120000, kind: { type: 'rdp_certificate' } } }));
  assert.equal(stale.certificatePending, false);
  assert.equal(stale.evidence.counts.certificateChallenges, 0);

  const wrongGeneration = observer();
  wrongGeneration.pushText('in', notify({ type: 'challenge_issued', challenge: { challenge_id: CHALLENGE, session_id: SESSION, session_generation: '7', remaining_ms: 120000, kind: { type: 'rdp_certificate' } } }));
  wrongGeneration.pushText('out', JSON.stringify({ request_id: CHALLENGE_REQUEST, gateway_epoch: EPOCH, lease_generation: '9', session_id: SESSION, session_generation: '8', command: { type: 'respond_challenge', challenge_id: CHALLENGE, response: { type: 'accept_rdp_certificate' } } }));
  assert.match(wrongGeneration.error, /exact session generation/);
});

test('clipboard observer requires authenticated same-origin WIRE2 and TextClipboard capability', () => {
  const wrongOrigin = createClipboardObserver({ expectedPasteText: 'x', expectedRemoteText: 'y', connectionId: CONNECTION });
  assert.equal(wrongOrigin.socketCreated('ws1', 'wss://evil.invalid/api/v1/ws', ORIGIN), false);
  const noCapability = createClipboardObserver({ expectedPasteText: 'x', expectedRemoteText: 'y', connectionId: CONNECTION });
  noCapability.socketCreated('ws1', `${ORIGIN}/api/v1/ws`, ORIGIN); noCapability.socketHandshake('ws1', 101); noCapability.pushText('out', JSON.stringify({ ticket: 'x'.repeat(64), build_id: 'build', schema: 1 }));
  noCapability.pushText('in', JSON.stringify({ bootstrap: { build_id: 'build', schema: 1, gateway_epoch: EPOCH, lease_generation: '9', workspace_transfer_id: '66666666-6666-4666-8666-666666666666', capabilities: ['rdp'], sessions: [], control_state: 'controlled_by_this_browser', limits: { max_clipboard_bytes: 1048576 } } }));
  assert.equal(noCapability.activeWs, null);
});
