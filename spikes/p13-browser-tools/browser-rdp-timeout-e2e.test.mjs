import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import { PassThrough } from 'node:stream';
import {
  ackDropBootstrapSource, actionsFrom, createBrowserDiagnostics, createConnectedLifecycleGate, createInputAcceptanceGate, createTimeoutTracker, dispatchKey, isLoopbackHost,
  parseArgs, projectAckTimeoutSnapshot, readPassword, splitMarkerCommand, validateTimeoutProof,
} from './browser-rdp-timeout-e2e.mjs';

const sessionId = '01234567-89ab-cdef-0123-456789abcdef';
const ids = ['aaaaaaaa-0000-4000-8000-000000000001', 'aaaaaaaa-0000-4000-8000-000000000002', 'aaaaaaaa-0000-4000-8000-000000000003'];
const sshId = '11111111-2222-4333-8444-555555555555';
const actions = [
  { type: 'wait-for', condition: 'gateway-ready', timeoutMs: 1000 },
  { type: 'click', x: 200, y: 250 },
  { type: 'key', key: 'DOWNARROW' },
  { type: 'key', key: 'DOWNARROW' },
  { type: 'key', key: 'ENTER' },
  { type: 'wait-for', condition: 'rdp-certificate-pending', timeoutMs: 1000 },
  { type: 'wait', ms: 500 },
  { type: 'click', x: 800, y: 497 },
  { type: 'wait-for', condition: 'rdp-connected', timeoutMs: 1000 },
  { type: 'click', x: 200, y: 300, clickCount: 2 },
  { type: 'wait-for', condition: 'ssh-connected', timeoutMs: 1000 },
  { type: 'rdp-key', key: 'x' },
  { type: 'wait-for', condition: 'rdp-timeout-failed', timeoutMs: 20000 },
  { type: 'ssh-marker-command' },
  { type: 'wait-for', condition: 'ssh-marker-acked', timeoutMs: 1000 },
  { type: 'wait-for', condition: 'rdp-session-closed', timeoutMs: 1000 },
  { type: 'wait-for', condition: 'ssh-session-closed', timeoutMs: 1000 },
];

function fixture() {
  const sent = [];
  class MockWebSocket {
    constructor(url) { this.url = url; this.closed = false; this.closeCalls = []; this.listeners = new Map(); }
    send(data) { if (typeof data !== 'string') sent.push(Buffer.from(data)); }
    close(...args) { this.closed = true; this.closeCalls.push(args); }
    addEventListener(type, callback) { const callbacks = this.listeners.get(type) ?? []; callbacks.push(callback); this.listeners.set(type, callbacks); }
    message(data) { for (const callback of this.listeners.get('message') ?? []) callback({ data }); }
  }
  const context = { WebSocket: MockWebSocket, location: { protocol: 'http:', host: 'localhost:8765' }, URL, BigInt, Date, Uint8Array, ArrayBuffer, DataView, Object, Map, Set, String };
  vm.runInNewContext(ackDropBootstrapSource(), context);
  const socket = new context.WebSocket('ws://localhost:8765/api/v1/ws');
  return { sent, socket, hook: context.__conmanRdpAckTimeout };
}

const epoch = 'cccccccc-0000-4000-8000-000000000001';
const lease = '5';
function sendPageMessage(socket, envelope) { socket.message(JSON.stringify(envelope)); }
function armPageFault({ socket, hook, transferId, generation = '7', frameEpoch = '1', frameSequence = '2', baseSequence = null }) {
  sendPageMessage(socket, { gateway_epoch: epoch, lease_generation: lease, notification: { type: 'rdp_frame', session_id: sessionId, session_generation: generation, transfer_id: transferId, frame_epoch: frameEpoch, frame_sequence: frameSequence, base_sequence: baseSequence } });
  return hook.snapshot().armed.find((candidate) => candidate.id === transferId.replaceAll('-', ''));
}
function acceptDesignatedInput(socket, requestId = 'bbbbbbbb-0000-4000-8000-000000000001') {
  socket.send(JSON.stringify({ request_id: requestId, gateway_epoch: epoch, lease_generation: lease, session_id: sessionId, session_generation: '7', command: { type: 'session_input', input: { type: 'rdp', events: [{ type: 'key_down', scancode: 0x2d, extended: false }] } } }));
  sendPageMessage(socket, { request_id: requestId, gateway_epoch: epoch, lease_generation: lease, result: { type: 'session_input_accepted', sequence: '1' }, error: null });
}

function configurePageHook(hook, socket) {
  sendPageMessage(socket, { bootstrap: { gateway_epoch: epoch, lease_generation: lease } });
  assert.equal(hook.configure(sessionId, '7', 0x2d), true);
  assert.equal(hook.beginInputGate(), true);
  acceptDesignatedInput(socket);
}

test('connected lifecycle health allows Connecting and catches disconnect after Connected', () => {
  const gate = createConnectedLifecycleGate();
  const exactSession = `${sessionId}:7`;
  gate.observe(exactSession, 'connecting');
  assert.equal(gate.shouldFail(exactSession, { status: 'connecting' }), false);
  gate.observe(exactSession, 'connected');
  assert.equal(gate.hasObservedConnected(exactSession), true);
  assert.equal(gate.shouldFail(exactSession, { status: 'disconnected' }), true);
  assert.equal(gate.shouldFail(exactSession, { status: 'closed', closed: true }), false);
});

test('matching RDP timeout failure is allowed after Connected', () => {
  const gate = createConnectedLifecycleGate();
  const exactSession = `${sessionId}:7`;
  gate.observe(exactSession, 'connected');
  assert.equal(gate.shouldFail(exactSession, { status: 'failed', expectedFailure: true }), false);
  assert.equal(gate.shouldFail(exactSession, { status: 'failed' }), true);
});

function record({ sequence, kind = 1, flag = 2, transferId = '00000000-0000-4000-8000-000000000000', payload = Buffer.alloc(0) }) {
  const bytes = Buffer.alloc(60 + payload.length);
  bytes.write('CMW2', 0, 'ascii'); bytes[4] = kind; bytes[5] = flag;
  bytes.writeUInt16LE(60, 6); bytes.writeUInt32LE(payload.length, 8); bytes.writeUInt32LE(sequence, 12);
  Buffer.from('bbbbbbbbbbbbbbbb', 'hex').copy(bytes, 16);
  Buffer.from(transferId.replaceAll('-', ''), 'hex').copy(bytes, 32);
  payload.copy(bytes, 60);
  return bytes;
}

test('CLI requires one local RDP profile and one distinct SSH profile on loopback gateway', () => {
  const parsed = parseArgs(['--base-url', 'https://[::1]:8443', '--tls-cert', '/tmp/gateway.pem', '--out-dir', '/tmp/proof',
    '--actions-file', '/tmp/actions.json', '--rdp-connection-id', '1', '--ssh-connection-id', '2', '--ssh-profile-name', 'survivor', '--marker', 'TIMEOUT_PROOF']);
  assert.equal(parsed.rdpConnectionId, '1');
  assert.throws(() => parseArgs(['--base-url', 'https://example.com', '--tls-cert', '/tmp/cert', '--out-dir', '/tmp/proof', '--actions-file', '/tmp/a', '--rdp-connection-id', '1', '--ssh-connection-id', '2', '--ssh-profile-name', 's', '--marker', 'TIMEOUT_PROOF']), /loopback/);
  assert.equal(isLoopbackHost('localhost'), true);
  assert.equal(isLoopbackHost('127.55.1.2'), true);
  assert.equal(isLoopbackHost('::1'), true);
  assert.equal(isLoopbackHost('192.168.1.4'), false);
  assert.equal(isLoopbackHost('localhost.attacker.invalid'), false);
});

test('action program requires exact ordered RDP timeout and post-timeout SSH marker', () => {
  assert.deepEqual(actionsFrom(JSON.stringify(actions)), actions);
  const pretrusted = actions.filter((action) => action.condition !== 'rdp-certificate-pending'
    && action.ms !== 500 && !(action.type === 'click' && action.x === 800 && action.y === 497));
  assert.deepEqual(actionsFrom(JSON.stringify(pretrusted)), pretrusted, 'a pre-trusted RDP certificate needs no challenge wait or acceptance click');
  assert.throws(() => actionsFrom(JSON.stringify([{ type: 'key', key: 'TAB' }, ...actions])), /may not precede/);
  assert.throws(() => actionsFrom(JSON.stringify(actions.map((item) => item.type === 'wait' && item.ms === 500 ? { ...item, ignored: true } : item))), /400..1000 ms UI settle wait/);
  const missingSettle = actions.filter((item) => !(item.type === 'wait' && item.ms === 500));
  assert.throws(() => actionsFrom(JSON.stringify(missingSettle)), /400..1000 ms UI settle wait/);
  const missingCertificateClick = actions.filter((item) => !(item.type === 'click' && item.x === 800 && item.y === 497));
  assert.throws(() => actionsFrom(JSON.stringify(missingCertificateClick)), /trusted click after the UI settle wait/);
  assert.throws(() => actionsFrom(JSON.stringify(actions.map((item) => item.condition === 'ssh-connected' ? { ...item, timeoutMs: 1000, ignored: true } : item))), /invalid action/);
  assert.throws(() => actionsFrom(JSON.stringify(actions.filter((item) => item.condition !== 'ssh-marker-acked'))), /wait for ssh-marker-acked/);
});

test('DOWNARROW sends trusted key-down and key-up events for normal GUI navigation', async () => {
  const events = [];
  await dispatchKey({ send: async (method, params) => events.push({ method, params }) }, 'DOWNARROW');
  assert.deepEqual(events, [
    { method: 'Input.dispatchKeyEvent', params: { type: 'keyDown', key: 'ArrowDown', code: 'ArrowDown', windowsVirtualKeyCode: 40 } },
    { method: 'Input.dispatchKeyEvent', params: { type: 'keyUp', key: 'ArrowDown', code: 'ArrowDown', windowsVirtualKeyCode: 40 } },
  ]);
});

test('SSH marker input splits the unique marker across trusted printf arguments', () => {
  const marker = 'TIMEOUT_PROOF_2026';
  const result = splitMarkerCommand(marker);
  assert.equal(result.output, marker);
  assert.equal(result.command.includes(marker), false);
  assert.match(result.command, /^printf '%s%s\\n' '[A-Z0-9_-]+' '[A-Z0-9_-]+'$/);
  assert.throws(() => splitMarkerCommand('bad marker'), /trusted ASCII/);
});

test('page hook selects one candidate per deadline and preserves concurrent frames while resequencing forwarded records', () => {
  const { sent, socket, hook } = fixture();
  configurePageHook(hook, socket);
  const output = (sequence, kind, flag, id) => socket.send(record({ sequence, kind, flag, transferId: id }));
  output(0, 1, 2, ids[0]);
  let appListenerSawArmed = false;
  socket.addEventListener('message', () => { appListenerSawArmed ||= hook.snapshot().armed.some((candidate) => candidate.id === ids[0].replaceAll('-', '')); });
  assert.equal(armPageFault({ socket, hook, transferId: ids[0], frameSequence: '2', baseSequence: '1' }).id, ids[0].replaceAll('-', ''));
  assert.equal(armPageFault({ socket, hook, transferId: ids[1], frameSequence: '3', baseSequence: '2' }), undefined,
    'a concurrent retained frame must not consume another deadline attempt');
  assert.equal(appListenerSawArmed, true, 'capture-phase injector must arm before later application message listeners');
  output(1, 9, 4, ids[0]);
  output(2, 1, 2, ids[1]);
  assert.equal(armPageFault({ socket, hook, transferId: ids[1], frameEpoch: '2', frameSequence: '3' }).id, ids[1].replaceAll('-', ''));
  output(3, 9, 4, ids[1]);
  output(4, 1, 2, ids[2]);
  assert.equal(armPageFault({ socket, hook, transferId: ids[2], frameEpoch: '3', frameSequence: '4' }).id, ids[2].replaceAll('-', ''));
  output(5, 9, 4, ids[2]);
  assert.equal(sent.length, 3);
  assert.deepEqual(sent.map((bytes) => bytes.readUInt32LE(12)), [0, 1, 2]);
  assert.equal(hook.snapshot().drops.length, 3);
  assert.equal(hook.snapshot().error, null);
});

test('pre-acceptance RDP frame ACK passes through; only later exact-session frames can arm the timeout drop', () => {
  const gate = createInputAcceptanceGate({ sessionId, generation: '7', key: 'x' });
  const { sent, socket, hook } = fixture();
  sendPageMessage(socket, { bootstrap: { gateway_epoch: epoch, lease_generation: lease } });
  assert.equal(hook.configure(sessionId, '7', 0x2d), true);
  const preAcceptance = { type: 'rdp_frame', session_id: sessionId, session_generation: '7', transfer_id: ids[0] };
  assert.equal(gate.allowsFrame(preAcceptance), false);
  socket.send(record({ sequence: 0, kind: 9, flag: 4, transferId: ids[0] }));
  assert.equal(sent.length, 1);
  assert.equal(hook.snapshot().drops.length, 0);
  const requestId = 'bbbbbbbb-0000-4000-8000-000000000001';
  const pointerRequestId = 'bbbbbbbb-0000-4000-8000-000000000002';
  gate.observeRequest({ request_id: pointerRequestId, session_id: sessionId, session_generation: '7', command: { type: 'session_input', input: { type: 'rdp', events: [{ type: 'mouse_move' }] } } });
  gate.observeReply({ request_id: pointerRequestId, result: { type: 'session_input_accepted', sequence: '1' } });
  assert.equal(gate.accepted, false, 'a delayed pointer acceptance must not satisfy the keyboard gate');
  assert.equal(gate.allowsFrame({ ...preAcceptance, transfer_id: ids[1] }), false);
  gate.observeRequest({ request_id: 'bbbbbbbb-0000-4000-8000-000000000003', session_id: sessionId, session_generation: '7', command: { type: 'session_input', input: { type: 'rdp', events: [{ type: 'key_down', scancode: 0x2e, extended: false }] } } });
  gate.observeReply({ request_id: 'bbbbbbbb-0000-4000-8000-000000000003', result: { type: 'session_input_accepted', sequence: '2' } });
  assert.equal(gate.accepted, false, 'a different keyboard key must not satisfy the exact input gate');
  gate.observeRequest({ request_id: requestId, session_id: sessionId, session_generation: '7', command: { type: 'session_input', input: { type: 'rdp', events: [{ type: 'key_down', scancode: 0x2d, extended: false }] } } });
  assert.equal(gate.allowsFrame({ ...preAcceptance, transfer_id: ids[1] }), false);
  gate.observeReply({ request_id: requestId, result: { type: 'session_input_accepted', sequence: '1' } });
  const acceptedFrame = { ...preAcceptance, transfer_id: ids[1] };
  assert.equal(gate.allowsFrame(acceptedFrame), true);
  assert.equal(gate.allowsFrame({ ...acceptedFrame, session_generation: '8' }), false);
  assert.equal(hook.beginInputGate(), true);
  acceptDesignatedInput(socket);
  assert.equal(armPageFault({ socket, hook, transferId: ids[1] }).id, ids[1].replaceAll('-', ''));
  socket.send(record({ sequence: 1, kind: 9, flag: 4, transferId: ids[1] }));
  assert.equal(sent.length, 1);
  assert.equal(hook.snapshot().drops.length, 1);
});

test('unrelated kind-9 ACK is preserved and duplicate/reused arm and replacement socket fail closed', () => {
  const { sent, socket, hook } = fixture();
  configurePageHook(hook, socket);
  socket.send(record({ sequence: 0, kind: 9, flag: 4, transferId: ids[0] }));
  assert.equal(sent.length, 1);
  assert.equal(sent[0].readUInt32LE(12), 0);
  assert.equal(armPageFault({ socket, hook, transferId: ids[0] }).id, ids[0].replaceAll('-', ''));
  socket.send(record({ sequence: 1, kind: 9, flag: 4, transferId: ids[0] }));
  socket.send(record({ sequence: 2, kind: 9, flag: 4, transferId: ids[0] }));
  assert.equal(socket.closed, true);
  assert.match(hook.snapshot().error, /canceled target/);

  const replacement = new socket.constructor(socket.url);
  replacement.send(record({ sequence: 2 }));
  assert.equal(replacement.closed, true);
  assert.match(hook.snapshot().error, /replaced/);
});

test('malformed outgoing WIRE2 closes the socket instead of pretending the timeout ran', () => {
  const { socket, hook } = fixture();
  socket.send(Buffer.from('not-a-wire-record'));
  assert.equal(socket.closed, true);
  assert.match(hook.snapshot().error, /malformed/);

  const sequenceGap = fixture();
  sequenceGap.socket.send(record({ sequence: 4 }));
  sequenceGap.socket.send(record({ sequence: 6 }));
  assert.equal(sequenceGap.socket.closed, true);
  assert.match(sequenceGap.hook.snapshot().error, /discontinuous/);
});

test('timeout tracker accepts exact SessionFailed timeout and rejects other terminal outcomes', () => {
  const tracker = createTimeoutTracker({ sessionId, generation: '7' });
  tracker.observe({ notification: { type: 'rdp_frame', session_id: sessionId, session_generation: 7, transfer_id: ids[0], frame_epoch: '1', frame_sequence: '9', base_sequence: null } });
  assert.equal(tracker.frames.size, 1);
  tracker.observe({ notification: { type: 'session_failed', session_id: sessionId, session_generation: 7, reason: 'timeout' } });
  assert.equal(tracker.failure.reason, 'timeout');
  assert.equal(tracker.error, null);

  const wrong = createTimeoutTracker({ sessionId, generation: '7' });
  wrong.observe({ notification: { type: 'session_failed', session_id: sshId, session_generation: 7, reason: 'timeout' } });
  assert.match(wrong.error, /not the one exact target timeout/);
  const closed = createTimeoutTracker({ sessionId, generation: '7' });
  closed.observe({ notification: { type: 'session_closed', session_id: sessionId, session_generation: 7 } });
  assert.match(closed.error, /closed before explicit/);
});

test('proof requires three distinct frame IDs and all three five-second ACK deadlines', () => {
  const drops = ids.map((transferId, index) => ({ transferId, sessionId, generation: '7', frameEpoch: String(index + 2),
    frameSequence: String(index + 3), baseSequence: index === 0 ? '2' : null, at: 1000 + index * 5000 }));
  const frames = new Map(drops.map((drop) => [drop.transferId, { sessionId, generation: '7', epoch: drop.frameEpoch,
    sequence: drop.frameSequence, base: drop.baseSequence }]));
  const failure = { type: 'session_failed', reason: 'timeout', at: 16000 };
  assert.equal(validateTimeoutProof({ drops, frames, failure, elapsedMs: failure.at - drops[0].at }), true);
  for (const finalIntervalMs of [4500, 7000]) {
    const boundedFailure = { ...failure, at: drops.at(-1).at + finalIntervalMs };
    assert.equal(validateTimeoutProof({ drops, frames, failure: boundedFailure, elapsedMs: boundedFailure.at - drops[0].at }), true);
  }
  const earlyFinalDrops = drops.map((drop, index) => ({ ...drop, at: index * 7000 }));
  const prematureFailure = { ...failure, at: 14500 };
  assert.throws(() => validateTimeoutProof({ drops: earlyFinalDrops, frames, failure: prematureFailure, elapsedMs: prematureFailure.at - earlyFinalDrops[0].at }), /third five-second/);
  assert.throws(() => validateTimeoutProof({ drops, frames, failure, elapsedMs: failure.at - drops[0].at - 1 }), /third five-second/);
  assert.throws(() => validateTimeoutProof({ drops, frames, failure, elapsedMs: 9000 }), /three distinct/);
  assert.throws(() => validateTimeoutProof({ drops: [drops[0], drops[0], drops[2]], frames, failure, elapsedMs: 15000 }), /three distinct/);
  const badRetry = drops.map((drop) => ({ ...drop })); badRetry[1].baseSequence = '3';
  assert.throws(() => validateTimeoutProof({ drops: badRetry, frames, failure, elapsedMs: 15000 }), /exact observed frame tuple/);
});

test('password stdin is bounded, single-line, and rejects EOF or trailing bytes', async () => {
  const good = new PassThrough(); good.end('secret\n');
  assert.equal(await readPassword(good), 'secret');
  const oversized = new PassThrough(); oversized.end(`${'x'.repeat(1025)}\n`);
  await assert.rejects(readPassword(oversized), /single-line bound/);
  const trailing = new PassThrough(); trailing.end('secret\nextra');
  await assert.rejects(readPassword(trailing), /trailing bytes/);
  const splitTrailing = new PassThrough();
  const splitTrailingRead = readPassword(splitTrailing);
  splitTrailing.write('secret\n');
  splitTrailing.end('extra');
  await assert.rejects(splitTrailingRead, /trailing bytes/);
  const eof = new PassThrough(); eof.end('secret');
  await assert.rejects(readPassword(eof), /ended before a newline/);
});

test('browser diagnostic callbacks label network and runtime errors without retaining raw log data', () => {
  const diagnostics = createBrowserDiagnostics('https://localhost:8443');
  diagnostics.onRuntimeException({ exceptionDetails: { text: 'private runtime text' } });
  diagnostics.onLogEntryAdded({ entry: { level: 'warning', source: 'network', url: 'https://localhost:8443/favicon.ico' } });
  diagnostics.onLogEntryAdded({ entry: { level: 'error', source: 'network', url: 'https://localhost:8443/favicon.ico?token=PRIVATE_QUERY', text: 'PRIVATE_TEXT' } });
  diagnostics.onLogEntryAdded({ entry: { level: 'error', source: 'network', url: 'https://localhost:8443/api/v1/ws?token=PRIVATE_QUERY', text: 'PRIVATE_TEXT' } });
  diagnostics.onLogEntryAdded({ entry: { level: 'error', source: 'javascript', url: 'https://localhost:8443/app.js', text: 'PRIVATE_TEXT' } });
  diagnostics.onConsoleApiCalled({ type: 'error', args: [{ type: 'string', value: 'ConMan browser wire validation failed: rdp_surface_session_invalid' }] });
  diagnostics.onConsoleApiCalled({ type: 'error', args: [{ type: 'string', value: 'ConMan browser wire validation failed: private_unknown_category PRIVATE_QUERY' }] });
  diagnostics.onConsoleApiCalled({ type: 'error', args: [{ type: 'string', value: 'PRIVATE_CONSOLE_TEXT' }] });
  diagnostics.onConsoleApiCalled({ type: 'warning', args: [{ type: 'string', value: 'ignored warning' }] });

  const evidence = diagnostics.snapshot();
  assert.equal(diagnostics.hasErrors, true, 'all browser errors remain fail-closed');
  assert.equal(evidence.runtimeExceptions, 1);
  assert.equal(evidence.logErrors, 3);
  assert.equal(evidence.logErrorCounts.network_favicon, 1);
  assert.equal(evidence.logErrorCounts.network_api, 1);
  assert.equal(evidence.logErrorCounts.javascript, 1);
  assert.equal(evidence.logErrorCounts.network_external, 0);
  assert.equal(evidence.consoleErrors, 3);
  assert.equal(evidence.authenticatedWireFailureCounts.rdp_surface_session_invalid, 1);
  assert.equal(evidence.authenticatedWireFailureCounts.unknown, 2);
  assert.equal(JSON.stringify(evidence).includes('PRIVATE'), false);
  assert.equal(JSON.stringify(evidence).includes('rdp_surface_session_invalid'), true, 'only an allowlisted fixed wire category is retained');
  assert.equal(JSON.stringify(evidence).includes('private_unknown_category'), false);
  assert.equal(JSON.stringify(evidence).includes('PRIVATE_QUERY'), false);
  assert.deepEqual(Object.keys(evidence.logErrorCounts).sort(), [
    'appcache', 'console_api', 'deprecation', 'intervention', 'javascript', 'network_api',
    'network_external', 'network_favicon', 'network_missing_url', 'network_same_origin_other',
    'other', 'recommendation', 'rendering', 'security', 'storage', 'unknown_source', 'violation', 'worker',
  ].sort());
});

test('WebSocket close diagnostics retain only bounded code and reason-byte counts', () => {
  const diagnostics = createBrowserDiagnostics('https://localhost:8443');
  const reason = 'PRIVATE_CLOSE_REASON';
  const payload = Buffer.concat([Buffer.from([0x03, 0xf6]), Buffer.from(reason)]).toString('base64');
  diagnostics.onWebSocketCloseFrame('received', { opcode: 8, payloadData: payload });
  diagnostics.onWebSocketCloseFrame('sent', { opcode: 8, payloadData: 'PRIVATE_MALFORMED_CLOSE_PAYLOAD' });
  diagnostics.onWebSocketCloseFrame('sent', { opcode: 1, payloadData: payload });
  const evidence = diagnostics.snapshot().websocketCloseFrames;
  assert.deepEqual(evidence, { sent: 1, received: 1, malformed: 1, frames: [
    { direction: 'received', code: 1014, reasonBytes: Buffer.byteLength(reason) },
    { direction: 'sent', code: null, reasonBytes: null },
  ] });
  assert.equal(JSON.stringify(evidence).includes(reason), false);
  assert.equal(JSON.stringify(evidence).includes('PRIVATE_MALFORMED_CLOSE_PAYLOAD'), false);
});

test('page hook records API WebSocket close requests without changing close behavior or retaining reasons', () => {
  const { socket, hook } = fixture();
  const reason = 'private close reason 🔐';
  socket.close(1002, reason);
  const snapshot = hook.snapshot();
  assert.deepEqual(JSON.parse(JSON.stringify(snapshot.closeRequests)), [{ code: 1002, reasonBytes: Buffer.byteLength(reason) }]);
  assert.equal(socket.closed, true);
  assert.deepEqual(socket.closeCalls, [[1002, reason]], 'the wrapper forwards the exact original close arguments');
  assert.equal(JSON.stringify(snapshot).includes(reason), false);

  const nonApi = new socket.constructor('ws://localhost:8765/other');
  nonApi.close(1000, 'other private reason');
  assert.deepEqual(JSON.parse(JSON.stringify(hook.snapshot().closeRequests)), [{ code: 1002, reasonBytes: Buffer.byteLength(reason) }]);
});

test('timeout-hook failure projection preserves sequence and deadline scalars without raw identities or text', () => {
  const evidence = projectAckTimeoutSnapshot({
    error: 'outgoing WIRE2 sequence was discontinuous or exhausted',
    inputAccepted: true,
    pendingInputs: 0,
    targets: 2,
    armed: [{ transferId: ids[0] }, { transferId: ids[1] }],
    drops: [
      { transferId: ids[0], at: 1000, originalSequence: 8, notificationToAckMs: 14 },
      { transferId: ids[1], at: 6000, originalSequence: 19, notificationToAckMs: 22 },
    ],
    nextOriginal: 20,
    nextWire: 18,
  });
  assert.equal(evidence.hookError, 'wire_sequence_invalid');
  assert.equal(evidence.inputAccepted, true);
  assert.equal(evidence.armedCount, 2);
  assert.deepEqual(evidence.dropOriginalSequences, [8, 19]);
  assert.deepEqual(evidence.dropIntervalsMs, [5000]);
  assert.deepEqual(evidence.notificationToAckMs, [14, 22]);
  assert.equal(evidence.nextOriginalSequence, 20);
  assert.equal(evidence.nextWireSequence, 18);
  assert.equal(JSON.stringify(evidence).includes(ids[0]), false);
  assert.equal(JSON.stringify(evidence).includes('outgoing WIRE2'), false);
});
