import assert from 'node:assert/strict';
import test from 'node:test';
import vm from 'node:vm';
import { execFileSync, spawn } from 'node:child_process';
import { chmod, mkdtemp, readFile, rm, stat } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { ackFaultBootstrapSource, actionsFrom, bindRdpFrameToSession, captureFailureScreenshot, createFailureProgressTracker, createRdpFairnessObserver, exactRdpAck, faultHookSourceForScenario, keySequence, parseArgs, prepareRdpFrameFault, projectFaultSnapshot, qualificationEvidence, splitMarkerCommand, stopProcess } from './browser-stream-fairness-e2e.mjs';
import { dispatchTrustedAscii, observeWire } from './browser-ssh-e2e.mjs';

const SESSION = '22222222-2222-4222-8222-222222222222';
const TRANSFER = '33333333-3333-4333-8333-333333333333';
const OTHER = '44444444-4444-4444-8444-444444444444';
const UNEXPECTED = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const EPOCH = '11111111-1111-4111-8111-111111111111';
const REPO_ROOT = path.resolve(process.env.CONMAN_REPO_ROOT ?? path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..'));

test('browser cleanup escalates to SIGKILL and waits for the child to exit', async () => {
  const child = spawn(process.execPath, ['-e', "process.on('SIGTERM', () => {}); console.log('ready'); setInterval(() => {}, 1000);"], {
    detached: process.platform !== 'win32',
    stdio: ['ignore', 'pipe', 'ignore'],
  });
  try {
    await new Promise((resolve, reject) => {
      child.once('error', reject);
      child.once('spawn', resolve);
    });
    // Let the child install its SIGTERM handler before exercising escalation.
    await new Promise((resolve, reject) => {
      child.stdout.setEncoding('utf8');
      child.stdout.once('data', resolve);
      child.once('error', reject);
      child.stdout.resume();
    });
    await stopProcess(child, { termTimeoutMs: 50, killTimeoutMs: 1000 });
    assert.ok(child.exitCode !== null || child.signalCode !== null, 'cleanup must await actual process exit');
    assert.equal(child.signalCode, 'SIGKILL', 'a SIGTERM-ignoring process must be escalated');
  } finally {
    if (child.exitCode === null && child.signalCode === null && child.pid) {
      try { process.platform === 'win32' ? child.kill('SIGKILL') : process.kill(-child.pid, 'SIGKILL'); } catch {}
      await new Promise((resolve) => child.once('exit', resolve));
    }
  }
});

test('CLI requires only fields consumed by the fairness driver', () => {
  assert.throws(() => parseArgs(['--credential-id', '17']), /Invalid argument --credential-id/);
  assert.throws(() => parseArgs(['--rdp-profile-name', 'RDP']), /Invalid argument --rdp-profile-name/);
});

test('CLI validates the exact bounded split-marker contract before setup', () => {
  const argsFor = (marker, scenario = 'normal') => ['--scenario', scenario, '--base-url', 'http://127.0.0.1:8080/', '--out-dir', '/tmp/fairness-out', '--actions-file', '/tmp/fairness-actions.json', '--rdp-connection-id', '10', '--ssh-connection-id', '20', '--ssh-profile-name', 'SSH Fixture', '--marker', marker];
  assert.equal(parseArgs(argsFor('P13_FAIRNESS63')).marker, 'P13_FAIRNESS63');
  assert.equal(parseArgs(argsFor('P13_FAIRNESS63')).scenario, 'normal');
  assert.throws(() => parseArgs(argsFor('P13_FAIRNESS63', 'anything')), /--scenario must be normal or ack-hold/);
  assert.throws(() => parseArgs(argsFor('1P13FAIRNESS')), /--marker must be 8\.\.16 .*start with a letter/);
  assert.throws(() => parseArgs(argsFor('P13_TOO_LONG_MARKER_VALUE')), /--marker must be 8\.\.16 .*bounded trusted-input budget/);
});

test('failure diagnostics retain only the current action index, last named condition, and RDP record count', () => {
  const progress = createFailureProgressTracker();
  progress.begin(2, { type: 'wait-for', condition: 'rdp-connected', timeoutMs: 60000 });
  progress.begin(3, { type: 'click', x: 100, y: 200 });
  progress.begin(4, { type: 'wait-for', condition: 'ssh-connected', timeoutMs: 60000 });
  assert.deepEqual(progress.snapshot(7), { stepIndex: 5, lastCondition: 'ssh-connected', rdpDataRecords: 7 });
});

test('failure screenshot is captured only as bounded PNG inside a private directory', async () => {
  const directory = await mkdtemp(path.join(os.tmpdir(), 'fairness-failure-'));
  await chmod(directory, 0o700);
  try {
    const png = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+/p3sAAAAASUVORK5CYII=', 'base64');
    const result = await captureFailureScreenshot({ send: async (method, params) => {
      assert.equal(method, 'Page.captureScreenshot');
      assert.deepEqual(params, { format: 'png', fromSurface: true, captureBeyondViewport: false });
      return { data: png.toString('base64') };
    } }, directory);
    assert.equal(result.file, 'failure.png');
    assert.equal(result.bytes, png.length);
    assert.match(result.sha256, /^[0-9a-f]{64}$/);
    assert.deepEqual(await readFile(path.join(directory, result.file)), png);
    assert.equal((await stat(path.join(directory, result.file))).mode & 0o777, 0o600);

    await assert.rejects(captureFailureScreenshot({ send: async () => ({ data: Buffer.alloc(8 * 1024 * 1024 + 1).toString('base64') }) }, directory), /encoded bound/);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

async function readFixture(name) {
  const contents = await readFile(path.join(REPO_ROOT, 'crates/cm-web-protocol/tests/fixtures', name), 'utf8');
  return contents.trim().split('\n').map((line) => JSON.parse(line));
}

async function fixtureEnvelope(name, predicate) {
  const rows = await readFixture(name);
  const row = rows.find(predicate);
  assert.ok(row, `missing expected WIRE2 golden row in ${name}`);
  return structuredClone(row);
}

test('RDP fairness observer tracks the exact API WebSocket create, 101 handshake, and close lifecycle', () => {
  const observer = createRdpFairnessObserver({ rdpConnectionId: '10', sshConnectionId: '20' });
  observer.socketCreated('request-1', 'wss://localhost:8787/api/v1/ws', 'wss://localhost:8787');
  observer.socketHandshake('request-1', 101);
  observer.socketClosed('request-1');
  observer.assertHealthy();
  assert.deepEqual(observer.evidence().sockets, [{ requestId: 'request-1', url: 'wss://localhost:8787/api/v1/ws', status: 101, closed: true }]);

  const badHandshake = createRdpFairnessObserver({ rdpConnectionId: '10', sshConnectionId: '20' });
  badHandshake.socketCreated('request-2', 'wss://localhost:8787/api/v1/ws', 'wss://localhost:8787');
  badHandshake.socketHandshake('request-2', 403);
  assert.throws(() => badHandshake.assertHealthy(), /single 101 response/);
});

test('authenticated bootstrap requires the actual full AuthenticatedDto bootstrap shape', () => {
  const observer = createRdpFairnessObserver({ rdpConnectionId: '10', sshConnectionId: '20' });
  observer.pushText('in', JSON.stringify(bootstrapDto()));
  observer.assertHealthy();
  assert.equal(observer.evidence().controlled, true);
  const incomplete = createRdpFairnessObserver({ rdpConnectionId: '10', sshConnectionId: '20' });
  incomplete.pushText('in', JSON.stringify({ bootstrap: { gateway_epoch: EPOCH, lease_generation: '1', control_state: 'controlled_by_this_browser' } }));
  assert.throws(() => incomplete.assertHealthy(), /authenticated bootstrap DTO invalid/);
});

function record({ kind = 9, flag = 4, transfer = TRANSFER, epoch = EPOCH, sequence = 0, chunkIndex = 0, chunkCount = 0, totalBytes = 0, payload = Buffer.alloc(0) } = {}) {
  const bytes = Buffer.alloc(60 + payload.length);
  bytes.write('CMW2'); bytes[4] = kind; bytes[5] = flag; bytes.writeUInt16LE(60, 6); bytes.writeUInt32LE(payload.length, 8); bytes.writeUInt32LE(sequence, 12);
  Buffer.from(epoch.replaceAll('-', ''), 'hex').copy(bytes, 16); Buffer.from(transfer.replaceAll('-', ''), 'hex').copy(bytes, 32);
  bytes.writeUInt32LE(chunkIndex, 48); bytes.writeUInt32LE(chunkCount, 52); bytes.writeUInt32LE(totalBytes, 56); payload.copy(bytes, 60);
  return bytes;
}

function terminalSnapshot(rows) {
  const rowCount = 2, cols = 80, count = rowCount * cols;
  const header = Buffer.alloc(32);
  header.write('CMTS'); header.writeUInt16LE(1, 4); header.writeUInt16LE(rowCount, 6); header.writeUInt16LE(cols, 8);
  header.writeUInt32LE(count, 24);
  const cells = [];
  for (let row = 0; row < rowCount; row++) {
    const text = [...(rows[row] ?? '')];
    for (let col = 0; col < cols; col++) {
      const bytes = Buffer.from(text[col] ?? '', 'utf8');
      const cell = Buffer.alloc(14 + bytes.length);
      cell[10] = 1; cell.writeUInt16LE(bytes.length, 12); bytes.copy(cell, 14);
      cells.push(cell);
    }
  }
  return Buffer.concat([header, ...cells]);
}

function markerWireObserver() {
  const wire = observeWire();
  wire.profileName = 'P13 Fairness SSH Fixture';
  const profileRequest = '55555555-5555-4555-8555-555555555551';
  wire.pushText('out', JSON.stringify({ request_id: profileRequest, command: { type: 'mutate', operation: { type: 'upsert_connection', value: { name: wire.profileName } } } }));
  wire.pushText('in', JSON.stringify({ request_id: profileRequest, result: { type: 'mutation_committed', result: { type: 'connection_id', id: 20 } } }));
  const openRequest = '55555555-5555-4555-8555-555555555552';
  wire.pushText('out', JSON.stringify({ request_id: openRequest, lease_generation: '1', command: { type: 'open_session', target: { type: 'saved', connection_id: '20' } } }));
  wire.pushText('in', JSON.stringify({ request_id: openRequest, result: { type: 'session_opened', value: { id: OTHER, generation: '7', kind: 'ssh', status: { type: 'connecting' } } } }));
  wire.pushText('in', JSON.stringify({ notification: { type: 'session_changed', session_id: OTHER, session_generation: '7', status: { type: 'connected' } } }));
  return wire;
}

function pushMarkerSnapshot(wire, marker, transfer, sequence, lines) {
  wire.pushText('in', JSON.stringify({ notification: { type: 'terminal_surface', transfer_id: transfer, session_id: OTHER, session_generation: '7', surface_sequence: String(sequence) } }));
  const payload = terminalSnapshot(lines);
  wire.push('in', record({ kind: 8, flag: 1, transfer, sequence, chunkIndex: 0, chunkCount: 1, totalBytes: payload.length, payload }).toString('base64'), marker);
  payload.fill(0);
  wire.push('out', record({ kind: 8, flag: 4, transfer, sequence }).toString('base64'), marker);
}

function tinyCmrf() {
  const png = Buffer.alloc(33); Buffer.from('89504e470d0a1a0a', 'hex').copy(png); png.writeUInt32BE(13, 8); png.write('IHDR', 12); png.writeUInt32BE(1, 16); png.writeUInt32BE(1, 20); png[24] = 8; png[25] = 6;
  const cmrf = Buffer.alloc(48 + 14 + png.length + 12); cmrf.write('CMRF'); cmrf.writeUInt16LE(1, 4); cmrf.writeUInt16LE(48, 6); cmrf.writeBigUInt64LE(2n, 12); cmrf.writeBigUInt64LE(19n, 20); cmrf.writeUInt16LE(1, 36); cmrf.writeUInt16LE(1, 38); cmrf.writeUInt16LE(1, 40); cmrf.writeUInt32LE(png.length, 44);
  let offset = 48; cmrf[offset] = 1; cmrf.writeUInt16LE(1, offset + 6); cmrf.writeUInt16LE(1, offset + 8); cmrf.writeUInt32LE(png.length, offset + 10); png.copy(cmrf, offset + 14); offset += 14 + png.length;
  cmrf[offset] = 0xff; cmrf.writeUInt16LE(1, offset + 4); cmrf.writeUInt32LE(png.length, offset + 8); return cmrf;
}

function commandEnvelope({ requestId, sessionId = null, generation = null, command }) {
  return { request_id: requestId, gateway_epoch: EPOCH, lease_generation: '1', session_id: sessionId, session_generation: generation, expected_revision: null, idempotency_id: null, command };
}

function replyEnvelope({ requestId, result, error = null, extra = {} }) {
  return { request_id: requestId, gateway_epoch: EPOCH, lease_generation: '1', result, error, ...extra };
}

function notificationEnvelope(notification) {
  return { gateway_epoch: EPOCH, lease_generation: '1', notification };
}

function bootstrapDto() {
  return { bootstrap: { build_id: 'fixture-build-id', schema: 1, gateway_epoch: EPOCH, lease_generation: '1', workspace_revision: '0', capabilities: ['rdp', 'ssh'], workspace_transfer_id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', sessions: [],
    preferences: { theme: 'system', accent_color: 'blue', density: 'compact', terminal_theme: 'dark', bundled_font: 'jet_brains_mono_nerd_font_mono', font_size: 14, scrollback_limit: 1000, always_show_scrollbar: false, plain_copy_paste_shortcuts: false, copy_on_select: false, confirm_close_active_tab: true },
    limits: { max_sessions: 8, max_rdp_sessions: 1, max_rdp_width: 1920, max_rdp_height: 1080, max_rdp_aggregate_pixels: '2073600', max_terminal_cols: 240, max_terminal_rows: 80, max_terminal_history_bytes: '4194304', max_import_bytes: '8388608', max_clipboard_bytes: 1048576, max_secret_bytes: 32768 },
    control_state: 'controlled_by_this_browser' } };
}

function pageHook(delayMs = 3000) {
  let now = 1000, timerId = 0;
  const timers = new Map();
  class MockWebSocket {
    constructor(url = 'wss://localhost:8787/api/v1/ws') { this.url = url; this.sent = []; this.closed = null; this.throwOnSend = false; this.listeners = new Map(); }
    addEventListener(type, listener, options = {}) { const rows = this.listeners.get(type) ?? []; rows.push({ listener, capture: options === true || options?.capture === true }); this.listeners.set(type, rows); }
    dispatchMessage(data) { for (const row of [...(this.listeners.get('message') ?? [])].sort((a, b) => Number(b.capture) - Number(a.capture))) row.listener.call(this, { data, target: this }); }
    send(data) { if (this.throwOnSend) throw new Error('injected send failure'); this.sent.push(data); }
    close(code, reason) { this.closed = { code, reason }; }
  }
  const context = vm.createContext({
    WebSocket: MockWebSocket,
    location: { protocol: 'https:', host: 'localhost:8787' },
    Date: { now: () => now },
    setTimeout: (fn, ms) => { const id = ++timerId; timers.set(id, { fn, dueAt: now + ms }); return id; },
    clearTimeout: (id) => timers.delete(id),
    addEventListener() {},
  });
  vm.runInContext(ackFaultBootstrapSource(delayMs), context);
  context.window = context;
  return {
    context,
    MockWebSocket,
    timers,
    advance(ms) { now += ms; for (const [id, timer] of [...timers]) { if (timer.dueAt <= now) { timers.delete(id); timer.fn(); } } },
  };
}

function pageApiSocket(context) { return new context.WebSocket(); }

function nominatePageCandidate(context, ws, { sessionId = SESSION, generation = '7', transferId = TRANSFER } = {}) {
  ws.dispatchMessage(JSON.stringify(bootstrapDto()));
  assert.equal(vm.runInContext(`window.__conmanAckFault.configureRdpSession('${sessionId}','${generation}')`, context), true);
  assert.equal(vm.runInContext('window.__conmanAckFault.beginInputGate()', context), true);
  const requestId = '77777777-7777-4777-8777-777777777777';
  ws.send(JSON.stringify(commandEnvelope({ requestId, sessionId, generation, command: { type: 'session_input', input: { type: 'rdp', events: [{ type: 'key_down', scancode: 30, extended: false }, { type: 'key_up', scancode: 30, extended: false }] } } })));
  ws.dispatchMessage(JSON.stringify(replyEnvelope({ requestId, result: { type: 'session_input_accepted', sequence: '3' } })));
  ws.dispatchMessage(JSON.stringify(notificationEnvelope({ type: 'rdp_frame', transfer_id: transferId, session_id: sessionId, session_generation: generation, frame_epoch: '2', frame_sequence: '19', base_sequence: null })));
}

function actions(scenario = 'ack-hold') {
  return [
    { type: 'wait-for', condition: 'gateway-ready', timeoutMs: 3000 },
    { type: 'click', x: 200, y: 250 },
    { type: 'key', key: 'DOWNARROW' },
    { type: 'key', key: 'DOWNARROW' },
    { type: 'key', key: 'ENTER' },
    { type: 'wait-for', condition: 'rdp-certificate-pending', timeoutMs: 3000 },
    { type: 'wait', ms: 500 },
    { type: 'click', x: 800, y: 497 },
    { type: 'wait-for', condition: 'rdp-connected', timeoutMs: 3000 },
    { type: 'click', x: 200, y: 250 },
    { type: 'key', key: 'DOWNARROW' },
    { type: 'key', key: 'DOWNARROW' },
    { type: 'key', key: 'ENTER' },
    { type: 'wait-for', condition: 'ssh-connected', timeoutMs: 3000 },
    { type: 'click', x: 10, y: 100 },
    { type: 'rdp-key', key: 'A' },
    ...(scenario === 'ack-hold' ? [{ type: 'wait-for', condition: 'fault-ack-held', timeoutMs: 3000 }] : [{ type: 'wait-for', condition: 'rdp-frame-acked', timeoutMs: 3000 }]),
    { type: 'click', x: 20, y: 100 },
    { type: 'ssh-marker-command' },
    { type: 'wait-for', condition: 'ssh-marker-acked', timeoutMs: 3000 },
    ...(scenario === 'ack-hold' ? [{ type: 'wait-for', condition: 'fault-ack-released', timeoutMs: 3000 }, { type: 'wait-for', condition: 'rdp-frame-acked', timeoutMs: 3000 }] : []),
    { type: 'click', x: 30, y: 30 },
    { type: 'wait-for', condition: 'rdp-session-closed', timeoutMs: 3000 },
    { type: 'click', x: 40, y: 40 },
    { type: 'wait-for', condition: 'ssh-session-closed', timeoutMs: 3000 },
  ];
}

function openedObserver() {
  const observer = createRdpFairnessObserver({ rdpConnectionId: '10', sshConnectionId: '20' });
  observer.pushText('in', JSON.stringify(bootstrapDto()));
  for (const [kind, id, requestId, connectionId] of [['rdp', SESSION, '55555555-5555-4555-8555-555555555555', '10'], ['ssh', OTHER, '66666666-6666-4666-8666-666666666666', '20']]) {
    observer.pushText('out', JSON.stringify(commandEnvelope({ requestId, command: { type: 'open_session', target: { type: 'saved', connection_id: connectionId }, size: { rows: 24, cols: 80 } } })));
    observer.pushText('in', JSON.stringify(replyEnvelope({ requestId, result: { type: 'session_opened', value: { id, generation: '7', kind, status: { type: 'connected' }, rdp_resize_ready: false } } })));
  }
  return observer;
}

test('observer accepts GUI session commands derived from Rust-validated WIRE2 golden envelopes', async () => {
  const observer = createRdpFairnessObserver({ rdpConnectionId: '10', sshConnectionId: '20' });
  observer.pushText('in', JSON.stringify(bootstrapDto()));

  const open = await fixtureEnvelope('valid_commands.jsonl', (row) => row.command?.type === 'open_session');
  Object.assign(open, { request_id: '55555555-5555-4555-8555-555555555555', gateway_epoch: EPOCH, lease_generation: '1' });
  open.command.target = { type: 'saved', connection_id: '10' };
  observer.pushText('out', JSON.stringify(open));
  const opened = await fixtureEnvelope('valid_replies_notifications.jsonl', (row) => row.result?.type === 'challenge_responded');
  Object.assign(opened, { request_id: open.request_id, gateway_epoch: EPOCH, lease_generation: '1' });
  opened.result = { type: 'session_opened', value: { id: SESSION, generation: '7', kind: 'rdp', status: { type: 'connected' }, rdp_resize_ready: false } };
  observer.pushText('in', JSON.stringify(opened));

  const input = await fixtureEnvelope('valid_commands.jsonl', (row) => row.command?.type === 'session_input' && row.command.input?.type === 'rdp');
  Object.assign(input, { request_id: '77777777-7777-4777-8777-777777777777', gateway_epoch: EPOCH, lease_generation: '1', session_id: SESSION, session_generation: '7' });
  input.command.input.events = [{ type: 'key_down', scancode: 30, extended: false }];
  observer.pushText('out', JSON.stringify(input));
  const accepted = await fixtureEnvelope('valid_replies_notifications.jsonl', (row) => row.result?.type === 'challenge_responded');
  Object.assign(accepted, { request_id: input.request_id, gateway_epoch: EPOCH, lease_generation: '1' });
  accepted.result = { type: 'session_input_accepted', sequence: '3' };
  observer.pushText('in', JSON.stringify(accepted));

  const close = await fixtureEnvelope('valid_commands.jsonl', (row) => row.command?.type === 'close_session');
  Object.assign(close, { request_id: '88888888-8888-4888-8888-888888888888', gateway_epoch: EPOCH, lease_generation: '1', session_id: SESSION, session_generation: '7' });
  observer.pushText('out', JSON.stringify(close));
  const closed = await fixtureEnvelope('valid_replies_notifications.jsonl', (row) => row.result?.type === 'challenge_responded');
  Object.assign(closed, { request_id: close.request_id, gateway_epoch: EPOCH, lease_generation: '1' });
  closed.result = { type: 'session_closed' };
  observer.pushText('in', JSON.stringify(closed));
  observer.assertHealthy();
  assert.equal(observer.counts.rdpInputAccepted, 1);
  assert.deepEqual(observer.counts.sessionsClosed, { rdp: 1, ssh: 0 });

});

test('notification alone cannot nominate the ACK fault; complete validated CMRF DATA is required', () => {
  const observer = openedObserver();
  assert.equal(observer.beginDesignatedInput(), true);
  const inputId = '77777777-7777-4777-8777-777777777777';
  observer.pushText('out', JSON.stringify(commandEnvelope({ requestId: inputId, sessionId: SESSION, generation: '7', command: { type: 'session_input', input: { type: 'rdp', events: [{ type: 'key_down', scancode: 30, extended: false }] } } })));
  observer.pushText('in', JSON.stringify(replyEnvelope({ requestId: inputId, result: { type: 'session_input_accepted', sequence: '3' } })));
  observer.pushText('in', JSON.stringify(notificationEnvelope({ type: 'rdp_frame', transfer_id: TRANSFER, session_id: SESSION, session_generation: '7', frame_epoch: '2', frame_sequence: '19', base_sequence: null })));
  assert.equal(observer.faultCandidate, null, 'frame notification is only a claim before data validation');
  const frame = tinyCmrf();
  observer.pushBinary('in', record({ flag: 1, chunkIndex: 0, chunkCount: 1, totalBytes: frame.length, payload: frame }));
  observer.assertHealthy();
  assert.equal(observer.counts.rdpRecords, 1, 'one inbound RDP DATA record is counted');
  assert.deepEqual(observer.faultCandidate, { transferId: TRANSFER, sessionId: SESSION, generation: '7', frameEpoch: '2', frameSequence: '19', baseSequence: null, faultEligible: true, validated: true });
});

test('generic post-connect input and a pre-designated frame cannot satisfy the fresh designated frame ACK gate', () => {
  const observer = openedObserver();
  const genericRequest = '77777777-7777-4777-8777-777777777777';
  observer.pushText('out', JSON.stringify(commandEnvelope({ requestId: genericRequest, sessionId: SESSION, generation: '7', command: { type: 'session_input', input: { type: 'rdp', events: [{ type: 'key_down', scancode: 30, extended: false }] } } })));
  observer.pushText('in', JSON.stringify(replyEnvelope({ requestId: genericRequest, result: { type: 'session_input_accepted', sequence: '3' } })));
  assert.equal(observer.counts.rdpInputAccepted, 1, 'generic keyboard input is observed but does not open the designated gate');
  observer.pushText('in', JSON.stringify(notificationEnvelope({ type: 'rdp_frame', transfer_id: TRANSFER, session_id: SESSION, session_generation: '7', frame_epoch: '2', frame_sequence: '19', base_sequence: null })));
  assert.equal(observer.beginDesignatedInput(), true);

  const designatedRequest = '88888888-8888-4888-8888-888888888888';
  observer.pushText('out', JSON.stringify(commandEnvelope({ requestId: designatedRequest, sessionId: SESSION, generation: '7', command: { type: 'session_input', input: { type: 'rdp', events: [{ type: 'key_down', scancode: 30, extended: false }] } } })));
  observer.pushText('in', JSON.stringify(replyEnvelope({ requestId: designatedRequest, result: { type: 'session_input_accepted', sequence: '4' } })));
  assert.equal(observer.designatedKeyboardAccepted, 1);
  assert.equal(observer.faultCandidate, null, 'old notification cannot become eligible after designated input acceptance');

  const frame = tinyCmrf();
  observer.pushBinary('in', record({ flag: 1, transfer: TRANSFER, sequence: 0, chunkIndex: 0, chunkCount: 1, totalBytes: frame.length, payload: frame }));
  observer.pushBinary('out', record({ flag: 4, transfer: TRANSFER, sequence: 0 }));
  assert.equal(observer.hasAckedFrame(TRANSFER), false, 'ordinary ACK of the old frame cannot satisfy the gate');

  const freshTransfer = UNEXPECTED;
  observer.pushText('in', JSON.stringify(notificationEnvelope({ type: 'rdp_frame', transfer_id: freshTransfer, session_id: SESSION, session_generation: '7', frame_epoch: '2', frame_sequence: '19', base_sequence: null })));
  observer.pushBinary('in', record({ flag: 1, transfer: freshTransfer, epoch: EPOCH, sequence: 1, chunkIndex: 0, chunkCount: 1, totalBytes: frame.length, payload: frame }));
  assert.equal(observer.faultCandidate?.transferId, freshTransfer);
  observer.pushBinary('out', record({ flag: 4, transfer: freshTransfer, sequence: 1 }));
  assert.equal(observer.hasAckedFrame(freshTransfer), true, 'only a new complete frame after designated acceptance can be ACK-qualified');
  observer.assertHealthy();
});

test('RDP input and close commands bind exact session tuples; strict replies correlate by request and lease', () => {
  const good = openedObserver();
  const inputId = '77777777-7777-4777-8777-777777777777';
  good.pushText('out', JSON.stringify(commandEnvelope({ requestId: inputId, sessionId: SESSION, generation: '7', command: { type: 'session_input', input: { type: 'rdp', events: [{ type: 'key_down', scancode: 30, extended: false }] } } })));
  good.pushText('in', JSON.stringify(replyEnvelope({ requestId: inputId, result: { type: 'session_input_accepted', sequence: '3' } })));
  const rdpClose = '88888888-8888-4888-8888-888888888888';
  const sshClose = '99999999-9999-4999-8999-999999999999';
  good.pushText('out', JSON.stringify(commandEnvelope({ requestId: rdpClose, sessionId: SESSION, generation: '7', command: { type: 'close_session' } })));
  good.pushText('in', JSON.stringify(replyEnvelope({ requestId: rdpClose, result: { type: 'session_closed' } })));
  good.pushText('out', JSON.stringify(commandEnvelope({ requestId: sshClose, sessionId: OTHER, generation: '7', command: { type: 'close_session' } })));
  good.pushText('in', JSON.stringify(replyEnvelope({ requestId: sshClose, result: { type: 'session_closed' } })));
  good.assertHealthy();
  assert.deepEqual(good.counts.sessionsClosed, { rdp: 1, ssh: 1 });

  for (const response of [
    { session_id: OTHER, session_generation: '7' },
    { session_id: SESSION, session_generation: '8' },
  ]) {
    const badInput = openedObserver();
    badInput.pushText('out', JSON.stringify(commandEnvelope({ requestId: inputId, sessionId: SESSION, generation: '7', command: { type: 'session_input', input: { type: 'rdp', events: [{ type: 'key_down', scancode: 30, extended: false }] } } })));
    badInput.pushText('in', JSON.stringify(replyEnvelope({ requestId: inputId, result: { type: 'session_input_accepted', sequence: '3' }, extra: response })));
    assert.throws(() => badInput.assertHealthy(), /strict authenticated WIRE2 contract/);

    const badClose = openedObserver();
    badClose.pushText('out', JSON.stringify(commandEnvelope({ requestId: rdpClose, sessionId: SESSION, generation: '7', command: { type: 'close_session' } })));
    badClose.pushText('in', JSON.stringify(replyEnvelope({ requestId: rdpClose, result: { type: 'session_closed' }, extra: response })));
    assert.throws(() => badClose.assertHealthy(), /strict authenticated WIRE2 contract/);
  }

  for (const wrongTuple of [
    { sessionId: UNEXPECTED, generation: '7' },
    { sessionId: SESSION, generation: '8' },
  ]) {
    const badInputCommand = openedObserver();
    badInputCommand.pushText('out', JSON.stringify(commandEnvelope({ requestId: inputId, sessionId: wrongTuple.sessionId, generation: wrongTuple.generation, command: { type: 'session_input', input: { type: 'rdp', events: [{ type: 'key_down', scancode: 30, extended: false }] } } })));
    assert.throws(() => badInputCommand.assertHealthy(), /trusted RDP input did not bind/);

    const badCloseCommand = openedObserver();
    badCloseCommand.pushText('out', JSON.stringify(commandEnvelope({ requestId: rdpClose, sessionId: wrongTuple.sessionId, generation: wrongTuple.generation, command: { type: 'close_session' } })));
    assert.throws(() => badCloseCommand.assertHealthy(), /GUI close request did not match/);
  }
});

test('correlated GUI close evidence projects only bounded known result and WIRE error labels', () => {
  const close = (observer, requestId, response, sessionId = SESSION) => {
    observer.pushText('out', JSON.stringify(commandEnvelope({ requestId, sessionId, generation: '7', command: { type: 'close_session' } })));
    observer.pushText('in', JSON.stringify(replyEnvelope({ requestId, ...response })));
  };
  const good = openedObserver();
  close(good, '88888888-8888-4888-8888-888888888888', { result: { type: 'session_closed' } });
  good.assertHealthy();
  assert.deepEqual(good.evidence().closeResults, [{ replyStatus: 'result', resultType: 'session_closed', errorCode: null }]);

  const notFound = openedObserver();
  close(notFound, '88888888-8888-4888-8888-888888888888', { result: null, error: { code: 'not_found', message: 'private details', retry: 'never', details: null } });
  assert.throws(() => notFound.assertHealthy(), /GUI close result did not match/);
  assert.deepEqual(notFound.evidence().closeResults, [{ replyStatus: 'error', resultType: 'null', errorCode: 'not_found' }]);

  const unknown = openedObserver();
  close(unknown, '88888888-8888-4888-8888-888888888888', { result: { type: 'private_future_result', value: 'secret payload' } });
  assert.throws(() => unknown.assertHealthy(), /GUI close result did not match/);
  assert.deepEqual(unknown.evidence().closeResults, [{ replyStatus: 'result', resultType: 'unknown', errorCode: null }]);

  const unknownError = openedObserver();
  close(unknownError, '88888888-8888-4888-8888-888888888888', { result: null, error: { code: 'private_future_code', message: 'secret payload', retry: 'never', details: null } });
  assert.throws(() => unknownError.assertHealthy(), /GUI close result did not match/);
  assert.deepEqual(unknownError.evidence().closeResults, [{ replyStatus: 'error', resultType: 'null', errorCode: 'unknown' }]);

  const bounded = openedObserver();
  close(bounded, '00000001-8888-4888-8888-888888888888', { result: { type: 'session_closed' } });
  close(bounded, '00000002-8888-4888-8888-888888888888', { result: { type: 'session_closed' } }, OTHER);
  assert.equal(bounded.evidence().closeResults.length, 2);
  assert.ok(bounded.evidence().closeResults.every((row) => Object.keys(row).sort().join(',') === 'errorCode,replyStatus,resultType'));
});

test('valid pointer input is correlated without opening the keyboard fault gate', async () => {
  const observer = openedObserver();
  const pointer = await fixtureEnvelope('valid_commands.jsonl', (row) => row.command?.type === 'session_input' && row.command.input?.type === 'rdp' && row.command.input.events?.[0]?.type === 'mouse_move');
  const pointerRequest = '77777777-7777-4777-8777-777777777777';
  Object.assign(pointer, { request_id: pointerRequest, gateway_epoch: EPOCH, lease_generation: '1', session_id: SESSION, session_generation: '7' });
  pointer.command.input.events = [
    { type: 'mouse_move', x: 10, y: 20 },
    { type: 'mouse_down', button: 'left', x: 10, y: 20 },
    { type: 'mouse_up', button: 'left', x: 10, y: 20 },
    { type: 'scroll', delta: -120, vertical: true, x: 10, y: 20 },
  ];
  observer.pushText('out', JSON.stringify(pointer));
  assert.equal(observer.pendingInputCount, 1, 'an in-flight pointer request is correlated');
  const acceptedPointer = await fixtureEnvelope('valid_replies_notifications.jsonl', (row) => row.result?.type === 'challenge_responded');
  Object.assign(acceptedPointer, { request_id: pointerRequest, gateway_epoch: EPOCH, lease_generation: '1' });
  acceptedPointer.result = { type: 'session_input_accepted', sequence: '3' };
  observer.pushText('in', JSON.stringify(acceptedPointer));
  assert.equal(observer.pendingInputCount, 0, 'the exact pointer reply drains the pending input map');
  observer.assertHealthy();
  assert.equal(observer.counts.rdpInputSent, 0);
  assert.equal(observer.counts.rdpInputAccepted, 0);

  const keyRequest = '88888888-8888-4888-8888-888888888888';
  observer.pushText('out', JSON.stringify(commandEnvelope({ requestId: keyRequest, sessionId: SESSION, generation: '7', command: { type: 'session_input', input: { type: 'rdp', events: [{ type: 'key_down', scancode: 30, extended: false }] } } })));
  assert.equal(observer.pendingInputCount, 1);
  observer.pushText('in', JSON.stringify(replyEnvelope({ requestId: keyRequest, result: { type: 'session_input_accepted', sequence: '4' } })));
  assert.equal(observer.pendingInputCount, 0);
  observer.assertHealthy();
  assert.equal(observer.counts.rdpInputSent, 1);
  assert.equal(observer.counts.rdpInputAccepted, 1);

  const malformed = openedObserver();
  malformed.pushText('out', JSON.stringify(commandEnvelope({ requestId: pointerRequest, sessionId: SESSION, generation: '7', command: { type: 'session_input', input: { type: 'rdp', events: [{ type: 'mouse_move', x: 10, y: 20, invented: true }] } } })));
  assert.throws(() => malformed.assertHealthy(), /unsupported or malformed event/);
});

test('pending RDP input diagnostics distinguish a duplicate request from the bounded correlation limit', () => {
  const duplicate = openedObserver();
  const input = (requestId) => commandEnvelope({ requestId, sessionId: SESSION, generation: '7', command: { type: 'session_input', input: { type: 'rdp', events: [{ type: 'mouse_move', x: 1, y: 2 }] } } });
  const first = '77777777-7777-4777-8777-777777777777';
  duplicate.pushText('out', JSON.stringify(input(first)));
  duplicate.pushText('out', JSON.stringify(input(first)));
  assert.throws(() => duplicate.assertHealthy(), /request id is already pending/);
  assert.equal(duplicate.pendingInputCount, 1);

  const bounded = openedObserver();
  for (let index = 1; index <= 8; index++) bounded.pushText('out', JSON.stringify(input(`77777777-7777-4777-8777-${String(index).padStart(12, '0')}`)));
  assert.equal(bounded.pendingInputCount, 8);
  bounded.pushText('out', JSON.stringify(input('88888888-8888-4888-8888-888888888888')));
  assert.throws(() => bounded.assertHealthy(), /pending limit reached/);
});

test('RDP input authority mismatch reports a fixed guard without exposing envelope values', () => {
  const observer = openedObserver();
  const command = commandEnvelope({ requestId: '77777777-7777-4777-8777-777777777777', sessionId: SESSION, generation: '7', command: { type: 'session_input', input: { type: 'rdp', events: [{ type: 'mouse_move', x: 1, y: 2 }] } } });
  command.gateway_epoch = OTHER;
  observer.pushText('out', JSON.stringify(command));
  assert.throws(() => observer.assertHealthy(), (error) => error.message === 'trusted RDP input gateway epoch did not match the authenticated bootstrap');
  assert.equal(observer.pendingInputCount, 0);
});

test('page fault wrapper one-shot match holds for bounded time while unrelated binary traffic passes', () => {
  const { context, timers, advance } = pageHook();
  const ws = pageApiSocket(context);
  nominatePageCandidate(context, ws);
  const baseline = ws.sent.length;
  const wrongTransfer = record({ transfer: OTHER }), wrongKind = record({ kind: 8 });
  ws.send(wrongTransfer); ws.send(wrongKind);
  assert.equal(ws.sent.length, baseline + 2);
  const exact = record({ sequence: 10 });
  const originalExact = Buffer.from(exact);
  ws.send(exact);
  assert.equal(ws.sent.length, baseline + 2);
  assert.equal(vm.runInContext('window.__conmanAckFault.snapshot().held', context), true);
  assert.equal(timers.size, 1);
  exact.fill(0);
  const sshAck = record({ kind: 8, flag: 4, transfer: OTHER, sequence: 11 });
  const originalSshAck = Buffer.from(sshAck);
  const nextBinary = record({ kind: 9, flag: 4, transfer: OTHER, sequence: 12 });
  ws.send(sshAck); ws.send(nextBinary);
  assert.equal(ws.sent.length, baseline + 4);
  const forwardedSshAck = Buffer.from(ws.sent[baseline + 2]);
  const forwardedOther = Buffer.from(ws.sent[baseline + 3]);
  assert.equal(forwardedSshAck.readUInt32LE(12), 10);
  assert.equal(forwardedOther.readUInt32LE(12), 11);
  assert.equal(forwardedSshAck.subarray(0, 12).equals(sshAck.subarray(0, 12)), true);
  assert.equal(forwardedSshAck.subarray(16).equals(sshAck.subarray(16)), true, 'transport sequence is the only rewritten header field');
  assert.equal(sshAck.equals(originalSshAck), true, 'the original app-owned buffer remains unchanged');
  advance(2999);
  assert.equal(ws.sent.length, baseline + 4);
  advance(1);
  assert.equal(ws.sent.length, baseline + 5);
  const releasedAck = Buffer.from(ws.sent[baseline + 4]);
  assert.equal(releasedAck.readUInt32LE(12), 12, 'the held RDP ACK is released after the forwarded SSH ACKs');
  assert.equal(releasedAck.subarray(0, 12).equals(originalExact.subarray(0, 12)), true);
  assert.equal(releasedAck.subarray(16).equals(originalExact.subarray(16)), true, 'held input was copied; only transport sequence is rewritten');
  const afterRelease = record({ sequence: 13 }); ws.send(afterRelease);
  assert.equal(ws.sent.length, baseline + 6, 'the sequence mapping returns to identity after one release');
  assert.equal(Buffer.from(ws.sent[baseline + 5]).readUInt32LE(12), 13);
  assert.deepEqual(JSON.parse(JSON.stringify(vm.runInContext('window.__conmanAckFault.snapshot()', context))), {
    armed: false, held: false, released: true, holdCount: 1, releaseCount: 1, forwardedBinaryDuringHold: 2, sshAcksDuringHold: 1, startedAt: 1000, releasedAt: 4000, originalAckSequence: 10, releaseWireSequence: 12, transferId: TRANSFER.replaceAll('-', ''), sessionId: SESSION, generation: '7', error: null,
    inputGateActive: false, inputAccepted: true, pendingInputCount: 0,
    candidate: { transferId: TRANSFER, sessionId: SESSION, generation: '7', frameEpoch: '2', frameSequence: '19', baseSequence: null },
  });
});

test('fault wrapper isolates non-API sockets and closes fail-closed on discontinuity or sequence overflow', () => {
  const { context } = pageHook();
  const otherSocket = new context.WebSocket('wss://localhost:8787/other');
  const ws = pageApiSocket(context);
  const malformed = Buffer.from('not a WIRE2 record');
  nominatePageCandidate(context, ws);
  otherSocket.send(malformed);
  assert.equal(otherSocket.sent[0], malformed, 'non-API socket uses the native send unchanged');
  ws.send(record({ sequence: 10 }));
  ws.send(record({ sequence: 12 }));
  assert.equal(ws.closed?.code, 1002);
  assert.match(vm.runInContext('window.__conmanAckFault.snapshot().error', context), /sequence discontinuity/);

  const overflow = pageHook();
  const overflowWs = pageApiSocket(overflow.context);
  nominatePageCandidate(overflow.context, overflowWs);
  overflowWs.send(record({ sequence: 0xffffffff }));
  assert.equal(overflowWs.closed?.code, 1002);
  assert.match(vm.runInContext('window.__conmanAckFault.snapshot().error', overflow.context), /sequence exhausted/);

  const heldOverflow = pageHook();
  const heldOverflowWs = pageApiSocket(heldOverflow.context);
  nominatePageCandidate(heldOverflow.context, heldOverflowWs);
  heldOverflowWs.send(record({ sequence: 0xfffffffe }));
  heldOverflowWs.send(record({ transfer: OTHER, sequence: 0xffffffff }));
  assert.equal(heldOverflowWs.closed?.code, 1002);
  assert.match(vm.runInContext('window.__conmanAckFault.snapshot().error', heldOverflow.context), /sequence discontinuity/);

  const switched = pageHook();
  const originalSocket = pageApiSocket(switched.context);
  nominatePageCandidate(switched.context, originalSocket);
  const replacementSocket = pageApiSocket(switched.context);
  originalSocket.send(record({ sequence: 20 })); replacementSocket.send(record({ sequence: 21 }));
  assert.equal(originalSocket.closed?.code, 1002, 'socket ownership change closes the held socket');
  assert.match(vm.runInContext('window.__conmanAckFault.snapshot().error', switched.context), /not the captured socket/);
});

test('capture listener correlates an accepted designated RDP input before the application can send its ACK', () => {
  const { context } = pageHook();
  const ws = pageApiSocket(context);
  ws.dispatchMessage(JSON.stringify(bootstrapDto()));
  assert.equal(vm.runInContext(`window.__conmanAckFault.configureRdpSession('${SESSION}','7')`, context), true);
  assert.equal(vm.runInContext('window.__conmanAckFault.beginInputGate()', context), true);
  let appSawCandidateBeforeAck = false;
  ws.addEventListener('message', (event) => {
    const envelope = JSON.parse(event.data);
    if (envelope.notification?.type === 'rdp_frame') {
      const state = vm.runInContext('window.__conmanAckFault.snapshot()', context);
      appSawCandidateBeforeAck = state.armed && state.candidate?.transferId === TRANSFER;
      if (state.armed) ws.send(record({ sequence: 10 }));
    }
  });
  const requestId = '77777777-7777-4777-8777-777777777777';
  ws.send(JSON.stringify(commandEnvelope({ requestId, sessionId: SESSION, generation: '7', command: { type: 'session_input', input: { type: 'rdp', events: [{ type: 'key_down', scancode: 30, extended: false }] } } })));
  ws.dispatchMessage(JSON.stringify(notificationEnvelope({ type: 'rdp_frame', transfer_id: TRANSFER, session_id: SESSION, session_generation: '7', frame_epoch: '2', frame_sequence: '19', base_sequence: null })));
  assert.equal(vm.runInContext('window.__conmanAckFault.snapshot().armed', context), false, 'an unaccepted input cannot arm the injected hold');
  assert.equal(ws.sent.length, 1, 'no ACK can be fabricated from the unaccepted frame');
  ws.dispatchMessage(JSON.stringify(replyEnvelope({ requestId, result: { type: 'session_input_accepted', sequence: '3' } })));
  ws.dispatchMessage(JSON.stringify(notificationEnvelope({ type: 'rdp_frame', transfer_id: TRANSFER, session_id: SESSION, session_generation: '7', frame_epoch: '2', frame_sequence: '20', base_sequence: null })));
  const state = vm.runInContext('window.__conmanAckFault.snapshot()', context);
  assert.equal(appSawCandidateBeforeAck, true, 'the capture listener arms before application message handlers run');
  assert.equal(state.held, true, 'the exact ACK is synchronously intercepted in the application handler');
  assert.equal(state.inputAccepted, true);
  assert.equal(state.transferId, TRANSFER.replaceAll('-', ''));
});

test('malformed frame for the selected RDP session fails closed, while other sessions cannot arm the candidate', () => {
  const { context } = pageHook();
  const ws = pageApiSocket(context);
  ws.dispatchMessage(JSON.stringify(bootstrapDto()));
  assert.equal(vm.runInContext(`window.__conmanAckFault.configureRdpSession('${SESSION}','7')`, context), true);
  assert.equal(vm.runInContext('window.__conmanAckFault.beginInputGate()', context), true);
  const requestId = '77777777-7777-4777-8777-777777777777';
  ws.send(JSON.stringify(commandEnvelope({ requestId, sessionId: SESSION, generation: '7', command: { type: 'session_input', input: { type: 'rdp', events: [{ type: 'key_down', scancode: 30, extended: false }] } } })));
  ws.dispatchMessage(JSON.stringify(replyEnvelope({ requestId, result: { type: 'session_input_accepted', sequence: '3' } })));
  ws.dispatchMessage(JSON.stringify(notificationEnvelope({ type: 'rdp_frame', transfer_id: TRANSFER, session_id: OTHER, session_generation: '7', frame_epoch: '2', frame_sequence: '19', base_sequence: null })));
  assert.equal(vm.runInContext('window.__conmanAckFault.snapshot().candidate', context), null);
  ws.dispatchMessage(JSON.stringify(notificationEnvelope({ type: 'rdp_frame', transfer_id: 'bad-id', session_id: SESSION, session_generation: '7', frame_epoch: '2', frame_sequence: '20', base_sequence: null })));
  assert.equal(ws.closed?.code, 1002);
  assert.match(vm.runInContext('window.__conmanAckFault.snapshot().error', context), /selected RDP frame notification was malformed/);
});

test('failed release is terminal, closes the owned socket, and never claims release success', () => {
  const { context, advance } = pageHook(100);
  const ws = pageApiSocket(context);
  nominatePageCandidate(context, ws);
  ws.send(record({ sequence: 10 })); ws.throwOnSend = true;
  advance(100);
  const state = JSON.parse(JSON.stringify(vm.runInContext('window.__conmanAckFault.snapshot()', context)));
  assert.equal(state.held, false);
  assert.equal(state.released, false);
  assert.equal(state.releaseCount, 0);
  assert.equal(state.error, 'held ACK release failed');
  assert.deepEqual(ws.closed, { code: 1011, reason: 'held ACK release failed' });
});

test('fault timing is capped at three seconds and exact ACK recognition excludes non-ACK records', () => {
  assert.throws(() => ackFaultBootstrapSource(3001), /1..3000 ms/);
  assert.throws(() => ackFaultBootstrapSource(0), /1..3000 ms/);
  assert.equal(exactRdpAck(record(), TRANSFER), true);
  assert.equal(exactRdpAck(record({ kind: 8 }), TRANSFER), false);
  assert.equal(exactRdpAck(record({ flag: 1 }), TRANSFER), false);
  assert.equal(exactRdpAck(record({ transfer: OTHER }), TRANSFER), false);
  assert.equal(exactRdpAck(Buffer.alloc(60), TRANSFER), false);
});

test('failure fault snapshot retains bounded counters and validated transfer identity only', () => {
  const projected = projectFaultSnapshot({ holdCount: 1, releaseCount: 0, forwardedBinaryDuringHold: 31, sshAcksDuringHold: 31, startedAt: 1000, releasedAt: null, originalAckSequence: 20, releaseWireSequence: null, candidate: { transferId: TRANSFER, raw: 'must not be copied' }, error: 'no raw message' }, {
    transferId: TRANSFER, sessionId: SESSION, generation: '7', frameEpoch: '2', frameSequence: '19', baseSequence: null,
  });
  assert.deepEqual(projected, { holdCount: 1, releaseCount: 0, forwardedBinaryDuringHold: 31, sshAcksDuringHold: 31, originalAckSequence: 20, releaseWireSequence: null, heldAt: new Date(1000).toISOString(), transferId: TRANSFER, sessionId: SESSION, generation: '7', frameEpoch: '2', frameSequence: '19', baseSequence: null });
  assert.equal('candidate' in projected, false);
  assert.equal('error' in projected, false);
});

test('frame fault binding requires the validated connected RDP session identity and observer acceptance', () => {
  const validatedFrame = { transferId: TRANSFER, sessionId: SESSION, generation: '7', frameEpoch: '2', frameSequence: '19', baseSequence: null, faultEligible: true, validated: true };
  const session = { kind: 'rdp', sessionId: SESSION, generation: '7', connected: true };
  const accepted = bindRdpFrameToSession({ validatedFrame, session, observerError: null });
  assert.deepEqual(accepted, { transferId: TRANSFER, sessionId: SESSION, generation: '7', frameEpoch: '2', frameSequence: '19', baseSequence: null });
  assert.equal(bindRdpFrameToSession({ validatedFrame: { ...validatedFrame, validated: false }, session, observerError: null }), null);
  assert.equal(bindRdpFrameToSession({ validatedFrame: { ...validatedFrame, sessionId: OTHER }, session, observerError: null }), null);
  assert.equal(bindRdpFrameToSession({ validatedFrame, session: { ...session, connected: false }, observerError: null }), null);
  assert.equal(bindRdpFrameToSession({ validatedFrame, session, observerError: 'invalid frame' }), null);
});

test('a validated session notification can arm a tentative transfer but cannot itself prove the RDP frame', () => {
  const notification = { type: 'rdp_frame', transfer_id: TRANSFER, session_id: SESSION, session_generation: '7', frame_epoch: '2', frame_sequence: '19', base_sequence: null };
  const session = { kind: 'rdp', sessionId: SESSION, generation: '7', connected: true };
  const provisional = prepareRdpFrameFault({ notification, session, observerError: null, designatedInputAccepted: true });
  assert.deepEqual(provisional, { transferId: TRANSFER, sessionId: SESSION, generation: '7', frameEpoch: '2', frameSequence: '19', baseSequence: null });
  assert.equal(bindRdpFrameToSession({ validatedFrame: provisional, session, observerError: null }), null);
  assert.equal(prepareRdpFrameFault({ notification, session, observerError: null, designatedInputAccepted: false }), null);
});

test('ack-hold actions require SSH output ACK to complete while the exact RDP ACK remains held and close waits', () => {
  assert.equal(actionsFrom(JSON.stringify(actions()), 'ack-hold').length, actions().length);
  const alreadyTrustedCertificate = actions().filter((action) => action.condition !== 'rdp-certificate-pending' && action.ms !== 500
    && !(action.type === 'click' && action.x === 800 && action.y === 497));
  assert.equal(actionsFrom(JSON.stringify(alreadyTrustedCertificate), 'ack-hold').length, alreadyTrustedCertificate.length,
    'a pre-trusted RDP profile may connect without a certificate prompt');
  const invalid = actions().map((action) => ({ ...action }));
  const sshAck = invalid.findIndex((action) => action.condition === 'ssh-marker-acked');
  invalid.splice(sshAck, 1);
  assert.throws(() => actionsFrom(JSON.stringify(invalid), 'ack-hold'), /release must follow SSH marker ACK/);
  const wrongOrder = actions();
  const held = wrongOrder.findIndex((action) => action.condition === 'fault-ack-held');
  const markerAck = wrongOrder.findIndex((action) => action.condition === 'ssh-marker-acked');
  [wrongOrder[held], wrongOrder[markerAck]] = [wrongOrder[markerAck], wrongOrder[held]];
  assert.throws(() => actionsFrom(JSON.stringify(wrongOrder), 'ack-hold'), /SSH marker ACK must follow trusted marker input/);
  const missingSettle = actions();
  missingSettle.splice(missingSettle.findIndex((action) => action.type === 'wait' && action.ms === 500), 1);
  assert.throws(() => actionsFrom(JSON.stringify(missingSettle), 'ack-hold'), /400..1000 ms UI settle wait/);
  const malformedSettle = actions().map((action) => ({ ...action }));
  malformedSettle.find((action) => action.type === 'wait' && action.ms === 500).unexpected = true;
  assert.throws(() => actionsFrom(JSON.stringify(malformedSettle), 'ack-hold'), /400..1000 ms UI settle wait/);
  const malformedOrdinaryWait = actions().map((action) => ({ ...action }));
  malformedOrdinaryWait.splice(1, 0, { type: 'wait', ms: 1000 });
  malformedOrdinaryWait[1].unexpected = true;
  assert.throws(() => actionsFrom(JSON.stringify(malformedOrdinaryWait), 'ack-hold'), /invalid action/);
  const missingAccept = actions();
  missingAccept.splice(missingAccept.findIndex((action) => action.condition === 'rdp-connected') - 1, 1);
  assert.throws(() => actionsFrom(JSON.stringify(missingAccept), 'ack-hold'), /trusted click after the UI settle wait/);
});

test('normal scenario uses ordinary ACK barriers and never includes a fault hook or fault evidence', () => {
  const normal = actions('normal');
  assert.equal(actionsFrom(JSON.stringify(normal), 'normal').length, normal.length);
  assert.equal(faultHookSourceForScenario('normal'), null, 'normal must not install a fault hook');
  assert.match(faultHookSourceForScenario('ack-hold'), /__conmanAckFault/);
  const evidence = qualificationEvidence('normal', '2026-10-11T00:00:00.000Z');
  assert.equal(evidence.evidenceClass, 'NORMAL_MIXED_MODE');
  assert.equal('faultInjection' in evidence, false);
  assert.equal(JSON.stringify(evidence).includes('drop'), false);
  const held = actions('ack-hold');
  assert.throws(() => actionsFrom(JSON.stringify(held), 'normal'), /invalid action/,
    'normal must reject fault-only barriers');
  const missingRdpAck = normal.filter((action) => action.condition !== 'rdp-frame-acked');
  assert.throws(() => actionsFrom(JSON.stringify(missingRdpAck), 'normal'), /SSH marker command must follow the required RDP frame ACK barrier/);
  const beforeRdpAck = normal.map((action) => ({ ...action }));
  const rdpAck = beforeRdpAck.findIndex((action) => action.condition === 'rdp-frame-acked');
  const markerCommand = beforeRdpAck.findIndex((action) => action.type === 'ssh-marker-command');
  [beforeRdpAck[rdpAck], beforeRdpAck[markerCommand]] = [beforeRdpAck[markerCommand], beforeRdpAck[rdpAck]];
  assert.throws(() => actionsFrom(JSON.stringify(beforeRdpAck), 'normal'), /SSH marker command must follow/);
});

test('split marker printf emits the exact marker through the shared trusted ASCII dispatcher', async () => {
  const marker = 'P13_FAIRNESS-55';
  const { command, output } = splitMarkerCommand(marker);
  assert.equal(output, marker);
  assert.equal(command.includes(marker), false, 'typed command must not contain the contiguous marker');
  assert.match(command, /^printf '%s\\n' [A-Z0-9_-]+''[A-Z0-9_-]+$/);
  assert.ok(command.length * 70 < 2750, 'the slower trusted input pace fits inside the three-second hold');
  if (process.platform !== 'win32') {
    assert.equal(execFileSync('/bin/sh', ['-c', command], { encoding: 'utf8' }), `${marker}\n`, 'printf must output precisely the marker followed by one newline');
  }

  const dispatched = [];
  await dispatchTrustedAscii({ send: async (method, params) => dispatched.push({ method, params }) }, command, 70);
  const typed = dispatched.filter((event) => event.method === 'Input.dispatchKeyEvent' && event.params.type === 'keyDown')
    .map((event) => event.params.text).join('');
  assert.equal(typed, command, 'the real trusted dispatcher must support every character in the split command');
  assert.ok(dispatched.some((event) => event.params.code === 'Minus' && event.params.text === '_'));
  assert.ok(dispatched.some((event) => event.params.code === 'Minus' && event.params.text === '-'));
  assert.throws(() => splitMarkerCommand('bad marker'), /trusted ASCII/);
  assert.throws(() => splitMarkerCommand('_P13_MARKER'), /trusted ASCII/);
  assert.throws(() => splitMarkerCommand('P13_TOO_LONG_MARKER_VALUE'), /trusted ASCII|input budget/);
});

test('SSH observer ignores an echoed command row and only ACKs a fresh exact marker output row', () => {
  const marker = 'P13_FAIRNESS-55';
  const wire = markerWireObserver();
  pushMarkerSnapshot(wire, marker, TRANSFER, 1, [`echo ${marker}`]);
  assert.equal(wire.hasTargetMarker(), false, 'a terminal row echoing the command is not exact marker output');
  assert.equal(wire.hasTargetMarkerAck(), false, 'the echoed command row must not be acknowledged as marker proof');

  pushMarkerSnapshot(wire, marker, UNEXPECTED, 2, [marker]);
  assert.equal(wire.hasTargetMarker(), true);
  assert.equal(wire.hasTargetMarkerAck(), true);
  assert.equal(wire.counts.markerSnapshots, 1);
  assert.equal(wire.counts.markerSnapshotAcks, 1);
});

test('Down Arrow action dispatches trusted browser key-down and key-up events', () => {
  assert.deepEqual(keySequence('DOWNARROW'), [
    { type: 'keyDown', key: 'ArrowDown', code: 'ArrowDown', windowsVirtualKeyCode: 40 },
    { type: 'keyUp', key: 'ArrowDown', code: 'ArrowDown', windowsVirtualKeyCode: 40 },
  ]);
  assert.throws(() => keySequence('UNKNOWN'), /unsupported trusted key/);
});

test('RDP certificate wait attaches only the exact configured session tuple, including an early challenge', () => {
  const observer = createRdpFairnessObserver({ rdpConnectionId: '10', sshConnectionId: '20' });
  observer.pushText('in', JSON.stringify(bootstrapDto()));
  const requestId = '55555555-5555-4555-8555-555555555555';
  observer.pushText('out', JSON.stringify(commandEnvelope({ requestId, command: { type: 'open_session', target: { type: 'saved', connection_id: '10' }, size: { rows: 24, cols: 80 } } })));
  const challenge = (sessionId) => notificationEnvelope({ type: 'challenge_issued', challenge: {
    challenge_id: '77777777-7777-4777-8777-777777777777', session_id: sessionId, session_generation: '7', remaining_ms: 120000,
    kind: { type: 'rdp_certificate', host: 'must-not-be-retained.example', fingerprint: 'must-not-be-retained-fingerprint', changed: false },
  } });
  observer.pushText('in', JSON.stringify(challenge(OTHER)));
  assert.equal(observer.hasPendingRdpCertificateChallenge(), false, 'an unrelated early tuple cannot satisfy the configured RDP wait');
  observer.pushText('in', JSON.stringify(challenge(SESSION)));
  assert.equal(observer.hasPendingRdpCertificateChallenge(), false, 'early challenge remains unattached until exact SessionOpened');
  observer.pushText('in', JSON.stringify(replyEnvelope({ requestId, result: { type: 'session_opened', value: { id: SESSION, generation: '7', kind: 'rdp', status: { type: 'connecting' }, rdp_resize_ready: false } } })));
  assert.equal(observer.hasPendingRdpCertificateChallenge(), true, 'early challenge attaches to the exact returned RDP tuple');
  observer.pushText('in', JSON.stringify(challenge(OTHER)));
  assert.equal(observer.hasPendingRdpCertificateChallenge(), true, 'a different session tuple cannot replace the configured RDP challenge');
  const evidence = JSON.stringify({ counts: observer.counts, sessions: [observer.rdpSession] });
  assert.equal(evidence.includes('must-not-be-retained'), false, 'challenge host and fingerprint are not retained in evidence');
  assert.equal(evidence.includes('77777777-7777-4777-8777-777777777777'), false, 'challenge ID is not retained in evidence');
});
