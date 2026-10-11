import test from 'node:test';
import assert from 'node:assert/strict';
import { actionsFrom, createClipboardFailureProgress, createDevToolsStartupDiagnostics, createRuntimeDiagnostics, DEVTOOLS_STARTUP_TIMEOUT_MS, fetchDevToolsVersion, MAX_DEVTOOLS_METADATA_BYTES, parseArgs, parseDevToolsPortFile, recordDevToolsStartupDiagnostic, recordRuntimeDiagnostic, recordWebSocketCloseCode, safeClipboardFailureCode, typeTrustedAscii } from './browser-clipboard-e2e.mjs';
import { trustedAsciiKeyEvents, trustedKeyEvents } from './browser-rdp-e2e.mjs';

const actionFixture = () => [
  { type: 'click', purpose: 'password-field', x: 500, y: 200 },
  { type: 'gateway-password' },
  { type: 'click', purpose: 'login', x: 640, y: 250 },
  { type: 'wait-for', condition: 'gateway-ready', timeoutMs: 10000 },
  { type: 'wait-for', condition: 'profile-verified', timeoutMs: 30000 },
  { type: 'click', purpose: 'profile', x: 300, y: 200, clickCount: 2 },
  { type: 'wait-for', condition: 'certificate-pending', timeoutMs: 60000 },
  { type: 'click', purpose: 'certificate-accept', x: 650, y: 440 },
  { type: 'wait-for', condition: 'challenge-accepted', timeoutMs: 30000 },
  { type: 'wait-for', condition: 'session-connected', timeoutMs: 60000 },
  { type: 'wait-for', condition: 'session-frame-acked', timeoutMs: 60000 },
  { type: 'key', key: 'WIN+R' },
  { type: 'text', value: 'notepad' },
  { type: 'key', key: 'ENTER' },
  { type: 'wait', ms: 2000 },
  { type: 'key', key: 'WIN+UP' },
  { type: 'wait', ms: 500 },
  { type: 'screenshot', name: 'notepad-open' },
  { type: 'seed-browser-clipboard' },
  { type: 'click', purpose: 'paste-menu', x: 1200, y: 20 },
  { type: 'click', purpose: 'paste-text', x: 1100, y: 150 },
  { type: 'wait-for', condition: 'paste-admitted', timeoutMs: 30000 },
  { type: 'click', purpose: 'remote-focus', x: 550, y: 360 },
  { type: 'key', key: 'CTRL+V' },
  { type: 'wait', ms: 500 },
  { type: 'screenshot', name: 'browser-to-remote' },
  { type: 'key', key: 'CTRL+A' },
  { type: 'text', value: 'remote-marker' },
  { type: 'key', key: 'CTRL+A' },
  { type: 'key', key: 'CTRL+C' },
  { type: 'wait-for', condition: 'remote-offer-acked', timeoutMs: 30000 },
  { type: 'click', purpose: 'copy-menu', x: 1200, y: 20 },
  { type: 'click', purpose: 'copy-offered', x: 1100, y: 180 },
  { type: 'clipboard-readback' },
  { type: 'screenshot', name: 'remote-to-browser' },
];

test('clipboard action contract accepts the ordered trusted-input round trip with measured targets', () => {
  const actions = actionFixture();
  assert.deepEqual(actionsFrom(JSON.stringify(actions), 'small-markers'), actions);
  assert.throws(() => actionsFrom(JSON.stringify(actions)), /scenario must be explicit/);
});

test('clipboard action contract rejects reordered paste, arbitrary text, and unbounded waits', () => {
  const beforeSeed = actionFixture();
  const seed = beforeSeed.findIndex((a) => a.type === 'seed-browser-clipboard');
  const pasteMenu = beforeSeed.findIndex((a) => a.type === 'click' && a.purpose === 'paste-menu');
  [beforeSeed[seed], beforeSeed[pasteMenu]] = [beforeSeed[pasteMenu], beforeSeed[seed]];
  assert.throws(() => actionsFrom(JSON.stringify(beforeSeed), 'small-markers'), /sequence differs|step/);

  const arbitraryText = actionFixture(); arbitraryText[7] = { type: 'text', value: 'secret-or-arbitrary' };
  assert.throws(() => actionsFrom(JSON.stringify(arbitraryText), 'small-markers'), /invalid clipboard action|sequence differs/);

  const unboundedWait = actionFixture(); unboundedWait[5].timeoutMs = 999999;
  assert.throws(() => actionsFrom(JSON.stringify(unboundedWait), 'small-markers'), /invalid clipboard action/);

  const noMaximize = actionFixture().filter((a) => a.type !== 'key' || a.key !== 'WIN+UP');
  assert.throws(() => actionsFrom(JSON.stringify(noMaximize), 'small-markers'), /wrong number of steps|sequence differs/);

  const maximizeBeforeLaunch = actionFixture();
  const maximizeIndex = maximizeBeforeLaunch.findIndex((a) => a.type === 'key' && a.key === 'WIN+UP');
  const launchIndex = maximizeBeforeLaunch.findIndex((a) => a.type === 'key' && a.key === 'ENTER');
  [maximizeBeforeLaunch[maximizeIndex], maximizeBeforeLaunch[launchIndex]] = [maximizeBeforeLaunch[launchIndex], maximizeBeforeLaunch[maximizeIndex]];
  assert.throws(() => actionsFrom(JSON.stringify(maximizeBeforeLaunch), 'small-markers'), /sequence differs/);

  const duplicateMaximize = actionFixture();
  duplicateMaximize.splice(duplicateMaximize.findIndex((a) => a.type === 'key' && a.key === 'WIN+UP'), 0, { type: 'key', key: 'WIN+UP' });
  assert.throws(() => actionsFrom(JSON.stringify(duplicateMaximize), 'small-markers'), /wrong number of steps/);
});

test('max-roundtrip has one UI paste and remote-copy action with no million-character typing', () => {
  const actions = [
    { type: 'click', purpose: 'password-field', x: 500, y: 200 }, { type: 'gateway-password' },
    { type: 'click', purpose: 'login', x: 640, y: 250 }, { type: 'wait-for', condition: 'gateway-ready', timeoutMs: 10000 },
    { type: 'wait-for', condition: 'profile-verified', timeoutMs: 30000 }, { type: 'click', purpose: 'profile', x: 300, y: 200, clickCount: 2 },
    { type: 'wait-for', condition: 'certificate-pending', timeoutMs: 60000 }, { type: 'click', purpose: 'certificate-accept', x: 650, y: 440 },
    { type: 'wait-for', condition: 'challenge-accepted', timeoutMs: 30000 }, { type: 'wait-for', condition: 'session-connected', timeoutMs: 60000 },
    { type: 'wait-for', condition: 'session-frame-acked', timeoutMs: 60000 },
    { type: 'key', key: 'WIN+R' }, { type: 'text', value: 'notepad' }, { type: 'key', key: 'ENTER' }, { type: 'wait', ms: 2000 },
    { type: 'key', key: 'WIN+UP' }, { type: 'wait', ms: 500 }, { type: 'screenshot', name: 'notepad-open' },
    { type: 'key', key: 'CTRL+A' }, { type: 'seed-browser-clipboard' }, { type: 'click', purpose: 'paste-menu', x: 1200, y: 20 },
    { type: 'click', purpose: 'paste-text', x: 1100, y: 150 }, { type: 'wait-for', condition: 'paste-admitted', timeoutMs: 30000 },
    { type: 'click', purpose: 'remote-focus', x: 550, y: 360 }, { type: 'key', key: 'CTRL+V' }, { type: 'wait', ms: 5000 },
    { type: 'screenshot', name: 'browser-to-remote' }, { type: 'key', key: 'CTRL+A' }, { type: 'key', key: 'CTRL+C' },
    { type: 'wait-for', condition: 'remote-offer-acked', timeoutMs: 30000 }, { type: 'click', purpose: 'copy-menu', x: 1200, y: 20 },
    { type: 'click', purpose: 'copy-offered', x: 1100, y: 180 }, { type: 'clipboard-readback' },
    { type: 'screenshot', name: 'remote-to-browser' },
  ];
  assert.deepEqual(actionsFrom(JSON.stringify(actions), 'max-roundtrip'), actions);
  assert.equal(actions.some((action) => action.type === 'text' && action.value === 'remote-marker'), false);
  assert.throws(() => actionsFrom(JSON.stringify(actionFixture()), 'max-roundtrip'), /wrong number of steps|sequence differs/);
});

test('clipboard arguments require explicit scenario and the authorized .103 endpoint', () => {
  const args = ['--scenario', 'small-markers', '--base-url', 'https://localhost:19443/', '--tls-cert', '/tmp/localhost.pem', '--out-dir', '/tmp/evidence', '--actions-file', '/tmp/actions.json', '--connection-id', '73', '--credential-id', '74', '--expected-host', '10.200.0.103', '--expected-port', '3389', '--paste-marker', 'BROWSER_TO_REMOTE_01', '--remote-marker', 'REMOTE_TO_BROWSER_01'];
  assert.equal(parseArgs(args).base.origin, 'https://localhost:19443');
  assert.equal(parseArgs(args).scenario, 'small-markers');
  assert.throws(() => parseArgs([...args, '--password', 'secret']), /Invalid argument/);
  assert.throws(() => parseArgs(args.map((value) => value === 'https://localhost:19443/' ? 'http://localhost:19443/' : value)), /HTTPS loopback/);
  const sameMarkers = args.map((value) => value === 'REMOTE_TO_BROWSER_01' ? 'BROWSER_TO_REMOTE_01' : value);
  assert.throws(() => parseArgs(sameMarkers), /must differ/);
  assert.throws(() => parseArgs(args.map((value) => value === '3389' ? '3390' : value)), /authorized 10\.200\.0\.103:3389/);
  assert.throws(() => parseArgs(args.filter((value) => value !== '--scenario' && value !== 'small-markers')), /Missing --scenario/);
});

test('max-roundtrip arguments reject marker aliases and require exact endpoint identity', () => {
  const args = ['--scenario', 'max-roundtrip', '--base-url', 'https://localhost:19443/', '--tls-cert', '/tmp/localhost.pem', '--out-dir', '/tmp/evidence', '--actions-file', '/tmp/actions.json', '--connection-id', '73', '--credential-id', '74', '--expected-host', '10.200.0.103', '--expected-port', '3389'];
  assert.equal(parseArgs(args).scenario, 'max-roundtrip');
  assert.throws(() => parseArgs([...args, '--paste-marker', 'UNUSED_MARKER']), /does not accept marker options/);
  assert.throws(() => parseArgs(args.map((value) => value === '10.200.0.103' ? '10.200.0.102' : value)), /authorized 10\.200\.0\.103:3389/);
});

test('runtime diagnostics retain only bounded counters and allowlisted classes', () => {
  const diagnostics = createRuntimeDiagnostics();
  const secret = 'fixture-secret-value-42';
  recordRuntimeDiagnostic(diagnostics, 'exceptionThrown', [`${secret}: BorrowMutError already borrowed`]);
  recordRuntimeDiagnostic(diagnostics, 'exceptionThrown', [`${secret}: unreachable executed in wasm`]);
  recordRuntimeDiagnostic(diagnostics, 'consoleErrors', [`${secret}: generic runtime failure`]);
  assert.deepEqual(diagnostics, {
    exceptionThrown: 2,
    consoleErrors: 1,
    classes: { borrow_conflict: 1, wasm_trap: 1, other: 1 },
    websocketCloseCodes: [],
  });
  assert.equal(JSON.stringify(diagnostics).includes(secret), false);
  for (let i = 0; i < 5000; i++) recordRuntimeDiagnostic(diagnostics, 'exceptionThrown', `${secret} generic error`);
  assert.equal(diagnostics.exceptionThrown, 4096);
  assert.equal(diagnostics.classes.other, 4096);
  assert.equal(JSON.stringify(diagnostics).includes(secret), false);
});

test('clipboard startup timeout is bounded and failure evidence never stores raw error text', () => {
  assert.equal(DEVTOOLS_STARTUP_TIMEOUT_MS, 45_000);
  const startup = createDevToolsStartupDiagnostics();
  assert.deepEqual(startup, { portFileReads: 0, readErrors: { ENOENT: 0, EACCES: 0, other: 0 }, malformedPorts: 0, validPorts: 0, metadataRejects: 0 });
  recordDevToolsStartupDiagnostic(startup, 'readError', Object.assign(new Error('ignored'), { code: 'ENOENT' }));
  recordDevToolsStartupDiagnostic(startup, 'readError', Object.assign(new Error('ignored'), { code: 'EACCES' }));
  recordDevToolsStartupDiagnostic(startup, 'readError', Object.assign(new Error('ignored'), { code: 'EIO' }));
  recordDevToolsStartupDiagnostic(startup, 'malformedPorts');
  recordDevToolsStartupDiagnostic(startup, 'unrecognized-kind');
  for (let i = 0; i < 5000; i++) recordDevToolsStartupDiagnostic(startup, 'validPorts');
  assert.deepEqual(startup, { portFileReads: 0, readErrors: { ENOENT: 1, EACCES: 1, other: 1 }, malformedPorts: 1, validPorts: 4096, metadataRejects: 0 });
  const secret = 'secret-path-or-runtime-details';
  assert.equal(safeClipboardFailureCode(new Error('Timed out waiting for isolated Chromium DevTools'), { devtoolsStage: 'port_file_wait' }), 'chromium_devtools_port_timeout');
  assert.equal(safeClipboardFailureCode(new Error('Timed out waiting for isolated Chromium DevTools'), { devtoolsStage: 'metadata_wait' }), 'chromium_devtools_metadata_timeout');
  assert.equal(safeClipboardFailureCode(new Error('remote clipboard offer session/revision identity invalid')), 'remote_offer_identity_invalid');
  assert.equal(safeClipboardFailureCode(new Error('clipboard WIRE2 record malformed')), 'clipboard_wire_observer_rejected');
  assert.equal(safeClipboardFailureCode(new Error(`remote clipboard offer invalid ${secret}`)), 'driver_failure');
  assert.equal(safeClipboardFailureCode(new Error('rdp_observer_rejected:rdp_input_request_invalid')), 'rdp_input_request_invalid');
  assert.equal(safeClipboardFailureCode(new Error(`arbitrary failure ${secret}`)), 'driver_failure');
  assert.equal(JSON.stringify({ failure: safeClipboardFailureCode(new Error(`arbitrary failure ${secret}`)) }).includes(secret), false);
  assert.equal(JSON.stringify({ failure: safeClipboardFailureCode(new Error(`remote clipboard offer invalid ${secret}`)) }).includes(secret), false);
});

test('clipboard failure progress identifies the fixed phase and one-based action index', () => {
  const progress = createClipboardFailureProgress();
  progress.setPhase('devtools_startup');
  assert.deepEqual(progress.snapshot(), { phase: 'devtools_startup', actionIndex: null });
  progress.setDevtoolsStage('metadata_wait');
  assert.deepEqual(progress.snapshot(), { phase: 'devtools_startup', actionIndex: null, devtoolsStage: 'metadata_wait' });
  progress.setDevtoolsStage('port_file_wait');
  assert.deepEqual(progress.snapshot(), { phase: 'devtools_startup', actionIndex: null, devtoolsStage: 'port_file_wait' });
  progress.setDevtoolsStage('metadata_wait');
  progress.setPhase('browser_attach');
  assert.deepEqual(progress.snapshot(), { phase: 'browser_attach', actionIndex: null });
  progress.beginAction(14);
  assert.deepEqual(progress.snapshot(), { phase: 'clipboard_action', actionIndex: 15 });
  progress.setPhase('qualification');
  assert.deepEqual(progress.snapshot(), { phase: 'qualification', actionIndex: null });
  progress.beginAction(47);
  assert.deepEqual(progress.snapshot(), { phase: 'clipboard_action', actionIndex: 48 });
  for (const phase of ['', 'unknown', null, 1]) assert.throws(() => progress.setPhase(phase), { message: 'invalid failure progress phase' });
  for (const index of [-1, 48, 1.5, '0', NaN]) assert.throws(() => progress.beginAction(index), { message: 'invalid failure progress action index' });
});

test('DevTools metadata fetch is canceled at its deadline and never requests after deadline', async () => {
  let requestedSignal;
  const pendingFetch = (_url, options) => {
    requestedSignal = options.signal;
    return new Promise(() => {});
  };
  const started = Date.now();
  assert.equal(await fetchDevToolsVersion('http://127.0.0.1:1234/json/version', started + 40, pendingFetch), null);
  assert.equal(requestedSignal.aborted, true);
  assert.ok(Date.now() - started < 1000);

  let called = false;
  assert.equal(await fetchDevToolsVersion('http://127.0.0.1:1234/json/version', Date.now() - 1, () => { called = true; }), null);
  assert.equal(called, false);
});

test('DevTools metadata body is bounded and accepted only as compact valid JSON', async () => {
  const valid = new Response(JSON.stringify({ Browser: 'Chromium/1', webSocketDebuggerUrl: 'ws://127.0.0.1/devtools/browser/x' }));
  assert.equal((await fetchDevToolsVersion('http://127.0.0.1:1234/json/version', Date.now() + 1000, async () => valid)).Browser, 'Chromium/1');
  const oversized = new Response('x'.repeat(MAX_DEVTOOLS_METADATA_BYTES + 1));
  assert.equal(await fetchDevToolsVersion('http://127.0.0.1:1234/json/version', Date.now() + 1000, async () => oversized), null);
  const malformed = new Response('not-json');
  assert.equal(await fetchDevToolsVersion('http://127.0.0.1:1234/json/version', Date.now() + 1000, async () => malformed), null);
  const metadata = JSON.stringify({ Browser: 'Chromium/1', webSocketDebuggerUrl: 'ws://127.0.0.1/devtools/browser/1' });
  const validLength = new Response(metadata, { headers: { 'content-length': String(Buffer.byteLength(metadata)) } });
  assert.equal((await fetchDevToolsVersion('http://127.0.0.1:1234/json/version', Date.now() + 1000, async () => validLength))?.Browser, 'Chromium/1');
  const invalidLength = new Response(metadata, { headers: { 'content-length': '75x' } });
  assert.equal(await fetchDevToolsVersion('http://127.0.0.1:1234/json/version', Date.now() + 1000, async () => invalidLength), null);
});

test('DevToolsActivePort parser accepts Chromium two-line output and rejects invalid ports', () => {
  assert.equal(parseDevToolsPortFile('12345\n/devtools/browser/1a2b3c\n'), 12345);
  assert.equal(parseDevToolsPortFile('65535\r\n/devtools/browser/1a2b3c\r\n'), 65535);
  for (const invalid of ['', '0\n/devtools/browser/x\n', '65536\n/devtools/browser/x\n',
    '123456\n/devtools/browser/x\n', '12x45\n/devtools/browser/x\n', ' 12345\n/devtools/browser/x\n',
    `${'9'.repeat(4097)}\n/devtools/browser/x\n`, null]) {
    assert.equal(parseDevToolsPortFile(invalid), null);
  }
});

test('WebSocket close diagnostics retain numeric codes and discard close reason text', () => {
  const diagnostics = createRuntimeDiagnostics();
  const reason = 'private-close-reason';
  const payload = Buffer.concat([Buffer.from([0x03, 0xe8]), Buffer.from(reason)]).toString('base64');
  recordWebSocketCloseCode(diagnostics, { opcode: 8, payloadData: payload });
  recordWebSocketCloseCode(diagnostics, { opcode: 1, payloadData: payload });
  assert.deepEqual(diagnostics.websocketCloseCodes, [1000]);
  assert.equal(JSON.stringify(diagnostics).includes(reason), false);
});

test('trusted RDP keys include Win+R and clipboard chords with modifier-down/up pairing', () => {
  const winR = trustedKeyEvents('WIN+R');
  assert.deepEqual(winR.map((event) => [event.type, event.key]), [['rawKeyDown', 'Meta'], ['rawKeyDown', 'r'], ['keyUp', 'r'], ['keyUp', 'Meta']]);
  assert.equal(winR[0].location, 1); assert.equal(winR[3].location, 1);
  assert.equal(winR[0].modifiers, 4); assert.equal(winR[3].modifiers, 0);
  const winUp = trustedKeyEvents('WIN+UP');
  assert.deepEqual(winUp.map((event) => [event.type, event.key, event.code, event.location, event.modifiers, event.windowsVirtualKeyCode]), [
    ['rawKeyDown', 'Meta', 'MetaLeft', 1, 4, 91],
    ['rawKeyDown', 'ArrowUp', 'ArrowUp', undefined, 4, 38],
    ['keyUp', 'ArrowUp', 'ArrowUp', undefined, 4, 38],
    ['keyUp', 'Meta', 'MetaLeft', 1, 0, 91],
  ]);
  for (const chord of ['CTRL+A', 'CTRL+V', 'CTRL+C']) {
    const events = trustedKeyEvents(chord);
    assert.equal(events[0].key, 'Control'); assert.equal(events[0].type, 'rawKeyDown');
    assert.equal(events.at(-1).key, 'Control'); assert.equal(events.at(-1).type, 'keyUp');
    assert.equal(events[0].location, 1); assert.equal(events.at(-1).location, 1);
    assert.equal(events[0].modifiers, 2); assert.equal(events.at(-1).modifiers, 0);
  }
});

test('trusted printable fixture input sends bounded keyDown/keyUp events instead of DOM text insertion', () => {
  assert.deepEqual(trustedAsciiKeyEvents('n'), [
    { type: 'keyDown', key: 'n', code: 'KeyN', text: 'n', unmodifiedText: 'n', modifiers: 0, windowsVirtualKeyCode: 78 },
    { type: 'keyUp', key: 'n', code: 'KeyN', modifiers: 0, windowsVirtualKeyCode: 78 },
  ]);
  assert.deepEqual(trustedAsciiKeyEvents('R'), [
    { type: 'rawKeyDown', key: 'Shift', code: 'ShiftLeft', location: 1, modifiers: 8, windowsVirtualKeyCode: 16 },
    { type: 'keyDown', key: 'R', code: 'KeyR', text: 'R', unmodifiedText: 'r', modifiers: 8, windowsVirtualKeyCode: 82 },
    { type: 'keyUp', key: 'R', code: 'KeyR', modifiers: 8, windowsVirtualKeyCode: 82 },
    { type: 'keyUp', key: 'Shift', code: 'ShiftLeft', location: 1, modifiers: 0, windowsVirtualKeyCode: 16 },
  ]);
  assert.deepEqual(trustedAsciiKeyEvents('7')[0], { type: 'keyDown', key: '7', code: 'Digit7', text: '7', unmodifiedText: '7', modifiers: 0, windowsVirtualKeyCode: 55 });
  assert.deepEqual(trustedAsciiKeyEvents('_'), [
    { type: 'rawKeyDown', key: 'Shift', code: 'ShiftLeft', location: 1, modifiers: 8, windowsVirtualKeyCode: 16 },
    { type: 'keyDown', key: '_', code: 'Minus', text: '_', unmodifiedText: '-', modifiers: 8, windowsVirtualKeyCode: 189 },
    { type: 'keyUp', key: '_', code: 'Minus', modifiers: 8, windowsVirtualKeyCode: 189 },
    { type: 'keyUp', key: 'Shift', code: 'ShiftLeft', location: 1, modifiers: 0, windowsVirtualKeyCode: 16 },
  ]);
  assert.deepEqual(trustedAsciiKeyEvents('-')[0], { type: 'keyDown', key: '-', code: 'Minus', text: '-', unmodifiedText: '-', modifiers: 0, windowsVirtualKeyCode: 189 });
  assert.equal(trustedAsciiKeyEvents('-').some((event) => event.key === 'Shift'), false);
  for (const invalid of ['', 'ab', ' ', ';', 'é', '\n']) assert.throws(() => trustedAsciiKeyEvents(invalid), /Trusted ASCII input/);
});

test('trusted ASCII typing drains exact input replies between balanced characters at 150ms pacing', async () => {
  const order = [];
  const cdp = { async send(method, event) { order.push([method, event.type, event.key]); } };
  await typeTrustedAscii(cdp, 'R_', {
    waitForInputDrain: async () => { order.push(['drain']); },
    sleep: async (ms) => { order.push(['sleep', ms]); },
  });
  assert.deepEqual(order, [
    ['Input.dispatchKeyEvent', 'rawKeyDown', 'Shift'],
    ['Input.dispatchKeyEvent', 'keyDown', 'R'],
    ['Input.dispatchKeyEvent', 'keyUp', 'R'],
    ['Input.dispatchKeyEvent', 'keyUp', 'Shift'],
    ['drain'], ['sleep', 150],
    ['Input.dispatchKeyEvent', 'rawKeyDown', 'Shift'],
    ['Input.dispatchKeyEvent', 'keyDown', '_'],
    ['Input.dispatchKeyEvent', 'keyUp', '_'],
    ['Input.dispatchKeyEvent', 'keyUp', 'Shift'],
    ['drain'], ['sleep', 150],
  ]);
});
