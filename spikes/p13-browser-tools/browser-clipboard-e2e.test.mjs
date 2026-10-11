import test from 'node:test';
import assert from 'node:assert/strict';
import { actionsFrom, createRuntimeDiagnostics, parseArgs, recordRuntimeDiagnostic, recordWebSocketCloseCode, typeTrustedAscii } from './browser-clipboard-e2e.mjs';
import { trustedAsciiKeyEvents, trustedKeyEvents } from './browser-rdp-e2e.mjs';

const actionFixture = () => [
  { type: 'click', purpose: 'password-field', x: 500, y: 200 },
  { type: 'gateway-password' },
  { type: 'click', purpose: 'login', x: 640, y: 250 },
  { type: 'wait-for', condition: 'gateway-ready', timeoutMs: 10000 },
  { type: 'click', purpose: 'profile', x: 300, y: 200, clickCount: 2 },
  { type: 'wait-for', condition: 'certificate-pending', timeoutMs: 60000 },
  { type: 'click', purpose: 'certificate-accept', x: 650, y: 440 },
  { type: 'wait-for', condition: 'challenge-accepted', timeoutMs: 30000 },
  { type: 'wait-for', condition: 'session-connected', timeoutMs: 60000 },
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
  assert.deepEqual(actionsFrom(JSON.stringify(actions)), actions);
});

test('clipboard action contract rejects reordered paste, arbitrary text, and unbounded waits', () => {
  const beforeSeed = actionFixture();
  const seed = beforeSeed.findIndex((a) => a.type === 'seed-browser-clipboard');
  const pasteMenu = beforeSeed.findIndex((a) => a.type === 'click' && a.purpose === 'paste-menu');
  [beforeSeed[seed], beforeSeed[pasteMenu]] = [beforeSeed[pasteMenu], beforeSeed[seed]];
  assert.throws(() => actionsFrom(JSON.stringify(beforeSeed)), /order/);

  const arbitraryText = actionFixture(); arbitraryText[7] = { type: 'text', value: 'secret-or-arbitrary' };
  assert.throws(() => actionsFrom(JSON.stringify(arbitraryText)), /invalid clipboard action/);

  const unboundedWait = actionFixture(); unboundedWait[5].timeoutMs = 999999;
  assert.throws(() => actionsFrom(JSON.stringify(unboundedWait)), /invalid clipboard action/);

  const noMaximize = actionFixture().filter((a) => a.type !== 'key' || a.key !== 'WIN+UP');
  assert.throws(() => actionsFrom(JSON.stringify(noMaximize)), /order/);

  const maximizeBeforeLaunch = actionFixture();
  const maximizeIndex = maximizeBeforeLaunch.findIndex((a) => a.type === 'key' && a.key === 'WIN+UP');
  const launchIndex = maximizeBeforeLaunch.findIndex((a) => a.type === 'key' && a.key === 'ENTER');
  [maximizeBeforeLaunch[maximizeIndex], maximizeBeforeLaunch[launchIndex]] = [maximizeBeforeLaunch[launchIndex], maximizeBeforeLaunch[maximizeIndex]];
  assert.throws(() => actionsFrom(JSON.stringify(maximizeBeforeLaunch)), /order/);

  const duplicateMaximize = actionFixture();
  duplicateMaximize.splice(duplicateMaximize.findIndex((a) => a.type === 'key' && a.key === 'WIN+UP'), 0, { type: 'key', key: 'WIN+UP' });
  assert.throws(() => actionsFrom(JSON.stringify(duplicateMaximize)), /exactly 1 WIN\+UP/);
});

test('clipboard arguments require loopback HTTPS, distinct fixture markers, and reject secret-bearing options', () => {
  const args = ['--base-url', 'https://localhost:19443/', '--tls-cert', '/tmp/localhost.pem', '--out-dir', '/tmp/evidence', '--actions-file', '/tmp/actions.json', '--connection-id', '73', '--paste-marker', 'BROWSER_TO_REMOTE_01', '--remote-marker', 'REMOTE_TO_BROWSER_01'];
  assert.equal(parseArgs(args).base.origin, 'https://localhost:19443');
  assert.throws(() => parseArgs([...args, '--password', 'secret']), /Invalid argument/);
  assert.throws(() => parseArgs(args.map((value) => value === 'https://localhost:19443/' ? 'http://localhost:19443/' : value)), /HTTPS loopback/);
  const sameMarkers = args.map((value) => value === 'REMOTE_TO_BROWSER_01' ? 'BROWSER_TO_REMOTE_01' : value);
  assert.throws(() => parseArgs(sameMarkers), /must differ/);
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
