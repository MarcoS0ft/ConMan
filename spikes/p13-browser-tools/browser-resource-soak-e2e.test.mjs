import test from 'node:test';
import assert from 'node:assert/strict';
import { PassThrough } from 'node:stream';
import { assertNoBrowserDiagnostics, assertSoakHealth, canonicalRdpSessionIdentity, canonicalSshSessionIdentity, commandFor, createLineReader, createTransportDiagnostics, csrfFromLoginResponse, fixtureFrom, parseArgs, waitForGo, waitUntilHealthy } from './browser-resource-soak-e2e.mjs';
import { asciiKeyboardStroke, dispatchTrustedAscii } from './browser-ssh-e2e.mjs';

function fixture() {
  return {
    profiles: ['a', 'b', 'c', 'd', 'e', 'f'].map((label, index) => ({
      label, connectionId: String(index + 1),
      expectedHost: `ssh-${label}.example.test`, profileName: `profile-${label}`,
      open: { x: 20 + index, y: 30 }, challengeAccept: { x: 40, y: 50 },
      tab: { x: 60 + index, y: 70 }, canvas: { x: 80, y: 90 },
      close: { x: 100 + index, y: 110 }, markerPrefix: `SOAK${label.toUpperCase()}_`,
    })),
  };
}

test('SSH fixture fixes six distinct exact-session targets and rejects identity reuse', () => {
  const valid = fixtureFrom(JSON.stringify(fixture()));
  assert.equal(valid.profiles.length, 6);
  assert.equal(valid.profiles[5].label, 'f');
  const duplicate = fixture(); duplicate.profiles[5].connectionId = duplicate.profiles[0].connectionId;
  assert.throws(() => fixtureFrom(JSON.stringify(duplicate)), /must be unique/);
  const sameHost = fixture(); sameHost.profiles.forEach((profile) => { profile.expectedHost = 'ssh-shared.example.test'; });
  assert.equal(fixtureFrom(JSON.stringify(sameHost)).profiles.length, 6);
  const missing = fixture(); missing.profiles.pop();
  assert.throws(() => fixtureFrom(JSON.stringify(missing)), /exactly six/);
  assert.throws(() => fixtureFrom(JSON.stringify({ ...fixture(), logout: { x: 1, y: 2 } })), /exactly six profiles/);
});

test('logout CSRF extraction accepts only the bounded current-manifest login response shape', () => {
  const manifest = { build_id: 'a'.repeat(64), schema: 2 };
  const token = 'b'.repeat(64);
  assert.equal(csrfFromLoginResponse(JSON.stringify({ csrf_token: token, build_id: manifest.build_id, schema: manifest.schema }), manifest), token);
  for (const value of [
    { csrf_token: token, build_id: manifest.build_id, schema: manifest.schema, extra: true },
    { csrf_token: token.toUpperCase(), build_id: manifest.build_id, schema: manifest.schema },
    { csrf_token: token, build_id: 'c'.repeat(64), schema: manifest.schema },
    { csrf_token: token, build_id: manifest.build_id, schema: manifest.schema + 1 },
  ]) assert.throws(() => csrfFromLoginResponse(JSON.stringify(value), manifest), /current manifest/);
  assert.throws(() => csrfFromLoginResponse('x'.repeat(1025), manifest), /fixed bound/);
});

test('cross-protocol uniqueness compares validated RDP slash and SSH colon session tuples', () => {
  const uuidA = '550e8400-e29b-41d4-a716-446655440000';
  const uuidB = '550e8400-e29b-41d4-a716-446655440001';
  const known = new Set([canonicalRdpSessionIdentity(`${uuidA}/7`), canonicalRdpSessionIdentity(`${uuidB}/2`)]);
  const duplicate = canonicalSshSessionIdentity(`${uuidA.toUpperCase()}:7`);
  assert.equal(known.has(duplicate), true);
  assert.equal(known.has(canonicalSshSessionIdentity(`${uuidA}:8`)), false);
  assert.equal(known.has(canonicalSshSessionIdentity(`${uuidB}:3`)), false);
  assert.throws(() => canonicalRdpSessionIdentity(`${uuidA}:7`), /RDP observer session identity/);
  assert.throws(() => canonicalSshSessionIdentity(`${uuidA}/7`), /SSH observer session identity/);
  assert.equal(canonicalRdpSessionIdentity('00000000-0000-0000-0000-000000000000/18446744073709551615'),
    '00000000-0000-0000-0000-000000000000/18446744073709551615');
  assert.equal(canonicalSshSessionIdentity('00000000-0000-0000-0000-000000000000:0'),
    '00000000-0000-0000-0000-000000000000/0');
  assert.throws(() => canonicalRdpSessionIdentity(`${uuidA}/01`), /RDP observer session identity/);
  assert.throws(() => canonicalSshSessionIdentity(`${uuidA}:01`), /SSH observer session identity/);
  assert.throws(() => canonicalRdpSessionIdentity('00000000-0000-0000-0000-000000000000/18446744073709551616'), /RDP observer session identity/);
  assert.throws(() => canonicalSshSessionIdentity('00000000-0000-0000-0000-000000000000:18446744073709551616'), /SSH observer session identity/);
});

test('cycle commands keep the expected output marker out of the echoed command', () => {
  for (const cycle of [0, 1, 30]) {
    const profile = fixture().profiles[cycle ? 0 : 5];
    const { output, command } = commandFor(profile, cycle);
    assert.equal(command.includes(output), false);
    assert.ok(command.startsWith("printf '%s%s\\n' '"));
    assert.ok(command.endsWith(`' '${cycle === 0 ? 'INIT' : `C${String(cycle).padStart(2, '0')}`}'`));
  }
  assert.throws(() => commandFor({ markerPrefix: "X'; echo leak; #" }, 1), /trusted ASCII contract/);
});

test('CLI rejects non-loopback transports and requires all eight saved profiles', () => {
  assert.throws(() => parseArgs(['--base-url', 'http://localhost/', '--out-dir', '/tmp/x',
    '--coordinates-file', '/tmp/r.json', '--ssh-profiles-file', '/tmp/s.json',
    '--connection-id-a', '1', '--credential-id-a', '2', '--expected-host-a', 'a',
    '--connection-id-b', '3', '--credential-id-b', '4', '--expected-host-b', 'b']), /loopback HTTPS/);
  assert.deepEqual(parseArgs(['--help']), { help: true });
});

test('trusted SSH ASCII helper emits real key down/up events for the marker alphabet', async () => {
  assert.equal(asciiKeyboardStroke('_').modifiers, 8);
  assert.throws(() => asciiKeyboardStroke('\n'), /outside trusted ASCII/);
  const sent = [];
  await dispatchTrustedAscii({ send: async (method, event) => sent.push({ method, event }) }, 'A1_');
  assert.equal(sent.length, 6);
  assert.deepEqual(sent.map(({ event }) => event.type), ['keyDown', 'keyUp', 'keyDown', 'keyUp', 'keyDown', 'keyUp']);
  assert.deepEqual(sent.map(({ event }) => event.code), ['KeyA', 'KeyA', 'Digit1', 'Digit1', 'Minus', 'Minus']);
});

test('bounded stdin reader accepts exactly one newline-terminated GO command', async () => {
  const stream = new PassThrough();
  const reader = createLineReader(stream);
  const done = waitForGo(reader);
  stream.write('{"command":"GO"}\n');
  stream.end();
  await done;
  reader.close();

  const trailingStream = new PassThrough();
  const trailingReader = createLineReader(trailingStream);
  const trailing = waitForGo(trailingReader);
  trailingStream.write('{"command":"GO"}\nextra');
  await assert.rejects(trailing, /trailing bytes/);
  trailingReader.close();
});

test('bounded stdin reader rejects overflow and unterminated EOF', async () => {
  const overflowStream = new PassThrough();
  const overflowReader = createLineReader(overflowStream);
  const overflow = overflowReader.readLine(1024);
  overflowStream.write(Buffer.alloc(1153, 65));
  await assert.rejects(overflow, /fixed limit/);
  overflowReader.close();

  const eofStream = new PassThrough();
  const eofReader = createLineReader(eofStream);
  const eof = eofReader.readLine(128);
  eofStream.write('{"command":"GO"}');
  eofStream.end();
  await assert.rejects(eof, /stdin closed/);
  eofReader.close();
});

test('health polling catches an exception during the final idle interval', async () => {
  let now = 0, healthy = true;
  await assert.rejects(waitUntilHealthy(1000, () => {
    if (!healthy) throw new Error('browser runtime or console error occurred during the soak');
  }, {
    now: () => now,
    pause: async (ms) => { now += ms; if (now >= 500) healthy = false; },
    intervalMs: 250,
  }), /runtime or console error/);
});

test('post-logout diagnostics still fail teardown after all sessions are closed', () => {
  assert.throws(() => assertNoBrowserDiagnostics({ runtimeExceptions: 1, logErrors: 0 }), /browser runtime or console error/);
  assert.throws(() => assertNoBrowserDiagnostics({ runtimeExceptions: 0, logErrors: 1 }), /browser runtime or console error/);
  assert.doesNotThrow(() => assertNoBrowserDiagnostics({ runtimeExceptions: 0, logErrors: 0 }));
});

function resumeDiagnostics() {
  const diagnostics = createTransportDiagnostics('wss://gateway.test');
  const runtime = { logErrors: 1, expectedResume401LogErrors: 0, unexpectedResume401Responses: 0, unexpectedResumeRequests: 0 };
  const url = 'https://gateway.test/api/v1/session/resume';
  const frameId = 'main-frame';
  const mainFrame = (loaderId) => diagnostics.observeMainFrame({ frame: { id: frameId, loaderId } });
  const request = (requestId, loaderId, requestUrl = url) => diagnostics.observeRequest({
    requestId, frameId, loaderId, request: { url: requestUrl, method: 'POST' },
  });
  const login = (loaderId) => request(`login-${loaderId}`, loaderId, 'https://gateway.test/api/v1/login');
  const error = (requestId) => diagnostics.observeLogError({
    source: 'network', url, networkRequestId: requestId,
  }, runtime);
  const response = (requestId, status = 401) => diagnostics.observeResponse({
    requestId, response: { url, status },
  }, runtime);
  return { diagnostics, runtime, mainFrame, request, login, error, response };
}

test('resume startup 401 is suppressed only for its exact main-loader request', () => {
  const value = resumeDiagnostics();
  value.mainFrame('startup-loader');
  value.request('startup-resume', 'startup-loader');
  value.response('startup-resume');
  value.error('startup-resume');
  assert.equal(value.runtime.logErrors, 0);
  assert.equal(value.runtime.expectedResume401LogErrors, 1);
});

test('one post-logout recovery 401 is correlated to the old main loader', () => {
  const value = resumeDiagnostics();
  value.mainFrame('old-loader');
  value.login('old-loader');
  assert.equal(value.diagnostics.armExpectedLogoutResume(), true);
  value.request('logout-recovery', 'old-loader');
  value.error('logout-recovery');
  value.response('logout-recovery');
  assert.equal(value.runtime.logErrors, 0);
  assert.equal(value.runtime.expectedResume401LogErrors, 1);
});

test('one explicit reload 401 is correlated to its new main loader', () => {
  const value = resumeDiagnostics();
  value.mainFrame('old-loader');
  value.login('old-loader');
  assert.equal(value.diagnostics.armExpectedLogoutResume(), true);
  value.request('logout-recovery', 'old-loader');
  assert.equal(value.diagnostics.armExpectedExplicitReload(), true);
  value.mainFrame('reload-loader');
  value.request('reload-resume', 'reload-loader');
  value.response('reload-resume');
  value.error('reload-resume');
  assert.equal(value.runtime.logErrors, 0);
  assert.equal(value.runtime.expectedResume401LogErrors, 1);
});

test('startup, logout recovery, and explicit reload allowances do not admit a fourth 401', () => {
  const value = resumeDiagnostics();
  value.mainFrame('startup-loader');
  value.request('startup-resume', 'startup-loader');
  value.response('startup-resume');
  value.error('startup-resume');
  value.login('old-loader');
  value.mainFrame('old-loader');
  assert.equal(value.diagnostics.armExpectedLogoutResume(), true);
  value.request('logout-recovery', 'old-loader');
  value.response('logout-recovery');
  value.error('logout-recovery');
  assert.equal(value.diagnostics.armExpectedExplicitReload(), true);
  value.mainFrame('reload-loader');
  value.request('reload-resume', 'reload-loader');
  value.response('reload-resume');
  value.error('reload-resume');
  value.request('fourth-resume', 'reload-loader');
  value.response('fourth-resume');
  assert.equal(value.runtime.unexpectedResume401Responses, 1);
  assert.throws(() => assertNoBrowserDiagnostics(value.runtime), /browser runtime or console error/);
});

test('resume errors remain fatal without exact request correlation or an exact 401', () => {
  const unmatched = resumeDiagnostics();
  unmatched.mainFrame('startup-loader');
  unmatched.request('startup-resume', 'startup-loader');
  unmatched.error('different-request');
  unmatched.response('startup-resume');
  assert.equal(unmatched.runtime.logErrors, 1);
  assert.equal(unmatched.runtime.expectedResume401LogErrors, 0);

  const non401 = resumeDiagnostics();
  non401.mainFrame('startup-loader');
  non401.request('startup-resume', 'startup-loader');
  non401.error('startup-resume');
  non401.response('startup-resume', 403);
  assert.equal(non401.runtime.logErrors, 1);
  assert.equal(non401.runtime.expectedResume401LogErrors, 0);

  const otherEndpoint = resumeDiagnostics();
  otherEndpoint.mainFrame('startup-loader');
  otherEndpoint.request('startup-resume', 'startup-loader');
  otherEndpoint.error('startup-resume');
  otherEndpoint.response('startup-resume');
  otherEndpoint.runtime.logErrors++;
  otherEndpoint.diagnostics.observeLogError({
    source: 'network', url: 'https://gateway.test/api/v1/session/other', networkRequestId: 'startup-resume',
  }, otherEndpoint.runtime);
  assert.equal(otherEndpoint.runtime.logErrors, 1);
  assert.equal(otherEndpoint.runtime.expectedResume401LogErrors, 1);
});

test('soak health gate rejects failed, disconnected, or exited state for every exact session', () => {
  const profiles = fixture().profiles;
  const noop = { assertHealthy() {} };
  for (const status of ['failed', 'disconnected', 'exited']) {
    for (const rdpSlot of ['a', 'b']) {
      const observer = {
        assertHealthy() {},
        sessionLiveness: (key) => ({ status: key === `rdp-${rdpSlot}` ? status : 'connected',
          failed: key === `rdp-${rdpSlot}` && status === 'failed', closed: false }),
      };
      const wires = profiles.map((_, index) => ({ assertHealthy() {}, targetSessionKey: `ssh-${index}`,
        sessionLiveness: () => ({ status: 'connected', closed: false }) }));
      assert.throws(() => assertSoakHealth({ observer, clipboard: noop, keys: { keyA: 'rdp-a', keyB: 'rdp-b' },
        fixture: { profiles }, wires, runtimeDiagnostics: { runtimeExceptions: 0, logErrors: 0 } }), new RegExp(`RDP ${rdpSlot} left`));
    }
    for (let sshIndex = 0; sshIndex < profiles.length; sshIndex++) {
      const observer = { assertHealthy() {}, sessionLiveness: () => ({ status: 'connected', failed: false, closed: false }) };
      const wires = profiles.map((_, index) => ({ assertHealthy() {}, targetSessionKey: `ssh-${index}`,
        sessionLiveness: () => ({ status: index === sshIndex ? status : 'connected', closed: false }) }));
      assert.throws(() => assertSoakHealth({ observer, clipboard: noop, keys: { keyA: 'rdp-a', keyB: 'rdp-b' },
        fixture: { profiles }, wires, runtimeDiagnostics: { runtimeExceptions: 0, logErrors: 0 } }), new RegExp(`SSH ${profiles[sshIndex].label} left`));
    }
  }
});
