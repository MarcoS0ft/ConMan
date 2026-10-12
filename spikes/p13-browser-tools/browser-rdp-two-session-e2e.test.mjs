import test from 'node:test';
import assert from 'node:assert/strict';
import { coordinatesFrom, parseArgs } from './browser-rdp-two-session-e2e.mjs';

const args = () => ['--base-url', 'https://localhost:19443/', '--out-dir', '/tmp/two-rdp-evidence', '--coordinates-file', '/tmp/two-rdp-coordinates.json', '--connection-id-a', '73', '--credential-id-a', '74', '--expected-host-a', '10.200.0.103', '--connection-id-b', '75', '--credential-id-b', '76', '--expected-host-b', '10.200.0.102'];
const coordinates = () => ({
  profileA: { x: 100, y: 100 }, profileB: { x: 100, y: 140 },
  certificateA: { x: 500, y: 400 }, certificateB: { x: 500, y: 400 }, tabA: { x: 150, y: 30 }, tabB: { x: 250, y: 30 },
  canvasA: { x: 600, y: 400 }, canvasB: { x: 600, y: 400 }, pasteMenu: { x: 1200, y: 20 }, pasteText: { x: 1100, y: 150 },
  copyMenu: { x: 1200, y: 20 }, copyOffered: { x: 1100, y: 180 }, closeA: { x: 370, y: 30 }, closeB: { x: 470, y: 30 },
  viewports: { a: { width: 1280, height: 720, dpr: 1 }, b: { width: 1200, height: 720, dpr: 1.25 } },
});

test('two-session driver requires distinct preseeded RDP profile, credential, and host identities', () => {
  const config = parseArgs(args());
  assert.equal(config.profiles.length, 2);
  assert.deepEqual(config.profiles.map((p) => [p.connectionId, p.credentialId, p.expectedHost]), [['73', '74', '10.200.0.103'], ['75', '76', '10.200.0.102']]);
  for (const invalid of [
    args().map((v) => v === '75' ? '73' : v),
    args().map((v) => v === '76' ? '74' : v),
    args().map((v) => v === '10.200.0.102' ? '10.200.0.103' : v),
    args().map((v) => v === 'https://localhost:19443/' ? 'http://localhost:19443/' : v),
  ]) assert.throws(() => parseArgs(invalid));
  assert.throws(() => parseArgs([...args(), '--password', 'secret']), /Invalid or duplicate argument/);
});

test('coordinate input has a closed shape and bounded measured points and per-session viewport sizes', () => {
  const parsed = coordinatesFrom(JSON.stringify(coordinates()));
  assert.equal(parsed.viewports.a.height, 720);
  assert.throws(() => coordinatesFrom(JSON.stringify({ ...coordinates(), passwordField: { x: 1, y: 1 }, login: { x: 2, y: 2 } })), /invalid shape/);
  for (const invalid of [
    { ...coordinates(), extra: true },
    { ...coordinates(), profileA: { x: -1, y: 20 } },
    { ...coordinates(), viewports: { ...coordinates().viewports, b: { width: 1920, height: 1080, dpr: 2.1 } } },
    { ...coordinates(), viewports: { ...coordinates().viewports, a: { width: 1280, height: 800, dpr: 2.1 } } },
  ]) assert.throws(() => coordinatesFrom(JSON.stringify(invalid)));
  assert.throws(() => coordinatesFrom('{bad json'), /valid JSON/);
});
