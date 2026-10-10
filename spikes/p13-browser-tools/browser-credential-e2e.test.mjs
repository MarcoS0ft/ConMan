import test from 'node:test';
import assert from 'node:assert/strict';
import { Readable } from 'node:stream';
import { committedCredentialUpload, parseArgs, readSecrets } from './browser-credential-e2e.mjs';

const args = [
  '--base-url', 'https://localhost:9443/', '--tls-cert', '/tmp/fixture.pem',
  '--out-dir', '/tmp/evidence-new', '--actions-file', '/tmp/actions.json',
  '--marker', 'CRED_FLOW_01', '--connection-id', '1', '--expected-credential-id', '73448325246977',
  '--credential-name', 'p13-test', '--credential-username', 'Administrator',
  '--workspace', '/tmp/workspace', '--credential-verifier', '/tmp/credential-verifier',
];

test('credential qualification requires the fixture connection and reserved committed credential IDs', () => {
  const parsed = parseArgs(args);
  assert.equal(parsed.connectionId, '1');
  assert.equal(parsed.expectedCredentialId, '73448325246977');
  assert.throws(() => parseArgs(args.map((value, index) => index === 13 ? '42' : value)), /reserved fixture ID range/);
});

test('secret stdin accepts exactly gateway and target password lines', async () => {
  const secrets = await readSecrets(Readable.from([Buffer.from('gateway-only-secret\ntarget-only-secret\n')]));
  assert.deepEqual(secrets, { gateway: 'gateway-only-secret', target: 'target-only-secret' });
  await assert.rejects(readSecrets(Readable.from([Buffer.from('one-line-only\n')])), /separate lines/);
  await assert.rejects(readSecrets(Readable.from([Buffer.from('one\ntwo\nthird\n')])), /separate lines/);
});

test('credential upload gates join the exact committed fixture mutation to its ACKed binary record', () => {
  const credentialId = '73448325246977';
  const createRequest = 'aaaaaaaa-1111-4111-8111-111111111111';
  const replaceRequest = '11111111-1111-4111-8111-111111111111';
  const secondReplaceRequest = '22222222-2222-4222-8222-222222222222';
  const unrelatedRequest = '33333333-3333-4333-8333-333333333333';
  const unrelatedCredential = '73448325246978';
  const wire = {
    workspace: { credentials: [{ id: credentialId }] },
    mutations: [
      { requestId: createRequest, operation: 'create', id: credentialId, committed: true },
      { requestId: replaceRequest, operation: 'replace', id: credentialId, committed: true },
      { requestId: secondReplaceRequest, operation: 'replace', id: credentialId, committed: true },
      { requestId: unrelatedRequest, operation: 'replace', id: unrelatedCredential, committed: true },
    ],
    records: [
      { requestId: unrelatedRequest, purpose: 'create', binaryRecords: 1, acknowledged: true, committed: true },
      { requestId: unrelatedRequest, purpose: 'replace', binaryRecords: 1, acknowledged: true, committed: true },
      { requestId: createRequest, purpose: 'create', binaryRecords: 1, acknowledged: true, committed: true },
      { requestId: replaceRequest, purpose: 'replace', binaryRecords: 1, acknowledged: true, committed: true },
    ],
  };
  assert.equal(committedCredentialUpload(wire, credentialId, 'create', 1), true);
  assert.equal(committedCredentialUpload(wire, credentialId, 'replace', 1), true);
  assert.equal(committedCredentialUpload(wire, credentialId, 'replace', 2), false);
  wire.records.push({ requestId: secondReplaceRequest, purpose: 'replace', binaryRecords: 1, acknowledged: false, committed: true });
  assert.equal(committedCredentialUpload(wire, credentialId, 'replace', 2), false);
  wire.records[4].acknowledged = true;
  wire.records[4].committed = false;
  assert.equal(committedCredentialUpload(wire, credentialId, 'replace', 2), false);
  wire.records[4].committed = true;
  wire.records[4].binaryRecords = 0;
  assert.equal(committedCredentialUpload(wire, credentialId, 'replace', 2), false);
  wire.records[4].binaryRecords = 1;
  assert.equal(committedCredentialUpload({ ...wire, workspace: { credentials: [] } }, credentialId, 'replace', 2), false);
  wire.mutations[2].committed = false;
  assert.equal(committedCredentialUpload(wire, credentialId, 'replace', 2), false);
  wire.mutations[2].committed = true;
  assert.equal(committedCredentialUpload(wire, credentialId, 'replace', 2), true);
});
