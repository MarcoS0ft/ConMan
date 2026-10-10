import test from 'node:test';
import assert from 'node:assert/strict';
import { verifyCredential } from './browser-credential-verifier.mjs';

test('private verifier requests require the reserved fixture credential ID range', async () => {
  await assert.rejects(verifyCredential({ executable: '/nonexistent', workspace: '/tmp/workspace', credentialId: '1', operation: 'absent' }), /Invalid private credential verifier request/);
  await assert.rejects(verifyCredential({ executable: '/nonexistent', workspace: '/tmp/workspace', credentialId: '281474976710656', operation: 'absent' }), /Invalid private credential verifier request/);
});

test('verify and absent operation fields cannot be mixed', async () => {
  await assert.rejects(verifyCredential({ executable: '/nonexistent', workspace: '/tmp/workspace', credentialId: '1099511627776', operation: 'absent', expectedPassword: 'must-not-cross' }), /Absent verification cannot include a password/);
  await assert.rejects(verifyCredential({ executable: '/nonexistent', workspace: '/tmp/workspace', credentialId: '1099511627776', operation: 'verify' }), /Expected credential password is unavailable/);
});
