import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { validateManifest } from '../assets/auth-protocol.mjs';

const canonicalDigest = createHash('sha256').update('P13.5 manifest boundary fixture').digest('hex');
const atLimit = Array.from({ length: 513 }, () => canonicalDigest);
const buildId = 'a'.repeat(64);
const valid = (asset_hashes) => validateManifest({ build_id: buildId, schema: 2, asset_hashes }, buildId);
assert.equal(valid(atLimit).asset_hashes.length, 513, 'exactly 513 canonical SHA-256 digests must be accepted');
assert.throws(() => valid([...atLimit, canonicalDigest]));
assert.throws(() => valid([canonicalDigest.slice(0, -1)]));
assert.throws(() => valid([canonicalDigest.toUpperCase()]));
assert.throws(() => valid(null));

console.log('manifest asset digest bound contract passed');
