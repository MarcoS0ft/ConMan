import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import vm from 'node:vm';

const source = await readFile(new URL('../assets/bootstrap.js', import.meta.url), 'utf8');
const start = source.indexOf('function hasValidAssetHashes(');
assert.notEqual(start, -1, 'bootstrap must define the tested manifest digest bound');
const end = source.indexOf('\n}', start);
assert.notEqual(end, -1, 'manifest digest predicate must be closed');
const predicateSource = source.slice(start, end + 2);
const isValid = vm.runInNewContext(
  `(() => { const MAX_ASSET_HASHES = 513; const BUILD_ID_PATTERN = /^[0-9a-f]{64}$/; return (${predicateSource}); })()`,
);

const canonicalDigest = createHash('sha256').update('P13.5 manifest boundary fixture').digest('hex');
const atLimit = Array.from({ length: 513 }, () => canonicalDigest);
assert.equal(isValid(atLimit), true, 'exactly 513 canonical SHA-256 digests must be accepted');
assert.equal(isValid([...atLimit, canonicalDigest]), false, '514 digests must be rejected');
assert.equal(isValid([canonicalDigest.slice(0, -1)]), false, 'noncanonical digest lengths must be rejected');
assert.equal(isValid([canonicalDigest.toUpperCase()]), false, 'uppercase digests must be rejected');
assert.equal(isValid(null), false, 'non-array digest fields must be rejected');

console.log('manifest asset digest bound contract passed');
