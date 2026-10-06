import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { scanModuleGraph } from '../scan-module-graph.mjs';

const wasm = `new URL("conman_web_bg.wasm", import.meta.url);\n`;
function fixture(t, files) {
  const root = mkdtempSync(path.join(os.tmpdir(), 'conman-acorn-test-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  for (const [relative, contents] of Object.entries(files)) {
    const target = path.join(root, relative);
    mkdirSync(path.dirname(target), { recursive: true });
    writeFileSync(target, contents);
  }
  return root;
}
function scanFails(t, source, message) {
  const root = fixture(t, { 'conman_web.js': `${source}\n${wasm}` });
  assert.throws(() => scanModuleGraph({ rootDir: root }), message);
}

test('walks static, re-export, dynamic literal edges once and permits cycles/import.meta', (t) => {
  const root = fixture(t, {
    'conman_web.js': `import './a.js'; export * from './b.js'; import('./lazy.js'); ${wasm}`,
    'a.js': `import './b.js'; const u = import.meta.url;`,
    'b.js': `export { value } from './a.js';`,
    'lazy.js': `export const loaded = true;`,
  });
  assert.deepEqual(scanModuleGraph({ rootDir: root }).modules, ['a.js', 'b.js', 'conman_web.js', 'lazy.js']);
});

test('rejects computed and composed dynamic imports', (t) => {
  scanFails(t, `import(name);`, /dynamic import argument must be one string literal/);
  scanFails(t, `import('./a.js' + suffix);`, /dynamic import argument must be one string literal/);
});

test('rejects import specifiers that are not same-origin relative module paths', (t) => {
  for (const source of [
    `import 'package-name';`,
    `import '/root.js';`,
    `import '//example.test/module.js';`,
    `import 'https://example.test/module.js';`,
    `import './mod.js?cache=1';`,
    `import './mod.js#part';`,
    `import './mod%2ejs';`,
    `import '.\\\\mod.js';`,
    `import '../outside.js';`,
    `import './mod.json';`,
  ]) scanFails(t, source, /module specifier|module import/);
});

test('rejects missing graph edges, import attributes, and malformed module syntax', (t) => {
  scanFails(t, `import './missing.js';`, /ENOENT|cannot read/);
  scanFails(t, `import x from './data.js' with { type: 'json' };`, /attributes|parse failed/);
  scanFails(t, `export { x from './broken.js';`, /parse failed/);
});

test('requires exactly one generated wasm locator in the entry', (t) => {
  const missing = fixture(t, { 'conman_web.js': `export const ready = true;` });
  assert.throws(() => scanModuleGraph({ rootDir: missing }), /exactly one expected WASM locator/);
  scanFails(t, `new URL('other.wasm', import.meta.url);`, /generated WASM locator/);
  scanFails(t, `${wasm}${wasm}`, /exactly one expected WASM locator/);
});

test('rejects symbolic links in the generated module graph', (t) => {
  const root = fixture(t, { 'conman_web.js': `import './link.js'; ${wasm}` });
  const outside = path.join(root, 'outside.js');
  writeFileSync(outside, 'export {};');
  symlinkSync(outside, path.join(root, 'link.js'));
  assert.throws(() => scanModuleGraph({ rootDir: root }), /symlink/);
});

test('module graph rejects a symbolic package root', (t) => {
  const root = fixture(t, { 'conman_web.js': wasm });
  const link = `${root}-link`;
  symlinkSync(root, link);
  t.after(() => rmSync(link, { force: true }));
  assert.throws(() => scanModuleGraph({ rootDir: link }), /symbolic link/);
});
