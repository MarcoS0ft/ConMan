#!/usr/bin/env node
import { lstatSync, opendirSync, readFileSync, realpathSync } from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { parse } from 'acorn';

export class GraphError extends Error {}

const PACKAGE_ROUTE_PREFIX = '/assets/pkg/';
const WASM_FILE = 'conman_web_bg.wasm';
const MAX_ROUTE_BYTES = 1024;
const MAX_FILE_BYTES = 64 * 1024 * 1024;
const MAX_GENERATED_BYTES = 128 * 1024 * 1024;
const MAX_RUNTIME_FILES = 512;
const MAX_INVENTORY_FILES = 1024;
const MAX_INVENTORY_ENTRIES = 2048;
const MAX_SCANNER_OUTPUT_BYTES = 512 * 1024 + 16 * 1024;
const isStringLiteral = (node) => node?.type === 'Literal' && typeof node.value === 'string';

function routeFor(relativePath) {
  const route = `${PACKAGE_ROUTE_PREFIX}${relativePath}`;
  if (Buffer.byteLength(route, 'ascii') > MAX_ROUTE_BYTES || !/^[A-Za-z0-9/._~-]+$/.test(route) ||
      route.includes('//') || route.split('/').some((part) => part === '.' || part === '..')) {
    throw new GraphError(`module route violates the public asset path policy: ${route}`);
  }
  return route;
}

function inventoryGenerated(root) {
  const files = new Map();
  const directories = [''];
  let entriesSeen = 0;
  let totalBytes = 0;
  let runtimeFiles = 0;
  while (directories.length) {
    const relativeDirectory = directories.pop();
    const directory = relativeDirectory ? path.join(root, relativeDirectory) : root;
    const dir = opendirSync(directory);
    try {
      for (;;) {
        const entry = dir.readSync();
        if (entry === null) break;
        entriesSeen += 1;
        if (entriesSeen > MAX_INVENTORY_ENTRIES) throw new GraphError('generated output inventory exceeds 2048 entries');
        const relative = relativeDirectory ? `${relativeDirectory}/${entry.name}` : entry.name;
        routeFor(relative);
        const fullPath = path.join(root, relative);
        const stat = lstatSync(fullPath);
        if (stat.isSymbolicLink()) throw new GraphError(`generated output contains a symlink: ${relative}`);
        if (stat.isDirectory()) {
          directories.push(relative);
          continue;
        }
        if (!stat.isFile()) throw new GraphError(`generated output contains a special file: ${relative}`);
        if (stat.size > MAX_FILE_BYTES) throw new GraphError(`generated output file exceeds 64 MiB: ${relative}`);
        totalBytes += stat.size;
        if (totalBytes > MAX_GENERATED_BYTES) throw new GraphError('generated output exceeds the 128 MiB aggregate bound');
        if (files.size >= MAX_INVENTORY_FILES) throw new GraphError('generated output inventory exceeds 1024 files');
        files.set(relative, stat.size);
        if (!relative.endsWith('.d.ts') && !relative.endsWith('.map')) {
          runtimeFiles += 1;
          if (runtimeFiles > MAX_RUNTIME_FILES) throw new GraphError('generated runtime file count exceeds 512');
        }
      }
    } finally {
      dir.closeSync();
    }
  }
  return files;
}

function assertNoSymlinkPath(root, relativePath) {
  const rootStat = lstatSync(root);
  if (rootStat.isSymbolicLink() || !rootStat.isDirectory()) throw new GraphError('module root must be a real directory');
  let cursor = root;
  const parts = relativePath.split('/');
  for (const [index, part] of parts.entries()) {
    if (!part || part === '.' || part === '..' || part.includes('\\') || part.includes('\0')) {
      throw new GraphError(`non-canonical module path: ${relativePath}`);
    }
    cursor = path.join(cursor, part);
    const stat = lstatSync(cursor);
    if (stat.isSymbolicLink()) throw new GraphError(`module path contains a symlink: ${relativePath}`);
    const last = index === parts.length - 1;
    if (last ? !stat.isFile() : !stat.isDirectory()) throw new GraphError(`module path is not a regular file: ${relativePath}`);
  }
  const resolved = realpathSync(cursor);
  if (!resolved.startsWith(`${root}${path.sep}`)) throw new GraphError(`module escapes package root: ${relativePath}`);
  return cursor;
}

function moduleRoute(relativePath) {
  return routeFor(relativePath);
}

function resolveSpecifier(importer, specifier) {
  if (typeof specifier !== 'string' || (!specifier.startsWith('./') && !specifier.startsWith('../'))) {
    throw new GraphError(`module specifier must begin with ./ or ../: ${String(specifier)}`);
  }
  if (/[?#%\\\0]/.test(specifier) || specifier.startsWith('//')) {
    throw new GraphError(`module specifier contains a URL modifier or forbidden character: ${specifier}`);
  }
  const relative = path.posix.normalize(path.posix.join(path.posix.dirname(importer), specifier));
  if (!relative || relative === '.' || relative === '..' || relative.startsWith('../') || relative.startsWith('/')) {
    throw new GraphError(`module specifier escapes the package root: ${specifier}`);
  }
  if (!relative.endsWith('.js')) throw new GraphError(`module import must resolve to a JavaScript file: ${specifier}`);
  moduleRoute(relative);
  return relative;
}

function importMetaUrl(node) {
  return node?.type === 'MemberExpression' && node.computed === false && node.property?.type === 'Identifier' && node.property.name === 'url' &&
    node.object?.type === 'MetaProperty' && node.object.meta?.name === 'import' && node.object.property?.name === 'meta';
}

function rejectAttributes(node) {
  for (const field of ['attributes', 'assertions']) {
    const value = node[field];
    if (value !== undefined && value !== null && (!Array.isArray(value) || value.length > 0)) {
      throw new GraphError('import attributes and assertions are not supported');
    }
  }
}

function collect(ast, importer) {
  const edges = [];
  let wasmLocators = 0;
  const seen = new WeakSet();
  const walk = (node) => {
    if (!node || typeof node !== 'object') return;
    if (seen.has(node)) return;
    seen.add(node);
    if (node.type === 'ImportDeclaration' || node.type === 'ExportNamedDeclaration' || node.type === 'ExportAllDeclaration') {
      if (node.source !== null) {
        if (!isStringLiteral(node.source)) throw new GraphError('static module source must be a string literal');
        rejectAttributes(node);
        edges.push(node.source.value);
      }
    } else if (node.type === 'ImportExpression') {
      if (!isStringLiteral(node.source)) throw new GraphError('dynamic import argument must be one string literal');
      if (node.options !== undefined && node.options !== null) throw new GraphError('dynamic import options and attributes are not supported');
      edges.push(node.source.value);
    } else if (node.type === 'NewExpression' && node.callee?.type === 'Identifier' && node.callee.name === 'URL' && importMetaUrl(node.arguments?.[1])) {
      if (node.arguments.length !== 2 || !isStringLiteral(node.arguments[0]) || node.arguments[0].value !== WASM_FILE) {
        throw new GraphError('generated WASM locator must be exactly new URL("conman_web_bg.wasm", import.meta.url)');
      }
      wasmLocators += 1;
      if (importer !== 'conman_web.js') throw new GraphError('the generated WASM locator must be in the entry module');
    }
    for (const [key, value] of Object.entries(node)) {
      if (key === 'parent' || key === 'loc' || key === 'start' || key === 'end') continue;
      if (Array.isArray(value)) {
        for (const child of value) if (child && typeof child === 'object' && typeof child.type === 'string') walk(child);
      } else if (value && typeof value === 'object' && typeof value.type === 'string') walk(value);
    }
  };
  walk(ast);
  return { edges, wasmLocators };
}

export function scanModuleGraph({ rootDir, entry = 'conman_web.js' }) {
  if (entry !== 'conman_web.js') throw new GraphError('entry module must be conman_web.js');
  const rootInput = path.resolve(rootDir);
  if (lstatSync(rootInput).isSymbolicLink()) throw new GraphError('module root must not be a symbolic link');
  const root = realpathSync(rootInput);
  const inventory = inventoryGenerated(root);
  const files = new Set();
  const routes = new Map();
  const pending = [entry];
  let wasmLocators = 0;
  while (pending.length) {
    const relative = pending.pop();
    if (files.has(relative)) continue;
    if (!inventory.has(relative)) throw new GraphError(`generated module is missing (ENOENT from bounded inventory): ${relative}`);
    if (files.size >= MAX_RUNTIME_FILES) throw new GraphError('generated module graph exceeds 512 modules');
    const file = assertNoSymlinkPath(root, relative);
    let source;
    try {
      source = readFileSync(file, 'utf8');
    } catch (error) {
      throw new GraphError(`cannot read generated module ${relative}: ${error.message}`);
    }
    let ast;
    try {
      ast = parse(source, { ecmaVersion: 2025, sourceType: 'module' });
    } catch (error) {
      throw new GraphError(`generated module parse failed for ${relative}: ${error.message}`);
    }
    files.add(relative);
    routes.set(moduleRoute(relative), relative);
    const result = collect(ast, relative);
    wasmLocators += result.wasmLocators;
    for (const specifier of result.edges) {
      const target = resolveSpecifier(relative, specifier);
      const route = moduleRoute(target);
      const previous = routes.get(route);
      if (previous !== undefined && previous !== target) throw new GraphError(`duplicate route-to-file ambiguity: ${route}`);
      routes.set(route, target);
      if (!files.has(target)) pending.push(target);
    }
  }
  if (wasmLocators !== 1) throw new GraphError('generated module graph must contain exactly one expected WASM locator');
  return { modules: [...files].sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b))), wasm: WASM_FILE };
}

function main(argv) {
  const args = argv.slice();
  if (args.length !== 2 || args[0] !== '--root') {
    throw new GraphError('usage: scan-module-graph.mjs --root <generated-package-directory>');
  }
  const result = scanModuleGraph({ rootDir: args[1] });
  const output = `${JSON.stringify(result)}\n`;
  if (Buffer.byteLength(output, 'utf8') > MAX_SCANNER_OUTPUT_BYTES) {
    throw new GraphError(`module scanner output exceeds ${MAX_SCANNER_OUTPUT_BYTES} bytes`);
  }
  process.stdout.write(output);
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  try {
    main(process.argv.slice(2));
  } catch (error) {
    console.error(`module graph: ${error instanceof Error ? error.message : String(error)}`);
    process.exitCode = 2;
  }
}
