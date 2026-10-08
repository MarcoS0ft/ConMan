#!/usr/bin/env node
// Real Chromium/CDP driver for the authenticated WIRE2 metadata acceptance path.
// No gateway, bootstrap, workspace, or transfer data is synthesized here.
import { createServer } from 'node:http';
import { spawn, execFileSync } from 'node:child_process';
import { mkdtemp, mkdir, readFile, realpath, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHash } from 'node:crypto';
import { setTimeout as delay } from 'node:timers/promises';

const MAX_CDP_MESSAGE = 32 * 1024 * 1024;
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');

function usage() {
  return `Usage: node browser-w2-e2e.mjs --base-url https://localhost:PORT/ --sqlite-db PATH --out-dir PATH --mutate-group NAME --actions-file PATH [--browser PATH] [--tls-cert PATH]

Reads the gateway password from a hidden terminal prompt (or one line from stdin).
The browser and gateway must be disposable loopback test instances. The action
file contains trusted CDP pointer/key/text steps for the visible group editor,
save, and refresh controls. No protocol fixture or fake bootstrap is used.`;
}

function argumentsFrom(argv) {
  const values = new Map();
  const allowed = new Set(['--base-url', '--sqlite-db', '--out-dir', '--mutate-group', '--actions-file', '--browser', '--tls-cert']);
  for (let i = 0; i < argv.length; i++) {
    const key = argv[i];
    if (key === '--help') return { help: true };
    if (!allowed.has(key)) throw new Error(`Unknown argument ${key}`);
    if (!key.startsWith('--') || i + 1 >= argv.length || argv[i + 1].startsWith('--')) {
      throw new Error(`Invalid argument near ${key}`);
    }
    if (values.has(key)) throw new Error(`Duplicate argument ${key}`);
    values.set(key, argv[++i]);
  }
  for (const key of ['--base-url', '--sqlite-db', '--out-dir', '--mutate-group', '--actions-file']) {
    if (!values.has(key)) throw new Error(`Missing required argument ${key}`);
  }
  const base = new URL(values.get('--base-url'));
  if (!['http:', 'https:'].includes(base.protocol) || base.username || base.password || base.search || base.hash) {
    throw new Error('base-url must be an HTTP(S) loopback origin URL without credentials, query, or fragment');
  }
  if (!['127.0.0.1', 'localhost', '[::1]'].includes(base.hostname)) {
    throw new Error('base-url must use a loopback hostname');
  }
  if (base.protocol === 'https:' && !values.has('--tls-cert')) {
    throw new Error('HTTPS loopback requires --tls-cert so Chromium can pin only the owned test certificate');
  }
  if (base.protocol === 'http:' && values.has('--tls-cert')) throw new Error('--tls-cert is only valid with HTTPS');
  base.pathname = '/';
  return {
    base,
    database: path.resolve(values.get('--sqlite-db')),
    outDir: path.resolve(values.get('--out-dir')),
    marker: values.get('--mutate-group'),
    actionsFile: path.resolve(values.get('--actions-file')),
    browser: values.get('--browser') ?? process.env.P13_CHROMIUM ?? 'chromium-browser',
    tlsCert: values.has('--tls-cert') ? path.resolve(values.get('--tls-cert')) : undefined,
  };
}

function certificateSpkiPin(certificate, hostname) {
  const hostFlag = /^[0-9.]+$/.test(hostname) || hostname.includes(':') ? '-checkip' : '-checkhost';
  execFileSync('openssl', ['x509', '-in', certificate, hostFlag, hostname, '-noout'], { stdio: 'ignore' });
  const publicKey = execFileSync('openssl', ['x509', '-in', certificate, '-pubkey', '-noout'], { maxBuffer: 64 * 1024 });
  const spkiDer = execFileSync('openssl', ['pkey', '-pubin', '-outform', 'DER'], { input: publicKey, maxBuffer: 64 * 1024 });
  return createHash('sha256').update(spkiDer).digest('base64');
}

async function readPassword() {
  if (!process.stdin.isTTY) {
    const chunks = [];
    for await (const chunk of process.stdin) chunks.push(Buffer.from(chunk));
    const bytes = Buffer.concat(chunks);
    const lineEnd = bytes.indexOf(10);
    const secret = bytes.subarray(0, lineEnd < 0 ? bytes.length : lineEnd).toString('utf8').replace(/\r$/, '');
    bytes.fill(0);
    if (!secret) throw new Error('Password stdin was empty');
    return secret;
  }
  process.stdout.write('Gateway password: ');
  try { execFileSync('stty', ['-echo'], { stdio: ['inherit', 'ignore', 'ignore'] }); } catch {}
  try {
    const chunks = [];
    for await (const chunk of process.stdin) {
      const bytes = Buffer.from(chunk);
      const at = bytes.indexOf(10);
      chunks.push(bytes.subarray(0, at < 0 ? bytes.length : at));
      if (at >= 0) break;
    }
    return Buffer.concat(chunks).toString('utf8').replace(/\r$/, '');
  } finally {
    try { execFileSync('stty', ['echo'], { stdio: ['inherit', 'ignore', 'ignore'] }); } catch {}
    process.stdout.write('\n');
  }
}

class Cdp {
  constructor(socket) {
    this.socket = socket;
    this.nextId = 1;
    this.pending = new Map();
    this.handlers = new Map();
    this.closed = false;
    socket.addEventListener('message', (event) => {
      const data = typeof event.data === 'string' ? event.data : '';
      if (data.length > MAX_CDP_MESSAGE) return this.close(new Error('CDP message exceeded limit'));
      let message;
      try { message = JSON.parse(data); } catch { return; }
      if (message.id) {
        const pending = this.pending.get(message.id);
        if (!pending) return;
        this.pending.delete(message.id);
        if (message.error) pending.reject(new Error(`CDP ${pending.method} failed (${message.error.code})`));
        else pending.resolve(message.result);
      } else if (message.method) {
        for (const handler of this.handlers.get(message.method) ?? []) handler(message.params);
      }
    });
    socket.addEventListener('close', () => this.close(new Error('CDP socket closed')));
  }
  on(name, handler) {
    const handlers = this.handlers.get(name) ?? new Set();
    handlers.add(handler); this.handlers.set(name, handlers);
    return () => handlers.delete(handler);
  }
  send(method, params = {}) {
    if (this.closed) return Promise.reject(new Error('CDP closed'));
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject, method });
      this.socket.send(JSON.stringify({ id, method, params }));
    });
  }
  close(error = new Error('CDP closed')) {
    if (this.closed) return;
    this.closed = true;
    for (const pending of this.pending.values()) pending.reject(error);
    this.pending.clear();
  }
}

async function waitFor(predicate, timeoutMs, message) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    const value = await predicate();
    if (value) return value;
    await delay(100);
  }
  throw new Error(message);
}

async function evaluate(cdp, expression, awaitPromise = true) {
  const result = await cdp.send('Runtime.evaluate', {
    expression, awaitPromise, returnByValue: true, userGesture: true,
  });
  if (result.exceptionDetails) throw new Error('Browser page evaluation failed');
  return result.result?.value;
}

async function clickAt(cdp, x, y) {
  await cdp.send('Input.dispatchMouseEvent', { type: 'mouseMoved', x, y });
  await cdp.send('Input.dispatchMouseEvent', { type: 'mousePressed', x, y, button: 'left', clickCount: 1 });
  await cdp.send('Input.dispatchMouseEvent', { type: 'mouseReleased', x, y, button: 'left', clickCount: 1 });
}

async function rectangle(cdp, selector) {
  const rect = await evaluate(cdp, `(() => { const e=document.querySelector(${JSON.stringify(selector)}); if(!e) return null; const r=e.getBoundingClientRect(); return {x:r.x+r.width/2,y:r.y+r.height/2,hidden:e.hidden}; })()`);
  if (!rect || rect.hidden) throw new Error(`Visible control not found: ${selector}`);
  return rect;
}

function parseActions(value) {
  const actions = JSON.parse(value);
  if (!Array.isArray(actions) || actions.length < 1 || actions.length > 128) throw new Error('actions file must be an array of 1..128 steps');
  return actions.map((action) => {
    if (!action || typeof action !== 'object' || Array.isArray(action)) throw new Error('invalid UI action');
    if (action.type === 'click' && Number.isFinite(action.x) && Number.isFinite(action.y) && action.x >= 0 && action.y >= 0) return action;
    if (action.type === 'text' && typeof action.value === 'string' && action.value.length <= 256) return action;
    if (action.type === 'key' && ['ENTER', 'TAB', 'ESCAPE', 'BACKSPACE'].includes(action.key)) return action;
    if (action.type === 'wait' && Number.isInteger(action.ms) && action.ms >= 50 && action.ms <= 5000) return action;
    throw new Error('action must be click(x,y), text(value<=256), key(ENTER|TAB|ESCAPE|BACKSPACE), or wait(ms<=5000)');
  });
}

async function runActions(cdp, actions) {
  for (const action of actions) {
    if (action.type === 'click') await clickAt(cdp, action.x, action.y);
    if (action.type === 'text') await cdp.send('Input.insertText', { text: action.value });
    if (action.type === 'wait') await delay(action.ms);
    if (action.type === 'key') {
      const code = { ENTER: 'Enter', TAB: 'Tab', ESCAPE: 'Escape', BACKSPACE: 'Backspace' }[action.key];
      await cdp.send('Input.dispatchKeyEvent', { type: 'keyDown', key: code, code });
      await cdp.send('Input.dispatchKeyEvent', { type: 'keyUp', key: code, code });
    }
  }
}

function readWireRecord(frame) {
  if (frame.length < 60 || frame.toString('ascii', 0, 4) !== 'CMW2') return null;
  const payloadLen = frame.readUInt32LE(8);
  if (frame.length !== 60 + payloadLen || payloadLen > 256 * 1024) return null;
  return {
    kind: frame[4], flags: frame[5], sequence: frame.readUInt32LE(12),
    transfer: frame.subarray(32, 48).toString('hex'),
    chunk: frame.readUInt32LE(48), count: frame.readUInt32LE(52),
    total: frame.readUInt32LE(56), payload: frame.subarray(60),
  };
}

function snapshotCollector() {
  const transfers = new Map();
  const receivedTypes = [];
  let retainedBytes = 0;
  return {
    receivedTypes,
    push(base64, at) {
      const record = readWireRecord(Buffer.from(base64, 'base64'));
      if (!record) return;
      if (receivedTypes.length < 2048) receivedTypes.push(record.kind);
      if (record.kind !== 7 || record.flags > 1 || record.count < 1 || record.count > 64 || record.chunk >= record.count || record.total > 16 * 1024 * 1024) return;
      let value = transfers.get(record.transfer);
      if (!value) {
        while (transfers.size >= 4) {
          const oldest = transfers.keys().next().value;
          const old = transfers.get(oldest);
          if (old?.chunks) {
            retainedBytes -= old.chunks.reduce((sum, chunk) => sum + (chunk?.length ?? 0), 0);
          }
          transfers.delete(oldest);
        }
        value = { count: record.count, total: record.total, chunks: new Array(record.count), createdAt: at, snapshot: null };
        transfers.set(record.transfer, value);
      }
      if (value.count !== record.count || value.total !== record.total || !value.chunks || value.chunks[record.chunk]) return;
      if (retainedBytes + record.payload.length > 32 * 1024 * 1024) return;
      value.chunks[record.chunk] = record.payload;
      retainedBytes += record.payload.length;
    },
    complete(after) {
      const found = [];
      for (const value of transfers.values()) {
        if (value.createdAt < after) continue;
        if (value.snapshot) { found.push(value.snapshot); continue; }
        if (!value.chunks || value.chunks.some((chunk) => !chunk)) continue;
        const bytes = Buffer.concat(value.chunks);
        if (bytes.length !== value.total) continue;
        try {
          value.snapshot = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
          value.chunks = null;
          retainedBytes -= bytes.length;
          found.push(value.snapshot);
        } catch {}
      }
      return found;
    },
  };
}

async function dbCount(database, name) {
  const code = 'import pathlib,sqlite3,sys; c=sqlite3.connect(pathlib.Path(sys.argv[1]).resolve().as_uri()+"?mode=ro",uri=True); print(c.execute("SELECT COUNT(*) FROM groups WHERE name=?",(sys.argv[2],)).fetchone()[0]); c.close()';
  const out = execFileSync(process.env.PYTHON ?? 'python3', ['-c', code, database, name], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
  const count = Number(out.trim());
  if (!Number.isSafeInteger(count) || count < 0) throw new Error('SQLite verification failed');
  return count;
}

async function main() {
  const args = argumentsFrom(process.argv.slice(2));
  if (args.help) { console.log(usage()); return; }
  if (args.marker.length < 4 || args.marker.length > 128 || !/^[A-Za-z0-9 _.-]+$/.test(args.marker)) throw new Error('mutation group marker must be 4..128 simple ASCII characters');
  const spkiPin = args.tlsCert ? certificateSpkiPin(args.tlsCert, args.base.hostname.replace(/^\[|\]$/g, '')) : null;
  const outputParent = await realpath(path.dirname(args.outDir));
  const outputPath = path.join(outputParent, path.basename(args.outDir));
  const relativeOutput = path.relative(root, outputPath);
  if (!relativeOutput.startsWith(`..${path.sep}`) && relativeOutput !== '..' && relativeOutput !== '.') {
    throw new Error('out-dir must resolve outside the source tree');
  }
  if ((await stat(args.actionsFile)).size > 64 * 1024) throw new Error('actions file exceeds 64 KiB');
  const actions = parseActions(await readFile(args.actionsFile, 'utf8'));
  await mkdir(args.outDir, { mode: 0o700 });
  const profile = await mkdtemp(path.join(process.env.P13_BROWSER_TMPDIR ?? tmpdir(), 'conman-p13-e2e-profile-'));
  const profilePath = path.join(profile, 'chrome');
  let password = await readPassword();
  const browser = spawn(args.browser, [
    '--headless=new', '--no-first-run', '--no-default-browser-check', '--disable-background-networking',
    '--disable-sync', '--disable-extensions', '--remote-debugging-port=0', '--remote-allow-origins=*', `--user-data-dir=${profilePath}`,
    ...(spkiPin ? [`--ignore-certificate-errors-spki-list=${spkiPin}`] : []),
    'about:blank',
  ], { stdio: 'ignore', detached: process.platform !== 'win32' });
  let cdp;
  let wrongOriginServer;
  let latestSnapshots = snapshotCollector();
  const safe = { baseUrl: args.base.origin, browser: path.basename(args.browser), startedAt: new Date().toISOString(), checks: {}, network: { responses: [] }, wire: { receivedKinds: latestSnapshots.receivedTypes } };
  if (spkiPin) safe.certificateSpkiSha256 = spkiPin;
  const responseBodies = new Map();
  const ticketRequests = new Set();
  const websocketStatuses = [];
  let expectedBuildId;
  let phase = 'chromium-start';
  try {
    const activePortPath = path.join(profilePath, 'DevToolsActivePort');
    const portLines = await waitFor(async () => {
      try { return (await readFile(activePortPath, 'utf8')).trim().split('\n'); } catch { return null; }
    }, 15000, 'Chromium did not publish a local DevTools port');
    const port = Number(portLines[0]);
    if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('Chromium DevTools port was invalid');
    const version = await (await fetch(`http://127.0.0.1:${port}/json/version`)).json();
    safe.browserVersion = version.Browser;
    const newTab = await fetch(`http://127.0.0.1:${port}/json/new?about:blank`, { method: 'PUT' }).then((r) => r.json());
    cdp = new Cdp(new WebSocket(newTab.webSocketDebuggerUrl));
    await waitFor(async () => cdp.socket.readyState === WebSocket.OPEN, 10000, 'Could not attach to Chromium tab');
    await cdp.send('Page.enable'); await cdp.send('Runtime.enable'); await cdp.send('Network.enable');
    await cdp.send('Emulation.setDeviceMetricsOverride', { width: 1280, height: 800, deviceScaleFactor: 1, mobile: false });
    cdp.on('Network.responseReceived', ({ requestId, response, type }) => {
      const url = new URL(response.url);
      const route = url.origin === args.base.origin ? url.pathname : '<other-origin>';
      if (safe.network.responses.length < 512) safe.network.responses.push({ route, status: response.status, type, mimeType: response.mimeType });
      if (route === '/api/v1/ws-ticket') ticketRequests.add(requestId);
    });
    cdp.on('Network.loadingFinished', async ({ requestId }) => {
      if (!ticketRequests.has(requestId)) return;
      ticketRequests.delete(requestId);
      try { responseBodies.set('ticket', await cdp.send('Network.getResponseBody', { requestId })); } catch {}
    });
    cdp.on('Network.webSocketHandshakeResponseReceived', ({ response }) => {
      if (websocketStatuses.length < 16) websocketStatuses.push(response.status);
    });
    cdp.on('Network.webSocketFrameReceived', ({ response }) => {
      if (response.opcode === 2) latestSnapshots.push(response.payloadData, Date.now());
      else if (response.opcode === 1) {
        try {
          const data = JSON.parse(response.payloadData);
          if (data?.bootstrap && data.bootstrap.build_id === expectedBuildId && typeof data.bootstrap.workspace_transfer_id === 'string') {
            safe.checks.authenticatedMessage = true;
          }
        } catch {}
      }
    });
    phase = 'gateway-load';
    await cdp.send('Page.navigate', { url: args.base.href });
    await waitFor(async () => evaluate(cdp, `document.documentElement.dataset.browserState === "login-required"`), 30000, 'Browser did not reach the login form');

    // Negative build identity check is issued by the browser from the real same origin.
    phase = 'build-mismatch-check';
    const manifestBuild = await evaluate(cdp, `fetch('/api/v1/manifest',{cache:'no-store'}).then(r=>r.json()).then(m=>m.build_id)`);
    if (typeof manifestBuild !== 'string' || !/^[0-9a-f]{64}$/.test(manifestBuild)) throw new Error('Gateway manifest did not expose a valid build identity');
    expectedBuildId = manifestBuild;
    const wrongBuild = `${manifestBuild.slice(0, 63)}${manifestBuild.endsWith('0') ? '1' : '0'}`;
    const mismatch = await evaluate(cdp, `fetch('/api/v1/login',{method:'POST',headers:{'Content-Type':'application/json','Accept':'application/json'},body:JSON.stringify({build_id:${JSON.stringify(wrongBuild)},schema:1,password:${JSON.stringify(password)}})}).then(r=>({status:r.status,ok:r.ok})).catch(()=>({status:0,ok:false}))`);
    safe.checks.buildMismatchRejected = mismatch.status !== 0 && mismatch.ok === false;
    if (!safe.checks.buildMismatchRejected) throw new Error('Gateway accepted or failed to answer a mismatched build login');

    // Separate loopback port gives the browser a genuine wrong Origin. Never save response bodies.
    phase = 'wrong-origin-check';
    wrongOriginServer = createServer((_req, res) => { res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' }); res.end('<!doctype html><title>origin probe</title>'); });
    await new Promise((resolve, reject) => { wrongOriginServer.once('error', reject); wrongOriginServer.listen(0, '127.0.0.1', resolve); });
    const originPort = wrongOriginServer.address().port;
    await cdp.send('Page.navigate', { url: `http://127.0.0.1:${originPort}/` });
    await waitFor(async () => evaluate(cdp, `document.readyState === "complete"`), 5000, 'Wrong-origin fixture did not load');
    const wrongOrigin = await evaluate(cdp, `fetch(${JSON.stringify(new URL('/api/v1/login', args.base).href)},{method:'POST',mode:'cors',credentials:'omit',headers:{'Content-Type':'application/json'},body:JSON.stringify({build_id:${JSON.stringify(manifestBuild)},schema:1,password:${JSON.stringify(password)}})}).then(r=>({blocked:false,status:r.status})).catch(()=>({blocked:true,status:0}))`);
    safe.checks.wrongOriginRejected = wrongOrigin.blocked || wrongOrigin.status < 200 || wrongOrigin.status >= 300;
    safe.checks.wrongOriginFixturePort = originPort;
    if (!safe.checks.wrongOriginRejected) throw new Error('Gateway accepted a request with a non-gateway Origin');
    await cdp.send('Page.navigate', { url: args.base.href });
    await waitFor(async () => evaluate(cdp, `document.documentElement.dataset.browserState === "login-required"`), 30000, 'Gateway login page did not reload after origin probe');

    // Drive the visible password form using trusted browser input events. The value never enters logs or files.
    phase = 'visible-login';
    const passwordRect = await rectangle(cdp, '#gateway-password');
    await clickAt(cdp, passwordRect.x, passwordRect.y);
    await cdp.send('Input.insertText', { text: password });
    const buttonRect = await rectangle(cdp, '#login-button');
    await clickAt(cdp, buttonRect.x, buttonRect.y);
    password = '';
    await waitFor(async () => evaluate(cdp, `document.documentElement.dataset.browserState === "workspace-ready"`), 45000, 'The actual authenticated WIRE2 workspace did not mount');
    const canvas = await evaluate(cdp, `(() => {const c=document.querySelector('#canvas'); if(!c)return null; const r=c.getBoundingClientRect(); const gl=c.getContext('webgl2'); return {width:c.width,height:c.height,cssWidth:r.width,cssHeight:r.height,dpr:devicePixelRatio,webgl2:!!gl,renderer:gl?.getParameter(gl.RENDERER)??null};})()`);
    safe.checks.workspaceReady = true;
    if (!safe.checks.authenticatedMessage) throw new Error('No matching authenticated WIRE1 bootstrap was observed');
    safe.canvas = canvas;
    await cdp.send('Page.captureScreenshot', { format: 'png', captureBeyondViewport: false }).then((v) => writeFile(path.join(args.outDir, 'workspace-before.png'), Buffer.from(v.data, 'base64'), { mode: 0o600 }));
    phase = 'sqlite-mutation';
    const beforeCount = await dbCount(args.database, args.marker);
    if (beforeCount !== 0) throw new Error('Mutation marker already exists in test database');
    const marker = args.marker;
    const actionStart = Date.now();
    await runActions(cdp, actions);
    await waitFor(async () => dbCount(args.database, marker).then((count) => count === 1), 20000, 'Visible UI mutation was not committed to the SQLite test database');
    const snapshot = await waitFor(async () => {
      const snapshots = latestSnapshots.complete(actionStart);
      return snapshots.find((value) => Array.isArray(value.workspace?.groups) && value.workspace.groups.some((group) => group.name === marker));
    }, 15000, 'No fresh authenticated WIRE2 workspace snapshot contained the SQLite-backed mutation');
    safe.checks.sqliteMutationCommitted = true;
    safe.checks.freshSnapshotContainsMutation = true;
    safe.wire.receivedKinds = latestSnapshots.receivedTypes;
    safe.workspaceRevisionPresent = typeof snapshot.workspace.revision === 'string' || typeof snapshot.workspace.revision === 'number';
    await cdp.send('Page.captureScreenshot', { format: 'png', captureBeyondViewport: false }).then((v) => writeFile(path.join(args.outDir, 'workspace-after.png'), Buffer.from(v.data, 'base64'), { mode: 0o600 }));

    // Reuse the one-use ticket from the real successful login; the value remains in memory only.
    phase = 'ticket-replay';
    const ticketBody = responseBodies.get('ticket');
    if (!ticketBody) throw new Error('Could not observe the actual ws-ticket response in the browser');
    const ticketJson = JSON.parse(ticketBody.base64Encoded ? Buffer.from(ticketBody.body, 'base64').toString('utf8') : ticketBody.body);
    const ticket = ticketJson.ticket;
    if (typeof ticket !== 'string' || ticket.length < 16) throw new Error('Gateway ws-ticket response was invalid');
    ticketBody.body = '';
    responseBodies.delete('ticket');
    const replayStatusIndex = websocketStatuses.length;
    const reuse = await evaluate(cdp, `new Promise(resolve=>{const s=new WebSocket(${JSON.stringify(new URL('/api/v1/ws', args.base).href).replace('http:', 'ws:').replace('https:', 'wss:')});let done=false;let opened=false;const finish=v=>{if(!done){done=true;resolve(v)}};const t=setTimeout(()=>{s.close();finish({opened,timeout:true})},8000);s.onopen=()=>{opened=true;s.send(JSON.stringify({ticket:${JSON.stringify(ticket)},build_id:${JSON.stringify(manifestBuild)},schema:1}))};s.onclose=e=>{clearTimeout(t);finish({opened,code:e.code,clean:e.wasClean})};s.onerror=()=>{clearTimeout(t);finish({opened,error:true})}})`);
    safe.checks.reusedTicketHandshakeStatus = websocketStatuses[replayStatusIndex] ?? null;
    safe.checks.reusedTicketRejected = reuse.timeout !== true && (reuse.code === 1008 || reuse.code >= 4000 || (reuse.opened === false && reuse.error === true) || (safe.checks.reusedTicketHandshakeStatus !== null && safe.checks.reusedTicketHandshakeStatus !== 101));
    if (!safe.checks.reusedTicketRejected) throw new Error('Reused one-use ticket was not rejected');
    ticketJson.ticket = '';

    phase = 'connection-loss';
    await cdp.send('Network.emulateNetworkConditions', { offline: true, latency: 0, downloadThroughput: 0, uploadThroughput: 0 });
    safe.checks.connectionLossState = await waitFor(async () => evaluate(cdp, `document.documentElement.dataset.browserState === "disconnected"`), 10000, 'Browser did not enter disconnected state after connection loss').then(() => true);
    await cdp.send('Network.emulateNetworkConditions', { offline: false, latency: 0, downloadThroughput: -1, uploadThroughput: -1 }).catch(() => {});
    safe.databaseMutationCount = await dbCount(args.database, args.marker);
    safe.completedAt = new Date().toISOString();
    safe.screenshotSha256 = {};
    for (const name of ['workspace-before.png', 'workspace-after.png']) {
      const bytes = await readFile(path.join(args.outDir, name));
      safe.screenshotSha256[name] = createHash('sha256').update(bytes).digest('hex');
    }
    await writeFile(path.join(args.outDir, 'qualification.json'), `${JSON.stringify(safe, null, 2)}\n`, { mode: 0o600 });
    console.log(JSON.stringify({ result: 'PASS', checks: safe.checks, browserVersion: safe.browserVersion, canvas: safe.canvas, outDir: args.outDir }));
  } catch {
    safe.result = 'FAIL';
    safe.failedPhase = phase;
    safe.completedAt = new Date().toISOString();
    await writeFile(path.join(args.outDir, 'qualification.json'), `${JSON.stringify(safe, null, 2)}\n`, { mode: 0o600 }).catch(() => {});
    throw new Error(`Browser qualification failed during ${phase}`);
  } finally {
    password = '';
    cdp?.socket.close();
    if (browser.pid && process.platform !== 'win32') {
      try { process.kill(-browser.pid, 'SIGTERM'); } catch {}
    } else {
      browser.kill('SIGTERM');
    }
    wrongOriginServer?.close();
    const exited = browser.exitCode !== null ? Promise.resolve() : new Promise((resolve) => browser.once('exit', resolve));
    await Promise.race([exited, delay(3000)]);
    await rm(profile, { recursive: true, force: true });
  }
}

main().catch((error) => {
  console.error(`${error.message}\n\n${usage()}`);
  process.exitCode = 1;
});
