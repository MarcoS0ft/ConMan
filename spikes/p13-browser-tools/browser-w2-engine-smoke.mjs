#!/usr/bin/env node
// Cross-engine live package smoke using Firefox BiDi or Safari WebDriver.
// Password input is hidden stdin; evidence excludes all credentials and frame bodies.
import { spawn, execFileSync } from 'node:child_process';
import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises';
import { createServer } from 'node:net';
import path from 'node:path';
import { stdin, stdout } from 'node:process';
import { setTimeout as delay } from 'node:timers/promises';
import { createHash } from 'node:crypto';

function option(name, fallback) {
  const index = process.argv.indexOf(name);
  return index < 0 ? fallback : process.argv[index + 1];
}
const engine = option('--engine', '');
if (!['firefox', 'safari'].includes(engine)) throw new Error('--engine must be firefox or safari');
const base = new URL(option('--base-url', ''));
if (base.protocol !== 'https:' || !['localhost', '127.0.0.1', '[::1]'].includes(base.hostname)) throw new Error('base-url must be an HTTPS loopback URL');
const expectedBuild = option('--expected-build', '');
if (!/^[0-9a-f]{64}$/.test(expectedBuild)) throw new Error('expected-build must be a 64-character lowercase hex build id');
const database = path.resolve(option('--sqlite-db', ''));
if (!option('--sqlite-db', '')) throw new Error('--sqlite-db is required');
const marker = option('--mutate-group', '');
if (!marker || marker.length > 128) throw new Error('--mutate-group is required and must be at most 128 characters');
const actionsPath = path.resolve(option('--actions-file', ''));
if (!option('--actions-file', '')) throw new Error('--actions-file is required');
const outDir = path.resolve(option('--out-dir', ''));
if (!option('--out-dir', '')) throw new Error('--out-dir is required');
await mkdir(outDir, { recursive: false, mode: 0o700 });
const passwordChunks = [];
if (stdin.isTTY) {
  stdout.write('Gateway password: ');
  try { execFileSync('stty', ['-echo'], { stdio: ['inherit', 'ignore', 'ignore'] }); } catch {}
}
for await (const part of stdin) {
  const bytes = Buffer.from(part);
  passwordChunks.push(bytes);
  if (bytes.includes(10)) break;
}
if (stdin.isTTY) {
  try { execFileSync('stty', ['echo'], { stdio: ['inherit', 'ignore', 'ignore'] }); } catch {}
  stdout.write('\n');
}
const password = Buffer.concat(passwordChunks);
const newline = password.indexOf(10);
let secret = password.subarray(0, newline < 0 ? password.length : newline).toString('utf8').replace(/\r$/, '');
password.fill(0);
for (const part of passwordChunks) part.fill(0);
if (!secret) throw new Error('Password stdin was empty');
const actions = JSON.parse(await (await import('node:fs/promises')).readFile(actionsPath, 'utf8'));
if (!Array.isArray(actions) || actions.length > 100) throw new Error('Invalid actions file');

const safe = { engine, baseUrl: base.origin, expectedBuild, marker, checks: {}, websocket: {}, startedAt: new Date().toISOString() };
const delayMs = (ms) => delay(ms);
const waitUntil = async (predicate, timeout, description) => {
  const end = Date.now() + timeout;
  while (Date.now() < end) {
    try { const value = await predicate(); if (value) return value; } catch {}
    await delayMs(150);
  }
  throw new Error(description);
};
const countName = () => Number(execFileSync('python3', ['-c', 'import pathlib,sqlite3,sys; d=pathlib.Path(sys.argv[1]).resolve(); c=sqlite3.connect(d.as_uri()+"?mode=ro",uri=True); print(c.execute("SELECT COUNT(*) FROM groups WHERE name=?",(sys.argv[2],)).fetchone()[0]); c.close()', database, marker], { encoding: 'utf8' }).trim());
if (countName() !== 0) throw new Error('Mutation marker already exists in the disposable database');

let firefox;
let profile;
let bidiSocket;
let webdriverSession;
let context;
let browserEvents = [];
let nextBidiId = 0;
const bidiPending = new Map();
const bidiCommand = (method, params = {}) => new Promise((resolve, reject) => {
  const id = ++nextBidiId;
  const timer = setTimeout(() => { bidiPending.delete(id); reject(new Error(`BiDi timeout: ${method}`)); }, 20000);
  bidiPending.set(id, { resolve: (v) => { clearTimeout(timer); resolve(v); }, reject: (e) => { clearTimeout(timer); reject(e); } });
  bidiSocket.send(JSON.stringify({ id, method, params }));
});

async function evalPage(expression) {
  if (engine === 'firefox') {
    const result = await bidiCommand('script.evaluate', { expression, target: { context }, awaitPromise: true, resultOwnership: 'none' });
    if (result.type === 'exception') throw new Error(`Firefox evaluation failed: ${result.exceptionDetails?.text ?? 'exception'}`);
    return unpack(result.result);
  }
  const response = await fetch(`http://127.0.0.1:19444/session/${webdriverSession}/execute/async`, {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ script: `const done=arguments[arguments.length-1];Promise.resolve((async()=>(${expression}))()).then(v=>done(v),()=>done(null))`, args: [] }), signal: AbortSignal.timeout(20000),
  });
  const result = await response.json();
  if (!response.ok || result.value?.error) throw new Error(`Safari script failed: ${result.value?.error ?? response.status}`);
  return result.value;
}

function unpack(value) {
  if (!value || value.type === 'null' || value.type === 'undefined') return null;
  if (value.type === 'array') return (value.value ?? []).map(unpack);
  if (value.type === 'object') return Object.fromEntries((value.value ?? []).map(([key, child]) => [key, unpack(child)]));
  return value.value;
}

async function browserRequest(route, body) {
  const response = await fetch(`http://127.0.0.1:19444/session/${webdriverSession}${route}`, body === undefined ? {} : {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body), signal: AbortSignal.timeout(20000),
  });
  const data = await response.json();
  if (!response.ok || data.value?.error) throw new Error(`Safari WebDriver ${route} failed (${data.value?.error ?? response.status})`);
  return data.value;
}

async function runFirefox() {
  const tmp = process.env.P13_BROWSER_TMPDIR;
  if (!tmp) throw new Error('P13_BROWSER_TMPDIR must point to task-owned scratch storage');
  profile = await mkdtemp(path.join(tmp, 'p13-w2-firefox-'));
  const portServer = createServer();
  await new Promise((resolve, reject) => { portServer.once('error', reject); portServer.listen(0, '127.0.0.1', resolve); });
  const port = portServer.address().port;
  await new Promise((resolve) => portServer.close(resolve));
  firefox = spawn(option('--browser', '/usr/bin/firefox'), ['--no-remote', '--profile', profile, '--remote-debugging-port', String(port), '--remote-allow-hosts', '127.0.0.1', 'about:blank'], {
    detached: true, env: { ...process.env, DISPLAY: option('--display', ':106') }, stdio: ['ignore', 'ignore', 'pipe'],
  });
  let stderr = '';
  firefox.stderr.on('data', (data) => { stderr = (stderr + data.toString()).slice(-6000); });
  safe.browserStderrCaptured = Boolean(stderr);
  for (let retry = 0; retry < 100; retry++) {
    try {
      bidiSocket = new WebSocket(`ws://127.0.0.1:${port}/session`);
      await new Promise((resolve, reject) => { bidiSocket.onopen = resolve; bidiSocket.onerror = () => reject(new Error('Firefox BiDi not ready')); });
      break;
    } catch { bidiSocket?.close(); bidiSocket = undefined; await delayMs(100); }
  }
  if (!bidiSocket) throw new Error('Firefox BiDi did not start');
  bidiSocket.onclose = () => { for (const item of bidiPending.values()) item.reject(new Error('Firefox BiDi closed')); bidiPending.clear(); };
  bidiSocket.onmessage = ({ data }) => {
    let message;
    try { message = JSON.parse(data); } catch { return; }
    if (message.id) {
      const pending = bidiPending.get(message.id);
      if (!pending) return;
      bidiPending.delete(message.id);
      message.type === 'error' ? pending.reject(new Error(`Firefox BiDi ${message.error}`)) : pending.resolve(message.result);
    } else if (message.method) {
      if (browserEvents.length < 256 && message.method.startsWith('network.')) {
        browserEvents.push({ method: message.method, status: message.params?.response?.status?.code ?? null });
      }
    }
  };
  const session = await bidiCommand('session.new', { capabilities: { alwaysMatch: { browserName: 'firefox', acceptInsecureCerts: true } } });
  safe.browserVersion = session.capabilities.browserVersion;
  safe.acceptInsecureCerts = session.capabilities.acceptInsecureCerts;
  const tab = await bidiCommand('browsingContext.create', { type: 'tab' });
  context = tab.context;
  await bidiCommand('browsingContext.setViewport', { context, viewport: { width: 1280, height: 800 }, devicePixelRatio: 1 });
  await bidiCommand('browsingContext.navigate', { context, url: base.href, wait: 'complete' });
  await waitUntil(() => evalPage(`document.documentElement.dataset.browserState==='login-required'`), 30000, 'Firefox did not reach the login form');
  await login();
  await mutateAndCapture();
  await externalDisconnect();
  const screenshot = await bidiCommand('browsingContext.captureScreenshot', { context, origin: 'viewport', format: { type: 'image/png' } });
  await writeFile(path.join(outDir, 'disconnected.png'), Buffer.from(screenshot.data, 'base64'), { mode: 0o600 });
  await bidiCommand('browsingContext.close', { context }).catch(() => {});
  await bidiCommand('session.end').catch(() => {});
}

async function runSafari() {
  const statusResponse = await fetch('http://127.0.0.1:19444/status', { signal: AbortSignal.timeout(5000) });
  if (!statusResponse.ok) throw new Error('Safari WebDriver is not reachable through the task-owned port forward');
  const create = await fetch('http://127.0.0.1:19444/session', {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ capabilities: { alwaysMatch: { browserName: 'safari', acceptInsecureCerts: true } } }), signal: AbortSignal.timeout(30000),
  });
  const responseBody = await create.json();
  const created = responseBody.value ?? responseBody;
  if (!create.ok || created.error) throw new Error(`Safari WebDriver session failed (${created.error ?? create.status})`);
  webdriverSession = created.sessionId;
  safe.browserVersion = created.capabilities?.browserVersion;
  safe.acceptInsecureCerts = created.capabilities?.acceptInsecureCerts;
  await browserRequest('/window/rect', { width: 1280, height: 800 });
  await browserRequest('/url', { url: base.href });
  await waitUntil(() => evalPage(`document.documentElement.dataset.browserState==='login-required'`), 30000, 'Safari did not reach the login form');
  await login();
  await mutateAndCapture();
  await externalDisconnect();
  const png = await browserRequest('/screenshot');
  await writeFile(path.join(outDir, 'disconnected.png'), Buffer.from(png, 'base64'), { mode: 0o600 });
}

async function login() {
  const identity = await evalPage(`fetch('/api/v1/manifest',{cache:'no-store'}).then(r=>r.json())`);
  if (identity.build_id !== expectedBuild || identity.schema !== 1) throw new Error('Browser manifest did not match the expected package identity');
  safe.buildId = identity.build_id;
  safe.schema = identity.schema;
  safe.checks.manifestMatches = true;
  const auth = JSON.stringify(secret);
  await evalPage(`(()=>{const p=document.querySelector('#gateway-password'),b=document.querySelector('#login-button');if(!p||!b)throw Error('login controls missing');p.value=${auth};b.click();p.value='';return true})()`);
  secret = '';
  await waitUntil(() => evalPage(`document.documentElement.dataset.browserState==='workspace-ready' && window.__conmanWireSocket?.readyState===WebSocket.OPEN`), 45000, `${engine} did not authenticate and receive the workspace snapshot`);
  safe.checks.authenticatedWorkspace = true;
  const metrics = await evalPage(`(()=>{const c=document.querySelector('#canvas'),r=c?.getBoundingClientRect(),g=c?.getContext('webgl2');return {dpr:devicePixelRatio,hasFocus:document.hasFocus(),visibilityState:document.visibilityState,viewport:{width:innerWidth,height:innerHeight},canvas:c&&{width:c.width,height:c.height,cssWidth:r.width,cssHeight:r.height,webgl2:!!g,buffer:g&&{width:g.drawingBufferWidth,height:g.drawingBufferHeight}}}})()`);
  safe.canvas = metrics;
  if (!metrics.canvas?.webgl2) throw new Error(`${engine} did not create a WebGL2 canvas`);
  const screenshot = engine === 'firefox'
    ? await bidiCommand('browsingContext.captureScreenshot', { context, origin: 'viewport', format: { type: 'image/png' } }).then((v) => v.data)
    : await browserRequest('/screenshot');
  const bytes = Buffer.from(screenshot, 'base64');
  await writeFile(path.join(outDir, 'workspace-before.png'), bytes, { mode: 0o600 });
  safe.screenshotSha256 = { 'workspace-before.png': createHash('sha256').update(bytes).digest('hex') };
}

async function mutateAndCapture() {
  if (countName() !== 0) throw new Error('Mutation marker already exists before browser action');
  for (const action of actions) {
    if (action.type === 'wait') { await delayMs(action.ms); continue; }
    if (action.type === 'click') {
      await perform([{ type: 'pointer', id: 'p13-click', parameters: { pointerType: 'mouse' }, actions: [
        { type: 'pointerMove', x: action.x, y: action.y }, { type: 'pointerDown', button: 0 }, { type: 'pointerUp', button: 0 },
      ] }]);
    } else if (action.type === 'key') {
      const value = action.key === 'BACKSPACE' ? '\uE003' : action.key === 'ENTER' ? '\uE007' : action.key;
      await perform([{ type: 'key', id: 'p13-keys', actions: [{ type: 'keyDown', value }, { type: 'keyUp', value }] }]);
    } else if (action.type === 'text') {
      const keyActions = Array.from(action.value, (value) => [{ type: 'keyDown', value }, { type: 'keyUp', value }]).flat();
      await perform([{ type: 'key', id: 'p13-text', actions: keyActions }]);
    } else throw new Error('Unsupported action in trusted UI action file');
  }
  await waitUntil(() => countName() === 1, 25000, 'Trusted UI mutation did not create exactly one database row');
  safe.checks.trustedUiMutationPersisted = true;
  safe.databaseMutationCount = countName();
  const canvasText = await evalPage(`(()=>({state:document.documentElement.dataset.browserState,canvasInert:document.querySelector('#canvas')?.inert,readyState:window.__conmanWireSocket?.readyState}))()`);
  safe.afterMutation = canvasText;
  const png = engine === 'firefox'
    ? await bidiCommand('browsingContext.captureScreenshot', { context, origin: 'viewport', format: { type: 'image/png' } }).then((v) => v.data)
    : await browserRequest('/screenshot');
  const bytes = Buffer.from(png, 'base64');
  await writeFile(path.join(outDir, 'workspace-after.png'), bytes, { mode: 0o600 });
  safe.screenshotSha256['workspace-after.png'] = createHash('sha256').update(bytes).digest('hex');
}

async function perform(actionsValue) {
  if (engine === 'firefox') return bidiCommand('input.performActions', { context, actions: actionsValue });
  return browserRequest('/actions', { actions: actionsValue });
}

async function externalDisconnect() {
  const observer = await evalPage(`(()=>{const socket=window.__conmanWireSocket;if(!(socket instanceof WebSocket)||socket.readyState!==WebSocket.OPEN)return false;socket.addEventListener('close',event=>{window.__p13ObservedClose={code:event.code,wasClean:event.wasClean}}, {once:true});return true})()`);
  if (!observer) throw new Error('Could not install passive close-event observer on the authenticated WebSocket');
  safe.websocket.method = 'external stop of disposable gateway process';
  await writeFile(path.join(outDir, 'disconnect-ready.json'), JSON.stringify({ ready: true, engine, marker, buildId: expectedBuild }, null, 2) + '\n', { mode: 0o600 });
  console.log('READY_FOR_DISCONNECT');
  await waitUntil(async () => {
    return (await evalPage('window.__p13ObservedClose??null')) !== null;
  }, 30000, `${engine} authenticated WebSocket did not close after fixture shutdown`);
  const state = await evalPage(`(()=>({browserState:document.documentElement.dataset.browserState,canvasInert:document.querySelector('#canvas')?.inert,startupVisible:document.querySelector('#browser-startup')?.hidden===false,status:document.querySelector('#startup-status')?.textContent?.trim(),close:window.__p13ObservedClose??null}))()`);
  safe.websocket.close = state.close;
  safe.disconnectedState = state;
  if (state.browserState !== 'disconnected' || state.canvasInert !== true || state.startupVisible !== true) throw new Error(`${engine} did not show the disconnected inert shell after external server stop`);
  safe.checks.externalDisconnectUi = true;
  safe.completedAt = new Date().toISOString();
  safe.result = 'PASS';
  await writeFile(path.join(outDir, 'qualification.json'), JSON.stringify(safe, null, 2) + '\n', { mode: 0o600 });
}

try {
  if (engine === 'firefox') await runFirefox(); else await runSafari();
  console.log(JSON.stringify({ result: safe.result, engine, browserVersion: safe.browserVersion, buildId: safe.buildId, marker, checks: safe.checks, canvas: safe.canvas, disconnect: safe.disconnectedState, outDir }));
} catch (error) {
  secret = '';
  safe.result = 'FAIL';
  safe.failedPhase = safe.failedPhase ?? 'engine-smoke';
  safe.error = error.message;
  if (webdriverSession) {
    try {
      safe.failurePage = await evalPage(`(()=>{const p=document.querySelector('#gateway-password'),b=document.querySelector('#login-button'),e=document.querySelector('#browser-startup'),c=document.querySelector('#canvas'),r=c?.getBoundingClientRect();return {href:location.origin+location.pathname,browserState:document.documentElement.dataset.browserState??null,hasFocus:document.hasFocus(),visibilityState:document.visibilityState,loginFormVisible:!!p&&!p.closest('form')?.hidden,loginButtonDisabled:b?.disabled??null,status:document.querySelector('#startup-status')?.textContent?.trim().slice(0,180)??null,detail:document.querySelector('#startup-detail')?.textContent?.trim().slice(0,180)??null,startupHidden:e?.hidden??null,canvasInert:c?.inert??null,canvas:c&&{width:c.width,height:c.height,cssWidth:r.width,cssHeight:r.height},activeSocketReadyState:window.__conmanWireSocket?.readyState??null}}})()`);
      const png = await browserRequest('/screenshot').catch(() => null);
      if (typeof png === 'string') {
        const bytes = Buffer.from(png, 'base64');
        await writeFile(path.join(outDir, 'failure.png'), bytes, { mode: 0o600 });
        safe.screenshotSha256 = { 'failure.png': createHash('sha256').update(bytes).digest('hex') };
      }
    } catch {}
  }
  safe.events = browserEvents;
  await writeFile(path.join(outDir, 'qualification.json'), JSON.stringify(safe, null, 2) + '\n', { mode: 0o600 }).catch(() => {});
  throw error;
} finally {
  if (engine === 'firefox') {
    try { bidiSocket?.close(); } catch {}
    try { if (firefox?.pid) process.kill(-firefox.pid, 'SIGTERM'); } catch { firefox?.kill('SIGTERM'); }
    if (profile) await rm(profile, { recursive: true, force: true }).catch(() => {});
  } else if (webdriverSession) {
    await fetch(`http://127.0.0.1:19444/session/${webdriverSession}`, { method: 'DELETE', signal: AbortSignal.timeout(3000) }).catch(() => {});
  }
}
