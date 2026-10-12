import {
  authenticateMessage,
  classifyAuthenticatedWireFailure,
  closeClientPolicy,
  handleAuthenticatedSocketLoss,
  secureSocketUrl,
  validateAuthenticated,
  validateLoginResponse,
  validateManifest,
  validateTicketResponse,
} from "/assets/auth-protocol.mjs";

const statusNode = document.querySelector("#startup-status");
const detailNode = document.querySelector("#startup-detail");
const reloadButton = document.querySelector("#reload-button");
const loginForm = document.querySelector("#login-form");
const passwordNode = document.querySelector("#gateway-password");
const loginButton = document.querySelector("#login-button");
let wasmApplication;
let eventLoopStarted = false;
let recoveryRunning = false;
let currentSocket;
let freshIdentityAfterRecovery = false;
let readinessTimer;
// The package assembler substitutes its content-derived P13.5 identity here
// before the immutable bundle is served. There is intentionally no dev value.
const EXPECTED_BUILD_ID = "__CONMAN_BROWSER_BUILD_ID__";
const MAX_MANIFEST_BYTES = 64 * 1024;

function showFailure(message) {
  if (document.documentElement.dataset.browserState === "context-lost") return;
  document.documentElement.dataset.browserState = "failed";
  statusNode.textContent = "Connection Manager could not start.";
  detailNode.textContent = message;
  reloadButton.hidden = false;
}

function showReady() {
  const currentState = document.documentElement.dataset.browserState;
  if (currentState === "failed" || currentState === "context-lost") return;
  document.documentElement.dataset.browserState = "inert-shell";
  statusNode.textContent = "The browser shell is ready.";
  detailNode.textContent =
    "No authenticated gateway application is attached. Workspace actions remain disabled.";
}

function showLogin(message = "Sign in to the gateway to load your workspace.") {
  document.documentElement.dataset.browserState = "login-required";
  statusNode.textContent = "Sign in to Connection Manager.";
  detailNode.textContent = message;
  loginForm.hidden = false;
  passwordNode.focus();
}

function showAuthenticatedWaiting({ previousSessionsEnded = false } = {}) {
  document.documentElement.dataset.browserState = "authenticated-loading";
  statusNode.textContent = "Gateway authentication succeeded.";
  detailNode.textContent = previousSessionsEnded
    ? "Your previous sessions ended with the expired login. Reconnect to destinations manually after the new workspace loads."
    : "Waiting for the complete authenticated workspace snapshot.";
  loginForm.hidden = true;
  startReadinessPolling();
}

function isWinitControlFlow(error) {
  return (
    error instanceof Error &&
    error.message.startsWith("Using exceptions for control flow, don't mind me.")
  );
}

function isJsonContentType(value) {
  if (typeof value !== "string") return false;
  const mediaType = value.split(";", 1)[0].trim();
  return mediaType.toLowerCase() === "application/json";
}

async function readBoundedJson(response, maxBytes) {
  if (!isJsonContentType(response.headers.get("Content-Type"))) {
    throw new Error("The gateway response is invalid.");
  }
  const reader = response.body?.getReader();
  if (!reader) throw new Error("The gateway response is invalid.");
  const chunks = [];
  let total = 0;
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel();
        throw new Error("The gateway response is invalid.");
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  try {
    return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch {
    throw new Error("The gateway response is invalid.");
  }
}

function requireSameOriginJson(response) {
  if (!response.ok || response.redirected || new URL(response.url).origin !== location.origin) {
    throw new Error("Gateway authentication failed. Check the gateway and try again.");
  }
}

async function authenticate(manifest, { mode = "password", recovering = false } = {}) {
  let password = passwordNode.value;
  if (mode === "password") passwordNode.value = "";
  if (mode === "password" && new TextEncoder().encode(password).byteLength > 256) {
    password = "";
    showLogin("The password must be 256 UTF-8 bytes or fewer.");
    return;
  }
  loginButton.disabled = true;
  let csrfToken;
  let socket;
  let socketAuthenticated = false;
  let createdSession = mode === "password";
  const reusingRuntime = recovering || (mode === "password" && freshIdentityAfterRecovery);
  try {
    statusNode.textContent = mode === "resume" ? "Restoring the gateway session…" : "Authenticating with the gateway…";
    detailNode.textContent = "";
    let loginResponse;
    if (mode === "resume") {
      loginResponse = await fetch("/api/v1/session/resume", {
        method: "POST",
        credentials: "same-origin",
        cache: "no-store",
        redirect: "error",
        headers: { Accept: "application/json" },
        signal: AbortSignal.timeout(10000),
      });
      if (loginResponse.status === 401) {
        if (recovering) throw Object.assign(new Error("The saved gateway session is no longer active."), { authRequired: true });
        showLogin();
        return;
      }
    } else {
      const loginBody = JSON.stringify({ build_id: manifest.build_id, schema: manifest.schema, password });
      password = "";
      loginResponse = await fetch("/api/v1/login", {
        method: "POST",
        credentials: "same-origin",
        cache: "no-store",
        redirect: "error",
        headers: { Accept: "application/json", "Content-Type": "application/json" },
        body: loginBody,
        signal: AbortSignal.timeout(10000),
      });
    }
    requireSameOriginJson(loginResponse);
    const login = await readBoundedJson(loginResponse, 1024);
    csrfToken = validateLoginResponse(login, manifest);

    const ticketResponse = await fetch("/api/v1/ws-ticket", {
      method: "POST",
      credentials: "same-origin",
      cache: "no-store",
      redirect: "error",
      headers: {
        Accept: "application/json",
        "Content-Type": "application/json",
        "X-CSRF-Token": csrfToken,
      },
      body: JSON.stringify({ build_id: manifest.build_id, schema: manifest.schema }),
      signal: AbortSignal.timeout(10000),
    });
    requireSameOriginJson(ticketResponse);
    const ticketDto = await readBoundedJson(ticketResponse, 1024);
    validateTicketResponse(ticketDto);

    if (!wasmApplication) throw new Error("The browser application bundle is unavailable.");

    statusNode.textContent = recovering ? "Reconnecting to the gateway…" : "Opening the authenticated gateway connection…";
    const socketUrl = secureSocketUrl(location.href);
    socket = new WebSocket(socketUrl);
    socket.binaryType = "arraybuffer";
    await new Promise((resolve, reject) => {
      let authenticated = false;
      let firstMessageTimer;
      const connectTimer = setTimeout(() => reject(new Error("The gateway connection timed out.")), 10000);
      const onOpen = () => {
        clearTimeout(connectTimer);
        const auth = authenticateMessage(ticketDto.ticket, manifest);
        if (new TextEncoder().encode(auth).byteLength > 256) return reject(new Error("The gateway handshake is invalid."));
        firstMessageTimer = setTimeout(() => reject(new Error("The gateway handshake timed out.")), 5000);
        socket.addEventListener("message", async (event) => {
          if (!authenticated) {
            clearTimeout(firstMessageTimer);
            if (typeof event.data !== "string" || new TextEncoder().encode(event.data).byteLength > 1024 * 1024) {
              reject(new Error("The gateway handshake is invalid."));
              closeClientPolicy(socket);
              return;
            }
            try {
              const response = JSON.parse(event.data);
              validateAuthenticated(response, manifest);
              if (reusingRuntime) wasmApplication.begin_reconnect(event.data);
              else wasmApplication.accept_authenticated(event.data);
              authenticated = true;
              socketAuthenticated = true;
              currentSocket = socket;
              window.__conmanWireSocket = socket;
              csrfToken = undefined;
              showAuthenticatedWaiting({ previousSessionsEnded: mode === "password" && freshIdentityAfterRecovery });
              if (mode === "password") freshIdentityAfterRecovery = false;
              resolve();
            } catch {
              reject(new Error("Gateway authentication failed. Check the gateway and try again."));
              closeClientPolicy(socket);
            }
            return;
          }

          try {
            if (typeof event.data === "string") {
              if (new TextEncoder().encode(event.data).byteLength > 1024 * 1024) throw new Error("message too large");
              wasmApplication.receive_text(event.data);
              activateWhenReady();
              return;
            }
            if (!(event.data instanceof ArrayBuffer) || event.data.byteLength > 1024 * 1024) {
              throw new Error("invalid binary message");
            }
            const mounted = wasmApplication.receive_binary(new Uint8Array(event.data));
            if (mounted) startEventLoopOnce();
            activateWhenReady();
          } catch (error) {
            if (isWinitControlFlow(error)) return;
            console.error(`ConMan browser wire validation failed: ${classifyAuthenticatedWireFailure(error)}`);
            closeClientPolicy(socket);
            showFailure("The authenticated gateway session ended because its data could not be validated.");
          }
        });
        socket.send(auth);
      };
      socket.addEventListener("open", onOpen, { once: true });
      socket.addEventListener("error", () => {
        clearTimeout(connectTimer);
        clearTimeout(firstMessageTimer);
        reject(new Error("Gateway authentication failed. Check the gateway and try again."));
      }, { once: true });
      socket.addEventListener("close", () => {
        clearTimeout(connectTimer);
        clearTimeout(firstMessageTimer);
        if (authenticated) {
          if (currentSocket === socket) {
            currentSocket = undefined;
            stopReadinessPolling();
            handleAuthenticatedSocketLoss({
              wasmApplication,
              windowObject: window,
              documentElement: document.documentElement,
              startup: document.querySelector("#browser-startup"),
              status: statusNode,
              detail: detailNode,
              reloadButton,
              loginForm,
              canvas: document.querySelector("#canvas"),
            });
            startRecovery();
          }
        } else {
          reject(new Error("Gateway authentication failed. Check the gateway and try again."));
        }
      }, { once: true });
    });
    // The application stays unattached until WIRE2 has delivered and validated
    // the exact bootstrap snapshot. This status is not a successful workspace.
    socket.addEventListener("close", () => {
      csrfToken = undefined;
    }, { once: true });
  } catch (error) {
    closeClientPolicy(socket);
    if (createdSession && csrfToken && !socketAuthenticated) {
      const logoutSignal = AbortSignal.timeout(2000);
      try {
        await fetch("/api/v1/logout", {
          method: "POST",
          credentials: "same-origin",
          cache: "no-store",
          redirect: "error",
          headers: { "X-CSRF-Token": csrfToken },
          signal: logoutSignal,
        });
      } catch {
        // Keep the login error generic; auth credentials and route details are never shown.
      }
    }
    csrfToken = undefined;
    if (recovering) throw error;
    if (mode === "resume" && error?.authRequired) showLogin();
    else if (mode === "resume") showFailure("The gateway session could not be restored. Check the connection and retry.");
    else showLogin(error instanceof Error ? error.message : "Gateway authentication failed. Check the gateway and try again.");
  } finally {
    loginButton.disabled = false;
  }
}

function activateWhenReady() {
  if (!wasmApplication?.reconnect_ready?.()) return;
  stopReadinessPolling();
  document.querySelector("#browser-startup").hidden = true;
  const canvas = document.querySelector("#canvas");
  canvas.inert = false;
  canvas.removeAttribute("aria-hidden");
  document.documentElement.dataset.browserState = "workspace-ready";
}

function startEventLoopOnce() {
  if (!eventLoopStarted) {
    eventLoopStarted = true;
    queueMicrotask(() => {
      try {
        wasmApplication.start_event_loop();
      } catch (error) {
        if (!isWinitControlFlow(error)) showFailure("The browser workspace event loop could not start.");
      }
    });
  }
}

function startReadinessPolling() {
  if (readinessTimer !== undefined) return;
  readinessTimer = setInterval(activateWhenReady, 16);
}

function stopReadinessPolling() {
  if (readinessTimer === undefined) return;
  clearInterval(readinessTimer);
  readinessTimer = undefined;
}

function startRecovery() {
  if (recoveryRunning) return;
  recoveryRunning = true;
  const canvas = document.querySelector("#canvas");
  canvas.inert = true;
  canvas.setAttribute("aria-hidden", "true");
  document.querySelector("#browser-startup").hidden = false;
  document.documentElement.dataset.browserState = "reconnecting";
  statusNode.textContent = "Gateway connection interrupted.";
  detailNode.textContent = "Restoring the same session. Workspace actions remain disabled until its current state is confirmed.";
  loginForm.hidden = true;
  void (async () => {
    const deadline = Date.now() + 60_000;
    let delay = 500;
    try {
      while (Date.now() < deadline) {
        try {
          await authenticate(window.__conmanManifest, { mode: "resume", recovering: true });
        } catch (error) {
          if (error?.authRequired) {
            freshIdentityAfterRecovery = true;
            showLogin("Your gateway session expired. Sign in to start a new session.");
            return;
          }
        }
        while (currentSocket && Date.now() < deadline && document.documentElement.dataset.browserState !== "workspace-ready") {
          await new Promise((resolve) => setTimeout(resolve, 100));
        }
        if (document.documentElement.dataset.browserState === "workspace-ready") return;
        if (currentSocket) {
          closeClientPolicy(currentSocket);
          currentSocket = undefined;
          window.__conmanWireSocket = undefined;
        }
        await new Promise((resolve) => setTimeout(resolve, Math.min(delay, Math.max(0, deadline - Date.now()))));
        delay = Math.min(delay * 2, 5000);
      }
      showFailure("The gateway session could not be restored within one minute. Retry or sign in again.");
    } finally {
      recoveryRunning = false;
    }
  })();
}

function observeCanvas(canvas) {
  if (canvas.dataset.contextLossObserved === "true") return;
  canvas.dataset.contextLossObserved = "true";
  if (document.documentElement.dataset.browserState !== "workspace-ready") {
    canvas.inert = true;
    canvas.setAttribute("aria-hidden", "true");
  }
  canvas.addEventListener("webglcontextlost", () => {
    document.documentElement.dataset.browserState = "context-lost";
    statusNode.textContent = "Graphics support was lost.";
    detailNode.textContent =
      "The application has stopped accepting input. Reload to reconnect and restore the display.";
    reloadButton.hidden = false;
  });
}

async function readManifest() {
  const response = await fetch("/api/v1/manifest", {
    method: "GET",
    credentials: "same-origin",
    cache: "no-store",
    redirect: "error",
    headers: { Accept: "application/json" },
  });
  if (
    !response.ok || response.redirected || new URL(response.url).origin !== location.origin
  ) throw new Error("The gateway build manifest is unavailable.");
  if (!isJsonContentType(response.headers.get("Content-Type"))) {
    throw new Error("The gateway returned the wrong manifest media type.");
  }

  const reader = response.body?.getReader();
  if (!reader) throw new Error("The gateway build manifest has no response body.");
  const chunks = [];
  let totalBytes = 0;
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      totalBytes += value.byteLength;
      if (totalBytes > MAX_MANIFEST_BYTES) {
        await reader.cancel();
        throw new Error("The gateway build manifest exceeds its size limit.");
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  const encoded = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    encoded.set(chunk, offset);
    offset += chunk.byteLength;
  }
  let manifest;
  try {
    manifest = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(encoded));
  } catch {
    throw new Error("The gateway build manifest is invalid.");
  }

  return validateManifest(manifest, EXPECTED_BUILD_ID);
}

function requireWebGl2() {
  const probe = document.createElement("canvas");
  const context = probe.getContext("webgl2");
  if (!context) throw new Error("WebGL 2 is unavailable. Enable browser graphics support and reload.");
  context.getExtension("WEBGL_lose_context")?.loseContext();
}

function makeCanvasInert(canvas) {
  observeCanvas(canvas);
}

async function start() {
  reloadButton.addEventListener("click", () => location.reload());
  loginForm.addEventListener("submit", (event) => {
    event.preventDefault();
    if (loginButton.disabled) return;
    void authenticate(window.__conmanManifest, { mode: "password" });
  });

  const canvasObserver = new MutationObserver(() => {
    document.querySelectorAll("canvas").forEach(makeCanvasInert);
  });
  canvasObserver.observe(document.body, { childList: true, subtree: true });

  try {
    const manifest = await readManifest();
    window.__conmanManifest = manifest;
    requireWebGl2();
    const wasm = await import("/assets/pkg/conman_web.js");
    await wasm.default();
    wasm.prepare(manifest.build_id, manifest.schema);
    wasmApplication = wasm;
    void authenticate(manifest, { mode: "resume" });
  } catch (error) {
    if (isWinitControlFlow(error)) {
      document.querySelectorAll("canvas").forEach(makeCanvasInert);
      showReady();
    } else {
      showFailure(error instanceof Error ? error.message : "An unexpected startup error occurred.");
    }
  }
}

start();
