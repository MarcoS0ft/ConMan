import {
  authenticateMessage,
  classifyAuthenticatedWireFailure,
  closeClientPolicy,
  handleAuthenticatedDisconnect,
  secureSocketUrl,
  validateAuthenticated,
  validateLoginResponse,
  validateTicketResponse,
} from "/assets/auth-protocol.mjs";

const statusNode = document.querySelector("#startup-status");
const detailNode = document.querySelector("#startup-detail");
const reloadButton = document.querySelector("#reload-button");
const loginForm = document.querySelector("#login-form");
const passwordNode = document.querySelector("#gateway-password");
const loginButton = document.querySelector("#login-button");
const BUILD_ID_PATTERN = /^[0-9a-f]{64}$/;
let wasmApplication;
// The package assembler substitutes its content-derived P13.5 identity here
// before the immutable bundle is served. There is intentionally no dev value.
const EXPECTED_BUILD_ID = "__CONMAN_BROWSER_BUILD_ID__";
const MAX_MANIFEST_BYTES = 64 * 1024;
const MAX_ASSET_HASHES = 513;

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

function showAuthenticatedWaiting() {
  document.documentElement.dataset.browserState = "authenticated-loading";
  statusNode.textContent = "Gateway authentication succeeded.";
  detailNode.textContent = "Waiting for the complete authenticated workspace snapshot.";
  loginForm.hidden = true;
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

async function authenticate(manifest) {
  let password = passwordNode.value;
  passwordNode.value = "";
  if (new TextEncoder().encode(password).byteLength > 256) {
    password = "";
    showLogin("The password must be 256 UTF-8 bytes or fewer.");
    return;
  }
  loginButton.disabled = true;
  let csrfToken;
  let socket;
  let socketAuthenticated = false;
  try {
    statusNode.textContent = "Authenticating with the gateway…";
    detailNode.textContent = "";
    const loginBody = JSON.stringify({ build_id: manifest.build_id, schema: manifest.schema, password });
    password = "";
    const loginResponse = await fetch("/api/v1/login", {
      method: "POST",
      credentials: "same-origin",
      cache: "no-store",
      redirect: "error",
      headers: { Accept: "application/json", "Content-Type": "application/json" },
      body: loginBody,
    });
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
    });
    requireSameOriginJson(ticketResponse);
    const ticketDto = await readBoundedJson(ticketResponse, 1024);
    validateTicketResponse(ticketDto);

    if (!wasmApplication) throw new Error("The browser application bundle is unavailable.");

    statusNode.textContent = "Opening the authenticated gateway connection…";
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
              wasmApplication.accept_authenticated(event.data);
              authenticated = true;
              socketAuthenticated = true;
              window.__conmanWireSocket = socket;
              csrfToken = undefined;
              showAuthenticatedWaiting();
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
              return;
            }
            if (!(event.data instanceof ArrayBuffer) || event.data.byteLength > 1024 * 1024) {
              throw new Error("invalid binary message");
            }
            const mounted = wasmApplication.receive_binary(new Uint8Array(event.data));
            if (mounted && document.documentElement.dataset.browserState === "authenticated-loading") {
              document.querySelector("#browser-startup").hidden = true;
              const canvas = document.querySelector("#canvas");
              canvas.inert = false;
              canvas.removeAttribute("aria-hidden");
              document.documentElement.dataset.browserState = "workspace-ready";
              queueMicrotask(() => {
                try {
                  wasmApplication.start_event_loop();
                } catch (error) {
                  if (!isWinitControlFlow(error)) {
                    showFailure("The browser workspace event loop could not start.");
                  }
                }
              });
            }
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
          handleAuthenticatedDisconnect({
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
    if (csrfToken && !socketAuthenticated) {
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
    showLogin(error instanceof Error ? error.message : "Gateway authentication failed. Check the gateway and try again.");
  } finally {
    loginButton.disabled = false;
  }
}

function hasValidAssetHashes(assetHashes) {
  return (
    Array.isArray(assetHashes) &&
    assetHashes.length <= MAX_ASSET_HASHES &&
    assetHashes.every((hash) => typeof hash === "string" && BUILD_ID_PATTERN.test(hash))
  );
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

  if (
    manifest === null ||
    typeof manifest !== "object" ||
    manifest.schema !== 1 ||
    typeof manifest.build_id !== "string" ||
    !BUILD_ID_PATTERN.test(manifest.build_id) ||
    !hasValidAssetHashes(manifest.asset_hashes)
  ) {
    throw new Error("The gateway manifest has an unsupported schema or invalid identity.");
  }
  if (!BUILD_ID_PATTERN.test(EXPECTED_BUILD_ID)) {
    throw new Error("The browser package build identity is unavailable.");
  }
  if (manifest.build_id !== EXPECTED_BUILD_ID) {
    throw new Error("Browser and gateway builds differ; reload the application.");
  }
  return manifest;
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
    void authenticate(window.__conmanManifest);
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
    showLogin();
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
