import assert from "node:assert/strict";
import test from "node:test";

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
} from "../assets/auth-protocol.mjs";

const manifest = { build_id: "a".repeat(64), schema: 2 };
const bootstrap = {
  build_id: manifest.build_id,
  schema: 2,
  gateway_epoch: "019a1234-5678-7abc-8def-0123456789ab",
  lease_generation: "0",
  workspace_revision: "42",
  capabilities: [],
  workspace_transfer_id: "019a1234-5678-7abc-8def-0123456789ac",
  preferences: {
    theme: "dark",
    accent_color: "blue",
    density: "compact",
    terminal_theme: "dark",
    bundled_font: "jet_brains_mono_nerd_font_mono",
    font_size: 13,
    scrollback_limit: 10000,
    always_show_scrollbar: true,
    plain_copy_paste_shortcuts: true,
    copy_on_select: false,
    confirm_close_active_tab: true,
  },
  sessions: [],
  limits: {
    max_sessions: 8,
    max_rdp_sessions: 2,
    max_rdp_width: 4096,
    max_rdp_height: 2160,
    max_rdp_aggregate_pixels: "32000000",
    max_terminal_cols: 400,
    max_terminal_rows: 200,
    max_terminal_history_bytes: "67108864",
    max_import_bytes: "16777216",
    max_clipboard_bytes: 1048576,
    max_secret_bytes: 65536,
  },
  control_state: "read_only_other_browser",
};

test("authenticated WIRE failures map exact WASM messages to fixed content-free labels", () => {
  assert.equal(classifyAuthenticatedWireFailure("The terminal surface snapshot is malformed."), "terminal_snapshot_malformed");
  assert.equal(classifyAuthenticatedWireFailure(new Error("The RDP surface is not valid for this session.")), "rdp_surface_session_invalid");
  assert.equal(classifyAuthenticatedWireFailure("The terminal decode budget is exhausted."), "terminal_decode_budget_exhausted");
  assert.equal(classifyAuthenticatedWireFailure("The terminal surface could not be presented."), "terminal_surface_presentation_failed");
  assert.equal(classifyAuthenticatedWireFailure("The RDP surface binding is stale."), "rdp_surface_binding_stale");
});

test("authenticated WIRE failure classification never returns caller-controlled error details", () => {
  const secret = "owner-password=do-not-log";
  const hostile = [
    `The terminal surface snapshot is malformed. ${secret}`,
    new Error(`The terminal surface snapshot is malformed. ${secret}`),
    { message: `The terminal surface snapshot is malformed. ${secret}`, stack: secret },
    new Error("unclassified WASM failure"),
    null,
    new Proxy(new Error(secret), { getOwnPropertyDescriptor: () => { throw new Error(secret); } }),
  ];
  const labels = hostile.map(classifyAuthenticatedWireFailure);
  assert.deepEqual(labels, ["unknown", "unknown", "unknown", "unknown", "unknown", "unknown"]);
  assert.equal(JSON.stringify(labels).includes(secret), false);
});

test("login and ticket responses require exact WIRE2 fields and matching identity", () => {
  assert.equal(validateLoginResponse({ csrf_token: "b".repeat(64), ...manifest }, manifest), "b".repeat(64));
  assert.throws(() => validateLoginResponse({ csrf_token: "b".repeat(64), ...manifest, extra: true }, manifest));
  assert.throws(() => validateLoginResponse({ csrf_token: "b".repeat(64), ...manifest, schema: 1 }, manifest));
  assert.deepEqual(validateTicketResponse({ ticket: "c".repeat(64), expires_in_seconds: 30 }), {
    ticket: "c".repeat(64),
    expires_in_seconds: 30,
  });
  assert.throws(() => validateTicketResponse({ ticket: "c".repeat(64), expires_in_seconds: 31 }));
});

test("the bootstrap manifest validator accepts schema 2 and rejects old and unknown schemas", () => {
  const candidate = { ...manifest, asset_hashes: ["b".repeat(64)] };
  assert.equal(validateManifest(candidate, manifest.build_id), candidate);
  assert.throws(() => validateManifest({ ...candidate, schema: 1 }, manifest.build_id));
  assert.throws(() => validateManifest({ ...candidate, schema: 3 }, manifest.build_id));
  assert.throws(() => validateManifest({ ...candidate, unexpected: true }, manifest.build_id));
});

test("authenticated bootstrap requires matching build, UUID epoch, control state and decimal counters", () => {
  assert.equal(validateAuthenticated({ bootstrap }, manifest), bootstrap);
  assert.throws(() => validateAuthenticated({ bootstrap: { ...bootstrap, gateway_epoch: manifest.build_id } }, manifest));
  assert.throws(() => validateAuthenticated({ bootstrap: { ...bootstrap, control_state: "controller" } }, manifest));
  assert.throws(() => validateAuthenticated({ bootstrap: { ...bootstrap, workspace_revision: 42 } }, manifest));
  assert.throws(() => validateAuthenticated({ bootstrap: { ...bootstrap, schema: 1 } }, manifest));
});

test("canonical UUID validation accepts non-RFC version and variant bits", () => {
  const canonical = "019a1234-5678-0000-0def-0123456789ab";
  const value = {
    bootstrap: {
      ...bootstrap,
      gateway_epoch: canonical,
      workspace_transfer_id: "019a1234-5678-0000-0def-0123456789ac",
      sessions: [{
        id: "019a1234-5678-0000-0def-0123456789ad",
        generation: "0",
        kind: "ssh",
        status: { type: "connecting" },
        saved_connection_id: null,
        rdp_resize_ready: false,
      }],
    },
  };
  assert.equal(validateAuthenticated(value, manifest), value.bootstrap);
  assert.throws(() => validateAuthenticated({ bootstrap: { ...value.bootstrap, gateway_epoch: canonical.toUpperCase() } }, manifest));
});

test("authenticated bootstrap accepts RDP resize capability and exact readiness fields", () => {
  const rdpSession = {
    id: "019a1234-5678-0000-0def-0123456789ad",
    generation: "3",
    kind: "rdp",
    status: { type: "connected" },
    saved_connection_id: null,
    rdp_resize_ready: true,
  };
  const readyBootstrap = {
    ...bootstrap,
    capabilities: [
      "ssh", "telnet", "rdp", "gateway_terminal", "saved_credentials", "import", "export",
      "text_clipboard", "search", "control_transfer", "secret_store", "rdp_resize",
    ],
    sessions: [rdpSession],
  };
  assert.equal(validateAuthenticated({ bootstrap: readyBootstrap }, manifest), readyBootstrap);

  const { rdp_resize_ready: _omitted, ...missingReadiness } = rdpSession;
  assert.throws(() => validateAuthenticated({
    bootstrap: { ...readyBootstrap, sessions: [missingReadiness] },
  }, manifest));
  assert.throws(() => validateAuthenticated({
    bootstrap: { ...readyBootstrap, sessions: [{ ...rdpSession, rdp_resize_ready: "true" }] },
  }, manifest));
  assert.throws(() => validateAuthenticated({
    bootstrap: {
      ...readyBootstrap,
      sessions: [{ ...rdpSession, kind: "ssh", rdp_resize_ready: true }],
    },
  }, manifest));
  assert.throws(() => validateAuthenticated({
    bootstrap: {
      ...readyBootstrap,
      sessions: [{ ...rdpSession, saved_connection_id: "0" }],
    },
  }, manifest));
  assert.throws(() => validateAuthenticated({
    bootstrap: {
      ...readyBootstrap,
      sessions: [{ ...rdpSession, saved_connection_id: "9223372036854775808" }],
    },
  }, manifest));
  assert.throws(() => validateAuthenticated({
    bootstrap: {
      ...readyBootstrap,
      sessions: [{ ...rdpSession, saved_connection_id: 42 }],
    },
  }, manifest));
  const { saved_connection_id: _omittedConnectionId, ...missingConnectionId } = rdpSession;
  assert.throws(() => validateAuthenticated({
    bootstrap: { ...readyBootstrap, sessions: [missingConnectionId] },
  }, manifest));
  const savedBootstrap = {
    ...readyBootstrap,
    sessions: [{ ...rdpSession, saved_connection_id: "42" }],
  };
  assert.equal(validateAuthenticated({ bootstrap: savedBootstrap }, manifest), savedBootstrap);
});

test("authenticated bootstrap accepts the frozen quick-connect password capability and rejects unknown capabilities", () => {
  const quickConnectBootstrap = {
    ...bootstrap,
    capabilities: ["quick_connect_password"],
  };
  assert.equal(
    validateAuthenticated({ bootstrap: quickConnectBootstrap }, manifest),
    quickConnectBootstrap,
  );
  assert.throws(() => validateAuthenticated({
    bootstrap: { ...bootstrap, capabilities: ["quick_connect_password", "unknown_capability"] },
  }, manifest));
});

test("secure socket URL stays same-origin and ticket is carried only in the first message", () => {
  const socket = secureSocketUrl("https://conman.example/path");
  assert.equal(socket.href, "wss://conman.example/api/v1/ws");
  assert.throws(() => secureSocketUrl("http://conman.example/"));
  const ticket = "d".repeat(64);
  const message = JSON.parse(authenticateMessage(ticket, manifest));
  assert.deepEqual(message, { ticket, build_id: manifest.build_id, schema: manifest.schema });
  assert.equal(socket.search, "");
  assert.equal(socket.href.includes(ticket), false);
});

test("browser policy close uses a code accepted by WebSocket.close", () => {
  let actualCode;
  const socket = {
    close(code) {
      if (code !== 1000 && (code < 3000 || code > 4999)) {
        throw new DOMException("InvalidAccessError", "InvalidAccessError");
      }
      actualCode = code;
    },
  };

  assert.doesNotThrow(() => closeClientPolicy(socket));
  assert.equal(actualCode, 4008);
});

test("authenticated socket loss retains the app for recovery and disables the canvas", () => {
  const attributes = new Map();
  let socketLostCalls = 0;
  const ui = {
    wasmApplication: { socket_lost() { socketLostCalls += 1; } },
    windowObject: { __conmanWireSocket: {} },
    documentElement: { dataset: {} },
    startup: { hidden: true },
    status: { textContent: "" },
    detail: { textContent: "" },
    reloadButton: { hidden: true },
    loginForm: { hidden: true },
    canvas: {
      inert: false,
      setAttribute(name, value) { attributes.set(name, value); },
    },
  };

  handleAuthenticatedSocketLoss(ui);

  assert.equal(socketLostCalls, 1);
  assert.equal(ui.windowObject.__conmanWireSocket, undefined);
  assert.equal(ui.documentElement.dataset.browserState, "reconnecting");
  assert.equal(ui.startup.hidden, false);
  assert.equal(ui.status.textContent, "Gateway connection interrupted.");
  assert.match(ui.detail.textContent, /same session/);
  assert.equal(ui.reloadButton.hidden, true);
  assert.equal(ui.loginForm.hidden, true);
  assert.equal(ui.canvas.inert, true);
  assert.equal(attributes.get("aria-hidden"), "true");
});
