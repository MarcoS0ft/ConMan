const BUILD_ID_PATTERN = /^[0-9a-f]{64}$/;
const WIRE_SCHEMA = 2;
const MAX_MANIFEST_HASHES = 513;
const CLIENT_POLICY_CLOSE_CODE = 4008;
// Match cm-web-protocol::CanonicalUuid: lowercase, hyphenated Uuid spelling.
// The wire contract does not require RFC version or variant bits.
const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const DECIMAL_PATTERN = /^(0|[1-9][0-9]*)$/;
const CAPABILITIES = new Set([
  "ssh", "telnet", "rdp", "gateway_terminal", "saved_credentials", "import", "export",
  "text_clipboard", "search", "control_transfer", "secret_store", "rdp_resize",
  "quick_connect_password",
]);
const SESSION_KINDS = new Set(["rdp", "ssh", "telnet", "gateway_terminal"]);
const FAILURE_KINDS = new Set([
  "setup", "authentication", "trust_rejected", "destination_denied", "timeout",
  "disconnected", "resource_limit", "cancelled",
]);
const AUTHENTICATED_WIRE_FAILURES = new Map([
  ["The RDP surface could not be recovered.", "rdp_surface_recovery_failed"],
  ["The gateway transfer record exceeds its size limit.", "transfer_record_too_large"],
  ["The authenticated browser transport is unavailable.", "transport_unavailable"],
  ["The gateway transfer record is invalid.", "transfer_record_invalid"],
  ["The terminal stream budget is exhausted.", "terminal_stream_budget_exhausted"],
  ["The RDP stream budget is exhausted.", "rdp_stream_budget_exhausted"],
  ["The clipboard stream budget is exhausted.", "clipboard_stream_budget_exhausted"],
  ["The gateway transfer could not be accepted.", "transfer_rejected"],
  ["An RDP surface arrived before the workspace.", "rdp_surface_before_workspace"],
  ["The RDP surface binding is stale.", "rdp_surface_binding_stale"],
  ["The RDP decode budget is exhausted.", "rdp_decode_budget_exhausted"],
  ["The RDP surface is not valid for this session.", "rdp_surface_session_invalid"],
  ["The RDP surface could not be presented.", "rdp_surface_presentation_failed"],
  ["A terminal surface arrived before the workspace.", "terminal_surface_before_workspace"],
  ["The terminal surface binding is stale.", "terminal_surface_binding_stale"],
  ["The terminal decode budget is exhausted.", "terminal_decode_budget_exhausted"],
  ["The terminal surface snapshot is malformed.", "terminal_snapshot_malformed"],
  ["The terminal surface is not valid for this session.", "terminal_surface_session_invalid"],
  ["The terminal surface could not be presented.", "terminal_surface_presentation_failed"],
  ["A clipboard offer arrived before the workspace.", "clipboard_offer_before_workspace"],
  ["The clipboard offer binding is stale.", "clipboard_offer_binding_stale"],
  ["The clipboard offer could not be retained.", "clipboard_offer_retention_failed"],
  ["The gateway transfer acknowledgement could not be prepared.", "transfer_ack_prepare_failed"],
  ["The gateway transfer acknowledgement could not be sent.", "transfer_ack_send_failed"],
  ["The gateway transfer acknowledgement failed.", "transfer_ack_failed"],
  ["The gateway transfer handoff failed.", "transfer_handoff_failed"],
  ["The clipboard offer handoff has no exact session binding.", "clipboard_handoff_binding_missing"],
  ["The clipboard offer handoff authority changed.", "clipboard_handoff_authority_changed"],
  ["The gateway transfer authority changed.", "transfer_authority_changed"],
  ["The initial workspace transfer did not match its permit.", "workspace_transfer_permit_mismatch"],
  ["The gateway workspace snapshot is invalid.", "workspace_snapshot_invalid"],
  ["The refreshed workspace snapshot is invalid.", "workspace_snapshot_invalid"],
  ["The gateway control message exceeds its size limit.", "control_message_too_large"],
  ["Gateway authority changed; reconnect to continue.", "gateway_authority_changed"],
  ["The gateway application became unavailable.", "gateway_application_unavailable"],
  ["Gateway control changed during startup; reconnect to continue.", "gateway_control_changed_during_startup"],
  ["The authenticated workspace is not ready.", "workspace_not_ready"],
  ["The gateway control message is invalid.", "control_message_invalid"],
]);

function authenticatedWireMessage(error) {
  if (typeof error === "string") return error;
  if (!(error instanceof Error)) return null;
  const descriptor = Object.getOwnPropertyDescriptor(error, "message");
  return descriptor && Object.hasOwn(descriptor, "value") && typeof descriptor.value === "string"
    ? descriptor.value
    : null;
}

export function classifyAuthenticatedWireFailure(error) {
  try {
    const message = authenticatedWireMessage(error);
    return (message && AUTHENTICATED_WIRE_FAILURES.get(message)) || "unknown";
  } catch {
    return "unknown";
  }
}

function boundedDto(value, keys) {
  return hasExactKeys(value, keys);
}

function validPreferences(value) {
  return (
    boundedDto(value, [
      "theme", "accent_color", "density", "terminal_theme", "bundled_font", "font_size",
      "scrollback_limit", "always_show_scrollbar", "plain_copy_paste_shortcuts", "copy_on_select",
      "confirm_close_active_tab",
    ]) &&
    ["system", "dark", "light"].includes(value.theme) &&
    ["blue", "teal", "green", "purple", "system"].includes(value.accent_color) &&
    ["compact", "cosy"].includes(value.density) &&
    ["dark", "light"].includes(value.terminal_theme) &&
    value.bundled_font === "jet_brains_mono_nerd_font_mono" &&
    Number.isInteger(value.font_size) && value.font_size >= 8 && value.font_size <= 72 &&
    Number.isInteger(value.scrollback_limit) && value.scrollback_limit >= 0 && value.scrollback_limit <= 1_000_000 &&
    [value.always_show_scrollbar, value.plain_copy_paste_shortcuts, value.copy_on_select, value.confirm_close_active_tab]
      .every((item) => typeof item === "boolean")
  );
}

function validLimits(value) {
  return (
    boundedDto(value, [
      "max_sessions", "max_rdp_sessions", "max_rdp_width", "max_rdp_height", "max_rdp_aggregate_pixels",
      "max_terminal_cols", "max_terminal_rows", "max_terminal_history_bytes", "max_import_bytes",
      "max_clipboard_bytes", "max_secret_bytes",
    ]) &&
    ["max_sessions", "max_rdp_sessions", "max_rdp_width", "max_rdp_height", "max_terminal_cols",
      "max_terminal_rows", "max_clipboard_bytes", "max_secret_bytes"].every((key) =>
      Number.isInteger(value[key]) && value[key] >= 0
    ) &&
    ["max_rdp_aggregate_pixels", "max_terminal_history_bytes", "max_import_bytes"].every((key) =>
      typeof value[key] === "string" && DECIMAL_PATTERN.test(value[key])
    )
  );
}

function validSession(value) {
  if (
    !boundedDto(value, ["id", "generation", "kind", "status", "saved_connection_id", "rdp_resize_ready"]) ||
    !UUID_PATTERN.test(value.id) || typeof value.generation !== "string" || !DECIMAL_PATTERN.test(value.generation) ||
    !SESSION_KINDS.has(value.kind) || typeof value.rdp_resize_ready !== "boolean" ||
    !(value.saved_connection_id === null || validPositiveI64(value.saved_connection_id)) ||
    (value.kind !== "rdp" && value.rdp_resize_ready) ||
    value.status === null || typeof value.status !== "object"
  ) return false;
  const status = value.status;
  if (status.type === "connecting" || status.type === "connected" || status.type === "disconnected") {
    return boundedDto(status, ["type"]);
  }
  if (status.type === "exited") {
    return boundedDto(status, ["type", "success", "code"]) &&
      typeof status.success === "boolean" && Number.isInteger(status.code) && status.code >= 0;
  }
  return status.type === "failed" && boundedDto(status, ["type", "reason"]) && FAILURE_KINDS.has(status.reason);
}

function validPositiveI64(value) {
  return typeof value === "string" && /^[1-9][0-9]*$/.test(value) &&
    (value.length < 19 || (value.length === 19 && value <= "9223372036854775807"));
}

export function hasExactKeys(value, expected) {
  return (
    value !== null &&
    typeof value === "object" &&
    !Array.isArray(value) &&
    Object.keys(value).length === expected.length &&
    expected.every((key) => Object.hasOwn(value, key))
  );
}

export function validateManifest(manifest, expectedBuildId) {
  if (
    !hasExactKeys(manifest, ["build_id", "schema", "asset_hashes"]) ||
    manifest.schema !== WIRE_SCHEMA ||
    typeof manifest.build_id !== "string" ||
    !BUILD_ID_PATTERN.test(manifest.build_id) ||
    !Array.isArray(manifest.asset_hashes) ||
    manifest.asset_hashes.length > MAX_MANIFEST_HASHES ||
    !manifest.asset_hashes.every((hash) => typeof hash === "string" && BUILD_ID_PATTERN.test(hash))
  ) throw new Error("The gateway manifest has an unsupported schema or invalid identity.");
  if (typeof expectedBuildId !== "string" || !BUILD_ID_PATTERN.test(expectedBuildId)) {
    throw new Error("The browser package build identity is unavailable.");
  }
  if (manifest.build_id !== expectedBuildId) {
    throw new Error("Browser and gateway builds differ; reload the application.");
  }
  return manifest;
}

export function validateLoginResponse(login, manifest) {
  if (
    !hasExactKeys(login, ["csrf_token", "build_id", "schema"]) ||
    login.build_id !== manifest.build_id || login.schema !== manifest.schema ||
    typeof login.csrf_token !== "string" || !/^[0-9a-f]{64}$/.test(login.csrf_token)
  ) throw new Error("Gateway authentication failed. Check the gateway and try again.");
  return login.csrf_token;
}

export function validateTicketResponse(ticket) {
  if (
    !hasExactKeys(ticket, ["ticket", "expires_in_seconds"]) ||
    typeof ticket.ticket !== "string" || !/^[0-9a-f]{64}$/.test(ticket.ticket) ||
    !Number.isInteger(ticket.expires_in_seconds) || ticket.expires_in_seconds < 1 || ticket.expires_in_seconds > 30
  ) throw new Error("Gateway authentication failed. Check the gateway and try again.");
  return ticket;
}

export function validateAuthenticated(value, manifest) {
  if (!hasExactKeys(value, ["bootstrap"])) throw new Error("The gateway handshake is invalid.");
  const bootstrap = value.bootstrap;
  const keys = [
    "build_id", "schema", "gateway_epoch", "lease_generation", "workspace_revision",
    "capabilities", "workspace_transfer_id", "preferences", "sessions", "limits", "control_state",
  ];
  if (
    !hasExactKeys(bootstrap, keys) ||
    bootstrap.build_id !== manifest.build_id ||
    bootstrap.schema !== manifest.schema ||
    !UUID_PATTERN.test(bootstrap.gateway_epoch) ||
    !UUID_PATTERN.test(bootstrap.workspace_transfer_id) ||
    !["available", "controlled_by_this_browser", "read_only_other_browser"].includes(bootstrap.control_state) ||
    !Array.isArray(bootstrap.capabilities) || bootstrap.capabilities.length > CAPABILITIES.size ||
    !bootstrap.capabilities.every((item) => CAPABILITIES.has(item)) ||
    new Set(bootstrap.capabilities).size !== bootstrap.capabilities.length ||
    !validPreferences(bootstrap.preferences) || !Array.isArray(bootstrap.sessions) ||
    bootstrap.sessions.length > 8 || !bootstrap.sessions.every(validSession) || !validLimits(bootstrap.limits)
  ) throw new Error("The gateway handshake is invalid.");
  for (const field of ["lease_generation", "workspace_revision"]) {
    if (typeof bootstrap[field] !== "string" || !DECIMAL_PATTERN.test(bootstrap[field])) {
      throw new Error("The gateway handshake is invalid.");
    }
  }
  return bootstrap;
}

export function secureSocketUrl(pageUrl) {
  const page = new URL(pageUrl);
  if (page.protocol !== "https:") throw new Error("The secure gateway connection is unavailable.");
  const socket = new URL("/api/v1/ws", page);
  socket.protocol = "wss:";
  if (socket.host !== page.host || socket.protocol !== "wss:") {
    throw new Error("The gateway connection is unavailable.");
  }
  return socket;
}

export function authenticateMessage(ticket, manifest) {
  return JSON.stringify({ ticket, build_id: manifest.build_id, schema: manifest.schema });
}

export function closeClientPolicy(socket) {
  socket?.close(CLIENT_POLICY_CLOSE_CODE);
}

// A socket loss keeps the mounted Slint controller for same-session recovery,
// but disables input until the rebound workspace and all retained surfaces
// have been reconciled.
export function handleAuthenticatedSocketLoss({
  wasmApplication,
  windowObject,
  documentElement,
  startup,
  status,
  detail,
  reloadButton,
  loginForm,
  canvas,
}) {
  try { wasmApplication.socket_lost(); } catch { /* Keep the page inert and recoverable. */ }
  windowObject.__conmanWireSocket = undefined;
  documentElement.dataset.browserState = "reconnecting";
  startup.hidden = false;
  status.textContent = "Gateway connection interrupted.";
  detail.textContent = "Restoring the same session. Workspace actions remain disabled until its current state is confirmed.";
  reloadButton.hidden = true;
  loginForm.hidden = true;
  canvas.inert = true;
  canvas.setAttribute("aria-hidden", "true");
}
