#![allow(unreachable_pub)] // wasm-bindgen exports require public Rust entry points.

use std::{
    cell::{Cell, RefCell},
    collections::HashMap,
    rc::Rc,
    sync::Arc,
    time::Duration,
};

use crate::browser_application::BrowserTransport;
use cm_core::{StreamStagingBudget, application::Application};
use cm_ui::{AppWindow, BuildIdentity, CommonApplicationUiConfig, attach_application_ui};
use cm_web_protocol::{
    AuthenticatedDto, BinaryRecordHeader, BinaryRecordType, CanonicalUuid, NotificationDto,
    RdpResyncReasonDto, TransferConsumer, TransferDirection, TransferEndpoint, TransferKindDto,
    TransferPermit, TransferProgress, TransferRegistry, TransferSocketContext, TransferSocketId,
    parse_authenticated, parse_binary_record, parse_notification, parse_rdp_frame, parse_strict,
};
use slint::{ComponentHandle, Timer, TimerMode};
use wasm_bindgen::{JsValue, prelude::wasm_bindgen};

use crate::{
    application_mapping,
    browser_application::{BrowserApplication, RdpSurfaceGeometry},
};

const BUILD_ID: &str = env!("CONMAN_BROWSER_BUILD_ID");

#[wasm_bindgen(inline_js = r#"
export function socket_ready() {
  return globalThis.__conmanWireSocket?.readyState === WebSocket.OPEN;
}
export function socket_send_text(bytes) {
  const socket = globalThis.__conmanWireSocket;
  if (!socket_ready() || bytes.byteLength > 1048576) return false;
  try { socket.send(new TextDecoder('utf-8', { fatal: true }).decode(bytes)); return true; }
  catch { return false; }
}
export function socket_send_binary(bytes) {
  const socket = globalThis.__conmanWireSocket;
  if (!socket_ready() || bytes.byteLength > 1048576) return false;
  try { socket.send(bytes); return true; } catch { return false; }
}
export function random_uuid() { return crypto.randomUUID(); }
export function monotonic_millis() { return performance.now(); }
export function window_device_pixel_ratio() { return Number.isFinite(window.devicePixelRatio) ? window.devicePixelRatio : 1; }
export function make_rdp_geometry_diagnostic(sessionId, generation, cssX, cssY, cssWidth, cssHeight, dpr, epoch, sequence, width, height) {
  return { sessionId, generation, cssX, cssY, cssWidth, cssHeight, dpr, epoch, sequence, width, height };
}
let rdp_resize_frame_pending = false;
export function schedule_rdp_resize_frame(callback) {
  if (rdp_resize_frame_pending) return;
  rdp_resize_frame_pending = true;
  requestAnimationFrame(() => {
    rdp_resize_frame_pending = false;
    callback(window_device_pixel_ratio());
  });
}
function clipboard_error_status(error) {
  if (error?.name === 'NotAllowedError' || error?.name === 'SecurityError') return 1;
  if (error?.name === 'NotSupportedError') return 2;
  return 3;
}
export function clipboard_read_text(callback) {
  const clipboard = globalThis.navigator?.clipboard;
  if (!clipboard || typeof clipboard.readText !== 'function') {
    callback(2, new Uint8Array(0));
    return;
  }
  let promise;
  try { promise = clipboard.readText(); }
  catch (error) { callback(clipboard_error_status(error), new Uint8Array(0)); return; }
  let settled = false;
  const timer = setTimeout(() => {
    if (settled) return;
    settled = true;
    callback(3, new Uint8Array(0));
  }, 30000);
  Promise.resolve(promise).then(text => {
    if (settled) return;
    settled = true;
    clearTimeout(timer);
    if (typeof text !== 'string' || text.length > 1048576 || text.includes('\0')) {
      callback(3, new Uint8Array(0));
      return;
    }
    const encoded = new Uint8Array(1048576);
    const result = new TextEncoder().encodeInto(text, encoded);
    if (result.read !== text.length || result.written > 1048576) {
      callback(3, new Uint8Array(0));
      return;
    }
    callback(0, encoded.subarray(0, result.written));
  }, error => {
    if (settled) return;
    settled = true;
    clearTimeout(timer);
    callback(clipboard_error_status(error), new Uint8Array(0));
  });
}
export function clipboard_write_text(text, callback) {
  const clipboard = globalThis.navigator?.clipboard;
  if (!clipboard || typeof clipboard.writeText !== 'function') {
    callback(2);
    return;
  }
  let promise;
  try { promise = clipboard.writeText(text); }
  catch (error) { callback(clipboard_error_status(error)); return; }
  let settled = false;
  const timer = setTimeout(() => {
    if (settled) return;
    settled = true;
    callback(3);
  }, 30000);
  Promise.resolve(promise).then(() => {
    if (settled) return;
    settled = true;
    clearTimeout(timer);
    callback(0);
  }, error => {
    if (settled) return;
    settled = true;
    clearTimeout(timer);
    callback(clipboard_error_status(error));
  });
}
export function choose_import_file(callback) {
  if (!globalThis.document || typeof globalThis.File !== 'function') {
    callback(2, '', new Uint8Array(0));
    return null;
  }
  const input = document.createElement('input');
  input.type = 'file';
  input.accept = 'application/json,.json';
  input.hidden = true;
  document.body.appendChild(input);
  let settled = false;
  let readPending = false;
  let cancelled = false;
  let timedOut = false;
  let timeout = 0;
  const finish = (status, filename, bytes) => {
    if (settled) return;
    if (readPending) {
      if (status === 1) cancelled = true;
      if (status === 4) timedOut = true;
      clearTimeout(timeout);
      input.remove();
      return;
    }
    settled = true;
    clearTimeout(timeout);
    input.remove();
    callback(status, filename, bytes);
  };
  timeout = setTimeout(() => finish(4, '', new Uint8Array(0)), 30000);
  input.addEventListener('change', () => {
    if (settled) return;
    const file = input.files?.item(0);
    if (!file) { finish(1, '', new Uint8Array(0)); return; }
    const filename = String(file.name).split(/[\\/]/).pop().slice(0, 255);
    if (!filename || file.size > 16777216) {
      finish(3, filename, new Uint8Array(0));
      return;
    }
    let read;
    try { read = file.arrayBuffer(); }
    catch { finish(4, filename, new Uint8Array(0)); return; }
    readPending = true;
    Promise.resolve(read).then(buffer => {
      readPending = false;
      const bytes = new Uint8Array(buffer);
      const status = cancelled ? 1 : timedOut ? 4 : 0;
      if (status !== 0) bytes.fill(0);
      try {
        finish(status, filename, status === 0 ? bytes : new Uint8Array(0));
      }
      finally { bytes.fill(0); }
    }, () => {
      readPending = false;
      finish(cancelled ? 1 : 4, filename, new Uint8Array(0));
    });
  }, { once: true });
  input.addEventListener('cancel', () => finish(1, '', new Uint8Array(0)), { once: true });
  // The picker opens synchronously under the Slint user-activation callback.
  input.click();
  return () => queueMicrotask(() => finish(1, '', new Uint8Array(0)));
}
export function cancel_import_file(handle) {
  if (typeof handle === 'function') {
    try { handle(); } catch { }
  }
}
export function download_export(bytes, filename, contentType) {
  if (!(bytes instanceof Uint8Array) || bytes.byteLength > 16777216
      || typeof filename !== 'string' || typeof contentType !== 'string') return false;
  let url;
  try {
    const blob = new Blob([bytes], { type: contentType });
    url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = filename;
    anchor.style.display = 'none';
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    setTimeout(() => URL.revokeObjectURL(url), 0);
    return true;
  } catch {
    if (url) URL.revokeObjectURL(url);
    return false;
  } finally {
    bytes.fill(0);
  }
}
export function close_socket() {
  const socket = globalThis.__conmanWireSocket;
  try { socket?.close(4008); } catch { }
  delete globalThis.__conmanWireSocket;
}
"#)]
extern "C" {
    fn socket_ready() -> bool;
    fn socket_send_text(bytes: &[u8]) -> bool;
    fn socket_send_binary(bytes: &[u8]) -> bool;
    fn random_uuid() -> String;
    fn monotonic_millis() -> f64;
    fn window_device_pixel_ratio() -> f64;
    fn make_rdp_geometry_diagnostic(
        session_id: &str,
        generation: &str,
        css_x: f64,
        css_y: f64,
        css_width: f64,
        css_height: f64,
        dpr: f64,
        epoch: &str,
        sequence: &str,
        width: u32,
        height: u32,
    ) -> JsValue;
    fn schedule_rdp_resize_frame(callback: &JsValue);
    fn clipboard_read_text(callback: &JsValue);
    fn clipboard_write_text(text: &str, callback: &JsValue);
    fn choose_import_file(callback: &JsValue) -> JsValue;
    fn cancel_import_file(handle: &JsValue);
    fn download_export(bytes: &[u8], filename: &str, content_type: &str) -> bool;
}

struct BrowserClipboardAdapter {
    application: Rc<BrowserApplication>,
    observer: Rc<RefCell<Option<Rc<dyn cm_ui::BrowserClipboardUiObserver>>>>,
}

impl BrowserClipboardAdapter {
    fn report_text_copy(
        &self,
        key: cm_ui::BrowserClipboardSessionKey,
        status: cm_ui::BrowserClipboardStatus,
    ) {
        if let Some(observer) = self.observer.borrow().clone() {
            observer.changed(cm_ui::BrowserClipboardUiState {
                key,
                copy_available: false,
                status: Some(status),
            });
        }
    }
}

impl cm_ui::BrowserClipboardGesturePort for BrowserClipboardAdapter {
    fn paste_from_user_activation(&self, key: cm_ui::BrowserClipboardSessionKey) {
        let Some(token) = self.application.begin_clipboard_paste(key) else {
            return;
        };
        let application = self.application.clone();
        let callback =
            wasm_bindgen::closure::Closure::once_into_js(move |status: u32, bytes: Vec<u8>| {
                application.complete_clipboard_read(token, status, bytes);
            });
        // The navigator call happens before this trusted Slint callback returns.
        clipboard_read_text(&callback);
    }

    fn paste_terminal_from_user_activation(&self, key: cm_ui::BrowserClipboardSessionKey) {
        let Some(token) = self.application.begin_terminal_paste(key) else {
            return;
        };
        let application = self.application.clone();
        let callback =
            wasm_bindgen::closure::Closure::once_into_js(move |status: u32, bytes: Vec<u8>| {
                application.complete_clipboard_read(token, status, bytes);
            });
        // Keep readText synchronous with the trusted UI callback, as with RDP paste.
        clipboard_read_text(&callback);
    }

    fn copy_from_user_activation(&self, key: cm_ui::BrowserClipboardSessionKey) {
        let Some((token, text)) = self.application.begin_clipboard_copy(key) else {
            return;
        };
        let application = self.application.clone();
        let callback = wasm_bindgen::closure::Closure::once_into_js(move |status: u32| {
            application.complete_clipboard_write(token, status);
        });
        // writeText starts synchronously in this trusted Slint callback.
        clipboard_write_text(&text, &callback);
    }

    fn copy_text_from_user_activation(
        &self,
        key: cm_ui::BrowserClipboardSessionKey,
        text: cm_core::Secret,
    ) {
        let Ok(text) = std::str::from_utf8(text.expose()) else {
            self.report_text_copy(key, cm_ui::BrowserClipboardStatus::OperationFailed);
            return;
        };
        let observer = self.observer.clone();
        let callback = wasm_bindgen::closure::Closure::once_into_js(move |status: u32| {
            let Some(observer) = observer.borrow().clone() else {
                return;
            };
            observer.changed(cm_ui::BrowserClipboardUiState {
                key,
                copy_available: false,
                status: Some(match status {
                    0 => cm_ui::BrowserClipboardStatus::CopySucceeded,
                    1 => cm_ui::BrowserClipboardStatus::PermissionDenied,
                    2 => cm_ui::BrowserClipboardStatus::Unavailable,
                    _ => cm_ui::BrowserClipboardStatus::OperationFailed,
                }),
            });
        });
        // The browser write starts while the Slint user activation is live;
        // `text` remains owned by the zeroizing Secret for this call only.
        clipboard_write_text(text, &callback);
    }

    fn revoke(&self, key: cm_ui::BrowserClipboardSessionKey) {
        self.application.revoke_clipboard(key);
    }

    fn set_observer(&self, observer: Rc<dyn cm_ui::BrowserClipboardUiObserver>) {
        *self.observer.borrow_mut() = Some(observer.clone());
        self.application.set_clipboard_observer(observer);
    }
}

struct BrowserImportExportAdapter {
    application: Rc<BrowserApplication>,
    picker: Rc<RefCell<Option<(cm_web_protocol::CanonicalUuid, JsValue)>>>,
}

struct BrowserImportExportObserver {
    observer: Rc<dyn cm_ui::BrowserImportExportUiObserver>,
    picker: Rc<RefCell<Option<(cm_web_protocol::CanonicalUuid, JsValue)>>>,
}

fn cancel_import_picker(picker: &Rc<RefCell<Option<(cm_web_protocol::CanonicalUuid, JsValue)>>>) {
    if let Some((_, handle)) = picker.borrow_mut().take() {
        cancel_import_file(&handle);
    }
}

impl cm_ui::BrowserImportExportUiObserver for BrowserImportExportObserver {
    fn changed(&self, state: cm_ui::BrowserImportExportUiState) {
        if !matches!(&state, cm_ui::BrowserImportExportUiState::Selecting) {
            cancel_import_picker(&self.picker);
        }
        self.observer.changed(state);
    }
}

impl cm_ui::BrowserImportExportPort for BrowserImportExportAdapter {
    fn begin_import_from_user_activation(&self) {
        let Some(selection_token) = self.application.begin_import_selection() else {
            return;
        };
        let application = self.application.clone();
        let picker = self.picker.clone();
        let callback_token = selection_token.clone();
        *picker.borrow_mut() = Some((selection_token.clone(), JsValue::NULL));
        let callback = wasm_bindgen::closure::Closure::once_into_js(
            move |status: u32, filename: String, bytes: Vec<u8>| {
                application.complete_import_file_selection(
                    callback_token.clone(),
                    status,
                    filename,
                    bytes,
                );
                let mut slot = picker.borrow_mut();
                if slot
                    .as_ref()
                    .is_some_and(|(token, _)| token == &callback_token)
                {
                    *slot = None;
                }
            },
        );
        // Opening the picker is synchronous under this trusted Slint callback.
        let handle = choose_import_file(&callback);
        let mut slot = self.picker.borrow_mut();
        if slot
            .as_ref()
            .is_some_and(|(token, _)| token == &selection_token)
        {
            *slot = Some((selection_token, handle));
        }
    }

    fn commit_import(&self, expected_revision: u64) {
        self.application.commit_import_preview(expected_revision);
    }

    fn cancel_import(&self) {
        self.application.cancel_import_export();
        cancel_import_picker(&self.picker);
    }

    fn begin_export_from_user_activation(&self) {
        self.application.begin_export_request();
    }

    fn download_export_from_user_activation(&self) {
        self.application
            .with_export_payload(|bytes, filename, content_type| {
                download_export(bytes, filename, content_type)
            });
    }

    fn set_observer(&self, observer: Rc<dyn cm_ui::BrowserImportExportUiObserver>) {
        self.application
            .set_import_export_observer(Rc::new(BrowserImportExportObserver {
                observer,
                picker: self.picker.clone(),
            }));
    }
}

type RdpGeometry = (cm_core::SessionId, u64, f32, f32, f32, f32);
struct BrowserRdpGeometryObserver {
    latest: Rc<RefCell<HashMap<(cm_core::SessionId, u64), RdpGeometry>>>,
    callback: wasm_bindgen::closure::Closure<dyn FnMut(f64)>,
    application: Rc<BrowserApplication>,
}
impl cm_ui::RdpGeometryObserver for BrowserRdpGeometryObserver {
    fn observed(
        &self,
        session_id: cm_core::SessionId,
        generation: u64,
        x: f32,
        y: f32,
        width: f32,
        height: f32,
    ) {
        let geometry = (session_id, generation, x, y, width, height);
        self.latest
            .borrow_mut()
            .insert((session_id, generation), geometry);
        schedule_rdp_resize_frame(self.callback.as_ref());
    }

    fn invalidated(&self) {
        // A surface switch or authority transition is global UI state, not a
        // retirement signal for every still-attached split-pane surface.
        self.application.invalidate_rdp_geometry_diagnostic();
    }

    fn retired(&self, session_id: cm_core::SessionId, generation: u64) {
        self.latest.borrow_mut().remove(&(session_id, generation));
        self.application.invalidate_rdp_geometry_diagnostic();
    }
}

impl BrowserRdpGeometryObserver {
    fn request_sample(&self) {
        if !self.latest.borrow().is_empty() {
            schedule_rdp_resize_frame(self.callback.as_ref());
        }
    }
}

struct JsTransport;

impl super::browser_application::BrowserTransport for JsTransport {
    fn ready(&self) -> bool {
        socket_ready()
    }
    fn send_text(&self, bytes: &[u8]) -> bool {
        socket_send_text(bytes)
    }
    fn send_binary(&self, bytes: &[u8]) -> bool {
        socket_send_binary(bytes)
    }
    fn random_uuid(&self) -> Option<CanonicalUuid> {
        serde_json::from_str(&serde_json::to_string(&random_uuid()).ok()?).ok()
    }
    fn now_ms(&self) -> u64 {
        let value = monotonic_millis();
        if !value.is_finite() || value <= 0.0 {
            0
        } else {
            value.min(u64::MAX as f64) as u64
        }
    }

    fn close(&self) {
        web_sys_close_socket();
    }
}

struct BrowserRuntime {
    authenticated: AuthenticatedDto,
    current_epoch: CanonicalUuid,
    current_lease: u64,
    transfers: Rc<RefCell<TransferRegistry>>,
    stream_budget: StreamStagingBudget,
    socket: TransferSocketId,
    reconnecting: bool,
    reconnect_bootstrap_pending: bool,
    ready: bool,
    application: Option<Rc<BrowserApplication>>,
    geometry_observer: Option<Rc<BrowserRdpGeometryObserver>>,
    window: Option<Rc<AppWindow>>,
    controller: Option<cm_ui::ApplicationUiController>,
    timer: Option<Timer>,
}

thread_local! {
    static RUNTIME: RefCell<Option<BrowserRuntime>> = const { RefCell::new(None) };
    static EVENT_LOOP_STARTED: Cell<bool> = const { Cell::new(false) };
}

fn js_error(message: &str) -> JsValue {
    JsValue::from_str(message)
}

fn staging_bytes_u32(bytes: usize) -> Option<u32> {
    u32::try_from(bytes).ok()
}

fn reject_rdp_or_close(
    app: &BrowserApplication,
    transfer_id: &CanonicalUuid,
    reason: RdpResyncReasonDto,
    transport: &dyn BrowserTransport,
) -> Result<(), JsValue> {
    if app.reject_rdp_surface(transfer_id, reason).is_err() {
        app.close_rdp_transfers();
        transport.close();
        return Err(js_error("The RDP surface could not be recovered."));
    }
    Ok(())
}

#[wasm_bindgen]
pub fn prepare(manifest_build_id: &str, manifest_schema: u32) -> Result<(), JsValue> {
    crate::validate_manifest_identity(BUILD_ID, manifest_build_id, manifest_schema)
        .map_err(|error| js_error(error.message()))
}

/// Called only after the WIRE1 authenticated response has passed its schema
/// and build checks. It grants exactly the bootstrap snapshot permit.
#[wasm_bindgen]
pub fn accept_authenticated(message: &str) -> Result<(), JsValue> {
    if message.len() > cm_web_protocol::MAX_CONTROL_JSON_BYTES {
        return Err(js_error("The authenticated gateway response is too large."));
    }
    let authenticated = parse_authenticated(message.as_bytes())
        .map_err(|_| js_error("The authenticated gateway response is invalid."))?;
    if authenticated.bootstrap.build_id.as_str() != BUILD_ID {
        return Err(js_error(
            "Browser and gateway builds differ; reload the application.",
        ));
    }
    let epoch = authenticated.bootstrap.gateway_epoch.clone();
    let lease = authenticated.bootstrap.lease_generation.0;
    let transfers = Rc::new(RefCell::new(TransferRegistry::default()));
    let stream_budget = StreamStagingBudget::browser();
    let socket = transfers
        .borrow_mut()
        .open_connection(TransferSocketContext {
            endpoint: TransferEndpoint::Browser,
            gateway_epoch: epoch.clone(),
            lease_generation: lease,
        })
        .map_err(|_| js_error("The authenticated gateway connection could not be initialized."))?;
    let permit = TransferPermit {
        transfer_id: authenticated.bootstrap.workspace_transfer_id.clone(),
        kind: TransferKindDto::WorkspaceSnapshot,
        direction: TransferDirection::GatewayToBrowser,
        consumer: TransferConsumer::WorkspaceSnapshot,
        request_id: None,
        lease_generation: lease,
        session: None,
    };
    transfers
        .borrow_mut()
        .register_permit(socket, permit, JsTransport.now_ms())
        .map_err(|_| js_error("The authenticated workspace transfer was rejected."))?;
    RUNTIME.with(|slot| {
        let mut slot = slot.borrow_mut();
        if slot.is_some() {
            return Err(js_error("The browser application is already attached."));
        }
        *slot = Some(BrowserRuntime {
            authenticated,
            current_epoch: epoch,
            current_lease: lease,
            transfers,
            stream_budget,
            socket,
            reconnecting: false,
            reconnect_bootstrap_pending: false,
            ready: false,
            application: None,
            geometry_observer: None,
            window: None,
            controller: None,
            timer: None,
        });
        Ok(())
    })
}

/// Receive one WIRE2 binary record. The registry owns bounded payload storage
/// and only hands it to the C1 adapter after the ACK has been sent.
#[wasm_bindgen]
pub fn receive_binary(input: &[u8]) -> Result<bool, JsValue> {
    if input.len() > cm_web_protocol::MAX_BINARY_MESSAGE_BYTES {
        return Err(js_error(
            "The gateway transfer record exceeds its size limit.",
        ));
    }
    let mut bytes = input.to_vec();
    let transport = Rc::new(JsTransport);
    RUNTIME.with(|slot| {
        let mut slot = slot.borrow_mut();
        let runtime = slot
            .as_mut()
            .ok_or_else(|| js_error("The authenticated browser transport is unavailable."))?;
        let now = transport.now_ms();
        let direction = TransferDirection::GatewayToBrowser;
        let header: BinaryRecordHeader = parse_binary_record(&bytes, direction)
            .map_err(|_| js_error("The gateway transfer record is invalid."))?
            .header
            .clone();
        let terminal_app = if header.kind == TransferKindDto::TerminalSnapshot {
            runtime.application.clone()
        } else {
            None
        };
        let rdp_app = if header.kind == TransferKindDto::RdpFrame {
            runtime.application.clone()
        } else {
            None
        };
        let clipboard_app = if header.kind == TransferKindDto::ClipboardText {
            runtime.application.clone()
        } else {
            None
        };
        let import_export_app = if matches!(
            header.kind,
            TransferKindDto::Import | TransferKindDto::Export
        ) {
            runtime.application.clone()
        } else {
            None
        };
        if let Some(app) = import_export_app.as_ref()
            && header.kind == TransferKindDto::Export
            && matches!(header.record_type, BinaryRecordType::Data { .. })
            && header.chunk_index == 0
            && app
                .reserve_export_payload(&header.transfer_id, header.total_bytes as usize)
                .is_err()
        {
            app.cancel_import_export();
            transport.close();
            return Err(js_error("The export staging budget is exhausted."));
        }
        if let Some(app) = terminal_app.as_ref()
            && matches!(header.record_type, BinaryRecordType::Data { .. })
            && header.chunk_index == 0
            && app
                .reserve_terminal_payload(&header.transfer_id, header.total_bytes as usize)
                .is_err()
        {
            app.close_terminal_transfers();
            transport.close();
            return Err(js_error("The terminal stream budget is exhausted."));
        }
        if let Some(app) = rdp_app.as_ref()
            && matches!(header.record_type, BinaryRecordType::Data { .. })
            && header.chunk_index == 0
            && app
                .reserve_rdp_payload(&header.transfer_id, header.total_bytes as usize)
                .is_err()
        {
            app.close_rdp_transfers();
            transport.close();
            return Err(js_error("The RDP stream budget is exhausted."));
        }
        if let Some(app) = clipboard_app.as_ref()
            && matches!(header.record_type, BinaryRecordType::Data { .. })
            && header.chunk_index == 0
            && app
                .reserve_clipboard_payload(&header.transfer_id, header.total_bytes as usize)
                .is_err()
        {
            app.cancel_clipboard_offer(&header.transfer_id);
            transport.close();
            return Err(js_error("The clipboard stream budget is exhausted."));
        }
        let progress_result = runtime.transfers.borrow_mut().receive_binary(
            runtime.socket,
            direction,
            &mut bytes,
            now,
        );
        let progress = match progress_result {
            Ok(progress) => progress,
            Err(_) => {
                if let Some(app) = terminal_app.as_ref() {
                    app.close_terminal_transfers();
                }
                if let Some(app) = rdp_app.as_ref() {
                    app.close_rdp_transfers();
                    transport.close();
                }
                return Err(js_error("The gateway transfer could not be accepted."));
            }
        };
        if progress == TransferProgress::Cancelled
            && let Some(app) = terminal_app.as_ref()
        {
            app.cancel_terminal_surface(&header.transfer_id);
        }
        if progress == TransferProgress::Cancelled
            && let Some(app) = rdp_app.as_ref()
        {
            app.cancel_rdp_surface(&header.transfer_id);
        }
        if progress == TransferProgress::Cancelled
            && let Some(app) = clipboard_app.as_ref()
        {
            app.cancel_clipboard_offer(&header.transfer_id);
        }
        if progress == TransferProgress::Acknowledged
            && header.kind == TransferKindDto::Import
            && let Some(app) = import_export_app.as_ref()
        {
            app.import_upload_acked(&header.transfer_id)
                .map_err(|_| js_error("The import upload acknowledgement is stale."))?;
            return Ok(false);
        }
        if progress == TransferProgress::Cancelled
            && matches!(
                header.kind,
                TransferKindDto::Import | TransferKindDto::Export
            )
            && let Some(app) = import_export_app.as_ref()
        {
            app.clear_import_export();
        }
        if progress != TransferProgress::AckRequired {
            return Ok(false);
        }
        if progress == TransferProgress::AckRequired {
            let mut clipboard_session = None;
            if header.kind == TransferKindDto::RdpFrame {
                let app = runtime
                    .application
                    .as_ref()
                    .ok_or_else(|| js_error("An RDP surface arrived before the workspace."))?;
                let (session, announcement) =
                    app.rdp_surface_binding(&header.transfer_id).map_err(|_| {
                        app.close_rdp_transfers();
                        transport.close();
                        js_error("The RDP surface binding is stale.")
                    })?;
                let baseline = app.rdp_baseline(&session.session_id);
                let expected_dimensions =
                    app.rdp_dimensions(&session.session_id, session.generation);
                let epoch = runtime.current_epoch.clone();
                let lease = runtime.current_lease;
                let inspected = runtime.transfers.borrow().inspect_rdp_surface(
                    runtime.socket,
                    &header.transfer_id,
                    &epoch,
                    lease,
                    &session,
                    now,
                    |payload, _| parse_rdp_frame(payload).map(|frame| frame.header()),
                );
                let parsed_header = match inspected {
                    Ok(Ok(header)) => header,
                    _ => {
                        reject_rdp_or_close(
                            app,
                            &header.transfer_id,
                            RdpResyncReasonDto::DecodeFailure,
                            transport.as_ref(),
                        )?;
                        return Ok(false);
                    }
                };
                if let Err(error) = crate::browser_application::validate_rdp_frame_header(
                    parsed_header,
                    &announcement,
                    baseline.clone(),
                    expected_dimensions,
                ) {
                    let reason = match error {
                        crate::browser_application::RdpHeaderError::BaselineMismatch => {
                            RdpResyncReasonDto::BaselineMismatch
                        }
                        crate::browser_application::RdpHeaderError::AnnouncementMismatch => {
                            RdpResyncReasonDto::DecodeFailure
                        }
                    };
                    reject_rdp_or_close(app, &header.transfer_id, reason, transport.as_ref())?;
                    return Ok(false);
                }
                let decode_reservation =
                    match app.reserve_rdp_decode(parsed_header.width, parsed_header.height) {
                        Ok(reservation) => reservation,
                        Err(_) => {
                            app.close_rdp_transfers();
                            transport.close();
                            return Err(js_error("The RDP decode budget is exhausted."));
                        }
                    };
                let decoded = runtime.transfers.borrow().inspect_rdp_surface(
                    runtime.socket,
                    &header.transfer_id,
                    &epoch,
                    lease,
                    &session,
                    transport.now_ms(),
                    |payload, capacity| {
                        crate::browser_application::decode_rdp_frame(
                            payload,
                            &announcement,
                            baseline,
                            expected_dimensions,
                        )
                        .map(|frame| (frame, capacity))
                    },
                );
                let (frame, raw_capacity) = match decoded {
                    Ok(Ok(decoded)) => decoded,
                    Ok(Err(error)) => {
                        let reason = match error {
                            crate::browser_application::RdpDecodeError::Header(
                                crate::browser_application::RdpHeaderError::BaselineMismatch,
                            ) => RdpResyncReasonDto::BaselineMismatch,
                            _ => RdpResyncReasonDto::DecodeFailure,
                        };
                        reject_rdp_or_close(app, &header.transfer_id, reason, transport.as_ref())?;
                        return Ok(false);
                    }
                    Err(_) => {
                        app.close_rdp_transfers();
                        transport.close();
                        return Err(js_error("The RDP surface is not valid for this session."));
                    }
                };
                if app
                    .complete_rdp_surface(
                        &header.transfer_id,
                        Arc::new(frame),
                        raw_capacity,
                        decode_reservation,
                    )
                    .is_err()
                {
                    app.close_rdp_transfers();
                    transport.close();
                    return Err(js_error("The RDP surface could not be presented."));
                }
                return Ok(true);
            }
            if header.kind == TransferKindDto::TerminalSnapshot {
                let app = runtime
                    .application
                    .as_ref()
                    .ok_or_else(|| js_error("A terminal surface arrived before the workspace."))?;
                let session = app
                    .terminal_surface_binding(&header.transfer_id)
                    .map_err(|_| {
                        app.close_terminal_transfers();
                        transport.close();
                        js_error("The terminal surface binding is stale.")
                    })?;
                let mut decode_reservation = match app.reserve_terminal_decode() {
                    Ok(reservation) => reservation,
                    Err(_) => {
                        app.close_terminal_transfers();
                        transport.close();
                        return Err(js_error("The terminal decode budget is exhausted."));
                    }
                };
                let decoded_result = runtime.transfers.borrow().inspect_terminal_surface(
                    runtime.socket,
                    &header.transfer_id,
                    &runtime.current_epoch,
                    runtime.current_lease,
                    &session,
                    now,
                    |bytes, raw_capacity| {
                        crate::terminal_mapping::decode_grid_snapshot(bytes).map(
                            |(snapshot, decoded_capacity)| {
                                (snapshot, raw_capacity, decoded_capacity)
                            },
                        )
                    },
                );
                let decoded = match decoded_result {
                    Ok(Ok(decoded)) => decoded,
                    Ok(Err(_)) => {
                        app.close_terminal_transfers();
                        transport.close();
                        return Err(js_error("The terminal surface snapshot is malformed."));
                    }
                    Err(_) => {
                        app.close_terminal_transfers();
                        transport.close();
                        return Err(js_error(
                            "The terminal surface is not valid for this session.",
                        ));
                    }
                };
                let (snapshot, raw_capacity, decoded_capacity) = decoded;
                let decoded_and_presented_owner = decoded_capacity
                    .checked_add(crate::browser_application::PRESENTED_TERMINAL_OWNER_BYTES);
                if decoded_and_presented_owner
                    .and_then(|bytes| decode_reservation.reconcile(bytes).ok())
                    .is_none()
                {
                    app.close_terminal_transfers();
                    transport.close();
                    return Err(js_error("The terminal decode budget is exhausted."));
                }
                let decoded_credit = decode_reservation.commit();
                if app
                    .complete_terminal_surface(
                        &header.transfer_id,
                        Arc::new(snapshot),
                        raw_capacity,
                        decoded_credit,
                    )
                    .is_err()
                {
                    transport.close();
                    app.close_terminal_transfers();
                    return Err(js_error("The terminal surface could not be presented."));
                }
                return Ok(true);
            }
            if header.kind == TransferKindDto::ClipboardText {
                let app = runtime
                    .application
                    .as_ref()
                    .ok_or_else(|| js_error("A clipboard offer arrived before the workspace."))?;
                let session = app
                    .clipboard_offer_binding(&header.transfer_id)
                    .map_err(|_| {
                        app.cancel_clipboard_offer(&header.transfer_id);
                        transport.close();
                        js_error("The clipboard offer binding is stale.")
                    })?;
                clipboard_session = Some(session.clone());
                let installed = runtime.transfers.borrow().inspect_clipboard_offer(
                    runtime.socket,
                    &header.transfer_id,
                    &runtime.current_epoch,
                    runtime.current_lease,
                    &session,
                    now,
                    |payload, _capacity| {
                        app.complete_clipboard_offer(&header.transfer_id, payload)
                            .map_err(|_| cm_web_protocol::TransferError::ProtocolViolation)
                    },
                );
                if installed.is_err() {
                    app.cancel_clipboard_offer(&header.transfer_id);
                    transport.close();
                    return Err(js_error("The clipboard offer could not be retained."));
                }
            }
            let mut registry = runtime.transfers.borrow_mut();
            let prepare_now_ms = transport.now_ms();
            let ack = registry
                .prepare_ack(runtime.socket, header.transfer_id.clone(), prepare_now_ms)
                .map_err(|_| {
                    js_error("The gateway transfer acknowledgement could not be prepared.")
                })?;
            if !transport.send_binary(registry.outbound_record_bytes(&ack)) {
                return Err(js_error(
                    "The gateway transfer acknowledgement could not be sent.",
                ));
            }
            let sent_now_ms = transport.now_ms();
            registry
                .outbound_record_sent(ack, sent_now_ms)
                .map_err(|_| js_error("The gateway transfer acknowledgement failed."))?;
            let completed = registry
                .acknowledge_received(runtime.socket, header.transfer_id.clone(), sent_now_ms)
                .map_err(|_| js_error("The gateway transfer handoff failed."))?;
            if header.kind == TransferKindDto::ClipboardText {
                let session = clipboard_session.as_ref().ok_or_else(|| {
                    js_error("The clipboard offer handoff has no exact session binding.")
                })?;
                drop(
                    crate::browser_application::validate_remote_clipboard_offer_handoff(
                        &registry,
                        completed,
                        &header.transfer_id,
                        session,
                    )
                    .map_err(|_| js_error("The clipboard offer handoff authority changed."))?,
                );
                // The clipboard offer was already retained before ACK. Its
                // completed transfer must not enter workspace snapshot routing.
                return Ok(runtime.application.is_some());
            }
            let validated = registry
                .validate_completed(completed, None)
                .map_err(|_| js_error("The gateway transfer authority changed."))?;
            drop(registry);
            if runtime.reconnecting {
                if validated.transfer_id() != &runtime.authenticated.bootstrap.workspace_transfer_id
                    || validated.kind() != TransferKindDto::WorkspaceSnapshot
                    || validated.consumer() != TransferConsumer::WorkspaceSnapshot
                    || validated.request_id().is_some()
                {
                    return Err(js_error(
                        "The reconnect workspace transfer did not match its permit.",
                    ));
                }
                let snapshot: cm_web_protocol::WorkspaceSnapshotPayload =
                    parse_strict(validated.as_bytes())
                        .map_err(|_| js_error("The gateway workspace snapshot is invalid."))?;
                let mut generated_ids = Vec::new();
                let mut bootstrap = application_mapping::bootstrap(
                    &runtime.authenticated.bootstrap,
                    snapshot,
                    &mut generated_ids,
                )
                .map_err(|_| js_error("The gateway workspace snapshot is invalid."))?;
                let app = runtime.application.as_ref().ok_or_else(|| {
                    js_error("The authenticated browser application is unavailable.")
                })?;
                let previous_ids = app.current_session_ids();
                let mut next_id = previous_ids
                    .values()
                    .map(|(id, _)| id.0)
                    .max()
                    .unwrap_or(0)
                    .saturating_add(1);
                let mut session_ids = HashMap::with_capacity(generated_ids.len());
                for (index, (wire_id, _)) in generated_ids.into_iter().enumerate() {
                    let Some(wire_session) = runtime
                        .authenticated
                        .bootstrap
                        .sessions
                        .iter()
                        .find(|session| session.id == wire_id)
                    else {
                        return Err(js_error("The authenticated session roster is invalid."));
                    };
                    let generation = wire_session.generation.0;
                    let local_id = previous_ids
                        .get(&wire_id)
                        .filter(|(_, old_generation)| *old_generation == generation)
                        .map(|(id, _)| *id)
                        .unwrap_or_else(|| {
                            let id = cm_core::SessionId(next_id);
                            next_id = next_id.saturating_add(1);
                            id
                        });
                    let Some(session) = bootstrap.sessions.get_mut(index) else {
                        return Err(js_error("The gateway workspace snapshot is invalid."));
                    };
                    session.id = local_id;
                    session_ids.insert(wire_id, (local_id, generation));
                }
                let rdp_session_ids = runtime
                    .authenticated
                    .bootstrap
                    .sessions
                    .iter()
                    .filter(|session| session.kind == cm_web_protocol::SessionKindDto::Rdp)
                    .map(|session| session.id.clone())
                    .collect();
                let local_terminal_available = bootstrap
                    .capabilities
                    .contains(&cm_core::application::Capability::GatewayTerminal);
                app.reset_for_reconnect(
                    bootstrap,
                    session_ids,
                    rdp_session_ids,
                    runtime.current_epoch.clone(),
                    runtime.current_lease,
                    runtime.socket,
                )
                .map_err(|_| {
                    js_error(
                        "The browser application could not rebind to the authenticated workspace.",
                    )
                })?;
                if let Some(controller) = runtime.controller.as_mut() {
                    controller
                        .request_bootstrap()
                        .map_err(|_| js_error("The refreshed workspace could not be installed."))?;
                }
                if let Some(window) = runtime.window.as_ref() {
                    window.set_local_terminal_available(local_terminal_available);
                }
                runtime.reconnecting = false;
                runtime.reconnect_bootstrap_pending = true;
                runtime.ready = false;
                return Ok(true);
            }
            if header.kind == TransferKindDto::Export {
                let app = runtime
                    .application
                    .as_ref()
                    .ok_or_else(|| js_error("An export arrived before the workspace."))?;
                app.complete_export_transfer(validated)
                    .map_err(|_| js_error("The export transfer is stale or invalid."))?;
                return Ok(true);
            }
            if runtime.application.is_none() {
                if validated.transfer_id() != &runtime.authenticated.bootstrap.workspace_transfer_id
                    || validated.kind() != TransferKindDto::WorkspaceSnapshot
                    || validated.consumer() != TransferConsumer::WorkspaceSnapshot
                    || validated.request_id().is_some()
                {
                    return Err(js_error(
                        "The initial workspace transfer did not match its permit.",
                    ));
                }
                let snapshot: cm_web_protocol::WorkspaceSnapshotPayload =
                    parse_strict(validated.as_bytes())
                        .map_err(|_| js_error("The gateway workspace snapshot is invalid."))?;
                let mut session_ids = Vec::new();
                let bootstrap = application_mapping::bootstrap(
                    &runtime.authenticated.bootstrap,
                    snapshot,
                    &mut session_ids,
                )
                .map_err(|_| js_error("The gateway workspace snapshot is invalid."))?;
                let session_ids = runtime
                    .authenticated
                    .bootstrap
                    .sessions
                    .iter()
                    .zip(session_ids)
                    .map(|(wire, (id, session))| (id, (session, wire.generation.0)))
                    .collect::<HashMap<_, _>>();
                let rdp_session_ids = runtime
                    .authenticated
                    .bootstrap
                    .sessions
                    .iter()
                    .filter(|session| session.kind == cm_web_protocol::SessionKindDto::Rdp)
                    .map(|session| session.id.clone())
                    .collect();
                let local_terminal_available = bootstrap
                    .capabilities
                    .contains(&cm_core::application::Capability::GatewayTerminal);
                let app = BrowserApplication::new(
                    bootstrap,
                    session_ids,
                    rdp_session_ids,
                    runtime.authenticated.bootstrap.gateway_epoch.clone(),
                    runtime.authenticated.bootstrap.lease_generation.0,
                    transport,
                    runtime.transfers.clone(),
                    runtime.socket,
                    runtime.stream_budget.clone(),
                );
                let latest_geometry = Rc::new(RefCell::new(HashMap::new()));
                let resize_pending = Rc::new(Cell::new(false));
                let pending_signal = resize_pending.clone();
                let resize_callback =
                    wasm_bindgen::closure::Closure::wrap(Box::new(move |_dpr: f64| {
                        pending_signal.set(true);
                    })
                        as Box<dyn FnMut(f64)>);
                let geometry_observer = Rc::new(BrowserRdpGeometryObserver {
                    latest: latest_geometry.clone(),
                    callback: resize_callback,
                    application: app.clone(),
                });
                let clipboard_adapter: Rc<dyn cm_ui::BrowserClipboardGesturePort> =
                    Rc::new(BrowserClipboardAdapter {
                        application: app.clone(),
                        observer: Rc::new(RefCell::new(None)),
                    });
                let import_export_adapter: Rc<dyn cm_ui::BrowserImportExportPort> =
                    Rc::new(BrowserImportExportAdapter {
                        application: app.clone(),
                        picker: Rc::new(RefCell::new(None)),
                    });
                let window =
                    Rc::new(AppWindow::new().map_err(|_| {
                        js_error("The browser workspace window could not be created.")
                    })?);
                let controller = attach_application_ui(
                    &window,
                    CommonApplicationUiConfig {
                        application: app.clone() as Rc<dyn Application>,
                        native_local_terminal_available: false,
                        terminal_presentation_observer: app.clone()
                            as Rc<dyn cm_ui::TerminalPresentationObserver>,
                        rdp_presentation_observer: app.clone()
                            as Rc<dyn cm_ui::RdpPresentationObserver>,
                        rdp_geometry_observer: Some(
                            geometry_observer.clone() as Rc<dyn cm_ui::RdpGeometryObserver>
                        ),
                        browser_clipboard: Some(clipboard_adapter),
                        browser_import_export: Some(import_export_adapter),
                        stream_staging_budget: runtime.stream_budget.clone(),
                        build_identity: BuildIdentity {
                            version: env!("CARGO_PKG_VERSION").to_owned(),
                            details: format!("Browser build {}", &BUILD_ID[..12]),
                        },
                    },
                )
                .map_err(|_| js_error("The common workspace controller could not be attached."))?;
                // Set the authenticated GatewayTerminal snapshot after attach
                // (which records the native-shell source) and before showing.
                window.set_local_terminal_available(local_terminal_available);
                window
                    .show()
                    .map_err(|_| js_error("The browser workspace window could not be shown."))?;
                let timer = Timer::default();
                let resize_app = app.clone();
                let sampled_dpr = Rc::new(Cell::new(0.0));
                let sampled_dpr_tick = sampled_dpr.clone();
                timer.start(TimerMode::Repeated, Duration::from_millis(16), move || {
                    let dpr = window_device_pixel_ratio();
                    if resize_pending.replace(false) || sampled_dpr_tick.get() != dpr {
                        sampled_dpr_tick.set(dpr);
                        let geometries: Vec<_> =
                            latest_geometry.borrow().values().copied().collect();
                        for (session_id, generation, x, y, width, height) in geometries {
                            resize_app.observe_rdp_surface_geometry(
                                session_id,
                                generation,
                                RdpSurfaceGeometry {
                                    css_x: x as f64,
                                    css_y: y as f64,
                                    css_width: width as f64,
                                    css_height: height as f64,
                                    dpr,
                                },
                            );
                        }
                    }
                    RUNTIME.with(|slot| {
                        if let Some(runtime) = slot.borrow_mut().as_mut() {
                            if let Some(controller) = runtime.controller.as_mut() {
                                controller.poll();
                            }
                            let presentation_ready = runtime
                                .application
                                .as_ref()
                                .zip(runtime.controller.as_ref())
                                .is_some_and(|(app, controller)| {
                                    controller.bootstrap_completed() && app.surfaces_presented()
                                });
                            if runtime.reconnect_bootstrap_pending && presentation_ready {
                                runtime.reconnect_bootstrap_pending = false;
                                runtime.ready = true;
                            }
                            if let Some(app) = runtime.application.as_ref() {
                                app.expire_secret_uploads(JsTransport.now_ms());
                                app.expire_clipboard(JsTransport.now_ms());
                                app.expire_import_export(JsTransport.now_ms());
                            }
                            let expired =
                                runtime.transfers.borrow_mut().expire(JsTransport.now_ms());
                            if !expired.is_empty() {
                                if let Some(app) = runtime.application.as_ref() {
                                    app.close_terminal_transfers();
                                    app.close_rdp_transfers();
                                }
                                web_sys_close_socket();
                            } else if runtime.application.as_ref().is_some_and(|app| {
                                app.expire_rdp_presentations(JsTransport.now_ms()).is_err()
                            }) {
                                web_sys_close_socket();
                            }
                        }
                    });
                });
                runtime.application = Some(app);
                runtime.geometry_observer = Some(geometry_observer);
                runtime.window = Some(window);
                runtime.controller = Some(controller);
                runtime.timer = Some(timer);
                runtime.reconnect_bootstrap_pending = true;
                return Ok(true);
            }
            runtime
                .application
                .as_ref()
                .expect("application is mounted")
                .complete_workspace_transfer(validated)
                .map_err(|_| js_error("The refreshed workspace snapshot is invalid."))?;
        }
        Ok(runtime.application.is_some())
    })
}

/// Start Slint after the JS message callback reveals the canvas. Winit uses a
/// deliberate exception to hand control to its browser event pump.
#[wasm_bindgen]
pub fn start_event_loop() -> Result<(), JsValue> {
    let should_start = EVENT_LOOP_STARTED.with(|started| {
        if started.get() {
            false
        } else {
            started.set(true);
            true
        }
    });
    if should_start {
        slint::run_event_loop()
            .map_err(|_| js_error("The browser workspace event loop could not start."))?;
    }
    Ok(())
}

#[wasm_bindgen]
pub fn receive_text(input: &str) -> Result<(), JsValue> {
    if input.len() > cm_web_protocol::MAX_CONTROL_JSON_BYTES {
        return Err(js_error(
            "The gateway control message exceeds its size limit.",
        ));
    }
    let notification = parse_notification(input.as_bytes()).ok();
    RUNTIME.with(|slot| {
        let mut slot = slot.borrow_mut();
        let runtime = slot
            .as_mut()
            .ok_or_else(|| js_error("The authenticated browser transport is unavailable."))?;
        if runtime.reconnecting {
            return Err(js_error(
                "The reconnect workspace snapshot has not arrived yet.",
            ));
        }
        if let Some(envelope) = notification {
            if envelope.gateway_epoch != runtime.current_epoch
                || envelope.lease_generation.0 < runtime.current_lease
            {
                web_sys_close_socket();
                return Err(js_error(
                    "Gateway authority changed; reconnect to continue.",
                ));
            }
            match &envelope.notification {
                NotificationDto::ApplicationFailure { .. } => {
                    web_sys_close_socket();
                    return Err(js_error("The gateway application became unavailable."));
                }
                NotificationDto::ControlChanged { .. } if runtime.application.is_none() => {
                    web_sys_close_socket();
                    return Err(js_error(
                        "Gateway control changed during startup; reconnect to continue.",
                    ));
                }
                _ => {}
            }
            let context = TransferSocketContext {
                endpoint: TransferEndpoint::Browser,
                gateway_epoch: envelope.gateway_epoch.clone(),
                lease_generation: envelope.lease_generation.0,
            };
            runtime
                .transfers
                .borrow_mut()
                .update_context(runtime.socket, context, JsTransport.now_ms())
                .map_err(|_| js_error("Gateway authority changed; reconnect to continue."))?;
            runtime.current_epoch = envelope.gateway_epoch.clone();
            runtime.current_lease = envelope.lease_generation.0;
            if let Some(app) = runtime.application.as_ref() {
                app.receive_text(input.as_bytes())
                    .map_err(|_| js_error("The gateway control message is invalid."))?;
            }
            return Ok(());
        }
        let app = runtime
            .application
            .as_ref()
            .ok_or_else(|| js_error("The authenticated workspace is not ready."))?;
        app.receive_text(input.as_bytes())
            .map_err(|_| js_error("The gateway control message is invalid."))
    })
}

#[wasm_bindgen]
pub fn socket_closed() {
    RUNTIME.with(|slot| {
        if let Some(runtime) = slot.borrow_mut().take() {
            let _ = runtime
                .transfers
                .borrow_mut()
                .close_connection(runtime.socket, JsTransport.now_ms());
        }
    });
}

#[wasm_bindgen]
pub fn socket_lost() -> Result<(), JsValue> {
    RUNTIME.with(|slot| {
        let mut slot = slot.borrow_mut();
        let runtime = slot
            .as_mut()
            .ok_or_else(|| js_error("The browser application is unavailable."))?;
        if !runtime.reconnecting {
            if let Some(app) = runtime.application.as_ref() {
                app.suspend_for_reconnect();
            }
            if let Some(controller) = runtime.controller.as_mut() {
                controller.suspend_for_reconnect();
            }
        }
        // Every lost socket must be fenced, including a replacement socket
        // that drops before its workspace snapshot is installed. Suspending
        // the UI is idempotent and only runs once per recovery attempt.
        let _ = runtime
            .transfers
            .borrow_mut()
            .close_connection(runtime.socket, JsTransport.now_ms());
        runtime.reconnecting = true;
        runtime.reconnect_bootstrap_pending = false;
        runtime.ready = false;
        Ok(())
    })
}

#[wasm_bindgen]
pub fn begin_reconnect(message: &str) -> Result<(), JsValue> {
    if message.len() > cm_web_protocol::MAX_CONTROL_JSON_BYTES {
        return Err(js_error("The authenticated gateway response is too large."));
    }
    let authenticated = parse_authenticated(message.as_bytes())
        .map_err(|_| js_error("The authenticated gateway response is invalid."))?;
    if authenticated.bootstrap.build_id.as_str() != BUILD_ID {
        return Err(js_error(
            "Browser and gateway builds differ; reload the application.",
        ));
    }
    let epoch = authenticated.bootstrap.gateway_epoch.clone();
    let lease = authenticated.bootstrap.lease_generation.0;
    RUNTIME.with(|slot| {
        let mut slot = slot.borrow_mut();
        let runtime = slot
            .as_mut()
            .ok_or_else(|| js_error("The browser application is unavailable."))?;
        if !runtime.reconnecting || runtime.application.is_none() {
            return Err(js_error(
                "The browser transport is not waiting to reconnect.",
            ));
        }
        *runtime.transfers.borrow_mut() = TransferRegistry::default();
        let socket = runtime
            .transfers
            .borrow_mut()
            .open_connection(TransferSocketContext {
                endpoint: TransferEndpoint::Browser,
                gateway_epoch: epoch.clone(),
                lease_generation: lease,
            })
            .map_err(|_| {
                js_error("The authenticated gateway connection could not be initialized.")
            })?;
        let permit = TransferPermit {
            transfer_id: authenticated.bootstrap.workspace_transfer_id.clone(),
            kind: TransferKindDto::WorkspaceSnapshot,
            direction: TransferDirection::GatewayToBrowser,
            consumer: TransferConsumer::WorkspaceSnapshot,
            request_id: None,
            lease_generation: lease,
            session: None,
        };
        runtime
            .transfers
            .borrow_mut()
            .register_permit(socket, permit, JsTransport.now_ms())
            .map_err(|_| js_error("The authenticated workspace transfer was rejected."))?;
        runtime.socket = socket;
        runtime.current_epoch = epoch;
        runtime.current_lease = lease;
        runtime.authenticated = authenticated;
        runtime.reconnect_bootstrap_pending = false;
        runtime.ready = false;
        Ok(())
    })
}

#[wasm_bindgen]
pub fn reconnect_ready() -> bool {
    RUNTIME.with(|slot| slot.borrow().as_ref().is_some_and(|runtime| runtime.ready))
}

/// Browser stream staging charged by the authenticated WebSocket runtime.
/// `None` means there is no live runtime; `Some(0)` is a live, idle runtime.
#[wasm_bindgen]
pub fn browser_staging_peak_bytes() -> Option<u32> {
    RUNTIME.with(|slot| {
        let runtime = slot.borrow();
        let budget = &runtime.as_ref()?.stream_budget;
        staging_bytes_u32(budget.peak_bytes())
    })
}

/// Current browser stream staging charged by the authenticated WebSocket
/// runtime. `None` means there is no live runtime; `Some(0)` is idle.
#[wasm_bindgen]
pub fn browser_staging_used_bytes() -> Option<u32> {
    RUNTIME.with(|slot| {
        let runtime = slot.borrow();
        let budget = &runtime.as_ref()?.stream_budget;
        staging_bytes_u32(budget.used_bytes())
    })
}

/// Enable the bounded, opt-in RDP surface geometry diagnostic.
#[wasm_bindgen]
pub fn browser_rdp_geometry_diagnostic_enable(enabled: bool) {
    RUNTIME.with(|slot| {
        let runtime = slot.borrow();
        if let Some(application) = runtime
            .as_ref()
            .and_then(|runtime| runtime.application.as_ref())
        {
            application.set_rdp_geometry_diagnostic_enabled(enabled);
        }
        if enabled
            && let Some(observer) = runtime
                .as_ref()
                .and_then(|runtime| runtime.geometry_observer.as_ref())
        {
            observer.request_sample();
        }
    });
}

/// Return only the latest active, presented RDP surface geometry scalars.
#[wasm_bindgen]
pub fn browser_rdp_geometry_diagnostic() -> Option<JsValue> {
    RUNTIME.with(|slot| {
        let runtime = slot.borrow();
        let diagnostic = runtime
            .as_ref()?
            .application
            .as_ref()?
            .rdp_geometry_diagnostic()?;
        Some(make_rdp_geometry_diagnostic(
            &diagnostic.session_id,
            &diagnostic.generation,
            diagnostic.css_x,
            diagnostic.css_y,
            diagnostic.css_width,
            diagnostic.css_height,
            diagnostic.dpr,
            &diagnostic.epoch,
            &diagnostic.sequence,
            diagnostic.width,
            diagnostic.height,
        ))
    })
}

#[cfg(test)]
mod staging_budget_export_tests {
    use super::{browser_staging_peak_bytes, browser_staging_used_bytes, staging_bytes_u32};

    #[test]
    fn browser_budget_fits_the_exported_scalar_and_conversion_is_checked() {
        assert_eq!(browser_staging_peak_bytes(), None);
        assert_eq!(browser_staging_used_bytes(), None);
        assert_eq!(
            staging_bytes_u32(cm_core::BROWSER_STREAM_PATH_BUDGET_BYTES),
            Some(128 * 1024 * 1024)
        );
        assert_eq!(staging_bytes_u32(u32::MAX as usize), Some(u32::MAX));
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn conversion_rejects_values_above_u32() {
        assert_eq!(staging_bytes_u32(u64::from(u32::MAX) as usize + 1), None);
    }
}

#[wasm_bindgen(
    inline_js = "export function close_socket() { const s=globalThis.__conmanWireSocket; try{s?.close(4008)}catch{} delete globalThis.__conmanWireSocket; }"
)]
extern "C" {
    #[wasm_bindgen(js_name = close_socket)]
    fn web_sys_close_socket();
}
