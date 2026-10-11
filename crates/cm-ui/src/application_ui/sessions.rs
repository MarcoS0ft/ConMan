//! Single-tab terminal presentation backed only by the common Application port.
//! Native `Session` objects remain owned by their service; this module retains
//! only the generation-scoped identity, latest grid, and UI renderer.
use std::sync::atomic::AtomicIsize;
#[cfg(not(target_arch = "wasm32"))]
use std::time::{Duration as LocalDuration, Instant as LocalInstant};
use std::{alloc::Layout, collections::HashMap, rc::Rc, sync::Arc};
#[cfg(target_arch = "wasm32")]
use web_time::{Duration as LocalDuration, Instant as LocalInstant};

use cm_core::{
    ConnectionId, ConnectionKind, FrameUpdate, RdpInputEvent, Secret, StagingCredit,
    StreamStagingBudget, StreamStagingBudgetError,
    application::{
        AppCommand, AppError, AppNotification, AppResult, ChallengeId, ChallengeKind,
        ChallengeResponse, RequestId, SessionId, SessionTarget,
    },
    terminal::{GridSnapshot, TerminalSize},
};
use slint::{
    ComponentHandle, Image, Model, ModelRc, Rgba8Pixel, SharedPixelBuffer, SharedString, VecModel,
};

use crate::{AppWindow, KbdPromptRow, TabItem, TerminalRenderer, TerminalTheme};

use super::state::SharedUiState;

const TAB_ROW_ID: i32 = 1;
const INITIAL_SIZE: TerminalSize = TerminalSize { cols: 80, rows: 24 };
const MAX_TERMINAL_COLS: u16 = 512;
const MAX_TERMINAL_ROWS: u16 = 256;
const MAX_RDP_FRAME_WIDTH: u16 = 1920;
const MAX_RDP_FRAME_HEIGHT: u16 = 1080;

#[repr(C)]
struct SharedVectorHeaderLayout {
    refcount: AtomicIsize,
    size: usize,
    capacity: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SessionKey {
    id: SessionId,
    generation: u64,
}

#[derive(Debug)]
struct SessionView {
    key: SessionKey,
    kind: ConnectionKind,
    status: String,
    renderer: TerminalRenderer,
    latest: Option<Arc<GridSnapshot>>,
    frame: Option<PresentedFrame>,
    rdp_frame: Option<RdpPresentedFrame>,
    // While pending, identifies the most recently submitted resize intent.
    latest_resize_request: Option<RequestId>,
    // Monotonic request watermark for the grid last accepted by the service.
    last_accepted_resize_request: Option<RequestId>,
    size: TerminalSize,
    target_pixels: (u32, u32),
    requested_viewport: u32,
    surface_valid: bool,
}

#[derive(Debug)]
struct RdpPresentedFrame {
    source: Arc<FrameUpdate>,
    rendered: PresentedFrame,
}

#[derive(Debug)]
struct PresentedFrame {
    image: Image,
    // Keeps the shared path charge alive for the frame alias held by AppWindow.
    _credit: StagingCredit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FrameRenderError {
    InvalidDimensions,
    Budget(StreamStagingBudgetError),
}

fn shared_pixel_buffer_allocation_bytes(width: u32, height: u32) -> Option<usize> {
    // Slint 1.17.0's SharedPixelBuffer::new collects an exact-size iterator
    // into SharedVector. Its capacity is therefore width*height; SharedVector
    // allocates a header plus that element array. Model the pinned header as
    // its three usize fields, and include Layout's trailing alignment padding.
    let pixels = usize::try_from(width.max(1))
        .ok()?
        .checked_mul(usize::try_from(height.max(1)).ok()?)?;
    let pixel_array = Layout::array::<Rgba8Pixel>(pixels).ok()?;
    Layout::new::<SharedVectorHeaderLayout>()
        .extend(pixel_array)
        .ok()
        .map(|(layout, _)| layout.pad_to_align().size())
}

fn checked_natural_pixel_size(
    renderer: &TerminalRenderer,
    size: TerminalSize,
) -> Option<(u32, u32)> {
    let metrics = renderer.cell_metrics();
    Some((
        u32::from(size.cols).checked_mul(metrics.cell_w)?,
        u32::from(size.rows).checked_mul(metrics.cell_h)?,
    ))
}

fn render_reserved_frame(
    budget: &StreamStagingBudget,
    target: (u32, u32),
    render: impl FnOnce() -> SharedPixelBuffer<Rgba8Pixel>,
) -> Result<PresentedFrame, FrameRenderError> {
    let reservation_bytes = shared_pixel_buffer_allocation_bytes(target.0, target.1)
        .ok_or(FrameRenderError::InvalidDimensions)?;
    let mut reservation = budget
        .try_reserve(reservation_bytes)
        .map_err(FrameRenderError::Budget)?;
    let pixels = render();
    if (pixels.width(), pixels.height()) != (target.0.max(1), target.1.max(1)) {
        return Err(FrameRenderError::InvalidDimensions);
    }
    // Slint exposes the initialized byte length but not Vec capacity. For this
    // pinned constructor the source-level exact-size SharedVector layout above
    // is the stronger capacity bound; byte length is still checked against it.
    let byte_len = pixels.as_bytes().len();
    let expected_pixel_bytes = usize::try_from(pixels.width())
        .ok()
        .and_then(|width| {
            usize::try_from(pixels.height())
                .ok()
                .and_then(|height| width.checked_mul(height))
        })
        .and_then(|count| count.checked_mul(std::mem::size_of::<Rgba8Pixel>()))
        .ok_or(FrameRenderError::InvalidDimensions)?;
    if byte_len != expected_pixel_bytes {
        return Err(FrameRenderError::InvalidDimensions);
    }
    let actual_allocation = shared_pixel_buffer_allocation_bytes(pixels.width(), pixels.height())
        .ok_or(FrameRenderError::InvalidDimensions)?;
    reservation
        .reconcile(actual_allocation)
        .map_err(FrameRenderError::Budget)?;
    Ok(PresentedFrame {
        image: Image::from_rgba8(pixels),
        _credit: reservation.commit(),
    })
}

fn render_rdp_frame(
    frame: &FrameUpdate,
    budget: &StreamStagingBudget,
) -> Result<PresentedFrame, FrameRenderError> {
    if frame.width == 0
        || frame.height == 0
        || frame.width > MAX_RDP_FRAME_WIDTH
        || frame.height > MAX_RDP_FRAME_HEIGHT
    {
        return Err(FrameRenderError::InvalidDimensions);
    }
    let width = u32::from(frame.width);
    let height = u32::from(frame.height);
    let expected_len = usize::try_from(width)
        .ok()
        .and_then(|w| usize::try_from(height).ok().and_then(|h| w.checked_mul(h)))
        .and_then(|pixels| pixels.checked_mul(4))
        .ok_or(FrameRenderError::InvalidDimensions)?;
    if frame.rgba.len() != expected_len {
        return Err(FrameRenderError::InvalidDimensions);
    }
    render_reserved_frame(budget, (width, height), || {
        let mut pixels = SharedPixelBuffer::<Rgba8Pixel>::new(width, height);
        for (dst, src) in pixels
            .make_mut_bytes()
            .chunks_exact_mut(4)
            .zip(frame.rgba.chunks_exact(4))
        {
            dst[..3].copy_from_slice(&src[..3]);
            dst[3] = 0xff;
        }
        pixels
    })
}

#[derive(Debug)]
struct ChallengeState {
    id: ChallengeId,
    session: SessionKey,
    deadline: LocalInstant,
    kind: ChallengeUiKind,
    response_submitted: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChallengeUiKind {
    SshHost,
    RdpCertificate,
    KeyboardInteractive,
}

#[derive(Debug)]
enum SessionAction {
    Open { title: String, kind: ConnectionKind },
    Close(SessionKey),
    Input(SessionKey),
    Resize(SessionKey, TerminalSize),
    Viewport(SessionKey, u32),
    Respond(SessionKey, ChallengeId),
}

#[derive(Default, Debug)]
pub(crate) struct SessionUiState {
    current: Option<SessionView>,
    challenge: Option<ChallengeState>,
    pending: HashMap<RequestId, SessionAction>,
    rdp_pointer_capture: Option<RdpPointerCapture>,
}

pub(super) fn connected_rdp_clipboard_key(
    shared: &SharedUiState,
) -> Option<super::BrowserClipboardSessionKey> {
    let state = shared.borrow();
    let view = state
        .sessions
        .current
        .as_ref()
        .filter(|view| view.kind == ConnectionKind::Rdp && view.status == "connected")?;
    if state
        .sessions
        .pending
        .values()
        .any(|action| matches!(action, SessionAction::Close(key) if *key == view.key))
    {
        return None;
    }
    Some(super::BrowserClipboardSessionKey {
        session_id: view.key.id,
        generation: view.key.generation,
    })
}

impl SessionUiState {
    pub(super) fn clear_rdp_pointer_capture(&mut self) {
        self.rdp_pointer_capture = None;
    }
}

#[derive(Debug, Clone, Copy)]
struct RdpPointerCapture {
    key: SessionKey,
    button: i32,
    last_point: (u16, u16),
}

pub(super) fn wire(ui: &AppWindow, shared: &SharedUiState) {
    let tabs = Rc::new(VecModel::<TabItem>::default());
    ui.set_tabs(ModelRc::from(tabs));
    ui.set_pane_cells(ModelRc::from(Rc::new(
        VecModel::<crate::PaneCell>::default(),
    )));
    ui.set_active_tab(0);

    ui.on_row_activated({
        let shared = shared.clone();
        let weak = ui.as_weak();
        move |index| {
            let Some(ui) = weak.upgrade() else { return };
            let model = ui.get_connections();
            let Some(row) = usize::try_from(index).ok().and_then(|i| model.row_data(i)) else {
                return;
            };
            if row.is_group {
                return;
            }
            let Ok(id) = crate::domain_ui_id::parse_connection_id(row.id.as_str()) else {
                super::push_toast(&ui, &shared, "The selected connection identity is invalid.");
                return;
            };
            open_saved_connection(&ui, &shared, id);
        }
    });

    ui.on_close_tab({
        let shared = shared.clone();
        let weak = ui.as_weak();
        move |index| {
            let Some(ui) = weak.upgrade() else { return };
            let Some(row) = usize::try_from(index)
                .ok()
                .and_then(|index| ui.get_tabs().row_data(index))
            else {
                return;
            };
            if row.id != TAB_ROW_ID {
                return;
            }
            let key = shared.borrow().sessions.current.as_ref().map(|v| v.key);
            if let Some(key) = key {
                if shared.borrow().sessions.pending.values().any(
                    |action| matches!(action, SessionAction::Close(existing) if *existing == key),
                ) {
                    return;
                }
                let submitted = submit_session(
                    &ui,
                    &shared,
                    AppCommand::CloseSession {
                        session_id: key.id,
                        session_generation: key.generation,
                    },
                    SessionAction::Close(key),
                );
                if submitted.is_some() {
                    super::browser_clipboard::retire(
                        &ui,
                        &shared,
                        super::BrowserClipboardSessionKey {
                            session_id: key.id,
                            generation: key.generation,
                        },
                    );
                    refresh_session_actions(&ui, &shared);
                }
            }
        }
    });

    ui.on_key_input({
        let shared = shared.clone();
        let weak = ui.as_weak();
        move |text, special, mods| {
            let Some(ui) = weak.upgrade() else { return };
            let key = shared
                .borrow()
                .sessions
                .current
                .as_ref()
                .filter(|view| {
                    view.kind != ConnectionKind::Rdp
                        && view.status == "connected"
                        && view.surface_valid
                })
                .map(|view| view.key);
            let Some(key) = key else { return };
            for event in crate::input::map_key(text.as_str(), special, mods) {
                submit_session(
                    &ui,
                    &shared,
                    AppCommand::SessionInput {
                        session_id: key.id,
                        session_generation: key.generation,
                        input: cm_core::SessionInput::Key(event),
                    },
                    SessionAction::Input(key),
                );
            }
        }
    });

    ui.on_surface_resized({
        let shared = shared.clone();
        let weak = ui.as_weak();
        move |width, height| {
            let Some(ui) = weak.upgrade() else { return };
            resize_from_surface(&ui, &shared, width, height);
        }
    });

    ui.on_rdp_surface_geometry_changed({
        let shared = shared.clone();
        move |session_id, generation, width, height| {
            if !width.is_finite() || !height.is_finite() || width <= 0.0 || height <= 0.0 {
                return;
            }
            let (Ok(id), Ok(generation)) = (
                session_id.as_str().parse::<u64>(),
                generation.as_str().parse::<u64>(),
            ) else {
                return;
            };
            let (observer, matches_active) = {
                let state = shared.borrow();
                let Some(view) = state.sessions.current.as_ref() else {
                    return;
                };
                (
                    state.rdp_geometry_observer.clone(),
                    view.key.id.0 == id
                        && view.key.generation == generation
                        && view.kind == ConnectionKind::Rdp
                        && view.status != "error"
                        && !state.authority_latched_closed
                        && state.control
                            == Some(cm_core::application::ApplicationControl::ControlledByThisApplication),
                )
            };
            if matches_active && let Some(observer) = observer {
                observer.observed(SessionId(id), generation, width, height);
            }
        }
    });

    ui.on_pointer({
        let shared = shared.clone();
        let weak = ui.as_weak();
        move |button, kind, x, y, mods| {
            let Some(ui) = weak.upgrade() else { return };
            let mapped = {
                let state = shared.borrow();
                let Some(view) = state.sessions.current.as_ref().filter(|v| {
                    v.kind != ConnectionKind::Rdp && v.status == "connected" && v.surface_valid
                }) else {
                    return;
                };
                let scale = ui.window().scale_factor();
                let (row, col) = view.renderer.cell_at(x * scale, y * scale);
                crate::input::map_mouse(button, kind, row, col, mods)
            };
            let Some(mouse) = mapped else { return };
            let Some(key) = shared
                .borrow()
                .sessions
                .current
                .as_ref()
                .map(|view| view.key)
            else {
                return;
            };
            submit_session(
                &ui,
                &shared,
                AppCommand::SessionInput {
                    session_id: key.id,
                    session_generation: key.generation,
                    input: cm_core::SessionInput::Mouse(mouse),
                },
                SessionAction::Input(key),
            );
        }
    });

    ui.on_scroll({
        let shared = shared.clone();
        let weak = ui.as_weak();
        move |_dx, dy| {
            let Some(ui) = weak.upgrade() else { return };
            let data = {
                let state = shared.borrow();
                state.sessions.current.as_ref().and_then(|view| {
                    view.latest.as_ref().map(|snapshot| {
                        let base = view.requested_viewport;
                        let step = (dy.abs() / 24.0).ceil().max(1.0) as u32;
                        let next = if dy > 0.0 {
                            base.saturating_add(step).min(snapshot.scrollback_len)
                        } else {
                            base.saturating_sub(step)
                        };
                        (view.key, next)
                    })
                })
            };
            if let Some((key, offset)) = data {
                set_viewport(&ui, &shared, key, offset);
            }
        }
    });

    wire_rdp_inputs(ui, shared);
    wire_session_actions(ui, shared);

    wire_challenge_callbacks(ui, shared);
}

fn wire_session_actions(ui: &AppWindow, shared: &SharedUiState) {
    ui.on_open_session_actions({
        let shared = shared.clone();
        let weak = ui.as_weak();
        move || {
            let Some(ui) = weak.upgrade() else { return };
            refresh_session_actions(&ui, &shared);
            if ui.get_session_actions_rdp() {
                ui.set_session_actions_open(true);
            }
        }
    });

    ui.on_session_rdp_ctrl_alt_delete({
        let shared = shared.clone();
        let weak = ui.as_weak();
        move || {
            let Some(ui) = weak.upgrade() else { return };
            submit_rdp_session_action(&ui, &shared, crate::input::rdp_ctrl_alt_delete_sequence());
        }
    });
    ui.on_session_rdp_windows_key({
        let shared = shared.clone();
        let weak = ui.as_weak();
        move || {
            let Some(ui) = weak.upgrade() else { return };
            submit_rdp_session_action(&ui, &shared, crate::input::rdp_windows_key_sequence());
        }
    });
    ui.on_session_rdp_alt_tab({
        let shared = shared.clone();
        let weak = ui.as_weak();
        move || {
            let Some(ui) = weak.upgrade() else { return };
            submit_rdp_session_action(&ui, &shared, crate::input::rdp_alt_tab_sequence());
        }
    });
    ui.on_session_rdp_release_modifiers({
        let shared = shared.clone();
        let weak = ui.as_weak();
        move || {
            let Some(ui) = weak.upgrade() else { return };
            submit_rdp_session_action(
                &ui,
                &shared,
                crate::input::rdp_release_all_modifiers_sequence(),
            );
        }
    });
    refresh_session_actions(ui, shared);
}

fn session_actions_key(shared: &SharedUiState) -> Option<SessionKey> {
    let state = shared.borrow();
    if state.authority_latched_closed
        || state.control
            != Some(cm_core::application::ApplicationControl::ControlledByThisApplication)
    {
        return None;
    }
    let view = state.sessions.current.as_ref().filter(|view| {
        view.kind == ConnectionKind::Rdp
            && view.status == "connected"
            && view.surface_valid
            && view.rdp_frame.is_some()
    })?;
    if state
        .sessions
        .pending
        .values()
        .any(|action| matches!(action, SessionAction::Close(key) if *key == view.key))
    {
        return None;
    }
    Some(view.key)
}

pub(super) fn refresh_session_actions(ui: &AppWindow, shared: &SharedUiState) {
    let available = session_actions_key(shared).is_some();
    ui.set_session_actions_terminal(false);
    ui.set_session_actions_rdp(available);
    ui.set_session_actions_has_selection(false);
    if !available {
        ui.set_session_actions_open(false);
    }
}

fn submit_rdp_session_action(ui: &AppWindow, shared: &SharedUiState, events: Vec<RdpInputEvent>) {
    let Some(key) = session_actions_key(shared) else {
        refresh_session_actions(ui, shared);
        return;
    };
    let submitted = submit_session(
        ui,
        shared,
        AppCommand::SessionInput {
            session_id: key.id,
            session_generation: key.generation,
            input: cm_core::SessionInput::Rdp(events),
        },
        SessionAction::Input(key),
    );
    if submitted.is_some() {
        ui.invoke_focus_active_session();
    }
}

fn wire_rdp_inputs(ui: &AppWindow, shared: &SharedUiState) {
    ui.on_rdp_pointer({
        let shared = shared.clone();
        let weak = ui.as_weak();
        move |button, kind, x, y, _mods, surface_w, surface_h| {
            let Some(ui) = weak.upgrade() else { return };
            let Some((key, coords)) = rdp_input_target(&shared, surface_w, surface_h) else {
                // Authority/status loss invalidates capture. Never send a
                // balancing release after ownership has moved elsewhere.
                shared.borrow_mut().sessions.rdp_pointer_capture = None;
                return;
            };
            let (captured_button, previous) = {
                let mut state = shared.borrow_mut();
                let capture = state.sessions.rdp_pointer_capture;
                if capture.is_some_and(|capture| capture.key != key) {
                    state.sessions.rdp_pointer_capture = None;
                    return;
                } else if let Some(capture) = capture {
                    (capture.button, Some(capture.last_point))
                } else {
                    (button, None)
                }
            };
            if kind == 1
                && let Some((x, y)) = previous
            {
                submit_rdp_events_for_key(
                    &ui,
                    &shared,
                    key,
                    crate::input::map_rdp_mouse_at(captured_button, 2, x, y),
                );
            }
            // A replacement press belongs to its incoming button, after the
            // previous button has been balanced at its captured point.
            let gesture_button = if kind == 1 { button } else { captured_button };
            let (events, next) =
                crate::input::map_rdp_mouse_captured(gesture_button, kind, x, y, &coords, previous);
            shared.borrow_mut().sessions.rdp_pointer_capture =
                next.map(|last_point| RdpPointerCapture {
                    key,
                    button: gesture_button,
                    last_point,
                });
            submit_rdp_events_for_key(&ui, &shared, key, events);
        }
    });
    ui.on_rdp_key_down({
        let shared = shared.clone();
        let weak = ui.as_weak();
        move |text, special, mods| {
            let Some(ui) = weak.upgrade() else { return };
            if ui.get_session_actions_open() {
                return;
            }
            let events = crate::input::map_rdp_key_down(text.as_str(), special, mods);
            submit_rdp_events(&ui, &shared, events);
        }
    });
    ui.on_rdp_key_up({
        let shared = shared.clone();
        let weak = ui.as_weak();
        move |text, special, mods| {
            let Some(ui) = weak.upgrade() else { return };
            if ui.get_session_actions_open() {
                if special == 4 {
                    ui.set_session_actions_open(false);
                    ui.invoke_focus_active_session();
                }
                return;
            }
            let events = crate::input::map_rdp_key_up(text.as_str(), special, mods);
            submit_rdp_events(&ui, &shared, events);
        }
    });
    ui.on_rdp_release_keys({
        let shared = shared.clone();
        let weak = ui.as_weak();
        move || {
            let Some(ui) = weak.upgrade() else { return };
            submit_rdp_events(&ui, &shared, crate::input::rdp_modifier_key_ups().into());
        }
    });
    ui.on_rdp_scroll({
        let shared = shared.clone();
        let weak = ui.as_weak();
        move |x, y, _dx, dy, surface_w, surface_h| {
            let Some(ui) = weak.upgrade() else { return };
            let Some((key, coords)) = rdp_input_target(&shared, surface_w, surface_h) else {
                return;
            };
            let events = crate::input::map_rdp_scroll(dy, x, y, &coords);
            submit_rdp_events_for_key(&ui, &shared, key, events);
        }
    });
}

fn rdp_input_target(
    shared: &SharedUiState,
    surface_w: f32,
    surface_h: f32,
) -> Option<(SessionKey, crate::input::RdpCoords)> {
    let state = shared.borrow();
    if state.control != Some(cm_core::application::ApplicationControl::ControlledByThisApplication)
    {
        return None;
    }
    let view = state.sessions.current.as_ref().filter(|view| {
        view.kind == ConnectionKind::Rdp
            && view.status == "connected"
            && view.surface_valid
            && view.rdp_frame.is_some()
    })?;
    let frame = &view.rdp_frame.as_ref()?.source;
    Some((
        view.key,
        crate::input::RdpCoords {
            surface_w,
            surface_h,
            rdp_w: frame.width,
            rdp_h: frame.height,
        },
    ))
}

fn submit_rdp_events(ui: &AppWindow, shared: &SharedUiState, events: Vec<RdpInputEvent>) {
    if events.is_empty() {
        return;
    }
    let key = {
        let state = shared.borrow();
        if state.control
            != Some(cm_core::application::ApplicationControl::ControlledByThisApplication)
        {
            return;
        }
        state
            .sessions
            .current
            .as_ref()
            .filter(|view| {
                view.kind == ConnectionKind::Rdp
                    && view.status == "connected"
                    && view.surface_valid
                    && view.rdp_frame.is_some()
            })
            .map(|view| view.key)
    };
    let Some(key) = key else { return };
    submit_rdp_events_for_key(ui, shared, key, events);
}

fn submit_rdp_events_for_key(
    ui: &AppWindow,
    shared: &SharedUiState,
    key: SessionKey,
    events: Vec<RdpInputEvent>,
) {
    if events.is_empty() {
        return;
    }
    submit_session(
        ui,
        shared,
        AppCommand::SessionInput {
            session_id: key.id,
            session_generation: key.generation,
            input: cm_core::SessionInput::Rdp(events),
        },
        SessionAction::Input(key),
    );
}

fn open_saved_connection(ui: &AppWindow, shared: &SharedUiState, id: ConnectionId) {
    let connection = shared
        .borrow()
        .workspace
        .as_ref()
        .and_then(|w| w.connections.iter().find(|connection| connection.id == id))
        .cloned();
    let Some(connection) = connection else { return };
    if shared.borrow().sessions.current.is_some()
        || shared
            .borrow()
            .sessions
            .pending
            .values()
            .any(|action| matches!(action, SessionAction::Open { .. }))
    {
        super::push_toast(
            ui,
            shared,
            "Wait for the active session request before opening another.",
        );
        return;
    }
    ui.set_overlay_error(false);
    ui.set_overlay_connecting(true);
    ui.set_launchpad_open(false);
    ui.set_session_identity(connection.name.clone().into());
    ui.set_connecting_kind(format!("{:?}", connection.kind).to_lowercase().into());
    ui.set_session_status("connecting".into());
    let title = connection.name.clone();
    let kind = connection.kind;
    if submit_session(
        ui,
        shared,
        AppCommand::OpenSession {
            target: SessionTarget::Saved(id),
            size: INITIAL_SIZE,
        },
        SessionAction::Open { title, kind },
    )
    .is_none()
    {
        ui.set_session_status("error".into());
        ui.set_overlay_connecting(false);
        ui.set_overlay_error(true);
        ui.set_error_reason("Session request was not accepted".into());
        ui.set_error_detail("The application could not queue the session request.".into());
    }
}

fn submit_session(
    ui: &AppWindow,
    shared: &SharedUiState,
    command: AppCommand,
    action: SessionAction,
) -> Option<RequestId> {
    let app = shared.borrow().application.clone();
    match app.submit(command) {
        Ok(id) => {
            shared.borrow_mut().sessions.pending.insert(id, action);
            Some(id)
        }
        Err(error) => {
            super::push_toast(
                ui,
                shared,
                &format!("Session request was not accepted: {error:?}"),
            );
            None
        }
    }
}

fn render_grid_frame(
    renderer: &mut TerminalRenderer,
    surface: &GridSnapshot,
    target: Option<(u32, u32)>,
    budget: &StreamStagingBudget,
) -> Result<PresentedFrame, FrameRenderError> {
    if surface.size.cols == 0
        || surface.size.rows == 0
        || surface.size.cols > MAX_TERMINAL_COLS
        || surface.size.rows > MAX_TERMINAL_ROWS
    {
        return Err(FrameRenderError::InvalidDimensions);
    }
    let target = match target {
        Some((width, height)) => (width.max(1), height.max(1)),
        None => checked_natural_pixel_size(renderer, surface.size)
            .ok_or(FrameRenderError::InvalidDimensions)?,
    };
    render_reserved_frame(budget, target, || {
        renderer.render_to(surface, target.0, target.1)
    })
}

fn scaled_target_pixels(width: f32, height: f32, scale: f32) -> Option<(u32, u32)> {
    if !width.is_finite() || !height.is_finite() || !scale.is_finite() || scale <= 0.0 {
        return None;
    }
    fn one(value: f32, scale: f32) -> Option<u32> {
        if value < 0.0 {
            return None;
        }
        let physical = value * scale;
        if !physical.is_finite() || physical > u32::MAX as f32 {
            return None;
        }
        Some(physical.round().max(1.0) as u32)
    }
    Some((one(width, scale)?, one(height, scale)?))
}

fn publish_frame(ui: &AppWindow, shared: &SharedUiState, key: SessionKey, frame: PresentedFrame) {
    let image = frame.image.clone();
    let previous = {
        let mut state = shared.borrow_mut();
        let Some(view) = state
            .sessions
            .current
            .as_mut()
            .filter(|view| view.key == key)
        else {
            return;
        };
        let previous = view.frame.replace(frame);
        ui.set_frame(image);
        previous
    };
    // AppWindow no longer owns the previous Image before its credit is released.
    drop(previous);
}

fn retire_surface(ui: &AppWindow, shared: &SharedUiState, key: SessionKey) -> Option<u32> {
    let (snapshot, previous_frame, previous_rdp_frame, offset) = {
        let mut state = shared.borrow_mut();
        if state
            .sessions
            .rdp_pointer_capture
            .is_some_and(|capture| capture.key == key)
        {
            state.sessions.rdp_pointer_capture = None;
        }
        let view = state
            .sessions
            .current
            .as_mut()
            .filter(|view| view.key == key)?;
        view.surface_valid = false;
        (
            view.latest.take(),
            view.frame.take(),
            view.rdp_frame.take(),
            view.requested_viewport,
        )
    };
    ui.set_frame(Image::default());
    ui.set_rdp_frame(Image::default());
    ui.set_rdp_active(false);
    drop(previous_frame);
    if let Some(previous_rdp_frame) = previous_rdp_frame {
        let RdpPresentedFrame { source, rendered } = previous_rdp_frame;
        drop(rendered);
        shared
            .borrow()
            .rdp_presentation_observer
            .retired(key.id, key.generation, source);
    }
    if let Some(snapshot) = snapshot {
        shared
            .borrow()
            .terminal_presentation_observer
            .retired(key.id, key.generation, snapshot);
    }
    refresh_session_actions(ui, shared);
    Some(offset)
}

fn fail_presentation(ui: &AppWindow, shared: &SharedUiState, key: SessionKey, detail: &str) {
    fail_session(ui, shared, key, detail);
    submit_session(
        ui,
        shared,
        AppCommand::CloseSession {
            session_id: key.id,
            session_generation: key.generation,
        },
        SessionAction::Close(key),
    );
}

fn present_terminal_surface(
    ui: &AppWindow,
    shared: &SharedUiState,
    key: SessionKey,
    surface: &Arc<GridSnapshot>,
) {
    let rendered = {
        let mut state = shared.borrow_mut();
        let budget = state.stream_staging_budget.clone();
        let Some(view) = state
            .sessions
            .current
            .as_mut()
            .filter(|view| view.key == key && view.kind != ConnectionKind::Rdp)
        else {
            drop(state);
            shared.borrow().terminal_presentation_observer.retired(
                key.id,
                key.generation,
                surface.clone(),
            );
            return;
        };
        if view.status == "error" {
            drop(state);
            shared.borrow().terminal_presentation_observer.retired(
                key.id,
                key.generation,
                surface.clone(),
            );
            return;
        }
        let frame = match render_grid_frame(
            &mut view.renderer,
            surface,
            (view.target_pixels.0 > 0 && view.target_pixels.1 > 0).then_some(view.target_pixels),
            &budget,
        ) {
            Ok(frame) => frame,
            Err(error) => {
                drop(state);
                fail_presentation(
                    ui,
                    shared,
                    key,
                    &format!("Terminal frame could not be rendered: {error:?}"),
                );
                shared.borrow().terminal_presentation_observer.retired(
                    key.id,
                    key.generation,
                    surface.clone(),
                );
                return;
            }
        };
        let image = frame.image.clone();
        let old_snapshot = view.latest.replace(surface.clone());
        let old_frame = view.frame.replace(frame);
        view.surface_valid = true;
        (image, old_frame, old_snapshot)
    };
    ui.set_frame(rendered.0);
    drop(rendered.1);
    if let Some(old_snapshot) = rendered.2 {
        shared.borrow().terminal_presentation_observer.retired(
            key.id,
            key.generation,
            old_snapshot,
        );
    }
    shared
        .borrow()
        .terminal_presentation_observer
        .presented(key.id, key.generation, surface);
}

fn present_rdp_frame(
    ui: &AppWindow,
    shared: &SharedUiState,
    key: SessionKey,
    source: &Arc<FrameUpdate>,
) {
    let budget = {
        let state = shared.borrow();
        let Some(view) = state
            .sessions
            .current
            .as_ref()
            .filter(|view| view.key == key && view.kind == ConnectionKind::Rdp)
        else {
            drop(state);
            shared.borrow().rdp_presentation_observer.retired(
                key.id,
                key.generation,
                source.clone(),
            );
            return;
        };
        if view.status == "error" {
            drop(state);
            shared.borrow().rdp_presentation_observer.retired(
                key.id,
                key.generation,
                source.clone(),
            );
            return;
        }
        if view
            .rdp_frame
            .as_ref()
            .is_some_and(|old| Arc::ptr_eq(&old.source, source))
        {
            return;
        }
        state.stream_staging_budget.clone()
    };
    let rendered = match render_rdp_frame(source, &budget) {
        Ok(frame) => frame,
        Err(error) => {
            fail_rdp_render_preserving_frame(
                ui,
                shared,
                key,
                &format!("RDP frame could not be presented: {error:?}"),
            );
            shared.borrow().rdp_presentation_observer.retired(
                key.id,
                key.generation,
                source.clone(),
            );
            return;
        }
    };
    let image = rendered.image.clone();
    let previous = {
        let mut state = shared.borrow_mut();
        let Some(view) = state
            .sessions
            .current
            .as_mut()
            .filter(|view| view.key == key && view.kind == ConnectionKind::Rdp)
        else {
            drop(state);
            drop(rendered);
            shared.borrow().rdp_presentation_observer.retired(
                key.id,
                key.generation,
                source.clone(),
            );
            return;
        };
        if view
            .rdp_frame
            .as_ref()
            .is_some_and(|old| Arc::ptr_eq(&old.source, source))
        {
            drop(state);
            drop(rendered);
            return;
        }
        view.rdp_frame.replace(RdpPresentedFrame {
            source: source.clone(),
            rendered,
        })
    };
    ui.set_rdp_frame(image);
    ui.set_rdp_active(true);
    if let Some(view) = shared
        .borrow_mut()
        .sessions
        .current
        .as_mut()
        .filter(|view| view.key == key && view.kind == ConnectionKind::Rdp)
    {
        view.surface_valid = true;
    }
    if let Some(previous) = previous {
        let RdpPresentedFrame { source, rendered } = previous;
        drop(rendered);
        shared
            .borrow()
            .rdp_presentation_observer
            .retired(key.id, key.generation, source);
    }
    shared
        .borrow()
        .rdp_presentation_observer
        .presented(key.id, key.generation, source);
    refresh_session_actions(ui, shared);
}

fn resize_from_surface(ui: &AppWindow, shared: &SharedUiState, width: f32, height: f32) {
    if ui.get_rdp_active() {
        return;
    }
    let scale = ui.window().scale_factor();
    let mut state = shared.borrow_mut();
    let budget = state.stream_staging_budget.clone();
    let Some(view) = state.sessions.current.as_mut() else {
        return;
    };
    if view.status == "error" {
        return;
    }
    let key = view.key;
    view.renderer.set_scale(14.0, scale);
    let Some(target_pixels) = scaled_target_pixels(width, height, scale) else {
        drop(state);
        fail_presentation(ui, shared, key, "Terminal surface dimensions are invalid.");
        return;
    };
    let metrics = view.renderer.cell_metrics();
    let cols = (target_pixels.0 / metrics.cell_w.max(1)).max(1);
    let rows = (target_pixels.1 / metrics.cell_h.max(1)).max(1);
    if cols > u32::from(MAX_TERMINAL_COLS) || rows > u32::from(MAX_TERMINAL_ROWS) {
        drop(state);
        fail_presentation(
            ui,
            shared,
            key,
            "Terminal grid exceeds the supported 512 by 256 cell limit.",
        );
        return;
    }
    let size = TerminalSize {
        cols: cols as u16,
        rows: rows as u16,
    };
    let resized = size != view.size;
    let pixels_changed = view.target_pixels != target_pixels;
    let frame = if pixels_changed && view.surface_valid {
        let Some(snapshot) = view.latest.as_ref() else {
            drop(state);
            fail_presentation(
                ui,
                shared,
                key,
                "Terminal surface is unavailable for resize.",
            );
            return;
        };
        match render_grid_frame(&mut view.renderer, snapshot, Some(target_pixels), &budget) {
            Ok(frame) => Some(frame),
            Err(error) => {
                drop(state);
                fail_presentation(
                    ui,
                    shared,
                    key,
                    &format!("Terminal frame could not be rendered: {error:?}"),
                );
                return;
            }
        }
    } else {
        None
    };
    view.target_pixels = target_pixels;
    drop(state);
    if let Some(frame) = frame {
        publish_frame(ui, shared, key, frame);
    }
    let latest_pending_resize = {
        let state = shared.borrow();
        state
            .sessions
            .current
            .as_ref()
            .filter(|view| view.key == key)
            .and_then(|view| view.latest_resize_request)
            .and_then(|request| state.sessions.pending.get(&request))
            .and_then(|action| match action {
                SessionAction::Resize(pending_key, pending_size) if *pending_key == key => {
                    Some(*pending_size)
                }
                _ => None,
            })
    };
    // A pending newer grid overrides the currently accepted grid as the
    // desired intent. Returning to the accepted size must enqueue a corrective
    // resize when that newer request is still outstanding.
    let resize_needed = resized || latest_pending_resize.is_some_and(|pending| pending != size);
    let resize_pending = latest_pending_resize == Some(size);
    if resize_needed
        && !resize_pending
        && let Some(request) = submit_session(
            ui,
            shared,
            AppCommand::ResizeSession {
                session_id: key.id,
                session_generation: key.generation,
                cols: size.cols,
                rows: size.rows,
            },
            SessionAction::Resize(key, size),
        )
        && let Some(view) = shared
            .borrow_mut()
            .sessions
            .current
            .as_mut()
            .filter(|view| view.key == key)
    {
        view.latest_resize_request = Some(request);
    }
}

fn fail_rdp_render_preserving_frame(
    ui: &AppWindow,
    shared: &SharedUiState,
    key: SessionKey,
    detail: &str,
) {
    let matched_challenge = {
        let mut state = shared.borrow_mut();
        let Some(view) = state
            .sessions
            .current
            .as_mut()
            .filter(|view| view.key == key)
        else {
            return;
        };
        view.status = "error".to_owned();
        view.surface_valid = false;
        state
            .sessions
            .challenge
            .as_ref()
            .is_some_and(|challenge| challenge.session == key)
    };
    if let Some(mut tab) = ui.get_tabs().row_data(0) {
        tab.status = "error".into();
        ui.get_tabs().set_row_data(0, tab);
    }
    ui.set_session_status("error".into());
    // Keep the last valid image and its credit visible until the close result
    // retires it. A failed replacement must never blank a good frame.
    ui.set_overlay_connecting(false);
    ui.set_overlay_error(true);
    ui.set_error_reason("RDP frame unavailable".into());
    ui.set_error_detail(detail.into());
    if matched_challenge {
        clear_challenge(ui, shared);
    }
    refresh_session_actions(ui, shared);
    submit_session(
        ui,
        shared,
        AppCommand::CloseSession {
            session_id: key.id,
            session_generation: key.generation,
        },
        SessionAction::Close(key),
    );
}

fn set_viewport(ui: &AppWindow, shared: &SharedUiState, key: SessionKey, offset: u32) {
    submit_viewport(ui, shared, key, offset, false);
}

fn submit_viewport(
    ui: &AppWindow,
    shared: &SharedUiState,
    key: SessionKey,
    offset: u32,
    force: bool,
) {
    let should_submit = {
        let mut state = shared.borrow_mut();
        let Some(view) = state.sessions.current.as_mut().filter(|v| v.key == key) else {
            return;
        };
        if view.requested_viewport == offset && !force {
            false
        } else {
            view.requested_viewport = offset;
            true
        }
    };
    if should_submit {
        submit_session(
            ui,
            shared,
            AppCommand::SetViewport {
                session_id: key.id,
                session_generation: key.generation,
                offset,
            },
            SessionAction::Viewport(key, offset),
        );
    }
}

pub(super) fn handle_completion(
    ui: &AppWindow,
    shared: &SharedUiState,
    request: RequestId,
    result: &Result<AppResult, AppError>,
) -> bool {
    let Some(action) = shared.borrow_mut().sessions.pending.remove(&request) else {
        return false;
    };
    match (action, result) {
        (SessionAction::Open { title, kind }, Ok(AppResult::SessionOpened(session)))
            if session.kind == kind =>
        {
            let title = SharedString::from(title);
            let renderer =
                TerminalRenderer::new(14.0, ui.window().scale_factor(), TerminalTheme::dark());
            let key = SessionKey {
                id: session.id,
                generation: session.generation,
            };
            let view = SessionView {
                key,
                kind: session.kind,
                status: status_text(session.status).to_owned(),
                renderer,
                size: INITIAL_SIZE,
                target_pixels: (0, 0),
                requested_viewport: 0,
                latest: None,
                frame: None,
                rdp_frame: None,
                latest_resize_request: None,
                last_accepted_resize_request: None,
                surface_valid: false,
            };
            shared.borrow_mut().sessions.current = Some(view);
            ui.set_tabs(ModelRc::from(Rc::new(VecModel::from(vec![TabItem {
                title: title.clone(),
                id: TAB_ROW_ID,
                status: status_text(session.status).into(),
                pane_count: 1,
                is_home: false,
                can_duplicate: false,
            }]))));
            ui.set_active_tab(0);
            ui.set_session_identity(title);
            ui.set_session_status(status_text(session.status).into());
            ui.set_overlay_connecting(
                session.status == cm_core::application::ApplicationSessionStatus::Connecting,
            );
            ui.set_overlay_error(false);
            ui.set_launchpad_open(false);
            ui.set_frame(Image::default());
            ui.set_rdp_frame(Image::default());
            set_rdp_surface_key(ui, key);
            ui.set_rdp_active(session.kind == ConnectionKind::Rdp);
            ui.invoke_focus_active_session();
            refresh_session_actions(ui, shared);
        }
        (SessionAction::Open { .. }, Ok(AppResult::SessionOpened(session))) => {
            submit_session(
                ui,
                shared,
                AppCommand::CloseSession {
                    session_id: session.id,
                    session_generation: session.generation,
                },
                SessionAction::Close(SessionKey {
                    id: session.id,
                    generation: session.generation,
                }),
            );
            ui.set_overlay_connecting(false);
            ui.set_overlay_error(true);
            ui.set_session_status("error".into());
            ui.set_error_reason("Unsupported session type".into());
            ui.set_error_detail(
                format!(
                    "The {:?} session cannot be shown by the terminal presenter.",
                    session.kind
                )
                .into(),
            );
        }
        (SessionAction::Open { .. }, Err(error)) => {
            ui.set_overlay_connecting(false);
            ui.set_overlay_error(true);
            ui.set_session_status("error".into());
            ui.set_error_reason("Session could not be opened".into());
            ui.set_error_detail(format!("{error:?}").into());
        }
        (SessionAction::Close(key), Ok(AppResult::SessionClosed))
            if current_key(shared) == Some(key) =>
        {
            clear_session(ui, shared);
        }
        (SessionAction::Close(key), Err(AppError::StaleSession))
            if current_key(shared) == Some(key) =>
        {
            clear_session(ui, shared);
        }
        (SessionAction::Close(key), other) if current_key(shared) == Some(key) => {
            super::push_toast(
                ui,
                shared,
                &format!("Session close did not complete: {other:?}"),
            );
            refresh_session_actions(ui, shared);
        }
        (SessionAction::Respond(key, challenge_id), Ok(AppResult::ChallengeResponded)) => {
            if current_key(shared) == Some(key)
                && shared
                    .borrow()
                    .sessions
                    .challenge
                    .as_ref()
                    .is_some_and(|c| c.id == challenge_id)
            {
                clear_challenge(ui, shared);
            }
        }
        (SessionAction::Input(key), Err(AppError::StaleSession))
        | (SessionAction::Resize(key, _), Err(AppError::StaleSession))
        | (SessionAction::Viewport(key, _), Err(AppError::StaleSession))
            if current_key(shared) == Some(key) =>
        {
            clear_session(ui, shared);
            super::push_toast(
                ui,
                shared,
                "The session ended; its terminal surface was cleared.",
            );
        }
        (SessionAction::Resize(key, size), Ok(AppResult::SessionResized { cols, rows }))
            if current_key(shared) == Some(key)
                && *cols == size.cols
                && *rows == size.rows
                && shared
                    .borrow()
                    .sessions
                    .current
                    .as_ref()
                    .is_some_and(|view| {
                        view.last_accepted_resize_request
                            .is_none_or(|accepted| request > accepted)
                    }) =>
        {
            if let Some(view) = shared
                .borrow_mut()
                .sessions
                .current
                .as_mut()
                .filter(|view| view.key == key)
            {
                view.size = TerminalSize {
                    cols: *cols,
                    rows: *rows,
                };
                view.last_accepted_resize_request = Some(request);
            }
        }
        (SessionAction::Viewport(key, offset), Ok(AppResult::ViewportSet))
            if current_key(shared) == Some(key)
                && shared
                    .borrow()
                    .sessions
                    .current
                    .as_ref()
                    .is_some_and(|v| v.requested_viewport == offset) => {}
        (SessionAction::Input(key), Ok(AppResult::SessionInputAccepted { .. }))
            if current_key(shared) == Some(key) => {}
        (SessionAction::Resize(key, _), Ok(AppResult::SessionResized { .. }))
        | (SessionAction::Viewport(key, _), Ok(AppResult::ViewportSet))
        | (SessionAction::Input(key), Ok(AppResult::SessionInputAccepted { .. }))
            if current_key(shared) == Some(key) => {}
        (_, Err(error)) => {
            super::push_toast(ui, shared, &format!("Session request failed: {error:?}"))
        }
        _ => {}
    }
    true
}

pub(super) fn handle_notification(
    ui: &AppWindow,
    shared: &SharedUiState,
    notification: &AppNotification,
) -> bool {
    match notification {
        AppNotification::SessionChanged {
            session_id,
            session_generation,
            status,
        } => {
            let key = SessionKey {
                id: *session_id,
                generation: *session_generation,
            };
            if let cm_core::application::ApplicationSessionStatus::Failed(reason) = status {
                fail_session(ui, shared, key, &session_failure_detail(*reason));
                return true;
            }
            let mut state = shared.borrow_mut();
            let Some(view) = state.sessions.current.as_mut().filter(|v| v.key == key) else {
                return true;
            };
            if view.status == "error" {
                return true;
            }
            view.status = status_text(*status).to_owned();
            if let Some(model) = ui.get_tabs().row_data(0) {
                let mut row = model;
                row.status = status_text(*status).into();
                ui.get_tabs().set_row_data(0, row);
            }
            ui.set_session_status(status_text(*status).into());
            ui.set_overlay_connecting(
                *status == cm_core::application::ApplicationSessionStatus::Connecting,
            );
            drop(state);
            refresh_session_actions(ui, shared);
            true
        }
        AppNotification::TerminalSurface {
            session_id,
            session_generation,
            surface,
        } => {
            let key = SessionKey {
                id: *session_id,
                generation: *session_generation,
            };
            present_terminal_surface(ui, shared, key, surface);
            true
        }
        AppNotification::RdpFrame {
            session_id,
            session_generation,
            frame,
        } => {
            let key = SessionKey {
                id: *session_id,
                generation: *session_generation,
            };
            present_rdp_frame(ui, shared, key, frame);
            true
        }
        AppNotification::SurfaceResyncRequired {
            session_id,
            session_generation,
        } => {
            let key = SessionKey {
                id: *session_id,
                generation: *session_generation,
            };
            let Some(offset) = retire_surface(ui, shared, key) else {
                return true;
            };
            submit_viewport(ui, shared, key, offset, true);
            true
        }
        AppNotification::ChallengeIssued { challenge } => {
            let key = SessionKey {
                id: challenge.session_id,
                generation: challenge.session_generation,
            };
            if current_key(shared) != Some(key)
                || shared
                    .borrow()
                    .sessions
                    .current
                    .as_ref()
                    .is_some_and(|view| view.status == "error")
            {
                return true;
            }
            show_challenge(ui, shared, challenge);
            true
        }
        AppNotification::ChallengeCancelled {
            session_id,
            session_generation,
            challenge_id,
        } => {
            let key = SessionKey {
                id: *session_id,
                generation: *session_generation,
            };
            if shared
                .borrow()
                .sessions
                .challenge
                .as_ref()
                .is_some_and(|c| c.session == key && c.id == *challenge_id)
            {
                clear_challenge(ui, shared);
            }
            true
        }
        AppNotification::SessionFailed {
            session_id,
            session_generation,
            reason,
        } => {
            let key = SessionKey {
                id: *session_id,
                generation: *session_generation,
            };
            fail_session(ui, shared, key, &session_failure_detail(*reason));
            true
        }
        _ => false,
    }
}

fn fail_session(ui: &AppWindow, shared: &SharedUiState, key: SessionKey, detail: &str) {
    let matched = {
        let mut state = shared.borrow_mut();
        let Some(view) = state
            .sessions
            .current
            .as_mut()
            .filter(|view| view.key == key)
        else {
            return;
        };
        view.status = "error".to_owned();
        state
            .sessions
            .challenge
            .as_ref()
            .is_some_and(|challenge| challenge.session == key)
    };
    if let Some(mut tab) = ui.get_tabs().row_data(0) {
        tab.status = "error".into();
        ui.get_tabs().set_row_data(0, tab);
    }
    ui.set_session_status("error".into());
    retire_surface(ui, shared, key);
    ui.set_overlay_connecting(false);
    ui.set_overlay_error(true);
    ui.set_error_reason("Session failed".into());
    ui.set_error_detail(detail.into());
    if matched {
        clear_challenge(ui, shared);
    }
    refresh_session_actions(ui, shared);
}

fn show_challenge(
    ui: &AppWindow,
    shared: &SharedUiState,
    dto: &cm_core::application::ChallengeDto,
) {
    clear_challenge(ui, shared);
    if dto.remaining_ms == 0 || dto.remaining_ms > cm_core::application::MAX_CHALLENGE_TTL_MS {
        return;
    }
    let ui_kind = match &dto.kind {
        ChallengeKind::SshHost { .. } => ChallengeUiKind::SshHost,
        ChallengeKind::RdpCertificate { .. } => ChallengeUiKind::RdpCertificate,
        ChallengeKind::KeyboardInteractive(_) => ChallengeUiKind::KeyboardInteractive,
        _ => {
            super::push_toast(
                ui,
                shared,
                "This authentication challenge is not supported by the terminal presenter.",
            );
            return;
        }
    };
    shared.borrow_mut().sessions.challenge = Some(ChallengeState {
        id: dto.challenge_id,
        session: SessionKey {
            id: dto.session_id,
            generation: dto.session_generation,
        },
        deadline: LocalInstant::now() + LocalDuration::from_millis(u64::from(dto.remaining_ms)),
        kind: ui_kind,
        response_submitted: false,
    });
    match &dto.kind {
        ChallengeKind::SshHost {
            host,
            fingerprint,
            changed,
        } => {
            ui.set_host_key_host(host.as_str().into());
            ui.set_host_key_type("SSH host key".into());
            ui.set_host_key_fingerprint(fingerprint.as_str().into());
            ui.set_host_key_stored_fp(SharedString::default());
            ui.set_host_key_mismatch(*changed);
            ui.set_host_key_open(true);
        }
        ChallengeKind::KeyboardInteractive(prompts) => {
            ui.set_kbd_name("Keyboard-interactive authentication".into());
            ui.set_kbd_instructions(SharedString::default());
            let rows = prompts
                .iter()
                .map(|text| KbdPromptRow {
                    text: text.clone().into(),
                    echo: false,
                    value: SharedString::default(),
                })
                .collect::<Vec<_>>();
            ui.set_kbd_prompts(ModelRc::from(Rc::new(VecModel::from(rows))));
            ui.set_kbd_open(true);
        }
        ChallengeKind::RdpCertificate {
            host,
            fingerprint,
            changed,
        } => {
            ui.set_cert_dialog_host(host.as_str().into());
            // The frozen challenge DTO exposes the peer host and fingerprint,
            // not a parsed subject field. Keep the subject display factual.
            ui.set_cert_dialog_subject("Not provided by the challenge".into());
            ui.set_cert_dialog_fingerprint(fingerprint.as_str().into());
            ui.set_cert_dialog_stored_fp(SharedString::default());
            ui.set_cert_dialog_mismatch(*changed);
            ui.set_cert_dialog_open(true);
        }
        _ => unreachable!("unsupported challenge kinds return before presentation"),
    }
}

fn wire_challenge_callbacks(ui: &AppWindow, shared: &SharedUiState) {
    ui.on_host_key_accept({
        let shared = shared.clone();
        let weak = ui.as_weak();
        move || {
            if let Some(ui) = weak.upgrade() {
                respond_challenge(
                    &ui,
                    &shared,
                    ChallengeUiKind::SshHost,
                    ChallengeResponse::AcceptSshHostKey,
                );
            }
        }
    });
    ui.on_host_key_reject({
        let shared = shared.clone();
        let weak = ui.as_weak();
        move || {
            if let Some(ui) = weak.upgrade() {
                respond_challenge(
                    &ui,
                    &shared,
                    ChallengeUiKind::SshHost,
                    ChallengeResponse::RejectSshHostKey,
                );
            }
        }
    });
    ui.on_cert_accept({
        let shared = shared.clone();
        let weak = ui.as_weak();
        move || {
            if let Some(ui) = weak.upgrade() {
                respond_challenge(
                    &ui,
                    &shared,
                    ChallengeUiKind::RdpCertificate,
                    ChallengeResponse::AcceptRdpCertificate,
                );
            }
        }
    });
    ui.on_cert_reject({
        let shared = shared.clone();
        let weak = ui.as_weak();
        move || {
            if let Some(ui) = weak.upgrade() {
                respond_challenge(
                    &ui,
                    &shared,
                    ChallengeUiKind::RdpCertificate,
                    ChallengeResponse::RejectRdpCertificate,
                );
            }
        }
    });
    ui.on_kbd_answer_edited({
        let weak = ui.as_weak();
        move |index, text| {
            let Some(ui) = weak.upgrade() else { return };
            if let Ok(index) = usize::try_from(index) {
                let model = ui.get_kbd_prompts();
                if let Some(mut row) = model.row_data(index) {
                    row.value = text;
                    model.set_row_data(index, row);
                }
            }
        }
    });
    ui.on_kbd_submit({
        let shared = shared.clone();
        let weak = ui.as_weak();
        move || {
            let Some(ui) = weak.upgrade() else { return };
            if !challenge_live(&ui, &shared) {
                return;
            }
            let model = ui.get_kbd_prompts();
            let answers = (0..model.row_count())
                .map(|i| {
                    Secret::from_string(
                        model
                            .row_data(i)
                            .map(|row| row.value.to_string())
                            .unwrap_or_default(),
                    )
                })
                .collect();
            respond_challenge(
                &ui,
                &shared,
                ChallengeUiKind::KeyboardInteractive,
                ChallengeResponse::KeyboardInteractive(answers),
            );
        }
    });
    ui.on_kbd_cancel({
        let shared = shared.clone();
        let weak = ui.as_weak();
        move || {
            if let Some(ui) = weak.upgrade() {
                respond_challenge(
                    &ui,
                    &shared,
                    ChallengeUiKind::KeyboardInteractive,
                    ChallengeResponse::Cancel,
                );
            }
        }
    });
}

fn respond_challenge(
    ui: &AppWindow,
    shared: &SharedUiState,
    expected_kind: ChallengeUiKind,
    response: ChallengeResponse,
) {
    if !challenge_live(ui, shared) {
        return;
    }
    let challenge = {
        let mut state = shared.borrow_mut();
        let Some(challenge) = state.sessions.challenge.as_mut() else {
            return;
        };
        if challenge.response_submitted || challenge.kind != expected_kind {
            return;
        }
        challenge.response_submitted = true;
        (challenge.session, challenge.id)
    };
    let (key, challenge_id) = challenge;
    if current_key(shared) != Some(key) {
        return;
    }
    ui.set_host_key_open(false);
    ui.set_cert_dialog_open(false);
    ui.set_kbd_open(false);
    ui.set_kbd_prompts(ModelRc::from(Rc::new(VecModel::<KbdPromptRow>::default())));
    if submit_session(
        ui,
        shared,
        AppCommand::RespondChallenge {
            session_id: key.id,
            session_generation: key.generation,
            challenge_id,
            response,
        },
        SessionAction::Respond(key, challenge_id),
    )
    .is_none()
    {
        clear_challenge(ui, shared);
    }
}

fn challenge_live(ui: &AppWindow, shared: &SharedUiState) -> bool {
    let challenge = shared
        .borrow()
        .sessions
        .challenge
        .as_ref()
        .map(|c| (c.session, c.response_submitted, c.deadline));
    let live = challenge.is_some_and(|(session, submitted, deadline)| {
        !submitted && LocalInstant::now() < deadline && current_key(shared) == Some(session)
    });
    if !live {
        clear_challenge(ui, shared);
    }
    live
}

pub(super) fn expire_challenge(ui: &AppWindow, shared: &SharedUiState) {
    let expired = shared
        .borrow()
        .sessions
        .challenge
        .as_ref()
        .is_some_and(|challenge| LocalInstant::now() >= challenge.deadline);
    if expired {
        clear_challenge(ui, shared);
    }
}

fn clear_challenge(ui: &AppWindow, shared: &SharedUiState) {
    shared.borrow_mut().sessions.challenge = None;
    ui.set_host_key_open(false);
    ui.set_kbd_open(false);
    ui.set_kbd_prompts(ModelRc::from(Rc::new(VecModel::<KbdPromptRow>::default())));
    ui.set_kbd_name(SharedString::default());
    ui.set_kbd_instructions(SharedString::default());
    ui.set_host_key_host(SharedString::default());
    ui.set_host_key_fingerprint(SharedString::default());
    ui.set_host_key_stored_fp(SharedString::default());
    ui.set_cert_dialog_open(false);
    ui.set_cert_dialog_host(SharedString::default());
    ui.set_cert_dialog_subject(SharedString::default());
    ui.set_cert_dialog_fingerprint(SharedString::default());
    ui.set_cert_dialog_stored_fp(SharedString::default());
}

fn clear_session(ui: &AppWindow, shared: &SharedUiState) {
    if let Some(key) = current_key(shared) {
        retire_surface(ui, shared, key);
    } else {
        ui.set_frame(Image::default());
    }
    let mut state = shared.borrow_mut();
    state.sessions.current = None;
    state.sessions.challenge = None;
    drop(state);
    clear_challenge(ui, shared);
    ui.set_tabs(ModelRc::from(Rc::new(VecModel::<TabItem>::default())));
    ui.set_pane_cells(ModelRc::from(Rc::new(
        VecModel::<crate::PaneCell>::default(),
    )));
    ui.set_overlay_connecting(false);
    ui.set_overlay_error(false);
    ui.set_launchpad_open(true);
    ui.set_session_status("disconnected".into());
    ui.set_session_identity(SharedString::default());
    ui.set_rdp_session_id(SharedString::default());
    ui.set_rdp_session_generation(SharedString::default());
    refresh_session_actions(ui, shared);
}

fn set_rdp_surface_key(ui: &AppWindow, key: SessionKey) {
    ui.set_rdp_session_id(key.id.0.to_string().into());
    ui.set_rdp_session_generation(key.generation.to_string().into());
}

pub(super) fn resample_rdp_surface(ui: &AppWindow) {
    ui.set_rdp_geometry_refresh(ui.get_rdp_geometry_refresh().wrapping_add(1));
}

fn current_key(shared: &SharedUiState) -> Option<SessionKey> {
    shared.borrow().sessions.current.as_ref().map(|v| v.key)
}

fn status_text(status: cm_core::application::ApplicationSessionStatus) -> &'static str {
    use cm_core::application::ApplicationSessionStatus as S;
    match status {
        S::Connecting => "connecting",
        S::Connected => "connected",
        S::Disconnected | S::Exited(_) => "disconnected",
        S::Failed(_) => "error",
    }
}

fn session_failure_detail(reason: cm_core::application::SessionFailureKind) -> String {
    match reason {
        cm_core::application::SessionFailureKind::ResourceLimit => {
            "Terminal resource limit exceeded".to_owned()
        }
        _ => format!("{reason:?}"),
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use cm_core::{
        FrameUpdate,
        application::{AppEvent, Application, ApplicationMailbox, ResultClass, SubmitError},
        ssh::{KbdInteractiveChallenge, KbdInteractivePrompt},
        terminal::{Cell, Color, CursorShape, CursorState},
    };

    use std::{
        cell::RefCell,
        sync::atomic::{AtomicU64, Ordering},
        time::{Duration, Instant},
    };

    #[test]
    fn resource_limit_failure_detail_is_human_readable() {
        assert_eq!(
            session_failure_detail(cm_core::application::SessionFailureKind::ResourceLimit),
            "Terminal resource limit exceeded"
        );
    }

    #[derive(Default)]
    struct TestClock(AtomicU64);

    impl cm_session::ChallengeClock for TestClock {
        fn now_ms(&self) -> u64 {
            self.0.load(Ordering::SeqCst)
        }
    }

    #[derive(Default)]
    struct TestApplication(RefCell<ApplicationMailbox>);

    #[derive(Default)]
    struct RecordingClipboardPort {
        calls: RefCell<Vec<(&'static str, super::super::BrowserClipboardSessionKey)>>,
        revocations: RefCell<Vec<super::super::BrowserClipboardSessionKey>>,
        observer: RefCell<Option<Rc<dyn super::super::BrowserClipboardUiObserver>>>,
    }

    impl super::super::BrowserClipboardGesturePort for RecordingClipboardPort {
        fn paste_from_user_activation(&self, key: super::super::BrowserClipboardSessionKey) {
            self.calls.borrow_mut().push(("paste", key));
        }

        fn copy_from_user_activation(&self, key: super::super::BrowserClipboardSessionKey) {
            self.calls.borrow_mut().push(("copy", key));
        }

        fn revoke(&self, key: super::super::BrowserClipboardSessionKey) {
            self.revocations.borrow_mut().push(key);
        }

        fn set_observer(&self, observer: Rc<dyn super::super::BrowserClipboardUiObserver>) {
            *self.observer.borrow_mut() = Some(observer);
        }
    }

    impl Application for TestApplication {
        fn submit(&self, command: AppCommand) -> Result<RequestId, SubmitError> {
            let mut mailbox = self.0.borrow_mut();
            let id = mailbox.accept(command)?;
            mailbox.reserve_result(id, ResultClass::Standard)?;
            Ok(id)
        }

        fn try_recv(&self) -> Option<AppEvent> {
            self.0.borrow_mut().try_recv()
        }
    }

    fn rdp_test_ui(
        observer: Rc<RecordingRdpPresentationObserver>,
    ) -> (AppWindow, Rc<TestApplication>, SharedUiState) {
        i_slint_backend_testing::init_no_event_loop();
        let app = Rc::new(TestApplication::default());
        let toast = Rc::new(VecModel::from(Vec::<crate::ToastEntry>::new()));
        let shared = Rc::new(RefCell::new(crate::application_ui::state::UiState::new(
            app.clone(),
            toast,
            Rc::new(crate::application_ui::state::NoopTerminalPresentationObserver),
            StreamStagingBudget::with_limit(64 * 1024 * 1024),
        )));
        shared.borrow_mut().rdp_presentation_observer = observer.clone();
        let ui = AppWindow::new().expect("AppWindow");
        *observer.window.borrow_mut() = Some(ui.as_weak());
        wire(&ui, &shared);
        (ui, app, shared)
    }

    #[derive(Default)]
    struct RecordingRdpGeometryObserver(RefCell<Vec<(SessionId, u64, f32, f32)>>);

    impl super::super::RdpGeometryObserver for RecordingRdpGeometryObserver {
        fn observed(&self, session_id: SessionId, generation: u64, width: f32, height: f32) {
            self.0
                .borrow_mut()
                .push((session_id, generation, width, height));
        }
    }

    fn open_test_rdp_session(
        ui: &AppWindow,
        app: &TestApplication,
        shared: &SharedUiState,
        id: SessionId,
        generation: u64,
    ) -> SessionKey {
        let connection = cm_core::Connection::new(
            ConnectionId::new(420),
            None,
            "Qualification RDP".into(),
            ConnectionKind::Rdp,
            cm_core::ConnectionSettings::Rdp(cm_core::RdpSettings {
                host: "127.0.0.1".into(),
                port: 3389,
                domain: None,
                username: Some("tester".into()),
                width: MAX_RDP_FRAME_WIDTH,
                height: MAX_RDP_FRAME_HEIGHT,
                color_depth: 32,
            }),
            None,
            0,
            0,
            0,
        )
        .expect("valid RDP connection");
        shared.borrow_mut().workspace = Some(cm_core::application::WorkspaceDto {
            revision: cm_core::application::WorkspaceRevision(1),
            connections: vec![connection],
            groups: Vec::new(),
            credentials: Vec::new(),
            credential_folders: Vec::new(),
        });
        ui.set_connections(ModelRc::from(Rc::new(VecModel::from(vec![
            crate::ConnRow {
                id: "420".into(),
                label: "Qualification RDP".into(),
                host: "tester@127.0.0.1:3389".into(),
                kind: "RDP".into(),
                status: "".into(),
                is_group: false,
                expanded: false,
                selected: false,
                depth: 0,
            },
        ]))));
        ui.invoke_row_activated(0);
        let (request, command) = app
            .0
            .borrow_mut()
            .take_command()
            .expect("RDP row submits OpenSession");
        assert!(matches!(
            command,
            AppCommand::OpenSession {
                target: SessionTarget::Saved(connection_id),
                ..
            } if connection_id == ConnectionId::new(420)
        ));
        let opened = Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
            id,
            generation,
            kind: ConnectionKind::Rdp,
            status: cm_core::application::ApplicationSessionStatus::Connected,
            rdp_resize_ready: true,
        }));
        assert!(handle_completion(ui, shared, request, &opened));
        SessionKey { id, generation }
    }

    #[test]
    fn browser_clipboard_menu_dispatches_exact_gesture_key_and_revokes_late_state() {
        use super::super::{BrowserClipboardStatus, BrowserClipboardUiState};
        use cm_core::application::{
            ApplicationControl, BundledFont, Capability, GatewayPreferences,
        };
        use cm_core::{AccentColor, Density, TerminalTheme, ThemeMode};

        let observer = Rc::new(RecordingRdpPresentationObserver::default());
        let (ui, app, shared) = rdp_test_ui(observer);
        let port = Rc::new(RecordingClipboardPort::default());
        let port_trait: Rc<dyn super::super::BrowserClipboardGesturePort> = port.clone();
        {
            let mut state = shared.borrow_mut();
            state.browser_clipboard = Some(port_trait.clone());
            state.control = Some(ApplicationControl::ControlledByThisApplication);
            state.authority_observed = true;
            state.bootstrap = Some(cm_core::application::BootstrapDto {
                workspace_revision: cm_core::application::WorkspaceRevision(1),
                control: ApplicationControl::ControlledByThisApplication,
                capabilities: vec![Capability::Rdp, Capability::TextClipboard],
                workspace: cm_core::application::WorkspaceDto {
                    revision: cm_core::application::WorkspaceRevision(1),
                    connections: vec![],
                    groups: vec![],
                    credentials: vec![],
                    credential_folders: vec![],
                },
                preferences: GatewayPreferences {
                    theme: ThemeMode::Dark,
                    accent_color: AccentColor::Blue,
                    density: Density::Compact,
                    terminal_theme: TerminalTheme::Dark,
                    bundled_font: BundledFont::JetBrainsMonoNerdFontMono,
                    font_size: 14,
                    scrollback_limit: 10_000,
                    always_show_scrollbar: false,
                    plain_copy_paste_shortcuts: false,
                    copy_on_select: false,
                    confirm_close_active_tab: true,
                },
                sessions: vec![],
                limits: cm_core::application::EffectiveLimits {
                    max_sessions: 4,
                    max_rdp_sessions: 2,
                    max_rdp_width: 1920,
                    max_rdp_height: 1080,
                    max_rdp_aggregate_pixels: 4_000_000,
                    max_terminal_cols: 512,
                    max_terminal_rows: 256,
                    max_terminal_history_bytes: 4_000_000,
                    max_import_bytes: 1_000_000,
                    max_clipboard_bytes: 1_000_000,
                    max_secret_bytes: 64_000,
                },
            });
        }
        super::super::browser_clipboard::initialize(&ui, &shared, Some(&port_trait));
        let key = open_test_rdp_session(&ui, &app, &shared, SessionId(908), 42);
        super::super::browser_clipboard::refresh(&ui, &shared);
        shared
            .borrow_mut()
            .bootstrap
            .as_mut()
            .expect("bootstrap fixture")
            .capabilities
            .retain(|capability| *capability != Capability::TextClipboard);
        super::super::browser_clipboard::refresh(&ui, &shared);
        assert!(!ui.get_rdp_clipboard_paste_available());
        ui.invoke_session_rdp_clipboard_paste();
        assert!(port.calls.borrow().is_empty());
        shared
            .borrow_mut()
            .bootstrap
            .as_mut()
            .expect("bootstrap fixture")
            .capabilities
            .push(Capability::TextClipboard);
        super::super::browser_clipboard::refresh(&ui, &shared);
        assert!(ui.get_rdp_clipboard_paste_available());

        // Invoking the generated AppWindow callback calls the port immediately
        // with the captured, exact session generation.
        ui.invoke_session_rdp_clipboard_paste();
        let exact_key = super::super::BrowserClipboardSessionKey {
            session_id: key.id,
            generation: key.generation,
        };
        assert_eq!(port.calls.borrow().as_slice(), &[("paste", exact_key)]);

        port.observer
            .borrow()
            .as_ref()
            .expect("observer installed")
            .changed(BrowserClipboardUiState {
                key: exact_key,
                copy_available: true,
                status: Some(BrowserClipboardStatus::CopySucceeded),
            });
        assert!(ui.get_rdp_clipboard_copy_available());
        ui.invoke_session_rdp_clipboard_copy();
        assert_eq!(
            port.calls.borrow().as_slice(),
            &[("paste", exact_key), ("copy", exact_key)]
        );

        // Control loss revokes immediately and stale asynchronous state cannot
        // restore the Copy action for the old gesture target.
        shared.borrow_mut().control = Some(ApplicationControl::ReadOnlyOtherApplication);
        super::super::browser_clipboard::refresh(&ui, &shared);
        assert_eq!(
            port.revocations.borrow().as_slice(),
            &[exact_key, exact_key]
        );
        assert!(!ui.get_rdp_clipboard_paste_available());
        assert!(!ui.get_rdp_clipboard_copy_available());
        ui.invoke_session_rdp_clipboard_paste();
        ui.invoke_session_rdp_clipboard_copy();
        assert_eq!(port.calls.borrow().len(), 2);
        port.observer
            .borrow()
            .as_ref()
            .expect("observer installed")
            .changed(BrowserClipboardUiState {
                key: exact_key,
                copy_available: true,
                status: Some(BrowserClipboardStatus::CopySucceeded),
            });
        assert!(!ui.get_rdp_clipboard_copy_available());
    }

    #[test]
    fn rdp_geometry_delivery_is_scoped_to_exact_rust_session_generation() {
        let presentation = Rc::new(RecordingRdpPresentationObserver::default());
        let (ui, app, shared) = rdp_test_ui(presentation);
        let geometry = Rc::new(RecordingRdpGeometryObserver::default());
        {
            let mut state = shared.borrow_mut();
            state.rdp_geometry_observer = Some(geometry.clone());
            state.control =
                Some(cm_core::application::ApplicationControl::ControlledByThisApplication);
            state.authority_observed = true;
        }

        let key = open_test_rdp_session(&ui, &app, &shared, SessionId(u64::MAX), u64::MAX - 2);
        // The first geometry is valid while the session is still connecting
        // and before a framebuffer exists. No Connected/frame gate is needed
        // for the browser to learn the actual available RdpSurface viewport.
        if let Some(view) = shared.borrow_mut().sessions.current.as_mut() {
            view.status = "connecting".into();
            assert!(!view.surface_valid);
        }
        ui.invoke_rdp_surface_geometry_changed(
            key.id.0.to_string().into(),
            key.generation.to_string().into(),
            801.5,
            603.25,
        );
        assert_eq!(
            geometry.0.borrow().as_slice(),
            &[(key.id, key.generation, 801.5, 603.25)]
        );

        // A delayed callback from the prior generation cannot retarget the
        // currently open session, even though the numeric session ID matches.
        ui.invoke_rdp_surface_geometry_changed(
            key.id.0.to_string().into(),
            (key.generation - 1).to_string().into(),
            900.0,
            700.0,
        );
        ui.invoke_rdp_surface_geometry_changed(
            key.id.0.to_string().into(),
            key.generation.to_string().into(),
            0.0,
            700.0,
        );
        assert_eq!(geometry.0.borrow().len(), 1);

        shared.borrow_mut().control =
            Some(cm_core::application::ApplicationControl::ReadOnlyOtherApplication);
        ui.invoke_rdp_surface_geometry_changed(
            key.id.0.to_string().into(),
            key.generation.to_string().into(),
            1000.0,
            700.0,
        );
        assert_eq!(geometry.0.borrow().len(), 1);
    }

    #[test]
    fn mounted_rdp_surface_reports_its_initial_content_box_before_first_frame() {
        use slint::LogicalSize;

        let presentation = Rc::new(RecordingRdpPresentationObserver::default());
        let (ui, app, shared) = rdp_test_ui(presentation);
        let geometry = Rc::new(RecordingRdpGeometryObserver::default());
        {
            let mut state = shared.borrow_mut();
            state.rdp_geometry_observer = Some(geometry.clone());
            state.control =
                Some(cm_core::application::ApplicationControl::ControlledByThisApplication);
            state.authority_observed = true;
        }
        // The mount-time timer samples after the conditional surface has a
        // layout rectangle, rather than requiring a later user resize.
        ui.show()
            .expect("AppWindow is shown by the testing backend");
        ui.window().set_size(LogicalSize::new(1280.0, 800.0));
        let key = open_test_rdp_session(&ui, &app, &shared, SessionId(901), 77);
        if let Some(view) = shared.borrow_mut().sessions.current.as_mut() {
            view.status = "connecting".into();
            assert!(!view.surface_valid);
        }
        // First let the shown AppWindow instantiate the `rdp-active` Slint
        // conditional; only then advance past RdpSurface's one-shot mount
        // timer. A single tick before instantiation misses that timer.
        i_slint_backend_testing::mock_elapsed_time(LocalDuration::ZERO);
        i_slint_backend_testing::mock_elapsed_time(LocalDuration::from_millis(2));

        let observations = geometry.0.borrow();
        let (_, _, width, height) = observations
            .iter()
            .find(|(id, generation, _, _)| *id == key.id && *generation == key.generation)
            .copied()
            .expect("mounted RdpSurface reports initial geometry");
        assert!(width.is_finite() && height.is_finite() && width > 0.0 && height > 0.0);
        assert!(
            width < 1280.0 && height < 800.0,
            "geometry must be the RdpSurface content box, not the whole AppWindow: {width}x{height}"
        );
    }

    #[cfg(feature = "ui-introspection")]
    fn rendered_status_label(ui: &AppWindow) -> SharedString {
        i_slint_backend_testing::ElementHandle::find_by_element_type_name(ui, "StatusPill")
            .next()
            .expect("rendered StatusPill")
            .accessible_label()
            .expect("StatusPill accessible label")
    }

    #[derive(Default)]
    struct RecordingPresentationObserver {
        window: RefCell<Option<slint::Weak<AppWindow>>>,
        presented: RefCell<Vec<RecordedSnapshot>>,
        retired: RefCell<Vec<RecordedSnapshot>>,
    }

    type RecordedSnapshot = (SessionId, u64, Arc<GridSnapshot>, Option<(u32, u32)>);

    impl super::super::TerminalPresentationObserver for RecordingPresentationObserver {
        fn presented(&self, session_id: SessionId, generation: u64, snapshot: &Arc<GridSnapshot>) {
            let frame_size = self
                .window
                .borrow()
                .as_ref()
                .and_then(slint::Weak::upgrade)
                .map(|ui| {
                    let size = ui.get_frame().size();
                    (size.width, size.height)
                });
            self.presented.borrow_mut().push((
                session_id,
                generation,
                snapshot.clone(),
                frame_size,
            ));
        }

        fn retired(&self, session_id: SessionId, generation: u64, snapshot: Arc<GridSnapshot>) {
            let frame_size = self
                .window
                .borrow()
                .as_ref()
                .and_then(slint::Weak::upgrade)
                .map(|ui| {
                    let size = ui.get_frame().size();
                    (size.width, size.height)
                });
            self.retired
                .borrow_mut()
                .push((session_id, generation, snapshot, frame_size));
        }
    }

    #[derive(Default)]
    struct RecordingRdpPresentationObserver {
        window: RefCell<Option<slint::Weak<AppWindow>>>,
        presented: RefCell<Vec<RecordedRdpFrame>>,
        retired: RefCell<Vec<RecordedRdpFrame>>,
        order: RefCell<Vec<&'static str>>,
    }

    struct RecordedRdpFrame {
        session_id: SessionId,
        generation: u64,
        frame: Arc<FrameUpdate>,
        ui_size: Option<(u32, u32)>,
        active: bool,
    }

    impl RecordingRdpPresentationObserver {
        fn capture(
            &self,
            session_id: SessionId,
            generation: u64,
            frame: Arc<FrameUpdate>,
        ) -> RecordedRdpFrame {
            let ui = self.window.borrow().as_ref().and_then(slint::Weak::upgrade);
            let (ui_size, active) = ui.map_or((None, false), |ui| {
                let size = ui.get_rdp_frame().size();
                (Some((size.width, size.height)), ui.get_rdp_active())
            });
            RecordedRdpFrame {
                session_id,
                generation,
                frame,
                ui_size,
                active,
            }
        }
    }

    impl super::super::RdpPresentationObserver for RecordingRdpPresentationObserver {
        fn presented(&self, session_id: SessionId, generation: u64, frame: &Arc<FrameUpdate>) {
            self.order.borrow_mut().push("presented");
            self.presented
                .borrow_mut()
                .push(self.capture(session_id, generation, frame.clone()));
        }

        fn retired(&self, session_id: SessionId, generation: u64, frame: Arc<FrameUpdate>) {
            self.order.borrow_mut().push("retired");
            self.retired
                .borrow_mut()
                .push(self.capture(session_id, generation, frame));
        }
    }

    fn rdp_frame(width: u16, height: u16, rgba: Vec<u8>) -> Arc<FrameUpdate> {
        Arc::new(FrameUpdate {
            width,
            height,
            rgba,
        })
    }

    #[test]
    fn rdp_session_presents_complete_frames_before_ack_and_routes_bounded_input() {
        let observer = Rc::new(RecordingRdpPresentationObserver::default());
        let (ui, app, shared) = rdp_test_ui(observer.clone());
        shared.borrow_mut().control =
            Some(cm_core::application::ApplicationControl::ControlledByThisApplication);
        let key = open_test_rdp_session(&ui, &app, &shared, SessionId(421), 9);
        assert!(ui.get_rdp_active());
        assert_eq!(ui.get_session_identity().as_str(), "Qualification RDP");
        assert_eq!(ui.get_connecting_kind().as_str(), "rdp");
        assert_eq!(
            ui.get_tabs().row_data(0).unwrap().title.as_str(),
            "Qualification RDP"
        );

        // RDP input carries its mounted surface geometry per event. It must
        // work before any surface-resized callback has populated dimensions.

        let first = rdp_frame(
            2,
            2,
            vec![
                0x10, 0x20, 0x30, 0x00, 0x10, 0x20, 0x30, 0x00, 0x10, 0x20, 0x30, 0x00, 0x10, 0x20,
                0x30, 0x00,
            ],
        );
        handle_notification(
            &ui,
            &shared,
            &AppNotification::RdpFrame {
                session_id: key.id,
                session_generation: key.generation,
                frame: first.clone(),
            },
        );
        assert_eq!(ui.get_rdp_frame().size(), [2, 2].into());
        assert!(ui.get_rdp_active());
        assert_eq!(observer.presented.borrow().len(), 1);
        assert!(observer.retired.borrow().is_empty());
        {
            let presented = observer.presented.borrow();
            let first_presentation = &presented[0];
            assert_eq!(
                (first_presentation.session_id, first_presentation.generation),
                (key.id, key.generation)
            );
            assert!(Arc::ptr_eq(&first_presentation.frame, &first));
            assert_eq!(first_presentation.ui_size, Some((2, 2)));
            assert!(
                first_presentation.active,
                "presented callback follows image assignment"
            );
        }

        // The browser composition uses this common wiring instead of the
        // legacy native controller. Opening the toolbar action must expose
        // RDP actions only for the current, presented, writable session.
        ui.invoke_open_session_actions();
        assert!(ui.get_session_actions_open());
        assert!(ui.get_session_actions_rdp());
        assert!(!ui.get_session_actions_terminal());
        // While the popover owns keyboard input, key-downs are swallowed and
        // Escape closes it locally without sending either half to Windows.
        ui.invoke_rdp_key_down("r".into(), 0, 8);
        ui.invoke_rdp_key_up("r".into(), 0, 8);
        assert!(app.0.borrow_mut().take_command().is_none());
        ui.invoke_rdp_key_down("".into(), 4, 0);
        ui.invoke_rdp_key_up("".into(), 4, 0);
        assert!(!ui.get_session_actions_open());
        assert!(app.0.borrow_mut().take_command().is_none());

        ui.invoke_open_session_actions();
        ui.invoke_session_rdp_windows_key();
        assert!(matches!(
            app.0.borrow_mut().take_command().unwrap().1,
            AppCommand::SessionInput {
                session_id,
                session_generation,
                input: cm_core::SessionInput::Rdp(events),
            } if session_id == key.id
                && session_generation == key.generation
                && matches!(events.as_slice(), [
                    RdpInputEvent::KeyDown { scancode: 0x5b, extended: true },
                    RdpInputEvent::KeyUp { scancode: 0x5b, extended: true },
                ])
        ));
        ui.set_session_actions_open(false); // the menu item closes before invoking its action

        ui.invoke_open_session_actions();
        ui.invoke_session_rdp_ctrl_alt_delete();
        assert!(matches!(
            app.0.borrow_mut().take_command().unwrap().1,
            AppCommand::SessionInput {
                input: cm_core::SessionInput::Rdp(events),
                ..
            } if matches!(events.as_slice(), [
                RdpInputEvent::KeyDown { scancode: 0x1d, extended: false },
                RdpInputEvent::KeyDown { scancode: 0x38, extended: false },
                RdpInputEvent::KeyDown { scancode: 0x53, extended: true },
                RdpInputEvent::KeyUp { scancode: 0x53, extended: true },
                RdpInputEvent::KeyUp { scancode: 0x38, extended: false },
                RdpInputEvent::KeyUp { scancode: 0x1d, extended: false },
            ])
        ));
        ui.set_session_actions_open(false);

        // Losing authority closes the menu and rejects even a stale direct
        // callback invocation; the action is never rebound to a new owner.
        shared.borrow_mut().control =
            Some(cm_core::application::ApplicationControl::ReadOnlyOtherApplication);
        refresh_session_actions(&ui, &shared);
        assert!(!ui.get_session_actions_open());
        assert!(!ui.get_session_actions_rdp());
        ui.invoke_session_rdp_windows_key();
        assert!(app.0.borrow_mut().take_command().is_none());
        shared.borrow_mut().control =
            Some(cm_core::application::ApplicationControl::ControlledByThisApplication);

        ui.invoke_rdp_key_down("a".into(), 0, 0);
        let (_, command) = app.0.borrow_mut().take_command().expect("RDP key-down");
        assert!(matches!(
            command,
            AppCommand::SessionInput {
                session_id,
                session_generation,
                input: cm_core::SessionInput::Rdp(events),
            } if session_id == key.id
                && session_generation == key.generation
                && matches!(events.as_slice(), [RdpInputEvent::KeyDown { scancode: 0x1e, extended: false }])
        ));
        ui.invoke_rdp_key_up("a".into(), 0, 0);
        assert!(matches!(
            app.0.borrow_mut().take_command().unwrap().1,
            AppCommand::SessionInput {
                input: cm_core::SessionInput::Rdp(events),
                ..
            } if matches!(events.as_slice(), [RdpInputEvent::KeyUp { scancode: 0x1e, extended: false }])
        ));
        ui.invoke_rdp_pointer(1, 1, 320.0, 240.0, 0, 640.0, 480.0);
        assert!(matches!(
            app.0.borrow_mut().take_command().unwrap().1,
            AppCommand::SessionInput {
                input: cm_core::SessionInput::Rdp(events),
                ..
            } if matches!(events.as_slice(), [
                RdpInputEvent::MouseMove { x: 1, y: 1 },
                RdpInputEvent::MouseDown { button: cm_core::RdpMouseButton::Left, x: 1, y: 1 },
            ])
        ));
        // A second physical button press first releases the captured left
        // button at its last point, then starts a right-button gesture.
        ui.invoke_rdp_pointer(2, 1, 120.0, 80.0, 0, 640.0, 480.0);
        assert!(matches!(
            app.0.borrow_mut().take_command().unwrap().1,
            AppCommand::SessionInput {
                input: cm_core::SessionInput::Rdp(events), ..
            } if matches!(events.as_slice(), [
                RdpInputEvent::MouseMove { x: 1, y: 1 },
                RdpInputEvent::MouseUp { button: cm_core::RdpMouseButton::Left, x: 1, y: 1 },
            ])
        ));
        assert!(matches!(
            app.0.borrow_mut().take_command().unwrap().1,
            AppCommand::SessionInput {
                input: cm_core::SessionInput::Rdp(events), ..
            } if matches!(events.as_slice(), [
                RdpInputEvent::MouseMove { x: 0, y: 0 },
                RdpInputEvent::MouseDown { button: cm_core::RdpMouseButton::Right, x: 0, y: 0 },
            ])
        ));
        ui.invoke_rdp_pointer(2, 2, 120.0, 80.0, 0, 640.0, 480.0);
        assert!(matches!(
            app.0.borrow_mut().take_command().unwrap().1,
            AppCommand::SessionInput {
                input: cm_core::SessionInput::Rdp(events), ..
            } if matches!(events.as_slice(), [
                RdpInputEvent::MouseMove { x: 0, y: 0 },
                RdpInputEvent::MouseUp { button: cm_core::RdpMouseButton::Right, x: 0, y: 0 },
            ])
        ));
        ui.invoke_rdp_scroll(320.0, 240.0, 0.0, 10.0, 640.0, 480.0);
        assert!(matches!(
            app.0.borrow_mut().take_command().unwrap().1,
            AppCommand::SessionInput {
                input: cm_core::SessionInput::Rdp(events),
                ..
            } if events.len() == 1
        ));

        let second = rdp_frame(
            3,
            1,
            vec![
                0x40, 0x50, 0x60, 0xff, 0x40, 0x50, 0x60, 0xff, 0x40, 0x50, 0x60, 0xff,
            ],
        );
        handle_notification(
            &ui,
            &shared,
            &AppNotification::RdpFrame {
                session_id: key.id,
                session_generation: key.generation,
                frame: second.clone(),
            },
        );
        assert_eq!(ui.get_rdp_frame().size(), [3, 1].into());
        assert_eq!(
            *observer.order.borrow(),
            ["presented", "retired", "presented"]
        );
        {
            let retired = observer.retired.borrow();
            assert!(Arc::ptr_eq(&retired[0].frame, &first));
            assert_eq!(retired[0].ui_size, Some((3, 1)));
        }
        let presented = observer.presented.borrow();
        assert!(Arc::ptr_eq(&presented[1].frame, &second));
        drop(presented);

        shared.borrow_mut().control =
            Some(cm_core::application::ApplicationControl::ReadOnlyOtherApplication);
        ui.invoke_rdp_key_down("b".into(), 0, 0);
        ui.invoke_rdp_pointer(1, 1, 320.0, 240.0, 0, 640.0, 480.0);
        ui.invoke_rdp_scroll(320.0, 240.0, 0.0, 10.0, 640.0, 480.0);
        assert!(app.0.borrow_mut().take_command().is_none());

        ui.invoke_close_tab(0);
        let (close_request, close_command) = app.0.borrow_mut().take_command().unwrap();
        assert!(
            matches!(close_command, AppCommand::CloseSession { session_id, .. } if session_id == key.id)
        );
        assert!(handle_completion(
            &ui,
            &shared,
            close_request,
            &Ok(AppResult::SessionClosed),
        ));
        assert!(!ui.get_rdp_active());
        assert_eq!(ui.get_rdp_frame().size(), [0, 0].into());
        assert_eq!(observer.order.borrow().last(), Some(&"retired"));
        let last_retired = observer.retired.borrow();
        assert!(Arc::ptr_eq(&last_retired[1].frame, &second));
        assert_eq!(last_retired[1].ui_size, Some((0, 0)));
    }

    #[test]
    fn stale_or_malformed_rdp_frames_are_retired_without_presentation() {
        let observer = Rc::new(RecordingRdpPresentationObserver::default());
        let (ui, app, shared) = rdp_test_ui(observer.clone());
        shared.borrow_mut().control =
            Some(cm_core::application::ApplicationControl::ControlledByThisApplication);
        let key = open_test_rdp_session(&ui, &app, &shared, SessionId(422), 10);
        let stale = rdp_frame(1, 1, vec![1, 2, 3, 4]);
        handle_notification(
            &ui,
            &shared,
            &AppNotification::RdpFrame {
                session_id: key.id,
                session_generation: key.generation + 1,
                frame: stale.clone(),
            },
        );
        assert!(observer.presented.borrow().is_empty());
        assert_eq!(observer.retired.borrow().len(), 1);
        assert!(Arc::ptr_eq(&observer.retired.borrow()[0].frame, &stale));
        assert!(
            ui.get_rdp_active(),
            "stale generation leaves current session intact"
        );

        let malformed = rdp_frame(2, 2, vec![1, 2, 3, 4]);
        handle_notification(
            &ui,
            &shared,
            &AppNotification::RdpFrame {
                session_id: key.id,
                session_generation: key.generation,
                frame: malformed.clone(),
            },
        );
        assert!(observer.presented.borrow().is_empty());
        assert_eq!(observer.retired.borrow().len(), 2);
        assert!(Arc::ptr_eq(&observer.retired.borrow()[1].frame, &malformed));
        assert!(
            ui.get_rdp_active(),
            "failed RDP keeps its presentation target until close"
        );
        assert_eq!(ui.get_rdp_frame().size(), [0, 0].into());
        assert!(matches!(
            app.0.borrow_mut().take_command().unwrap().1,
            AppCommand::CloseSession { session_id, session_generation }
                if session_id == key.id && session_generation == key.generation
        ));
    }

    #[test]
    fn overbudget_rdp_replacement_keeps_last_image_and_retires_unpublished_frame() {
        let observer = Rc::new(RecordingRdpPresentationObserver::default());
        let (ui, app, shared) = rdp_test_ui(observer.clone());
        shared.borrow_mut().control =
            Some(cm_core::application::ApplicationControl::ControlledByThisApplication);
        let key = open_test_rdp_session(&ui, &app, &shared, SessionId(425), 13);
        let frame_charge = shared_pixel_buffer_allocation_bytes(2, 2).unwrap();
        let budget = StreamStagingBudget::with_limit(frame_charge);
        shared.borrow_mut().stream_staging_budget = budget.clone();

        let good = rdp_frame(2, 2, vec![0x10; 16]);
        handle_notification(
            &ui,
            &shared,
            &AppNotification::RdpFrame {
                session_id: key.id,
                session_generation: key.generation,
                frame: good.clone(),
            },
        );
        assert_eq!(budget.used_bytes(), frame_charge);
        assert_eq!(ui.get_rdp_frame().size(), [2, 2].into());
        assert_eq!(observer.presented.borrow().len(), 1);

        let replacement = rdp_frame(2, 2, vec![0x20; 16]);
        handle_notification(
            &ui,
            &shared,
            &AppNotification::RdpFrame {
                session_id: key.id,
                session_generation: key.generation,
                frame: replacement.clone(),
            },
        );
        assert_eq!(
            budget.used_bytes(),
            frame_charge,
            "failed replacement preserves exactly the prior image charge"
        );
        assert_eq!(ui.get_rdp_frame().size(), [2, 2].into());
        assert_eq!(
            observer.presented.borrow().len(),
            1,
            "rejected frame is never published"
        );
        assert_eq!(observer.retired.borrow().len(), 1);
        assert!(Arc::ptr_eq(
            &observer.retired.borrow()[0].frame,
            &replacement
        ));
        let (close_id, close_command) = app.0.borrow_mut().take_command().unwrap();
        assert!(matches!(
            close_command,
            AppCommand::CloseSession { session_id, session_generation }
                if session_id == key.id && session_generation == key.generation
        ));
        assert!(handle_completion(
            &ui,
            &shared,
            close_id,
            &Ok(AppResult::SessionClosed),
        ));
        assert_eq!(
            budget.used_bytes(),
            0,
            "closing releases the last image credit"
        );
    }

    #[cfg(feature = "ui-introspection")]
    #[test]
    fn rdp_certificate_dialog_rejects_then_accepts_exact_session_generation() {
        use i_slint_backend_testing::ElementHandle;
        use slint::LogicalSize;
        use slint::platform::PointerEventButton;

        let observer = Rc::new(RecordingRdpPresentationObserver::default());
        let (ui, app, shared) = rdp_test_ui(observer);
        // The testing backend's default 800x600 window can clip modal
        // controls from ElementHandle traversal. Give the actual rendered
        // window enough room before driving the Reject/Accept pointer clicks.
        ui.window().set_size(LogicalSize::new(1600.0, 1200.0));
        let first_key = open_test_rdp_session(&ui, &app, &shared, SessionId(423), 11);
        let rejected_id = ChallengeId(903);
        handle_notification(
            &ui,
            &shared,
            &AppNotification::ChallengeIssued {
                challenge: cm_core::application::ChallengeDto {
                    challenge_id: rejected_id,
                    session_id: first_key.id,
                    session_generation: first_key.generation,
                    remaining_ms: 10_000,
                    kind: ChallengeKind::RdpCertificate {
                        host: "rdp.example.test:3389".into(),
                        fingerprint: "sha256:presented-first-use".into(),
                        changed: false,
                    },
                },
            },
        );
        i_slint_backend_testing::mock_elapsed_time(LocalDuration::from_millis(1));
        assert!(ui.get_cert_dialog_open());
        assert!(!ui.get_cert_dialog_mismatch());
        assert_eq!(
            ui.get_cert_dialog_fingerprint().as_str(),
            "sha256:presented-first-use"
        );
        let reject = ElementHandle::find_by_element_id(&ui, "CertDialog::cert-reject-unknown-btn")
            .next()
            .expect("visible RDP certificate Reject button");
        assert!(reject.size().width > 0.0 && reject.size().height > 0.0);
        reject.mock_single_click(PointerEventButton::Left);
        let (reject_request, reject_command) = app
            .0
            .borrow_mut()
            .take_command()
            .expect("RDP certificate Reject click submits a response");
        assert!(matches!(
            reject_command,
            AppCommand::RespondChallenge {
                session_id,
                session_generation,
                challenge_id,
                response: ChallengeResponse::RejectRdpCertificate,
            } if session_id == first_key.id
                && session_generation == first_key.generation
                && challenge_id == rejected_id
        ));
        assert!(!ui.get_cert_dialog_open());
        assert!(handle_completion(
            &ui,
            &shared,
            reject_request,
            &Ok(AppResult::ChallengeResponded),
        ));

        handle_notification(
            &ui,
            &shared,
            &AppNotification::SessionFailed {
                session_id: first_key.id,
                session_generation: first_key.generation,
                reason: cm_core::application::SessionFailureKind::TrustRejected,
            },
        );
        ui.invoke_close_tab(0);
        let (close_request, close_command) = app.0.borrow_mut().take_command().unwrap();
        assert!(matches!(
            close_command,
            AppCommand::CloseSession { session_id, session_generation }
                if session_id == first_key.id && session_generation == first_key.generation
        ));
        assert!(handle_completion(
            &ui,
            &shared,
            close_request,
            &Ok(AppResult::SessionClosed),
        ));

        let accepted_key = open_test_rdp_session(&ui, &app, &shared, SessionId(424), 12);
        // An old-generation certificate challenge cannot replace a fresh tab's
        // dialog and the shared decision callback cannot turn into an accept.
        handle_notification(
            &ui,
            &shared,
            &AppNotification::ChallengeIssued {
                challenge: cm_core::application::ChallengeDto {
                    challenge_id: ChallengeId(904),
                    session_id: first_key.id,
                    session_generation: first_key.generation,
                    remaining_ms: 10_000,
                    kind: ChallengeKind::RdpCertificate {
                        host: "stale.example.test:3389".into(),
                        fingerprint: "sha256:stale".into(),
                        changed: true,
                    },
                },
            },
        );
        i_slint_backend_testing::mock_elapsed_time(LocalDuration::from_millis(1));
        assert!(!ui.get_cert_dialog_open());
        ui.invoke_cert_accept();
        assert!(app.0.borrow_mut().take_command().is_none());

        let expired_id = ChallengeId(905);
        handle_notification(
            &ui,
            &shared,
            &AppNotification::ChallengeIssued {
                challenge: cm_core::application::ChallengeDto {
                    challenge_id: expired_id,
                    session_id: accepted_key.id,
                    session_generation: accepted_key.generation,
                    remaining_ms: 10_000,
                    kind: ChallengeKind::RdpCertificate {
                        host: "rdp.example.test:3389".into(),
                        fingerprint: "sha256:expired".into(),
                        changed: false,
                    },
                },
            },
        );
        shared
            .borrow_mut()
            .sessions
            .challenge
            .as_mut()
            .unwrap()
            .deadline = LocalInstant::now() - LocalDuration::from_millis(1);
        let accept = ElementHandle::find_by_element_id(&ui, "CertDialog::cert-accept-remember-btn")
            .next()
            .expect("visible RDP certificate Accept button");
        accept.mock_single_click(PointerEventButton::Left);
        assert!(!ui.get_cert_dialog_open());
        assert!(shared.borrow().sessions.challenge.is_none());
        assert!(
            app.0.borrow_mut().take_command().is_none(),
            "expired challenge is never accepted"
        );

        let accepted_id = ChallengeId(906);
        handle_notification(
            &ui,
            &shared,
            &AppNotification::ChallengeIssued {
                challenge: cm_core::application::ChallengeDto {
                    challenge_id: accepted_id,
                    session_id: accepted_key.id,
                    session_generation: accepted_key.generation,
                    remaining_ms: 10_000,
                    kind: ChallengeKind::RdpCertificate {
                        host: "rdp.example.test:3389".into(),
                        fingerprint: "sha256:changed-certificate".into(),
                        changed: true,
                    },
                },
            },
        );
        i_slint_backend_testing::mock_elapsed_time(LocalDuration::from_millis(1));
        assert!(ui.get_cert_dialog_open());
        assert!(
            ui.get_cert_dialog_mismatch(),
            "changed certificates show the warning state"
        );
        assert_eq!(
            ui.get_cert_dialog_fingerprint().as_str(),
            "sha256:changed-certificate"
        );
        let replace = ElementHandle::find_by_element_id(&ui, "CertDialog::cert-accept-replace-btn")
            .next()
            .expect("visible RDP certificate Accept & replace button");
        replace.mock_single_click(PointerEventButton::Left);
        let (_, accept_command) = app
            .0
            .borrow_mut()
            .take_command()
            .expect("RDP certificate Accept click submits a response");
        assert!(matches!(
            accept_command,
            AppCommand::RespondChallenge {
                session_id,
                session_generation,
                challenge_id,
                response: ChallengeResponse::AcceptRdpCertificate,
            } if session_id == accepted_key.id
                && session_generation == accepted_key.generation
                && challenge_id == accepted_id
        ));
    }

    fn snapshot(text: &str) -> Arc<GridSnapshot> {
        Arc::new(GridSnapshot {
            size: TerminalSize { cols: 2, rows: 1 },
            cells: vec![
                Cell {
                    grapheme: text.to_owned(),
                    fg: Color::Default,
                    bg: Color::Default,
                    attrs: Default::default(),
                    width: 1,
                },
                Cell::default(),
            ],
            cursor: CursorState {
                row: 0,
                col: 1,
                visible: true,
                shape: CursorShape::Block,
            },
            scrollback_len: 0,
            scroll_offset: 0,
            mouse_tracking: false,
        })
    }

    #[test]
    fn pixel_allocation_bound_is_checked_before_the_render_closure() {
        assert!(shared_pixel_buffer_allocation_bytes(u32::MAX, u32::MAX).is_none());
        let one_frame = shared_pixel_buffer_allocation_bytes(2, 2).unwrap();
        let budget = StreamStagingBudget::with_limit(one_frame * 2 - 1);
        let calls = std::cell::Cell::new(0);
        let first = render_reserved_frame(&budget, (2, 2), || {
            calls.set(calls.get() + 1);
            SharedPixelBuffer::<Rgba8Pixel>::new(2, 2)
        })
        .unwrap();
        assert_eq!(calls.get(), 1);
        assert_eq!(budget.used_bytes(), one_frame);

        let rejected = render_reserved_frame(&budget, (2, 2), || {
            calls.set(calls.get() + 1);
            SharedPixelBuffer::<Rgba8Pixel>::new(2, 2)
        });
        assert_eq!(
            rejected.unwrap_err(),
            FrameRenderError::Budget(StreamStagingBudgetError::BudgetExceeded)
        );
        assert_eq!(calls.get(), 1, "overbudget render closure must not run");
        assert_eq!(budget.used_bytes(), one_frame);

        drop(first);
        assert_eq!(budget.used_bytes(), 0);
        let replacement = render_reserved_frame(&budget, (2, 2), || {
            calls.set(calls.get() + 1);
            SharedPixelBuffer::<Rgba8Pixel>::new(2, 2)
        })
        .unwrap();
        assert_eq!(calls.get(), 2);
        assert_eq!(budget.used_bytes(), one_frame);
        drop(replacement);
        assert_eq!(budget.used_bytes(), 0);
    }

    #[test]
    fn overbudget_surface_is_visible_closes_and_never_presents() {
        i_slint_backend_testing::init_no_event_loop();
        let app = Rc::new(TestApplication::default());
        let toast = Rc::new(VecModel::from(Vec::<crate::ToastEntry>::new()));
        let observer = Rc::new(RecordingPresentationObserver::default());
        let budget = StreamStagingBudget::with_limit(0);
        let shared = Rc::new(RefCell::new(crate::application_ui::state::UiState::new(
            app.clone(),
            toast,
            observer.clone(),
            budget.clone(),
        )));
        let ui = AppWindow::new().expect("AppWindow");
        *observer.window.borrow_mut() = Some(ui.as_weak());
        wire(&ui, &shared);
        let key = SessionKey {
            id: SessionId(770),
            generation: 3,
        };
        shared.borrow_mut().sessions.current = Some(SessionView {
            key,
            kind: ConnectionKind::Ssh,
            status: "connecting".into(),
            renderer: TerminalRenderer::new(14.0, 1.0, TerminalTheme::dark()),
            latest: None,
            frame: None,
            rdp_frame: None,
            latest_resize_request: None,
            last_accepted_resize_request: None,
            size: INITIAL_SIZE,
            target_pixels: (0, 0),
            requested_viewport: 0,
            surface_valid: false,
        });

        let rejected_surface = snapshot("too large for budget");
        handle_notification(
            &ui,
            &shared,
            &AppNotification::TerminalSurface {
                session_id: key.id,
                session_generation: key.generation,
                surface: rejected_surface.clone(),
            },
        );
        assert!(observer.presented.borrow().is_empty());
        assert_eq!(observer.retired.borrow().len(), 1);
        assert!(Arc::ptr_eq(
            &observer.retired.borrow()[0].2,
            &rejected_surface
        ));
        assert_eq!(budget.used_bytes(), 0);
        assert_eq!(
            shared.borrow().sessions.current.as_ref().unwrap().status,
            "error"
        );
        assert_eq!(ui.get_error_reason().as_str(), "Session failed");
        assert!(ui.get_error_detail().contains("BudgetExceeded"));
        assert_eq!(ui.get_frame().size(), [0, 0].into());
        assert!(matches!(
            app.0.borrow_mut().take_command().unwrap().1,
            AppCommand::CloseSession { session_id, session_generation }
                if session_id == key.id && session_generation == key.generation
        ));
    }

    #[test]
    fn surface_over_frozen_grid_limit_is_rejected_before_rendering() {
        i_slint_backend_testing::init_no_event_loop();
        let app = Rc::new(TestApplication::default());
        let toast = Rc::new(VecModel::from(Vec::<crate::ToastEntry>::new()));
        let observer = Rc::new(RecordingPresentationObserver::default());
        let budget = StreamStagingBudget::with_limit(8 * 1024 * 1024);
        let shared = Rc::new(RefCell::new(crate::application_ui::state::UiState::new(
            app.clone(),
            toast,
            observer.clone(),
            budget.clone(),
        )));
        let ui = AppWindow::new().expect("AppWindow");
        *observer.window.borrow_mut() = Some(ui.as_weak());
        wire(&ui, &shared);
        let key = SessionKey {
            id: SessionId(772),
            generation: 5,
        };
        shared.borrow_mut().sessions.current = Some(SessionView {
            key,
            kind: ConnectionKind::Ssh,
            status: "connecting".into(),
            renderer: TerminalRenderer::new(14.0, 1.0, TerminalTheme::dark()),
            latest: None,
            frame: None,
            rdp_frame: None,
            latest_resize_request: None,
            last_accepted_resize_request: None,
            size: INITIAL_SIZE,
            target_pixels: (0, 0),
            requested_viewport: 0,
            surface_valid: false,
        });
        let mut oversized = (*snapshot("wide")).clone();
        oversized.size.cols = MAX_TERMINAL_COLS + 1;
        handle_notification(
            &ui,
            &shared,
            &AppNotification::TerminalSurface {
                session_id: key.id,
                session_generation: key.generation,
                surface: Arc::new(oversized),
            },
        );
        assert!(observer.presented.borrow().is_empty());
        assert_eq!(budget.used_bytes(), 0);
        assert_eq!(
            shared.borrow().sessions.current.as_ref().unwrap().status,
            "error"
        );
        assert!(ui.get_error_detail().contains("InvalidDimensions"));
    }

    #[test]
    fn resize_reserves_new_frame_while_previous_credit_is_live() {
        i_slint_backend_testing::init_no_event_loop();
        let app = Rc::new(TestApplication::default());
        let toast = Rc::new(VecModel::from(Vec::<crate::ToastEntry>::new()));
        let observer = Rc::new(RecordingPresentationObserver::default());
        let source = snapshot("old");
        let renderer = TerminalRenderer::new(14.0, 1.0, TerminalTheme::dark());
        let old_target = checked_natural_pixel_size(&renderer, source.size).unwrap();
        let old_charge = shared_pixel_buffer_allocation_bytes(old_target.0, old_target.1).unwrap();
        let new_target = scaled_target_pixels(640.0, 480.0, 1.0).unwrap();
        let new_charge = shared_pixel_buffer_allocation_bytes(new_target.0, new_target.1).unwrap();
        let budget = StreamStagingBudget::with_limit(old_charge + new_charge - 1);
        let mut renderer = renderer;
        let old_frame = render_reserved_frame(&budget, old_target, || {
            renderer.render_to(&source, old_target.0, old_target.1)
        })
        .unwrap();
        let old_image = old_frame.image.clone();
        let shared = Rc::new(RefCell::new(crate::application_ui::state::UiState::new(
            app.clone(),
            toast,
            observer.clone(),
            budget.clone(),
        )));
        let ui = AppWindow::new().expect("AppWindow");
        *observer.window.borrow_mut() = Some(ui.as_weak());
        wire(&ui, &shared);
        let key = SessionKey {
            id: SessionId(771),
            generation: 4,
        };
        shared.borrow_mut().sessions.current = Some(SessionView {
            key,
            kind: ConnectionKind::Ssh,
            status: "connected".into(),
            renderer,
            latest: Some(source.clone()),
            frame: Some(old_frame),
            rdp_frame: None,
            latest_resize_request: None,
            last_accepted_resize_request: None,
            size: source.size,
            target_pixels: old_target,
            requested_viewport: 0,
            surface_valid: true,
        });
        ui.set_frame(old_image);
        assert_eq!(budget.used_bytes(), old_charge);

        resize_from_surface(&ui, &shared, 640.0, 480.0);
        assert_eq!(
            budget.used_bytes(),
            0,
            "clear releases the old CPU frame credit"
        );
        assert!(observer.presented.borrow().is_empty());
        assert_eq!(observer.retired.borrow().len(), 1);
        assert_eq!(observer.retired.borrow()[0].3, Some((0, 0)));
        assert_eq!(
            shared.borrow().sessions.current.as_ref().unwrap().status,
            "error"
        );
        assert_eq!(ui.get_frame().size(), [0, 0].into());
        assert!(matches!(
            app.0.borrow_mut().take_command().unwrap().1,
            AppCommand::CloseSession { session_id, session_generation }
                if session_id == key.id && session_generation == key.generation
        ));
    }

    #[test]
    fn rejected_resize_retries_and_return_to_accepted_grid_queues_correction() {
        i_slint_backend_testing::init_no_event_loop();
        let app = Rc::new(TestApplication::default());
        let toast = Rc::new(VecModel::from(Vec::<crate::ToastEntry>::new()));
        let observer = Rc::new(RecordingPresentationObserver::default());
        let budget = StreamStagingBudget::with_limit(16 * 1024 * 1024);
        let source = snapshot("resize retry");
        let shared = Rc::new(RefCell::new(crate::application_ui::state::UiState::new(
            app.clone(),
            toast,
            observer.clone(),
            budget,
        )));
        let ui = AppWindow::new().expect("AppWindow");
        *observer.window.borrow_mut() = Some(ui.as_weak());
        wire(&ui, &shared);
        let key = SessionKey {
            id: SessionId(773),
            generation: 6,
        };
        let renderer = TerminalRenderer::new(14.0, 1.0, TerminalTheme::dark());
        let accepted_pixels = checked_natural_pixel_size(&renderer, source.size).unwrap();
        shared.borrow_mut().sessions.current = Some(SessionView {
            key,
            kind: ConnectionKind::Ssh,
            status: "connected".into(),
            renderer,
            latest: Some(source.clone()),
            frame: None,
            rdp_frame: None,
            latest_resize_request: None,
            last_accepted_resize_request: None,
            size: source.size,
            target_pixels: accepted_pixels,
            requested_viewport: 0,
            surface_valid: true,
        });

        let first_grid = {
            ui.invoke_surface_resized(640.0, 480.0);
            let (request, command) = app.0.borrow_mut().take_command().expect("first resize");
            let AppCommand::ResizeSession { cols, rows, .. } = command else {
                panic!("expected ResizeSession")
            };
            let requested = TerminalSize { cols, rows };
            assert_ne!(requested, source.size);
            assert_eq!(
                shared.borrow().sessions.current.as_ref().unwrap().size,
                source.size
            );

            // A repeat while this exact grid is pending must not enqueue a
            // duplicate, even though the accepted grid is still the old one.
            ui.invoke_surface_resized(640.0, 480.0);
            assert!(app.0.borrow_mut().take_command().is_none());
            (request, requested)
        };

        assert!(handle_completion(
            &ui,
            &shared,
            first_grid.0,
            &Err(AppError::ResourceLimit),
        ));
        assert_eq!(
            shared.borrow().sessions.current.as_ref().unwrap().size,
            source.size
        );

        // The identical surface callback retries after the rejected request.
        ui.invoke_surface_resized(640.0, 480.0);
        let (retry_request, retry_command) = app.0.borrow_mut().take_command().expect("retry");
        assert!(
            matches!(retry_command, AppCommand::ResizeSession { cols, rows, .. }
            if (TerminalSize { cols, rows }) == first_grid.1)
        );

        // Move through S2 and back to S1. S1 is submitted again because S2 is
        // the latest desired request, while the older S1 request remains in
        // flight and must not suppress this request.
        ui.invoke_surface_resized(720.0, 500.0);
        let (middle_request, middle_command) = app
            .0
            .borrow_mut()
            .take_command()
            .expect("intermediate resize");
        let AppCommand::ResizeSession { cols, rows, .. } = middle_command else {
            panic!("expected intermediate ResizeSession")
        };
        let middle_grid = TerminalSize { cols, rows };
        ui.invoke_surface_resized(640.0, 480.0);
        let (latest_s1_request, latest_s1_command) =
            app.0.borrow_mut().take_command().expect("latest S1 resize");
        assert!(matches!(
            latest_s1_command,
            AppCommand::ResizeSession { .. }
        ));

        // Returning to accepted S0 while S1 is the latest pending request
        // queues a newer corrective S0 request.
        ui.invoke_surface_resized(accepted_pixels.0 as f32, accepted_pixels.1 as f32);
        let (correction_request, correction_command) = app
            .0
            .borrow_mut()
            .take_command()
            .expect("corrective resize");
        let AppCommand::ResizeSession { cols, rows, .. } = correction_command else {
            panic!("expected corrective ResizeSession")
        };
        let correction_grid = TerminalSize { cols, rows };
        assert_eq!(correction_grid, source.size);
        assert!(correction_request > latest_s1_request);

        assert!(handle_completion(
            &ui,
            &shared,
            latest_s1_request,
            &Ok(AppResult::SessionResized {
                cols: first_grid.1.cols,
                rows: first_grid.1.rows,
            }),
        ));
        assert_eq!(
            shared.borrow().sessions.current.as_ref().unwrap().size,
            first_grid.1
        );

        assert!(handle_completion(
            &ui,
            &shared,
            correction_request,
            &Err(AppError::ResourceLimit),
        ));
        assert_eq!(
            shared.borrow().sessions.current.as_ref().unwrap().size,
            first_grid.1
        );

        // Repeating S0 now retries because the accepted grid is S1.
        ui.invoke_surface_resized(accepted_pixels.0 as f32, accepted_pixels.1 as f32);
        let (retry_s0_request, retry_s0_command) =
            app.0.borrow_mut().take_command().expect("S0 retry");
        assert!(
            matches!(retry_s0_command, AppCommand::ResizeSession { cols, rows, .. }
            if (TerminalSize { cols, rows }) == correction_grid)
        );

        assert!(handle_completion(
            &ui,
            &shared,
            retry_s0_request,
            &Ok(AppResult::SessionResized {
                cols: correction_grid.cols,
                rows: correction_grid.rows,
            }),
        ));
        assert_eq!(
            shared.borrow().sessions.current.as_ref().unwrap().size,
            correction_grid
        );

        // A late S1 success predating the accepted S0 must not clobber it.
        assert!(handle_completion(
            &ui,
            &shared,
            retry_request,
            &Ok(AppResult::SessionResized {
                cols: first_grid.1.cols,
                rows: first_grid.1.rows,
            }),
        ));
        assert_eq!(
            shared.borrow().sessions.current.as_ref().unwrap().size,
            correction_grid
        );
        assert!(handle_completion(
            &ui,
            &shared,
            middle_request,
            &Ok(AppResult::SessionResized {
                cols: middle_grid.cols,
                rows: middle_grid.rows,
            }),
        ));
        assert_eq!(
            shared.borrow().sessions.current.as_ref().unwrap().size,
            correction_grid
        );

        ui.invoke_surface_resized(accepted_pixels.0 as f32, accepted_pixels.1 as f32);
        assert!(app.0.borrow_mut().take_command().is_none());
    }

    #[test]
    fn presentation_observer_sees_only_current_healthy_published_surfaces() {
        i_slint_backend_testing::init_no_event_loop();
        let app = Rc::new(TestApplication::default());
        let toast = Rc::new(VecModel::from(Vec::<crate::ToastEntry>::new()));
        let observer = Rc::new(RecordingPresentationObserver::default());
        let shared = Rc::new(RefCell::new(crate::application_ui::state::UiState::new(
            app.clone(),
            toast,
            observer.clone(),
            StreamStagingBudget::with_limit(8 * 1024 * 1024),
        )));
        let ui = AppWindow::new().expect("AppWindow");
        *observer.window.borrow_mut() = Some(ui.as_weak());
        wire(&ui, &shared);

        let key = SessionKey {
            id: SessionId(501),
            generation: 9,
        };
        shared.borrow_mut().sessions.current = Some(SessionView {
            key,
            kind: ConnectionKind::Ssh,
            // A complete surface may arrive while the lifecycle event is
            // still Connecting; it is presentable and must release its ACK.
            status: "connecting".into(),
            renderer: TerminalRenderer::new(14.0, 1.0, TerminalTheme::dark()),
            latest: None,
            frame: None,
            rdp_frame: None,
            latest_resize_request: None,
            last_accepted_resize_request: None,
            size: INITIAL_SIZE,
            target_pixels: (0, 0),
            requested_viewport: 0,
            surface_valid: false,
        });

        let first = snapshot("A");
        handle_notification(
            &ui,
            &shared,
            &AppNotification::TerminalSurface {
                session_id: key.id,
                session_generation: key.generation,
                surface: first.clone(),
            },
        );
        {
            let presented = observer.presented.borrow();
            assert_eq!(presented.len(), 1);
            assert_eq!(presented[0].0, key.id);
            assert_eq!(presented[0].1, key.generation);
            assert!(Arc::ptr_eq(&presented[0].2, &first));
            let expected = shared
                .borrow()
                .sessions
                .current
                .as_ref()
                .unwrap()
                .renderer
                .pixel_size(first.size);
            assert_eq!(presented[0].3, Some((expected.0, expected.1)));
        }

        // A local resize redraw publishes a different frame but is not a new
        // TerminalSurface delivery and must not acknowledge the snapshot.
        ui.invoke_surface_resized(640.0, 480.0);
        assert_eq!(observer.presented.borrow().len(), 1);
        assert!(matches!(
            app.0.borrow_mut().take_command().unwrap().1,
            AppCommand::ResizeSession { .. }
        ));

        // Resync invalidates the image; no presentation callback accompanies
        // that invalidation or its viewport request.
        handle_notification(
            &ui,
            &shared,
            &AppNotification::SurfaceResyncRequired {
                session_id: key.id,
                session_generation: key.generation,
            },
        );
        assert_eq!(observer.presented.borrow().len(), 1);
        {
            let retired = observer.retired.borrow();
            assert_eq!(retired.len(), 1);
            assert!(Arc::ptr_eq(&retired[0].2, &first));
            assert_eq!(retired[0].3, Some((0, 0)));
        }
        assert!(matches!(
            app.0.borrow_mut().take_command().unwrap().1,
            AppCommand::SetViewport { .. }
        ));

        let recovered = snapshot("R");
        handle_notification(
            &ui,
            &shared,
            &AppNotification::TerminalSurface {
                session_id: key.id,
                session_generation: key.generation,
                surface: recovered.clone(),
            },
        );
        {
            let presented = observer.presented.borrow();
            assert_eq!(presented.len(), 2);
            assert!(Arc::ptr_eq(&presented[1].2, &recovered));
        }

        let stale = snapshot("B");
        handle_notification(
            &ui,
            &shared,
            &AppNotification::TerminalSurface {
                session_id: key.id,
                session_generation: key.generation + 1,
                surface: stale.clone(),
            },
        );
        assert_eq!(observer.presented.borrow().len(), 2);
        {
            let retired = observer.retired.borrow();
            assert_eq!(retired.len(), 2);
            assert!(Arc::ptr_eq(&retired[1].2, &stale));
        }
        handle_notification(
            &ui,
            &shared,
            &AppNotification::SessionFailed {
                session_id: key.id,
                session_generation: key.generation + 1,
                reason: cm_core::application::SessionFailureKind::ResourceLimit,
            },
        );
        assert_eq!(observer.presented.borrow().len(), 2);
        assert_eq!(current_key(&shared), Some(key));

        handle_notification(
            &ui,
            &shared,
            &AppNotification::SessionFailed {
                session_id: key.id,
                session_generation: key.generation,
                reason: cm_core::application::SessionFailureKind::ResourceLimit,
            },
        );
        {
            let retired = observer.retired.borrow();
            assert_eq!(retired.len(), 3);
            assert!(Arc::ptr_eq(&retired[2].2, &recovered));
            assert_eq!(retired[2].3, Some((0, 0)));
        }
        let after_failure = snapshot("C");
        handle_notification(
            &ui,
            &shared,
            &AppNotification::TerminalSurface {
                session_id: key.id,
                session_generation: key.generation,
                surface: after_failure,
            },
        );
        assert_eq!(observer.presented.borrow().len(), 2);
    }

    #[test]
    fn session_failure_disables_matching_generation_inputs_and_challenge_only() {
        i_slint_backend_testing::init_no_event_loop();
        let app = Rc::new(TestApplication::default());
        let toast = Rc::new(VecModel::from(Vec::<crate::ToastEntry>::new()));
        let shared = Rc::new(RefCell::new(crate::application_ui::state::UiState::new(
            app.clone(),
            toast,
            Rc::new(crate::application_ui::state::NoopTerminalPresentationObserver),
            StreamStagingBudget::with_limit(8 * 1024 * 1024),
        )));
        let ui = AppWindow::new().expect("AppWindow");
        wire(&ui, &shared);
        let key = SessionKey {
            id: SessionId(500),
            generation: 8,
        };
        shared.borrow_mut().sessions.current = Some(SessionView {
            key,
            kind: ConnectionKind::Ssh,
            status: "connected".into(),
            renderer: TerminalRenderer::new(14.0, 1.0, TerminalTheme::dark()),
            latest: None,
            frame: None,
            rdp_frame: None,
            latest_resize_request: None,
            last_accepted_resize_request: None,
            size: INITIAL_SIZE,
            target_pixels: (0, 0),
            requested_viewport: 0,
            surface_valid: false,
        });
        ui.set_tabs(ModelRc::from(Rc::new(VecModel::from(vec![TabItem {
            title: "Failure test".into(),
            id: TAB_ROW_ID,
            status: "connected".into(),
            pane_count: 1,
            is_home: false,
            can_duplicate: false,
        }]))));
        let surface = snapshot("A");
        handle_notification(
            &ui,
            &shared,
            &AppNotification::TerminalSurface {
                session_id: key.id,
                session_generation: key.generation,
                surface,
            },
        );
        let challenge_id = ChallengeId(91);
        handle_notification(
            &ui,
            &shared,
            &AppNotification::ChallengeIssued {
                challenge: cm_core::application::ChallengeDto {
                    challenge_id,
                    session_id: key.id,
                    session_generation: key.generation,
                    remaining_ms: 60_000,
                    kind: ChallengeKind::KeyboardInteractive(vec!["OTP".into()]),
                },
            },
        );
        ui.invoke_kbd_answer_edited(0, "secret-answer".into());
        assert!(ui.get_kbd_open());

        let stale_failure = AppNotification::SessionFailed {
            session_id: key.id,
            session_generation: key.generation + 1,
            reason: cm_core::application::SessionFailureKind::ResourceLimit,
        };
        handle_notification(&ui, &shared, &stale_failure);
        assert_eq!(
            shared.borrow().sessions.current.as_ref().unwrap().status,
            "connected"
        );
        assert!(
            shared
                .borrow()
                .sessions
                .current
                .as_ref()
                .unwrap()
                .surface_valid
        );
        assert!(ui.get_kbd_open());

        handle_notification(
            &ui,
            &shared,
            &AppNotification::SessionFailed {
                session_id: key.id,
                session_generation: key.generation,
                reason: cm_core::application::SessionFailureKind::ResourceLimit,
            },
        );
        {
            let state = shared.borrow();
            let view = state.sessions.current.as_ref().unwrap();
            assert_eq!(view.status, "error");
            assert!(!view.surface_valid);
            assert!(view.latest.is_none());
            assert!(state.sessions.challenge.is_none());
        }
        assert_eq!(ui.get_tabs().row_count(), 1);
        assert_eq!(ui.get_tabs().row_data(0).unwrap().status.as_str(), "error");
        assert!(ui.get_overlay_error());
        assert!(!ui.get_kbd_open());
        assert_eq!(ui.get_kbd_prompts().row_count(), 0);

        ui.invoke_key_input("x".into(), 0, 0);
        ui.invoke_pointer(1, 1, 1.0, 1.0, 0);
        ui.invoke_kbd_submit();
        assert!(app.0.borrow_mut().take_command().is_none());

        ui.invoke_close_tab(1);
        assert!(
            app.0.borrow_mut().take_command().is_none(),
            "an out-of-range tab index must not close the active session"
        );
        #[cfg(feature = "ui-introspection")]
        {
            let close_button = i_slint_backend_testing::ElementHandle::find_by_element_id(
                &ui,
                "Tab::close-tab-btn",
            )
            .next()
            .expect("rendered tab close button");
            assert!(close_button.size().width > 0.0 && close_button.size().height > 0.0);
            close_button.mock_single_click(slint::platform::PointerEventButton::Left);
        }
        #[cfg(not(feature = "ui-introspection"))]
        ui.invoke_close_tab(0);
        assert!(matches!(
            app.0.borrow_mut().take_command().unwrap().1,
            AppCommand::CloseSession {
                session_id,
                session_generation,
            } if session_id == key.id && session_generation == key.generation
        ));
    }

    #[test]
    fn successful_ssh_open_focuses_surface_and_routes_keys_only_for_its_request() {
        i_slint_backend_testing::init_no_event_loop();
        let app = Rc::new(TestApplication::default());
        let toast = Rc::new(VecModel::from(Vec::<crate::ToastEntry>::new()));
        let shared = Rc::new(RefCell::new(crate::application_ui::state::UiState::new(
            app.clone(),
            toast,
            Rc::new(crate::application_ui::state::NoopTerminalPresentationObserver),
            StreamStagingBudget::with_limit(8 * 1024 * 1024),
        )));
        let ui = AppWindow::new().expect("AppWindow");
        wire(&ui, &shared);

        let connection = cm_core::Connection::new(
            ConnectionId::new(42),
            None,
            "Qualification SSH".into(),
            ConnectionKind::Ssh,
            cm_core::ConnectionSettings::Ssh(cm_core::SshSettings {
                host: "127.0.0.1".into(),
                port: 22,
                username: "tester".into(),
                auth_method: cm_core::SshAuthMethod::Password,
            }),
            None,
            0,
            0,
            0,
        )
        .unwrap();
        shared.borrow_mut().workspace = Some(cm_core::application::WorkspaceDto {
            revision: cm_core::application::WorkspaceRevision(1),
            connections: vec![connection],
            groups: Vec::new(),
            credentials: Vec::new(),
            credential_folders: Vec::new(),
        });
        ui.set_connections(ModelRc::from(Rc::new(VecModel::from(vec![
            crate::ConnRow {
                id: "42".into(),
                label: "Qualification SSH".into(),
                host: "tester@127.0.0.1:22".into(),
                kind: "SSH".into(),
                status: "".into(),
                is_group: false,
                expanded: false,
                selected: false,
                depth: 0,
            },
        ]))));

        ui.invoke_row_activated(0);
        let (open_request, command) = app
            .0
            .borrow_mut()
            .take_command()
            .expect("row activation submits SSH open");
        assert!(matches!(
            command,
            AppCommand::OpenSession {
                target: SessionTarget::Saved(id),
                size: INITIAL_SIZE,
            } if id == ConnectionId::new(42)
        ));
        assert_eq!(ui.get_session_identity().as_str(), "Qualification SSH");
        #[cfg(feature = "ui-introspection")]
        assert_eq!(rendered_status_label(&ui), "Connecting · Qualification SSH");

        let stale_request = app.submit(AppCommand::Bootstrap).unwrap();
        assert!(app.0.borrow_mut().take_command().is_some());
        let stale_open = Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
            id: SessionId(70),
            generation: 3,
            kind: ConnectionKind::Ssh,
            status: cm_core::application::ApplicationSessionStatus::Connected,
            rdp_resize_ready: false,
        }));
        assert!(!handle_completion(&ui, &shared, stale_request, &stale_open));
        assert!(shared.borrow().sessions.current.is_none());
        assert_eq!(ui.get_session_identity().as_str(), "Qualification SSH");
        #[cfg(feature = "ui-introspection")]
        assert_eq!(rendered_status_label(&ui), "Connecting · Qualification SSH");

        let opened = Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
            id: SessionId(71),
            generation: 4,
            kind: ConnectionKind::Ssh,
            status: cm_core::application::ApplicationSessionStatus::Connected,
            rdp_resize_ready: false,
        }));
        assert!(handle_completion(&ui, &shared, open_request, &opened));
        let surface = snapshot("ready");
        handle_notification(
            &ui,
            &shared,
            &AppNotification::TerminalSurface {
                session_id: SessionId(71),
                session_generation: 4,
                surface,
            },
        );
        assert_eq!(ui.get_session_identity().as_str(), "Qualification SSH");
        #[cfg(feature = "ui-introspection")]
        assert_eq!(rendered_status_label(&ui), "Connected · Qualification SSH");

        // An unregistered late Open completion must not replace the active
        // session's identity. A registered close result for a different
        // generation must not clear the active label either.
        let stale_open_request = app.submit(AppCommand::Bootstrap).unwrap();
        assert!(app.0.borrow_mut().take_command().is_some());
        assert!(!handle_completion(
            &ui,
            &shared,
            stale_open_request,
            &Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                id: SessionId(72),
                generation: 5,
                kind: ConnectionKind::Ssh,
                status: cm_core::application::ApplicationSessionStatus::Connected,
                rdp_resize_ready: false,
            })),
        ));
        let stale_close_request = app.submit(AppCommand::Bootstrap).unwrap();
        assert!(app.0.borrow_mut().take_command().is_some());
        shared.borrow_mut().sessions.pending.insert(
            stale_close_request,
            SessionAction::Close(SessionKey {
                id: SessionId(70),
                generation: 3,
            }),
        );
        assert!(handle_completion(
            &ui,
            &shared,
            stale_close_request,
            &Ok(AppResult::SessionClosed),
        ));
        assert_eq!(
            current_key(&shared),
            Some(SessionKey {
                id: SessionId(71),
                generation: 4,
            })
        );
        assert_eq!(ui.get_session_identity().as_str(), "Qualification SSH");
        #[cfg(feature = "ui-introspection")]
        assert_eq!(rendered_status_label(&ui), "Connected · Qualification SSH");
        ui.invoke_key_input("x".into(), 0, 0);
        assert!(matches!(
            app.0.borrow_mut().take_command().unwrap().1,
            AppCommand::SessionInput {
                session_id: SessionId(71),
                session_generation: 4,
                input: cm_core::SessionInput::Key(_),
            }
        ));

        let challenge_id = ChallengeId(901);
        handle_notification(
            &ui,
            &shared,
            &AppNotification::ChallengeIssued {
                challenge: cm_core::application::ChallengeDto {
                    challenge_id,
                    session_id: SessionId(71),
                    session_generation: 4,
                    remaining_ms: 10_000,
                    kind: ChallengeKind::SshHost {
                        host: "127.0.0.1:22".into(),
                        fingerprint: "SHA256:test-fingerprint".into(),
                        changed: false,
                    },
                },
            },
        );
        assert!(ui.get_host_key_open());
        ui.invoke_host_key_accept();
        let (challenge_request, command) = app
            .0
            .borrow_mut()
            .take_command()
            .expect("host-key accept callback submits response");
        assert!(matches!(
            command,
            AppCommand::RespondChallenge {
                session_id: SessionId(71),
                session_generation: 4,
                challenge_id: id,
                response: ChallengeResponse::AcceptSshHostKey,
            } if id == challenge_id
        ));
        assert!(!ui.get_host_key_open());
        assert!(handle_completion(
            &ui,
            &shared,
            challenge_request,
            &Ok(AppResult::ChallengeResponded),
        ));
        assert!(shared.borrow().sessions.challenge.is_none());

        let active_key = current_key(&shared).expect("active SSH session");
        let close_request = submit_session(
            &ui,
            &shared,
            AppCommand::CloseSession {
                session_id: active_key.id,
                session_generation: active_key.generation,
            },
            SessionAction::Close(active_key),
        )
        .expect("close request accepted");
        assert!(matches!(
            app.0.borrow_mut().take_command().unwrap().1,
            AppCommand::CloseSession { .. }
        ));
        assert!(handle_completion(
            &ui,
            &shared,
            close_request,
            &Ok(AppResult::SessionClosed),
        ));
        assert_eq!(ui.get_session_identity().as_str(), "");
        #[cfg(feature = "ui-introspection")]
        assert_eq!(rendered_status_label(&ui), "No active session");

        ui.invoke_row_activated(0);
        let (failed_open_request, _) = app
            .0
            .borrow_mut()
            .take_command()
            .expect("reopen submits SSH request");
        assert!(handle_completion(
            &ui,
            &shared,
            failed_open_request,
            &Err(AppError::NotFound),
        ));
        assert_eq!(ui.get_session_identity().as_str(), "Qualification SSH");
        assert_eq!(ui.get_session_status().as_str(), "error");
        #[cfg(feature = "ui-introspection")]
        assert_eq!(rendered_status_label(&ui), "Failed · Qualification SSH");
    }

    #[test]
    fn callbacks_render_exact_generation_and_keep_close_and_challenge_safe() {
        i_slint_backend_testing::init_no_event_loop();
        let app = Rc::new(TestApplication::default());
        let toast = Rc::new(VecModel::from(Vec::<crate::ToastEntry>::new()));
        let shared = Rc::new(RefCell::new(crate::application_ui::state::UiState::new(
            app.clone(),
            toast,
            Rc::new(crate::application_ui::state::NoopTerminalPresentationObserver),
            StreamStagingBudget::with_limit(8 * 1024 * 1024),
        )));
        let ui = AppWindow::new().expect("AppWindow");
        wire(&ui, &shared);
        ui.set_tabs(ModelRc::from(Rc::new(VecModel::from(vec![TabItem {
            title: "Current session".into(),
            id: TAB_ROW_ID,
            status: "connected".into(),
            pane_count: 1,
            is_home: false,
            can_duplicate: false,
        }]))));
        ui.set_active_tab(0);

        let key = SessionKey {
            id: SessionId(u64::MAX),
            generation: 7,
        };
        shared.borrow_mut().sessions.current = Some(SessionView {
            key,
            kind: ConnectionKind::Ssh,
            status: "connected".into(),
            renderer: TerminalRenderer::new(14.0, 1.0, TerminalTheme::dark()),
            latest: None,
            frame: None,
            rdp_frame: None,
            latest_resize_request: None,
            last_accepted_resize_request: None,
            size: INITIAL_SIZE,
            target_pixels: (0, 0),
            requested_viewport: 0,
            surface_valid: false,
        });

        let first = snapshot("A");
        handle_notification(
            &ui,
            &shared,
            &AppNotification::TerminalSurface {
                session_id: key.id,
                session_generation: key.generation,
                surface: first.clone(),
            },
        );
        assert!(
            shared
                .borrow()
                .sessions
                .current
                .as_ref()
                .unwrap()
                .surface_valid
        );
        let expected_pixels = shared
            .borrow()
            .sessions
            .current
            .as_ref()
            .unwrap()
            .renderer
            .pixel_size(first.size);
        assert_eq!(ui.get_frame().size().width, expected_pixels.0);
        assert_eq!(ui.get_frame().size().height, expected_pixels.1);

        let stale = snapshot("B");
        handle_notification(
            &ui,
            &shared,
            &AppNotification::TerminalSurface {
                session_id: key.id,
                session_generation: key.generation + 1,
                surface: stale,
            },
        );
        assert!(Arc::ptr_eq(
            shared
                .borrow()
                .sessions
                .current
                .as_ref()
                .unwrap()
                .latest
                .as_ref()
                .unwrap(),
            &first
        ));

        ui.invoke_key_input("x".into(), 0, 0);
        let (_, command) = app
            .0
            .borrow_mut()
            .take_command()
            .expect("key callback submits");
        assert!(
            matches!(command, AppCommand::SessionInput { session_id, session_generation, .. } if session_id == key.id && session_generation == key.generation)
        );

        ui.invoke_pointer(1, 1, 1.0, 1.0, 0);
        assert!(matches!(
            app.0.borrow_mut().take_command().unwrap().1,
            AppCommand::SessionInput {
                input: cm_core::SessionInput::Mouse(_),
                session_id,
                session_generation,
            } if session_id == key.id && session_generation == key.generation
        ));

        ui.invoke_surface_resized(640.0, 480.0);
        assert!(matches!(
            app.0.borrow_mut().take_command().unwrap().1,
            AppCommand::ResizeSession { session_id, session_generation, .. }
                if session_id == key.id && session_generation == key.generation
        ));
        assert_eq!(ui.get_frame().size().width, 640);
        assert_eq!(ui.get_frame().size().height, 480);

        handle_notification(
            &ui,
            &shared,
            &AppNotification::SurfaceResyncRequired {
                session_id: key.id,
                session_generation: key.generation,
            },
        );
        assert!(
            !shared
                .borrow()
                .sessions
                .current
                .as_ref()
                .unwrap()
                .surface_valid
        );
        assert!(
            shared
                .borrow()
                .sessions
                .current
                .as_ref()
                .unwrap()
                .latest
                .is_none()
        );
        assert!(matches!(
            app.0.borrow_mut().take_command().unwrap().1,
            AppCommand::SetViewport { .. }
        ));
        ui.invoke_close_tab(0);
        assert!(
            matches!(app.0.borrow_mut().take_command().unwrap().1, AppCommand::CloseSession { session_id, session_generation } if session_id == key.id && session_generation == key.generation)
        );

        // The router deadline uses an arbitrary process-relative origin; the UI
        // must not assume it can compare that absolute value to wall time.
        let clock = Arc::new(TestClock(AtomicU64::new(0)));
        let router = cm_session::SessionChallengeRouter::new(
            key.id,
            key.generation,
            Arc::new(cm_session::ChallengeIdAllocator::default()),
            clock.clone(),
        );
        let handler = router.keyboard_interactive_handler();
        let driver = std::thread::spawn(move || {
            handler.respond(&KbdInteractiveChallenge {
                name: "Authentication".into(),
                instructions: String::new(),
                prompts: vec![KbdInteractivePrompt {
                    text: "OTP".into(),
                    echo: false,
                }],
            })
        });
        // Let the real router accept the waiter, then advance its injected
        // monotonic clock before polling the pending challenge. The DTO must
        // carry only the remaining TTL at publication, not an absolute time.
        std::thread::sleep(Duration::from_millis(20));
        clock
            .0
            .store(cm_session::SESSION_CHALLENGE_TTL_MS - 42, Ordering::SeqCst);
        let deadline = Instant::now() + Duration::from_secs(1);
        let challenge = loop {
            if let Some(challenge) = router.try_take_pending() {
                break challenge;
            }
            assert!(
                Instant::now() < deadline,
                "router did not publish challenge"
            );
            std::thread::yield_now();
        };

        let mut stale_challenge = challenge.clone();
        stale_challenge.session_generation += 1;
        handle_notification(
            &ui,
            &shared,
            &AppNotification::ChallengeIssued {
                challenge: stale_challenge,
            },
        );
        assert!(!ui.get_kbd_open());

        let challenge_id = challenge.challenge_id;
        assert_eq!(challenge.remaining_ms, 42);
        handle_notification(
            &ui,
            &shared,
            &AppNotification::ChallengeIssued { challenge },
        );
        ui.invoke_kbd_answer_edited(0, "not-submitted".into());
        assert_eq!(
            ui.get_kbd_prompts().row_data(0).unwrap().value.as_str(),
            "not-submitted"
        );
        std::thread::sleep(Duration::from_millis(60));
        expire_challenge(&ui, &shared);
        assert!(!ui.get_kbd_open());
        assert_eq!(ui.get_kbd_prompts().row_count(), 0);
        ui.invoke_kbd_submit();
        assert!(app.0.borrow_mut().take_command().is_none());
        assert!(router.cancel(challenge_id));
        assert!(driver.join().unwrap().is_none());
        handle_notification(
            &ui,
            &shared,
            &AppNotification::ChallengeCancelled {
                session_id: key.id,
                session_generation: key.generation,
                challenge_id,
            },
        );
        assert!(!ui.get_kbd_open());
        assert_eq!(ui.get_kbd_prompts().row_count(), 0);
        assert!(app.0.borrow_mut().take_command().is_none());
    }
}
