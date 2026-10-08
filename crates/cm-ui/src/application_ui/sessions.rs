//! Single-tab terminal presentation backed only by the common Application port.
//! Native `Session` objects remain owned by their service; this module retains
//! only the generation-scoped identity, latest grid, and UI renderer.
#[cfg(not(target_arch = "wasm32"))]
use std::time::{Duration as LocalDuration, Instant as LocalInstant};
use std::{collections::HashMap, rc::Rc, sync::Arc};
#[cfg(target_arch = "wasm32")]
use web_time::{Duration as LocalDuration, Instant as LocalInstant};

use cm_core::{
    ConnectionId, ConnectionKind, Secret,
    application::{
        AppCommand, AppError, AppNotification, AppResult, ChallengeId, ChallengeKind,
        ChallengeResponse, RequestId, SessionId, SessionTarget,
    },
    terminal::{GridSnapshot, TerminalSize},
};
use slint::{ComponentHandle, Image, Model, ModelRc, SharedString, VecModel};

use crate::{AppWindow, KbdPromptRow, TabItem, TerminalRenderer, TerminalTheme};

use super::state::SharedUiState;

const TAB_ROW_ID: i32 = 1;
const INITIAL_SIZE: TerminalSize = TerminalSize { cols: 80, rows: 24 };

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SessionKey {
    id: SessionId,
    generation: u64,
}

#[derive(Debug)]
struct SessionView {
    key: SessionKey,
    status: String,
    renderer: TerminalRenderer,
    latest: Option<Arc<GridSnapshot>>,
    size: TerminalSize,
    target_pixels: (u32, u32),
    requested_viewport: u32,
    surface_valid: bool,
}

#[derive(Debug)]
struct ChallengeState {
    id: ChallengeId,
    session: SessionKey,
    deadline: LocalInstant,
    response_submitted: bool,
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
        move |row_id| {
            if row_id != TAB_ROW_ID {
                return;
            }
            let Some(ui) = weak.upgrade() else { return };
            let key = shared.borrow().sessions.current.as_ref().map(|v| v.key);
            if let Some(key) = key {
                if shared.borrow().sessions.pending.values().any(
                    |action| matches!(action, SessionAction::Close(existing) if *existing == key),
                ) {
                    return;
                }
                submit_session(
                    &ui,
                    &shared,
                    AppCommand::CloseSession {
                        session_id: key.id,
                        session_generation: key.generation,
                    },
                    SessionAction::Close(key),
                );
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
                .filter(|view| view.status == "connected" && view.surface_valid)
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

    ui.on_pointer({
        let shared = shared.clone();
        let weak = ui.as_weak();
        move |button, kind, x, y, mods| {
            let Some(ui) = weak.upgrade() else { return };
            let mapped = {
                let state = shared.borrow();
                let Some(view) = state
                    .sessions
                    .current
                    .as_ref()
                    .filter(|v| v.status == "connected" && v.surface_valid)
                else {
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

    wire_challenge_callbacks(ui, shared);
}

fn open_saved_connection(ui: &AppWindow, shared: &SharedUiState, id: ConnectionId) {
    let connection = shared
        .borrow()
        .workspace
        .as_ref()
        .and_then(|w| w.connections.iter().find(|connection| connection.id == id))
        .cloned();
    let Some(connection) = connection else { return };
    if connection.kind == ConnectionKind::Rdp {
        super::push_toast(
            ui,
            shared,
            "RDP presentation is not available in this terminal view.",
        );
        return;
    }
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
            "Wait for the active terminal request before opening another.",
        );
        return;
    }
    ui.set_overlay_error(false);
    ui.set_overlay_connecting(true);
    ui.set_launchpad_open(false);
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

fn resize_from_surface(ui: &AppWindow, shared: &SharedUiState, width: f32, height: f32) {
    let request = {
        let scale = ui.window().scale_factor();
        let mut state = shared.borrow_mut();
        let Some(view) = state.sessions.current.as_mut() else {
            return;
        };
        if view.status == "error" {
            return;
        }
        view.renderer.set_scale(14.0, scale);
        let metrics = view.renderer.cell_metrics();
        let size = TerminalSize {
            cols: (((width * scale).max(1.0) as u32) / metrics.cell_w.max(1))
                .clamp(1, u16::MAX as u32) as u16,
            rows: (((height * scale).max(1.0) as u32) / metrics.cell_h.max(1))
                .clamp(1, u16::MAX as u32) as u16,
        };
        let target_pixels = (
            (width * scale).round().max(1.0) as u32,
            (height * scale).round().max(1.0) as u32,
        );
        let resized = size != view.size;
        view.size = size;
        let pixels_changed = view.target_pixels != target_pixels;
        view.target_pixels = target_pixels;
        let rendered = if pixels_changed && view.surface_valid {
            view.latest.as_ref().map(|snapshot| {
                Image::from_rgba8(view.renderer.render_to(
                    snapshot,
                    target_pixels.0,
                    target_pixels.1,
                ))
            })
        } else {
            None
        };
        (
            if resized {
                Some((view.key, size))
            } else {
                None
            },
            rendered,
        )
    };
    if let Some(image) = request.1 {
        ui.set_frame(image);
    }
    if let Some((key, size)) = request.0 {
        submit_session(
            ui,
            shared,
            AppCommand::ResizeSession {
                session_id: key.id,
                session_generation: key.generation,
                cols: size.cols,
                rows: size.rows,
            },
            SessionAction::Resize(key, size),
        );
    }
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
            let renderer =
                TerminalRenderer::new(14.0, ui.window().scale_factor(), TerminalTheme::dark());
            let key = SessionKey {
                id: session.id,
                generation: session.generation,
            };
            let view = SessionView {
                key,
                status: status_text(session.status).to_owned(),
                renderer,
                size: INITIAL_SIZE,
                target_pixels: (0, 0),
                requested_viewport: 0,
                latest: None,
                surface_valid: false,
            };
            shared.borrow_mut().sessions.current = Some(view);
            ui.set_tabs(ModelRc::from(Rc::new(VecModel::from(vec![TabItem {
                title: title.into(),
                id: TAB_ROW_ID,
                status: status_text(session.status).into(),
                pane_count: 1,
                is_home: false,
                can_duplicate: false,
            }]))));
            ui.set_active_tab(0);
            ui.set_session_status(status_text(session.status).into());
            ui.set_overlay_connecting(
                session.status == cm_core::application::ApplicationSessionStatus::Connecting,
            );
            ui.set_overlay_error(false);
            ui.set_launchpad_open(false);
            ui.set_frame(Image::default());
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
            if current_key(shared) == Some(key) && *cols == size.cols && *rows == size.rows => {}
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
            if matches!(
                status,
                cm_core::application::ApplicationSessionStatus::Failed(_)
            ) {
                fail_session(ui, shared, key, &format!("{status:?}"));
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
            let image = {
                let mut state = shared.borrow_mut();
                let Some(view) = state.sessions.current.as_mut().filter(|v| v.key == key) else {
                    return true;
                };
                if view.status == "error" {
                    return true;
                }
                let (target_w, target_h) = if view.target_pixels.0 > 0 && view.target_pixels.1 > 0 {
                    view.target_pixels
                } else {
                    view.renderer.pixel_size(surface.size)
                };
                let image = Image::from_rgba8(view.renderer.render_to(surface, target_w, target_h));
                view.latest = Some(surface.clone());
                view.surface_valid = true;
                image
            };
            ui.set_frame(image);
            shared.borrow().terminal_presentation_observer.presented(
                key.id,
                key.generation,
                surface,
            );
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
            let offset = {
                let mut state = shared.borrow_mut();
                let Some(view) = state.sessions.current.as_mut().filter(|v| v.key == key) else {
                    return true;
                };
                if view.status == "error" {
                    return true;
                }
                view.surface_valid = false;
                view.latest = None;
                ui.set_frame(Image::default());
                view.requested_viewport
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
            fail_session(ui, shared, key, &format!("{reason:?}"));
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
        view.surface_valid = false;
        view.latest = None;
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
    ui.set_frame(Image::default());
    ui.set_overlay_connecting(false);
    ui.set_overlay_error(true);
    ui.set_error_reason("Session failed".into());
    ui.set_error_detail(detail.into());
    if matched {
        clear_challenge(ui, shared);
    }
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
    shared.borrow_mut().sessions.challenge = Some(ChallengeState {
        id: dto.challenge_id,
        session: SessionKey {
            id: dto.session_id,
            generation: dto.session_generation,
        },
        deadline: LocalInstant::now() + LocalDuration::from_millis(u64::from(dto.remaining_ms)),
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
        _ => {
            clear_challenge(ui, shared);
            super::push_toast(
                ui,
                shared,
                "This authentication challenge is not supported by the terminal presenter.",
            );
        }
    }
}

fn wire_challenge_callbacks(ui: &AppWindow, shared: &SharedUiState) {
    ui.on_host_key_accept({
        let shared = shared.clone();
        let weak = ui.as_weak();
        move || {
            if let Some(ui) = weak.upgrade() {
                respond_challenge(&ui, &shared, ChallengeResponse::AcceptSshHostKey);
            }
        }
    });
    ui.on_host_key_reject({
        let shared = shared.clone();
        let weak = ui.as_weak();
        move || {
            if let Some(ui) = weak.upgrade() {
                respond_challenge(&ui, &shared, ChallengeResponse::RejectSshHostKey);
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
                ChallengeResponse::KeyboardInteractive(answers),
            );
        }
    });
    ui.on_kbd_cancel({
        let shared = shared.clone();
        let weak = ui.as_weak();
        move || {
            if let Some(ui) = weak.upgrade() {
                respond_challenge(&ui, &shared, ChallengeResponse::Cancel);
            }
        }
    });
}

fn respond_challenge(ui: &AppWindow, shared: &SharedUiState, response: ChallengeResponse) {
    if !challenge_live(ui, shared) {
        return;
    }
    let challenge = {
        let mut state = shared.borrow_mut();
        let Some(challenge) = state.sessions.challenge.as_mut() else {
            return;
        };
        if challenge.response_submitted {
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
}

fn clear_session(ui: &AppWindow, shared: &SharedUiState) {
    let mut state = shared.borrow_mut();
    state.sessions.current = None;
    state.sessions.challenge = None;
    drop(state);
    clear_challenge(ui, shared);
    ui.set_tabs(ModelRc::from(Rc::new(VecModel::<TabItem>::default())));
    ui.set_pane_cells(ModelRc::from(Rc::new(
        VecModel::<crate::PaneCell>::default(),
    )));
    ui.set_frame(Image::default());
    ui.set_overlay_connecting(false);
    ui.set_overlay_error(false);
    ui.set_launchpad_open(true);
    ui.set_session_status("disconnected".into());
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

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use cm_core::{
        application::{AppEvent, Application, ApplicationMailbox, ResultClass, SubmitError},
        ssh::{KbdInteractiveChallenge, KbdInteractivePrompt},
        terminal::{Cell, Color, CursorShape, CursorState},
    };
    use std::{
        cell::RefCell,
        sync::atomic::{AtomicU64, Ordering},
        time::{Duration, Instant},
    };

    #[derive(Default)]
    struct TestClock(AtomicU64);

    impl cm_session::ChallengeClock for TestClock {
        fn now_ms(&self) -> u64 {
            self.0.load(Ordering::SeqCst)
        }
    }

    #[derive(Default)]
    struct TestApplication(RefCell<ApplicationMailbox>);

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

    #[derive(Default)]
    struct RecordingPresentationObserver {
        window: RefCell<Option<slint::Weak<AppWindow>>>,
        presented: RefCell<Vec<(SessionId, u64, Arc<GridSnapshot>, Option<(u32, u32)>)>>,
    }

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
    fn presentation_observer_sees_only_current_healthy_published_surfaces() {
        i_slint_backend_testing::init_no_event_loop();
        let app = Rc::new(TestApplication::default());
        let toast = Rc::new(VecModel::from(Vec::<crate::ToastEntry>::new()));
        let observer = Rc::new(RecordingPresentationObserver::default());
        let shared = Rc::new(RefCell::new(crate::application_ui::state::UiState::new(
            app.clone(),
            toast,
            observer.clone(),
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
            // A complete surface may arrive while the lifecycle event is
            // still Connecting; it is presentable and must release its ACK.
            status: "connecting".into(),
            renderer: TerminalRenderer::new(14.0, 1.0, TerminalTheme::dark()),
            latest: None,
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
                surface: stale,
            },
        );
        assert_eq!(observer.presented.borrow().len(), 2);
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
        )));
        let ui = AppWindow::new().expect("AppWindow");
        wire(&ui, &shared);

        let key = SessionKey {
            id: SessionId(500),
            generation: 8,
        };
        shared.borrow_mut().sessions.current = Some(SessionView {
            key,
            status: "connected".into(),
            renderer: TerminalRenderer::new(14.0, 1.0, TerminalTheme::dark()),
            latest: None,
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

        ui.invoke_close_tab(TAB_ROW_ID);
        assert!(matches!(
            app.0.borrow_mut().take_command().unwrap().1,
            AppCommand::CloseSession {
                session_id,
                session_generation,
            } if session_id == key.id && session_generation == key.generation
        ));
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
        )));
        let ui = AppWindow::new().expect("AppWindow");
        wire(&ui, &shared);

        let key = SessionKey {
            id: SessionId(u64::MAX),
            generation: 7,
        };
        shared.borrow_mut().sessions.current = Some(SessionView {
            key,
            status: "connected".into(),
            renderer: TerminalRenderer::new(14.0, 1.0, TerminalTheme::dark()),
            latest: None,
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
        ui.invoke_close_tab(TAB_ROW_ID);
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
