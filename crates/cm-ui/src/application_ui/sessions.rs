//! Multi-tab session presentation backed only by the common Application port.
//! Native `Session` objects remain owned by their service; this module retains
//! only the generation-scoped identity, latest grid, and UI renderer.
use std::sync::atomic::AtomicIsize;
#[cfg(not(target_arch = "wasm32"))]
use std::time::{Duration as LocalDuration, Instant as LocalInstant};
use std::{
    alloc::Layout,
    collections::{HashMap, HashSet},
    rc::Rc,
    sync::Arc,
};
#[cfg(target_arch = "wasm32")]
use web_time::{Duration as LocalDuration, Instant as LocalInstant};

use cm_core::{
    ConnectionId, ConnectionKind, FrameUpdate, RdpInputEvent, Secret, StagingCredit,
    StreamStagingBudget, StreamStagingBudgetError, TerminalSearchCursor, TerminalSearchDirection,
    TerminalSearchId, TerminalSearchMatch, TerminalSearchOutcome, TerminalSearchReply,
    application::{
        AppCommand, AppError, AppNotification, AppResult, ChallengeId, ChallengeKind,
        ChallengeResponse, RequestId, SessionId, SessionTarget, SubmitError,
    },
    pane::{
        FocusDir, MAX_PANES, MAX_SPLIT_RATIO, MIN_SPLIT_RATIO, PaneExtentLimits, PaneGroup,
        PaneLayout, Side, SplitCheck,
    },
    terminal::{GridSnapshot, TerminalSize},
};
use slint::{
    ComponentHandle, Image, Model, ModelRc, Rgba8Pixel, SharedPixelBuffer, SharedString, VecModel,
};

use crate::{AppWindow, KbdPromptRow, TabItem, TerminalRenderer, TerminalTheme};

use super::state::SharedUiState;

const INITIAL_SIZE: TerminalSize = TerminalSize { cols: 80, rows: 24 };
const MAX_TERMINAL_COLS: u16 = 512;
const MAX_TERMINAL_ROWS: u16 = 256;
const MAX_RDP_FRAME_WIDTH: u16 = 1920;
const MAX_RDP_FRAME_HEIGHT: u16 = 1080;
const MAX_SEARCH_QUERY_BYTES: usize = 4 * 1024;
const MAX_SEARCH_MATCHES: usize = 5_000;
const SEARCH_DEADLINE: LocalDuration = LocalDuration::from_secs(2);
const MAX_TERMINAL_COPY_BYTES: usize = 1024 * 1024;
const MAX_RDP_INPUT_BATCH: usize = 128;
/// Matches `cm_web_protocol::MAX_RDP_INPUT_EVENTS` (512). Headroom above
/// `MAX_RDP_INPUT_BATCH` is reserved exclusively for balancing release events
/// so a full input burst during an admission stall cannot drop `KeyUp` or
/// `MouseUp` and leave remote keys or buttons stuck.
const MAX_RDP_INPUT_BATCH_WITH_RELEASES: usize = 512;

#[derive(Default)]
struct RdpInputBatch {
    queued: Vec<RdpInputEvent>,
    in_flight: Option<RequestId>,
    submitting: bool,
    overflow_reported: bool,
}

fn is_release_only_batch(events: &[RdpInputEvent]) -> bool {
    if events.is_empty() {
        return false;
    }
    let mut index = 0;
    while index < events.len() {
        match events[index] {
            RdpInputEvent::KeyUp { .. } | RdpInputEvent::MouseUp { .. } => {
                index += 1;
            }
            RdpInputEvent::MouseMove { .. }
                if matches!(events.get(index + 1), Some(RdpInputEvent::MouseUp { .. })) =>
            {
                index += 2;
            }
            _ => return false,
        }
    }
    true
}

impl RdpInputBatch {
    fn enqueue(&mut self, events: &[RdpInputEvent]) -> bool {
        let replace_move = matches!(self.queued.last(), Some(RdpInputEvent::MouseMove { .. }))
            && matches!(events.first(), Some(RdpInputEvent::MouseMove { .. }));
        let limit = if is_release_only_batch(events) {
            MAX_RDP_INPUT_BATCH_WITH_RELEASES
        } else {
            MAX_RDP_INPUT_BATCH
        };
        if self.queued.len() + events.len() - usize::from(replace_move) > limit {
            return false;
        }
        if replace_move {
            self.queued.pop();
        }
        self.queued.extend_from_slice(events);
        true
    }
}

#[repr(C)]
struct SharedVectorHeaderLayout {
    refcount: AtomicIsize,
    size: usize,
    capacity: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct SessionKey {
    id: SessionId,
    generation: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct TabGroupId(u64);

#[derive(Debug)]
struct SessionPaneGroup {
    row_id: i32,
    panes: Vec<SessionKey>,
    pane_group: PaneGroup,
    zoomed_pane: Option<usize>,
    custom_title: Option<String>,
}

impl SessionPaneGroup {
    fn single(row_id: i32, key: SessionKey) -> Self {
        Self {
            row_id,
            panes: vec![key],
            pane_group: PaneGroup::single(),
            zoomed_pane: None,
            custom_title: None,
        }
    }

    fn effective_title(&self, sessions: &SessionUiState) -> String {
        if let Some(custom) = self.custom_title.as_deref() {
            return custom.to_owned();
        }
        self.focused_key()
            .and_then(|key| sessions.view(key))
            .map(|view| view.title.clone())
            .unwrap_or_default()
    }

    fn focused(&self) -> usize {
        self.pane_group.focused()
    }

    fn focused_key(&self) -> Option<SessionKey> {
        self.panes.get(self.pane_group.focused()).copied()
    }

    fn set_focused(&mut self, pane: usize) {
        self.pane_group.set_focused(pane);
    }

    fn split_at(
        &mut self,
        target_pane: usize,
        layout: PaneLayout,
        side: Side,
        key: SessionKey,
    ) -> Option<usize> {
        let new_id = self.pane_group.split_at(target_pane, layout, side)?;
        self.panes.push(key);
        debug_assert_eq!(self.panes.len(), self.pane_group.count());
        debug_assert_eq!(new_id, self.panes.len() - 1);
        self.zoomed_pane = None;
        Some(new_id)
    }

    fn remove_pane(&mut self, pane_index: usize) -> Option<SessionKey> {
        if pane_index >= self.panes.len() {
            return None;
        }
        if self.panes.len() <= 1 {
            self.zoomed_pane = None;
            return Some(self.panes.remove(0));
        }
        self.pane_group.close(pane_index)?;
        let key = self.panes.remove(pane_index);
        debug_assert_eq!(self.panes.len(), self.pane_group.count());
        self.zoomed_pane = match self.zoomed_pane {
            Some(z) if z == pane_index || self.panes.len() <= 1 => None,
            Some(z) if z > pane_index => Some(z - 1),
            other => other,
        };
        Some(key)
    }

    fn retain_sessions(&mut self, desired: &HashSet<SessionKey>) -> bool {
        for idx in (0..self.panes.len()).rev() {
            if !desired.contains(&self.panes[idx]) {
                let _ = self.remove_pane(idx);
            }
        }
        !self.panes.is_empty()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OpenPlacement {
    NewTab,
    Split {
        group: TabGroupId,
        tab_row_id: i32,
        anchor: SessionKey,
        target_pane: usize,
        layout: PaneLayout,
        side: Side,
    },
    Replace {
        group: TabGroupId,
        tab_row_id: i32,
        replacing: SessionKey,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BrowserReconnectTarget {
    Saved(ConnectionId),
    GatewayTerminal,
}

#[derive(Debug)]
struct SessionView {
    key: SessionKey,
    title: String,
    kind: ConnectionKind,
    status: String,
    saved_connection_id: Option<cm_core::ConnectionId>,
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
    surface_serial: u64,
    selection: crate::selection::PaneSelectionState,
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

struct ChallengeState {
    id: ChallengeId,
    session: SessionKey,
    deadline: LocalInstant,
    kind: ChallengeUiKind,
    response_submitted: bool,
    dto: cm_core::application::ChallengeDto,
    draft: Vec<Secret>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChallengeUiKind {
    SshHost,
    RdpCertificate,
    KeyboardInteractive,
}

#[derive(Debug)]
enum SessionAction {
    Open {
        title: String,
        kind: ConnectionKind,
        saved_connection_id: Option<cm_core::ConnectionId>,
        placement: OpenPlacement,
    },
    Close(SessionKey),
    CloseForReconnect(SessionKey),
    Input(SessionKey),
    Resize(SessionKey, TerminalSize),
    Viewport(SessionKey, u32),
    Respond(SessionKey, ChallengeId),
    TerminalSearch {
        key: SessionKey,
        search_id: TerminalSearchId,
        kind: TerminalSearchRequestKind,
    },
    TerminalSearchViewport {
        key: SessionKey,
        navigation: SearchViewportNavigation,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TerminalSearchRequestKind {
    Start,
    Continue,
    Cancel,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TerminalSearchTarget {
    key: SessionKey,
    tab_id: i32,
    pane: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SearchNavigation {
    request: RequestId,
    search_id: TerminalSearchId,
    match_index: usize,
    revision: cm_core::TerminalContentRevision,
    offset: u32,
    baseline_surface_serial: u64,
    viewport_accepted: bool,
    snapshot_accepted: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SearchViewportNavigation {
    search_id: TerminalSearchId,
    match_index: usize,
    revision: cm_core::TerminalContentRevision,
    offset: u32,
    baseline_surface_serial: u64,
}

#[derive(Clone, Default)]
struct TerminalSearchUiState {
    open: bool,
    target: Option<TerminalSearchTarget>,
    query: String,
    search_id: Option<TerminalSearchId>,
    revision: Option<cm_core::TerminalContentRevision>,
    matches: Vec<TerminalSearchMatch>,
    current: Option<usize>,
    next_cursor: Option<TerminalSearchCursor>,
    started: Option<LocalInstant>,
    pending_request: Option<RequestId>,
    navigation: Option<SearchNavigation>,
    status: String,
    retry_enabled: bool,
}

const CLOSE_MODAL_KEY_ESCAPE: i32 = 1;
const CLOSE_MODAL_KEY_TAB_FORWARD: i32 = 2;
const CLOSE_MODAL_KEY_TAB_BACKWARD: i32 = 3;
const CLOSE_MODAL_KEY_ACTIVATE: i32 = 4;
const CLOSE_MODAL_CONTROL_COUNT: i32 = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
enum BrowserCloseIntent {
    Tab(TabGroupId),
    Tabs(Vec<TabGroupId>),
    Pane { group: TabGroupId, key: SessionKey },
}

#[derive(Clone, Debug, Default, PartialEq)]
struct BrowserDropOverlayCache {
    active: bool,
    visible: bool,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    hint: String,
}

#[derive(Clone, Copy, Debug)]
struct DropPointerGeometry {
    pointer_x: f32,
    pointer_y: f32,
    area_w: f32,
    area_h: f32,
    split_gutter: f32,
}

pub(crate) struct SessionUiState {
    /// The active view stays in `current` so the input/render paths have one
    /// explicit authority. Inactive views are retained by exact generation.
    current: Option<SessionView>,
    background: HashMap<SessionKey, SessionView>,
    tab_order: Vec<TabGroupId>,
    pane_groups: HashMap<TabGroupId, SessionPaneGroup>,
    next_group_id: u64,
    pending_rename_group: Option<TabGroupId>,
    pending_close: Option<BrowserCloseIntent>,
    close_modal_global_keys: HashSet<String>,
    close_modal_rdp_keys: HashSet<(String, i32)>,
    launchpad_query: String,
    challenge: Option<ChallengeState>,
    pending_challenges: HashMap<SessionKey, ChallengeState>,
    early_status: HashMap<SessionKey, cm_core::application::ApplicationSessionStatus>,
    next_tab_row_id: i32,
    pending: HashMap<RequestId, SessionAction>,
    quick_connect_pending: Option<RequestId>,
    last_failed_open_target: Option<BrowserReconnectTarget>,
    pub(super) batch_rdp_inputs: bool,
    rdp_pointer_capture: Option<RdpPointerCapture>,
    rdp_input_batches: HashMap<SessionKey, RdpInputBatch>,
    /// Exact accepted RDP key-down transitions, retained per session so
    /// changing active tabs can balance all keys without cross-target input.
    pressed_rdp_keys: HashMap<SessionKey, HashSet<(u8, bool)>>,
    /// PS/2 scancodes suppressed while Settings or a blocking modal handled
    /// their key-down so the matching key-up never leaks to RDP after close.
    suppressed_rdp_shortcut_keys: HashSet<(u8, bool)>,
    /// Read-only default keymap used by the shared browser/WASM UI.
    keymap: cm_core::Keymap,
    /// Chord-agnostic release-swallow latch for shortcuts consumed at the
    /// global / overlay / palette capture layer.
    global_shortcut_latch: crate::shortcuts::GlobalShortcutReleaseLatch,
    terminal_search: TerminalSearchUiState,
    drop_overlay: BrowserDropOverlayCache,
    session_area_w: f32,
    session_area_h: f32,
    zoom_deferred_terminal: HashSet<SessionKey>,
    zoom_deferred_rdp: HashMap<SessionKey, Arc<FrameUpdate>>,
    pane_cells_model: Rc<VecModel<crate::PaneCell>>,
    pane_dividers_model: Rc<VecModel<crate::PaneDivider>>,
    pane_models_bound: bool,
    #[cfg(test)]
    pane_cells_set_vec_count: usize,
    #[cfg(test)]
    pane_cells_set_row_data_count: usize,
    #[cfg(test)]
    terminal_raster_counts: HashMap<SessionKey, usize>,
    #[cfg(test)]
    rdp_raster_counts: HashMap<SessionKey, usize>,
}

impl SessionUiState {
    pub(super) fn new() -> Self {
        Self {
            current: None,
            background: HashMap::new(),
            tab_order: Vec::new(),
            pane_groups: HashMap::new(),
            next_group_id: 0,
            pending_rename_group: None,
            pending_close: None,
            close_modal_global_keys: HashSet::new(),
            close_modal_rdp_keys: HashSet::new(),
            launchpad_query: String::new(),
            challenge: None,
            pending_challenges: HashMap::new(),
            early_status: HashMap::new(),
            next_tab_row_id: 0,
            pending: HashMap::new(),
            quick_connect_pending: None,
            last_failed_open_target: None,
            batch_rdp_inputs: cfg!(target_arch = "wasm32"),
            rdp_pointer_capture: None,
            rdp_input_batches: HashMap::new(),
            pressed_rdp_keys: HashMap::new(),
            suppressed_rdp_shortcut_keys: HashSet::new(),
            keymap: cm_core::Keymap::default(),
            global_shortcut_latch: crate::shortcuts::GlobalShortcutReleaseLatch::default(),
            terminal_search: TerminalSearchUiState::default(),
            drop_overlay: BrowserDropOverlayCache::default(),
            session_area_w: 0.0,
            session_area_h: 0.0,
            zoom_deferred_terminal: HashSet::new(),
            zoom_deferred_rdp: HashMap::new(),
            pane_cells_model: Rc::new(VecModel::default()),
            pane_dividers_model: Rc::new(VecModel::default()),
            pane_models_bound: false,
            #[cfg(test)]
            pane_cells_set_vec_count: 0,
            #[cfg(test)]
            pane_cells_set_row_data_count: 0,
            #[cfg(test)]
            terminal_raster_counts: HashMap::new(),
            #[cfg(test)]
            rdp_raster_counts: HashMap::new(),
        }
    }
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

pub(super) fn suspend_for_reconnect(ui: &slint::Weak<AppWindow>, shared: &SharedUiState) {
    let (terminal, rdp) = {
        let mut state = shared.borrow_mut();
        let mut terminal = Vec::new();
        let mut rdp = Vec::new();
        let mut suspend = |view: &mut SessionView| {
            view.surface_valid = false;
            view.status = "reconnecting".to_owned();
            view.latest_resize_request = None;
            view.last_accepted_resize_request = None;
            view.frame = None;
            if let Some(snapshot) = view.latest.take() {
                terminal.push((view.key, snapshot));
            }
            if let Some(surface) = view.rdp_frame.take() {
                rdp.push((view.key, surface.source));
            }
        };
        if let Some(view) = state.sessions.current.as_mut() {
            suspend(view);
        }
        for view in state.sessions.background.values_mut() {
            suspend(view);
        }
        state.sessions.challenge = None;
        state.sessions.pending_challenges.clear();
        state.sessions.early_status.clear();
        state.sessions.zoom_deferred_terminal.clear();
        rdp.extend(state.sessions.zoom_deferred_rdp.drain());
        state.sessions.clear_rdp_input();
        state.sessions.terminal_search = TerminalSearchUiState::default();
        (terminal, rdp)
    };
    if let Some(ui) = ui.upgrade() {
        clear_browser_drop_overlay(&ui, shared);
        ui.invoke_cancel_active_drags();
        ui.set_frame(Image::default());
        ui.set_rdp_frame(Image::default());
        ui.set_rdp_active(false);
        // Drop the Slint model's image references before retiring the
        // presentation snapshots below. Rebuild from the now-empty SessionView
        // frames so the split slots, identities, and reconnecting chrome stay
        // visible while no stale surface image remains mounted.
        clear_browser_pane_cells(&ui, shared);
        rebuild_browser_pane_cells(&ui, shared);
        clear_challenge_ui(&ui);
        ui.set_terminal_search_open(false);
    }
    let state = shared.borrow();
    for (key, snapshot) in terminal {
        state
            .terminal_presentation_observer
            .retired(key.id, key.generation, snapshot);
    }
    for (key, frame) in rdp {
        state
            .rdp_presentation_observer
            .retired(key.id, key.generation, frame);
    }
    if let Some(observer) = state.rdp_geometry_observer.as_ref() {
        observer.invalidated();
    }
}

pub(super) fn reconcile_bootstrap_roster(
    ui: &AppWindow,
    shared: &SharedUiState,
    sessions: &[cm_core::application::SessionDto],
) {
    let scale = ui.window().scale_factor();
    let (retired, active_index) = {
        let mut state = shared.borrow_mut();
        state.sessions.last_failed_open_target = None;
        let saved_titles = state
            .workspace
            .as_ref()
            .map(|workspace| {
                workspace
                    .connections
                    .iter()
                    .map(|connection| (connection.id, connection.name.clone()))
                    .collect::<HashMap<_, _>>()
            })
            .unwrap_or_default();
        let current_key = state.sessions.current.as_ref().map(|view| view.key);
        let mut views = std::mem::take(&mut state.sessions.background);
        if let Some(current) = state.sessions.current.take() {
            views.insert(current.key, current);
        }
        let mut desired = HashSet::with_capacity(sessions.len());
        let mut ordered_keys = Vec::with_capacity(sessions.len());
        for session in sessions {
            let key = SessionKey {
                id: session.id,
                generation: session.generation,
            };
            if !desired.insert(key) {
                continue;
            }
            ordered_keys.push(key);
            let view = views.remove(&key).unwrap_or_else(|| {
                let title = session
                    .saved_connection_id
                    .and_then(|connection_id| saved_titles.get(&connection_id).cloned())
                    .unwrap_or_else(|| {
                        match session.kind {
                            ConnectionKind::Ssh => "SSH session",
                            ConnectionKind::Rdp => "RDP session",
                            ConnectionKind::Telnet => "Telnet session",
                            ConnectionKind::LocalTerminal => "Terminal session",
                        }
                        .to_owned()
                    });
                SessionView {
                    key,
                    title,
                    kind: session.kind,
                    status: status_text(session.status).to_owned(),
                    saved_connection_id: session.saved_connection_id,
                    renderer: TerminalRenderer::new(14.0, scale, TerminalTheme::dark()),
                    latest: None,
                    frame: None,
                    rdp_frame: None,
                    latest_resize_request: None,
                    last_accepted_resize_request: None,
                    size: INITIAL_SIZE,
                    target_pixels: (0, 0),
                    requested_viewport: 0,
                    surface_valid: false,
                    surface_serial: 0,
                    selection: crate::selection::PaneSelectionState::default(),
                }
            });
            let mut view = view;
            view.kind = session.kind;
            view.status = status_text(session.status).to_owned();
            if session.saved_connection_id.is_some() {
                view.saved_connection_id = session.saved_connection_id;
            }
            view.surface_valid = false;
            state.sessions.background.insert(key, view);
        }

        let retired = views.into_values().collect::<Vec<_>>();
        state
            .sessions
            .pane_groups
            .retain(|_, group| group.retain_sessions(&desired));
        let live_groups = state
            .sessions
            .pane_groups
            .keys()
            .copied()
            .collect::<HashSet<_>>();
        state
            .sessions
            .tab_order
            .retain(|id| live_groups.contains(id));

        let grouped = state
            .sessions
            .pane_groups
            .values()
            .flat_map(|group| group.panes.iter().copied())
            .collect::<HashSet<_>>();
        let used_rows = ui
            .get_tabs()
            .iter()
            .map(|row| row.id)
            .collect::<HashSet<_>>();
        for key in ordered_keys
            .iter()
            .copied()
            .filter(|key| !grouped.contains(key))
        {
            let row_id = state.sessions.allocate_tab_row_id(&used_rows);
            state.sessions.insert_single_tab(key, row_id);
        }

        let selected = current_key
            .filter(|key| desired.contains(key))
            .or_else(|| state.sessions.key_at(0));
        if let Some(key) = selected {
            state.sessions.current = state.sessions.background.remove(&key);
        }
        for session in sessions {
            if let Some(conn_id) = session.saved_connection_id
                && !state
                    .session_recents
                    .iter()
                    .any(|(existing, _)| *existing == conn_id)
            {
                state.record_session_recent(conn_id, crate::tree::now_secs());
            }
        }
        (
            retired,
            selected.and_then(|key| state.sessions.tab_index_for_key(key)),
        )
    };

    for view in retired {
        retire_view(ui, shared, view, false);
    }
    let stale_deferred_rdp: Vec<_> = {
        let mut state = shared.borrow_mut();
        state.sessions.zoom_deferred_terminal.clear();
        state.sessions.zoom_deferred_rdp.drain().collect()
    };
    for (key, source) in stale_deferred_rdp {
        shared
            .borrow()
            .rdp_presentation_observer
            .retired(key.id, key.generation, source);
    }

    let rows = {
        let state = shared.borrow();
        state
            .sessions
            .tab_order
            .iter()
            .filter_map(|id| {
                let group = state.sessions.pane_groups.get(id)?;
                let key = group.focused_key()?;
                let view = state.sessions.view(key)?;
                Some(TabItem {
                    title: group.effective_title(&state.sessions).into(),
                    id: group.row_id,
                    status: view.status.clone().into(),
                    image: Image::default(),
                    pane_count: group.panes.len() as i32,
                    is_home: false,
                    can_duplicate: can_duplicate_view(ui, &state, view),
                    move_targets: Default::default(),
                    color_label: session_color_label(&state, view),
                })
            })
            .collect::<Vec<_>>()
    };
    ui.set_tabs(ModelRc::from(Rc::new(VecModel::from(rows))));
    if let Some(index) = active_index {
        ui.set_active_tab(index as i32);
    }
    clear_browser_drop_overlay(ui, shared);
    ui.invoke_cancel_active_drags();
    refresh_browser_pane_move_targets(ui, shared);
    let current = {
        let state = shared.borrow();
        state.sessions.current.as_ref().map(|view| {
            (
                view.kind,
                view.title.clone(),
                view.status.clone(),
                view.key,
                view.latest.clone(),
            )
        })
    };
    if let Some((kind, title, status, key, snap)) = current {
        ui.set_frame(Image::default());
        ui.set_rdp_frame(Image::default());
        ui.set_rdp_active(kind == ConnectionKind::Rdp);
        ui.set_session_identity(title.into());
        ui.set_session_status(status.clone().into());
        ui.set_overlay_connecting(status == "connecting");
        ui.set_overlay_error(status == "error");
        set_rdp_surface_key(ui, key);
        publish_single_pane_scroll_state(
            ui,
            (kind != ConnectionKind::Rdp)
                .then_some(snap.as_deref())
                .flatten(),
            true,
        );
    } else if sessions.is_empty() {
        show_no_session_presentation(ui, shared);
    } else {
        ui.set_frame(Image::default());
        ui.set_rdp_frame(Image::default());
        ui.set_rdp_active(false);
        publish_single_pane_scroll_state(ui, None, false);
    }
    rebuild_browser_pane_cells(ui, shared);
    refresh_session_actions(ui, shared);
    refresh_recents(ui, shared);
    let has_active_session = shared.borrow().sessions.current.is_some();
    if has_active_session {
        // Bootstrap may select a session after TerminalSurface's initial
        // layout timer already ran against the empty home view. Requesting
        // focus refreshes the mounted surface dimensions for that session.
        ui.invoke_focus_active_session();
    }
}

fn session_color_label(state: &super::state::UiState, view: &SessionView) -> i32 {
    let Some(ws) = state.workspace.as_ref() else {
        return 0;
    };
    crate::tree::effective_connection_color_idx(
        view.saved_connection_id,
        &ws.connections,
        &ws.groups,
    )
}

/// Refresh open browser tab and split-pane effective colour labels in place
/// via `set_row_data` whenever workspace connections/groups or pane focus
/// change, without recreating live `PaneSlot`s.
pub(super) fn refresh_session_colors(ui: &AppWindow, shared: &SharedUiState) {
    let (tab_colors, pane_colors) = {
        let state = shared.borrow();
        let tab_colors: Vec<(i32, i32)> = state
            .sessions
            .tab_order
            .iter()
            .filter_map(|id| {
                let group = state.sessions.pane_groups.get(id)?;
                let key = group.focused_key()?;
                let view = state.sessions.view(key)?;
                Some((group.row_id, session_color_label(&state, view)))
            })
            .collect();
        let pane_colors: Vec<(i32, i32)> = state
            .sessions
            .current
            .as_ref()
            .map(|view| view.key)
            .and_then(|key| state.sessions.group_for_key(key))
            .and_then(|group_id| state.sessions.pane_groups.get(&group_id))
            .filter(|group| group.panes.len() > 1)
            .map(|group| {
                group
                    .panes
                    .iter()
                    .enumerate()
                    .filter_map(|(pane_idx, &key)| {
                        let view = state.sessions.view(key)?;
                        Some((pane_idx as i32, session_color_label(&state, view)))
                    })
                    .collect()
            })
            .unwrap_or_default();
        (tab_colors, pane_colors)
    };
    let tabs_model = ui.get_tabs();
    for row_idx in 0..tabs_model.row_count() {
        if let Some(mut row) = tabs_model.row_data(row_idx)
            && let Some((_, color)) = tab_colors.iter().find(|(id, _)| *id == row.id)
            && row.color_label != *color
        {
            row.color_label = *color;
            tabs_model.set_row_data(row_idx, row);
        }
    }
    let pane_model = ui.get_pane_cells();
    for row_idx in 0..pane_model.row_count() {
        if let Some(mut cell) = pane_model.row_data(row_idx)
            && let Some((_, color)) = pane_colors.iter().find(|(pane, _)| *pane == cell.pane)
            && cell.color_label != *color
        {
            cell.color_label = *color;
            pane_model.set_row_data(row_idx, cell);
        }
    }
}

fn show_no_session_presentation(ui: &AppWindow, shared: &SharedUiState) {
    shared.borrow_mut().sessions.last_failed_open_target = None;
    ui.set_frame(Image::default());
    ui.set_rdp_frame(Image::default());
    ui.set_rdp_active(false);
    publish_single_pane_scroll_state(ui, None, false);
    ui.set_pane_layout(0);
    clear_browser_drop_overlay(ui, shared);
    ui.invoke_cancel_active_drags();
    clear_browser_pane_cells(ui, shared);
    ui.set_active_pane(0);
    ui.set_session_status("disconnected".into());
    ui.set_session_identity(SharedString::default());
    ui.set_overlay_connecting(false);
    ui.set_overlay_error(false);
    ui.set_connecting_kind(SharedString::default());
    ui.set_session_insecure(false);
    ui.set_terminal_search_open(false);
    ui.set_launchpad_greeting(crate::launchpad_query::current_greeting().into());
    ui.set_launchpad_open(true);
}

pub(super) fn open_saved_connection_new_tab(
    ui: &AppWindow,
    shared: &SharedUiState,
    id: ConnectionId,
) {
    open_saved_connection(ui, shared, id, OpenPlacement::NewTab);
}

pub(super) fn palette_tabs(
    ui: &AppWindow,
    state: &super::state::UiState,
) -> Vec<crate::palette::PaletteTabEntry> {
    let tabs_model = ui.get_tabs();
    state
        .sessions
        .tab_order
        .iter()
        .enumerate()
        .filter_map(|(tab_idx, group_id)| {
            let group = state.sessions.pane_groups.get(group_id)?;
            let title = tabs_model
                .row_data(tab_idx)
                .map(|row| row.title.to_string())
                .or_else(|| {
                    group
                        .focused_key()
                        .and_then(|key| state.sessions.view(key))
                        .map(|view| view.title.clone())
                })
                .unwrap_or_default();
            Some(crate::palette::PaletteTabEntry {
                tab_idx,
                tab_id: u32::try_from(group.row_id).unwrap_or(tab_idx as u32 + 1),
                title,
                is_home: false,
                pane_count: group.panes.len(),
            })
        })
        .collect()
}

pub(super) fn active_tab_pane_summary(
    ui: &AppWindow,
    state: &super::state::UiState,
) -> (Option<usize>, usize, bool) {
    let Some(tab_idx) = usize::try_from(ui.get_active_tab()).ok() else {
        return (None, 0, false);
    };
    let Some(group_id) = state.sessions.tab_order.get(tab_idx).copied() else {
        return (None, 0, false);
    };
    let Some(group) = state.sessions.pane_groups.get(&group_id) else {
        return (None, 0, false);
    };
    (
        Some(tab_idx),
        group.panes.len(),
        group.zoomed_pane.is_some(),
    )
}

pub(super) fn focused_session_kind(
    state: &super::state::UiState,
) -> crate::palette::FocusedSessionKind {
    let Some(view) = state.sessions.current.as_ref() else {
        return crate::palette::FocusedSessionKind::None;
    };
    if view.status != "connected" {
        return crate::palette::FocusedSessionKind::None;
    }
    match view.kind {
        ConnectionKind::Rdp => crate::palette::FocusedSessionKind::Rdp,
        ConnectionKind::Ssh | ConnectionKind::Telnet | ConnectionKind::LocalTerminal => {
            crate::palette::FocusedSessionKind::Terminal {
                has_selection: view.selection.selection().is_some(),
            }
        }
    }
}

pub(super) fn status_for_saved_connection(
    state: &super::state::UiState,
    conn_id: ConnectionId,
) -> &'static str {
    let status = state
        .sessions
        .current
        .as_ref()
        .filter(|view| view.saved_connection_id == Some(conn_id))
        .or_else(|| {
            state
                .sessions
                .background
                .values()
                .find(|view| view.saved_connection_id == Some(conn_id))
        })
        .map(|view| view.status.as_str());
    match status {
        Some("connected") => "connected",
        Some("connecting" | "reconnecting") => "connecting",
        Some("error") => "error",
        _ => "disconnected",
    }
}

impl SessionUiState {
    fn view(&self, key: SessionKey) -> Option<&SessionView> {
        self.current
            .as_ref()
            .filter(|view| view.key == key)
            .or_else(|| self.background.get(&key))
    }

    fn view_mut(&mut self, key: SessionKey) -> Option<&mut SessionView> {
        if self.current.as_ref().is_some_and(|view| view.key == key) {
            self.current.as_mut()
        } else {
            self.background.get_mut(&key)
        }
    }

    fn key_at(&self, index: usize) -> Option<SessionKey> {
        let group = self.pane_groups.get(self.tab_order.get(index)?)?;
        group.focused_key()
    }

    fn group_for_key(&self, key: SessionKey) -> Option<TabGroupId> {
        self.pane_groups
            .iter()
            .find_map(|(id, group)| group.panes.contains(&key).then_some(*id))
    }

    fn is_pane_focused(&self, key: SessionKey) -> bool {
        let Some(group_id) = self.group_for_key(key) else {
            return true;
        };
        let Some(group) = self.pane_groups.get(&group_id) else {
            return true;
        };
        group.panes.len() <= 1 || group.focused_key() == Some(key)
    }

    fn tab_index_for_key(&self, key: SessionKey) -> Option<usize> {
        let group = self.group_for_key(key)?;
        self.tab_order
            .iter()
            .position(|candidate| *candidate == group)
    }

    fn insert_single_tab(&mut self, key: SessionKey, row_id: i32) -> Option<(TabGroupId, usize)> {
        let id = self.allocate_group_id()?;
        self.tab_order.push(id);
        self.pane_groups
            .insert(id, SessionPaneGroup::single(row_id, key));
        Some((id, self.tab_order.len() - 1))
    }

    fn allocate_group_id(&mut self) -> Option<TabGroupId> {
        let id = self.next_group_id.checked_add(1)?;
        self.next_group_id = id;
        Some(TabGroupId(id))
    }

    pub(super) fn clear_rdp_input(&mut self) {
        self.rdp_pointer_capture = None;
        self.rdp_input_batches.clear();
        self.pressed_rdp_keys.clear();
    }

    fn allocate_tab_row_id(&mut self, used: &HashSet<i32>) -> i32 {
        let mut candidate = self.next_tab_row_id.max(1);
        while used.contains(&candidate) {
            candidate = candidate
                .checked_add(1)
                .filter(|next| *next > 0)
                .unwrap_or(1);
        }
        self.next_tab_row_id = candidate
            .checked_add(1)
            .filter(|next| *next > 0)
            .unwrap_or(1);
        candidate
    }
}

fn close_pending(shared: &SharedUiState, key: SessionKey) -> bool {
    shared
        .borrow()
        .sessions
        .pending
        .values()
        .any(|action| matches!(action, SessionAction::Close(pending) if *pending == key))
}

fn is_reconnect_replace_pending_for(sessions: &SessionUiState, key: SessionKey) -> bool {
    sessions.pending.values().any(|action| {
        matches!(
            action,
            SessionAction::CloseForReconnect(pending) if *pending == key
        ) || matches!(
            action,
            SessionAction::Open {
                placement: OpenPlacement::Replace { replacing, .. },
                ..
            } if *replacing == key
        )
    })
}

fn reconnect_replace_pending(shared: &SharedUiState, key: SessionKey) -> bool {
    is_reconnect_replace_pending_for(&shared.borrow().sessions, key)
}

fn request_close_session(ui: &AppWindow, shared: &SharedUiState, key: SessionKey) {
    if close_pending(shared, key) {
        return;
    }
    if shared
        .borrow()
        .sessions
        .terminal_search
        .target
        .is_some_and(|target| target.key == key)
    {
        close_terminal_search(ui, shared);
    }
    let is_rdp = shared
        .borrow()
        .sessions
        .view(key)
        .is_some_and(|view| view.kind == ConnectionKind::Rdp);
    if is_rdp
        && (!release_session_inputs(ui, shared, key) || !flush_rdp_input_batch(ui, shared, key))
    {
        super::push_toast(
            ui,
            shared,
            "Release held remote input before closing this session.",
        );
        return;
    }
    let submitted = submit_session(
        ui,
        shared,
        AppCommand::CloseSession {
            session_id: key.id,
            session_generation: key.generation,
        },
        SessionAction::Close(key),
    );
    if submitted.is_some() {
        super::browser_clipboard::retire(
            ui,
            shared,
            super::BrowserClipboardSessionKey {
                session_id: key.id,
                generation: key.generation,
            },
        );
        refresh_session_actions(ui, shared);
    }
}

fn tab_index(shared: &SharedUiState, key: SessionKey) -> Option<usize> {
    shared.borrow().sessions.tab_index_for_key(key)
}

fn set_tab_image(ui: &AppWindow, index: usize, image: Image) {
    if let Some(mut row) = ui.get_tabs().row_data(index) {
        row.image = image;
        ui.get_tabs().set_row_data(index, row);
    }
}

fn connection_kind_tag(kind: ConnectionKind) -> &'static str {
    match kind {
        ConnectionKind::Ssh => "SSH",
        ConnectionKind::Rdp => "RDP",
        ConnectionKind::Telnet => "TELNET",
        ConnectionKind::LocalTerminal => "LOCAL",
    }
}

fn ensure_pane_models_bound(ui: &AppWindow, shared: &SharedUiState) {
    let models = {
        let mut state = shared.borrow_mut();
        if state.sessions.pane_models_bound {
            return;
        }
        state.sessions.pane_models_bound = true;
        (
            state.sessions.pane_cells_model.clone(),
            state.sessions.pane_dividers_model.clone(),
        )
    };
    ui.set_pane_cells(ModelRc::from(models.0));
    ui.set_pane_dividers(ModelRc::from(models.1));
}

fn clear_browser_pane_cells(ui: &AppWindow, shared: &SharedUiState) {
    ensure_pane_models_bound(ui, shared);
    let (cells_model, dividers_model) = {
        let state = shared.borrow();
        (
            state.sessions.pane_cells_model.clone(),
            state.sessions.pane_dividers_model.clone(),
        )
    };
    if cells_model.row_count() > 0 {
        cells_model.set_vec(Vec::new());
        #[cfg(test)]
        {
            shared.borrow_mut().sessions.pane_cells_set_vec_count += 1;
        }
    }
    if dividers_model.row_count() > 0 {
        dividers_model.set_vec(Vec::new());
    }
    if ui.get_pane_zoomed() {
        ui.set_pane_zoomed(false);
    }
}

fn rebuild_browser_pane_cells(ui: &AppWindow, shared: &SharedUiState) {
    sync_browser_pane_cells(ui, shared, true);
}

fn sync_browser_pane_cells_in_place(ui: &AppWindow, shared: &SharedUiState) {
    sync_browser_pane_cells(ui, shared, false);
}

fn sync_browser_pane_cells(ui: &AppWindow, shared: &SharedUiState, force_rebuild: bool) {
    ensure_pane_models_bound(ui, shared);
    let model = {
        let state = shared.borrow();
        let cells_model = state.sessions.pane_cells_model.clone();
        let dividers_model = state.sessions.pane_dividers_model.clone();
        let Some(group_id) = usize::try_from(ui.get_active_tab())
            .ok()
            .and_then(|index| state.sessions.tab_order.get(index))
            .copied()
        else {
            drop(state);
            clear_browser_pane_cells(ui, shared);
            return;
        };
        let Some(group) = state.sessions.pane_groups.get(&group_id) else {
            drop(state);
            clear_browser_pane_cells(ui, shared);
            return;
        };
        if group.panes.len() < 2 {
            (
                cells_model,
                dividers_model,
                Vec::new(),
                Vec::new(),
                0,
                group.focused(),
                false,
            )
        } else {
            let zoomed_pane = group.zoomed_pane.filter(|&pane| pane < group.panes.len());
            let rects = if let Some(zoomed) = zoomed_pane {
                vec![cm_core::pane::PaneRect {
                    pane: zoomed,
                    x: 0.0,
                    y: 0.0,
                    w: 1.0,
                    h: 1.0,
                }]
            } else {
                group.pane_group.rects()
            };
            let mut cells = Vec::with_capacity(rects.len());
            for rect in rects {
                let Some(&key) = group.panes.get(rect.pane) else {
                    continue;
                };
                let Some(view) = state.sessions.view(key) else {
                    continue;
                };
                let frame = if view.kind == ConnectionKind::Rdp {
                    view.rdp_frame
                        .as_ref()
                        .map_or_else(Image::default, |frame| frame.rendered.image.clone())
                } else {
                    view.frame
                        .as_ref()
                        .map_or_else(Image::default, |frame| frame.image.clone())
                };
                let (scrollback_len, scroll_offset, view_rows) =
                    view.latest.as_ref().map_or((0, 0, 0), |snapshot| {
                        (
                            snapshot.scrollback_len.min(i32::MAX as u32) as i32,
                            snapshot.scroll_offset.min(i32::MAX as u32) as i32,
                            snapshot.size.rows as i32,
                        )
                    });
                cells.push(crate::PaneCell {
                    pane: rect.pane as i32,
                    session_id: view.key.id.0.to_string().into(),
                    session_generation: view.key.generation.to_string().into(),
                    title: view.title.clone().into(),
                    kind: connection_kind_tag(view.kind).into(),
                    x: rect.x,
                    y: rect.y,
                    w: rect.w,
                    h: rect.h,
                    frame,
                    is_rdp: view.kind == ConnectionKind::Rdp,
                    status: view.status.clone().into(),
                    cursor: crate::RemoteCursor::default(),
                    scrollback_len,
                    scroll_offset,
                    view_rows,
                    scroll_rev: view.surface_serial.min(i32::MAX as u64) as i32,
                    receives_broadcast: false,
                    color_label: session_color_label(&state, view),
                });
            }
            let dividers = if zoomed_pane.is_some() {
                Vec::new()
            } else {
                group
                    .pane_group
                    .dividers()
                    .into_iter()
                    .map(|divider| crate::PaneDivider {
                        split: divider.split as i32,
                        is_vertical: divider.is_vertical,
                        x: divider.x,
                        y: divider.y,
                        extent: divider.extent,
                        axis_extent: divider.axis_extent,
                        ratio: divider.ratio,
                    })
                    .collect()
            };
            let layout = match group.pane_group.layout() {
                PaneLayout::Single => 0,
                PaneLayout::HSplit => 1,
                PaneLayout::VSplit => 2,
            };
            (
                cells_model,
                dividers_model,
                cells,
                dividers,
                layout,
                group.focused(),
                zoomed_pane.is_some(),
            )
        }
    };
    let (cells_model, dividers_model, cells, dividers, layout, focused, next_zoomed) = model;
    let layout_changed = ui.get_pane_layout() != layout;
    if layout_changed {
        ui.set_pane_layout(layout);
    }
    let focused_i32 = focused as i32;
    if ui.get_active_pane() != focused_i32 {
        ui.set_active_pane(focused_i32);
    }
    if next_zoomed && !ui.get_pane_zoomed() {
        // Flip `pane-zoomed` BEFORE shrinking `pane-cells` to 1 entry so
        // `split-surface-active` stays true continuously without unmounting.
        ui.set_pane_zoomed(true);
    }
    if cells.is_empty() {
        if cells_model.row_count() > 0 {
            cells_model.set_vec(Vec::new());
            #[cfg(test)]
            {
                shared.borrow_mut().sessions.pane_cells_set_vec_count += 1;
            }
        }
        if dividers_model.row_count() > 0 {
            dividers_model.set_vec(Vec::new());
        }
    } else {
        let same_topology_and_geometry = !force_rebuild
            && !layout_changed
            && cells_model.row_count() == cells.len()
            && dividers_model.row_count() == dividers.len()
            && cells.iter().enumerate().all(|(row, cell)| {
                cells_model.row_data(row).is_some_and(|existing| {
                    existing.pane == cell.pane
                        && existing.session_id == cell.session_id
                        && existing.session_generation == cell.session_generation
                        && existing.is_rdp == cell.is_rdp
                        && existing.x == cell.x
                        && existing.y == cell.y
                        && existing.w == cell.w
                        && existing.h == cell.h
                })
            })
            && dividers.iter().enumerate().all(|(row, divider)| {
                dividers_model.row_data(row).is_some_and(|existing| {
                    existing.split == divider.split
                        && existing.is_vertical == divider.is_vertical
                        && existing.x == divider.x
                        && existing.y == divider.y
                        && existing.extent == divider.extent
                        && existing.axis_extent == divider.axis_extent
                        && existing.ratio == divider.ratio
                })
            });
        if same_topology_and_geometry {
            for (row, cell) in cells.into_iter().enumerate() {
                if cells_model.row_data(row).as_ref() != Some(&cell) {
                    cells_model.set_row_data(row, cell);
                    #[cfg(test)]
                    {
                        shared.borrow_mut().sessions.pane_cells_set_row_data_count += 1;
                    }
                }
            }
        } else {
            dividers_model.set_vec(dividers);
            cells_model.set_vec(cells);
            #[cfg(test)]
            {
                shared.borrow_mut().sessions.pane_cells_set_vec_count += 1;
            }
        }
    }
    if !next_zoomed && ui.get_pane_zoomed() {
        // Restore all split cells BEFORE clearing `pane-zoomed` so
        // `split-surface-active` stays true continuously without flicker.
        ui.set_pane_zoomed(false);
    }
    if layout != 0 {
        ui.set_frame(Image::default());
        ui.set_rdp_frame(Image::default());
        ui.set_rdp_active(false);
    } else if let Some((key, kind, frame, rdp_frame, snap)) = {
        let state = shared.borrow();
        state.sessions.current.as_ref().map(|view| {
            (
                view.key,
                view.kind,
                view.frame
                    .as_ref()
                    .map_or_else(Image::default, |frame| frame.image.clone()),
                view.rdp_frame
                    .as_ref()
                    .map_or_else(Image::default, |frame| frame.rendered.image.clone()),
                view.latest.clone(),
            )
        })
    } {
        ui.set_frame(frame);
        ui.set_rdp_frame(rdp_frame);
        ui.set_rdp_active(kind == ConnectionKind::Rdp);
        set_rdp_surface_key(ui, key);
        publish_single_pane_scroll_state(
            ui,
            (kind != ConnectionKind::Rdp)
                .then_some(snap.as_deref())
                .flatten(),
            false,
        );
    }
}

fn publish_single_pane_scroll_state(ui: &AppWindow, snap: Option<&GridSnapshot>, bump_rev: bool) {
    match snap {
        Some(snap) => {
            ui.set_term_scrollback_len(snap.scrollback_len.min(i32::MAX as u32) as i32);
            ui.set_term_scroll_offset(snap.scroll_offset.min(i32::MAX as u32) as i32);
            ui.set_term_view_rows(snap.size.rows as i32);
        }
        None => {
            ui.set_term_scrollback_len(0);
            ui.set_term_scroll_offset(0);
            ui.set_term_view_rows(0);
        }
    }
    if bump_rev {
        ui.set_term_scroll_rev(ui.get_term_scroll_rev().wrapping_add(1));
    }
}

fn scrub_ratio_to_offset(scrollback_len: u32, ratio: f32) -> Option<u32> {
    if !ratio.is_finite() {
        return None;
    }
    if scrollback_len == 0 {
        return Some(0);
    }
    let travel = f64::from(ratio.clamp(0.0, 1.0));
    Some((f64::from(scrollback_len) * (1.0 - travel)).round() as u32)
}

fn scrub_terminal_key(ui: &AppWindow, shared: &SharedUiState, key: SessionKey, ratio: f32) {
    let target = {
        let state = shared.borrow();
        state
            .sessions
            .view(key)
            .filter(|view| view.kind != ConnectionKind::Rdp && view.status != "error")
            .and_then(|view| {
                let snapshot = view.latest.as_ref()?;
                let offset = scrub_ratio_to_offset(snapshot.scrollback_len, ratio)?;
                let force = snapshot.scroll_offset != offset;
                Some((offset, force))
            })
    };
    if let Some((offset, force)) = target {
        submit_viewport(ui, shared, key, offset, force);
    }
}

fn terminal_frame_size(ui: &AppWindow, pane: i32) -> Option<(f32, f32)> {
    let image = if ui.get_pane_layout() != 0 {
        let panes = ui.get_pane_cells();
        (0..panes.row_count())
            .filter_map(|index| panes.row_data(index))
            .find(|cell| cell.pane == pane)?
            .frame
    } else {
        ui.get_frame()
    };
    let size = image.size();
    Some((size.width as f32, size.height as f32))
}

fn cancel_terminal_pointer_capture(ui: &AppWindow, shared: &SharedUiState, key: SessionKey) {
    let (release, authorized) = {
        let mut state = shared.borrow_mut();
        let Some(view) = state.sessions.view_mut(key) else {
            return;
        };
        let (row, col, mods) = view.selection.last_pointer().unwrap_or((0, 0, 0));
        let snapshot = view.latest.as_deref();
        let route = view.selection.route_pointer(false, false, 0, 0);
        view.selection
            .on_pointer(0, 0, (row, col), snapshot, LocalInstant::now());
        let release = if view.kind != ConnectionKind::Rdp {
            match route {
                crate::selection::PointerRoute::Terminal(button, kind) => {
                    crate::input::map_mouse(button, kind, row, col, mods)
                }
                crate::selection::PointerRoute::Local | crate::selection::PointerRoute::Ignore => {
                    None
                }
            }
        } else {
            None
        };
        let authorized = state.control
            == Some(cm_core::application::ApplicationControl::ControlledByThisApplication);
        (release, authorized)
    };
    if authorized && let Some(mouse) = release {
        submit_session(
            ui,
            shared,
            AppCommand::SessionInput {
                session_id: key.id,
                session_generation: key.generation,
                input: cm_core::SessionInput::Mouse(mouse),
            },
            SessionAction::Input(key),
        );
    }
}

fn release_session_inputs(ui: &AppWindow, shared: &SharedUiState, key: SessionKey) -> bool {
    let authorized = shared.borrow().control
        == Some(cm_core::application::ApplicationControl::ControlledByThisApplication);
    let pressed: Vec<_> = shared
        .borrow()
        .sessions
        .pressed_rdp_keys
        .get(&key)
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .collect();
    let had_no_pressed_keys = pressed.is_empty();
    if !authorized {
        return had_no_pressed_keys
            && !shared
                .borrow()
                .sessions
                .rdp_pointer_capture
                .is_some_and(|capture| capture.key == key);
    }
    let releases = pressed
        .into_iter()
        .map(|(scancode, extended)| RdpInputEvent::KeyUp { scancode, extended })
        .collect();
    let keys_released = submit_rdp_events_for_key(ui, shared, key, releases);
    let capture = shared
        .borrow()
        .sessions
        .rdp_pointer_capture
        .filter(|capture| capture.key == key);
    let mut pointer_released = capture.is_none();
    if let Some(capture) = capture {
        pointer_released = submit_rdp_events_for_key(
            ui,
            shared,
            key,
            crate::input::map_rdp_mouse_at(
                capture.button,
                2,
                capture.last_point.0,
                capture.last_point.1,
            ),
        );
        if pointer_released {
            let mut state = shared.borrow_mut();
            if state.sessions.rdp_pointer_capture == Some(capture) {
                state.sessions.rdp_pointer_capture = None;
            }
        }
    }
    (had_no_pressed_keys || keys_released) && pointer_released
}

fn close_session_view(ui: &AppWindow, shared: &SharedUiState, key: SessionKey) {
    if shared
        .borrow()
        .sessions
        .terminal_search
        .target
        .is_some_and(|target| target.key == key)
    {
        close_terminal_search(ui, shared);
    }
    let index = tab_index(shared, key);
    let was_active = current_key(shared) == Some(key);
    if was_active {
        invalidate_rdp_geometry(shared);
    }
    let (retired, removed_active_challenge, remaining, closed_group_id, group_removed, promoted) = {
        let mut state = shared.borrow_mut();
        let group_id = state.sessions.group_for_key(key);
        let mut remaining = None;
        let mut group_removed = false;
        if let Some(group_id) = group_id {
            if let Some(group) = state.sessions.pane_groups.get_mut(&group_id)
                && let Some(pane_index) = group.panes.iter().position(|pane| *pane == key)
            {
                let _ = group.remove_pane(pane_index);
                if group.panes.is_empty() {
                    group_removed = true;
                } else {
                    remaining = Some((group.panes.len(), group.focused(), group.row_id));
                }
            }
            if group_removed {
                state.sessions.pane_groups.remove(&group_id);
                state
                    .sessions
                    .tab_order
                    .retain(|candidate| *candidate != group_id);
            }
            sync_terminal_search_target_location(&mut state.sessions);
        }
        state.sessions.pressed_rdp_keys.remove(&key);
        state.sessions.rdp_input_batches.remove(&key);
        let retired = if was_active {
            state.sessions.current.take()
        } else {
            state.sessions.background.remove(&key)
        };
        let mut promoted = None;
        if was_active {
            if let Some((_, _, _)) = remaining {
                let next_key = state.sessions.key_at(index.unwrap_or(0));
                if let Some(next_key) = next_key
                    && let Some(next_view) = state.sessions.background.remove(&next_key)
                {
                    state.sessions.current = Some(next_view);
                    promoted = Some(next_key);
                }
            } else {
                let next_index = index
                    .unwrap_or(0)
                    .min(state.sessions.tab_order.len().saturating_sub(1));
                if let Some(next_key) = state.sessions.key_at(next_index)
                    && let Some(next_view) = state.sessions.background.remove(&next_key)
                {
                    state.sessions.current = Some(next_view);
                    promoted = Some(next_key);
                }
            }
        }
        let removed_active_challenge = state
            .sessions
            .challenge
            .as_ref()
            .is_some_and(|c| c.session == key);
        if removed_active_challenge {
            state.sessions.challenge = None;
        }
        state.sessions.pending_challenges.remove(&key);
        (
            retired,
            removed_active_challenge,
            remaining,
            group_id,
            group_removed,
            promoted,
        )
    };
    if let Some(index) = index {
        let mut rows: Vec<_> = ui.get_tabs().iter().collect();
        if group_removed {
            if index < rows.len() {
                rows.remove(index);
            }
        } else if let Some((count, focused, row_id)) = remaining {
            if let Some(row) = rows.iter_mut().find(|row| row.id == row_id) {
                row.pane_count = count as i32;
                let state = shared.borrow();
                if let Some(group) = state
                    .sessions
                    .pane_groups
                    .values()
                    .find(|g| g.row_id == row_id)
                {
                    row.title = group.effective_title(&state.sessions).into();
                    if let Some(color) = group
                        .focused_key()
                        .and_then(|key| state.sessions.view(key))
                        .map(|view| session_color_label(&state, view))
                    {
                        row.color_label = color;
                    }
                }
            }
            ui.set_active_pane(focused as i32);
        }
        ui.set_tabs(ModelRc::from(Rc::new(VecModel::from(rows))));
    }
    if removed_active_challenge {
        clear_challenge_ui(ui);
    }
    if let Some(view) = retired {
        retire_view(ui, shared, view, was_active);
    }
    if !group_removed && let Some(closed_group_id) = closed_group_id {
        catch_up_zoom_deferred_panes(ui, shared, closed_group_id);
    }
    if let Some(next_key) = promoted {
        let next_index = tab_index(shared, next_key).unwrap_or(0);
        ui.set_active_tab(next_index as i32);
        let state = shared.borrow();
        if let Some(view) = state.sessions.current.as_ref() {
            ui.set_frame(
                view.frame
                    .as_ref()
                    .map_or_else(Image::default, |frame| frame.image.clone()),
            );
            ui.set_rdp_frame(
                view.rdp_frame
                    .as_ref()
                    .map_or_else(Image::default, |frame| frame.rendered.image.clone()),
            );
            ui.set_rdp_active(view.kind == ConnectionKind::Rdp);
            ui.set_session_status(view.status.clone().into());
            ui.set_session_identity(view.title.clone().into());
            set_rdp_surface_key(ui, next_key);
        }
        drop(state);
        repaint_terminal_frame(ui, shared, next_key);
        rebuild_browser_pane_cells(ui, shared);
        super::browser_clipboard::refresh(ui, shared);
        activate_pending_challenge(ui, shared, next_key);
        ui.invoke_focus_active_session();
    } else if was_active {
        show_no_session_presentation(ui, shared);
    } else if let Some(active_index) = current_key(shared).and_then(|key| tab_index(shared, key)) {
        ui.set_active_tab(active_index as i32);
    }
    if !group_removed {
        rebuild_browser_pane_cells(ui, shared);
    }
    clear_browser_drop_overlay(ui, shared);
    ui.invoke_cancel_active_drags();
    refresh_browser_pane_move_targets(ui, shared);
    refresh_session_actions(ui, shared);
}

fn retire_view(ui: &AppWindow, shared: &SharedUiState, mut view: SessionView, active: bool) {
    view.surface_valid = false;
    let deferred_rdp = {
        let mut state = shared.borrow_mut();
        state.sessions.zoom_deferred_terminal.remove(&view.key);
        state.sessions.zoom_deferred_rdp.remove(&view.key)
    };
    if view.kind == ConnectionKind::Rdp
        && let Some(observer) = shared.borrow().rdp_geometry_observer.clone()
    {
        observer.retired(view.key.id, view.key.generation);
    }
    if active {
        ui.set_frame(Image::default());
        ui.set_rdp_frame(Image::default());
        ui.set_rdp_active(false);
        publish_single_pane_scroll_state(ui, None, false);
    }
    drop(view.frame.take());
    if let Some(source) = deferred_rdp {
        shared
            .borrow()
            .rdp_presentation_observer
            .retired(view.key.id, view.key.generation, source);
    }
    if let Some(rdp) = view.rdp_frame.take() {
        let RdpPresentedFrame { source, rendered } = rdp;
        drop(rendered);
        shared
            .borrow()
            .rdp_presentation_observer
            .retired(view.key.id, view.key.generation, source);
    }
    if let Some(snapshot) = view.latest.take() {
        shared.borrow().terminal_presentation_observer.retired(
            view.key.id,
            view.key.generation,
            snapshot,
        );
    }
}

fn select_session_tab(ui: &AppWindow, shared: &SharedUiState, index: i32) {
    let Ok(index) = usize::try_from(index) else {
        return;
    };
    clear_browser_drop_overlay(ui, shared);
    let (key, old_key, kind) = {
        let state = shared.borrow();
        let Some(key) = state.sessions.key_at(index) else {
            return;
        };
        if state
            .sessions
            .pending
            .values()
            .any(|action| matches!(action, SessionAction::Close(pending) if *pending == key))
        {
            return;
        }
        let old = state.sessions.current.as_ref().map(|view| view.key);
        if old == Some(key) {
            ui.set_active_tab(index as i32);
            if ui.get_launchpad_open() {
                ui.set_launchpad_open(false);
                ui.invoke_focus_active_session();
            }
            return;
        }
        (
            key,
            old,
            state.sessions.current.as_ref().map(|view| view.kind),
        )
    };
    if shared
        .borrow()
        .sessions
        .terminal_search
        .target
        .is_some_and(|target| target.key != key)
    {
        close_terminal_search(ui, shared);
    }
    invalidate_rdp_geometry(shared);
    // Balance remote keys and a captured pointer before changing which session
    // owns the input surface.
    if let Some(old_key) = old_key
        && kind == Some(ConnectionKind::Rdp)
    {
        if !release_session_inputs(ui, shared, old_key) {
            super::push_toast(
                ui,
                shared,
                "Release held remote input before switching sessions.",
            );
            return;
        }
        let _ = flush_rdp_input_batch(ui, shared, old_key);
    }
    if let Some(old_key) = old_key.filter(|old_key| *old_key != key) {
        cancel_terminal_pointer_capture(ui, shared, old_key);
    }
    let detached_challenge = {
        let mut state = shared.borrow_mut();
        state.sessions.challenge.take()
    };
    if let Some(challenge) = detached_challenge
        && challenge.session != key
        && !challenge.response_submitted
    {
        let mut challenge = challenge;
        if challenge.kind == ChallengeUiKind::KeyboardInteractive {
            challenge.draft = ui
                .get_kbd_prompts()
                .iter()
                .map(|row| Secret::from_string(row.value.to_string()))
                .collect();
        }
        shared
            .borrow_mut()
            .sessions
            .pending_challenges
            .insert(challenge.session, challenge);
        clear_challenge_ui(ui);
    }
    {
        let mut state = shared.borrow_mut();
        let Some(next) = state.sessions.background.remove(&key) else {
            return;
        };
        if let Some(current) = state.sessions.current.replace(next) {
            state.sessions.background.insert(current.key, current);
        }
    }
    ui.set_active_tab(index as i32);
    let current = shared.borrow();
    let Some(view) = current.sessions.current.as_ref() else {
        return;
    };
    ui.set_frame(
        view.frame
            .as_ref()
            .map_or_else(Image::default, |frame| frame.image.clone()),
    );
    ui.set_rdp_frame(
        view.rdp_frame
            .as_ref()
            .map_or_else(Image::default, |frame| frame.rendered.image.clone()),
    );
    ui.set_rdp_active(view.kind == ConnectionKind::Rdp);
    ui.set_session_identity(view.title.clone().into());
    ui.set_session_status(view.status.clone().into());
    ui.set_overlay_connecting(view.status == "connecting");
    ui.set_overlay_error(view.status == "error");
    set_rdp_surface_key(ui, key);
    publish_single_pane_scroll_state(
        ui,
        (view.kind != ConnectionKind::Rdp)
            .then_some(view.latest.as_deref())
            .flatten(),
        true,
    );
    ui.set_launchpad_open(false);
    drop(current);
    if let Some(old_key) = old_key {
        super::browser_clipboard::retire(
            ui,
            shared,
            super::BrowserClipboardSessionKey {
                session_id: old_key.id,
                generation: old_key.generation,
            },
        );
    }
    super::browser_clipboard::refresh(ui, shared);
    activate_pending_challenge(ui, shared, key);
    rebuild_browser_pane_cells(ui, shared);
    refresh_browser_pane_move_targets(ui, shared);
    refresh_session_actions(ui, shared);
    refresh_recents(ui, shared);
}

fn request_session_tab_select(ui: &AppWindow, shared: &SharedUiState, index: i32) {
    ui.invoke_dismiss_settings_page();
    select_session_tab(ui, shared, index);
    let weak = ui.as_weak();
    let editable_rev = ui.get_editable_focus_revision();
    // The selected session surface is conditional. Focus it only after its
    // bindings have mounted the destination surface; resolve the active one
    // when the timer fires so rapid tab changes focus the latest selection.
    slint::Timer::single_shot(std::time::Duration::from_millis(1), move || {
        let Some(ui) = weak.upgrade() else { return };
        if ui.get_close_confirm_open()
            || ui.get_palette_open()
            || ui.get_tab_rename_open()
            || ui.get_settings_page_open()
            || ui.get_blocking_modal_open()
            || ui.get_launchpad_open()
            || (ui.get_editable_focus_active() && ui.get_editable_focus_revision() != editable_rev)
        {
            return;
        }
        ui.invoke_focus_active_session();
    });
}

pub(super) fn apply_terminal_theme(
    ui: &AppWindow,
    shared: &SharedUiState,
    theme: cm_core::TerminalTheme,
) {
    let palette = match theme {
        cm_core::TerminalTheme::Dark => TerminalTheme::dark(),
        cm_core::TerminalTheme::Light => TerminalTheme::light(),
    };
    ui.set_terminal_background(palette.bg_brush());
    let keys: Vec<SessionKey> = {
        let mut state = shared.borrow_mut();
        let mut keys = Vec::new();
        if let Some(view) = state.sessions.current.as_mut()
            && view.kind != ConnectionKind::Rdp
        {
            view.renderer.set_theme(palette.clone());
            keys.push(view.key);
        }
        for view in state.sessions.background.values_mut() {
            if view.kind != ConnectionKind::Rdp {
                view.renderer.set_theme(palette.clone());
                keys.push(view.key);
            }
        }
        keys
    };
    for key in keys {
        repaint_terminal_frame(ui, shared, key);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RdpPointerCapture {
    key: SessionKey,
    button: i32,
    last_point: (u16, u16),
}

pub(super) fn wire(ui: &AppWindow, shared: &SharedUiState) {
    ui.set_terminal_background(TerminalTheme::dark().bg_brush());
    let tabs = Rc::new(VecModel::<TabItem>::default());
    ui.set_tabs(ModelRc::from(tabs));
    ensure_pane_models_bound(ui, shared);
    ui.set_active_tab(0);
    ui.set_tab_management_available(true);
    ui.set_pane_split_available(true);
    ui.set_pane_manip_available(true);
    ui.set_pane_move_available(true);
    ui.set_session_drag_available(true);
    ui.set_max_panes(MAX_PANES as i32);
    ui.set_min_split_ratio(MIN_SPLIT_RATIO);
    ui.set_max_split_ratio(MAX_SPLIT_RATIO);
    ui.set_qc_browser_password_only(cfg!(target_arch = "wasm32"));
    wire_quick_connect_opener(ui);
    wire_launchpad_submitted(ui);
    wire_launchpad_search(ui, shared);
    wire_tab_management(ui, shared);
    wire_close_confirmation(ui, shared);
    wire_new_tab_and_home(ui, shared);
    wire_split_actions(ui, shared);
    wire_pane_manipulation(ui, shared);
    wire_pane_move(ui, shared);
    wire_session_drag(ui, shared);
    wire_session_lifecycle_actions(ui, shared);
    wire_global_shortcuts(ui, shared);
    #[cfg(target_arch = "wasm32")]
    wire_browser_quick_connect(ui, shared);

    ui.on_request_tab_select({
        let shared = shared.clone();
        let weak = ui.as_weak();
        move |index| {
            let Some(ui) = weak.upgrade() else { return };
            request_session_tab_select(&ui, &shared, index);
        }
    });
    ui.on_select_tab({
        let shared = shared.clone();
        let weak = ui.as_weak();
        move |index| {
            let Some(ui) = weak.upgrade() else { return };
            request_session_tab_select(&ui, &shared, index);
        }
    });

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
            open_saved_connection(&ui, &shared, id, OpenPlacement::NewTab);
        }
    });

    ui.on_connect_in_split_row({
        let shared = shared.clone();
        let weak = ui.as_weak();
        move |id_text| {
            let Some(ui) = weak.upgrade() else { return };
            let Ok(id) = crate::domain_ui_id::parse_connection_id(id_text.as_str()) else {
                super::push_toast(&ui, &shared, "The selected connection identity is invalid.");
                return;
            };
            open_saved_connection_in_split(&ui, &shared, id, PaneLayout::HSplit, Side::After);
        }
    });

    ui.on_close_tab({
        let shared = shared.clone();
        let weak = ui.as_weak();
        move |index| {
            let Some(ui) = weak.upgrade() else { return };
            let Some(index) = usize::try_from(index).ok() else {
                return;
            };
            request_browser_tab_close(&ui, &shared, index);
        }
    });

    ui.on_pane_focused({
        let shared = shared.clone();
        let weak = ui.as_weak();
        move |pane| {
            let Some(ui) = weak.upgrade() else { return };
            let Ok(pane) = usize::try_from(pane) else {
                return;
            };
            let _ = focus_browser_pane(&ui, &shared, pane);
        }
    });

    ui.on_pane_divider_moved({
        let shared = shared.clone();
        let weak = ui.as_weak();
        move |split, ratio| {
            let Ok(split) = usize::try_from(split) else {
                return;
            };
            if !ratio.is_finite() {
                return;
            }
            let Some(ui) = weak.upgrade() else { return };
            let Ok(index) = usize::try_from(ui.get_active_tab()) else {
                return;
            };
            let limits = pane_extent_limits(&ui, 0.0, 0.0);
            let changed = {
                let mut state = shared.borrow_mut();
                let limits = PaneExtentLimits {
                    area_width: state.sessions.session_area_w,
                    area_height: state.sessions.session_area_h,
                    ..limits
                };
                let Some(group_id) = state.sessions.tab_order.get(index).copied() else {
                    return;
                };
                let Some(group) = state.sessions.pane_groups.get_mut(&group_id) else {
                    return;
                };
                if group.zoomed_pane.is_some() {
                    return;
                }
                let Some(clamped_ratio) =
                    group.pane_group.clamp_divider_ratio(split, ratio, limits)
                else {
                    return;
                };
                group.pane_group.resize_split(split, clamped_ratio)
            };
            if changed {
                rebuild_browser_pane_cells(&ui, &shared);
            }
        }
    });

    ui.on_pane_resized({
        let shared = shared.clone();
        let weak = ui.as_weak();
        move |pane, width, height| {
            let Some(ui) = weak.upgrade() else { return };
            let Ok(pane) = usize::try_from(pane) else {
                return;
            };
            let key = {
                let state = shared.borrow();
                usize::try_from(ui.get_active_tab())
                    .ok()
                    .and_then(|index| state.sessions.tab_order.get(index))
                    .and_then(|group_id| state.sessions.pane_groups.get(group_id))
                    .and_then(|group| group.panes.get(pane))
                    .copied()
            };
            if let Some(key) = key {
                resize_view_from_surface(&ui, &shared, key, width, height);
            }
        }
    });

    ui.on_pane_disconnect({
        let shared = shared.clone();
        let weak = ui.as_weak();
        move |pane| {
            let Some(ui) = weak.upgrade() else { return };
            let Ok(pane) = usize::try_from(pane) else {
                return;
            };
            request_browser_pane_close(&ui, &shared, pane);
        }
    });

    ui.on_pane_scroll({
        let shared = shared.clone();
        let weak = ui.as_weak();
        move |pane, _dx, dy| {
            if dy == 0.0 {
                return;
            }
            let Some(ui) = weak.upgrade() else { return };
            let Ok(pane) = usize::try_from(pane) else {
                return;
            };
            let data = {
                let state = shared.borrow();
                usize::try_from(ui.get_active_tab())
                    .ok()
                    .and_then(|index| state.sessions.tab_order.get(index))
                    .and_then(|group_id| state.sessions.pane_groups.get(group_id))
                    .and_then(|group| group.panes.get(pane))
                    .copied()
                    .and_then(|key| {
                        state.sessions.view(key).and_then(|view| {
                            view.latest.as_ref().map(|snapshot| {
                                let base = view.requested_viewport;
                                let step = (dy.abs() / 24.0).ceil().max(1.0) as u32;
                                let next = if dy > 0.0 {
                                    base.saturating_add(step).min(snapshot.scrollback_len)
                                } else {
                                    base.saturating_sub(step)
                                };
                                (key, next)
                            })
                        })
                    })
            };
            if let Some((key, offset)) = data {
                set_viewport(&ui, &shared, key, offset);
            }
        }
    });

    ui.on_pane_scroll_scrub({
        let shared = shared.clone();
        let weak = ui.as_weak();
        move |pane, ratio| {
            if !ratio.is_finite() {
                return;
            }
            let Some(ui) = weak.upgrade() else { return };
            let Ok(pane) = usize::try_from(pane) else {
                return;
            };
            let key = {
                let state = shared.borrow();
                usize::try_from(ui.get_active_tab())
                    .ok()
                    .and_then(|index| state.sessions.tab_order.get(index))
                    .and_then(|group_id| state.sessions.pane_groups.get(group_id))
                    .and_then(|group| group.panes.get(pane))
                    .copied()
            };
            if let Some(key) = key {
                scrub_terminal_key(&ui, &shared, key, ratio);
            }
        }
    });

    ui.on_pane_rdp_scroll({
        let shared = shared.clone();
        let weak = ui.as_weak();
        move |pane, x, y, _dx, dy, surface_w, surface_h| {
            let Some(ui) = weak.upgrade() else { return };
            let Ok(pane) = usize::try_from(pane) else {
                return;
            };
            let target = {
                let state = shared.borrow();
                if state.control
                    != Some(cm_core::application::ApplicationControl::ControlledByThisApplication)
                {
                    return;
                }
                usize::try_from(ui.get_active_tab())
                    .ok()
                    .and_then(|index| state.sessions.tab_order.get(index))
                    .and_then(|group_id| state.sessions.pane_groups.get(group_id))
                    .and_then(|group| group.panes.get(pane))
                    .copied()
                    .and_then(|key| {
                        let view = state.sessions.view(key).filter(|view| {
                            view.kind == ConnectionKind::Rdp
                                && view.status == "connected"
                                && view.surface_valid
                                && view.rdp_frame.is_some()
                        })?;
                        let frame = &view.rdp_frame.as_ref()?.source;
                        Some((
                            key,
                            crate::input::RdpCoords {
                                surface_w,
                                surface_h,
                                rdp_w: frame.width,
                                rdp_h: frame.height,
                            },
                        ))
                    })
            };
            if let Some((key, coords)) = target {
                let events = crate::input::map_rdp_scroll(dy, x, y, &coords);
                submit_rdp_events_for_key(&ui, &shared, key, events);
            }
        }
    });

    ui.on_key_input({
        let shared = shared.clone();
        let weak = ui.as_weak();
        move |text, special, mods| {
            let Some(ui) = weak.upgrade() else { return };
            if ui.get_session_actions_open() || ui.get_tab_list_open() {
                if special == 4 {
                    ui.invoke_dismiss_session_actions();
                    ui.invoke_dismiss_tab_list();
                }
                return;
            }
            if ui.get_close_confirm_open() {
                if special == 4 {
                    ui.invoke_close_confirm_cancel();
                }
                return;
            }
            if ui.get_blocking_modal_open() {
                return;
            }
            let matched_shortcut = crate::input::event_to_key_chord(text.as_str(), special, mods)
                .and_then(|chord| shared.borrow().sessions.keymap.lookup(chord));
            if matched_shortcut == Some(crate::shortcuts::ShortcutId::OpenSettings) {
                ui.invoke_toggle_settings_page();
                return;
            }
            if matched_shortcut == Some(crate::shortcuts::ShortcutId::CommandPalette) {
                ui.invoke_open_palette();
                return;
            }
            if ui.get_settings_page_open() {
                if special == 4 {
                    ui.invoke_close_settings_page();
                }
                return;
            }
            if ui.get_terminal_search_open() {
                handle_terminal_search_key(&ui, &shared, text.as_str(), special, mods);
                return;
            }
            if let Some(id) = matched_shortcut {
                match id {
                    crate::shortcuts::ShortcutId::CopySelection => {
                        copy_terminal_text(&ui, &shared, TerminalCopyKind::Selection);
                        return;
                    }
                    crate::shortcuts::ShortcutId::Paste => {
                        if cfg!(target_arch = "wasm32")
                            && let Some(key) = terminal_actions_key(&shared)
                        {
                            super::browser_clipboard::paste_terminal_from_user_activation(
                                &ui,
                                &shared,
                                super::BrowserClipboardSessionKey {
                                    session_id: key.id,
                                    generation: key.generation,
                                },
                            );
                        }
                        return;
                    }
                    other => {
                        if is_browser_shortcut_enabled(&ui, other)
                            && dispatch_browser_shortcut(&ui, &shared, other)
                        {
                            return;
                        }
                    }
                }
            }
            if cfg!(target_arch = "wasm32")
                && is_terminal_paste_shortcut(
                    text.as_str(),
                    special,
                    mods,
                    ui.get_settings_plain_copy_paste(),
                )
            {
                if let Some(key) = terminal_actions_key(&shared) {
                    super::browser_clipboard::paste_terminal_from_user_activation(
                        &ui,
                        &shared,
                        super::BrowserClipboardSessionKey {
                            session_id: key.id,
                            generation: key.generation,
                        },
                    );
                }
                return;
            }
            // Shift+PageUp / Shift+PageDown scroll the focused terminal pane's
            // scrollback locally by one viewport page; plain PageUp/PageDown
            // continue to forward to the remote application.
            const PAGE_UP: i32 = 11;
            const PAGE_DOWN: i32 = 12;
            let plain_shift = mods & crate::input::MOD_SHIFT != 0
                && mods & (crate::input::MOD_CTRL | crate::input::MOD_ALT | crate::input::MOD_META)
                    == 0;
            if plain_shift && (special == PAGE_UP || special == PAGE_DOWN) {
                let data = {
                    let state = shared.borrow();
                    state
                        .sessions
                        .current
                        .as_ref()
                        .filter(|view| {
                            view.kind != ConnectionKind::Rdp
                                && view.status == "connected"
                                && view.surface_valid
                        })
                        .and_then(|view| {
                            view.latest.as_ref().map(|snapshot| {
                                let page_rows = u32::from(view.size.rows.max(1));
                                let next = if special == PAGE_UP {
                                    view.requested_viewport
                                        .saturating_add(page_rows)
                                        .min(snapshot.scrollback_len)
                                } else {
                                    view.requested_viewport.saturating_sub(page_rows)
                                };
                                (view.key, next)
                            })
                        })
                };
                if let Some((key, offset)) = data {
                    set_viewport(&ui, &shared, key, offset);
                }
                return;
            }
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
            if close_pending(&shared, key) {
                return;
            }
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
            if width.is_finite() && height.is_finite() {
                let pad = ui.global::<crate::Theme>().get_terminal_padding();
                let inset = 2.0 * pad;
                let mut state = shared.borrow_mut();
                state.sessions.session_area_w = if width > 0.0 { width + inset } else { 0.0 };
                state.sessions.session_area_h = if height > 0.0 { height + inset } else { 0.0 };
            }
            resize_from_surface(&ui, &shared, width, height);
        }
    });

    ui.on_rdp_surface_resized({
        let shared = shared.clone();
        move |width, height| {
            if width > 0.0 && height > 0.0 && width.is_finite() && height.is_finite() {
                let mut state = shared.borrow_mut();
                state.sessions.session_area_w = width;
                state.sessions.session_area_h = height;
            }
        }
    });

    ui.on_split_area_resized({
        let shared = shared.clone();
        move |width, height| {
            if width > 0.0 && height > 0.0 && width.is_finite() && height.is_finite() {
                let mut state = shared.borrow_mut();
                state.sessions.session_area_w = width;
                state.sessions.session_area_h = height;
            }
        }
    });

    ui.on_rdp_surface_geometry_changed({
        let shared = shared.clone();
        let weak = ui.as_weak();
        move |session_id, generation, x, y, width, height| {
            let Some(ui) = weak.upgrade() else { return };
            let (Ok(id), Ok(generation)) = (
                session_id.as_str().parse::<u64>(),
                generation.as_str().parse::<u64>(),
            ) else {
                return;
            };
            let (observer, is_visible, may_observe) = {
                let state = shared.borrow();
                let key = SessionKey { id: SessionId(id), generation };
                let Some(view) = state.sessions.view(key) else { return };
                let is_visible = state.sessions.tab_index_for_key(key)
                    == usize::try_from(ui.get_active_tab()).ok();
                (
                    state.rdp_geometry_observer.clone(),
                    is_visible && view.kind == ConnectionKind::Rdp,
                    is_visible
                        && view.kind == ConnectionKind::Rdp
                        && view.status != "error"
                        && !is_reconnect_replace_pending_for(&state.sessions, key)
                        && !state.authority_latched_closed
                        && state.control
                            == Some(cm_core::application::ApplicationControl::ControlledByThisApplication),
                )
            };
            if is_visible && let Some(observer) = observer {
                let valid = may_observe
                    && x.is_finite()
                    && y.is_finite()
                    && x.abs() <= 16_384.0
                    && y.abs() <= 16_384.0
                    && width.is_finite()
                    && height.is_finite()
                    && width > 0.0
                    && height > 0.0
                    && width <= 16_384.0
                    && height <= 16_384.0;
                if valid {
                    observer.observed(SessionId(id), generation, x, y, width, height);
                } else {
                    observer.retired(SessionId(id), generation);
                }
            }
        }
    });

    ui.on_pointer({
        let shared = shared.clone();
        let weak = ui.as_weak();
        move |button, kind, x, y, mods, surface_width, surface_height| {
            let Some(ui) = weak.upgrade() else { return };
            let now = LocalInstant::now();
            let copy_on_select = ui.get_settings_copy_on_select();
            let frame_size = terminal_frame_size(&ui, ui.get_active_pane());
            let (key, mouse, selection_changed, copied_text) = {
                let mut state = shared.borrow_mut();
                let Some(view) = state.sessions.current.as_mut().filter(|view| {
                    view.kind != ConnectionKind::Rdp
                        && view.status == "connected"
                        && view.surface_valid
                }) else {
                    return;
                };
                let key = view.key;
                let mapped = if surface_width > 0.0 && surface_height > 0.0 {
                    frame_size
                        .filter(|(width, height)| *width > 0.0 && *height > 0.0)
                        .and_then(|(width, height)| {
                            view.renderer.cell_at_contained_surface(
                                (x, y),
                                (surface_width, surface_height),
                                (width, height),
                                view.selection.has_pointer_capture(),
                            )
                        })
                        .or_else(|| {
                            frame_size
                                .is_none_or(|(width, height)| width <= 0.0 || height <= 0.0)
                                .then(|| {
                                    view.renderer.cell_at_surface(
                                        x,
                                        y,
                                        surface_width,
                                        surface_height,
                                    )
                                })
                        })
                } else {
                    Some(view.renderer.cell_at(x, y))
                };
                let Some((row, col)) = mapped else { return };
                view.selection.remember_pointer((row, col), mods);
                let snapshot = view.latest.as_deref();
                let mouse_tracking = snapshot.is_some_and(|snapshot| snapshot.mouse_tracking);
                let route = view.selection.route_pointer(
                    mouse_tracking,
                    mods & crate::input::MOD_SHIFT != 0,
                    button,
                    kind,
                );
                let mut selection_changed = false;
                let mut copied_text = None;
                let mouse = match route {
                    crate::selection::PointerRoute::Terminal(routed_button, routed_kind) => {
                        crate::input::map_mouse(routed_button, routed_kind, row, col, mods)
                    }
                    crate::selection::PointerRoute::Local => {
                        selection_changed =
                            view.selection
                                .on_pointer(button, kind, (row, col), snapshot, now);
                        if copy_on_select && kind == 2 && button == 1 {
                            copied_text = snapshot.and_then(|snapshot| {
                                view.selection
                                    .copy_text_bounded(snapshot, MAX_TERMINAL_COPY_BYTES)
                            });
                        }
                        None
                    }
                    crate::selection::PointerRoute::Ignore => None,
                };
                (key, mouse, selection_changed, copied_text)
            };
            if selection_changed {
                repaint_terminal_frame(&ui, &shared, key);
                refresh_session_actions(&ui, &shared);
            }
            if let Some(text) = copied_text {
                write_terminal_clipboard_text(&ui, &shared, key, text);
            }
            let Some(mouse) = mouse else { return };
            if close_pending(&shared, key) {
                return;
            }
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

    ui.on_scroll_scrub({
        let shared = shared.clone();
        let weak = ui.as_weak();
        move |ratio| {
            if !ratio.is_finite() {
                return;
            }
            let Some(ui) = weak.upgrade() else { return };
            if let Some(key) = current_key(&shared) {
                scrub_terminal_key(&ui, &shared, key, ratio);
            }
        }
    });

    wire_rdp_inputs(ui, shared);
    wire_session_actions(ui, shared);
    wire_terminal_search(ui, shared);

    wire_challenge_callbacks(ui, shared);
}

fn wire_quick_connect_opener(ui: &AppWindow) {
    ui.on_quick_connect({
        let weak = ui.as_weak();
        move || {
            let Some(ui) = weak.upgrade() else { return };
            ui.set_qc_secret(SharedString::default());
            ui.set_qc_passphrase(SharedString::default());
            ui.set_qc_host(SharedString::default());
            ui.set_qc_port("22".into());
            ui.set_qc_username(SharedString::default());
            ui.set_qc_rdp_domain(SharedString::default());
            ui.set_qc_rdp_resolution("1280x720".into());
            ui.set_qc_auth_method(1);
            ui.set_qc_local_program(SharedString::default());
            ui.set_qc_local_args(SharedString::default());
            ui.set_qc_local_cwd(SharedString::default());
            ui.set_qc_kind(0);
            ui.set_qc_save_as_connection(false);
            ui.set_quick_connect_open(true);
        }
    });
}

fn wire_launchpad_submitted(ui: &AppWindow) {
    ui.on_launchpad_submitted({
        let weak = ui.as_weak();
        move |query| {
            let Some(ui) = weak.upgrade() else { return };
            if let Some(target) = crate::launchpad_query::parse_ssh_quick_query(query.as_str()) {
                crate::launchpad_query::prefill_quick_connect_ssh(&ui, &target);
            }
        }
    });
}

fn wire_launchpad_search(ui: &AppWindow, shared: &SharedUiState) {
    ui.on_launchpad_edited({
        let weak = ui.as_weak();
        let shared = shared.clone();
        move |query| {
            let Some(ui) = weak.upgrade() else { return };
            ui.set_launchpad_selected(-1);
            shared.borrow_mut().sessions.launchpad_query = query.to_string();
            refresh_recents(&ui, &shared);
        }
    });

    ui.on_open_recent({
        let weak = ui.as_weak();
        let shared = shared.clone();
        move |idx| {
            let Some(ui) = weak.upgrade() else { return };
            let conn_id = {
                let state = shared.borrow();
                let items: Vec<crate::RecentItem> = (0..state.launchpad_recents_model.row_count())
                    .filter_map(|i| state.launchpad_recents_model.row_data(i))
                    .collect();
                crate::launchpad_query::recent_id_at(&items, idx)
            };
            let Some(conn_id) = conn_id else { return };
            open_saved_connection(&ui, &shared, conn_id, OpenPlacement::NewTab);
        }
    });
}

pub(super) fn refresh_recents(ui: &AppWindow, shared: &SharedUiState) {
    let now = crate::tree::now_secs();
    let (launchpad_model, new_tab_model, launchpad_items, new_tab_items) = {
        let state = shared.borrow();
        let launchpad_model = state.launchpad_recents_model.clone();
        let new_tab_model = state.new_tab_recents_model.clone();
        let Some(ws) = state.workspace.as_ref() else {
            drop(state);
            launchpad_model.set_vec(Vec::new());
            new_tab_model.set_vec(Vec::new());
            return;
        };
        let recents: Vec<(ConnectionId, i64)> = state.session_recents.iter().copied().collect();
        let new_tab_items = crate::launchpad_query::build_recent_items(
            &recents,
            &ws.connections,
            now,
            crate::launchpad_query::NEW_TAB_MAX_RECENTS,
            |id| status_for_saved_connection(&state, id),
        );
        let q = state.sessions.launchpad_query.trim();
        let launchpad_items = if q.is_empty() {
            crate::launchpad_query::build_recent_items(
                &recents,
                &ws.connections,
                now,
                crate::launchpad_query::MAX_LAUNCHPAD_RESULTS,
                |id| status_for_saved_connection(&state, id),
            )
        } else {
            crate::launchpad_query::search_launchpad_connections(
                &ws.connections,
                q,
                crate::launchpad_query::MAX_LAUNCHPAD_RESULTS,
                |id| status_for_saved_connection(&state, id),
            )
        };
        (
            launchpad_model,
            new_tab_model,
            launchpad_items,
            new_tab_items,
        )
    };
    let _ = ui;
    launchpad_model.set_vec(launchpad_items);
    new_tab_model.set_vec(new_tab_items);
}

fn open_home_view(ui: &AppWindow, shared: &SharedUiState) {
    ui.invoke_dismiss_settings_page();
    ui.invoke_dismiss_session_actions();
    ui.invoke_dismiss_tab_list();
    clear_browser_drop_overlay(ui, shared);
    ui.invoke_cancel_active_drags();
    shared.borrow_mut().sessions.launchpad_query.clear();
    ui.set_launchpad_greeting(crate::launchpad_query::current_greeting().into());
    ui.set_launchpad_selected(-1);
    refresh_recents(ui, shared);
    ui.set_launchpad_open(true);
}

pub(super) fn defer_focus_active_session(ui: &AppWindow) {
    let weak = ui.as_weak();
    let editable_rev = ui.get_editable_focus_revision();
    slint::Timer::single_shot(std::time::Duration::ZERO, move || {
        let Some(ui) = weak.upgrade() else { return };
        if ui.get_close_confirm_open()
            || ui.get_palette_open()
            || ui.get_tab_rename_open()
            || ui.get_settings_page_open()
            || ui.get_blocking_modal_open()
            || ui.get_launchpad_open()
            || (ui.get_editable_focus_active() && ui.get_editable_focus_revision() != editable_rev)
        {
            return;
        }
        ui.invoke_focus_active_session();
    });
}

fn wire_tab_management(ui: &AppWindow, shared: &SharedUiState) {
    ui.on_defer_tab_select({
        let weak = ui.as_weak();
        move |idx| {
            let weak = weak.clone();
            slint::Timer::single_shot(std::time::Duration::ZERO, move || {
                if let Some(ui) = weak.upgrade() {
                    ui.invoke_request_tab_select(idx);
                }
            });
        }
    });

    ui.on_move_tab({
        let weak = ui.as_weak();
        let shared = shared.clone();
        move |from, to| {
            let Some(ui) = weak.upgrade() else { return };
            let (Ok(from), Ok(to)) = (usize::try_from(from), usize::try_from(to)) else {
                return;
            };
            if from == to {
                return;
            }
            let tabs_model = ui.get_tabs();
            let row_count = tabs_model.row_count();
            if from >= row_count || to >= row_count {
                return;
            }
            let new_active = {
                let mut state = shared.borrow_mut();
                if state.sessions.tab_order.len() != row_count {
                    return;
                }
                let active_group = usize::try_from(ui.get_active_tab())
                    .ok()
                    .and_then(|idx| state.sessions.tab_order.get(idx))
                    .copied();
                let moved = state.sessions.tab_order.remove(from);
                state.sessions.tab_order.insert(to, moved);
                active_group.and_then(|gid| {
                    state
                        .sessions
                        .tab_order
                        .iter()
                        .position(|candidate| *candidate == gid)
                })
            };
            let mut rows: Vec<_> = tabs_model.iter().collect();
            let row = rows.remove(from);
            rows.insert(to, row);
            ui.set_tabs(ModelRc::from(Rc::new(VecModel::from(rows))));
            if let Some(active) = new_active {
                ui.set_active_tab(active as i32);
            }
            refresh_browser_pane_move_targets(&ui, &shared);
        }
    });

    ui.on_open_tab_rename({
        let weak = ui.as_weak();
        let shared = shared.clone();
        move |idx| {
            let Some(ui) = weak.upgrade() else { return };
            let Ok(idx) = usize::try_from(idx) else {
                return;
            };
            let initial = {
                let mut state = shared.borrow_mut();
                let Some(group_id) = state.sessions.tab_order.get(idx).copied() else {
                    return;
                };
                let Some(group) = state.sessions.pane_groups.get(&group_id) else {
                    return;
                };
                let title = group.effective_title(&state.sessions);
                state.sessions.pending_rename_group = Some(group_id);
                title
            };
            ui.invoke_dismiss_tab_list();
            ui.invoke_dismiss_session_actions();
            ui.set_tab_rename_text(SharedString::from(initial));
            ui.set_tab_rename_open(true);
            ui.set_tab_rename_open_revision(ui.get_tab_rename_open_revision().wrapping_add(1));
        }
    });

    ui.on_commit_tab_rename({
        let weak = ui.as_weak();
        let shared = shared.clone();
        move |raw| {
            let Some(ui) = weak.upgrade() else { return };
            let updated = {
                let mut state = shared.borrow_mut();
                let Some(group_id) = state.sessions.pending_rename_group.take() else {
                    ui.set_tab_rename_open(false);
                    return;
                };
                let tab_idx = state
                    .sessions
                    .tab_order
                    .iter()
                    .position(|candidate| *candidate == group_id);
                let normalized = crate::normalize_custom_tab_title(raw.as_str());
                if let Some(group) = state.sessions.pane_groups.get_mut(&group_id) {
                    group.custom_title = normalized;
                }
                tab_idx.and_then(|idx| {
                    state
                        .sessions
                        .pane_groups
                        .get(&group_id)
                        .map(|group| (idx, group.effective_title(&state.sessions)))
                })
            };
            ui.set_tab_rename_open(false);
            if let Some((idx, title)) = updated
                && let Some(mut row) = ui.get_tabs().row_data(idx)
            {
                row.title = SharedString::from(title);
                ui.get_tabs().set_row_data(idx, row);
            }
            refresh_browser_pane_move_targets(&ui, &shared);
            defer_focus_active_session(&ui);
        }
    });

    ui.on_cancel_tab_rename({
        let weak = ui.as_weak();
        let shared = shared.clone();
        move || {
            shared.borrow_mut().sessions.pending_rename_group = None;
            if let Some(ui) = weak.upgrade() {
                ui.set_tab_rename_open(false);
                defer_focus_active_session(&ui);
            }
        }
    });

    ui.on_tab_close_others({
        let weak = ui.as_weak();
        let shared = shared.clone();
        move |anchor_idx| {
            let Some(ui) = weak.upgrade() else { return };
            let Ok(anchor_idx) = usize::try_from(anchor_idx) else {
                return;
            };
            let targets: Vec<TabGroupId> = {
                let state = shared.borrow();
                if anchor_idx >= state.sessions.tab_order.len() {
                    return;
                }
                state
                    .sessions
                    .tab_order
                    .iter()
                    .enumerate()
                    .filter(|(idx, _)| *idx != anchor_idx)
                    .map(|(_, &group_id)| group_id)
                    .collect()
            };
            request_browser_close_groups(&ui, &shared, targets);
        }
    });

    ui.on_tab_close_right({
        let weak = ui.as_weak();
        let shared = shared.clone();
        move |anchor_idx| {
            let Some(ui) = weak.upgrade() else { return };
            let Ok(anchor_idx) = usize::try_from(anchor_idx) else {
                return;
            };
            let targets: Vec<TabGroupId> = {
                let state = shared.borrow();
                if anchor_idx >= state.sessions.tab_order.len() {
                    return;
                }
                state
                    .sessions
                    .tab_order
                    .iter()
                    .enumerate()
                    .filter(|(idx, _)| *idx > anchor_idx)
                    .map(|(_, &group_id)| group_id)
                    .collect()
            };
            request_browser_close_groups(&ui, &shared, targets);
        }
    });
}

fn is_session_active_for_close(view: &SessionView) -> bool {
    matches!(
        view.status.as_str(),
        "connecting" | "connected" | "reconnecting"
    )
}

fn plural_connections(count: usize) -> &'static str {
    if count == 1 {
        "connection"
    } else {
        "connections"
    }
}

fn plural_shells(count: usize) -> &'static str {
    if count == 1 { "shell" } else { "shells" }
}

fn refresh_close_confirm_key_guard(sessions: &SessionUiState, ui: &AppWindow) {
    ui.set_close_confirm_key_guard_active(
        !sessions.close_modal_global_keys.is_empty() || !sessions.close_modal_rdp_keys.is_empty(),
    );
}

fn show_browser_close_confirmation(
    ui: &AppWindow,
    shared: &SharedUiState,
    intent: BrowserCloseIntent,
    title: &str,
    message: String,
    action_label: &str,
) {
    {
        let mut state = shared.borrow_mut();
        if state.sessions.pending_close.is_some() {
            return;
        }
        state.sessions.pending_close = Some(intent);
    }
    ui.set_close_confirm_title(title.into());
    ui.set_close_confirm_message(message.into());
    ui.set_close_confirm_action_label(action_label.into());
    ui.set_close_confirm_dont_ask(false);
    ui.set_close_confirm_allow_dont_ask(ui.get_workspace_writable());
    ui.invoke_rdp_release_keys();
    ui.set_close_confirm_focus_index(-1);
    ui.set_close_confirm_open(true);
    ui.set_close_confirm_focus_index(1);
}

fn close_group_sessions_now(ui: &AppWindow, shared: &SharedUiState, group_ids: &[TabGroupId]) {
    let keys: Vec<SessionKey> = {
        let state = shared.borrow();
        group_ids
            .iter()
            .filter_map(|group_id| state.sessions.pane_groups.get(group_id))
            .flat_map(|group| group.panes.iter().copied())
            .collect()
    };
    for key in keys {
        request_close_session(ui, shared, key);
    }
}

fn request_browser_tab_close(ui: &AppWindow, shared: &SharedUiState, index: usize) {
    if ui.get_tabs().row_data(index).is_none() {
        return;
    }
    let info = {
        let state = shared.borrow();
        let Some(&group_id) = state.sessions.tab_order.get(index) else {
            return;
        };
        let Some(group) = state.sessions.pane_groups.get(&group_id) else {
            return;
        };
        let active_count = group
            .panes
            .iter()
            .filter_map(|&key| state.sessions.view(key))
            .filter(|view| is_session_active_for_close(view))
            .count();
        let all_local = !group.panes.is_empty()
            && group.panes.iter().all(|&key| {
                state
                    .sessions
                    .view(key)
                    .is_some_and(|view| view.kind == ConnectionKind::LocalTerminal)
            });
        (group_id, active_count, all_local)
    };
    let (group_id, active_count, all_local) = info;
    if active_count == 0 || !ui.get_settings_confirm_close_active_tab() {
        close_group_sessions_now(ui, shared, &[group_id]);
        return;
    }
    let label = ui
        .get_tabs()
        .row_data(index)
        .map(|row| row.title.to_string())
        .unwrap_or_else(|| "this tab".to_owned());
    let message = if all_local {
        format!(
            "\"{label}\" has {active_count} running {}. Closing the tab will terminate {}.",
            plural_shells(active_count),
            if active_count == 1 { "it" } else { "them" }
        )
    } else {
        format!(
            "\"{label}\" has {active_count} active {}. Closing the tab will disconnect {}.",
            plural_connections(active_count),
            if active_count == 1 { "it" } else { "them" }
        )
    };
    show_browser_close_confirmation(
        ui,
        shared,
        BrowserCloseIntent::Tab(group_id),
        "Close active connection?",
        message,
        "Close tab",
    );
}

fn request_browser_close_groups(ui: &AppWindow, shared: &SharedUiState, targets: Vec<TabGroupId>) {
    if targets.is_empty() {
        return;
    }
    let (tab_count, active_count) = {
        let state = shared.borrow();
        let mut tabs = 0usize;
        let mut active = 0usize;
        for group_id in &targets {
            if let Some(group) = state.sessions.pane_groups.get(group_id) {
                tabs += 1;
                active += group
                    .panes
                    .iter()
                    .filter_map(|&key| state.sessions.view(key))
                    .filter(|view| is_session_active_for_close(view))
                    .count();
            }
        }
        (tabs, active)
    };
    if tab_count == 0 {
        return;
    }
    if active_count == 0 || !ui.get_settings_confirm_close_active_tab() {
        close_group_sessions_now(ui, shared, &targets);
        return;
    }
    let title = if tab_count == 1 {
        "Close 1 tab?".to_owned()
    } else {
        format!("Close {tab_count} tabs?")
    };
    let message = format!(
        "{active_count} active {} will be disconnected.",
        plural_connections(active_count)
    );
    let action_label = if tab_count == 1 {
        "Close tab"
    } else {
        "Close tabs"
    };
    show_browser_close_confirmation(
        ui,
        shared,
        BrowserCloseIntent::Tabs(targets),
        &title,
        message,
        action_label,
    );
}

fn request_browser_pane_close(ui: &AppWindow, shared: &SharedUiState, pane: usize) {
    let info = {
        let state = shared.borrow();
        let Some(tab_idx) = usize::try_from(ui.get_active_tab()).ok() else {
            return;
        };
        let Some(&group_id) = state.sessions.tab_order.get(tab_idx) else {
            return;
        };
        let Some(group) = state.sessions.pane_groups.get(&group_id) else {
            return;
        };
        if group.panes.len() <= 1 {
            drop(state);
            request_browser_tab_close(ui, shared, tab_idx);
            return;
        }
        let Some(&key) = group.panes.get(pane) else {
            return;
        };
        let Some(view) = state.sessions.view(key) else {
            return;
        };
        (
            group_id,
            key,
            is_session_active_for_close(view),
            view.kind == ConnectionKind::LocalTerminal,
            view.title.clone(),
        )
    };
    let (group_id, key, active, is_local, pane_title) = info;
    if !active || !ui.get_settings_confirm_close_active_tab() {
        request_close_session(ui, shared, key);
        return;
    }
    let message = if is_local {
        format!("The shell in \"{pane_title}\" will be terminated.")
    } else {
        format!("\"{pane_title}\" will be disconnected.")
    };
    show_browser_close_confirmation(
        ui,
        shared,
        BrowserCloseIntent::Pane {
            group: group_id,
            key,
        },
        "Close this pane?",
        message,
        "Close pane",
    );
}

fn wire_close_confirmation(ui: &AppWindow, shared: &SharedUiState) {
    ui.on_close_confirm_key_down({
        let weak = ui.as_weak();
        let shared = shared.clone();
        move |text, command| {
            let Some(ui) = weak.upgrade() else { return };
            let modal_open = ui.get_close_confirm_open();
            {
                let mut state = shared.borrow_mut();
                state
                    .sessions
                    .close_modal_global_keys
                    .insert(text.to_string());
                refresh_close_confirm_key_guard(&state.sessions, &ui);
            }
            if !modal_open {
                return;
            }
            match command {
                CLOSE_MODAL_KEY_ESCAPE => ui.invoke_close_confirm_cancel(),
                CLOSE_MODAL_KEY_TAB_FORWARD | CLOSE_MODAL_KEY_TAB_BACKWARD => {
                    let current = ui.get_close_confirm_focus_index();
                    let next = if ui.get_close_confirm_allow_dont_ask() {
                        let delta = if command == CLOSE_MODAL_KEY_TAB_FORWARD {
                            1
                        } else {
                            -1
                        };
                        (current + delta).rem_euclid(CLOSE_MODAL_CONTROL_COUNT)
                    } else if current == 1 {
                        2
                    } else {
                        1
                    };
                    ui.set_close_confirm_focus_index(next);
                }
                CLOSE_MODAL_KEY_ACTIVATE => match ui.get_close_confirm_focus_index() {
                    0 if ui.get_close_confirm_allow_dont_ask() => {
                        ui.set_close_confirm_dont_ask(!ui.get_close_confirm_dont_ask());
                    }
                    1 => ui.invoke_close_confirm_cancel(),
                    2 => ui.invoke_close_confirm_accept(),
                    _ => {}
                },
                _ => {}
            }
        }
    });

    ui.on_close_confirm_key_up({
        let weak = ui.as_weak();
        let shared = shared.clone();
        move |text| {
            let Some(ui) = weak.upgrade() else { return };
            let mut state = shared.borrow_mut();
            state.sessions.close_modal_global_keys.remove(text.as_str());
            refresh_close_confirm_key_guard(&state.sessions, &ui);
        }
    });

    ui.on_close_confirm_cancel({
        let weak = ui.as_weak();
        let shared = shared.clone();
        move || {
            shared.borrow_mut().sessions.pending_close = None;
            if let Some(ui) = weak.upgrade() {
                ui.set_close_confirm_dont_ask(false);
                ui.set_close_confirm_open(false);
            }
        }
    });

    ui.on_close_confirm_accept({
        let weak = ui.as_weak();
        let shared = shared.clone();
        move || {
            let Some(ui) = weak.upgrade() else { return };
            let intent = shared.borrow_mut().sessions.pending_close.take();
            ui.set_close_confirm_open(false);
            let Some(intent) = intent else { return };
            if ui.get_workspace_writable()
                && ui.get_close_confirm_allow_dont_ask()
                && ui.get_close_confirm_dont_ask()
            {
                ui.set_settings_confirm_close_active_tab(false);
                super::preferences::queue_preferences(&ui, &shared);
            }
            match intent {
                BrowserCloseIntent::Tab(group_id) => {
                    close_group_sessions_now(&ui, &shared, &[group_id]);
                }
                BrowserCloseIntent::Tabs(group_ids) => {
                    close_group_sessions_now(&ui, &shared, &group_ids);
                }
                BrowserCloseIntent::Pane { group, key } => {
                    let still_present = shared
                        .borrow()
                        .sessions
                        .pane_groups
                        .get(&group)
                        .is_some_and(|g| g.panes.contains(&key));
                    if still_present {
                        request_close_session(&ui, &shared, key);
                    }
                }
            }
        }
    });
}

pub(super) fn is_browser_session_launch_blocked(state: &super::state::UiState) -> bool {
    state.authority_latched_closed
        || state.control.is_some_and(|c| {
            c != cm_core::application::ApplicationControl::ControlledByThisApplication
        })
}

fn has_live_control(state: &super::state::UiState) -> bool {
    !state.authority_latched_closed
        && state.control
            == Some(cm_core::application::ApplicationControl::ControlledByThisApplication)
}

fn can_duplicate_view(ui: &AppWindow, state: &super::state::UiState, view: &SessionView) -> bool {
    if !has_live_control(state) {
        return false;
    }
    if let Some(conn_id) = view.saved_connection_id {
        return state
            .workspace
            .as_ref()
            .is_some_and(|ws| ws.connections.iter().any(|c| c.id == conn_id));
    }
    view.kind == ConnectionKind::LocalTerminal && can_open_gateway_terminal(ui, state)
}

pub(super) fn refresh_tab_can_duplicate(ui: &AppWindow, shared: &SharedUiState) {
    let flags: Vec<(i32, bool)> = {
        let state = shared.borrow();
        state
            .sessions
            .tab_order
            .iter()
            .filter_map(|id| {
                let group = state.sessions.pane_groups.get(id)?;
                let key = group.focused_key()?;
                let view = state.sessions.view(key)?;
                Some((group.row_id, can_duplicate_view(ui, &state, view)))
            })
            .collect()
    };
    let tabs_model = ui.get_tabs();
    for row_idx in 0..tabs_model.row_count() {
        if let Some(mut row) = tabs_model.row_data(row_idx)
            && let Some((_, can_dup)) = flags.iter().find(|(id, _)| *id == row.id)
            && row.can_duplicate != *can_dup
        {
            row.can_duplicate = *can_dup;
            tabs_model.set_row_data(row_idx, row);
        }
    }
}

fn open_gateway_terminal_new_tab(ui: &AppWindow, shared: &SharedUiState) {
    ui.invoke_dismiss_settings_page();
    let (live_control, local_allowed) = {
        let state = shared.borrow();
        (
            has_live_control(&state),
            can_open_gateway_terminal(ui, &state),
        )
    };
    if !live_control {
        super::push_toast(
            ui,
            shared,
            "This workspace is read-only in the current browser.",
        );
        return;
    }
    if !local_allowed {
        super::push_toast(ui, shared, "Local shell is not available in this browser.");
        return;
    }
    let (count, limits) = {
        let state = shared.borrow();
        let live = state.sessions.current.iter().count() + state.sessions.background.len();
        let pending = state
            .sessions
            .pending
            .values()
            .filter(|action| matches!(action, SessionAction::Open { .. }))
            .count();
        (
            live + pending,
            state
                .bootstrap
                .as_ref()
                .map(|bootstrap| bootstrap.limits.max_sessions),
        )
    };
    let max_sessions = limits.unwrap_or(1).min(8) as usize;
    if count >= max_sessions {
        super::push_toast(ui, shared, "The session limit has been reached.");
        return;
    }
    let has_active = current_key(shared).is_some();
    if !has_active {
        ui.set_overlay_error(false);
        ui.set_overlay_connecting(true);
        ui.set_launchpad_open(false);
        ui.set_session_identity("Local shell".into());
        ui.set_connecting_kind("localterminal".into());
        ui.set_session_status("connecting".into());
    }
    if submit_session(
        ui,
        shared,
        AppCommand::OpenSession {
            target: SessionTarget::GatewayTerminal,
            size: INITIAL_SIZE,
        },
        SessionAction::Open {
            title: "Local shell".into(),
            kind: ConnectionKind::LocalTerminal,
            saved_connection_id: None,
            placement: OpenPlacement::NewTab,
        },
    )
    .is_none()
        && !has_active
    {
        shared.borrow_mut().sessions.last_failed_open_target =
            Some(BrowserReconnectTarget::GatewayTerminal);
        ui.set_session_status("error".into());
        ui.set_overlay_connecting(false);
        ui.set_overlay_error(true);
        ui.set_error_reason("Session request was not accepted".into());
        ui.set_error_detail("The application could not queue the session request.".into());
    }
}

fn reconnect_browser_tab(ui: &AppWindow, shared: &SharedUiState, tab_idx: Option<usize>) {
    struct ReconnectReplacePlan {
        group_id: TabGroupId,
        tab_row_id: i32,
        tab_index: usize,
        old_key: SessionKey,
        old_kind: ConnectionKind,
        old_status: String,
        target: SessionTarget,
        title: String,
        kind: ConnectionKind,
        saved_connection_id: Option<ConnectionId>,
    }

    enum ReconnectCheck {
        ReadOnly,
        AlreadyReconnecting,
        DeletedConnection,
        LocalUnavailable,
        UnsavedQuickConnect,
        LimitReached,
        NoTarget,
        OpenFresh(BrowserReconnectTarget),
        Replace(Box<ReconnectReplacePlan>),
    }

    let check = {
        let state = shared.borrow();
        if !has_live_control(&state) {
            ReconnectCheck::ReadOnly
        } else {
            let resolved_idx = tab_idx.or_else(|| {
                state
                    .sessions
                    .current
                    .as_ref()
                    .and_then(|view| state.sessions.tab_index_for_key(view.key))
            });
            match resolved_idx {
                None => match state.sessions.last_failed_open_target {
                    Some(target) if tab_idx.is_none() => ReconnectCheck::OpenFresh(target),
                    _ => ReconnectCheck::NoTarget,
                },
                Some(resolved_idx) => {
                    if let Some(&group_id) = state.sessions.tab_order.get(resolved_idx)
                        && let Some(group) = state.sessions.pane_groups.get(&group_id)
                        && let Some(old_key) = group.focused_key()
                        && let Some(view) = state.sessions.view(old_key)
                    {
                        let already_reconnecting = state.sessions.pending.values().any(|action| {
                            matches!(
                                action,
                                SessionAction::Open {
                                    placement: OpenPlacement::Replace { replacing, .. },
                                    ..
                                } if *replacing == old_key
                            )
                        });
                        if already_reconnecting {
                            ReconnectCheck::AlreadyReconnecting
                        } else {
                            let target_info =
                                if let Some(conn_id) = view.saved_connection_id {
                                    match state.workspace.as_ref().and_then(|ws| {
                                        ws.connections.iter().find(|c| c.id == conn_id)
                                    }) {
                                        Some(conn) => Ok((
                                            SessionTarget::Saved(conn_id),
                                            conn.name.clone(),
                                            conn.kind,
                                            Some(conn_id),
                                        )),
                                        None => Err(ReconnectCheck::DeletedConnection),
                                    }
                                } else if view.kind == ConnectionKind::LocalTerminal {
                                    if can_open_gateway_terminal(ui, &state) {
                                        Ok((
                                            SessionTarget::GatewayTerminal,
                                            "Local shell".to_owned(),
                                            ConnectionKind::LocalTerminal,
                                            None,
                                        ))
                                    } else {
                                        Err(ReconnectCheck::LocalUnavailable)
                                    }
                                } else {
                                    Err(ReconnectCheck::UnsavedQuickConnect)
                                };
                            match target_info {
                                Err(reason) => reason,
                                Ok((target, title, kind, saved_connection_id)) => {
                                    let live: Vec<_> = state
                                        .sessions
                                        .current
                                        .iter()
                                        .chain(state.sessions.background.values())
                                        .filter(|candidate| candidate.key != old_key)
                                        .collect();
                                    let pending: Vec<_> = state
                                        .sessions
                                        .pending
                                        .values()
                                        .filter_map(|action| match action {
                                            SessionAction::Open { kind, .. } => Some(*kind),
                                            _ => None,
                                        })
                                        .collect();
                                    let (max_sessions, max_rdp) = state
                                        .bootstrap
                                        .as_ref()
                                        .map(|b| (b.limits.max_sessions, b.limits.max_rdp_sessions))
                                        .unwrap_or((1, 1));
                                    let total_count = live.len() + pending.len();
                                    let rdp_count = live
                                        .iter()
                                        .filter(|v| v.kind == ConnectionKind::Rdp)
                                        .count()
                                        + pending
                                            .iter()
                                            .filter(|k| **k == ConnectionKind::Rdp)
                                            .count();
                                    if total_count >= max_sessions.min(8) as usize
                                        || (kind == ConnectionKind::Rdp
                                            && rdp_count >= max_rdp.min(2) as usize)
                                    {
                                        ReconnectCheck::LimitReached
                                    } else {
                                        ReconnectCheck::Replace(Box::new(ReconnectReplacePlan {
                                            group_id,
                                            tab_row_id: group.row_id,
                                            tab_index: resolved_idx,
                                            old_key,
                                            old_kind: view.kind,
                                            old_status: view.status.clone(),
                                            target,
                                            title,
                                            kind,
                                            saved_connection_id,
                                        }))
                                    }
                                }
                            }
                        }
                    } else {
                        ReconnectCheck::NoTarget
                    }
                }
            }
        }
    };

    match check {
        ReconnectCheck::ReadOnly => {
            super::push_toast(
                ui,
                shared,
                "This workspace is read-only in the current browser.",
            );
        }
        ReconnectCheck::AlreadyReconnecting => {
            super::push_toast(ui, shared, "This connection is already reconnecting.");
        }
        ReconnectCheck::DeletedConnection => {
            super::push_toast(ui, shared, "This connection is no longer in the workspace.");
        }
        ReconnectCheck::LocalUnavailable => {
            super::push_toast(ui, shared, "Local shell is not available in this browser.");
        }
        ReconnectCheck::UnsavedQuickConnect => {
            super::push_toast(
                ui,
                shared,
                "Unsaved quick-connect sessions cannot reconnect without re-entering the password.",
            );
        }
        ReconnectCheck::LimitReached => {
            super::push_toast(ui, shared, "The session limit has been reached.");
        }
        ReconnectCheck::NoTarget => {}
        ReconnectCheck::OpenFresh(BrowserReconnectTarget::Saved(conn_id)) => {
            let exists = shared.borrow().workspace.as_ref().is_some_and(|ws| {
                ws.connections
                    .iter()
                    .any(|connection| connection.id == conn_id)
            });
            if !exists {
                super::push_toast(ui, shared, "This connection is no longer in the workspace.");
                return;
            }
            open_saved_connection(ui, shared, conn_id, OpenPlacement::NewTab);
        }
        ReconnectCheck::OpenFresh(BrowserReconnectTarget::GatewayTerminal) => {
            open_gateway_terminal_new_tab(ui, shared);
        }
        ReconnectCheck::Replace(plan) => {
            let ReconnectReplacePlan {
                group_id,
                tab_row_id,
                tab_index,
                old_key,
                old_kind,
                old_status,
                target,
                title,
                kind,
                saved_connection_id,
            } = *plan;
            ui.invoke_dismiss_settings_page();
            if shared
                .borrow()
                .sessions
                .terminal_search
                .target
                .is_some_and(|t| t.key == old_key)
            {
                close_terminal_search(ui, shared);
            }
            if old_kind == ConnectionKind::Rdp
                && old_status == "connected"
                && (!release_session_inputs(ui, shared, old_key)
                    || !flush_rdp_input_batch(ui, shared, old_key))
            {
                super::push_toast(
                    ui,
                    shared,
                    "Release held remote input before reconnecting this session.",
                );
                return;
            }
            super::browser_clipboard::retire(
                ui,
                shared,
                super::BrowserClipboardSessionKey {
                    session_id: old_key.id,
                    generation: old_key.generation,
                },
            );
            let close_already_queued = shared.borrow().sessions.pending.values().any(|action| {
                matches!(
                    action,
                    SessionAction::Close(pending) | SessionAction::CloseForReconnect(pending)
                        if *pending == old_key
                )
            });
            if !close_already_queued
                && submit_session(
                    ui,
                    shared,
                    AppCommand::CloseSession {
                        session_id: old_key.id,
                        session_generation: old_key.generation,
                    },
                    SessionAction::CloseForReconnect(old_key),
                )
                .is_none()
            {
                return;
            }
            let is_active = {
                let mut state = shared.borrow_mut();
                if let Some(view) = state.sessions.view_mut(old_key) {
                    view.status = "connecting".to_owned();
                }
                state
                    .sessions
                    .current
                    .as_ref()
                    .is_some_and(|view| view.key == old_key)
            };
            let _ = retire_surface(ui, shared, old_key);
            if let Some(mut row) = ui.get_tabs().row_data(tab_index) {
                row.status = "connecting".into();
                ui.get_tabs().set_row_data(tab_index, row);
            }
            if is_active {
                ui.set_overlay_error(false);
                ui.set_overlay_connecting(true);
                ui.set_launchpad_open(false);
                ui.set_session_identity(title.clone().into());
                ui.set_connecting_kind(format!("{kind:?}").to_lowercase().into());
                ui.set_session_status("connecting".into());
            }
            sync_browser_pane_cells_in_place(ui, shared);
            if submit_session(
                ui,
                shared,
                AppCommand::OpenSession {
                    target,
                    size: INITIAL_SIZE,
                },
                SessionAction::Open {
                    title,
                    kind,
                    saved_connection_id,
                    placement: OpenPlacement::Replace {
                        group: group_id,
                        tab_row_id,
                        replacing: old_key,
                    },
                },
            )
            .is_some()
            {
                if let Some(conn_id) = saved_connection_id {
                    shared
                        .borrow_mut()
                        .record_session_recent(conn_id, crate::tree::now_secs());
                    refresh_recents(ui, shared);
                }
                refresh_session_actions(ui, shared);
            } else {
                fail_session(
                    ui,
                    shared,
                    old_key,
                    "The application could not queue the reconnect request.",
                );
            }
        }
    }
}

fn wire_session_lifecycle_actions(ui: &AppWindow, shared: &SharedUiState) {
    ui.on_reconnect({
        let weak = ui.as_weak();
        let shared = shared.clone();
        move || {
            let Some(ui) = weak.upgrade() else { return };
            reconnect_browser_tab(&ui, &shared, None);
        }
    });

    ui.on_tab_reconnect({
        let weak = ui.as_weak();
        let shared = shared.clone();
        move |index| {
            let Some(ui) = weak.upgrade() else { return };
            let Ok(index) = usize::try_from(index) else {
                return;
            };
            reconnect_browser_tab(&ui, &shared, Some(index));
        }
    });

    ui.on_edit_failed_profile({
        let weak = ui.as_weak();
        let shared = shared.clone();
        move || {
            let Some(ui) = weak.upgrade() else { return };
            enum EditCheck {
                NoSavedConnection,
                RefreshRequired,
                ReadOnly,
                DeletedConnection,
                Open(ConnectionId),
            }
            let check = {
                let state = shared.borrow();
                let saved_id = match state.sessions.current.as_ref() {
                    Some(view) => view.saved_connection_id,
                    None => match state.sessions.last_failed_open_target {
                        Some(BrowserReconnectTarget::Saved(id)) => Some(id),
                        _ => None,
                    },
                };
                match saved_id {
                    None => EditCheck::NoSavedConnection,
                    Some(conn_id) => {
                        if state.refresh_required {
                            EditCheck::RefreshRequired
                        } else if !has_live_control(&state) || !ui.get_workspace_writable() {
                            EditCheck::ReadOnly
                        } else if state
                            .workspace
                            .as_ref()
                            .is_some_and(|ws| ws.connections.iter().any(|c| c.id == conn_id))
                        {
                            EditCheck::Open(conn_id)
                        } else {
                            EditCheck::DeletedConnection
                        }
                    }
                }
            };
            match check {
                EditCheck::NoSavedConnection => {
                    super::push_toast(
                        &ui,
                        &shared,
                        "This session is not linked to a saved connection.",
                    );
                }
                EditCheck::RefreshRequired => {
                    super::push_toast(&ui, &shared, "Workspace changed; refresh before editing.");
                }
                EditCheck::ReadOnly => {
                    super::push_toast(
                        &ui,
                        &shared,
                        "This workspace is read-only in the current browser.",
                    );
                }
                EditCheck::DeletedConnection => {
                    super::push_toast(
                        &ui,
                        &shared,
                        "This connection is no longer in the workspace.",
                    );
                }
                EditCheck::Open(conn_id) => {
                    if !super::workspace::open_profile_editor_for_connection(&ui, &shared, conn_id)
                    {
                        super::push_toast(
                            &ui,
                            &shared,
                            "This connection is no longer in the workspace.",
                        );
                    }
                }
            }
        }
    });

    ui.on_tab_disconnect({
        let weak = ui.as_weak();
        let shared = shared.clone();
        move |index| {
            let Some(ui) = weak.upgrade() else { return };
            let Ok(index) = usize::try_from(index) else {
                return;
            };
            request_browser_tab_close(&ui, &shared, index);
        }
    });

    ui.on_tab_duplicate({
        let weak = ui.as_weak();
        let shared = shared.clone();
        move |index| {
            let Some(ui) = weak.upgrade() else { return };
            let Ok(index) = usize::try_from(index) else {
                return;
            };
            enum DuplicateCheck {
                ReadOnly,
                NoTarget,
                DeletedConnection,
                LocalUnavailable,
                UnsavedQuickConnect,
                Saved(ConnectionId),
                GatewayTerminal,
            }
            let check = {
                let state = shared.borrow();
                if !has_live_control(&state) {
                    DuplicateCheck::ReadOnly
                } else if let Some(&group_id) = state.sessions.tab_order.get(index)
                    && let Some(group) = state.sessions.pane_groups.get(&group_id)
                    && let Some(key) = group.focused_key()
                    && let Some(view) = state.sessions.view(key)
                {
                    if let Some(conn_id) = view.saved_connection_id {
                        if state
                            .workspace
                            .as_ref()
                            .is_some_and(|ws| ws.connections.iter().any(|c| c.id == conn_id))
                        {
                            DuplicateCheck::Saved(conn_id)
                        } else {
                            DuplicateCheck::DeletedConnection
                        }
                    } else if view.kind == ConnectionKind::LocalTerminal {
                        if can_open_gateway_terminal(&ui, &state) {
                            DuplicateCheck::GatewayTerminal
                        } else {
                            DuplicateCheck::LocalUnavailable
                        }
                    } else {
                        DuplicateCheck::UnsavedQuickConnect
                    }
                } else {
                    DuplicateCheck::NoTarget
                }
            };
            match check {
                DuplicateCheck::ReadOnly => {
                    super::push_toast(
                        &ui,
                        &shared,
                        "This workspace is read-only in the current browser.",
                    );
                }
                DuplicateCheck::NoTarget => {}
                DuplicateCheck::DeletedConnection => {
                    super::push_toast(
                        &ui,
                        &shared,
                        "This connection is no longer in the workspace.",
                    );
                }
                DuplicateCheck::LocalUnavailable => {
                    super::push_toast(&ui, &shared, "Local shell is not available in this browser.");
                }
                DuplicateCheck::UnsavedQuickConnect => {
                    super::push_toast(
                        &ui,
                        &shared,
                        "Unsaved quick-connect sessions cannot be duplicated without re-entering credentials.",
                    );
                }
                DuplicateCheck::Saved(conn_id) => {
                    open_saved_connection(&ui, &shared, conn_id, OpenPlacement::NewTab);
                }
                DuplicateCheck::GatewayTerminal => {
                    open_gateway_terminal_new_tab(&ui, &shared);
                }
            }
        }
    });
}

pub(super) fn can_open_gateway_terminal(ui: &AppWindow, state: &super::state::UiState) -> bool {
    ui.get_local_terminal_available()
        && state.bootstrap.as_ref().is_some_and(|bootstrap| {
            bootstrap
                .capabilities
                .contains(&cm_core::application::Capability::GatewayTerminal)
        })
}

fn active_session_group_id(ui: &AppWindow, state: &super::state::UiState) -> Option<TabGroupId> {
    if ui.get_launchpad_open() || ui.get_settings_page_open() {
        return None;
    }
    usize::try_from(ui.get_active_tab())
        .ok()
        .and_then(|idx| state.sessions.tab_order.get(idx))
        .copied()
}

fn focus_browser_pane(ui: &AppWindow, shared: &SharedUiState, pane: usize) -> bool {
    let index = usize::try_from(ui.get_active_tab()).ok();
    let (previous_key, key) = {
        let mut state = shared.borrow_mut();
        let Some(group_id) = index
            .and_then(|index| state.sessions.tab_order.get(index))
            .copied()
        else {
            return false;
        };
        let Some(group) = state.sessions.pane_groups.get_mut(&group_id) else {
            return false;
        };
        if pane >= group.panes.len() {
            return false;
        }
        let previous_key = group.focused_key();
        group.set_focused(pane);
        (previous_key, group.panes[pane])
    };
    if let Some(tab_index) = index {
        select_session_tab(ui, shared, tab_index as i32);
    }
    let final_key = current_key(shared);
    if final_key != Some(key) {
        let mut state = shared.borrow_mut();
        if let Some(group_id) = index
            .and_then(|index| state.sessions.tab_order.get(index))
            .copied()
            && let Some(group) = state.sessions.pane_groups.get_mut(&group_id)
            && let Some(current) = final_key
            && let Some(pane) = group
                .panes
                .iter()
                .position(|candidate| *candidate == current)
        {
            group.set_focused(pane);
        }
    }
    refresh_session_colors(ui, shared);
    refresh_tab_can_duplicate(ui, shared);
    if let Some(tab_index) = index {
        let title = {
            let state = shared.borrow();
            state
                .sessions
                .tab_order
                .get(tab_index)
                .and_then(|group_id| state.sessions.pane_groups.get(group_id))
                .map(|group| group.effective_title(&state.sessions))
        };
        if let Some(title) = title
            && let Some(mut row) = ui.get_tabs().row_data(tab_index)
            && row.title.as_str() != title
        {
            row.title = title.into();
            ui.get_tabs().set_row_data(tab_index, row);
        }
    }
    if previous_key != final_key {
        if let Some(outgoing) = previous_key {
            repaint_terminal_frame(ui, shared, outgoing);
        }
        if let Some(incoming) = final_key {
            repaint_terminal_frame(ui, shared, incoming);
        }
    }
    sync_browser_pane_cells_in_place(ui, shared);
    final_key == Some(key)
}

fn pane_extent_limits(ui: &AppWindow, area_w: f32, area_h: f32) -> PaneExtentLimits {
    let theme = ui.global::<crate::Theme>();
    PaneExtentLimits::new(
        area_w,
        area_h,
        theme.get_pane_chrome_height(),
        theme.get_pane_split_gutter(),
    )
}

pub(super) fn active_tab_split_check(
    ui: &AppWindow,
    state: &super::state::UiState,
    layout: PaneLayout,
) -> SplitCheck {
    let Some(group_id) = active_session_group_id(ui, state) else {
        return SplitCheck::InvalidTarget;
    };
    let Some(group) = state.sessions.pane_groups.get(&group_id) else {
        return SplitCheck::InvalidTarget;
    };
    if group.panes.len() >= MAX_PANES {
        return SplitCheck::AtLimit;
    }
    let limits = pane_extent_limits(
        ui,
        state.sessions.session_area_w,
        state.sessions.session_area_h,
    );
    group
        .pane_group
        .check_split_at(group.focused(), layout, Side::After, limits)
}

fn build_active_split_placement_at(
    ui: &AppWindow,
    shared: &SharedUiState,
    target_pane: Option<usize>,
    layout: PaneLayout,
    side: Side,
) -> Option<OpenPlacement> {
    let limits_template = pane_extent_limits(ui, 0.0, 0.0);
    let state = shared.borrow();
    if is_browser_session_launch_blocked(&state) {
        drop(state);
        super::push_toast(
            ui,
            shared,
            "This workspace is read-only in the current browser.",
        );
        return None;
    }
    let Some(group_id) = active_session_group_id(ui, &state) else {
        drop(state);
        super::push_toast(ui, shared, "Select a session before connecting in a split.");
        return None;
    };
    let group = state.sessions.pane_groups.get(&group_id)?;
    let target = target_pane.unwrap_or_else(|| group.focused());
    let anchor = group.panes.get(target).copied()?;
    if group.panes.len() >= MAX_PANES {
        drop(state);
        super::push_toast(
            ui,
            shared,
            &format!("This tab already has the maximum of {MAX_PANES} panes."),
        );
        return None;
    }
    let limits = PaneExtentLimits {
        area_width: state.sessions.session_area_w,
        area_height: state.sessions.session_area_h,
        ..limits_template
    };
    if matches!(
        group
            .pane_group
            .check_split_at(target, layout, side, limits),
        SplitCheck::TooSmall
    ) {
        drop(state);
        super::push_warning_toast(ui, shared, crate::pane_split::PANE_TOO_SMALL_TOAST);
        return None;
    }
    if state.sessions.pending.values().any(|action| {
        matches!(
            action,
            SessionAction::Open {
                placement: OpenPlacement::Split {
                    group: pending_group,
                    ..
                },
                ..
            } if *pending_group == group_id
        )
    }) {
        drop(state);
        super::push_toast(ui, shared, "A connection is already opening in this tab.");
        return None;
    }
    Some(OpenPlacement::Split {
        group: group_id,
        tab_row_id: group.row_id,
        anchor,
        target_pane: target,
        layout,
        side,
    })
}

fn build_active_split_placement(
    ui: &AppWindow,
    shared: &SharedUiState,
    layout: PaneLayout,
    side: Side,
) -> Option<OpenPlacement> {
    build_active_split_placement_at(ui, shared, None, layout, side)
}

fn open_saved_connection_in_split_at(
    ui: &AppWindow,
    shared: &SharedUiState,
    id: ConnectionId,
    target_pane: Option<usize>,
    layout: PaneLayout,
    side: Side,
) {
    let Some(placement) = build_active_split_placement_at(ui, shared, target_pane, layout, side)
    else {
        return;
    };
    open_saved_connection(ui, shared, id, placement);
}

pub(super) fn open_saved_connection_in_split(
    ui: &AppWindow,
    shared: &SharedUiState,
    id: ConnectionId,
    layout: PaneLayout,
    side: Side,
) {
    open_saved_connection_in_split_at(ui, shared, id, None, layout, side);
}

pub(super) fn open_gateway_terminal_in_split(
    ui: &AppWindow,
    shared: &SharedUiState,
    layout: PaneLayout,
    side: Side,
) {
    let Some(placement) = build_active_split_placement(ui, shared, layout, side) else {
        return;
    };
    let local_allowed = can_open_gateway_terminal(ui, &shared.borrow());
    if !local_allowed {
        super::push_toast(ui, shared, "Local shell is not available in this browser.");
        return;
    }
    let (count, limits) = {
        let state = shared.borrow();
        let live = state.sessions.current.iter().count() + state.sessions.background.len();
        let pending = state
            .sessions
            .pending
            .values()
            .filter(|action| matches!(action, SessionAction::Open { .. }))
            .count();
        (
            live + pending,
            state
                .bootstrap
                .as_ref()
                .map(|bootstrap| bootstrap.limits.max_sessions),
        )
    };
    let max_sessions = limits.unwrap_or(1).min(8) as usize;
    if count >= max_sessions {
        super::push_toast(ui, shared, "The session limit has been reached.");
        return;
    }
    let _ = submit_session(
        ui,
        shared,
        AppCommand::OpenSession {
            target: SessionTarget::GatewayTerminal,
            size: INITIAL_SIZE,
        },
        SessionAction::Open {
            title: "Local shell".into(),
            kind: ConnectionKind::LocalTerminal,
            saved_connection_id: None,
            placement,
        },
    );
}

pub(super) fn do_browser_split_auto(ui: &AppWindow, shared: &SharedUiState) {
    enum AutoAxisOutcome {
        ReadOnly,
        Unavailable,
        AtLimit,
        TooSmall,
        Split(PaneLayout),
    }

    let limits_template = pane_extent_limits(ui, 0.0, 0.0);
    let outcome = {
        let state = shared.borrow();
        if is_browser_session_launch_blocked(&state) {
            AutoAxisOutcome::ReadOnly
        } else if let Some(group_id) = active_session_group_id(ui, &state)
            && let Some(group) = state.sessions.pane_groups.get(&group_id)
        {
            let limits = PaneExtentLimits {
                area_width: state.sessions.session_area_w,
                area_height: state.sessions.session_area_h,
                ..limits_template
            };
            match crate::pane_split::choose_auto_split_axis(
                &group.pane_group,
                group.focused(),
                limits,
            ) {
                Ok(layout) => AutoAxisOutcome::Split(layout),
                Err(SplitCheck::AtLimit) => AutoAxisOutcome::AtLimit,
                Err(SplitCheck::TooSmall) => AutoAxisOutcome::TooSmall,
                Err(SplitCheck::InvalidTarget) => AutoAxisOutcome::Unavailable,
                Err(SplitCheck::Allowed) => AutoAxisOutcome::Unavailable,
            }
        } else {
            AutoAxisOutcome::Unavailable
        }
    };

    match outcome {
        AutoAxisOutcome::ReadOnly => {
            super::push_toast(
                ui,
                shared,
                "This workspace is read-only in the current browser.",
            );
        }
        AutoAxisOutcome::Unavailable => {}
        AutoAxisOutcome::AtLimit => {
            super::push_toast(
                ui,
                shared,
                &format!("This tab already has the maximum of {MAX_PANES} panes."),
            );
        }
        AutoAxisOutcome::TooSmall => {
            super::push_warning_toast(ui, shared, crate::pane_split::PANE_TOO_SMALL_TOAST);
        }
        AutoAxisOutcome::Split(layout) => do_browser_split(ui, shared, layout),
    }
}

pub(super) fn do_browser_split(ui: &AppWindow, shared: &SharedUiState, layout: PaneLayout) {
    enum BrowserSplitCheck {
        ReadOnly,
        Unavailable,
        AtLimit,
        TooSmall,
        PendingOpen,
        Ready {
            decision: crate::pane_split::SplitDecision,
            local_available: bool,
        },
    }

    let limits_template = pane_extent_limits(ui, 0.0, 0.0);
    let check = {
        let state = shared.borrow();
        if is_browser_session_launch_blocked(&state) {
            BrowserSplitCheck::ReadOnly
        } else if let Some(group_id) = active_session_group_id(ui, &state)
            && let Some(group) = state.sessions.pane_groups.get(&group_id)
        {
            let limits = PaneExtentLimits {
                area_width: state.sessions.session_area_w,
                area_height: state.sessions.session_area_h,
                ..limits_template
            };
            if group.panes.len() >= MAX_PANES {
                BrowserSplitCheck::AtLimit
            } else if matches!(
                group
                    .pane_group
                    .check_split_at(group.focused(), layout, Side::After, limits),
                SplitCheck::TooSmall
            ) {
                BrowserSplitCheck::TooSmall
            } else if state.sessions.pending.values().any(|action| {
                matches!(
                    action,
                    SessionAction::Open {
                        placement: OpenPlacement::Split {
                            group: pending_group,
                            ..
                        },
                        ..
                    } if *pending_group == group_id
                )
            }) {
                BrowserSplitCheck::PendingOpen
            } else if let Some(view) = group.focused_key().and_then(|k| state.sessions.view(k)) {
                let saved_connection_kind = view.saved_connection_id.and_then(|id| {
                    state
                        .workspace
                        .as_ref()?
                        .connections
                        .iter()
                        .find(|c| c.id == id)
                        .map(|c| c.kind)
                });
                let facts = crate::pane_split::FocusedPaneFacts {
                    origin_connection_id: view.saved_connection_id,
                    saved_connection_kind,
                    is_remote: view.kind != ConnectionKind::LocalTerminal,
                    is_rdp: view.kind == ConnectionKind::Rdp,
                };
                BrowserSplitCheck::Ready {
                    decision: crate::pane_split::classify_split_action(facts),
                    local_available: can_open_gateway_terminal(ui, &state),
                }
            } else {
                BrowserSplitCheck::Unavailable
            }
        } else {
            BrowserSplitCheck::Unavailable
        }
    };

    match check {
        BrowserSplitCheck::ReadOnly => {
            super::push_toast(
                ui,
                shared,
                "This workspace is read-only in the current browser.",
            );
        }
        BrowserSplitCheck::Unavailable => {}
        BrowserSplitCheck::AtLimit => {
            super::push_toast(
                ui,
                shared,
                &format!("This tab already has the maximum of {MAX_PANES} panes."),
            );
        }
        BrowserSplitCheck::TooSmall => {
            super::push_warning_toast(ui, shared, crate::pane_split::PANE_TOO_SMALL_TOAST);
        }
        BrowserSplitCheck::PendingOpen => {
            super::push_toast(ui, shared, "A connection is already opening in this tab.");
        }
        BrowserSplitCheck::Ready {
            decision: crate::pane_split::SplitDecision::SameConnection(conn_id),
            ..
        } => {
            open_saved_connection_in_split(ui, shared, conn_id, layout, Side::After);
        }
        BrowserSplitCheck::Ready {
            decision: crate::pane_split::SplitDecision::LocalShell,
            local_available: true,
        } => {
            open_gateway_terminal_in_split(ui, shared, layout, Side::After);
        }
        BrowserSplitCheck::Ready {
            decision: crate::pane_split::SplitDecision::LocalShell,
            local_available: false,
        } => {
            super::palette::open_split_picker(
                ui,
                shared,
                layout,
                crate::pane_split::SplitPickerReason::Explicit,
            );
        }
        BrowserSplitCheck::Ready {
            decision: crate::pane_split::SplitDecision::Picker(reason),
            ..
        } => {
            super::palette::open_split_picker(ui, shared, layout, reason);
        }
    }
}

pub(super) fn close_focused_browser_pane(ui: &AppWindow, shared: &SharedUiState) {
    let focused_pane = {
        let state = shared.borrow();
        active_session_group_id(ui, &state)
            .and_then(|group_id| state.sessions.pane_groups.get(&group_id))
            .map(SessionPaneGroup::focused)
    };
    if let Some(pane) = focused_pane {
        request_browser_pane_close(ui, shared, pane);
    }
}

fn is_zoom_hidden_sibling(sessions: &SessionUiState, key: SessionKey) -> bool {
    let Some(group_id) = sessions.group_for_key(key) else {
        return false;
    };
    let Some(group) = sessions.pane_groups.get(&group_id) else {
        return false;
    };
    let Some(zoomed) = group.zoomed_pane.filter(|&pane| pane < group.panes.len()) else {
        return false;
    };
    group.panes.get(zoomed).copied() != Some(key)
}

fn catch_up_zoom_deferred_panes(ui: &AppWindow, shared: &SharedUiState, group_id: TabGroupId) {
    let keys = {
        let state = shared.borrow();
        let Some(group) = state.sessions.pane_groups.get(&group_id) else {
            return;
        };
        if group.zoomed_pane.is_some() {
            return;
        }
        group.panes.clone()
    };
    for key in keys {
        let needs_terminal = shared
            .borrow_mut()
            .sessions
            .zoom_deferred_terminal
            .remove(&key);
        if needs_terminal {
            repaint_terminal_frame(ui, shared, key);
        }
        let deferred_rdp = shared.borrow_mut().sessions.zoom_deferred_rdp.remove(&key);
        if let Some(source) = deferred_rdp {
            let budget = {
                let state = shared.borrow();
                let valid = state.sessions.view(key).is_some_and(|view| {
                    view.kind == ConnectionKind::Rdp
                        && view.status != "error"
                        && view.status != "reconnecting"
                });
                if !valid {
                    drop(state);
                    shared.borrow().rdp_presentation_observer.retired(
                        key.id,
                        key.generation,
                        source,
                    );
                    continue;
                }
                state.stream_staging_budget.clone()
            };
            #[cfg(test)]
            {
                *shared
                    .borrow_mut()
                    .sessions
                    .rdp_raster_counts
                    .entry(key)
                    .or_insert(0) += 1;
            }
            let rendered = match render_rdp_frame(&source, &budget) {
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
                        source,
                    );
                    continue;
                }
            };
            let image = rendered.image.clone();
            let (previous, active) = {
                let mut state = shared.borrow_mut();
                let Some(view) = state.sessions.view_mut(key).filter(|view| {
                    view.kind == ConnectionKind::Rdp
                        && view.status != "error"
                        && view.status != "reconnecting"
                }) else {
                    drop(state);
                    drop(rendered);
                    shared.borrow().rdp_presentation_observer.retired(
                        key.id,
                        key.generation,
                        source,
                    );
                    continue;
                };
                view.surface_valid = true;
                let prev = view
                    .rdp_frame
                    .replace(RdpPresentedFrame { source, rendered });
                let active = state
                    .sessions
                    .current
                    .as_ref()
                    .is_some_and(|view| view.key == key);
                (prev, active)
            };
            if let Some(index) = tab_index(shared, key) {
                set_tab_image(ui, index, image.clone());
            }
            if active {
                ui.set_rdp_frame(image);
                ui.set_rdp_active(true);
            }
            if let Some(previous) = previous {
                let RdpPresentedFrame { source, rendered } = previous;
                drop(rendered);
                shared
                    .borrow()
                    .rdp_presentation_observer
                    .retired(key.id, key.generation, source);
            }
        }
    }
}

pub(super) fn restore_browser_pane_zoom(ui: &AppWindow, shared: &SharedUiState) -> bool {
    let group_id = {
        let mut state = shared.borrow_mut();
        let Some(group_id) = active_session_group_id(ui, &state) else {
            return false;
        };
        let Some(group) = state.sessions.pane_groups.get_mut(&group_id) else {
            return false;
        };
        if group.zoomed_pane.take().is_none() {
            return false;
        }
        group_id
    };
    clear_browser_drop_overlay(ui, shared);
    catch_up_zoom_deferred_panes(ui, shared, group_id);
    rebuild_browser_pane_cells(ui, shared);
    defer_focus_active_session(ui);
    true
}

pub(super) fn toggle_browser_pane_zoom(ui: &AppWindow, shared: &SharedUiState) {
    let is_zoomed = {
        let state = shared.borrow();
        active_session_group_id(ui, &state)
            .and_then(|gid| state.sessions.pane_groups.get(&gid))
            .is_some_and(|group| group.zoomed_pane.is_some())
    };
    if is_zoomed {
        let _ = restore_browser_pane_zoom(ui, shared);
        return;
    }
    let entered = {
        let mut state = shared.borrow_mut();
        let Some(group_id) = active_session_group_id(ui, &state) else {
            return;
        };
        let Some(group) = state.sessions.pane_groups.get_mut(&group_id) else {
            return;
        };
        if group.panes.len() <= 1 {
            return;
        }
        group.zoomed_pane = Some(group.focused());
        true
    };
    if entered {
        clear_browser_drop_overlay(ui, shared);
        rebuild_browser_pane_cells(ui, shared);
        defer_focus_active_session(ui);
    }
}

pub(super) fn equalize_browser_panes(ui: &AppWindow, shared: &SharedUiState) {
    let _ = restore_browser_pane_zoom(ui, shared);
    let changed = {
        let mut state = shared.borrow_mut();
        let Some(group_id) = active_session_group_id(ui, &state) else {
            return;
        };
        let Some(group) = state.sessions.pane_groups.get_mut(&group_id) else {
            return;
        };
        if group.panes.len() <= 1 {
            return;
        }
        group.pane_group.equalize();
        true
    };
    if changed {
        rebuild_browser_pane_cells(ui, shared);
    }
}

fn swap_browser_focused_pane_with(
    ui: &AppWindow,
    shared: &SharedUiState,
    pick_neighbour: impl FnOnce(&PaneGroup) -> Option<usize>,
) -> bool {
    let _ = restore_browser_pane_zoom(ui, shared);
    let swapped = {
        let mut state = shared.borrow_mut();
        let Some(group_id) = active_session_group_id(ui, &state) else {
            return false;
        };
        let Some(group) = state.sessions.pane_groups.get_mut(&group_id) else {
            return false;
        };
        if group.panes.len() <= 1 {
            return false;
        }
        let focused = group.focused();
        let Some(neighbour) = pick_neighbour(&group.pane_group) else {
            return false;
        };
        group.pane_group.swap(focused, neighbour)
    };
    if swapped {
        rebuild_browser_pane_cells(ui, shared);
        defer_focus_active_session(ui);
    }
    swapped
}

pub(super) fn swap_browser_pane_next(ui: &AppWindow, shared: &SharedUiState) -> bool {
    swap_browser_focused_pane_with(ui, shared, |group| {
        let count = group.count();
        (count > 1).then(|| (group.focused() + 1) % count)
    })
}

pub(super) fn swap_browser_pane_dir(ui: &AppWindow, shared: &SharedUiState, dir: FocusDir) -> bool {
    swap_browser_focused_pane_with(ui, shared, |group| {
        let focused = group.focused();
        let mut probe = group.clone();
        let neighbour = probe.focus_dir(dir);
        (neighbour != focused).then_some(neighbour)
    })
}

fn keyboard_resize_browser_pane(ui: &AppWindow, shared: &SharedUiState, dir: FocusDir) -> bool {
    let limits_template = pane_extent_limits(ui, 0.0, 0.0);
    let changed = {
        let mut state = shared.borrow_mut();
        let limits = PaneExtentLimits {
            area_width: state.sessions.session_area_w,
            area_height: state.sessions.session_area_h,
            ..limits_template
        };
        let Some(group_id) = active_session_group_id(ui, &state) else {
            return false;
        };
        let Some(group) = state.sessions.pane_groups.get_mut(&group_id) else {
            return false;
        };
        if group.panes.len() <= 1 || group.zoomed_pane.is_some() {
            return false;
        }
        let Some((split, next_ratio)) =
            crate::pane_split::keyboard_resize_target(&group.pane_group, dir)
        else {
            return false;
        };
        let Some(clamped_ratio) = group
            .pane_group
            .clamp_divider_ratio(split, next_ratio, limits)
        else {
            return false;
        };
        let current_ratio = group
            .pane_group
            .dividers()
            .into_iter()
            .find(|d| d.split == split)
            .map(|d| d.ratio);
        if current_ratio.is_some_and(|r| (clamped_ratio - r).abs() <= 1e-5) {
            return false;
        }
        group.pane_group.resize_split(split, clamped_ratio)
    };
    if changed {
        rebuild_browser_pane_cells(ui, shared);
    }
    changed
}

fn refresh_browser_pane_move_targets(ui: &AppWindow, shared: &SharedUiState) {
    let tabs_model = ui.get_tabs();
    let (has_move_target, per_row_targets) = {
        let state = shared.borrow();
        let active_idx = if ui.get_launchpad_open() || ui.get_settings_page_open() {
            None
        } else {
            usize::try_from(ui.get_active_tab()).ok()
        };
        let has_move_target = active_idx.is_some_and(|active| {
            state
                .sessions
                .tab_order
                .iter()
                .enumerate()
                .any(|(idx, gid)| {
                    idx != active
                        && state
                            .sessions
                            .pane_groups
                            .get(gid)
                            .is_some_and(|group| group.panes.len() < MAX_PANES)
                })
        });
        let summaries: Vec<(i32, usize, String)> = state
            .sessions
            .tab_order
            .iter()
            .enumerate()
            .filter_map(|(idx, gid)| {
                let group = state.sessions.pane_groups.get(gid)?;
                let title = tabs_model
                    .row_data(idx)
                    .map(|row| row.title.to_string())
                    .unwrap_or_else(|| group.effective_title(&state.sessions));
                Some((group.row_id, group.panes.len(), title))
            })
            .collect();
        let mut per_row = Vec::with_capacity(summaries.len());
        for (src_idx, &(_, src_count, _)) in summaries.iter().enumerate() {
            let mut desired = Vec::new();
            if src_count == 1 {
                for (dst_idx, (dst_row_id, dst_count, dst_title)) in summaries.iter().enumerate() {
                    if dst_idx == src_idx || *dst_count >= MAX_PANES {
                        continue;
                    }
                    desired.push(crate::generated_ui::PaneMoveTarget {
                        tab_id: *dst_row_id,
                        label: SharedString::from(format!("Right of {dst_title}")),
                        is_vertical: false,
                    });
                    desired.push(crate::generated_ui::PaneMoveTarget {
                        tab_id: *dst_row_id,
                        label: SharedString::from(format!("Below {dst_title}")),
                        is_vertical: true,
                    });
                }
            }
            per_row.push((src_idx, desired));
        }
        (has_move_target, per_row)
    };
    if ui.get_has_move_target_tabs() != has_move_target {
        ui.set_has_move_target_tabs(has_move_target);
    }
    for (src_idx, desired) in per_row_targets {
        let Some(mut row) = tabs_model.row_data(src_idx) else {
            continue;
        };
        let unchanged = row.move_targets.row_count() == desired.len()
            && desired.iter().enumerate().all(|(i, target)| {
                row.move_targets.row_data(i).is_some_and(|existing| {
                    existing.tab_id == target.tab_id
                        && existing.label == target.label
                        && existing.is_vertical == target.is_vertical
                })
            });
        if !unchanged {
            row.move_targets = ModelRc::from(Rc::new(VecModel::from(desired)));
            tabs_model.set_row_data(src_idx, row);
        }
    }
}

fn rebuild_browser_tab_rows(ui: &AppWindow, shared: &SharedUiState) {
    let rows = {
        let state = shared.borrow();
        state
            .sessions
            .tab_order
            .iter()
            .filter_map(|gid| {
                let group = state.sessions.pane_groups.get(gid)?;
                let key = group.focused_key()?;
                let view = state.sessions.view(key)?;
                let image = if view.kind == ConnectionKind::Rdp {
                    view.rdp_frame
                        .as_ref()
                        .map_or_else(Image::default, |frame| frame.rendered.image.clone())
                } else {
                    view.frame
                        .as_ref()
                        .map_or_else(Image::default, |frame| frame.image.clone())
                };
                Some(TabItem {
                    title: group.effective_title(&state.sessions).into(),
                    id: group.row_id,
                    status: view.status.clone().into(),
                    image,
                    pane_count: group.panes.len() as i32,
                    is_home: false,
                    can_duplicate: can_duplicate_view(ui, &state, view),
                    move_targets: Default::default(),
                    color_label: session_color_label(&state, view),
                })
            })
            .collect::<Vec<_>>()
    };
    ui.set_tabs(ModelRc::from(Rc::new(VecModel::from(rows))));
    refresh_browser_pane_move_targets(ui, shared);
}

#[derive(Clone, Copy, Debug)]
struct BrowserPaneMoveSpec {
    src_tab: usize,
    src_pane: usize,
    dst_tab: usize,
    dst_pane: usize,
    layout: PaneLayout,
    side: Side,
}

fn move_browser_pane_to_tab(
    ui: &AppWindow,
    shared: &SharedUiState,
    spec: BrowserPaneMoveSpec,
) -> bool {
    let BrowserPaneMoveSpec {
        src_tab,
        src_pane,
        dst_tab,
        dst_pane,
        layout,
        side,
    } = spec;
    enum MoveCheck {
        Ready {
            src_group_id: TabGroupId,
            dst_group_id: TabGroupId,
            src_key: SessionKey,
            old_current: Option<(SessionKey, ConnectionKind)>,
        },
        AtLimit,
        TooSmall,
        Invalid,
    }

    let limits_template = pane_extent_limits(ui, 0.0, 0.0);
    let check = {
        let state = shared.borrow();
        let limits = PaneExtentLimits {
            area_width: state.sessions.session_area_w,
            area_height: state.sessions.session_area_h,
            ..limits_template
        };
        if src_tab == dst_tab {
            MoveCheck::Invalid
        } else if let (Some(&src_group_id), Some(&dst_group_id)) = (
            state.sessions.tab_order.get(src_tab),
            state.sessions.tab_order.get(dst_tab),
        ) && let (Some(src_group), Some(dst_group)) = (
            state.sessions.pane_groups.get(&src_group_id),
            state.sessions.pane_groups.get(&dst_group_id),
        ) && let Some(&src_key) = src_group.panes.get(src_pane)
            && dst_pane < dst_group.panes.len()
        {
            if dst_group.panes.len() >= MAX_PANES {
                MoveCheck::AtLimit
            } else if matches!(
                dst_group
                    .pane_group
                    .check_split_at(dst_pane, layout, side, limits),
                SplitCheck::TooSmall
            ) {
                MoveCheck::TooSmall
            } else if state.sessions.pending.values().any(
                |action| matches!(action, SessionAction::Close(pending) if *pending == src_key),
            ) || is_reconnect_replace_pending_for(&state.sessions, src_key)
            {
                MoveCheck::Invalid
            } else {
                let old_current = state
                    .sessions
                    .current
                    .as_ref()
                    .map(|view| (view.key, view.kind));
                MoveCheck::Ready {
                    src_group_id,
                    dst_group_id,
                    src_key,
                    old_current,
                }
            }
        } else {
            MoveCheck::Invalid
        }
    };

    let (src_group_id, dst_group_id, src_key, old_current) = match check {
        MoveCheck::Ready {
            src_group_id,
            dst_group_id,
            src_key,
            old_current,
        } => (src_group_id, dst_group_id, src_key, old_current),
        MoveCheck::AtLimit => {
            super::push_toast(
                ui,
                shared,
                &format!("This tab already has the maximum of {MAX_PANES} panes."),
            );
            return false;
        }
        MoveCheck::TooSmall => {
            super::push_warning_toast(ui, shared, crate::pane_split::PANE_TOO_SMALL_TOAST);
            return false;
        }
        MoveCheck::Invalid => return false,
    };

    if let Some((old_key, old_kind)) = old_current
        && old_key != src_key
    {
        if old_kind == ConnectionKind::Rdp {
            if !release_session_inputs(ui, shared, old_key) {
                super::push_toast(
                    ui,
                    shared,
                    "Release held remote input before switching sessions.",
                );
                return false;
            }
            let _ = flush_rdp_input_batch(ui, shared, old_key);
        }
        cancel_terminal_pointer_capture(ui, shared, old_key);
    }

    if shared
        .borrow()
        .sessions
        .terminal_search
        .target
        .is_some_and(|target| target.key != src_key)
    {
        close_terminal_search(ui, shared);
    }
    invalidate_rdp_geometry(shared);

    let outcome = {
        let mut state = shared.borrow_mut();
        let src_single = state
            .sessions
            .pane_groups
            .get(&src_group_id)
            .is_some_and(|group| group.panes.len() <= 1);
        let removed_key = if src_single {
            state.sessions.pane_groups.remove(&src_group_id);
            state.sessions.tab_order.retain(|id| *id != src_group_id);
            Some(src_key)
        } else if let Some(src_group) = state.sessions.pane_groups.get_mut(&src_group_id) {
            src_group.zoomed_pane = None;
            src_group.remove_pane(src_pane)
        } else {
            None
        };
        if removed_key != Some(src_key) {
            return false;
        }
        let Some(dst_group) = state.sessions.pane_groups.get_mut(&dst_group_id) else {
            return false;
        };
        let prev_dst_focused = dst_group.focused_key();
        dst_group.zoomed_pane = None;
        let Some(new_pane_id) = dst_group.split_at(dst_pane, layout, side, src_key) else {
            return false;
        };
        dst_group.set_focused(new_pane_id);
        sync_terminal_search_target_location(&mut state.sessions);
        let final_dst_tab = state
            .sessions
            .tab_order
            .iter()
            .position(|id| *id == dst_group_id)
            .unwrap_or(0);
        if state
            .sessions
            .current
            .as_ref()
            .is_none_or(|view| view.key != src_key)
            && let Some(next_view) = state.sessions.background.remove(&src_key)
            && let Some(prev_view) = state.sessions.current.replace(next_view)
        {
            state.sessions.background.insert(prev_view.key, prev_view);
        }
        (final_dst_tab, new_pane_id, !src_single, prev_dst_focused)
    };

    let (final_dst_tab, new_pane_id, src_survived, prev_dst_focused) = outcome;
    if src_survived {
        catch_up_zoom_deferred_panes(ui, shared, src_group_id);
    }
    catch_up_zoom_deferred_panes(ui, shared, dst_group_id);
    clear_browser_drop_overlay(ui, shared);
    ui.set_active_tab(final_dst_tab as i32);
    ui.set_active_pane(new_pane_id as i32);
    ui.set_launchpad_open(false);
    {
        let state = shared.borrow();
        if let Some(view) = state.sessions.current.as_ref() {
            ui.set_session_identity(view.title.clone().into());
            ui.set_session_status(view.status.clone().into());
            ui.set_overlay_connecting(view.status == "connecting");
            ui.set_overlay_error(view.status == "error");
            set_rdp_surface_key(ui, view.key);
        }
    }
    if let Some((old_key, _)) = old_current
        && old_key != src_key
    {
        super::browser_clipboard::retire(
            ui,
            shared,
            super::BrowserClipboardSessionKey {
                session_id: old_key.id,
                generation: old_key.generation,
            },
        );
        repaint_terminal_frame(ui, shared, old_key);
    }
    if let Some(prev_dst) = prev_dst_focused
        && prev_dst != src_key
        && Some(prev_dst) != old_current.map(|(k, _)| k)
    {
        repaint_terminal_frame(ui, shared, prev_dst);
    }
    repaint_terminal_frame(ui, shared, src_key);
    rebuild_browser_tab_rows(ui, shared);
    rebuild_browser_pane_cells(ui, shared);
    super::browser_clipboard::refresh(ui, shared);
    activate_pending_challenge(ui, shared, src_key);
    refresh_session_actions(ui, shared);
    defer_focus_active_session(ui);
    true
}

fn move_browser_pane_to_new_tab(
    ui: &AppWindow,
    shared: &SharedUiState,
    src_tab: usize,
    src_pane: usize,
) -> bool {
    enum SeparateCheck {
        Ready {
            src_group_id: TabGroupId,
            src_key: SessionKey,
            old_current: Option<(SessionKey, ConnectionKind)>,
        },
        SinglePane,
        Invalid,
    }

    let check = {
        let state = shared.borrow();
        if let Some(&src_group_id) = state.sessions.tab_order.get(src_tab)
            && let Some(src_group) = state.sessions.pane_groups.get(&src_group_id)
        {
            if src_group.panes.len() <= 1 {
                SeparateCheck::SinglePane
            } else if let Some(&src_key) = src_group.panes.get(src_pane) {
                if state.sessions.pending.values().any(
                    |action| matches!(action, SessionAction::Close(pending) if *pending == src_key),
                ) || is_reconnect_replace_pending_for(&state.sessions, src_key)
                {
                    SeparateCheck::Invalid
                } else {
                    let old_current = state
                        .sessions
                        .current
                        .as_ref()
                        .map(|view| (view.key, view.kind));
                    SeparateCheck::Ready {
                        src_group_id,
                        src_key,
                        old_current,
                    }
                }
            } else {
                SeparateCheck::Invalid
            }
        } else {
            SeparateCheck::Invalid
        }
    };

    let (src_group_id, src_key, old_current) = match check {
        SeparateCheck::Ready {
            src_group_id,
            src_key,
            old_current,
        } => (src_group_id, src_key, old_current),
        SeparateCheck::SinglePane => {
            super::push_toast(ui, shared, "This tab only has one pane.");
            return false;
        }
        SeparateCheck::Invalid => return false,
    };

    if let Some((old_key, old_kind)) = old_current
        && old_key != src_key
    {
        if old_kind == ConnectionKind::Rdp {
            if !release_session_inputs(ui, shared, old_key) {
                super::push_toast(
                    ui,
                    shared,
                    "Release held remote input before switching sessions.",
                );
                return false;
            }
            let _ = flush_rdp_input_batch(ui, shared, old_key);
        }
        cancel_terminal_pointer_capture(ui, shared, old_key);
    }

    if shared
        .borrow()
        .sessions
        .terminal_search
        .target
        .is_some_and(|target| target.key != src_key)
    {
        close_terminal_search(ui, shared);
    }
    invalidate_rdp_geometry(shared);

    let used_ids: HashSet<i32> = ui.get_tabs().iter().map(|row| row.id).collect();
    let (insert_idx, next_src_focused) = {
        let mut state = shared.borrow_mut();
        let Some(src_group) = state.sessions.pane_groups.get_mut(&src_group_id) else {
            return false;
        };
        src_group.zoomed_pane = None;
        if src_group.remove_pane(src_pane) != Some(src_key) {
            return false;
        }
        let next_src_focused = src_group.focused_key();
        let row_id = state.sessions.allocate_tab_row_id(&used_ids);
        state.sessions.next_group_id = state.sessions.next_group_id.wrapping_add(1).max(1);
        let new_group_id = TabGroupId(state.sessions.next_group_id);
        state
            .sessions
            .pane_groups
            .insert(new_group_id, SessionPaneGroup::single(row_id, src_key));
        let insert_idx = (src_tab + 1).min(state.sessions.tab_order.len());
        state.sessions.tab_order.insert(insert_idx, new_group_id);
        sync_terminal_search_target_location(&mut state.sessions);
        if state
            .sessions
            .current
            .as_ref()
            .is_none_or(|view| view.key != src_key)
            && let Some(next_view) = state.sessions.background.remove(&src_key)
            && let Some(prev_view) = state.sessions.current.replace(next_view)
        {
            state.sessions.background.insert(prev_view.key, prev_view);
        }
        (insert_idx, next_src_focused)
    };

    catch_up_zoom_deferred_panes(ui, shared, src_group_id);
    clear_browser_drop_overlay(ui, shared);
    ui.set_active_tab(insert_idx as i32);
    ui.set_active_pane(0);
    ui.set_launchpad_open(false);
    {
        let state = shared.borrow();
        if let Some(view) = state.sessions.current.as_ref() {
            ui.set_frame(
                view.frame
                    .as_ref()
                    .map_or_else(Image::default, |frame| frame.image.clone()),
            );
            ui.set_rdp_frame(
                view.rdp_frame
                    .as_ref()
                    .map_or_else(Image::default, |frame| frame.rendered.image.clone()),
            );
            ui.set_rdp_active(view.kind == ConnectionKind::Rdp);
            ui.set_session_identity(view.title.clone().into());
            ui.set_session_status(view.status.clone().into());
            ui.set_overlay_connecting(view.status == "connecting");
            ui.set_overlay_error(view.status == "error");
            set_rdp_surface_key(ui, view.key);
        }
    }
    if let Some((old_key, _)) = old_current
        && old_key != src_key
    {
        super::browser_clipboard::retire(
            ui,
            shared,
            super::BrowserClipboardSessionKey {
                session_id: old_key.id,
                generation: old_key.generation,
            },
        );
        repaint_terminal_frame(ui, shared, old_key);
    }
    if let Some(next_src) = next_src_focused
        && next_src != src_key
        && Some(next_src) != old_current.map(|(k, _)| k)
    {
        repaint_terminal_frame(ui, shared, next_src);
    }
    repaint_terminal_frame(ui, shared, src_key);
    rebuild_browser_tab_rows(ui, shared);
    rebuild_browser_pane_cells(ui, shared);
    super::browser_clipboard::refresh(ui, shared);
    activate_pending_challenge(ui, shared, src_key);
    refresh_session_actions(ui, shared);
    defer_focus_active_session(ui);
    true
}

pub(super) fn move_focused_browser_pane_to_new_tab(ui: &AppWindow, shared: &SharedUiState) {
    let target = {
        let state = shared.borrow();
        let Some(group_id) = active_session_group_id(ui, &state) else {
            return;
        };
        let Some(src_tab) = state
            .sessions
            .tab_order
            .iter()
            .position(|gid| *gid == group_id)
        else {
            return;
        };
        let Some(group) = state.sessions.pane_groups.get(&group_id) else {
            return;
        };
        (src_tab, group.focused())
    };
    let _ = move_browser_pane_to_new_tab(ui, shared, target.0, target.1);
}

pub(super) fn join_active_browser_tab_into_tab_id(
    ui: &AppWindow,
    shared: &SharedUiState,
    dst_tab_id: u32,
    layout: PaneLayout,
    side: Side,
) {
    let resolved = {
        let state = shared.borrow();
        let Some(src_gid) = active_session_group_id(ui, &state) else {
            return;
        };
        let Some(src_tab) = state
            .sessions
            .tab_order
            .iter()
            .position(|gid| *gid == src_gid)
        else {
            return;
        };
        let Some((dst_tab, dst_pane)) =
            state
                .sessions
                .tab_order
                .iter()
                .enumerate()
                .find_map(|(idx, gid)| {
                    let group = state.sessions.pane_groups.get(gid)?;
                    (u32::try_from(group.row_id).ok() == Some(dst_tab_id))
                        .then_some((idx, group.focused()))
                })
        else {
            return;
        };
        (src_tab, dst_tab, dst_pane)
    };
    let _ = move_browser_pane_to_tab(
        ui,
        shared,
        BrowserPaneMoveSpec {
            src_tab: resolved.0,
            src_pane: 0,
            dst_tab: resolved.1,
            dst_pane: resolved.2,
            layout,
            side,
        },
    );
}

pub(super) fn move_browser_pane_by_tab_id(
    ui: &AppWindow,
    shared: &SharedUiState,
    src_tab_id: u32,
    src_pane: usize,
    dst_tab_id: u32,
    layout: PaneLayout,
    side: Side,
) {
    let resolved = {
        let state = shared.borrow();
        let src_tab = state.sessions.tab_order.iter().position(|gid| {
            state
                .sessions
                .pane_groups
                .get(gid)
                .is_some_and(|g| u32::try_from(g.row_id).ok() == Some(src_tab_id))
        });
        let dst = state
            .sessions
            .tab_order
            .iter()
            .enumerate()
            .find_map(|(idx, gid)| {
                let group = state.sessions.pane_groups.get(gid)?;
                (u32::try_from(group.row_id).ok() == Some(dst_tab_id))
                    .then_some((idx, group.focused()))
            });
        match (src_tab, dst) {
            (Some(s), Some((d, dst_pane))) => Some((s, d, dst_pane)),
            _ => None,
        }
    };
    if let Some((src_tab, dst_tab, dst_pane)) = resolved {
        let _ = move_browser_pane_to_tab(
            ui,
            shared,
            BrowserPaneMoveSpec {
                src_tab,
                src_pane,
                dst_tab,
                dst_pane,
                layout,
                side,
            },
        );
    }
}

fn apply_browser_drop_overlay_ui(ui: &AppWindow, overlay: &BrowserDropOverlayCache) {
    ui.set_drop_drag_active(overlay.active);
    ui.set_drop_zone_visible(overlay.visible);
    ui.set_drop_zone_x(overlay.x);
    ui.set_drop_zone_y(overlay.y);
    ui.set_drop_zone_w(overlay.w);
    ui.set_drop_zone_h(overlay.h);
    ui.set_drag_status_hint(SharedString::from(overlay.hint.as_str()));
}

fn browser_drop_overlay_ui_matches(ui: &AppWindow, overlay: &BrowserDropOverlayCache) -> bool {
    ui.get_drop_drag_active() == overlay.active
        && ui.get_drop_zone_visible() == overlay.visible
        && (ui.get_drop_zone_x() - overlay.x).abs() <= f32::EPSILON
        && (ui.get_drop_zone_y() - overlay.y).abs() <= f32::EPSILON
        && (ui.get_drop_zone_w() - overlay.w).abs() <= f32::EPSILON
        && (ui.get_drop_zone_h() - overlay.h).abs() <= f32::EPSILON
        && ui.get_drag_status_hint().as_str() == overlay.hint
}

pub(super) fn clear_browser_drop_overlay(ui: &AppWindow, shared: &SharedUiState) {
    let cleared = BrowserDropOverlayCache::default();
    let needs_ui = {
        let mut state = shared.borrow_mut();
        let changed = state.sessions.drop_overlay != cleared;
        state.sessions.drop_overlay = cleared.clone();
        changed || !browser_drop_overlay_ui_matches(ui, &cleared)
    };
    if needs_ui {
        apply_browser_drop_overlay_ui(ui, &cleared);
    }
}

fn effective_browser_pane_rects(group: &SessionPaneGroup) -> Vec<cm_core::pane::PaneRect> {
    if let Some(zoomed) = group.zoomed_pane.filter(|&pane| pane < group.panes.len()) {
        vec![cm_core::pane::PaneRect {
            pane: zoomed,
            x: 0.0,
            y: 0.0,
            w: 1.0,
            h: 1.0,
        }]
    } else {
        group.pane_group.rects()
    }
}

fn evaluate_browser_tab_dock_hit(
    ui: &AppWindow,
    state: &super::state::UiState,
    src_tab: usize,
    geom: DropPointerGeometry,
) -> (
    BrowserDropOverlayCache,
    Option<(usize, usize, crate::pane_drag::DropZone)>,
) {
    let Some(src_gid) = state.sessions.tab_order.get(src_tab).copied() else {
        return (BrowserDropOverlayCache::default(), None);
    };
    let Some(src_group) = state.sessions.pane_groups.get(&src_gid) else {
        return (BrowserDropOverlayCache::default(), None);
    };
    let (active_tab, dst_is_empty, dst_pane_count, dst_group) = if let Some(gid) =
        active_session_group_id(ui, state)
        && let Some(idx) = state
            .sessions
            .tab_order
            .iter()
            .position(|candidate| *candidate == gid)
        && let Some(group) = state.sessions.pane_groups.get(&gid)
    {
        (idx, false, group.panes.len(), Some(group))
    } else {
        (usize::MAX, true, 0, None)
    };
    match crate::pane_drag::check_tab_dock_eligibility(
        src_tab,
        false,
        src_group.panes.len(),
        active_tab,
        dst_is_empty,
        dst_pane_count,
    ) {
        crate::pane_drag::TabDockEligibility::Ineligible(hint) => (
            BrowserDropOverlayCache {
                active: true,
                visible: false,
                x: 0.0,
                y: 0.0,
                w: 0.0,
                h: 0.0,
                hint: hint.into_owned(),
            },
            None,
        ),
        crate::pane_drag::TabDockEligibility::Eligible => {
            if src_group
                .panes
                .first()
                .is_some_and(|&key| is_reconnect_replace_pending_for(&state.sessions, key))
            {
                return (BrowserDropOverlayCache::default(), None);
            }
            let Some(dst) = dst_group else {
                return (BrowserDropOverlayCache::default(), None);
            };
            let gutter = if dst.panes.len() > 1 {
                geom.split_gutter
            } else {
                0.0
            };
            let rects = crate::pane_drag::scaled_pane_rects(
                &effective_browser_pane_rects(dst),
                geom.area_w,
                geom.area_h,
                gutter,
            );
            let hit = crate::pane_drag::hit_test_drop_zone(
                crate::pane_drag::HitMode::EdgeOnly,
                geom.pointer_x,
                geom.pointer_y,
                &rects,
                None,
            );
            if let Some((target_pane, zone)) = hit
                && let Some(pane_rect) = rects.iter().find(|r| r.id == target_pane)
            {
                if let Some((layout, side)) = zone.to_split() {
                    let (area_w, area_h) = if geom.area_w > 0.0 && geom.area_h > 0.0 {
                        (geom.area_w, geom.area_h)
                    } else {
                        (state.sessions.session_area_w, state.sessions.session_area_h)
                    };
                    let limits = pane_extent_limits(ui, area_w, area_h);
                    if !dst
                        .pane_group
                        .can_split_at_within(target_pane, layout, side, limits)
                    {
                        return (
                            BrowserDropOverlayCache {
                                active: true,
                                visible: false,
                                x: 0.0,
                                y: 0.0,
                                w: 0.0,
                                h: 0.0,
                                hint: crate::pane_split::PANE_TOO_SMALL_TOAST.to_owned(),
                            },
                            None,
                        );
                    }
                }
                let (rx, ry, rw, rh) = crate::pane_drag::drop_zone_preview_rect(pane_rect, zone);
                (
                    BrowserDropOverlayCache {
                        active: true,
                        visible: true,
                        x: rx,
                        y: ry,
                        w: rw,
                        h: rh,
                        hint: String::new(),
                    },
                    Some((active_tab, target_pane, zone)),
                )
            } else {
                (
                    BrowserDropOverlayCache {
                        active: true,
                        visible: false,
                        x: 0.0,
                        y: 0.0,
                        w: 0.0,
                        h: 0.0,
                        hint: String::new(),
                    },
                    None,
                )
            }
        }
    }
}

fn evaluate_browser_pane_drag_hit(
    ui: &AppWindow,
    state: &super::state::UiState,
    source_pane: usize,
    geom: DropPointerGeometry,
) -> (
    BrowserDropOverlayCache,
    Option<(usize, crate::pane_drag::DropZone)>,
) {
    let Some(gid) = active_session_group_id(ui, state) else {
        return (BrowserDropOverlayCache::default(), None);
    };
    let Some(group) = state.sessions.pane_groups.get(&gid) else {
        return (BrowserDropOverlayCache::default(), None);
    };
    if group.panes.len() <= 1
        || group.zoomed_pane.is_some()
        || source_pane >= group.panes.len()
        || group
            .panes
            .get(source_pane)
            .is_some_and(|&key| is_reconnect_replace_pending_for(&state.sessions, key))
    {
        return (BrowserDropOverlayCache::default(), None);
    }
    let rects = crate::pane_drag::scaled_pane_rects(
        &effective_browser_pane_rects(group),
        geom.area_w,
        geom.area_h,
        geom.split_gutter,
    );
    let hit = crate::pane_drag::hit_test_drop_zone(
        crate::pane_drag::HitMode::CenterAndEdges,
        geom.pointer_x,
        geom.pointer_y,
        &rects,
        Some(source_pane),
    );
    if let Some((target_pane, zone)) = hit
        && let Some(pane_rect) = rects.iter().find(|r| r.id == target_pane)
    {
        if let Some((layout, side)) = zone.to_split() {
            let (area_w, area_h) = if geom.area_w > 0.0 && geom.area_h > 0.0 {
                (geom.area_w, geom.area_h)
            } else {
                (state.sessions.session_area_w, state.sessions.session_area_h)
            };
            let limits = pane_extent_limits(ui, area_w, area_h);
            if !matches!(
                crate::pane_split::check_intra_tab_resplit(
                    &group.pane_group,
                    source_pane,
                    target_pane,
                    layout,
                    side,
                    limits,
                ),
                SplitCheck::Allowed
            ) {
                return (
                    BrowserDropOverlayCache {
                        active: true,
                        visible: false,
                        x: 0.0,
                        y: 0.0,
                        w: 0.0,
                        h: 0.0,
                        hint: crate::pane_split::PANE_TOO_SMALL_TOAST.to_owned(),
                    },
                    None,
                );
            }
        }
        let (rx, ry, rw, rh) = crate::pane_drag::drop_zone_preview_rect(pane_rect, zone);
        (
            BrowserDropOverlayCache {
                active: true,
                visible: true,
                x: rx,
                y: ry,
                w: rw,
                h: rh,
                hint: String::new(),
            },
            Some((target_pane, zone)),
        )
    } else {
        (
            BrowserDropOverlayCache {
                active: true,
                visible: false,
                x: 0.0,
                y: 0.0,
                w: 0.0,
                h: 0.0,
                hint: String::new(),
            },
            None,
        )
    }
}

fn evaluate_browser_tree_session_hit(
    ui: &AppWindow,
    state: &super::state::UiState,
    geom: DropPointerGeometry,
) -> (
    BrowserDropOverlayCache,
    Option<(usize, crate::pane_drag::DropZone)>,
) {
    if is_browser_session_launch_blocked(state) {
        return (
            BrowserDropOverlayCache {
                active: true,
                visible: false,
                x: 0.0,
                y: 0.0,
                w: 0.0,
                h: 0.0,
                hint: "This workspace is read-only in the current browser.".into(),
            },
            None,
        );
    }
    let dst_group =
        active_session_group_id(ui, state).and_then(|gid| state.sessions.pane_groups.get(&gid));
    let (dst_is_empty, dst_pane_count) = match dst_group {
        Some(group) => (false, group.panes.len()),
        None => (true, 0),
    };
    match crate::pane_drag::check_tree_session_drop_eligibility(dst_is_empty, dst_pane_count, false)
    {
        crate::pane_drag::TabDockEligibility::Ineligible(hint) => (
            BrowserDropOverlayCache {
                active: true,
                visible: false,
                x: 0.0,
                y: 0.0,
                w: 0.0,
                h: 0.0,
                hint: hint.into_owned(),
            },
            None,
        ),
        crate::pane_drag::TabDockEligibility::Eligible => {
            let Some(dst) = dst_group else {
                return (BrowserDropOverlayCache::default(), None);
            };
            let gutter = if dst.panes.len() > 1 {
                geom.split_gutter
            } else {
                0.0
            };
            let rects = crate::pane_drag::scaled_pane_rects(
                &effective_browser_pane_rects(dst),
                geom.area_w,
                geom.area_h,
                gutter,
            );
            let hit = crate::pane_drag::hit_test_drop_zone(
                crate::pane_drag::HitMode::EdgeOnly,
                geom.pointer_x,
                geom.pointer_y,
                &rects,
                None,
            );
            if let Some((target_pane, zone)) = hit
                && let Some(pane_rect) = rects.iter().find(|r| r.id == target_pane)
            {
                if let Some((layout, side)) = zone.to_split() {
                    let (area_w, area_h) = if geom.area_w > 0.0 && geom.area_h > 0.0 {
                        (geom.area_w, geom.area_h)
                    } else {
                        (state.sessions.session_area_w, state.sessions.session_area_h)
                    };
                    let limits = pane_extent_limits(ui, area_w, area_h);
                    if !dst
                        .pane_group
                        .can_split_at_within(target_pane, layout, side, limits)
                    {
                        return (
                            BrowserDropOverlayCache {
                                active: true,
                                visible: false,
                                x: 0.0,
                                y: 0.0,
                                w: 0.0,
                                h: 0.0,
                                hint: crate::pane_split::PANE_TOO_SMALL_TOAST.to_owned(),
                            },
                            None,
                        );
                    }
                }
                let (rx, ry, rw, rh) = crate::pane_drag::drop_zone_preview_rect(pane_rect, zone);
                (
                    BrowserDropOverlayCache {
                        active: true,
                        visible: true,
                        x: rx,
                        y: ry,
                        w: rw,
                        h: rh,
                        hint: String::new(),
                    },
                    Some((target_pane, zone)),
                )
            } else {
                (
                    BrowserDropOverlayCache {
                        active: true,
                        visible: false,
                        x: 0.0,
                        y: 0.0,
                        w: 0.0,
                        h: 0.0,
                        hint: String::new(),
                    },
                    None,
                )
            }
        }
    }
}

fn swap_browser_panes_in_active_tab(
    ui: &AppWindow,
    shared: &SharedUiState,
    source_pane: usize,
    target_pane: usize,
) -> bool {
    let swapped = {
        let mut state = shared.borrow_mut();
        let Some(gid) = active_session_group_id(ui, &state) else {
            return false;
        };
        let source_reconnecting = state
            .sessions
            .pane_groups
            .get(&gid)
            .and_then(|group| group.panes.get(source_pane).copied())
            .is_some_and(|key| is_reconnect_replace_pending_for(&state.sessions, key));
        if source_reconnecting {
            return false;
        }
        let Some(group) = state.sessions.pane_groups.get_mut(&gid) else {
            return false;
        };
        if group.panes.len() <= 1
            || group.zoomed_pane.is_some()
            || source_pane == target_pane
            || source_pane >= group.panes.len()
            || target_pane >= group.panes.len()
        {
            return false;
        }
        group.pane_group.swap(source_pane, target_pane)
    };
    if swapped {
        let _ = focus_browser_pane(ui, shared, source_pane);
        rebuild_browser_pane_cells(ui, shared);
        defer_focus_active_session(ui);
    }
    swapped
}

fn resplit_browser_pane_within_active_tab(
    ui: &AppWindow,
    shared: &SharedUiState,
    source_pane: usize,
    target_pane: usize,
    layout: PaneLayout,
    side: Side,
) -> bool {
    let limits_template = pane_extent_limits(ui, 0.0, 0.0);
    enum ResplitResult {
        Moved(usize),
        TooSmall,
        Invalid,
    }
    let result = {
        let mut state = shared.borrow_mut();
        let limits = PaneExtentLimits {
            area_width: state.sessions.session_area_w,
            area_height: state.sessions.session_area_h,
            ..limits_template
        };
        let Some(gid) = active_session_group_id(ui, &state) else {
            return false;
        };
        let source_reconnecting = state
            .sessions
            .pane_groups
            .get(&gid)
            .and_then(|group| group.panes.get(source_pane).copied())
            .is_some_and(|key| is_reconnect_replace_pending_for(&state.sessions, key));
        if source_reconnecting {
            return false;
        }
        let Some(group) = state.sessions.pane_groups.get_mut(&gid) else {
            return false;
        };
        if group.panes.len() <= 1
            || group.zoomed_pane.is_some()
            || source_pane == target_pane
            || source_pane >= group.panes.len()
            || target_pane >= group.panes.len()
        {
            return false;
        }
        match crate::pane_split::check_intra_tab_resplit(
            &group.pane_group,
            source_pane,
            target_pane,
            layout,
            side,
            limits,
        ) {
            SplitCheck::TooSmall => ResplitResult::TooSmall,
            SplitCheck::AtLimit | SplitCheck::InvalidTarget => ResplitResult::Invalid,
            SplitCheck::Allowed => {
                let Some(key) = group.remove_pane(source_pane) else {
                    return false;
                };
                let adjusted_dst =
                    crate::pane_drag::adjust_target_after_source_removal(source_pane, target_pane);
                let Some(new_id) = group.split_at(adjusted_dst, layout, side, key) else {
                    return false;
                };
                sync_terminal_search_target_location(&mut state.sessions);
                ResplitResult::Moved(new_id)
            }
        }
    };
    match result {
        ResplitResult::Moved(new_pane) => {
            let _ = focus_browser_pane(ui, shared, new_pane);
            rebuild_browser_pane_cells(ui, shared);
            defer_focus_active_session(ui);
            true
        }
        ResplitResult::TooSmall => {
            super::push_warning_toast(ui, shared, crate::pane_split::PANE_TOO_SMALL_TOAST);
            false
        }
        ResplitResult::Invalid => false,
    }
}

fn wire_session_drag(ui: &AppWindow, shared: &SharedUiState) {
    ui.on_tab_dock_move({
        let weak = ui.as_weak();
        let shared = shared.clone();
        move |tab_idx, pointer_x, pointer_y, area_w, area_h| {
            let Some(ui) = weak.upgrade() else { return };
            if ui.get_settings_page_open() {
                clear_browser_drop_overlay(&ui, &shared);
                return;
            }
            let Ok(src_tab) = usize::try_from(tab_idx) else {
                clear_browser_drop_overlay(&ui, &shared);
                return;
            };
            let geom = DropPointerGeometry {
                pointer_x,
                pointer_y,
                area_w,
                area_h,
                split_gutter: ui.global::<crate::Theme>().get_pane_split_gutter(),
            };
            let next = {
                let mut state = shared.borrow_mut();
                let (next, _) = evaluate_browser_tab_dock_hit(&ui, &state, src_tab, geom);
                if state.sessions.drop_overlay == next
                    && browser_drop_overlay_ui_matches(&ui, &next)
                {
                    None
                } else {
                    state.sessions.drop_overlay = next.clone();
                    Some(next)
                }
            };
            if let Some(next) = next {
                apply_browser_drop_overlay_ui(&ui, &next);
            }
        }
    });

    ui.on_tab_dock_drop({
        let weak = ui.as_weak();
        let shared = shared.clone();
        move |tab_idx, pointer_x, pointer_y, area_w, area_h| {
            let Some(ui) = weak.upgrade() else { return };
            if ui.get_settings_page_open() {
                clear_browser_drop_overlay(&ui, &shared);
                return;
            }
            let geom = DropPointerGeometry {
                pointer_x,
                pointer_y,
                area_w,
                area_h,
                split_gutter: ui.global::<crate::Theme>().get_pane_split_gutter(),
            };
            let drop_plan = {
                let mut state = shared.borrow_mut();
                state.sessions.drop_overlay = BrowserDropOverlayCache::default();
                usize::try_from(tab_idx).ok().and_then(|src_tab| {
                    let (_, hit) = evaluate_browser_tab_dock_hit(&ui, &state, src_tab, geom);
                    hit.and_then(|(active_tab, target_pane, zone)| {
                        zone.to_split().map(|(layout, side)| BrowserPaneMoveSpec {
                            src_tab,
                            src_pane: 0,
                            dst_tab: active_tab,
                            dst_pane: target_pane,
                            layout,
                            side,
                        })
                    })
                })
            };
            apply_browser_drop_overlay_ui(&ui, &BrowserDropOverlayCache::default());
            if let Some(spec) = drop_plan {
                let _ = move_browser_pane_to_tab(&ui, &shared, spec);
            }
        }
    });

    ui.on_tab_dock_cancel({
        let weak = ui.as_weak();
        let shared = shared.clone();
        move || {
            if let Some(ui) = weak.upgrade() {
                clear_browser_drop_overlay(&ui, &shared);
            }
        }
    });

    ui.on_pane_drag_move({
        let weak = ui.as_weak();
        let shared = shared.clone();
        move |source_pane, pointer_x, pointer_y, area_w, area_h| {
            let Some(ui) = weak.upgrade() else { return };
            let Ok(source_pane) = usize::try_from(source_pane) else {
                clear_browser_drop_overlay(&ui, &shared);
                return;
            };
            let geom = DropPointerGeometry {
                pointer_x,
                pointer_y,
                area_w,
                area_h,
                split_gutter: ui.global::<crate::Theme>().get_pane_split_gutter(),
            };
            let next = {
                let mut state = shared.borrow_mut();
                let (next, _) = evaluate_browser_pane_drag_hit(&ui, &state, source_pane, geom);
                if state.sessions.drop_overlay == next
                    && browser_drop_overlay_ui_matches(&ui, &next)
                {
                    None
                } else {
                    state.sessions.drop_overlay = next.clone();
                    Some(next)
                }
            };
            if let Some(next) = next {
                apply_browser_drop_overlay_ui(&ui, &next);
            }
        }
    });

    ui.on_pane_drag_drop({
        let weak = ui.as_weak();
        let shared = shared.clone();
        move |source_pane, pointer_x, pointer_y, area_w, area_h| {
            let Some(ui) = weak.upgrade() else { return };
            let geom = DropPointerGeometry {
                pointer_x,
                pointer_y,
                area_w,
                area_h,
                split_gutter: ui.global::<crate::Theme>().get_pane_split_gutter(),
            };
            let drop_plan = {
                let mut state = shared.borrow_mut();
                state.sessions.drop_overlay = BrowserDropOverlayCache::default();
                usize::try_from(source_pane).ok().and_then(|source_pane| {
                    let (_, hit) = evaluate_browser_pane_drag_hit(&ui, &state, source_pane, geom);
                    hit.map(|(target_pane, zone)| (source_pane, target_pane, zone))
                })
            };
            apply_browser_drop_overlay_ui(&ui, &BrowserDropOverlayCache::default());
            if let Some((source_pane, target_pane, zone)) = drop_plan {
                match zone.to_split() {
                    None => {
                        let _ = swap_browser_panes_in_active_tab(
                            &ui,
                            &shared,
                            source_pane,
                            target_pane,
                        );
                    }
                    Some((layout, side)) => {
                        let _ = resplit_browser_pane_within_active_tab(
                            &ui,
                            &shared,
                            source_pane,
                            target_pane,
                            layout,
                            side,
                        );
                    }
                }
            }
        }
    });

    ui.on_pane_drag_cancel({
        let weak = ui.as_weak();
        let shared = shared.clone();
        move || {
            if let Some(ui) = weak.upgrade() {
                clear_browser_drop_overlay(&ui, &shared);
            }
        }
    });

    ui.on_tree_session_drag_move({
        let weak = ui.as_weak();
        let shared = shared.clone();
        move |conn_id_str, pointer_x, pointer_y, area_w, area_h| {
            let Some(ui) = weak.upgrade() else { return };
            if ui.get_settings_page_open() {
                clear_browser_drop_overlay(&ui, &shared);
                return;
            }
            let Ok(conn_id) = crate::domain_ui_id::parse_connection_id(conn_id_str.as_str()) else {
                clear_browser_drop_overlay(&ui, &shared);
                return;
            };
            let geom = DropPointerGeometry {
                pointer_x,
                pointer_y,
                area_w,
                area_h,
                split_gutter: ui.global::<crate::Theme>().get_pane_split_gutter(),
            };
            let next = {
                let mut state = shared.borrow_mut();
                let exists = state
                    .workspace
                    .as_ref()
                    .is_some_and(|ws| ws.connections.iter().any(|c| c.id == conn_id));
                if !exists {
                    let cleared = BrowserDropOverlayCache::default();
                    state.sessions.drop_overlay = cleared.clone();
                    Some(cleared)
                } else {
                    let (next, _) = evaluate_browser_tree_session_hit(&ui, &state, geom);
                    if state.sessions.drop_overlay == next
                        && browser_drop_overlay_ui_matches(&ui, &next)
                    {
                        None
                    } else {
                        state.sessions.drop_overlay = next.clone();
                        Some(next)
                    }
                }
            };
            if let Some(next) = next {
                apply_browser_drop_overlay_ui(&ui, &next);
            }
        }
    });

    ui.on_tree_session_drag_drop({
        let weak = ui.as_weak();
        let shared = shared.clone();
        move |conn_id_str, pointer_x, pointer_y, area_w, area_h| {
            let Some(ui) = weak.upgrade() else { return };
            if ui.get_settings_page_open() {
                clear_browser_drop_overlay(&ui, &shared);
                return;
            }
            let geom = DropPointerGeometry {
                pointer_x,
                pointer_y,
                area_w,
                area_h,
                split_gutter: ui.global::<crate::Theme>().get_pane_split_gutter(),
            };
            enum DropOutcome {
                None,
                ReadOnly,
                Split {
                    conn_id: ConnectionId,
                    target_pane: usize,
                    layout: PaneLayout,
                    side: Side,
                },
            }
            let outcome = {
                let mut state = shared.borrow_mut();
                state.sessions.drop_overlay = BrowserDropOverlayCache::default();
                if let Ok(conn_id) = crate::domain_ui_id::parse_connection_id(conn_id_str.as_str())
                    && state
                        .workspace
                        .as_ref()
                        .is_some_and(|ws| ws.connections.iter().any(|c| c.id == conn_id))
                {
                    if is_browser_session_launch_blocked(&state) {
                        DropOutcome::ReadOnly
                    } else {
                        let (_, hit) = evaluate_browser_tree_session_hit(&ui, &state, geom);
                        match hit.and_then(|(target_pane, zone)| {
                            zone.to_split().map(|(layout, side)| DropOutcome::Split {
                                conn_id,
                                target_pane,
                                layout,
                                side,
                            })
                        }) {
                            Some(split) => split,
                            None => DropOutcome::None,
                        }
                    }
                } else {
                    DropOutcome::None
                }
            };
            apply_browser_drop_overlay_ui(&ui, &BrowserDropOverlayCache::default());
            match outcome {
                DropOutcome::None => {}
                DropOutcome::ReadOnly => {
                    super::push_toast(
                        &ui,
                        &shared,
                        "This workspace is read-only in the current browser.",
                    );
                }
                DropOutcome::Split {
                    conn_id,
                    target_pane,
                    layout,
                    side,
                } => {
                    open_saved_connection_in_split_at(
                        &ui,
                        &shared,
                        conn_id,
                        Some(target_pane),
                        layout,
                        side,
                    );
                }
            }
        }
    });
}

fn wire_pane_move(ui: &AppWindow, shared: &SharedUiState) {
    ui.on_tab_move_into_split({
        let weak = ui.as_weak();
        let shared = shared.clone();
        move |src_tab_id, dst_tab_id, layout_int| {
            let Some(ui) = weak.upgrade() else { return };
            let layout = match layout_int {
                1 => PaneLayout::HSplit,
                2 => PaneLayout::VSplit,
                _ => return,
            };
            let (Ok(src_id), Ok(dst_id)) = (u32::try_from(src_tab_id), u32::try_from(dst_tab_id))
            else {
                return;
            };
            move_browser_pane_by_tab_id(&ui, &shared, src_id, 0, dst_id, layout, Side::After);
        }
    });

    ui.on_pane_move_to_new_tab({
        let weak = ui.as_weak();
        let shared = shared.clone();
        move |pane_id| {
            let Some(ui) = weak.upgrade() else { return };
            let Ok(pane_id) = usize::try_from(pane_id) else {
                return;
            };
            let active_tab = {
                let state = shared.borrow();
                active_session_group_id(&ui, &state).and_then(|gid| {
                    state
                        .sessions
                        .tab_order
                        .iter()
                        .position(|candidate| *candidate == gid)
                })
            };
            if let Some(src_tab) = active_tab {
                let _ = move_browser_pane_to_new_tab(&ui, &shared, src_tab, pane_id);
            }
        }
    });

    ui.on_open_move_pane_to_tab({
        let weak = ui.as_weak();
        let shared = shared.clone();
        move |pane_id| {
            let Some(ui) = weak.upgrade() else { return };
            let Ok(pane_id) = usize::try_from(pane_id) else {
                return;
            };
            let active_tab = {
                let state = shared.borrow();
                active_session_group_id(&ui, &state).and_then(|gid| {
                    state
                        .sessions
                        .tab_order
                        .iter()
                        .position(|candidate| *candidate == gid)
                })
            };
            if let Some(src_tab) = active_tab {
                super::palette::open_move_pane_picker(&ui, &shared, src_tab, pane_id);
            }
        }
    });
}

fn wire_pane_manipulation(ui: &AppWindow, shared: &SharedUiState) {
    ui.on_equalize_panes({
        let weak = ui.as_weak();
        let shared = shared.clone();
        move || {
            if let Some(ui) = weak.upgrade() {
                equalize_browser_panes(&ui, &shared);
            }
        }
    });
    ui.on_toggle_pane_zoom({
        let weak = ui.as_weak();
        let shared = shared.clone();
        move || {
            if let Some(ui) = weak.upgrade() {
                toggle_browser_pane_zoom(&ui, &shared);
            }
        }
    });
    ui.on_restore_pane_zoom({
        let weak = ui.as_weak();
        let shared = shared.clone();
        move || {
            if let Some(ui) = weak.upgrade() {
                let _ = restore_browser_pane_zoom(&ui, &shared);
            }
        }
    });
    ui.on_swap_with_next_pane({
        let weak = ui.as_weak();
        let shared = shared.clone();
        move || {
            if let Some(ui) = weak.upgrade() {
                let _ = swap_browser_pane_next(&ui, &shared);
            }
        }
    });
}

fn focus_browser_pane_dir(ui: &AppWindow, shared: &SharedUiState, dir: FocusDir) {
    let _ = restore_browser_pane_zoom(ui, shared);
    let target = {
        let mut state = shared.borrow_mut();
        let Some(group_id) = active_session_group_id(ui, &state) else {
            return;
        };
        let Some(group) = state.sessions.pane_groups.get_mut(&group_id) else {
            return;
        };
        if group.panes.len() <= 1 {
            return;
        }
        let old_focus = group.focused();
        let new_focus = group.pane_group.focus_dir(dir);
        if new_focus == old_focus {
            return;
        }
        // Restore old focus so `focus_browser_pane` sees the genuine transition
        // and can roll back cleanly if `select_session_tab` rejects the switch.
        group.set_focused(old_focus);
        Some(new_focus)
    };
    if let Some(new_focus) = target
        && focus_browser_pane(ui, shared, new_focus)
    {
        defer_focus_active_session(ui);
    }
}

fn wire_split_actions(ui: &AppWindow, shared: &SharedUiState) {
    ui.on_split_pane({
        let weak = ui.as_weak();
        let shared = shared.clone();
        move || {
            let Some(ui) = weak.upgrade() else { return };
            do_browser_split_auto(&ui, &shared);
        }
    });
    ui.on_split_pane_h({
        let weak = ui.as_weak();
        let shared = shared.clone();
        move || {
            let Some(ui) = weak.upgrade() else { return };
            do_browser_split(&ui, &shared, PaneLayout::HSplit);
        }
    });
    ui.on_split_pane_v({
        let weak = ui.as_weak();
        let shared = shared.clone();
        move || {
            let Some(ui) = weak.upgrade() else { return };
            do_browser_split(&ui, &shared, PaneLayout::VSplit);
        }
    });
    ui.on_split_pane_h_with({
        let weak = ui.as_weak();
        let shared = shared.clone();
        move || {
            let Some(ui) = weak.upgrade() else { return };
            super::palette::open_split_picker(
                &ui,
                &shared,
                PaneLayout::HSplit,
                crate::pane_split::SplitPickerReason::Explicit,
            );
        }
    });
    ui.on_split_pane_v_with({
        let weak = ui.as_weak();
        let shared = shared.clone();
        move || {
            let Some(ui) = weak.upgrade() else { return };
            super::palette::open_split_picker(
                &ui,
                &shared,
                PaneLayout::VSplit,
                crate::pane_split::SplitPickerReason::Explicit,
            );
        }
    });
}

fn is_browser_shortcut_enabled(ui: &AppWindow, id: crate::shortcuts::ShortcutId) -> bool {
    use crate::shortcuts::ShortcutId;
    match id {
        ShortcutId::SplitRight | ShortcutId::SplitDown => ui.get_pane_split_available(),
        ShortcutId::CommandPalette
        | ShortcutId::OpenSettings
        | ShortcutId::NextTab
        | ShortcutId::PrevTab
        | ShortcutId::JumpToHome
        | ShortcutId::ClosePane
        | ShortcutId::FocusPaneLeft
        | ShortcutId::FocusPaneRight
        | ShortcutId::FocusPaneUp
        | ShortcutId::FocusPaneDown
        | ShortcutId::NewTab
        | ShortcutId::ToggleSidePanel
        | ShortcutId::FindInTerminal => true,
        ShortcutId::ZoomPane
        | ShortcutId::ResizePaneLeft
        | ShortcutId::ResizePaneRight
        | ShortcutId::ResizePaneUp
        | ShortcutId::ResizePaneDown => ui.get_pane_manip_available(),
        ShortcutId::BroadcastInput => ui.get_pane_broadcast_available(),
        ShortcutId::DetachPane => ui.get_pane_detach_available(),
        ShortcutId::CopySelection | ShortcutId::Paste => false,
    }
}

fn dispatch_browser_tab_navigation_index(ui: &AppWindow, digit_offset: usize) {
    let tabs = ui.get_tabs();
    let count = tabs.row_count();
    if count == 0 {
        return;
    }
    let home_offset = usize::from(tabs.row_data(0).is_some_and(|t| t.is_home));
    ui.invoke_defer_tab_select((home_offset + digit_offset) as i32);
}

fn dispatch_browser_tab_navigation(ui: &AppWindow, id: crate::shortcuts::ShortcutId) -> bool {
    use crate::shortcuts::ShortcutId;
    let tabs = ui.get_tabs();
    let count = tabs.row_count();
    if count == 0 {
        return true;
    }
    let active = ui.get_active_tab().max(0) as usize;
    match id {
        ShortcutId::NextTab => {
            ui.invoke_defer_tab_select(((active + 1) % count) as i32);
            true
        }
        ShortcutId::PrevTab => {
            ui.invoke_defer_tab_select(((active + count - 1) % count) as i32);
            true
        }
        ShortcutId::JumpToHome => {
            if tabs.row_data(0).is_some_and(|t| t.is_home) {
                ui.invoke_defer_tab_select(0);
            }
            true
        }
        _ => false,
    }
}

fn dispatch_browser_shortcut(
    ui: &AppWindow,
    shared: &SharedUiState,
    id: crate::shortcuts::ShortcutId,
) -> bool {
    use crate::shortcuts::ShortcutId;
    if !is_browser_shortcut_enabled(ui, id) {
        return false;
    }
    match id {
        ShortcutId::CommandPalette => {
            ui.invoke_open_palette();
            true
        }
        ShortcutId::OpenSettings => {
            ui.invoke_toggle_settings_page();
            true
        }
        ShortcutId::NextTab | ShortcutId::PrevTab | ShortcutId::JumpToHome => {
            if ui.get_editable_focus_active() {
                return false;
            }
            dispatch_browser_tab_navigation(ui, id)
        }
        ShortcutId::SplitRight => {
            if active_session_group_id(ui, &shared.borrow()).is_some() {
                do_browser_split(ui, shared, PaneLayout::HSplit);
            }
            true
        }
        ShortcutId::SplitDown => {
            if active_session_group_id(ui, &shared.borrow()).is_some() {
                do_browser_split(ui, shared, PaneLayout::VSplit);
            }
            true
        }
        ShortcutId::ClosePane => {
            close_focused_browser_pane(ui, shared);
            true
        }
        ShortcutId::FocusPaneUp => {
            if ui.get_launchpad_open()
                || ui.get_settings_page_open()
                || ui.get_editable_focus_active()
            {
                return false;
            }
            focus_browser_pane_dir(ui, shared, FocusDir::Up);
            true
        }
        ShortcutId::FocusPaneDown => {
            if ui.get_launchpad_open()
                || ui.get_settings_page_open()
                || ui.get_editable_focus_active()
            {
                return false;
            }
            focus_browser_pane_dir(ui, shared, FocusDir::Down);
            true
        }
        ShortcutId::FocusPaneLeft => {
            if ui.get_launchpad_open()
                || ui.get_settings_page_open()
                || ui.get_editable_focus_active()
            {
                return false;
            }
            focus_browser_pane_dir(ui, shared, FocusDir::Left);
            true
        }
        ShortcutId::FocusPaneRight => {
            if ui.get_launchpad_open()
                || ui.get_settings_page_open()
                || ui.get_editable_focus_active()
            {
                return false;
            }
            focus_browser_pane_dir(ui, shared, FocusDir::Right);
            true
        }
        ShortcutId::NewTab => {
            ui.invoke_new_tab();
            true
        }
        ShortcutId::ToggleSidePanel => {
            ui.invoke_toggle_sidebar();
            true
        }
        ShortcutId::FindInTerminal => {
            if ui.get_terminal_search_open() {
                close_terminal_search(ui, shared);
            } else if active_session_group_id(ui, &shared.borrow()).is_some() {
                open_terminal_search(ui, shared);
            }
            true
        }
        ShortcutId::ResizePaneUp => {
            if ui.get_launchpad_open()
                || ui.get_settings_page_open()
                || ui.get_editable_focus_active()
            {
                return false;
            }
            let _ = keyboard_resize_browser_pane(ui, shared, FocusDir::Up);
            true
        }
        ShortcutId::ResizePaneDown => {
            if ui.get_launchpad_open()
                || ui.get_settings_page_open()
                || ui.get_editable_focus_active()
            {
                return false;
            }
            let _ = keyboard_resize_browser_pane(ui, shared, FocusDir::Down);
            true
        }
        ShortcutId::ResizePaneLeft => {
            if ui.get_launchpad_open()
                || ui.get_settings_page_open()
                || ui.get_editable_focus_active()
            {
                return false;
            }
            let _ = keyboard_resize_browser_pane(ui, shared, FocusDir::Left);
            true
        }
        ShortcutId::ResizePaneRight => {
            if ui.get_launchpad_open()
                || ui.get_settings_page_open()
                || ui.get_editable_focus_active()
            {
                return false;
            }
            let _ = keyboard_resize_browser_pane(ui, shared, FocusDir::Right);
            true
        }
        ShortcutId::ZoomPane => {
            if ui.get_launchpad_open()
                || ui.get_settings_page_open()
                || ui.get_editable_focus_active()
            {
                return false;
            }
            toggle_browser_pane_zoom(ui, shared);
            true
        }
        ShortcutId::BroadcastInput
        | ShortcutId::DetachPane
        | ShortcutId::CopySelection
        | ShortcutId::Paste => false,
    }
}

fn release_held_browser_rdp_keys_if_needed(ui: &AppWindow, shared: &SharedUiState) {
    if !shared.borrow().sessions.pressed_rdp_keys.is_empty() {
        ui.invoke_rdp_release_keys();
    }
}

fn wire_global_shortcuts(ui: &AppWindow, shared: &SharedUiState) {
    ui.on_global_shortcut_pressed({
        let weak = ui.as_weak();
        let shared = shared.clone();
        move |text, special, mods| {
            use crate::shortcuts::{ShortcutId, ShortcutScope, fixed_tab_index_digit};
            let Some(ui) = weak.upgrade() else {
                return false;
            };
            shared
                .borrow_mut()
                .sessions
                .global_shortcut_latch
                .on_fresh_key_pressed(text.as_str(), special, mods);

            let consumed = (|| -> bool {
                if ui.get_close_confirm_open()
                    || ui.get_tab_rename_open()
                    || ui.get_blocking_modal_open()
                {
                    return false;
                }
                let Some(chord) = crate::input::event_to_key_chord(text.as_str(), special, mods)
                else {
                    if shared
                        .borrow()
                        .sessions
                        .global_shortcut_latch
                        .is_tab_nav_latched()
                    {
                        release_held_browser_rdp_keys_if_needed(&ui, &shared);
                        return true;
                    }
                    return false;
                };

                if let Some(digit_offset) = fixed_tab_index_digit(chord)
                    && !ui.get_editable_focus_active()
                {
                    release_held_browser_rdp_keys_if_needed(&ui, &shared);
                    shared
                        .borrow_mut()
                        .sessions
                        .global_shortcut_latch
                        .arm_chord(text.as_str(), special, mods, true);
                    dispatch_browser_tab_navigation_index(&ui, digit_offset);
                    return true;
                }

                let matched = shared.borrow().sessions.keymap.lookup(chord);
                if let Some(id) = matched {
                    match id {
                        ShortcutId::CommandPalette => {
                            release_held_browser_rdp_keys_if_needed(&ui, &shared);
                            ui.invoke_dismiss_tab_list();
                            ui.invoke_dismiss_session_actions();
                            shared
                                .borrow_mut()
                                .sessions
                                .global_shortcut_latch
                                .arm_chord(text.as_str(), special, mods, false);
                            ui.invoke_open_palette();
                            return true;
                        }
                        ShortcutId::OpenSettings => {
                            release_held_browser_rdp_keys_if_needed(&ui, &shared);
                            ui.invoke_dismiss_tab_list();
                            ui.invoke_dismiss_session_actions();
                            shared
                                .borrow_mut()
                                .sessions
                                .global_shortcut_latch
                                .arm_chord(text.as_str(), special, mods, false);
                            ui.invoke_toggle_settings_page();
                            return true;
                        }
                        ShortcutId::NextTab | ShortcutId::PrevTab | ShortcutId::JumpToHome => {
                            if ui.get_editable_focus_active() {
                                return false;
                            }
                            release_held_browser_rdp_keys_if_needed(&ui, &shared);
                            shared
                                .borrow_mut()
                                .sessions
                                .global_shortcut_latch
                                .arm_chord(text.as_str(), special, mods, true);
                            return dispatch_browser_tab_navigation(&ui, id);
                        }
                        _ => {}
                    }
                }

                if shared
                    .borrow()
                    .sessions
                    .global_shortcut_latch
                    .is_tab_nav_latched()
                {
                    release_held_browser_rdp_keys_if_needed(&ui, &shared);
                    return true;
                }

                if (ui.get_launchpad_open() || ui.get_settings_page_open())
                    && !ui.get_session_actions_open()
                    && !ui.get_tab_list_open()
                    && let Some(id) = matched
                    && is_browser_shortcut_enabled(&ui, id)
                {
                    if ui.get_settings_page_open() {
                        return match id.scope() {
                            ShortcutScope::ShellAndSession => {
                                release_held_browser_rdp_keys_if_needed(&ui, &shared);
                                shared
                                    .borrow_mut()
                                    .sessions
                                    .global_shortcut_latch
                                    .arm_chord(text.as_str(), special, mods, false);
                                dispatch_browser_shortcut(&ui, &shared, id)
                            }
                            ShortcutScope::Session => {
                                release_held_browser_rdp_keys_if_needed(&ui, &shared);
                                shared
                                    .borrow_mut()
                                    .sessions
                                    .global_shortcut_latch
                                    .arm_chord(text.as_str(), special, mods, false);
                                true
                            }
                            _ => false,
                        };
                    }
                    return match id.scope() {
                        ShortcutScope::ShellAndSession | ShortcutScope::Session => {
                            release_held_browser_rdp_keys_if_needed(&ui, &shared);
                            shared
                                .borrow_mut()
                                .sessions
                                .global_shortcut_latch
                                .arm_chord(text.as_str(), special, mods, false);
                            dispatch_browser_shortcut(&ui, &shared, id)
                        }
                        _ => false,
                    };
                }

                false
            })();

            if !consumed {
                shared
                    .borrow_mut()
                    .sessions
                    .global_shortcut_latch
                    .disarm_unconsumed_press(text.as_str(), special, mods);
            }
            consumed
        }
    });

    ui.on_global_shortcut_released({
        let shared = shared.clone();
        move |text, special, mods| {
            shared
                .borrow_mut()
                .sessions
                .global_shortcut_latch
                .on_key_released(text.as_str(), special, mods)
        }
    });

    ui.on_global_overlay_shortcut_pressed({
        let weak = ui.as_weak();
        let shared = shared.clone();
        move |text, special, mods| {
            use crate::shortcuts::ShortcutId;
            let Some(ui) = weak.upgrade() else {
                return false;
            };
            if ui.get_blocking_modal_open() {
                return false;
            }
            let Some(chord) = crate::input::event_to_key_chord(text.as_str(), special, mods) else {
                return false;
            };
            match shared.borrow().sessions.keymap.lookup(chord) {
                Some(ShortcutId::CommandPalette) => {
                    release_held_browser_rdp_keys_if_needed(&ui, &shared);
                    ui.invoke_dismiss_tab_list();
                    ui.invoke_dismiss_session_actions();
                    shared
                        .borrow_mut()
                        .sessions
                        .global_shortcut_latch
                        .arm_chord(text.as_str(), special, mods, false);
                    ui.invoke_open_palette();
                    true
                }
                Some(ShortcutId::OpenSettings) => {
                    release_held_browser_rdp_keys_if_needed(&ui, &shared);
                    ui.invoke_dismiss_tab_list();
                    ui.invoke_dismiss_session_actions();
                    shared
                        .borrow_mut()
                        .sessions
                        .global_shortcut_latch
                        .arm_chord(text.as_str(), special, mods, false);
                    ui.invoke_toggle_settings_page();
                    true
                }
                _ => false,
            }
        }
    });

    ui.on_palette_shortcut_pressed({
        let weak = ui.as_weak();
        let shared = shared.clone();
        move |text, special, mods| {
            use crate::shortcuts::ShortcutId;
            let Some(ui) = weak.upgrade() else {
                return false;
            };
            if ui.get_blocking_modal_open() {
                return false;
            }
            let Some(chord) = crate::input::event_to_key_chord(text.as_str(), special, mods) else {
                return false;
            };
            if shared
                .borrow()
                .sessions
                .keymap
                .matches(ShortcutId::OpenSettings, chord)
            {
                shared
                    .borrow_mut()
                    .sessions
                    .global_shortcut_latch
                    .arm_chord(text.as_str(), special, mods, false);
                ui.invoke_close_palette();
                ui.invoke_open_settings_page();
                return true;
            }
            false
        }
    });
}

fn wire_new_tab_and_home(ui: &AppWindow, shared: &SharedUiState) {
    ui.set_new_tab_available(true);

    ui.on_new_tab({
        let weak = ui.as_weak();
        let shared = shared.clone();
        move || {
            let Some(ui) = weak.upgrade() else { return };
            if shared.borrow().sessions.quick_connect_pending.is_some() {
                return;
            }
            let local_available = ui.get_local_terminal_available();
            let (launch_blocked, gateway_terminal_available) = {
                let state = shared.borrow();
                (
                    is_browser_session_launch_blocked(&state),
                    state.bootstrap.as_ref().is_some_and(|bootstrap| {
                        bootstrap
                            .capabilities
                            .contains(&cm_core::application::Capability::GatewayTerminal)
                    }),
                )
            };
            if !launch_blocked && local_available && gateway_terminal_available {
                open_quick_connect_session(
                    &ui,
                    &shared,
                    cm_core::SessionTarget::GatewayTerminal,
                    "Local shell".into(),
                    ConnectionKind::LocalTerminal,
                );
            } else {
                open_home_view(&ui, &shared);
            }
        }
    });

    ui.on_open_home_tab({
        let weak = ui.as_weak();
        let shared = shared.clone();
        move || {
            let Some(ui) = weak.upgrade() else { return };
            open_home_view(&ui, &shared);
        }
    });

    ui.on_open_new_tab_recent({
        let weak = ui.as_weak();
        let shared = shared.clone();
        move |id_text| {
            let Some(ui) = weak.upgrade() else { return };
            let Ok(conn_id) = crate::domain_ui_id::parse_connection_id(id_text.as_str()) else {
                return;
            };
            open_saved_connection(&ui, &shared, conn_id, OpenPlacement::NewTab);
        }
    });
}

fn wire_session_actions(ui: &AppWindow, shared: &SharedUiState) {
    crate::overlay_search::wire_searchable_overlays(ui);
    ui.on_open_session_actions({
        let shared = shared.clone();
        let weak = ui.as_weak();
        move || {
            let Some(ui) = weak.upgrade() else { return };
            if ui.get_blocking_modal_open()
                || ui.get_settings_page_open()
                || ui.get_launchpad_open()
            {
                ui.invoke_dismiss_session_actions();
                return;
            }
            refresh_browser_pane_move_targets(&ui, &shared);
            refresh_session_actions(&ui, &shared);
            let (has_session_tab, has_multiple_panes, authority_ok) = {
                let state = shared.borrow();
                let group = active_session_group_id(&ui, &state)
                    .and_then(|gid| state.sessions.pane_groups.get(&gid));
                (
                    group.is_some(),
                    group.is_some_and(|g| g.panes.len() > 1),
                    !is_browser_session_launch_blocked(&state),
                )
            };
            if ui.get_session_actions_rdp()
                || ui.get_session_actions_terminal()
                || (authority_ok
                    && has_session_tab
                    && (ui.get_pane_split_available() || has_multiple_panes))
            {
                ui.set_session_actions_query(SharedString::default());
                ui.set_session_actions_selected(0);
                crate::overlay_search::refresh_session_actions(&ui);
                ui.set_session_actions_open(true);
            }
        }
    });

    ui.on_session_copy_selection({
        let shared = shared.clone();
        let weak = ui.as_weak();
        move || {
            if let Some(ui) = weak.upgrade() {
                copy_terminal_text(&ui, &shared, TerminalCopyKind::Selection);
            }
        }
    });
    ui.on_session_copy_visible({
        let shared = shared.clone();
        let weak = ui.as_weak();
        move || {
            if let Some(ui) = weak.upgrade() {
                copy_terminal_text(&ui, &shared, TerminalCopyKind::Visible);
            }
        }
    });
    ui.on_session_copy_all({
        let shared = shared.clone();
        let weak = ui.as_weak();
        move || {
            if let Some(ui) = weak.upgrade() {
                copy_terminal_text(&ui, &shared, TerminalCopyKind::AllScrollback);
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
    ui.on_session_find({
        let shared = shared.clone();
        let weak = ui.as_weak();
        move || {
            if let Some(ui) = weak.upgrade() {
                open_terminal_search(&ui, &shared);
            }
        }
    });

    #[cfg(target_arch = "wasm32")]
    ui.on_session_paste({
        let shared = shared.clone();
        let weak = ui.as_weak();
        move || {
            let Some(ui) = weak.upgrade() else { return };
            let Some(key) = terminal_actions_key(&shared) else {
                return;
            };
            super::browser_clipboard::paste_terminal_from_user_activation(
                &ui,
                &shared,
                super::BrowserClipboardSessionKey {
                    session_id: key.id,
                    generation: key.generation,
                },
            );
        }
    });

    refresh_session_actions(ui, shared);
}

fn is_terminal_paste_shortcut(text: &str, special: i32, mods: i32, plain: bool) -> bool {
    let ctrl_shift = mods & (crate::input::MOD_CTRL | crate::input::MOD_SHIFT)
        == (crate::input::MOD_CTRL | crate::input::MOD_SHIFT);
    (special == 0 && ctrl_shift && matches!(text, "v" | "V"))
        || (special == 0 && plain && mods == crate::input::MOD_CTRL && matches!(text, "v" | "V"))
        || (special == 13 && mods == crate::input::MOD_SHIFT)
}

#[derive(Clone, Copy)]
enum TerminalCopyKind {
    Selection,
    Visible,
    AllScrollback,
}

fn copy_terminal_text(ui: &AppWindow, shared: &SharedUiState, kind: TerminalCopyKind) {
    let Some(key) = terminal_actions_key(shared) else {
        return;
    };
    let (text, has_scrollback) = {
        let state = shared.borrow();
        let Some(view) = state.sessions.view(key) else {
            return;
        };
        let Some(snapshot) = view.latest.as_deref() else {
            return;
        };
        let text = match kind {
            TerminalCopyKind::Selection => view
                .selection
                .copy_text_bounded(snapshot, MAX_TERMINAL_COPY_BYTES),
            TerminalCopyKind::Visible => visible_terminal_text(snapshot),
            TerminalCopyKind::AllScrollback => None,
        };
        (text, snapshot.scrollback_len > 0)
    };
    let Some(text) = text else {
        let message = match kind {
            TerminalCopyKind::Selection => "Select terminal text before copying.",
            TerminalCopyKind::Visible => {
                "The visible terminal screen is empty or exceeds the 1 MiB copy limit."
            }
            TerminalCopyKind::AllScrollback if has_scrollback => {
                "Copying scrollback requires a bounded buffer export, which is unavailable."
            }
            TerminalCopyKind::AllScrollback => "The terminal has no retained scrollback.",
        };
        super::push_toast(ui, shared, message);
        return;
    };
    if text.is_empty() {
        super::push_toast(ui, shared, "There is no terminal text to copy.");
        return;
    }
    if text.len() > MAX_TERMINAL_COPY_BYTES {
        super::push_toast(ui, shared, "Terminal copy is limited to 1 MiB.");
        return;
    }
    write_terminal_clipboard_text(ui, shared, key, text);
}

fn write_terminal_clipboard_text(
    ui: &AppWindow,
    shared: &SharedUiState,
    key: SessionKey,
    text: String,
) {
    if terminal_actions_key(shared) != Some(key) {
        return;
    }
    if text.is_empty() || text.len() > MAX_TERMINAL_COPY_BYTES {
        super::push_toast(
            ui,
            shared,
            "Terminal copy is limited to non-empty text up to 1 MiB.",
        );
        return;
    }
    let key = super::BrowserClipboardSessionKey {
        session_id: key.id,
        generation: key.generation,
    };
    let port = shared.borrow().browser_clipboard.clone();
    let Some(port) = port else {
        super::push_toast(ui, shared, "Browser clipboard is unavailable.");
        return;
    };
    // This call remains inside the Slint action callback so navigator.clipboard
    // starts while the browser's explicit user activation is still live.
    port.copy_text_from_user_activation(key, Secret::from_string(text));
}

fn repaint_terminal_frame(ui: &AppWindow, shared: &SharedUiState, key: SessionKey) {
    let frame = {
        let mut state = shared.borrow_mut();
        if is_zoom_hidden_sibling(&state.sessions, key) {
            state.sessions.zoom_deferred_terminal.insert(key);
            return;
        }
        state.sessions.zoom_deferred_terminal.remove(&key);
        let budget = state.stream_staging_budget.clone();
        let search = state.sessions.terminal_search.clone();
        let focused = state.sessions.is_pane_focused(key);
        let Some(view) = state
            .sessions
            .view_mut(key)
            .filter(|view| view.kind != ConnectionKind::Rdp)
        else {
            return;
        };
        let Some(snapshot) = view.latest.clone().filter(|_| view.surface_valid) else {
            return;
        };
        let (matches, current) = search_render_data(&search, key, &snapshot);
        let rendered = match render_grid_frame(
            &mut view.renderer,
            &snapshot,
            (view.target_pixels.0 > 0 && view.target_pixels.1 > 0).then_some(view.target_pixels),
            &budget,
            &matches,
            current,
            view.selection.selection(),
            focused,
        ) {
            Ok(frame) => frame,
            Err(_) => return,
        };
        #[cfg(test)]
        {
            *state
                .sessions
                .terminal_raster_counts
                .entry(key)
                .or_insert(0) += 1;
        }
        rendered
    };
    publish_frame(ui, shared, key, frame);
}

fn visible_terminal_text(snapshot: &GridSnapshot) -> Option<String> {
    let cols = usize::from(snapshot.size.cols);
    let rows = usize::from(snapshot.size.rows);
    if cols == 0 || rows == 0 {
        return Some(String::new());
    }
    let mut output = String::new();
    for row in 0..rows {
        let start = row.saturating_mul(cols);
        let end = start.saturating_add(cols).min(snapshot.cells.len());
        let mut line = String::new();
        for cell in snapshot.cells.get(start..end).unwrap_or_default() {
            if line.len().checked_add(cell.grapheme.len())? > MAX_TERMINAL_COPY_BYTES {
                return None;
            }
            line.push_str(&cell.grapheme);
        }
        let line = line.trim_end().to_owned();
        let separator = usize::from(row != 0);
        if output
            .len()
            .checked_add(separator)?
            .checked_add(line.len())?
            > MAX_TERMINAL_COPY_BYTES
        {
            return None;
        }
        if separator != 0 {
            output.push('\n');
        }
        output.push_str(&line);
    }
    Some(output)
}

fn wire_terminal_search(ui: &AppWindow, shared: &SharedUiState) {
    ui.on_search_edited({
        let shared = shared.clone();
        let weak = ui.as_weak();
        move |query| {
            let Some(ui) = weak.upgrade() else { return };
            edit_terminal_search(&ui, &shared, query.as_str());
        }
    });
    ui.on_search_next({
        let shared = shared.clone();
        let weak = ui.as_weak();
        move || {
            if let Some(ui) = weak.upgrade() {
                navigate_terminal_search(&ui, &shared, true);
            }
        }
    });
    ui.on_search_prev({
        let shared = shared.clone();
        let weak = ui.as_weak();
        move || {
            if let Some(ui) = weak.upgrade() {
                navigate_terminal_search(&ui, &shared, false);
            }
        }
    });
    ui.on_search_close({
        let shared = shared.clone();
        let weak = ui.as_weak();
        move || {
            if let Some(ui) = weak.upgrade() {
                close_terminal_search(&ui, &shared);
            }
        }
    });
    ui.on_search_retry({
        let shared = shared.clone();
        let weak = ui.as_weak();
        move || {
            if let Some(ui) = weak.upgrade() {
                retry_terminal_search(&ui, &shared);
            }
        }
    });
}

fn fresh_terminal_search_id() -> TerminalSearchId {
    TerminalSearchId(*uuid::Uuid::new_v4().as_bytes())
}

fn terminal_search_available(shared: &SharedUiState) -> bool {
    shared.borrow().bootstrap.as_ref().is_some_and(|bootstrap| {
        bootstrap
            .capabilities
            .contains(&cm_core::application::Capability::Search)
    })
}

fn sync_terminal_search_target_location(sessions: &mut SessionUiState) {
    let Some(target) = sessions.terminal_search.target.as_mut() else {
        return;
    };
    let key = target.key;
    for group in sessions.pane_groups.values() {
        if let Some(pane) = group.panes.iter().position(|candidate| *candidate == key) {
            target.tab_id = group.row_id;
            target.pane = pane;
            return;
        }
    }
}

fn terminal_search_target_is_live(
    ui: &AppWindow,
    shared: &SharedUiState,
    target: TerminalSearchTarget,
) -> bool {
    let state = shared.borrow();
    let Some(group_id) = state.sessions.group_for_key(target.key) else {
        return false;
    };
    if !state
        .sessions
        .pane_groups
        .get(&group_id)
        .is_some_and(|group| group.panes.get(target.pane) == Some(&target.key))
    {
        return false;
    }
    let Some(index) = tab_index(shared, target.key) else {
        return false;
    };
    ui.get_tabs()
        .row_data(index)
        .is_some_and(|row| row.id == target.tab_id)
        && state
            .sessions
            .view(target.key)
            .is_some_and(|view| view.kind != ConnectionKind::Rdp)
}

fn refresh_terminal_search_ui(ui: &AppWindow, shared: &SharedUiState) {
    let state = shared.borrow();
    let search = &state.sessions.terminal_search;
    ui.set_terminal_search_match_count(search.matches.len().min(i32::MAX as usize) as i32);
    ui.set_terminal_search_current_index(
        search
            .current
            .and_then(|index| i32::try_from(index).ok())
            .unwrap_or(-1),
    );
    ui.set_terminal_search_status(search.status.clone().into());
    ui.set_terminal_search_retry_enabled(search.retry_enabled);
}

fn open_terminal_search(ui: &AppWindow, shared: &SharedUiState) {
    if !terminal_search_available(shared) {
        {
            let mut state = shared.borrow_mut();
            state.sessions.terminal_search.open = true;
            state.sessions.terminal_search.target = None;
            state.sessions.terminal_search.status = "Terminal search is unavailable".into();
            state.sessions.terminal_search.retry_enabled = false;
        }
        ui.set_terminal_search_open(true);
        refresh_terminal_search_ui(ui, shared);
        return;
    }
    let target = {
        let state = shared.borrow();
        let Some(view) = state.sessions.current.as_ref().filter(|view| {
            view.kind != ConnectionKind::Rdp
                && view.status == "connected"
                && view.surface_valid
                && view.latest.is_some()
        }) else {
            drop(state);
            ui.set_terminal_search_open(true);
            let mut state = shared.borrow_mut();
            state.sessions.terminal_search.open = true;
            state.sessions.terminal_search.target = None;
            state.sessions.terminal_search.status = "Select a connected terminal to search".into();
            state.sessions.terminal_search.retry_enabled = false;
            drop(state);
            refresh_terminal_search_ui(ui, shared);
            return;
        };
        let Some(index) = state.sessions.tab_index_for_key(view.key) else {
            return;
        };
        let Some(tab) = ui.get_tabs().row_data(index) else {
            return;
        };
        TerminalSearchTarget {
            key: view.key,
            tab_id: tab.id,
            pane: state
                .sessions
                .group_for_key(view.key)
                .and_then(|group_id| state.sessions.pane_groups.get(&group_id))
                .map_or(0, |group| group.focused()),
        }
    };
    if shared.borrow().sessions.terminal_search.open {
        close_terminal_search(ui, shared);
    }
    let saved_query = shared.borrow().sessions.terminal_search.query.clone();
    {
        let mut state = shared.borrow_mut();
        let search = &mut state.sessions.terminal_search;
        *search = TerminalSearchUiState {
            open: true,
            target: Some(target),
            query: saved_query.clone(),
            ..TerminalSearchUiState::default()
        };
    }
    ui.set_terminal_search_query(saved_query.clone().into());
    ui.set_terminal_search_open(true);
    if !saved_query.is_empty() {
        start_terminal_search(ui, shared, saved_query);
    }
    refresh_terminal_search_ui(ui, shared);
}

fn edit_terminal_search(ui: &AppWindow, shared: &SharedUiState, query: &str) {
    if query.len() > MAX_SEARCH_QUERY_BYTES {
        let mut state = shared.borrow_mut();
        state.sessions.terminal_search.status = "Search query limit is 4 KiB".into();
        state.sessions.terminal_search.retry_enabled = false;
        let previous = state.sessions.terminal_search.query.clone();
        drop(state);
        ui.set_terminal_search_query(previous.into());
        refresh_terminal_search_ui(ui, shared);
        return;
    }
    let query = query.to_owned();
    let target = shared.borrow().sessions.terminal_search.target;
    if let Some(target) = target {
        cancel_terminal_search_request(shared, target.key);
    }
    {
        let mut state = shared.borrow_mut();
        let search = &mut state.sessions.terminal_search;
        search.query = query.clone();
        search.search_id = None;
        search.revision = None;
        search.matches.clear();
        search.current = None;
        search.next_cursor = None;
        search.started = None;
        search.pending_request = None;
        search.navigation = None;
        search.retry_enabled = false;
        search.status.clear();
    }
    if !query.is_empty() {
        start_terminal_search(ui, shared, query);
    }
    refresh_terminal_search_ui(ui, shared);
}

fn retry_terminal_search(ui: &AppWindow, shared: &SharedUiState) {
    let query = {
        let state = shared.borrow();
        if !state.sessions.terminal_search.retry_enabled {
            return;
        }
        state.sessions.terminal_search.query.clone()
    };
    if !query.is_empty() {
        start_terminal_search(ui, shared, query);
    }
    refresh_terminal_search_ui(ui, shared);
}

fn start_terminal_search(ui: &AppWindow, shared: &SharedUiState, query: String) {
    let target = shared.borrow().sessions.terminal_search.target;
    let Some(target) = target else {
        return;
    };
    if !terminal_search_target_is_live(ui, shared, target) {
        set_terminal_search_failure(shared, "Search target ended — retry search", true);
        return;
    }
    let snapshot = {
        let state = shared.borrow();
        state
            .sessions
            .view(target.key)
            .filter(|view| view.surface_valid && view.status == "connected")
            .and_then(|view| view.latest.clone())
    };
    let Some(snapshot) = snapshot else {
        set_terminal_search_failure(
            shared,
            "Terminal surface is unavailable — retry search",
            true,
        );
        return;
    };
    if query.is_empty() || query.len() > MAX_SEARCH_QUERY_BYTES {
        set_terminal_search_failure(shared, "Search query limit is 4 KiB", true);
        return;
    }
    cancel_terminal_search_request(shared, target.key);
    let search_id = fresh_terminal_search_id();
    let revision = snapshot.owner_content_revision;
    {
        let mut state = shared.borrow_mut();
        let search = &mut state.sessions.terminal_search;
        search.search_id = Some(search_id);
        search.revision = Some(revision);
        search.matches.clear();
        search.current = None;
        search.next_cursor = None;
        search.started = Some(LocalInstant::now());
        search.pending_request = None;
        search.navigation = None;
        search.retry_enabled = false;
        search.status = "Searching terminal history…".into();
    }
    let command = AppCommand::StartTerminalSearch {
        session_id: target.key.id,
        session_generation: target.key.generation,
        search_id,
        query,
        direction: TerminalSearchDirection::Forward,
        from: TerminalSearchCursor {
            // Search the retained history from its first line on initial Find.
            // The captured revision still pins this request to the current snapshot.
            absolute_line: 0,
            column: 0,
            owner_content_revision: revision,
        },
    };
    if let Some(request) = submit_session(
        ui,
        shared,
        command,
        SessionAction::TerminalSearch {
            key: target.key,
            search_id,
            kind: TerminalSearchRequestKind::Start,
        },
    ) {
        shared.borrow_mut().sessions.terminal_search.pending_request = Some(request);
    } else {
        set_terminal_search_failure(shared, "Search could not start — retry search", true);
    }
    refresh_terminal_search_ui(ui, shared);
}

fn cancel_terminal_search_request(shared: &SharedUiState, key: SessionKey) {
    let search_id = {
        let mut state = shared.borrow_mut();
        let search = &mut state.sessions.terminal_search;
        if search.target.is_some_and(|target| target.key != key) {
            return;
        }
        let search_id = search.search_id.take();
        search.pending_request = None;
        search.next_cursor = None;
        search.navigation = None;
        search_id
    };
    if let Some(search_id) = search_id {
        let requests: Vec<_> = shared
            .borrow()
            .sessions
            .pending
            .iter()
            .filter_map(|(id, action)| match action {
                SessionAction::TerminalSearch {
                    key: pending_key,
                    search_id: pending_id,
                    ..
                } if *pending_key == key && *pending_id == search_id => Some(*id),
                SessionAction::TerminalSearchViewport {
                    key: pending_key,
                    navigation,
                } if *pending_key == key && navigation.search_id == search_id => Some(*id),
                _ => None,
            })
            .collect();
        {
            let mut state = shared.borrow_mut();
            for id in requests {
                state.sessions.pending.remove(&id);
            }
        }
        let app = shared.borrow().application.clone();
        if let Ok(request) = app.submit(AppCommand::CancelTerminalSearch {
            session_id: key.id,
            session_generation: key.generation,
            search_id,
        }) {
            shared.borrow_mut().sessions.pending.insert(
                request,
                SessionAction::TerminalSearch {
                    key,
                    search_id,
                    kind: TerminalSearchRequestKind::Cancel,
                },
            );
        }
    }
}

fn set_terminal_search_failure(shared: &SharedUiState, status: &str, retry_enabled: bool) {
    let mut state = shared.borrow_mut();
    let search = &mut state.sessions.terminal_search;
    search.pending_request = None;
    search.next_cursor = None;
    search.navigation = None;
    search.status = status.into();
    search.retry_enabled = retry_enabled;
}

fn close_terminal_search(ui: &AppWindow, shared: &SharedUiState) {
    ui.set_terminal_search_open(false);
    let target = {
        let mut state = shared.borrow_mut();
        let search = &mut state.sessions.terminal_search;
        search.open = false;
        let target = search.target;
        search.target = None;
        search.matches.clear();
        search.current = None;
        search.next_cursor = None;
        search.navigation = None;
        target
    };
    if let Some(target) = target {
        cancel_terminal_search_request(shared, target.key);
        repaint_search_target(ui, shared, target.key);
    }
    refresh_terminal_search_ui(ui, shared);
}

fn navigate_terminal_search(ui: &AppWindow, shared: &SharedUiState, forward: bool) {
    let (target, search_id, current, match_count, navigation_pending) = {
        let state = shared.borrow();
        let search = &state.sessions.terminal_search;
        (
            search.target,
            search.search_id,
            search.current,
            search.matches.len(),
            search.navigation.is_some(),
        )
    };
    let (Some(target), Some(search_id)) = (target, search_id) else {
        return;
    };
    if !terminal_search_target_is_live(ui, shared, target) {
        set_terminal_search_failure(shared, "Search target ended — retry search", true);
        refresh_terminal_search_ui(ui, shared);
        return;
    }
    if navigation_pending || match_count == 0 {
        return;
    }
    let index = match current {
        Some(index) if forward => (index + 1) % match_count,
        Some(index) => index.checked_sub(1).unwrap_or(match_count - 1),
        None => 0,
    };
    submit_search_viewport(ui, shared, target, search_id, index);
}

fn submit_search_viewport(
    ui: &AppWindow,
    shared: &SharedUiState,
    target: TerminalSearchTarget,
    search_id: TerminalSearchId,
    match_index: usize,
) {
    let (revision, offset, baseline_surface_serial) = {
        let mut state = shared.borrow_mut();
        let search = &state.sessions.terminal_search;
        if !search.open
            || search.target != Some(target)
            || search.search_id != Some(search_id)
            || match_index >= search.matches.len()
        {
            return;
        }
        let Some(revision) = search.revision else {
            return;
        };
        let match_line = search.matches[match_index].absolute_line;
        let Some(view) = state.sessions.view_mut(target.key) else {
            return;
        };
        let Some(snapshot) = view
            .latest
            .as_ref()
            .filter(|surface| view.surface_valid && surface.owner_content_revision == revision)
        else {
            return;
        };
        let offset = snapshot
            .scrollback_len
            .saturating_sub(u32::try_from(match_line).unwrap_or(u32::MAX));
        view.requested_viewport = offset;
        (revision, offset, view.surface_serial)
    };
    let command = AppCommand::SetViewport {
        session_id: target.key.id,
        session_generation: target.key.generation,
        offset,
    };
    let navigation = SearchViewportNavigation {
        search_id,
        match_index,
        revision,
        offset,
        baseline_surface_serial,
    };
    let Some(request) = submit_session(
        ui,
        shared,
        command,
        SessionAction::TerminalSearchViewport {
            key: target.key,
            navigation,
        },
    ) else {
        if let Some(view) = shared.borrow_mut().sessions.view_mut(target.key) {
            view.requested_viewport = view
                .latest
                .as_ref()
                .map_or(view.requested_viewport, |surface| surface.scroll_offset);
        }
        set_terminal_search_failure(shared, "Unable to position terminal — retry search", true);
        refresh_terminal_search_ui(ui, shared);
        return;
    };
    {
        let mut state = shared.borrow_mut();
        let search = &mut state.sessions.terminal_search;
        if search.search_id == Some(search_id) && search.target == Some(target) {
            search.navigation = Some(SearchNavigation {
                request,
                search_id,
                match_index,
                revision,
                offset,
                baseline_surface_serial,
                viewport_accepted: false,
                snapshot_accepted: false,
            });
            search.status = "Positioning terminal…".into();
        }
    }
    refresh_terminal_search_ui(ui, shared);
}

fn maybe_finish_search_navigation(ui: &AppWindow, shared: &SharedUiState) {
    let target = {
        let mut state = shared.borrow_mut();
        let Some(navigation) = state.sessions.terminal_search.navigation else {
            return;
        };
        if !navigation.viewport_accepted || !navigation.snapshot_accepted {
            return;
        }
        let Some(target) = state.sessions.terminal_search.target else {
            return;
        };
        if state.sessions.terminal_search.search_id != Some(navigation.search_id)
            || state
                .sessions
                .terminal_search
                .matches
                .get(navigation.match_index)
                .is_none()
        {
            state.sessions.terminal_search.navigation = None;
            return;
        }
        state.sessions.terminal_search.current = Some(navigation.match_index);
        state.sessions.terminal_search.navigation = None;
        state.sessions.terminal_search.status =
            if state.sessions.terminal_search.next_cursor.is_some() {
                "Searching terminal history…".into()
            } else if state.sessions.terminal_search.status == "Positioning terminal…" {
                "Search complete".into()
            } else {
                state.sessions.terminal_search.status.clone()
            };
        target
    };
    repaint_search_target(ui, shared, target.key);
    refresh_terminal_search_ui(ui, shared);
}

fn repaint_search_target(ui: &AppWindow, shared: &SharedUiState, key: SessionKey) {
    let frame = {
        let mut state = shared.borrow_mut();
        let budget = state.stream_staging_budget.clone();
        let search = state.sessions.terminal_search.clone();
        let focused = state.sessions.is_pane_focused(key);
        let Some(view) = state.sessions.view_mut(key) else {
            return;
        };
        let Some(snapshot) = view.latest.clone().filter(|_| view.surface_valid) else {
            return;
        };
        let (matches, current) = search_render_data(&search, key, &snapshot);
        match render_grid_frame(
            &mut view.renderer,
            &snapshot,
            (view.target_pixels.0 > 0 && view.target_pixels.1 > 0).then_some(view.target_pixels),
            &budget,
            &matches,
            current,
            view.selection.selection(),
            focused,
        ) {
            Ok(frame) => frame,
            Err(_) => return,
        }
    };
    publish_frame(ui, shared, key, frame);
}

fn handle_terminal_search_surface(
    ui: &AppWindow,
    shared: &SharedUiState,
    key: SessionKey,
    surface: &GridSnapshot,
) {
    let serial = shared
        .borrow()
        .sessions
        .view(key)
        .map_or(0, |view| view.surface_serial);
    let (revision_changed, navigation_changed) = {
        let mut state = shared.borrow_mut();
        let search = &mut state.sessions.terminal_search;
        let mut revision_changed = false;
        let mut navigation_changed = false;
        if search.target.is_some_and(|target| target.key == key)
            && let Some(revision) = search.revision
        {
            if revision != surface.owner_content_revision {
                search.matches.clear();
                search.current = None;
                search.next_cursor = None;
                search.navigation = None;
                search.status = "Terminal changed — retry search".into();
                search.retry_enabled = true;
                revision_changed = true;
            } else if let Some(navigation) = search.navigation.as_mut()
                && Some(navigation.search_id) == search.search_id
                && navigation.revision == surface.owner_content_revision
                && surface.scroll_offset == navigation.offset
                && serial > navigation.baseline_surface_serial
            {
                navigation.snapshot_accepted = true;
                navigation_changed = true;
            }
        }
        (revision_changed, navigation_changed)
    };
    if revision_changed {
        cancel_terminal_search_request(shared, key);
        refresh_terminal_search_ui(ui, shared);
    } else if navigation_changed {
        maybe_finish_search_navigation(ui, shared);
        refresh_terminal_search_ui(ui, shared);
    }
}

fn handle_terminal_search_key(
    ui: &AppWindow,
    shared: &SharedUiState,
    text: &str,
    special: i32,
    mods: i32,
) {
    if let Some(chord) = crate::input::event_to_key_chord(text, special, mods)
        && shared
            .borrow()
            .sessions
            .keymap
            .matches(crate::shortcuts::ShortcutId::FindInTerminal, chord)
    {
        close_terminal_search(ui, shared);
        return;
    }
    match special {
        4 => close_terminal_search(ui, shared),
        1 if mods & crate::input::MOD_SHIFT != 0 => navigate_terminal_search(ui, shared, false),
        1 => navigate_terminal_search(ui, shared, true),
        3 if mods & (crate::input::MOD_CTRL | crate::input::MOD_ALT) == 0 => {
            let mut query = ui.get_terminal_search_query().to_string();
            query.pop();
            edit_terminal_search(ui, shared, &query);
        }
        0 if mods & (crate::input::MOD_CTRL | crate::input::MOD_ALT) == 0
            && !text.is_empty()
            && ui
                .get_terminal_search_query()
                .len()
                .saturating_add(text.len())
                <= MAX_SEARCH_QUERY_BYTES =>
        {
            let query = format!("{}{}", ui.get_terminal_search_query(), text);
            edit_terminal_search(ui, shared, &query);
        }
        _ => {}
    }
}

fn submit_search_continue(
    ui: &AppWindow,
    shared: &SharedUiState,
    target: TerminalSearchTarget,
    search_id: TerminalSearchId,
    cursor: TerminalSearchCursor,
) {
    let Some(request) = submit_session(
        ui,
        shared,
        AppCommand::ContinueTerminalSearch {
            session_id: target.key.id,
            session_generation: target.key.generation,
            search_id,
            from: cursor,
        },
        SessionAction::TerminalSearch {
            key: target.key,
            search_id,
            kind: TerminalSearchRequestKind::Continue,
        },
    ) else {
        set_terminal_search_failure(shared, "Search could not continue — retry search", true);
        return;
    };
    shared.borrow_mut().sessions.terminal_search.pending_request = Some(request);
}

fn handle_terminal_search_completion(
    ui: &AppWindow,
    shared: &SharedUiState,
    request: RequestId,
    key: SessionKey,
    search_id: TerminalSearchId,
    kind: TerminalSearchRequestKind,
    result: &Result<AppResult, AppError>,
) {
    if kind == TerminalSearchRequestKind::Cancel {
        return;
    }
    let current = {
        let mut state = shared.borrow_mut();
        let search = &mut state.sessions.terminal_search;
        if search.target.is_none_or(|target| target.key != key)
            || search.search_id != Some(search_id)
            || search.pending_request != Some(request)
        {
            false
        } else {
            search.pending_request = None;
            true
        }
    };
    if !current {
        return;
    }
    let reply = match result {
        Ok(AppResult::TerminalSearch(reply)) => reply.clone(),
        _ => {
            set_terminal_search_failure(shared, "Search failed — retry search", true);
            refresh_terminal_search_ui(ui, shared);
            return;
        }
    };
    let (target, expected_revision, started) = {
        let state = shared.borrow();
        let search = &state.sessions.terminal_search;
        (search.target, search.revision, search.started)
    };
    let (Some(target), Some(expected_revision)) = (target, expected_revision) else {
        return;
    };
    if target.key != key {
        return;
    }
    match reply {
        TerminalSearchReply::Result {
            search_id: reply_id,
            owner_content_revision,
            outcome:
                TerminalSearchOutcome::Page {
                    matches,
                    next_cursor,
                    truncated,
                },
        } if reply_id == search_id && owner_content_revision == expected_revision => {
            let current_surface_revision = shared
                .borrow()
                .sessions
                .view(key)
                .and_then(|view| view.latest.as_ref())
                .map(|surface| surface.owner_content_revision);
            if current_surface_revision != Some(expected_revision) {
                invalidate_terminal_search(ui, shared, key, "Terminal changed — retry search");
                return;
            }
            if matches.len() > 200
                || next_cursor
                    .is_some_and(|cursor| cursor.owner_content_revision != expected_revision)
            {
                set_terminal_search_failure(
                    shared,
                    "Search response was invalid — retry search",
                    true,
                );
                refresh_terminal_search_ui(ui, shared);
                return;
            }
            let (start_navigation, continue_cursor) = {
                let mut state = shared.borrow_mut();
                let search = &mut state.sessions.terminal_search;
                let remaining = MAX_SEARCH_MATCHES.saturating_sub(search.matches.len());
                search.matches.extend(matches.into_iter().take(remaining));
                let capped = search.matches.len() >= MAX_SEARCH_MATCHES;
                search.next_cursor = if truncated || capped {
                    None
                } else {
                    next_cursor
                };
                if truncated || capped {
                    search.status = "Partial results — result limit reached".into();
                    search.retry_enabled = false;
                }
                let time_left = started.is_some_and(|start| start.elapsed() < SEARCH_DEADLINE);
                let continue_cursor = if !truncated && !capped && time_left {
                    search.next_cursor
                } else {
                    if search.next_cursor.is_some() && !time_left {
                        search.next_cursor = None;
                        search.status = "Partial results — search time limit reached".into();
                        search.retry_enabled = true;
                    }
                    None
                };
                let complete = next_cursor.is_none() && !truncated && !capped;
                if complete {
                    search.status = if search.matches.is_empty() {
                        "No matches".into()
                    } else {
                        "Search complete".into()
                    };
                } else if continue_cursor.is_some() {
                    search.status = "Searching terminal history…".into();
                }
                (
                    search.current.is_none()
                        && search.navigation.is_none()
                        && !search.matches.is_empty(),
                    continue_cursor,
                )
            };
            if start_navigation {
                submit_search_viewport(ui, shared, target, search_id, 0);
            }
            if let Some(cursor) = continue_cursor {
                submit_search_continue(ui, shared, target, search_id, cursor);
            }
            refresh_terminal_search_ui(ui, shared);
        }
        TerminalSearchReply::Result {
            search_id: reply_id,
            owner_content_revision,
            outcome: TerminalSearchOutcome::StaleSurface { .. },
        } if reply_id == search_id && owner_content_revision == expected_revision => {
            invalidate_terminal_search(ui, shared, key, "Terminal changed — retry search");
        }
        TerminalSearchReply::Result {
            search_id: reply_id,
            owner_content_revision,
            outcome,
        } if reply_id == search_id && owner_content_revision == expected_revision => {
            let message = match outcome {
                TerminalSearchOutcome::SearchExpired => {
                    "Partial results — search time limit reached"
                }
                TerminalSearchOutcome::InvalidStream => "Search expired — retry search",
                TerminalSearchOutcome::ResourceLimit => "Search limit reached — retry search",
                TerminalSearchOutcome::NotTerminal => "This pane does not support terminal search",
                TerminalSearchOutcome::Page { .. } | TerminalSearchOutcome::StaleSurface { .. } => {
                    "Search response was invalid — retry search"
                }
            };
            let has_matches = !shared.borrow().sessions.terminal_search.matches.is_empty();
            set_terminal_search_failure(shared, message, true);
            if !has_matches {
                shared.borrow_mut().sessions.terminal_search.current = None;
            }
            refresh_terminal_search_ui(ui, shared);
        }
        TerminalSearchReply::Rejected {
            search_id: reply_id,
            ..
        } if reply_id == search_id => {
            set_terminal_search_failure(shared, "Search is unavailable — retry search", true);
            refresh_terminal_search_ui(ui, shared);
        }
        _ => {
            set_terminal_search_failure(
                shared,
                "Search response no longer matches — retry search",
                true,
            );
            refresh_terminal_search_ui(ui, shared);
        }
    }
}

fn invalidate_terminal_search(
    ui: &AppWindow,
    shared: &SharedUiState,
    key: SessionKey,
    status: &str,
) {
    {
        let mut state = shared.borrow_mut();
        let search = &mut state.sessions.terminal_search;
        if search.target.is_none_or(|target| target.key != key) {
            return;
        }
        search.matches.clear();
        search.current = None;
        search.next_cursor = None;
        search.navigation = None;
        search.status = status.into();
        search.retry_enabled = true;
    }
    cancel_terminal_search_request(shared, key);
    repaint_search_target(ui, shared, key);
    refresh_terminal_search_ui(ui, shared);
}

fn handle_search_viewport_completion(
    ui: &AppWindow,
    shared: &SharedUiState,
    request: RequestId,
    key: SessionKey,
    expected: SearchViewportNavigation,
    result: &Result<AppResult, AppError>,
) {
    let valid = {
        let state = shared.borrow();
        state
            .sessions
            .terminal_search
            .navigation
            .is_some_and(|nav| {
                nav.request == request
                    && nav.search_id == expected.search_id
                    && nav.match_index == expected.match_index
                    && nav.revision == expected.revision
                    && nav.offset == expected.offset
                    && nav.baseline_surface_serial == expected.baseline_surface_serial
                    && state
                        .sessions
                        .terminal_search
                        .target
                        .is_some_and(|target| target.key == key)
            })
    };
    if !valid {
        return;
    }
    if !matches!(result, Ok(AppResult::ViewportSet)) {
        if let Some(view) = shared.borrow_mut().sessions.view_mut(key) {
            view.requested_viewport = view
                .latest
                .as_ref()
                .map_or(view.requested_viewport, |surface| surface.scroll_offset);
        }
        set_terminal_search_failure(shared, "Unable to position terminal — retry search", true);
        refresh_terminal_search_ui(ui, shared);
        return;
    }
    {
        let mut state = shared.borrow_mut();
        let snapshot_accepted = state.sessions.view(key).is_some_and(|view| {
            view.surface_serial > expected.baseline_surface_serial
                && view.latest.as_ref().is_some_and(|surface| {
                    surface.owner_content_revision == expected.revision
                        && surface.scroll_offset == expected.offset
                })
        });
        if let Some(navigation) = state.sessions.terminal_search.navigation.as_mut()
            && navigation.request == request
            && navigation.search_id == expected.search_id
            && navigation.match_index == expected.match_index
            && navigation.revision == expected.revision
            && navigation.offset == expected.offset
            && navigation.baseline_surface_serial == expected.baseline_surface_serial
        {
            navigation.viewport_accepted = true;
            navigation.snapshot_accepted = snapshot_accepted;
        }
    }
    maybe_finish_search_navigation(ui, shared);
}

pub(super) fn expire_terminal_search(ui: &AppWindow, shared: &SharedUiState) {
    let (target, expired, navigation_pending) = {
        let state = shared.borrow();
        let search = &state.sessions.terminal_search;
        (
            search.target,
            search
                .started
                .is_some_and(|started| started.elapsed() >= SEARCH_DEADLINE)
                && (search.next_cursor.is_some()
                    || search.pending_request.is_some()
                    || search.navigation.is_some()),
            search.navigation.is_some(),
        )
    };
    if !expired {
        return;
    }
    if let Some(target) = target {
        cancel_terminal_search_request(shared, target.key);
        let mut state = shared.borrow_mut();
        let search = &mut state.sessions.terminal_search;
        if search.target == Some(target) {
            search.status = if navigation_pending {
                "Unable to position terminal — retry search".into()
            } else {
                "Partial results — search time limit reached".into()
            };
            search.retry_enabled = true;
            search.next_cursor = None;
        }
        drop(state);
        refresh_terminal_search_ui(ui, shared);
    }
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
    if state
        .sessions
        .pending
        .values()
        .any(|action| matches!(action, SessionAction::Close(key) if *key == view.key))
    {
        return None;
    }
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

fn terminal_actions_key(shared: &SharedUiState) -> Option<SessionKey> {
    let state = shared.borrow();
    if state.authority_latched_closed
        || state.control
            != Some(cm_core::application::ApplicationControl::ControlledByThisApplication)
    {
        return None;
    }
    let view = state.sessions.current.as_ref().filter(|view| {
        view.kind != ConnectionKind::Rdp
            && view.status == "connected"
            && view.surface_valid
            && view.latest.is_some()
    })?;
    if close_pending(shared, view.key) {
        return None;
    }
    Some(view.key)
}

pub(super) fn terminal_actions_clipboard_key(
    shared: &SharedUiState,
) -> Option<super::BrowserClipboardSessionKey> {
    let key = terminal_actions_key(shared)?;
    Some(super::BrowserClipboardSessionKey {
        session_id: key.id,
        generation: key.generation,
    })
}

pub(super) fn active_clipboard_key(
    shared: &SharedUiState,
) -> Option<super::BrowserClipboardSessionKey> {
    let state = shared.borrow();
    let view = state.sessions.current.as_ref().filter(|view| {
        view.status == "connected"
            && !state.authority_latched_closed
            && state.control
                == Some(cm_core::application::ApplicationControl::ControlledByThisApplication)
    })?;
    Some(super::BrowserClipboardSessionKey {
        session_id: view.key.id,
        generation: view.key.generation,
    })
}

pub(super) fn refresh_session_actions(ui: &AppWindow, shared: &SharedUiState) {
    let rdp_available = session_actions_key(shared).is_some();
    let terminal_key = terminal_actions_key(shared);
    let has_selection = terminal_key.is_some_and(|key| {
        shared
            .borrow()
            .sessions
            .view(key)
            .is_some_and(|view| view.selection.selection().is_some())
    });
    ui.set_session_actions_terminal(terminal_key.is_some());
    ui.set_session_actions_rdp(rdp_available);
    ui.set_session_actions_has_selection(has_selection);
    // Browser terminal paste uses the trusted gesture port and is enabled only
    // for the exact current controlled terminal session. Complete scrollback
    // export still requires a separate bounded application operation.
    ui.set_session_copy_all_available(!cfg!(target_arch = "wasm32"));
    let terminal_paste_available = if cfg!(target_arch = "wasm32") {
        terminal_key.is_some_and(|key| {
            super::browser_clipboard::terminal_paste_available(
                shared,
                super::BrowserClipboardSessionKey {
                    session_id: key.id,
                    generation: key.generation,
                },
            )
        })
    } else {
        true
    };
    ui.set_session_terminal_paste_available(terminal_paste_available);
    let (has_session_tab, has_multiple_panes, authority_ok) = {
        let state = shared.borrow();
        let group = active_session_group_id(ui, &state)
            .and_then(|gid| state.sessions.pane_groups.get(&gid));
        (
            group.is_some(),
            group.is_some_and(|g| g.panes.len() > 1),
            !is_browser_session_launch_blocked(&state),
        )
    };
    let pane_actions_available =
        authority_ok && has_session_tab && (ui.get_pane_split_available() || has_multiple_panes);
    if !rdp_available && terminal_key.is_none() && !pane_actions_available {
        ui.invoke_dismiss_session_actions();
    }
    if cfg!(target_arch = "wasm32") {
        let state = shared.borrow();
        let capabilities = state
            .bootstrap
            .as_ref()
            .map(|bootstrap| &bootstrap.capabilities);
        ui.set_qc_password_connect_available(capabilities.is_some_and(|values| {
            values.contains(&cm_core::application::Capability::QuickConnectPassword)
        }));
        ui.set_qc_connect_enabled(
            state.sessions.quick_connect_pending.is_none()
                && !state.authority_latched_closed
                && state.control
                    == Some(cm_core::application::ApplicationControl::ControlledByThisApplication),
        );
    }
    refresh_tab_can_duplicate(ui, shared);
}

#[cfg(target_arch = "wasm32")]
fn wire_browser_quick_connect(ui: &AppWindow, shared: &SharedUiState) {
    ui.on_qc_connect({
        let weak = ui.as_weak();
        let shared = shared.clone();
        move || {
            let Some(ui) = weak.upgrade() else { return };
            if shared.borrow().sessions.quick_connect_pending.is_some() {
                return;
            }
            let kind = ui.get_qc_kind();
            // Clear secret-bearing fields before validation or submission so
            // invalid input and Local launches do not retain a prior password.
            let secret = cm_core::Secret::from_string(ui.get_qc_secret().to_string());
            ui.set_qc_secret(SharedString::default());
            ui.set_qc_passphrase(SharedString::default());
            let local_available = ui.get_local_terminal_available();
            let has_password_capability =
                shared.borrow().bootstrap.as_ref().is_some_and(|bootstrap| {
                    bootstrap
                        .capabilities
                        .contains(&cm_core::application::Capability::QuickConnectPassword)
                });
            if kind == 3 {
                drop(secret);
                let gateway_terminal_available =
                    shared.borrow().bootstrap.as_ref().is_some_and(|bootstrap| {
                        bootstrap
                            .capabilities
                            .contains(&cm_core::application::Capability::GatewayTerminal)
                    });
                if !local_available || !gateway_terminal_available {
                    super::push_toast(&ui, &shared, "Gateway terminal is unavailable.");
                    return;
                }
                open_quick_connect_session(
                    &ui,
                    &shared,
                    cm_core::SessionTarget::GatewayTerminal,
                    "Local shell".into(),
                    ConnectionKind::LocalTerminal,
                );
                return;
            }
            if !has_password_capability {
                super::push_toast(
                    &ui,
                    &shared,
                    "Password Quick Connect is unavailable in this gateway.",
                );
                return;
            }
            if secret.expose().is_empty() {
                super::push_toast(&ui, &shared, "Enter a password to connect.");
                return;
            }
            if secret.expose().len() > 64 * 1024 {
                super::push_toast(&ui, &shared, "The password exceeds the browser limit.");
                return;
            }
            let host = ui.get_qc_host().trim().to_owned();
            let username = ui.get_qc_username().trim().to_owned();
            let port = ui
                .get_qc_port()
                .parse::<u16>()
                .ok()
                .filter(|port| *port > 0);
            let Some(port) = port.filter(|_| !host.is_empty() && !username.is_empty()) else {
                super::push_toast(&ui, &shared, "Enter a valid host, port, and username.");
                return;
            };
            let selected_kind = kind;
            let (target, session_kind, title) = match selected_kind {
                0 => (
                    cm_core::SessionTarget::QuickConnect {
                        target: cm_core::application::QuickConnectSettings::Ssh {
                            host: host.clone(),
                            port,
                            username,
                        },
                        auth: cm_core::application::QuickConnectAuth::SshPassword(secret),
                    },
                    ConnectionKind::Ssh,
                    host,
                ),
                1 => {
                    let (width, height) =
                        match parse_quick_connect_resolution(&ui.get_qc_rdp_resolution()) {
                            Some(size) => size,
                            None => {
                                super::push_toast(&ui, &shared, "Enter a valid RDP resolution.");
                                return;
                            }
                        };
                    let domain = ui.get_qc_rdp_domain().trim().to_owned();
                    let domain = (!domain.is_empty()).then_some(domain);
                    (
                        cm_core::SessionTarget::QuickConnect {
                            target: cm_core::application::QuickConnectSettings::Rdp {
                                host: host.clone(),
                                port,
                                username,
                                domain,
                                width,
                                height,
                                color_depth: 32,
                            },
                            auth: cm_core::application::QuickConnectAuth::RdpPassword(secret),
                        },
                        ConnectionKind::Rdp,
                        host,
                    )
                }
                _ => {
                    super::push_toast(
                        &ui,
                        &shared,
                        "Choose SSH, RDP, or an available gateway terminal.",
                    );
                    return;
                }
            };
            ui.set_quick_connect_open(false);
            ui.set_qc_host(SharedString::default());
            ui.set_qc_port(if selected_kind == 0 { "22" } else { "3389" }.into());
            ui.set_qc_username(SharedString::default());
            ui.set_qc_rdp_domain(SharedString::default());
            ui.set_qc_rdp_resolution("1280x720".into());
            open_quick_connect_session(&ui, &shared, target, title, session_kind);
        }
    });
}

#[cfg(target_arch = "wasm32")]
fn parse_quick_connect_resolution(value: &str) -> Option<(u16, u16)> {
    let (width, height) = value.trim().split_once('x')?;
    let width = width.parse::<u16>().ok()?;
    let height = height.parse::<u16>().ok()?;
    ((640..=1920).contains(&width) && (480..=1080).contains(&height)).then_some((width, height))
}

fn open_quick_connect_session(
    ui: &AppWindow,
    shared: &SharedUiState,
    target: cm_core::SessionTarget,
    title: String,
    kind: ConnectionKind,
) {
    ui.invoke_dismiss_settings_page();
    if is_browser_session_launch_blocked(&shared.borrow()) {
        super::push_toast(
            ui,
            shared,
            "This workspace is read-only in the current browser.",
        );
        return;
    }
    let (count, rdp_count, limits) = {
        let state = shared.borrow();
        let live: Vec<_> = state
            .sessions
            .current
            .iter()
            .chain(state.sessions.background.values())
            .collect();
        let pending: Vec<_> = state
            .sessions
            .pending
            .values()
            .filter_map(|action| match action {
                SessionAction::Open { kind, .. } => Some(*kind),
                _ => None,
            })
            .collect();
        (
            live.len() + pending.len(),
            live.iter()
                .filter(|view| view.kind == ConnectionKind::Rdp)
                .count()
                + pending
                    .iter()
                    .filter(|kind| **kind == ConnectionKind::Rdp)
                    .count(),
            state.bootstrap.as_ref().map(|bootstrap| {
                (
                    bootstrap.limits.max_sessions,
                    bootstrap.limits.max_rdp_sessions,
                )
            }),
        )
    };
    let (max_sessions, max_rdp) = limits.unwrap_or((1, 1));
    if count >= max_sessions.min(8) as usize
        || (kind == ConnectionKind::Rdp && rdp_count >= max_rdp.min(2) as usize)
    {
        super::push_toast(ui, shared, "The session limit has been reached.");
        return;
    }
    if current_key(shared).is_none() {
        ui.set_overlay_error(false);
        ui.set_overlay_connecting(true);
        ui.set_launchpad_open(false);
        ui.set_session_identity(title.clone().into());
        ui.set_connecting_kind(format!("{kind:?}").to_lowercase().into());
        ui.set_session_status("connecting".into());
    }
    if let Some(request) = submit_session(
        ui,
        shared,
        AppCommand::OpenSession {
            target,
            size: INITIAL_SIZE,
        },
        SessionAction::Open {
            title,
            kind,
            saved_connection_id: None,
            placement: OpenPlacement::NewTab,
        },
    ) {
        shared.borrow_mut().sessions.quick_connect_pending = Some(request);
        refresh_session_actions(ui, shared);
    } else if current_key(shared).is_none() {
        shared.borrow_mut().sessions.last_failed_open_target = None;
        ui.set_overlay_connecting(false);
        ui.set_overlay_error(true);
        ui.set_session_status("error".into());
        ui.set_error_reason("Session request was not accepted".into());
        ui.set_error_detail("The application could not queue the session request.".into());
    }
}

fn submit_rdp_session_action(ui: &AppWindow, shared: &SharedUiState, events: Vec<RdpInputEvent>) {
    let Some(key) = session_actions_key(shared) else {
        refresh_session_actions(ui, shared);
        return;
    };
    submit_rdp_events_for_key(ui, shared, key, events);
    ui.invoke_focus_active_session();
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
                && let Some((prev_x, prev_y)) = previous
            {
                if !submit_rdp_events_for_key(
                    &ui,
                    &shared,
                    key,
                    crate::input::map_rdp_mouse_at(captured_button, 2, prev_x, prev_y),
                ) {
                    return;
                }
                shared.borrow_mut().sessions.rdp_pointer_capture = None;
            }
            // A replacement press belongs to its incoming button, after the
            // previous button has been balanced at its captured point.
            let gesture_button = if kind == 1 { button } else { captured_button };
            let (events, next) =
                crate::input::map_rdp_mouse_captured(gesture_button, kind, x, y, &coords, previous);
            if submit_rdp_events_for_key(&ui, &shared, key, events) {
                shared.borrow_mut().sessions.rdp_pointer_capture =
                    next.map(|last_point| RdpPointerCapture {
                        key,
                        button: gesture_button,
                        last_point,
                    });
            }
        }
    });
    ui.on_rdp_key_down({
        let shared = shared.clone();
        let weak = ui.as_weak();
        move |text, special, mods| {
            let Some(ui) = weak.upgrade() else { return };
            if ui.get_session_actions_open() || ui.get_tab_list_open() {
                return;
            }
            if ui.get_close_confirm_open() {
                {
                    let mut state = shared.borrow_mut();
                    state
                        .sessions
                        .close_modal_rdp_keys
                        .insert((text.to_string(), special));
                    if let Some(scancode) =
                        crate::input::rdp_scancode_for_key(text.as_str(), special)
                    {
                        state.sessions.suppressed_rdp_shortcut_keys.insert(scancode);
                    }
                    refresh_close_confirm_key_guard(&state.sessions, &ui);
                }
                if special == 4 {
                    ui.invoke_close_confirm_cancel();
                }
                return;
            }
            if ui.get_blocking_modal_open() {
                if let Some(scancode) =
                    crate::input::rdp_scancode_for_event(text.as_str(), special, mods)
                {
                    shared
                        .borrow_mut()
                        .sessions
                        .suppressed_rdp_shortcut_keys
                        .insert(scancode);
                }
                return;
            }
            let matched_chord = crate::input::event_to_key_chord(text.as_str(), special, mods);
            let matched_shortcut =
                matched_chord.and_then(|chord| shared.borrow().sessions.keymap.lookup(chord));
            if let Some(crate::shortcuts::ShortcutId::OpenSettings) = matched_shortcut {
                ui.invoke_rdp_release_keys();
                ui.invoke_toggle_settings_page();
                if let Some(scancode) =
                    matched_chord.and_then(|c| crate::input::key_token_to_ps2_scancode(c.key))
                {
                    shared
                        .borrow_mut()
                        .sessions
                        .suppressed_rdp_shortcut_keys
                        .insert(scancode);
                }
                return;
            }
            if let Some(crate::shortcuts::ShortcutId::CommandPalette) = matched_shortcut {
                ui.invoke_rdp_release_keys();
                ui.invoke_open_palette();
                if let Some(scancode) =
                    matched_chord.and_then(|c| crate::input::key_token_to_ps2_scancode(c.key))
                {
                    shared
                        .borrow_mut()
                        .sessions
                        .suppressed_rdp_shortcut_keys
                        .insert(scancode);
                }
                return;
            }
            if ui.get_settings_page_open() {
                if special == 4 {
                    ui.invoke_close_settings_page();
                    shared
                        .borrow_mut()
                        .sessions
                        .suppressed_rdp_shortcut_keys
                        .insert((0x01, false));
                    return;
                }
                if let Some(scancode) =
                    crate::input::rdp_scancode_for_event(text.as_str(), special, mods)
                {
                    shared
                        .borrow_mut()
                        .sessions
                        .suppressed_rdp_shortcut_keys
                        .insert(scancode);
                }
                return;
            }
            if let Some(id) = matched_shortcut
                && id.scope() != crate::shortcuts::ShortcutScope::TerminalOnly
                && is_browser_shortcut_enabled(&ui, id)
            {
                let handled_in_rdp = match id.scope() {
                    crate::shortcuts::ShortcutScope::PaneSpatial
                    | crate::shortcuts::ShortcutScope::TabNavigation => {
                        !ui.get_editable_focus_active()
                    }
                    _ => true,
                };
                if handled_in_rdp {
                    ui.invoke_rdp_release_keys();
                    let _ = dispatch_browser_shortcut(&ui, &shared, id);
                    if let Some(scancode) =
                        matched_chord.and_then(|c| crate::input::key_token_to_ps2_scancode(c.key))
                    {
                        shared
                            .borrow_mut()
                            .sessions
                            .suppressed_rdp_shortcut_keys
                            .insert(scancode);
                    }
                    return;
                }
            }
            if let Some(scancode) =
                crate::input::rdp_scancode_for_event(text.as_str(), special, mods)
            {
                shared
                    .borrow_mut()
                    .sessions
                    .suppressed_rdp_shortcut_keys
                    .remove(&scancode);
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
            {
                let mut state = shared.borrow_mut();
                let paired_close_modal = state
                    .sessions
                    .close_modal_rdp_keys
                    .remove(&(text.to_string(), special));
                refresh_close_confirm_key_guard(&state.sessions, &ui);
                if paired_close_modal || ui.get_close_confirm_open() {
                    if let Some(scancode) =
                        crate::input::rdp_scancode_for_event(text.as_str(), special, mods)
                    {
                        state
                            .sessions
                            .suppressed_rdp_shortcut_keys
                            .remove(&scancode);
                    }
                    return;
                }
            }
            if let Some(scancode) =
                crate::input::rdp_scancode_for_event(text.as_str(), special, mods)
                && shared
                    .borrow_mut()
                    .sessions
                    .suppressed_rdp_shortcut_keys
                    .remove(&scancode)
            {
                return;
            }
            if ui.get_settings_page_open() || ui.get_blocking_modal_open() {
                return;
            }
            if ui.get_session_actions_open() || ui.get_tab_list_open() {
                if special == 4 {
                    ui.invoke_dismiss_session_actions();
                    ui.invoke_dismiss_tab_list();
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
            shared
                .borrow_mut()
                .sessions
                .suppressed_rdp_shortcut_keys
                .clear();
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
    if close_pending(shared, key) {
        return;
    }
    submit_rdp_events_for_key(ui, shared, key, events);
}

fn submit_rdp_events_for_key(
    ui: &AppWindow,
    shared: &SharedUiState,
    key: SessionKey,
    events: Vec<RdpInputEvent>,
) -> bool {
    if events.is_empty() {
        return true;
    }
    let batch_rdp_inputs = shared.borrow().sessions.batch_rdp_inputs;
    let accepted = if batch_rdp_inputs {
        let (accepted, warn) = {
            let mut state = shared.borrow_mut();
            let batch = state.sessions.rdp_input_batches.entry(key).or_default();
            let accepted = batch.enqueue(&events);
            let warn = !accepted
                && events
                    .iter()
                    .any(|event| !matches!(event, RdpInputEvent::MouseMove { .. }))
                && !std::mem::replace(&mut batch.overflow_reported, true);
            (accepted, warn)
        };
        if warn {
            super::push_toast(
                ui,
                shared,
                "Remote input is queued. Wait briefly before typing again.",
            );
        }
        accepted
    } else {
        submit_session(
            ui,
            shared,
            rdp_input_command(key, events.clone()),
            SessionAction::Input(key),
        )
        .is_some()
    };
    if accepted {
        let mut state = shared.borrow_mut();
        let pressed = state.sessions.pressed_rdp_keys.entry(key).or_default();
        for event in events {
            match event {
                RdpInputEvent::KeyDown { scancode, extended } => {
                    pressed.insert((scancode, extended));
                }
                RdpInputEvent::KeyUp { scancode, extended } => {
                    pressed.remove(&(scancode, extended));
                }
                _ => {}
            }
        }
        if pressed.is_empty() {
            state.sessions.pressed_rdp_keys.remove(&key);
        }
    }
    accepted
}

fn rdp_input_command(key: SessionKey, events: Vec<RdpInputEvent>) -> AppCommand {
    AppCommand::SessionInput {
        session_id: key.id,
        session_generation: key.generation,
        input: cm_core::SessionInput::Rdp(events),
    }
}

// The browser UI polls every frame. Wait for admission of the previous batch
// before sending more input so network or rendering stalls cannot fill the
// application's shared request queue with mouse movements.
pub(super) fn flush_rdp_inputs(ui: &AppWindow, shared: &SharedUiState) {
    let ready = {
        let state = shared.borrow();
        state
            .sessions
            .rdp_input_batches
            .iter()
            .filter(|(_, batch)| {
                !batch.submitting && batch.in_flight.is_none() && !batch.queued.is_empty()
            })
            .map(|(key, _)| *key)
            .collect::<Vec<_>>()
    };
    for key in ready {
        flush_rdp_input_batch(ui, shared, key);
    }
}

fn flush_rdp_input_batch(ui: &AppWindow, shared: &SharedUiState, key: SessionKey) -> bool {
    let (application, queued) = {
        let mut state = shared.borrow_mut();
        let Some(batch) = state.sessions.rdp_input_batches.get(&key) else {
            return true;
        };
        if batch.submitting || batch.in_flight.is_some() {
            return false;
        }
        if batch.queued.is_empty() {
            return true;
        }
        if state.control
            != Some(cm_core::application::ApplicationControl::ControlledByThisApplication)
            || state
                .sessions
                .view(key)
                .is_none_or(|view| view.status != "connected")
        {
            state.sessions.rdp_input_batches.remove(&key);
            return false;
        }
        let application = state.application.clone();
        let Some(batch) = state.sessions.rdp_input_batches.get_mut(&key) else {
            return true;
        };
        batch.submitting = true;
        (application, std::mem::take(&mut batch.queued))
    };
    match application.submit(rdp_input_command(key, queued.clone())) {
        Ok(request) => {
            let mut state = shared.borrow_mut();
            if let Some(batch) = state.sessions.rdp_input_batches.get_mut(&key) {
                batch.submitting = false;
                batch.in_flight = Some(request);
                batch.overflow_reported = false;
            }
            state
                .sessions
                .pending
                .insert(request, SessionAction::Input(key));
            true
        }
        Err(SubmitError::QueueFull) => {
            let mut state = shared.borrow_mut();
            if let Some(batch) = state.sessions.rdp_input_batches.get_mut(&key) {
                batch.submitting = false;
                let extra = std::mem::take(&mut batch.queued);
                let mut restored = queued;
                if matches!(restored.last(), Some(RdpInputEvent::MouseMove { .. }))
                    && matches!(extra.first(), Some(RdpInputEvent::MouseMove { .. }))
                {
                    restored.pop();
                }
                restored.extend(extra);
                batch.queued = restored;
            }
            false
        }
        Err(error) => {
            shared.borrow_mut().sessions.rdp_input_batches.remove(&key);
            super::push_toast(
                ui,
                shared,
                &format!("Remote input could not be sent: {error:?}"),
            );
            false
        }
    }
}

fn open_saved_connection(
    ui: &AppWindow,
    shared: &SharedUiState,
    id: ConnectionId,
    placement: OpenPlacement,
) {
    ui.invoke_dismiss_settings_page();
    if is_browser_session_launch_blocked(&shared.borrow()) {
        super::push_toast(
            ui,
            shared,
            "This workspace is read-only in the current browser.",
        );
        return;
    }
    let connection = shared
        .borrow()
        .workspace
        .as_ref()
        .and_then(|w| w.connections.iter().find(|connection| connection.id == id))
        .cloned();
    let Some(connection) = connection else { return };
    let (count, rdp_count, limits) = {
        let state = shared.borrow();
        let live: Vec<_> = state
            .sessions
            .current
            .iter()
            .chain(state.sessions.background.values())
            .collect();
        let pending: Vec<_> = state
            .sessions
            .pending
            .values()
            .filter_map(|action| match action {
                SessionAction::Open { kind, .. } => Some(*kind),
                _ => None,
            })
            .collect();
        (
            live.len() + pending.len(),
            live.iter()
                .filter(|view| view.kind == ConnectionKind::Rdp)
                .count()
                + pending
                    .iter()
                    .filter(|kind| **kind == ConnectionKind::Rdp)
                    .count(),
            state.bootstrap.as_ref().map(|bootstrap| {
                (
                    bootstrap.limits.max_sessions,
                    bootstrap.limits.max_rdp_sessions,
                )
            }),
        )
    };
    let (max_sessions, max_rdp) = limits.unwrap_or((1, 1));
    let max_sessions = max_sessions.min(8);
    let max_rdp = max_rdp.min(2);
    if count >= max_sessions as usize
        || (connection.kind == ConnectionKind::Rdp && rdp_count >= max_rdp as usize)
    {
        super::push_toast(ui, shared, "The session limit has been reached.");
        return;
    }
    let has_active = current_key(shared).is_some();
    if !has_active {
        ui.set_overlay_error(false);
        ui.set_overlay_connecting(true);
        ui.set_launchpad_open(false);
        ui.set_session_identity(connection.name.clone().into());
        ui.set_connecting_kind(format!("{:?}", connection.kind).to_lowercase().into());
        ui.set_session_status("connecting".into());
    }
    let title = connection.name.clone();
    let kind = connection.kind;
    if submit_session(
        ui,
        shared,
        AppCommand::OpenSession {
            target: SessionTarget::Saved(id),
            size: INITIAL_SIZE,
        },
        SessionAction::Open {
            title,
            kind,
            saved_connection_id: Some(id),
            placement,
        },
    )
    .is_some()
    {
        shared
            .borrow_mut()
            .record_session_recent(id, crate::tree::now_secs());
        refresh_recents(ui, shared);
    } else if !has_active {
        shared.borrow_mut().sessions.last_failed_open_target =
            Some(BrowserReconnectTarget::Saved(id));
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

#[allow(clippy::too_many_arguments)]
fn render_grid_frame(
    renderer: &mut TerminalRenderer,
    surface: &GridSnapshot,
    target: Option<(u32, u32)>,
    budget: &StreamStagingBudget,
    matches: &[crate::terminal_renderer::SearchMatch],
    current_match: Option<usize>,
    selection: Option<&crate::terminal_renderer::Selection>,
    focused: bool,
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
        renderer.render_to_full(
            surface,
            target.0,
            target.1,
            selection,
            matches,
            current_match,
            focused,
        )
    })
}

fn search_render_data(
    search: &TerminalSearchUiState,
    key: SessionKey,
    snapshot: &GridSnapshot,
) -> (Vec<crate::terminal_renderer::SearchMatch>, Option<usize>) {
    if !search.open
        || search.target.is_none_or(|target| target.key != key)
        || search.revision != Some(snapshot.owner_content_revision)
    {
        return (Vec::new(), None);
    }
    let first = snapshot
        .scrollback_len
        .saturating_sub(snapshot.scroll_offset) as u64;
    let last = first.saturating_add(u64::from(snapshot.size.rows));
    let mut visible = Vec::new();
    let mut current = None;
    for (index, matched) in search.matches.iter().enumerate() {
        if matched.absolute_line < first || matched.absolute_line >= last {
            continue;
        }
        let visible_index = visible.len();
        visible.push(crate::terminal_renderer::SearchMatch {
            absolute_line: matched.absolute_line,
            col_start: matched.start_column,
            col_end: matched.end_column,
        });
        if search.current == Some(index) {
            current = Some(visible_index);
        }
    }
    (visible, current)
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
        let Some(view) = state.sessions.view_mut(key) else {
            return;
        };
        view.frame.replace(frame)
    };
    // AppWindow no longer owns the previous Image before its credit is released.
    if let Some(index) = tab_index(shared, key) {
        set_tab_image(ui, index, image.clone());
    }
    if current_key(shared) == Some(key) {
        ui.set_frame(image);
    }
    sync_browser_pane_cells_in_place(ui, shared);
    drop(previous);
}

fn retire_surface(ui: &AppWindow, shared: &SharedUiState, key: SessionKey) -> Option<u32> {
    let active = current_key(shared) == Some(key);
    if let Some(index) = tab_index(shared, key) {
        set_tab_image(ui, index, Image::default());
    }
    let (snapshot, previous_frame, previous_rdp_frame, deferred_rdp, offset) = {
        let mut state = shared.borrow_mut();
        state.sessions.zoom_deferred_terminal.remove(&key);
        let deferred_rdp = state.sessions.zoom_deferred_rdp.remove(&key);
        if state
            .sessions
            .rdp_pointer_capture
            .is_some_and(|capture| capture.key == key)
        {
            state.sessions.rdp_pointer_capture = None;
        }
        let view = state.sessions.view_mut(key)?;
        view.surface_valid = false;
        (
            view.latest.take(),
            view.frame.take(),
            view.rdp_frame.take(),
            deferred_rdp,
            view.requested_viewport,
        )
    };
    if active {
        ui.set_frame(Image::default());
        ui.set_rdp_frame(Image::default());
        ui.set_rdp_active(false);
        publish_single_pane_scroll_state(ui, None, false);
    }
    drop(previous_frame);
    if let Some(source) = deferred_rdp {
        shared
            .borrow()
            .rdp_presentation_observer
            .retired(key.id, key.generation, source);
    }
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
        let hidden_by_zoom = is_zoom_hidden_sibling(&state.sessions, key);
        let budget = state.stream_staging_budget.clone();
        let search = state.sessions.terminal_search.clone();
        let focused = state.sessions.is_pane_focused(key);
        let Some(view) = state
            .sessions
            .view_mut(key)
            .filter(|view| view.kind != ConnectionKind::Rdp)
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
        view.selection.invalidate_if_stale(surface);
        if hidden_by_zoom {
            let old_snapshot = view.latest.replace(surface.clone());
            view.surface_valid = true;
            view.surface_serial = view.surface_serial.saturating_add(1);
            state.sessions.zoom_deferred_terminal.insert(key);
            drop(state);
            if let Some(old_snapshot) = old_snapshot {
                shared.borrow().terminal_presentation_observer.retired(
                    key.id,
                    key.generation,
                    old_snapshot,
                );
            }
            shared.borrow().terminal_presentation_observer.presented(
                key.id,
                key.generation,
                surface,
            );
            handle_terminal_search_surface(ui, shared, key, surface);
            return;
        }
        let (matches, current_match) = search_render_data(&search, key, surface);
        let frame = match render_grid_frame(
            &mut view.renderer,
            surface,
            (view.target_pixels.0 > 0 && view.target_pixels.1 > 0).then_some(view.target_pixels),
            &budget,
            &matches,
            current_match,
            view.selection.selection(),
            focused,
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
        view.surface_serial = view.surface_serial.saturating_add(1);
        state.sessions.zoom_deferred_terminal.remove(&key);
        #[cfg(test)]
        {
            *state
                .sessions
                .terminal_raster_counts
                .entry(key)
                .or_insert(0) += 1;
        }
        (
            image,
            old_frame,
            old_snapshot,
            state
                .sessions
                .current
                .as_ref()
                .is_some_and(|view| view.key == key),
        )
    };
    if let Some(index) = tab_index(shared, key) {
        set_tab_image(ui, index, rendered.0.clone());
    }
    if rendered.3 {
        ui.set_frame(rendered.0);
        publish_single_pane_scroll_state(ui, Some(surface.as_ref()), false);
    }
    sync_browser_pane_cells_in_place(ui, shared);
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
    handle_terminal_search_surface(ui, shared, key, surface);
    refresh_session_actions(ui, shared);
}

fn present_rdp_frame(
    ui: &AppWindow,
    shared: &SharedUiState,
    key: SessionKey,
    source: &Arc<FrameUpdate>,
) {
    let budget = {
        let mut state = shared.borrow_mut();
        let hidden_by_zoom = is_zoom_hidden_sibling(&state.sessions, key);
        let Some(view) = state
            .sessions
            .view(key)
            .filter(|view| view.kind == ConnectionKind::Rdp)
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
            || state
                .sessions
                .zoom_deferred_rdp
                .get(&key)
                .is_some_and(|old| Arc::ptr_eq(old, source))
        {
            return;
        }
        if hidden_by_zoom {
            if let Some(view) = state.sessions.view_mut(key) {
                view.surface_valid = true;
            }
            let old_deferred = state.sessions.zoom_deferred_rdp.insert(key, source.clone());
            drop(state);
            if let Some(old_deferred) = old_deferred {
                shared.borrow().rdp_presentation_observer.retired(
                    key.id,
                    key.generation,
                    old_deferred,
                );
            }
            shared
                .borrow()
                .rdp_presentation_observer
                .presented(key.id, key.generation, source);
            return;
        }
        let stale_deferred = state.sessions.zoom_deferred_rdp.remove(&key);
        (state.stream_staging_budget.clone(), stale_deferred)
    };
    let (budget, stale_deferred) = budget;
    if let Some(stale_deferred) = stale_deferred {
        shared
            .borrow()
            .rdp_presentation_observer
            .retired(key.id, key.generation, stale_deferred);
    }
    #[cfg(test)]
    {
        *shared
            .borrow_mut()
            .sessions
            .rdp_raster_counts
            .entry(key)
            .or_insert(0) += 1;
    }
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
            .view_mut(key)
            .filter(|view| view.kind == ConnectionKind::Rdp)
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
    let active = {
        let mut state = shared.borrow_mut();
        if let Some(view) = state.sessions.view_mut(key) {
            view.surface_valid = true;
        }
        state
            .sessions
            .current
            .as_ref()
            .is_some_and(|view| view.key == key)
    };
    if let Some(index) = tab_index(shared, key) {
        set_tab_image(ui, index, image.clone());
    }
    if active {
        ui.set_rdp_frame(image);
        ui.set_rdp_active(true);
    }
    sync_browser_pane_cells_in_place(ui, shared);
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
    let Some(key) = current_key(shared) else {
        return;
    };
    resize_view_from_surface(ui, shared, key, width, height);
}

fn resize_view_from_surface(
    ui: &AppWindow,
    shared: &SharedUiState,
    key: SessionKey,
    width: f32,
    height: f32,
) {
    if close_pending(shared, key) || reconnect_replace_pending(shared, key) {
        return;
    }
    let scale = ui.window().scale_factor();
    let mut state = shared.borrow_mut();
    let budget = state.stream_staging_budget.clone();
    let search = state.sessions.terminal_search.clone();
    let focused = state.sessions.is_pane_focused(key);
    let Some(view) = state
        .sessions
        .view_mut(key)
        .filter(|view| view.kind != ConnectionKind::Rdp)
    else {
        return;
    };
    if view.status == "error" {
        return;
    }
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
        let (matches, current_match) = search_render_data(&search, view.key, snapshot);
        match render_grid_frame(
            &mut view.renderer,
            snapshot,
            Some(target_pixels),
            &budget,
            &matches,
            current_match,
            view.selection.selection(),
            focused,
        ) {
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
            .view(key)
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
        && let Some(view) = shared.borrow_mut().sessions.view_mut(key)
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
    let (matched_challenge, active, index) = {
        let mut state = shared.borrow_mut();
        let active = state
            .sessions
            .current
            .as_ref()
            .is_some_and(|view| view.key == key);
        let index = state.sessions.tab_index_for_key(key);
        let Some(view) = state.sessions.view_mut(key) else {
            return;
        };
        view.status = "error".to_owned();
        view.surface_valid = false;
        let matched = state
            .sessions
            .challenge
            .as_ref()
            .is_some_and(|challenge| challenge.session == key);
        state.sessions.pending_challenges.remove(&key);
        state.sessions.pressed_rdp_keys.remove(&key);
        state.sessions.rdp_input_batches.remove(&key);
        if state
            .sessions
            .rdp_pointer_capture
            .is_some_and(|capture| capture.key == key)
        {
            state.sessions.rdp_pointer_capture = None;
        }
        (matched, active, index)
    };
    if let Some(mut tab) = index.and_then(|index| ui.get_tabs().row_data(index)) {
        tab.status = "error".into();
        ui.get_tabs().set_row_data(index.unwrap(), tab);
    }
    if active {
        ui.set_session_status("error".into());
    }
    // Keep the last valid image and its credit visible until the close result
    // retires it. A failed replacement must never blank a good frame.
    if active {
        ui.set_overlay_connecting(false);
        ui.set_overlay_error(true);
        ui.set_error_reason("RDP frame unavailable".into());
        ui.set_error_detail(detail.into());
    }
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
    if close_pending(shared, key) || reconnect_replace_pending(shared, key) {
        return;
    }
    let should_submit = {
        let mut state = shared.borrow_mut();
        let Some(view) = state.sessions.view_mut(key) else {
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
    let quick_connect_completed = {
        let mut state = shared.borrow_mut();
        if state.sessions.quick_connect_pending == Some(request) {
            state.sessions.quick_connect_pending = None;
            true
        } else {
            false
        }
    };
    let Some(action) = shared.borrow_mut().sessions.pending.remove(&request) else {
        if quick_connect_completed {
            refresh_session_actions(ui, shared);
        }
        return false;
    };
    if let SessionAction::Input(key) = &action {
        let mut state = shared.borrow_mut();
        let remove_idle = if let Some(batch) = state.sessions.rdp_input_batches.get_mut(key)
            && batch.in_flight == Some(request)
        {
            batch.in_flight = None;
            batch.queued.is_empty() && !batch.submitting
        } else {
            false
        };
        if remove_idle {
            state.sessions.rdp_input_batches.remove(key);
        }
    }
    if let Err(error @ (AppError::NotController | AppError::StaleEpoch)) = result {
        super::events::revoke_control_for_error(ui, shared, error);
        refresh_session_actions(ui, shared);
    }
    match (action, result) {
        (
            SessionAction::Open {
                title,
                kind,
                saved_connection_id,
                placement,
            },
            Ok(AppResult::SessionOpened(session)),
        ) if session.kind == kind => {
            let title_text = title.clone();
            let renderer =
                TerminalRenderer::new(14.0, ui.window().scale_factor(), TerminalTheme::dark());
            let key = SessionKey {
                id: session.id,
                generation: session.generation,
            };
            let initial_status = shared
                .borrow_mut()
                .sessions
                .early_status
                .remove(&key)
                .unwrap_or(session.status);
            let pending_challenge = shared.borrow_mut().sessions.pending_challenges.remove(&key);
            let view = SessionView {
                key,
                title: title_text.clone(),
                kind: session.kind,
                status: status_text(initial_status).to_owned(),
                saved_connection_id,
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
                surface_serial: 0,
                selection: crate::selection::PaneSelectionState::default(),
            };
            let used_ids: HashSet<_> = ui.get_tabs().iter().map(|row| row.id).collect();
            let attachment = {
                let mut state = shared.borrow_mut();
                match placement {
                    OpenPlacement::NewTab => {
                        let row_id = state.sessions.allocate_tab_row_id(&used_ids);
                        let inserted = state.sessions.insert_single_tab(key, row_id);
                        if let Some((_, index)) = inserted {
                            if let Some(current) = state.sessions.current.replace(view) {
                                state.sessions.background.insert(current.key, current);
                            }
                            Some((index, row_id, true, 1, 0i32, None, None, false))
                        } else {
                            None
                        }
                    }
                    OpenPlacement::Split {
                        group,
                        tab_row_id,
                        anchor,
                        target_pane,
                        layout,
                        side,
                    } => {
                        let index = state
                            .sessions
                            .tab_order
                            .iter()
                            .position(|candidate| *candidate == group);
                        let group_valid =
                            state
                                .sessions
                                .pane_groups
                                .get(&group)
                                .is_some_and(|pane_group| {
                                    pane_group.row_id == tab_row_id
                                        && pane_group.panes.len() < MAX_PANES
                                        && pane_group.panes.get(target_pane) == Some(&anchor)
                                });
                        let row_valid = index
                            .and_then(|index| ui.get_tabs().row_data(index))
                            .is_some_and(|row| row.id == tab_row_id);
                        if let (Some(index), true, true) = (index, group_valid, row_valid) {
                            let focus_new = state
                                .sessions
                                .current
                                .as_ref()
                                .is_some_and(|current| current.key == anchor);
                            let split_result = state.sessions.pane_groups.get_mut(&group).and_then(
                                |group_state| {
                                    let prev_focused = group_state.focused();
                                    let new_id =
                                        group_state.split_at(target_pane, layout, side, key)?;
                                    if !focus_new {
                                        group_state.set_focused(prev_focused);
                                    }
                                    Some((group_state.panes.len() as i32, new_id as i32))
                                },
                            );
                            if let Some((count, new_id)) = split_result {
                                let unfocused_anchor = if focus_new {
                                    if let Some(current) = state.sessions.current.replace(view) {
                                        state.sessions.background.insert(current.key, current);
                                    }
                                    Some(anchor)
                                } else {
                                    state.sessions.background.insert(key, view);
                                    None
                                };
                                Some((
                                    index,
                                    tab_row_id,
                                    focus_new,
                                    count,
                                    new_id,
                                    unfocused_anchor,
                                    None,
                                    false,
                                ))
                            } else {
                                None
                            }
                        } else {
                            None
                        }
                    }
                    OpenPlacement::Replace {
                        group,
                        tab_row_id,
                        replacing,
                    } => {
                        let index = state
                            .sessions
                            .tab_order
                            .iter()
                            .position(|candidate| *candidate == group);
                        let pane_idx = state
                            .sessions
                            .pane_groups
                            .get(&group)
                            .filter(|pane_group| pane_group.row_id == tab_row_id)
                            .and_then(|pane_group| {
                                pane_group.panes.iter().position(|k| *k == replacing)
                            });
                        let row_valid = index
                            .and_then(|index| ui.get_tabs().row_data(index))
                            .is_some_and(|row| row.id == tab_row_id);
                        if let (Some(index), Some(pane_idx), true) = (index, pane_idx, row_valid) {
                            let focus_new = state
                                .sessions
                                .current
                                .as_ref()
                                .is_some_and(|current| current.key == replacing);
                            let count = if let Some(group_state) =
                                state.sessions.pane_groups.get_mut(&group)
                            {
                                group_state.panes[pane_idx] = key;
                                group_state.panes.len() as i32
                            } else {
                                0
                            };
                            if count > 0 {
                                state.sessions.zoom_deferred_terminal.remove(&replacing);
                                state.sessions.pending_challenges.remove(&replacing);
                                state.sessions.pressed_rdp_keys.remove(&replacing);
                                state.sessions.rdp_input_batches.remove(&replacing);
                                if state
                                    .sessions
                                    .rdp_pointer_capture
                                    .is_some_and(|capture| capture.key == replacing)
                                {
                                    state.sessions.rdp_pointer_capture = None;
                                }
                                let replaced = if focus_new {
                                    state.sessions.current.replace(view)
                                } else {
                                    let old = state.sessions.background.remove(&replacing);
                                    state.sessions.background.insert(key, view);
                                    old
                                };
                                Some((
                                    index,
                                    tab_row_id,
                                    focus_new,
                                    count,
                                    pane_idx as i32,
                                    None,
                                    replaced,
                                    true,
                                ))
                            } else {
                                None
                            }
                        } else {
                            None
                        }
                    }
                }
            };
            let Some((
                tab_index,
                tab_id,
                focused,
                pane_count,
                attached_pane,
                unfocused_anchor,
                replaced_view,
                is_replace,
            )) = attachment
            else {
                let _ = submit_session(
                    ui,
                    shared,
                    AppCommand::CloseSession {
                        session_id: key.id,
                        session_generation: key.generation,
                    },
                    SessionAction::Close(key),
                );
                super::push_toast(
                    ui,
                    shared,
                    "The pane target changed before the connection opened.",
                );
                return true;
            };
            shared.borrow_mut().sessions.last_failed_open_target = None;
            if let Some(old_view) = replaced_view {
                let old_key = old_view.key;
                let deferred_rdp = shared
                    .borrow_mut()
                    .sessions
                    .zoom_deferred_rdp
                    .remove(&old_key);
                if let Some(source) = deferred_rdp {
                    shared.borrow().rdp_presentation_observer.retired(
                        old_key.id,
                        old_key.generation,
                        source,
                    );
                }
                super::browser_clipboard::retire(
                    ui,
                    shared,
                    super::BrowserClipboardSessionKey {
                        session_id: old_key.id,
                        generation: old_key.generation,
                    },
                );
                retire_view(ui, shared, old_view, false);
            }
            let (color_label, effective_title, can_duplicate, is_group_focused) = {
                let state = shared.borrow();
                let color = state.workspace.as_ref().map_or(0, |ws| {
                    crate::tree::effective_connection_color_idx(
                        saved_connection_id,
                        &ws.connections,
                        &ws.groups,
                    )
                });
                let group = state
                    .sessions
                    .tab_order
                    .get(tab_index)
                    .and_then(|gid| state.sessions.pane_groups.get(gid));
                let title = group
                    .map(|group| group.effective_title(&state.sessions))
                    .unwrap_or_else(|| title_text.clone());
                let group_focused = group.is_some_and(|group| group.focused_key() == Some(key));
                let can_dup = state
                    .sessions
                    .view(key)
                    .is_some_and(|view| can_duplicate_view(ui, &state, view));
                (color, title, can_dup, group_focused)
            };
            let mut rows: Vec<_> = ui.get_tabs().iter().collect();
            if !is_replace && pane_count == 1 {
                rows.push(TabItem {
                    title: effective_title.into(),
                    id: tab_id,
                    status: status_text(initial_status).into(),
                    image: Image::default(),
                    pane_count,
                    is_home: false,
                    can_duplicate,
                    move_targets: Default::default(),
                    color_label,
                });
            } else if let Some(row) = rows.iter_mut().find(|row| row.id == tab_id) {
                row.pane_count = pane_count;
                if is_replace && (focused || is_group_focused) {
                    row.title = effective_title.into();
                    row.status = status_text(initial_status).into();
                    row.image = Image::default();
                    row.color_label = color_label;
                    row.can_duplicate = can_duplicate;
                } else if focused {
                    row.title = effective_title.into();
                    row.color_label = color_label;
                    row.can_duplicate = can_duplicate;
                }
            }
            ui.set_tabs(ModelRc::from(Rc::new(VecModel::from(rows))));
            if pane_count > 1 {
                let gid = shared.borrow().sessions.tab_order.get(tab_index).copied();
                if let Some(gid) = gid {
                    catch_up_zoom_deferred_panes(ui, shared, gid);
                }
            }
            if focused {
                if shared
                    .borrow()
                    .sessions
                    .terminal_search
                    .target
                    .is_some_and(|target| target.key != key)
                {
                    close_terminal_search(ui, shared);
                }
                invalidate_rdp_geometry(shared);
                ui.set_active_tab(tab_index as i32);
                ui.set_active_pane(attached_pane);
                ui.set_session_identity(title_text.into());
                ui.set_session_status(status_text(initial_status).into());
                ui.set_overlay_connecting(
                    initial_status == cm_core::application::ApplicationSessionStatus::Connecting,
                );
                ui.set_overlay_error(matches!(
                    initial_status,
                    cm_core::application::ApplicationSessionStatus::Failed(_)
                ));
                ui.set_launchpad_open(false);
                ui.set_frame(Image::default());
                ui.set_rdp_frame(Image::default());
                publish_single_pane_scroll_state(ui, None, true);
                set_rdp_surface_key(ui, key);
                ui.set_rdp_active(session.kind == ConnectionKind::Rdp);
                if let Some(outgoing) = unfocused_anchor {
                    repaint_terminal_frame(ui, shared, outgoing);
                }
                repaint_terminal_frame(ui, shared, key);
                rebuild_browser_pane_cells(ui, shared);
                ui.invoke_focus_active_session();
            } else if ui.get_active_tab() == tab_index as i32 {
                rebuild_browser_pane_cells(ui, shared);
            }
            refresh_browser_pane_move_targets(ui, shared);
            refresh_session_actions(ui, shared);
            if session.kind != ConnectionKind::Rdp {
                // A service can publish the first full grid before its open
                // completion is dequeued. We deliberately do not retain an
                // early frame; request a fresh full snapshot after exact-key
                // attachment instead.
                submit_viewport(ui, shared, key, 0, true);
            }
            if let Some(challenge) = pending_challenge
                && LocalInstant::now() < challenge.deadline
            {
                if focused {
                    present_challenge_state(ui, shared, challenge);
                } else {
                    shared
                        .borrow_mut()
                        .sessions
                        .pending_challenges
                        .insert(key, challenge);
                }
            }
            if let cm_core::application::ApplicationSessionStatus::Failed(reason) = initial_status {
                fail_session(ui, shared, key, &session_failure_detail(reason));
            }
            let mut state = shared.borrow_mut();
            if !state
                .sessions
                .pending
                .values()
                .any(|action| matches!(action, SessionAction::Open { .. }))
            {
                let live: HashSet<_> = state
                    .sessions
                    .pane_groups
                    .values()
                    .flat_map(|group| group.panes.iter().copied())
                    .collect();
                state
                    .sessions
                    .pending_challenges
                    .retain(|key, _| live.contains(key));
                state.sessions.early_status.clear();
            }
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
        (
            SessionAction::Open {
                kind,
                saved_connection_id,
                placement,
                ..
            },
            Err(error),
        ) => {
            let another_open_pending = shared
                .borrow()
                .sessions
                .pending
                .values()
                .any(|action| matches!(action, SessionAction::Open { .. }));
            if !another_open_pending {
                let mut state = shared.borrow_mut();
                state.sessions.pending_challenges.clear();
                state.sessions.early_status.clear();
            }
            if let OpenPlacement::Replace { replacing, .. } = placement {
                if shared.borrow().sessions.view(replacing).is_some() {
                    fail_session(
                        ui,
                        shared,
                        replacing,
                        &format!("Session could not be opened: {error:?}"),
                    );
                } else {
                    super::push_toast(
                        ui,
                        shared,
                        &format!("Session could not be opened: {error:?}"),
                    );
                }
            } else if current_key(shared).is_none() && !another_open_pending {
                shared.borrow_mut().sessions.last_failed_open_target = saved_connection_id
                    .map(BrowserReconnectTarget::Saved)
                    .or_else(|| {
                        (kind == ConnectionKind::LocalTerminal)
                            .then_some(BrowserReconnectTarget::GatewayTerminal)
                    });
                ui.set_overlay_connecting(false);
                ui.set_overlay_error(true);
                ui.set_session_status("error".into());
                ui.set_error_reason("Session could not be opened".into());
                ui.set_error_detail(format!("{error:?}").into());
            } else {
                super::push_toast(
                    ui,
                    shared,
                    &format!("Session could not be opened: {error:?}"),
                );
            }
        }
        (SessionAction::CloseForReconnect(key), Ok(AppResult::SessionClosed))
        | (SessionAction::CloseForReconnect(key), Err(AppError::StaleSession))
            if shared.borrow().sessions.view(key).is_some() =>
        {
            super::browser_clipboard::retire(
                ui,
                shared,
                super::BrowserClipboardSessionKey {
                    session_id: key.id,
                    generation: key.generation,
                },
            );
            let _ = retire_surface(ui, shared, key);
        }
        (SessionAction::CloseForReconnect(_), _) => {}
        (SessionAction::Close(key), Ok(AppResult::SessionClosed))
            if shared.borrow().sessions.view(key).is_some() =>
        {
            super::browser_clipboard::retire(
                ui,
                shared,
                super::BrowserClipboardSessionKey {
                    session_id: key.id,
                    generation: key.generation,
                },
            );
            close_session_view(ui, shared, key);
        }
        (SessionAction::Close(key), Err(AppError::StaleSession))
            if shared.borrow().sessions.view(key).is_some() =>
        {
            super::browser_clipboard::retire(
                ui,
                shared,
                super::BrowserClipboardSessionKey {
                    session_id: key.id,
                    generation: key.generation,
                },
            );
            close_session_view(ui, shared, key);
        }
        (SessionAction::Close(key), other) if shared.borrow().sessions.view(key).is_some() => {
            super::push_toast(
                ui,
                shared,
                &format!("Session close did not complete: {other:?}"),
            );
            refresh_session_actions(ui, shared);
        }
        (SessionAction::Respond(key, challenge_id), Ok(AppResult::ChallengeResponded)) => {
            if shared.borrow().sessions.view(key).is_some()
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
        (
            SessionAction::TerminalSearch {
                key,
                search_id,
                kind,
            },
            result,
        ) => {
            handle_terminal_search_completion(ui, shared, request, key, search_id, kind, result);
        }
        (SessionAction::TerminalSearchViewport { key, navigation }, result) => {
            handle_search_viewport_completion(ui, shared, request, key, navigation, result);
        }
        (SessionAction::Input(key), Err(AppError::StaleSession))
        | (SessionAction::Resize(key, _), Err(AppError::StaleSession))
        | (SessionAction::Viewport(key, _), Err(AppError::StaleSession))
            if shared.borrow().sessions.view(key).is_some() =>
        {
            if reconnect_replace_pending(shared, key) {
                let _ = retire_surface(ui, shared, key);
            } else {
                close_session_view(ui, shared, key);
                super::push_toast(
                    ui,
                    shared,
                    "The session ended; its terminal surface was cleared.",
                );
            }
        }
        (SessionAction::Resize(key, size), Ok(AppResult::SessionResized { cols, rows }))
            if shared.borrow().sessions.view(key).is_some()
                && *cols == size.cols
                && *rows == size.rows
                && shared.borrow().sessions.view(key).is_some_and(|view| {
                    view.last_accepted_resize_request
                        .is_none_or(|accepted| request > accepted)
                }) =>
        {
            if let Some(view) = shared.borrow_mut().sessions.view_mut(key) {
                view.size = TerminalSize {
                    cols: *cols,
                    rows: *rows,
                };
                view.last_accepted_resize_request = Some(request);
            }
        }
        (SessionAction::Viewport(key, offset), Ok(AppResult::ViewportSet))
            if shared.borrow().sessions.view(key).is_some()
                && shared
                    .borrow()
                    .sessions
                    .view(key)
                    .is_some_and(|v| v.requested_viewport == offset) => {}
        (SessionAction::Input(key), Ok(AppResult::SessionInputAccepted { .. }))
            if shared.borrow().sessions.view(key).is_some() => {}
        (SessionAction::Resize(key, _), Ok(AppResult::SessionResized { .. }))
        | (SessionAction::Viewport(key, _), Ok(AppResult::ViewportSet))
        | (SessionAction::Input(key), Ok(AppResult::SessionInputAccepted { .. }))
            if shared.borrow().sessions.view(key).is_some() => {}
        (_, Err(error)) => {
            super::push_toast(ui, shared, &format!("Session request failed: {error:?}"))
        }
        _ => {}
    }
    if quick_connect_completed {
        refresh_session_actions(ui, shared);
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
            if *status != cm_core::application::ApplicationSessionStatus::Connected
                && shared
                    .borrow()
                    .sessions
                    .terminal_search
                    .target
                    .is_some_and(|target| target.key == key)
            {
                close_terminal_search(ui, shared);
            }
            if let cm_core::application::ApplicationSessionStatus::Failed(reason) = status {
                if shared.borrow().sessions.view(key).is_some() {
                    fail_session(ui, shared, key, &session_failure_detail(*reason));
                } else if shared
                    .borrow()
                    .sessions
                    .pending
                    .values()
                    .any(|a| matches!(a, SessionAction::Open { .. }))
                {
                    let mut state = shared.borrow_mut();
                    if state.sessions.early_status.len() < 8
                        || state.sessions.early_status.contains_key(&key)
                    {
                        state.sessions.early_status.insert(key, *status);
                    }
                }
                return true;
            }
            let mut state = shared.borrow_mut();
            let active = state
                .sessions
                .current
                .as_ref()
                .is_some_and(|view| view.key == key);
            let Some(view) = state.sessions.view_mut(key) else {
                if state
                    .sessions
                    .pending
                    .values()
                    .any(|a| matches!(a, SessionAction::Open { .. }))
                    && (state.sessions.early_status.len() < 8
                        || state.sessions.early_status.contains_key(&key))
                {
                    state.sessions.early_status.insert(key, *status);
                }
                return true;
            };
            if view.status == "error" {
                return true;
            }
            view.status = status_text(*status).to_owned();
            let index = state.sessions.tab_index_for_key(key);
            if let Some(model) = index.and_then(|index| ui.get_tabs().row_data(index)) {
                let mut row = model;
                row.status = status_text(*status).into();
                ui.get_tabs().set_row_data(index.unwrap(), row);
            }
            if active {
                ui.set_session_status(status_text(*status).into());
                ui.set_overlay_connecting(
                    *status == cm_core::application::ApplicationSessionStatus::Connecting,
                );
            }
            drop(state);
            sync_browser_pane_cells_in_place(ui, shared);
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
            let (live, opening, room) = {
                let state = shared.borrow();
                (
                    state
                        .sessions
                        .view(key)
                        .is_some_and(|view| view.status != "error"),
                    state
                        .sessions
                        .pending
                        .values()
                        .any(|action| matches!(action, SessionAction::Open { .. })),
                    state.sessions.pending_challenges.contains_key(&key)
                        || state.sessions.pending_challenges.len() < 8,
                )
            };
            if !(live || opening && room) {
                return true;
            }
            if live && current_key(shared) == Some(key) {
                show_challenge(ui, shared, challenge);
            } else {
                store_pending_challenge(shared, key, challenge);
            }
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
            clear_challenge_for(ui, shared, key, *challenge_id);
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
            if shared.borrow().sessions.view(key).is_some() {
                fail_session(ui, shared, key, &session_failure_detail(*reason));
            } else if shared
                .borrow()
                .sessions
                .pending
                .values()
                .any(|a| matches!(a, SessionAction::Open { .. }))
            {
                let mut state = shared.borrow_mut();
                if state.sessions.early_status.len() < 8
                    || state.sessions.early_status.contains_key(&key)
                {
                    state.sessions.early_status.insert(
                        key,
                        cm_core::application::ApplicationSessionStatus::Failed(*reason),
                    );
                }
            }
            true
        }
        _ => false,
    }
}

fn fail_session(ui: &AppWindow, shared: &SharedUiState, key: SessionKey, detail: &str) {
    let (matched, active, index) = {
        let mut state = shared.borrow_mut();
        let active = state
            .sessions
            .current
            .as_ref()
            .is_some_and(|view| view.key == key);
        let index = state.sessions.tab_index_for_key(key);
        let Some(view) = state.sessions.view_mut(key) else {
            return;
        };
        view.status = "error".to_owned();
        let matched = state
            .sessions
            .challenge
            .as_ref()
            .is_some_and(|challenge| challenge.session == key);
        state.sessions.pending_challenges.remove(&key);
        state.sessions.pressed_rdp_keys.remove(&key);
        state.sessions.rdp_input_batches.remove(&key);
        if state
            .sessions
            .rdp_pointer_capture
            .is_some_and(|capture| capture.key == key)
        {
            state.sessions.rdp_pointer_capture = None;
        }
        (matched, active, index)
    };
    if let Some(mut tab) = index.and_then(|index| ui.get_tabs().row_data(index)) {
        tab.status = "error".into();
        ui.get_tabs().set_row_data(index.unwrap(), tab);
    }
    if active {
        ui.set_session_status("error".into());
    }
    retire_surface(ui, shared, key);
    if active {
        ui.set_overlay_connecting(false);
        ui.set_overlay_error(true);
        ui.set_error_reason("Session failed".into());
        ui.set_error_detail(detail.into());
    }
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
    let key = SessionKey {
        id: dto.session_id,
        generation: dto.session_generation,
    };
    let state = ChallengeState {
        id: dto.challenge_id,
        session: key,
        deadline: LocalInstant::now() + LocalDuration::from_millis(u64::from(dto.remaining_ms)),
        kind: ui_kind,
        response_submitted: false,
        dto: dto.clone(),
        draft: Vec::new(),
    };
    if current_key(shared) != Some(key) {
        store_pending_challenge(shared, key, dto);
        return;
    }
    present_challenge_state(ui, shared, state);
}

fn present_challenge_state(ui: &AppWindow, shared: &SharedUiState, state: ChallengeState) {
    let dto = state.dto.clone();
    shared.borrow_mut().sessions.challenge = Some(state);
    clear_challenge_ui(ui);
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
                .enumerate()
                .map(|(index, text)| KbdPromptRow {
                    text: text.clone().into(),
                    echo: false,
                    value: shared
                        .borrow()
                        .sessions
                        .challenge
                        .as_ref()
                        .and_then(|challenge| challenge.draft.get(index))
                        .and_then(|secret| std::str::from_utf8(secret.expose()).ok())
                        .unwrap_or_default()
                        .into(),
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
        challenge.draft.clear();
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
    let expired_keys: Vec<_> = {
        let state = shared.borrow();
        state
            .sessions
            .pending_challenges
            .iter()
            .filter_map(|(key, challenge)| {
                (LocalInstant::now() >= challenge.deadline).then_some(*key)
            })
            .collect()
    };
    let mut state = shared.borrow_mut();
    for key in expired_keys {
        state.sessions.pending_challenges.remove(&key);
    }
    drop(state);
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
    clear_challenge_ui(ui);
}

fn clear_challenge_for(ui: &AppWindow, shared: &SharedUiState, key: SessionKey, id: ChallengeId) {
    let mut state = shared.borrow_mut();
    if state
        .sessions
        .challenge
        .as_ref()
        .is_some_and(|c| c.session == key && c.id == id)
    {
        state.sessions.challenge = None;
        drop(state);
        clear_challenge_ui(ui);
    } else if state
        .sessions
        .pending_challenges
        .get(&key)
        .is_some_and(|c| c.id == id)
    {
        state.sessions.pending_challenges.remove(&key);
    }
}

fn clear_challenge_ui(ui: &AppWindow) {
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

fn store_pending_challenge(
    shared: &SharedUiState,
    key: SessionKey,
    dto: &cm_core::application::ChallengeDto,
) {
    if dto.remaining_ms == 0 || dto.remaining_ms > cm_core::application::MAX_CHALLENGE_TTL_MS {
        return;
    }
    let kind = match &dto.kind {
        ChallengeKind::SshHost { .. } => ChallengeUiKind::SshHost,
        ChallengeKind::RdpCertificate { .. } => ChallengeUiKind::RdpCertificate,
        ChallengeKind::KeyboardInteractive(_) => ChallengeUiKind::KeyboardInteractive,
        _ => return,
    };
    let mut state = shared.borrow_mut();
    if !state.sessions.pending_challenges.contains_key(&key)
        && state.sessions.pending_challenges.len() >= 8
    {
        return;
    }
    state.sessions.pending_challenges.insert(
        key,
        ChallengeState {
            id: dto.challenge_id,
            session: key,
            deadline: LocalInstant::now() + LocalDuration::from_millis(u64::from(dto.remaining_ms)),
            kind,
            response_submitted: false,
            dto: dto.clone(),
            draft: Vec::new(),
        },
    );
}

fn activate_pending_challenge(ui: &AppWindow, shared: &SharedUiState, key: SessionKey) {
    let challenge = shared.borrow_mut().sessions.pending_challenges.remove(&key);
    if let Some(challenge) = challenge {
        if LocalInstant::now() < challenge.deadline {
            present_challenge_state(ui, shared, challenge);
        }
    } else {
        clear_challenge(ui, shared);
    }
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

pub(super) fn invalidate_rdp_geometry(shared: &SharedUiState) {
    let observer = shared.borrow().rdp_geometry_observer.clone();
    if let Some(observer) = observer {
        observer.invalidated();
    }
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

    #[test]
    fn accepted_browser_bootstrap_opens_quick_connect_with_clean_form_state() {
        use cm_core::application::{ApplicationControl, Capability};

        let observer = Rc::new(RecordingRdpPresentationObserver::default());
        let (ui, _app, shared) = rdp_test_ui(observer);
        {
            let mut state = shared.borrow_mut();
            let mut bootstrap = test_bootstrap_limits(4, 2);
            bootstrap.capabilities = vec![Capability::QuickConnectPassword];
            state.control = Some(ApplicationControl::ControlledByThisApplication);
            state.bootstrap = Some(bootstrap);
        }
        refresh_session_actions(&ui, &shared);
        assert!(ui.get_qc_password_connect_available());

        ui.set_qc_host("old.example".into());
        ui.set_qc_port("3390".into());
        ui.set_qc_username("old-user".into());
        ui.set_qc_secret("stale-secret".into());
        ui.set_qc_passphrase("stale-passphrase".into());
        ui.set_qc_rdp_domain("OLD".into());
        ui.set_qc_rdp_resolution("1600x900".into());
        ui.set_qc_kind(1);

        ui.invoke_quick_connect();

        assert!(ui.get_quick_connect_open());
        assert_eq!(ui.get_qc_kind(), 0);
        assert!(ui.get_qc_host().is_empty());
        assert_eq!(ui.get_qc_port().as_str(), "22");
        assert!(ui.get_qc_username().is_empty());
        assert!(ui.get_qc_secret().is_empty());
        assert!(ui.get_qc_passphrase().is_empty());
        assert!(ui.get_qc_rdp_domain().is_empty());
        assert_eq!(ui.get_qc_rdp_resolution().as_str(), "1280x720");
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

        fn paste_terminal_from_user_activation(
            &self,
            key: super::super::BrowserClipboardSessionKey,
        ) {
            self.calls.borrow_mut().push(("terminal-paste", key));
        }

        fn copy_from_user_activation(&self, key: super::super::BrowserClipboardSessionKey) {
            self.calls.borrow_mut().push(("copy", key));
        }

        fn copy_text_from_user_activation(
            &self,
            key: super::super::BrowserClipboardSessionKey,
            text: cm_core::Secret,
        ) {
            assert!(!text.expose().is_empty());
            self.calls.borrow_mut().push(("copy-text", key));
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

    fn install_test_view(shared: &SharedUiState, view: SessionView) {
        let key = view.key;
        let mut state = shared.borrow_mut();
        let row_id = i32::try_from(key.id.0).unwrap_or(1);
        state.sessions.current = Some(view);
        let _ = state.sessions.insert_single_tab(key, row_id);
    }

    fn test_bootstrap_limits(
        max_sessions: u8,
        max_rdp_sessions: u8,
    ) -> cm_core::application::BootstrapDto {
        use cm_core::application::{
            ApplicationControl, BundledFont, Capability, GatewayPreferences,
        };
        use cm_core::{AccentColor, Density, TerminalTheme, ThemeMode};
        cm_core::application::BootstrapDto {
            workspace_revision: cm_core::application::WorkspaceRevision(1),
            control: ApplicationControl::ControlledByThisApplication,
            capabilities: vec![Capability::Rdp],
            workspace: cm_core::application::WorkspaceDto {
                recovery_required: Box::new([]),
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
                max_sessions,
                max_rdp_sessions,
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
        ui.set_settings_confirm_close_active_tab(false);
        (ui, app, shared)
    }

    #[derive(Clone, Copy, Debug, PartialEq)]
    struct RecordedRdpGeometry {
        session_id: SessionId,
        generation: u64,
        x: f32,
        y: f32,
        width: f32,
        height: f32,
    }

    #[derive(Default)]
    struct RecordingRdpGeometryObserver {
        observations: RefCell<Vec<RecordedRdpGeometry>>,
        invalidations: RefCell<usize>,
    }

    impl super::super::RdpGeometryObserver for RecordingRdpGeometryObserver {
        fn observed(
            &self,
            session_id: SessionId,
            generation: u64,
            x: f32,
            y: f32,
            width: f32,
            height: f32,
        ) {
            self.observations.borrow_mut().push(RecordedRdpGeometry {
                session_id,
                generation,
                x,
                y,
                width,
                height,
            });
        }

        fn invalidated(&self) {
            *self.invalidations.borrow_mut() += 1;
        }

        fn retired(&self, _session_id: SessionId, _generation: u64) {
            *self.invalidations.borrow_mut() += 1;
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
            recovery_required: Box::new([]),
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
                color_label: 0,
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
            saved_connection_id: Some(ConnectionId::new(420)),
            rdp_resize_ready: true,
        }));
        assert!(handle_completion(ui, shared, request, &opened));
        SessionKey { id, generation }
    }

    #[test]
    fn browser_rdp_input_batches_preserve_transitions_while_admission_is_delayed() {
        let observer = Rc::new(RecordingRdpPresentationObserver::default());
        let (ui, app, shared) = rdp_test_ui(observer);
        {
            let mut state = shared.borrow_mut();
            state.control =
                Some(cm_core::application::ApplicationControl::ControlledByThisApplication);
            state.sessions.batch_rdp_inputs = true;
        }
        let key = open_test_rdp_session(&ui, &app, &shared, SessionId(1), 1);
        let weak = ui.as_weak();

        assert!(submit_rdp_events_for_key(
            &ui,
            &shared,
            key,
            vec![RdpInputEvent::MouseMove { x: 0, y: 0 }],
        ));
        super::super::events::drain_events_with_observer(app.as_ref(), &shared, &weak, None);
        let (request, _) = app.0.borrow_mut().take_command().unwrap();

        for x in 1..250 {
            assert!(submit_rdp_events_for_key(
                &ui,
                &shared,
                key,
                vec![RdpInputEvent::MouseMove { x, y: 1 }],
            ));
            super::super::events::drain_events_with_observer(app.as_ref(), &shared, &weak, None);
        }
        assert!(submit_rdp_events_for_key(
            &ui,
            &shared,
            key,
            vec![
                RdpInputEvent::MouseDown {
                    button: cm_core::RdpMouseButton::Left,
                    x: 249,
                    y: 1,
                },
                RdpInputEvent::KeyDown {
                    scancode: 30,
                    extended: false,
                },
            ],
        ));
        assert!(
            shared
                .borrow()
                .sessions
                .pressed_rdp_keys
                .get(&key)
                .is_some_and(|keys| keys.contains(&(30, false)))
        );
        assert!(submit_rdp_events_for_key(
            &ui,
            &shared,
            key,
            vec![RdpInputEvent::MouseMove { x: 255, y: 2 }],
        ));
        assert!(submit_rdp_events_for_key(
            &ui,
            &shared,
            key,
            vec![
                RdpInputEvent::KeyUp {
                    scancode: 30,
                    extended: false,
                },
                RdpInputEvent::MouseUp {
                    button: cm_core::RdpMouseButton::Left,
                    x: 255,
                    y: 2,
                },
            ],
        ));
        assert!(!shared.borrow().sessions.pressed_rdp_keys.contains_key(&key));
        assert!(app.0.borrow_mut().take_command().is_none());

        app.0
            .borrow_mut()
            .enqueue_completion(request, Ok(AppResult::SessionInputAccepted { sequence: 1 }))
            .unwrap();
        super::super::events::drain_events_with_observer(app.as_ref(), &shared, &weak, None);

        let (_, command) = app.0.borrow_mut().take_command().unwrap();
        let AppCommand::SessionInput {
            session_id,
            session_generation,
            input: cm_core::SessionInput::Rdp(events),
        } = command
        else {
            panic!("expected RDP input")
        };
        assert_eq!((session_id, session_generation), (key.id, key.generation));
        assert!(matches!(
            events.as_slice(),
            [
                RdpInputEvent::MouseMove { x: 249, y: 1 },
                RdpInputEvent::MouseDown { .. },
                RdpInputEvent::KeyDown { scancode: 30, .. },
                RdpInputEvent::MouseMove { x: 255, y: 2 },
                RdpInputEvent::KeyUp { scancode: 30, .. },
                RdpInputEvent::MouseUp { .. },
            ]
        ));
    }

    #[test]
    fn browser_rdp_batch_overflow_drops_normal_events_with_dedup_toast_but_accepts_releases() {
        let observer = Rc::new(RecordingRdpPresentationObserver::default());
        let (ui, app, shared) = rdp_test_ui(observer);
        {
            let mut state = shared.borrow_mut();
            state.control =
                Some(cm_core::application::ApplicationControl::ControlledByThisApplication);
            state.sessions.batch_rdp_inputs = true;
        }
        let key = open_test_rdp_session(&ui, &app, &shared, SessionId(2), 1);
        let weak = ui.as_weak();

        // Put one batch in flight so subsequent events queue up to the normal cap.
        assert!(submit_rdp_events_for_key(
            &ui,
            &shared,
            key,
            vec![RdpInputEvent::MouseMove { x: 1, y: 1 }],
        ));
        super::super::events::drain_events_with_observer(app.as_ref(), &shared, &weak, None);
        let (in_flight_req, _) = app.0.borrow_mut().take_command().unwrap();

        // Fill queued batch to MAX_RDP_INPUT_BATCH (128).
        for scancode in 1..=(MAX_RDP_INPUT_BATCH as u8 - 1) {
            assert!(submit_rdp_events_for_key(
                &ui,
                &shared,
                key,
                vec![RdpInputEvent::KeyDown {
                    scancode,
                    extended: false,
                }],
            ));
        }
        assert!(submit_rdp_events_for_key(
            &ui,
            &shared,
            key,
            vec![RdpInputEvent::MouseDown {
                button: cm_core::RdpMouseButton::Left,
                x: 10,
                y: 20,
            }],
        ));
        assert_eq!(
            shared.borrow().sessions.rdp_input_batches[&key]
                .queued
                .len(),
            MAX_RDP_INPUT_BATCH
        );

        // Further normal events are rejected with one deduplicated toast.
        assert!(!submit_rdp_events_for_key(
            &ui,
            &shared,
            key,
            vec![RdpInputEvent::KeyDown {
                scancode: 0x7e,
                extended: true,
            }],
        ));
        assert!(
            !shared
                .borrow()
                .sessions
                .pressed_rdp_keys
                .get(&key)
                .is_some_and(|keys| keys.contains(&(0x7e, true)))
        );
        assert_eq!(shared.borrow().toast_model.row_count(), 1);
        assert!(!submit_rdp_events_for_key(
            &ui,
            &shared,
            key,
            vec![RdpInputEvent::KeyDown {
                scancode: 0x7f,
                extended: true,
            }],
        ));
        assert_eq!(
            shared.borrow().toast_model.row_count(),
            1,
            "overflow toast must be deduplicated until flush"
        );
        assert!(!submit_rdp_events_for_key(
            &ui,
            &shared,
            key,
            vec![RdpInputEvent::MouseMove { x: 99, y: 99 }],
        ));

        // Balancing KeyUp and [MouseMove, MouseUp] release events still fit in
        // release headroom above MAX_RDP_INPUT_BATCH and clear held key state.
        assert!(submit_rdp_events_for_key(
            &ui,
            &shared,
            key,
            vec![RdpInputEvent::KeyUp {
                scancode: 1,
                extended: false,
            }],
        ));
        assert!(
            !shared
                .borrow()
                .sessions
                .pressed_rdp_keys
                .get(&key)
                .is_some_and(|keys| keys.contains(&(1, false)))
        );
        assert!(submit_rdp_events_for_key(
            &ui,
            &shared,
            key,
            crate::input::map_rdp_mouse_at(1, 2, 10, 20),
        ));
        assert_eq!(
            shared.borrow().sessions.rdp_input_batches[&key]
                .queued
                .len(),
            MAX_RDP_INPUT_BATCH + 3
        );

        // Release headroom remains strictly bounded by MAX_RDP_INPUT_BATCH_WITH_RELEASES.
        let remaining_headroom = MAX_RDP_INPUT_BATCH_WITH_RELEASES - (MAX_RDP_INPUT_BATCH + 3);
        let fill_releases = vec![
            RdpInputEvent::KeyUp {
                scancode: 2,
                extended: false,
            };
            remaining_headroom
        ];
        assert!(submit_rdp_events_for_key(&ui, &shared, key, fill_releases));
        assert!(!submit_rdp_events_for_key(
            &ui,
            &shared,
            key,
            vec![RdpInputEvent::KeyUp {
                scancode: 3,
                extended: false,
            }],
        ));

        // Once admission completes, the next tick flushes the batch including releases.
        app.0
            .borrow_mut()
            .enqueue_completion(
                in_flight_req,
                Ok(AppResult::SessionInputAccepted { sequence: 1 }),
            )
            .unwrap();
        super::super::events::drain_events_with_observer(app.as_ref(), &shared, &weak, None);

        let (_, command) = app.0.borrow_mut().take_command().unwrap();
        let AppCommand::SessionInput {
            input: cm_core::SessionInput::Rdp(events),
            ..
        } = command
        else {
            panic!("expected flushed RDP batch");
        };
        assert_eq!(events.len(), MAX_RDP_INPUT_BATCH_WITH_RELEASES);
        assert!(events.iter().any(|event| matches!(
            event,
            RdpInputEvent::KeyUp {
                scancode: 1,
                extended: false,
            }
        )));
        assert!(events.iter().any(|event| matches!(
            event,
            RdpInputEvent::MouseUp {
                button: cm_core::RdpMouseButton::Left,
                x: 10,
                y: 20,
            }
        )));
        assert!(!shared.borrow().sessions.rdp_input_batches[&key].overflow_reported);
    }

    #[test]
    fn rdp_pointer_release_failure_keeps_pointer_capture_until_accepted() {
        let observer = Rc::new(RecordingRdpPresentationObserver::default());
        let (ui, app, shared) = rdp_test_ui(observer);
        shared.borrow_mut().control =
            Some(cm_core::application::ApplicationControl::ControlledByThisApplication);
        let key = open_test_rdp_session(&ui, &app, &shared, SessionId(3), 1);
        handle_notification(
            &ui,
            &shared,
            &AppNotification::RdpFrame {
                session_id: key.id,
                session_generation: key.generation,
                frame: rdp_frame(2, 2, vec![0; 16]),
            },
        );

        ui.invoke_rdp_pointer(1, 1, 320.0, 240.0, 0, 640.0, 480.0);
        let (down_req, _) = app.0.borrow_mut().take_command().unwrap();
        let expected_capture = shared
            .borrow()
            .sessions
            .rdp_pointer_capture
            .expect("pointer press should establish capture");
        assert_eq!(expected_capture.key, key);
        assert_eq!(expected_capture.button, 1);

        // Fill mailbox so the release submission is rejected with QueueFull.
        let mut fillers = Vec::new();
        while let Ok(req) = app.submit(AppCommand::Bootstrap) {
            fillers.push(req);
        }

        ui.invoke_rdp_pointer(1, 2, 320.0, 240.0, 0, 640.0, 480.0);
        assert_eq!(
            shared.borrow().sessions.rdp_pointer_capture,
            Some(expected_capture),
            "rejected release must not clear rdp_pointer_capture"
        );

        // Free one mailbox slot and retry release; capture clears once accepted.
        let _ = app.0.borrow_mut().take_command();
        app.0
            .borrow_mut()
            .enqueue_completion(
                down_req,
                Ok(AppResult::SessionInputAccepted { sequence: 1 }),
            )
            .unwrap();
        let _ = app.try_recv();
        ui.invoke_rdp_pointer(1, 2, 320.0, 240.0, 0, 640.0, 480.0);
        assert_eq!(shared.borrow().sessions.rdp_pointer_capture, None);
    }

    #[test]
    fn select_session_tab_flushes_rdp_releases_and_respects_in_flight() {
        let observer = Rc::new(RecordingRdpPresentationObserver::default());
        let (ui, app, shared) = rdp_test_ui(observer);
        {
            let mut state = shared.borrow_mut();
            state.control =
                Some(cm_core::application::ApplicationControl::ControlledByThisApplication);
            state.bootstrap = Some(test_bootstrap_limits(8, 2));
            state.sessions.batch_rdp_inputs = true;
        }
        let a = open_test_rdp_session(&ui, &app, &shared, SessionId(41), 1);
        let b = open_test_rdp_session(&ui, &app, &shared, SessionId(42), 1);
        let weak = ui.as_weak();

        // Switch back to tab 0 (A) and establish held key + pointer capture.
        select_session_tab(&ui, &shared, 0);
        assert_eq!(current_key(&shared), Some(a));
        assert!(submit_rdp_events_for_key(
            &ui,
            &shared,
            a,
            vec![RdpInputEvent::KeyDown {
                scancode: 0x1e,
                extended: false,
            }],
        ));
        shared.borrow_mut().sessions.rdp_pointer_capture = Some(RdpPointerCapture {
            key: a,
            button: 1,
            last_point: (15, 25),
        });

        // Switching to tab 1 (B) releases and immediately flushes A's batch.
        select_session_tab(&ui, &shared, 1);
        assert_eq!(current_key(&shared), Some(b));
        assert!(!shared.borrow().sessions.pressed_rdp_keys.contains_key(&a));
        assert_eq!(shared.borrow().sessions.rdp_pointer_capture, None);
        let (first_flush_req, command) = app.0.borrow_mut().take_command().unwrap();
        let AppCommand::SessionInput {
            session_id,
            input: cm_core::SessionInput::Rdp(events),
            ..
        } = command
        else {
            panic!("expected flushed RDP release batch on tab switch");
        };
        assert_eq!(session_id, a.id);
        assert!(events.iter().any(|event| matches!(
            event,
            RdpInputEvent::KeyUp {
                scancode: 0x1e,
                extended: false,
            }
        )));
        assert!(events.iter().any(|event| matches!(
            event,
            RdpInputEvent::MouseUp {
                button: cm_core::RdpMouseButton::Left,
                x: 15,
                y: 25,
            }
        )));

        // Complete the first flush, switch back to A, put a batch in flight,
        // hold a key, then switch away: single-in-flight is respected and the
        // queued KeyUp flushes automatically when admission completes.
        app.0
            .borrow_mut()
            .enqueue_completion(
                first_flush_req,
                Ok(AppResult::SessionInputAccepted { sequence: 1 }),
            )
            .unwrap();
        super::super::events::drain_events_with_observer(app.as_ref(), &shared, &weak, None);

        select_session_tab(&ui, &shared, 0);
        assert!(submit_rdp_events_for_key(
            &ui,
            &shared,
            a,
            vec![RdpInputEvent::MouseMove { x: 5, y: 5 }],
        ));
        super::super::events::drain_events_with_observer(app.as_ref(), &shared, &weak, None);
        let (in_flight_req, _) = app.0.borrow_mut().take_command().unwrap();
        assert!(submit_rdp_events_for_key(
            &ui,
            &shared,
            a,
            vec![RdpInputEvent::KeyDown {
                scancode: 0x1f,
                extended: false,
            }],
        ));

        select_session_tab(&ui, &shared, 1);
        assert_eq!(current_key(&shared), Some(b));
        assert!(
            app.0.borrow_mut().take_command().is_none(),
            "tab switch must not send a second concurrent SessionInput while in_flight"
        );

        app.0
            .borrow_mut()
            .enqueue_completion(
                in_flight_req,
                Ok(AppResult::SessionInputAccepted { sequence: 2 }),
            )
            .unwrap();
        super::super::events::drain_events_with_observer(app.as_ref(), &shared, &weak, None);
        let (_, command) = app.0.borrow_mut().take_command().unwrap();
        assert!(matches!(
            command,
            AppCommand::SessionInput {
                session_id,
                input: cm_core::SessionInput::Rdp(events),
                ..
            } if session_id == a.id
                && events.iter().any(|event| matches!(
                    event,
                    RdpInputEvent::KeyUp {
                        scancode: 0x1f,
                        extended: false,
                    }
                ))
        ));
    }

    #[test]
    fn request_close_session_while_rdp_batch_in_flight_does_not_send_concurrent_input() {
        let observer = Rc::new(RecordingRdpPresentationObserver::default());
        let (ui, app, shared) = rdp_test_ui(observer);
        {
            let mut state = shared.borrow_mut();
            state.control =
                Some(cm_core::application::ApplicationControl::ControlledByThisApplication);
            state.sessions.batch_rdp_inputs = true;
        }
        let key = open_test_rdp_session(&ui, &app, &shared, SessionId(5), 1);
        let weak = ui.as_weak();

        assert!(submit_rdp_events_for_key(
            &ui,
            &shared,
            key,
            vec![RdpInputEvent::MouseMove { x: 1, y: 1 }],
        ));
        super::super::events::drain_events_with_observer(app.as_ref(), &shared, &weak, None);
        let (first_req, _) = app.0.borrow_mut().take_command().unwrap();

        // Queue another event while the first batch is still awaiting admission.
        assert!(submit_rdp_events_for_key(
            &ui,
            &shared,
            key,
            vec![RdpInputEvent::KeyDown {
                scancode: 0x1e,
                extended: false,
            }],
        ));

        request_close_session(&ui, &shared, key);
        assert!(
            app.0.borrow_mut().take_command().is_none(),
            "request_close_session must not bypass in_flight or close early"
        );
        assert_eq!(shared.borrow().toast_model.row_count(), 1);

        // Complete the first batch -> drain flushes the queued KeyDown + KeyUp batch.
        app.0
            .borrow_mut()
            .enqueue_completion(
                first_req,
                Ok(AppResult::SessionInputAccepted { sequence: 1 }),
            )
            .unwrap();
        super::super::events::drain_events_with_observer(app.as_ref(), &shared, &weak, None);
        let (second_req, command) = app.0.borrow_mut().take_command().unwrap();
        assert!(matches!(command, AppCommand::SessionInput { .. }));

        // Complete the second batch -> now close proceeds cleanly.
        app.0
            .borrow_mut()
            .enqueue_completion(
                second_req,
                Ok(AppResult::SessionInputAccepted { sequence: 2 }),
            )
            .unwrap();
        super::super::events::drain_events_with_observer(app.as_ref(), &shared, &weak, None);

        request_close_session(&ui, &shared, key);
        assert!(matches!(
            app.0.borrow_mut().take_command(),
            Some((_, AppCommand::CloseSession { session_id, .. })) if session_id == key.id
        ));
    }

    #[test]
    fn rdp_batch_queue_full_retry_preserves_queued_events_for_next_flush() {
        let observer = Rc::new(RecordingRdpPresentationObserver::default());
        let (ui, app, shared) = rdp_test_ui(observer);
        {
            let mut state = shared.borrow_mut();
            state.control =
                Some(cm_core::application::ApplicationControl::ControlledByThisApplication);
            state.sessions.batch_rdp_inputs = true;
        }
        let key = open_test_rdp_session(&ui, &app, &shared, SessionId(6), 1);
        let weak = ui.as_weak();

        let expected = vec![
            RdpInputEvent::MouseMove { x: 4, y: 5 },
            RdpInputEvent::KeyDown {
                scancode: 0x1e,
                extended: false,
            },
            RdpInputEvent::KeyUp {
                scancode: 0x1e,
                extended: false,
            },
        ];
        assert!(submit_rdp_events_for_key(
            &ui,
            &shared,
            key,
            expected.clone()
        ));

        // Exhaust mailbox capacity so flush hits SubmitError::QueueFull.
        let mut fillers = Vec::new();
        while let Ok(req) = app.submit(AppCommand::Bootstrap) {
            fillers.push(req);
        }
        while app.0.borrow_mut().take_command().is_some() {}

        super::super::events::drain_events_with_observer(app.as_ref(), &shared, &weak, None);
        {
            let state = shared.borrow();
            let batch = state
                .sessions
                .rdp_input_batches
                .get(&key)
                .expect("QueueFull must preserve queued batch");
            assert!(matches!(
                batch.queued.as_slice(),
                [
                    RdpInputEvent::MouseMove { x: 4, y: 5 },
                    RdpInputEvent::KeyDown {
                        scancode: 0x1e,
                        extended: false,
                    },
                    RdpInputEvent::KeyUp {
                        scancode: 0x1e,
                        extended: false,
                    },
                ]
            ));
            assert!(batch.in_flight.is_none());
            assert!(!batch.submitting);
            assert_eq!(state.toast_model.row_count(), 0);
        }

        // Complete one filler to free capacity, then drain again.
        let freed = fillers.pop().unwrap();
        app.0
            .borrow_mut()
            .enqueue_completion(freed, Err(AppError::NotController))
            .unwrap();
        let _ = app.try_recv();

        super::super::events::drain_events_with_observer(app.as_ref(), &shared, &weak, None);
        let (_, command) = app.0.borrow_mut().take_command().unwrap();
        let AppCommand::SessionInput {
            input: cm_core::SessionInput::Rdp(events),
            ..
        } = command
        else {
            panic!("expected retried RDP input batch");
        };
        assert!(matches!(
            events.as_slice(),
            [
                RdpInputEvent::MouseMove { x: 4, y: 5 },
                RdpInputEvent::KeyDown {
                    scancode: 0x1e,
                    extended: false,
                },
                RdpInputEvent::KeyUp {
                    scancode: 0x1e,
                    extended: false,
                },
            ]
        ));
    }

    #[test]
    fn flush_rdp_input_batch_drops_refcell_borrow_for_reentrant_submit_and_clear() {
        enum ReentrantHook {
            EnqueueAndFlush {
                ui: slint::Weak<AppWindow>,
                shared: SharedUiState,
                key: SessionKey,
            },
            ClearInput {
                shared: SharedUiState,
            },
        }

        struct ReentrantApplication {
            inner: TestApplication,
            hook: RefCell<Option<ReentrantHook>>,
        }

        impl Application for ReentrantApplication {
            fn submit(&self, command: AppCommand) -> Result<RequestId, SubmitError> {
                let req = self.inner.submit(command)?;
                if let Some(hook) = self.hook.borrow_mut().take() {
                    match hook {
                        ReentrantHook::EnqueueAndFlush { ui, shared, key } => {
                            let ui = ui.upgrade().expect("AppWindow alive");
                            assert!(submit_rdp_events_for_key(
                                &ui,
                                &shared,
                                key,
                                vec![RdpInputEvent::MouseMove { x: 99, y: 88 }],
                            ));
                            assert!(
                                !flush_rdp_input_batch(&ui, &shared, key),
                                "re-entrant flush must be blocked while submitting"
                            );
                        }
                        ReentrantHook::ClearInput { shared } => {
                            shared.borrow_mut().sessions.clear_rdp_input();
                        }
                    }
                }
                Ok(req)
            }

            fn try_recv(&self) -> Option<AppEvent> {
                self.inner.try_recv()
            }
        }

        let observer = Rc::new(RecordingRdpPresentationObserver::default());
        let (ui, _, shared) = rdp_test_ui(observer);
        let reentrant_app = Rc::new(ReentrantApplication {
            inner: TestApplication::default(),
            hook: RefCell::new(None),
        });
        {
            let mut state = shared.borrow_mut();
            state.application = reentrant_app.clone();
            state.control =
                Some(cm_core::application::ApplicationControl::ControlledByThisApplication);
            state.sessions.batch_rdp_inputs = true;
        }
        let key = open_test_rdp_session(&ui, &reentrant_app.inner, &shared, SessionId(7), 1);
        let weak = ui.as_weak();

        // Scenario A: re-entrant enqueue + flush during submit must not panic
        // and must preserve the newly enqueued MouseMove for the next flush.
        assert!(submit_rdp_events_for_key(
            &ui,
            &shared,
            key,
            vec![RdpInputEvent::MouseMove { x: 10, y: 20 }],
        ));
        *reentrant_app.hook.borrow_mut() = Some(ReentrantHook::EnqueueAndFlush {
            ui: weak.clone(),
            shared: shared.clone(),
            key,
        });
        super::super::events::drain_events_with_observer(
            reentrant_app.as_ref(),
            &shared,
            &weak,
            None,
        );
        let (first_req, first_cmd) = reentrant_app.inner.0.borrow_mut().take_command().unwrap();
        assert!(matches!(
            first_cmd,
            AppCommand::SessionInput {
                input: cm_core::SessionInput::Rdp(events),
                ..
            } if matches!(events.as_slice(), [RdpInputEvent::MouseMove { x: 10, y: 20 }])
        ));
        assert!(reentrant_app.inner.0.borrow_mut().take_command().is_none());
        assert!(matches!(
            shared.borrow().sessions.rdp_input_batches[&key]
                .queued
                .as_slice(),
            [RdpInputEvent::MouseMove { x: 99, y: 88 }]
        ));

        // Scenario B: re-entrant clear_rdp_input during submit must not panic
        // when the batch entry is absent after submit returns.
        *reentrant_app.hook.borrow_mut() = Some(ReentrantHook::ClearInput {
            shared: shared.clone(),
        });
        reentrant_app
            .inner
            .0
            .borrow_mut()
            .enqueue_completion(
                first_req,
                Ok(AppResult::SessionInputAccepted { sequence: 1 }),
            )
            .unwrap();
        super::super::events::drain_events_with_observer(
            reentrant_app.as_ref(),
            &shared,
            &weak,
            None,
        );
        let (_, second_cmd) = reentrant_app.inner.0.borrow_mut().take_command().unwrap();
        assert!(matches!(
            second_cmd,
            AppCommand::SessionInput {
                input: cm_core::SessionInput::Rdp(events),
                ..
            } if matches!(events.as_slice(), [RdpInputEvent::MouseMove { x: 99, y: 88 }])
        ));
        assert!(shared.borrow().sessions.rdp_input_batches.is_empty());
    }

    #[test]
    fn authority_loss_and_fail_session_clear_rdp_batches_keys_and_capture() {
        let observer = Rc::new(RecordingRdpPresentationObserver::default());
        let (ui, app, shared) = rdp_test_ui(observer);
        {
            let mut state = shared.borrow_mut();
            state.bootstrap = Some(test_bootstrap_limits(8, 2));
            state.control =
                Some(cm_core::application::ApplicationControl::ControlledByThisApplication);
            state.sessions.batch_rdp_inputs = true;
        }
        ui.set_workspace_writable(true);
        let key_a = open_test_rdp_session(&ui, &app, &shared, SessionId(81), 1);
        let key_b = open_test_rdp_session(&ui, &app, &shared, SessionId(82), 1);
        let weak = ui.as_weak();

        let seed_rdp_input = |key: SessionKey| {
            assert!(submit_rdp_events_for_key(
                &ui,
                &shared,
                key,
                vec![RdpInputEvent::KeyDown {
                    scancode: 0x1e,
                    extended: false,
                }],
            ));
            shared.borrow_mut().sessions.rdp_pointer_capture = Some(RdpPointerCapture {
                key,
                button: 1,
                last_point: (12, 34),
            });
        };

        // 1. sessions::handle_completion on Err(AppError::NotController)
        seed_rdp_input(key_a);
        super::super::events::drain_events_with_observer(app.as_ref(), &shared, &weak, None);
        let (in_flight_req, _) = app.0.borrow_mut().take_command().unwrap();
        assert!(submit_rdp_events_for_key(
            &ui,
            &shared,
            key_a,
            vec![RdpInputEvent::KeyDown {
                scancode: 0x1f,
                extended: false,
            }],
        ));
        super::super::events::handle_completion(
            &ui,
            &shared,
            in_flight_req,
            Err(AppError::NotController),
            None,
        );
        {
            let state = shared.borrow();
            assert_eq!(
                state.control,
                Some(cm_core::application::ApplicationControl::ReadOnlyOtherApplication)
            );
            assert!(!ui.get_workspace_writable());
            assert!(state.sessions.rdp_input_batches.is_empty());
            assert!(state.sessions.pressed_rdp_keys.is_empty());
            assert!(state.sessions.rdp_pointer_capture.is_none());
        }

        // 2. events::handle_action on Err(AppError::NotController)
        {
            let mut state = shared.borrow_mut();
            state.control =
                Some(cm_core::application::ApplicationControl::ControlledByThisApplication);
            ui.set_workspace_writable(true);
        }
        seed_rdp_input(key_a);
        let action_req = super::super::submit(
            &ui,
            &shared,
            AppCommand::ListWorkspace,
            super::super::PendingUiAction::RefreshWorkspace,
        )
        .unwrap();
        let _ = app.0.borrow_mut().take_command();
        super::super::events::handle_completion(
            &ui,
            &shared,
            action_req,
            Err(AppError::NotController),
            None,
        );
        {
            let state = shared.borrow();
            assert_eq!(
                state.control,
                Some(cm_core::application::ApplicationControl::ReadOnlyOtherApplication)
            );
            assert!(state.sessions.rdp_input_batches.is_empty());
            assert!(state.sessions.pressed_rdp_keys.is_empty());
            assert!(state.sessions.rdp_pointer_capture.is_none());
        }

        // 3. fail_session clears only the failed session's RDP input state
        {
            let mut state = shared.borrow_mut();
            state.control =
                Some(cm_core::application::ApplicationControl::ControlledByThisApplication);
            ui.set_workspace_writable(true);
        }
        seed_rdp_input(key_b);
        seed_rdp_input(key_a);
        fail_session(&ui, &shared, key_a, "connection dropped");
        {
            let state = shared.borrow();
            assert!(!state.sessions.rdp_input_batches.contains_key(&key_a));
            assert!(!state.sessions.pressed_rdp_keys.contains_key(&key_a));
            assert!(state.sessions.rdp_pointer_capture.is_none());
            assert!(state.sessions.rdp_input_batches.contains_key(&key_b));
            assert!(state.sessions.pressed_rdp_keys.contains_key(&key_b));
        }

        // 4. sessions::handle_completion on Err(AppError::StaleEpoch)
        super::super::events::drain_events_with_observer(app.as_ref(), &shared, &weak, None);
        let (stale_req, _) = app.0.borrow_mut().take_command().unwrap();
        seed_rdp_input(key_b);
        super::super::events::handle_completion(
            &ui,
            &shared,
            stale_req,
            Err(AppError::StaleEpoch),
            None,
        );
        {
            let state = shared.borrow();
            assert!(state.authority_latched_closed);
            assert_eq!(state.control, None);
            assert!(!ui.get_workspace_writable());
            assert!(state.sessions.rdp_input_batches.is_empty());
            assert!(state.sessions.pressed_rdp_keys.is_empty());
            assert!(state.sessions.rdp_pointer_capture.is_none());
        }

        // 5. events::handle_action on Err(AppError::StaleEpoch)
        {
            let mut state = shared.borrow_mut();
            state.authority_latched_closed = false;
            state.control =
                Some(cm_core::application::ApplicationControl::ControlledByThisApplication);
            ui.set_workspace_writable(true);
        }
        seed_rdp_input(key_b);
        let stale_action_req = super::super::submit(
            &ui,
            &shared,
            AppCommand::ListWorkspace,
            super::super::PendingUiAction::RefreshWorkspace,
        )
        .unwrap();
        let _ = app.0.borrow_mut().take_command();
        super::super::events::handle_completion(
            &ui,
            &shared,
            stale_action_req,
            Err(AppError::StaleEpoch),
            None,
        );
        {
            let state = shared.borrow();
            assert!(state.authority_latched_closed);
            assert_eq!(state.control, None);
            assert!(state.sessions.rdp_input_batches.is_empty());
            assert!(state.sessions.pressed_rdp_keys.is_empty());
            assert!(state.sessions.rdp_pointer_capture.is_none());
        }
    }

    fn open_test_ssh_session(
        ui: &AppWindow,
        app: &TestApplication,
        shared: &SharedUiState,
        id: SessionId,
        generation: u64,
    ) -> SessionKey {
        let connection = cm_core::Connection::new(
            ConnectionId::new(421),
            None,
            "Qualification SSH".into(),
            ConnectionKind::Ssh,
            cm_core::ConnectionSettings::Ssh(cm_core::SshSettings::new(
                "127.0.0.1",
                22,
                "tester",
                cm_core::SshAuthMethod::Password,
            )),
            None,
            0,
            0,
            0,
        )
        .unwrap();
        shared.borrow_mut().workspace = Some(cm_core::application::WorkspaceDto {
            recovery_required: Box::new([]),
            revision: cm_core::application::WorkspaceRevision(1),
            connections: vec![connection],
            groups: vec![],
            credentials: vec![],
            credential_folders: vec![],
        });
        ui.set_connections(ModelRc::from(Rc::new(VecModel::from(vec![
            crate::ConnRow {
                id: "421".into(),
                label: "Qualification SSH".into(),
                host: "tester@127.0.0.1:22".into(),
                kind: "SSH".into(),
                status: "".into(),
                is_group: false,
                expanded: false,
                selected: false,
                depth: 0,
                color_label: 0,
            },
        ]))));
        ui.invoke_row_activated(0);
        let (request, command) = app
            .0
            .borrow_mut()
            .take_command()
            .expect("SSH row submits OpenSession");
        assert!(
            matches!(command, AppCommand::OpenSession { target: SessionTarget::Saved(id), .. } if id == ConnectionId::new(421))
        );
        let opened = Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
            id,
            generation,
            kind: ConnectionKind::Ssh,
            status: cm_core::application::ApplicationSessionStatus::Connected,
            saved_connection_id: Some(ConnectionId::new(421)),
            rdp_resize_ready: false,
        }));
        assert!(handle_completion(ui, shared, request, &opened));
        assert!(matches!(
            app.0.borrow_mut().take_command().expect("initial SSH viewport request").1,
            AppCommand::SetViewport { session_id, session_generation, offset: 0 }
                if session_id == id && session_generation == generation
        ));
        SessionKey { id, generation }
    }

    fn terminal_search_test_context(
        id: SessionId,
        generation: u64,
    ) -> (AppWindow, Rc<TestApplication>, SharedUiState, SessionKey) {
        let observer = Rc::new(RecordingRdpPresentationObserver::default());
        let (ui, app, shared) = rdp_test_ui(observer);
        let mut bootstrap = test_bootstrap_limits(8, 2);
        bootstrap.capabilities = vec![cm_core::application::Capability::Search];
        shared.borrow_mut().bootstrap = Some(bootstrap);
        let key = open_test_ssh_session(&ui, &app, &shared, id, generation);
        let surface = terminal_search_surface(20, 10);
        handle_notification(
            &ui,
            &shared,
            &AppNotification::TerminalSurface {
                session_id: key.id,
                session_generation: key.generation,
                surface: surface.clone(),
            },
        );
        (ui, app, shared, key)
    }

    #[test]
    fn closing_middle_and_last_tabs_selects_the_correct_survivor() {
        let observer = Rc::new(RecordingRdpPresentationObserver::default());
        let (ui, app, shared) = rdp_test_ui(observer);
        let geometry = Rc::new(RecordingRdpGeometryObserver::default());
        {
            let mut state = shared.borrow_mut();
            state.bootstrap = Some(test_bootstrap_limits(8, 2));
            state.rdp_geometry_observer = Some(geometry.clone());
            state.control =
                Some(cm_core::application::ApplicationControl::ControlledByThisApplication);
            state.authority_observed = true;
        }
        let a = open_test_rdp_session(&ui, &app, &shared, SessionId(801), 1);
        let b = open_test_rdp_session(&ui, &app, &shared, SessionId(802), 1);
        let c = open_test_ssh_session(&ui, &app, &shared, SessionId(803), 1);
        select_session_tab(&ui, &shared, 1);
        assert_eq!(current_key(&shared), Some(b));
        ui.invoke_rdp_surface_geometry_changed(
            b.id.0.to_string().into(),
            b.generation.to_string().into(),
            10.0,
            20.0,
            800.0,
            600.0,
        );
        assert_eq!(geometry.observations.borrow().len(), 1);
        let invalidations_before_switch = *geometry.invalidations.borrow();
        select_session_tab(&ui, &shared, 2);
        assert_eq!(current_key(&shared), Some(c));
        assert!(*geometry.invalidations.borrow() > invalidations_before_switch);
        select_session_tab(&ui, &shared, 1);
        assert_eq!(current_key(&shared), Some(b));

        ui.invoke_close_tab(1);
        let (request, command) = app.0.borrow_mut().take_command().expect("middle close");
        assert!(
            matches!(command, AppCommand::CloseSession { session_id, .. } if session_id == b.id)
        );
        assert!(handle_completion(
            &ui,
            &shared,
            request,
            &Ok(AppResult::SessionClosed)
        ));
        assert_eq!(current_key(&shared), Some(c));
        assert_eq!(ui.get_active_tab(), 1);

        ui.invoke_close_tab(1);
        let (request, command) = app.0.borrow_mut().take_command().expect("last close");
        assert!(
            matches!(command, AppCommand::CloseSession { session_id, .. } if session_id == c.id)
        );
        assert!(handle_completion(
            &ui,
            &shared,
            request,
            &Ok(AppResult::SessionClosed)
        ));
        assert_eq!(current_key(&shared), Some(a));
        assert_eq!(ui.get_active_tab(), 0);
    }

    #[test]
    fn saved_connection_split_attaches_exact_session_and_disconnect_keeps_sibling() {
        let observer = Rc::new(RecordingRdpPresentationObserver::default());
        let (ui, app, shared) = rdp_test_ui(observer);
        shared.borrow_mut().bootstrap = Some(test_bootstrap_limits(8, 2));
        let first = open_test_ssh_session(&ui, &app, &shared, SessionId(821), 3);
        let group_id = shared.borrow().sessions.group_for_key(first).unwrap();
        let row_id = shared.borrow().sessions.pane_groups[&group_id].row_id;

        ui.invoke_connect_in_split_row("421".into());
        let (open_request, command) = app
            .0
            .borrow_mut()
            .take_command()
            .expect("split open request");
        assert!(matches!(command,
            AppCommand::OpenSession { target: SessionTarget::Saved(id), .. }
                if id == ConnectionId::new(421)));
        let placement = match shared.borrow().sessions.pending.get(&open_request).unwrap() {
            SessionAction::Open { placement, .. } => *placement,
            _ => panic!("request is an open"),
        };
        assert!(
            matches!(placement, OpenPlacement::Split { group, tab_row_id, anchor, .. }
            if group == group_id && tab_row_id == row_id && anchor == first)
        );
        assert_eq!(
            shared.borrow().sessions.pane_groups[&group_id].panes,
            vec![first]
        );

        let second = SessionKey {
            id: SessionId(822),
            generation: 4,
        };
        assert!(handle_completion(
            &ui,
            &shared,
            open_request,
            &Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                id: second.id,
                generation: second.generation,
                kind: ConnectionKind::Ssh,
                status: cm_core::application::ApplicationSessionStatus::Connected,
                saved_connection_id: None,
                rdp_resize_ready: false,
            },))
        ));
        assert!(matches!(app.0.borrow_mut().take_command().unwrap().1,
            AppCommand::SetViewport { session_id, session_generation, offset: 0 }
                if session_id == second.id && session_generation == second.generation));
        assert_eq!(ui.get_tabs().row_count(), 1);
        assert_eq!(ui.get_tabs().row_data(0).unwrap().pane_count, 2);
        assert_eq!(ui.get_pane_cells().row_count(), 2);
        assert_eq!(current_key(&shared), Some(second));

        ui.invoke_pane_disconnect(0);
        let (close_request, command) = app
            .0
            .borrow_mut()
            .take_command()
            .expect("pane close request");
        assert!(
            matches!(command, AppCommand::CloseSession { session_id, session_generation }
            if session_id == first.id && session_generation == first.generation)
        );
        assert!(handle_completion(
            &ui,
            &shared,
            close_request,
            &Ok(AppResult::SessionClosed)
        ));
        assert_eq!(ui.get_tabs().row_count(), 1);
        assert_eq!(ui.get_tabs().row_data(0).unwrap().pane_count, 1);
        assert_eq!(ui.get_pane_cells().row_count(), 0);
        assert_eq!(current_key(&shared), Some(second));
        assert!(shared.borrow().sessions.view(first).is_none());
    }

    #[test]
    fn browser_split_terminal_cursor_renders_solid_when_focused_and_hollow_when_unfocused() {
        let observer = Rc::new(RecordingRdpPresentationObserver::default());
        let (ui, app, shared) = rdp_test_ui(observer);
        shared.borrow_mut().bootstrap = Some(test_bootstrap_limits(8, 2));
        let first = open_test_ssh_session(&ui, &app, &shared, SessionId(831), 1);

        // Publish a 2x1 snapshot whose block cursor sits on col 1, row 0.
        handle_notification(
            &ui,
            &shared,
            &AppNotification::TerminalSurface {
                session_id: first.id,
                session_generation: first.generation,
                surface: snapshot("a"),
            },
        );
        assert!(shared.borrow().sessions.is_pane_focused(first));

        let cursor_is_solid = |key: SessionKey| -> (bool, bool) {
            let state = shared.borrow();
            let view = state.sessions.view(key).expect("session view");
            let metrics = view.renderer.cell_metrics();
            let cw = metrics.cell_w;
            let ch = metrics.cell_h;
            let theme_cursor = crate::terminal_renderer::TerminalTheme::dark().cursor;
            let img = view.frame.as_ref().expect("rendered frame").image.clone();
            let buf = img.to_rgba8().expect("rgba8 buffer");
            let px = |x: u32, y: u32| -> (u8, u8, u8) {
                let p = buf.as_slice()[(y * buf.width() + x) as usize];
                (p.r, p.g, p.b)
            };
            // Cursor sits on col 1, row 0.
            let x0 = cw;
            let border = px(x0, 0) == theme_cursor && px(x0 + cw - 1, ch - 1) == theme_cursor;
            let interior = px(x0 + cw / 2, ch / 2) == theme_cursor;
            (border, interior)
        };

        assert_eq!(
            cursor_is_solid(first),
            (true, true),
            "single-pane terminal cursor must be solid"
        );

        // Open a second terminal pane via Connect in split; focus transfers to pane 1
        // and pane 0 must repaint immediately with a hollow outline cursor.
        ui.invoke_connect_in_split_row("421".into());
        let (open_request, _) = app
            .0
            .borrow_mut()
            .take_command()
            .expect("split open request");
        let second = SessionKey {
            id: SessionId(832),
            generation: 2,
        };
        assert!(handle_completion(
            &ui,
            &shared,
            open_request,
            &Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                id: second.id,
                generation: second.generation,
                kind: ConnectionKind::Ssh,
                status: cm_core::application::ApplicationSessionStatus::Connected,
                saved_connection_id: None,
                rdp_resize_ready: false,
            }))
        ));
        let _ = app.0.borrow_mut().take_command();
        assert!(!shared.borrow().sessions.is_pane_focused(first));
        assert!(shared.borrow().sessions.is_pane_focused(second));
        assert_eq!(
            cursor_is_solid(first),
            (true, false),
            "outgoing pane must repaint with a hollow outline cursor on split focus transfer"
        );

        // Publish a snapshot for the focused second pane: its cursor renders solid.
        handle_notification(
            &ui,
            &shared,
            &AppNotification::TerminalSurface {
                session_id: second.id,
                session_generation: second.generation,
                surface: snapshot("b"),
            },
        );
        assert_eq!(
            cursor_is_solid(second),
            (true, true),
            "focused split pane must render a solid cursor"
        );
        assert_eq!(
            cursor_is_solid(first),
            (true, false),
            "unfocused split pane must keep a hollow outline cursor"
        );

        // Focus pane 0 via on_pane_focused: outgoing pane 1 turns hollow and
        // incoming pane 0 turns solid.
        ui.invoke_pane_focused(0);
        assert!(shared.borrow().sessions.is_pane_focused(first));
        assert!(!shared.borrow().sessions.is_pane_focused(second));
        assert_eq!(
            cursor_is_solid(first),
            (true, true),
            "incoming pane must repaint to a solid cursor on pane focus change"
        );
        assert_eq!(
            cursor_is_solid(second),
            (true, false),
            "outgoing pane must repaint to a hollow outline cursor on pane focus change"
        );

        // Closing pane 0 promotes pane 1 back to single-pane and repaints it solid.
        ui.invoke_pane_disconnect(0);
        let (close_request, _) = app.0.borrow_mut().take_command().expect("close request");
        assert!(handle_completion(
            &ui,
            &shared,
            close_request,
            &Ok(AppResult::SessionClosed)
        ));
        assert!(shared.borrow().sessions.is_pane_focused(second));
        assert_eq!(
            cursor_is_solid(second),
            (true, true),
            "remaining pane must repaint to a solid cursor when split collapses"
        );
    }

    #[test]
    fn early_status_and_challenge_attach_only_to_opened_exact_generation() {
        let observer = Rc::new(RecordingRdpPresentationObserver::default());
        let (ui, app, shared) = rdp_test_ui(observer);
        let request = app.submit(AppCommand::Bootstrap).unwrap();
        app.0.borrow_mut().take_command();
        shared.borrow_mut().sessions.pending.insert(
            request,
            SessionAction::Open {
                title: "Early RDP".into(),
                kind: ConnectionKind::Rdp,
                saved_connection_id: None,
                placement: OpenPlacement::NewTab,
            },
        );
        let key = SessionKey {
            id: SessionId(811),
            generation: 7,
        };
        assert!(handle_notification(
            &ui,
            &shared,
            &AppNotification::SessionChanged {
                session_id: key.id,
                session_generation: key.generation,
                status: cm_core::application::ApplicationSessionStatus::Connected,
            },
        ));
        let challenge_id = ChallengeId(812);
        assert!(handle_notification(
            &ui,
            &shared,
            &AppNotification::ChallengeIssued {
                challenge: cm_core::application::ChallengeDto {
                    challenge_id,
                    session_id: key.id,
                    session_generation: key.generation,
                    remaining_ms: 20_000,
                    kind: ChallengeKind::RdpCertificate {
                        host: "early.example.test:3389".into(),
                        fingerprint: "sha256:early".into(),
                        changed: false,
                    },
                },
            },
        ));
        assert_eq!(shared.borrow().sessions.pending_challenges.len(), 1);

        let opened = Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
            id: key.id,
            generation: key.generation,
            kind: ConnectionKind::Rdp,
            status: cm_core::application::ApplicationSessionStatus::Connecting,
            saved_connection_id: None,
            rdp_resize_ready: true,
        }));
        assert!(handle_completion(&ui, &shared, request, &opened));
        assert_eq!(current_key(&shared), Some(key));
        assert_eq!(
            shared.borrow().sessions.view(key).unwrap().status,
            "connected"
        );
        assert!(ui.get_cert_dialog_open());
        assert_eq!(
            shared
                .borrow()
                .sessions
                .challenge
                .as_ref()
                .map(|challenge| challenge.id),
            Some(challenge_id),
        );
    }

    #[test]
    fn rejected_rdp_release_keeps_held_state_and_blocks_close() {
        let observer = Rc::new(RecordingRdpPresentationObserver::default());
        let (ui, app, shared) = rdp_test_ui(observer);
        let key = open_test_rdp_session(&ui, &app, &shared, SessionId(821), 1);
        shared
            .borrow_mut()
            .sessions
            .pressed_rdp_keys
            .entry(key)
            .or_default()
            .insert((0x1e, false));
        let capture = RdpPointerCapture {
            key,
            button: 1,
            last_point: (12, 34),
        };
        shared.borrow_mut().sessions.rdp_pointer_capture = Some(capture);
        while app.submit(AppCommand::Bootstrap).is_ok() {}

        ui.invoke_close_tab(0);
        assert!(
            shared
                .borrow()
                .sessions
                .pressed_rdp_keys
                .get(&key)
                .is_some_and(|keys| keys.contains(&(0x1e, false)))
        );
        assert_eq!(shared.borrow().sessions.rdp_pointer_capture, Some(capture));
        while let Some((_, command)) = app.0.borrow_mut().take_command() {
            assert!(
                !matches!(command, AppCommand::CloseSession { .. }),
                "close must wait for admitted release"
            );
        }
    }

    #[test]
    fn inactive_challenge_and_keyboard_draft_survive_tab_switches() {
        let observer = Rc::new(RecordingRdpPresentationObserver::default());
        let (ui, app, shared) = rdp_test_ui(observer);
        shared.borrow_mut().bootstrap = Some(test_bootstrap_limits(8, 2));
        let a = open_test_rdp_session(&ui, &app, &shared, SessionId(831), 1);
        let b = open_test_rdp_session(&ui, &app, &shared, SessionId(832), 1);
        select_session_tab(&ui, &shared, 0);
        let challenge_id = ChallengeId(833);
        handle_notification(
            &ui,
            &shared,
            &AppNotification::ChallengeIssued {
                challenge: cm_core::application::ChallengeDto {
                    challenge_id,
                    session_id: b.id,
                    session_generation: b.generation,
                    remaining_ms: 20_000,
                    kind: ChallengeKind::KeyboardInteractive(vec!["Code".into()]),
                },
            },
        );
        assert!(
            !ui.get_kbd_open(),
            "inactive tab challenge does not steal focus"
        );
        select_session_tab(&ui, &shared, 1);
        assert!(ui.get_kbd_open());
        ui.invoke_kbd_answer_edited(0, "123456".into());
        select_session_tab(&ui, &shared, 0);
        select_session_tab(&ui, &shared, 1);
        assert_eq!(
            ui.get_kbd_prompts().row_data(0).unwrap().value.as_str(),
            "123456"
        );

        handle_notification(
            &ui,
            &shared,
            &AppNotification::ChallengeCancelled {
                session_id: b.id,
                session_generation: b.generation,
                challenge_id: ChallengeId(999),
            },
        );
        assert!(
            ui.get_kbd_open(),
            "stale cancellation cannot clear the current prompt"
        );
        handle_notification(
            &ui,
            &shared,
            &AppNotification::ChallengeCancelled {
                session_id: b.id,
                session_generation: b.generation,
                challenge_id,
            },
        );
        assert!(!ui.get_kbd_open());
        assert_eq!(current_key(&shared), Some(b));
        let _ = a;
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
                    recovery_required: Box::new([]),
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
        let invalidations_after_open = *geometry.invalidations.borrow();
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
            12.5,
            30.25,
            801.5,
            603.25,
        );
        assert_eq!(
            geometry.observations.borrow().as_slice(),
            &[RecordedRdpGeometry {
                session_id: key.id,
                generation: key.generation,
                x: 12.5,
                y: 30.25,
                width: 801.5,
                height: 603.25,
            }]
        );

        // A delayed callback from the prior generation cannot retarget the
        // currently open session, even though the numeric session ID matches.
        ui.invoke_rdp_surface_geometry_changed(
            key.id.0.to_string().into(),
            (key.generation - 1).to_string().into(),
            20_000.0,
            0.0,
            0.0,
            0.0,
        );
        assert_eq!(*geometry.invalidations.borrow(), invalidations_after_open);
        ui.invoke_rdp_surface_geometry_changed(
            (key.id.0 - 1).to_string().into(),
            key.generation.to_string().into(),
            20_000.0,
            0.0,
            0.0,
            0.0,
        );
        assert_eq!(*geometry.invalidations.borrow(), invalidations_after_open);
        // Position-only changes are observable even if the content box size
        // remains identical.
        ui.invoke_rdp_surface_geometry_changed(
            key.id.0.to_string().into(),
            key.generation.to_string().into(),
            13.5,
            30.25,
            801.5,
            603.25,
        );
        assert_eq!(geometry.observations.borrow().len(), 2);
        ui.invoke_rdp_surface_geometry_changed(
            key.id.0.to_string().into(),
            key.generation.to_string().into(),
            0.0,
            0.0,
            0.0,
            700.0,
        );
        assert_eq!(geometry.observations.borrow().len(), 2);
        assert_eq!(
            *geometry.invalidations.borrow(),
            invalidations_after_open + 1
        );
        ui.invoke_rdp_surface_geometry_changed(
            key.id.0.to_string().into(),
            key.generation.to_string().into(),
            16_385.0,
            0.0,
            801.5,
            603.25,
        );
        assert_eq!(
            *geometry.invalidations.borrow(),
            invalidations_after_open + 2
        );

        shared.borrow_mut().control =
            Some(cm_core::application::ApplicationControl::ReadOnlyOtherApplication);
        ui.invoke_rdp_surface_geometry_changed(
            key.id.0.to_string().into(),
            key.generation.to_string().into(),
            0.0,
            0.0,
            1000.0,
            700.0,
        );
        assert_eq!(geometry.observations.borrow().len(), 2);
        assert_eq!(
            *geometry.invalidations.borrow(),
            invalidations_after_open + 3
        );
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

        let observations = geometry.observations.borrow();
        let observed = observations
            .iter()
            .find(|observation| {
                observation.session_id == key.id && observation.generation == key.generation
            })
            .copied()
            .expect("mounted RdpSurface reports initial geometry");
        let width = observed.width;
        let height = observed.height;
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
    fn two_sessions_publish_per_tab_route_input_and_close_independently() {
        let observer = Rc::new(RecordingRdpPresentationObserver::default());
        let (ui, app, shared) = rdp_test_ui(observer.clone());
        shared.borrow_mut().control =
            Some(cm_core::application::ApplicationControl::ControlledByThisApplication);
        shared.borrow_mut().bootstrap = Some(test_bootstrap_limits(8, 2));
        let a = open_test_rdp_session(&ui, &app, &shared, SessionId(801), 31);
        let budget = shared.borrow().stream_staging_budget.clone();
        let b = open_test_rdp_session(&ui, &app, &shared, SessionId(802), 32);
        let frame_b = rdp_frame(2, 2, vec![0x22; 16]);
        handle_notification(
            &ui,
            &shared,
            &AppNotification::RdpFrame {
                session_id: b.id,
                session_generation: b.generation,
                frame: frame_b.clone(),
            },
        );
        let frame_a = rdp_frame(2, 2, vec![0x11; 16]);
        handle_notification(
            &ui,
            &shared,
            &AppNotification::RdpFrame {
                session_id: a.id,
                session_generation: a.generation,
                frame: frame_a.clone(),
            },
        );
        let credit_a = budget.used_bytes() / 2;
        assert_eq!(ui.get_tabs().row_count(), 2);
        assert_eq!(
            ui.get_tabs().row_data(0).unwrap().image.size(),
            [2, 2].into()
        );
        assert_eq!(
            ui.get_tabs().row_data(1).unwrap().image.size(),
            [2, 2].into()
        );
        assert_eq!(
            observer.presented.borrow().len(),
            2,
            "each tab frame is published and acknowledged once"
        );
        assert_eq!(budget.used_bytes(), credit_a * 2);

        ui.invoke_request_tab_select(0);
        ui.invoke_rdp_key_down("a".into(), 0, 0);
        let (_, command) = app
            .0
            .borrow_mut()
            .take_command()
            .expect("active A key command");
        assert!(
            matches!(command, AppCommand::SessionInput { session_id, input: cm_core::SessionInput::Rdp(events), .. }
            if session_id == a.id && events.iter().any(|event| matches!(event, RdpInputEvent::KeyDown { .. })))
        );

        ui.invoke_request_tab_select(1);
        let (_, release) = app
            .0
            .borrow_mut()
            .take_command()
            .expect("A key is balanced before focus changes");
        assert!(
            matches!(release, AppCommand::SessionInput { session_id, input: cm_core::SessionInput::Rdp(events), .. }
            if session_id == a.id && events.iter().any(|event| matches!(event, RdpInputEvent::KeyUp { .. })))
        );
        ui.invoke_rdp_key_down("b".into(), 0, 0);
        let (_, command) = app
            .0
            .borrow_mut()
            .take_command()
            .expect("active B key command");
        assert!(
            matches!(command, AppCommand::SessionInput { session_id, .. } if session_id == b.id)
        );

        ui.invoke_close_tab(1);
        let (_, release) = app
            .0
            .borrow_mut()
            .take_command()
            .expect("B key is balanced before close");
        assert!(
            matches!(release, AppCommand::SessionInput { session_id, input: cm_core::SessionInput::Rdp(events), .. }
            if session_id == b.id && events.iter().any(|event| matches!(event, RdpInputEvent::KeyUp { .. })))
        );
        let (close_id, close) = app.0.borrow_mut().take_command().expect("close B command");
        assert!(
            matches!(close, AppCommand::CloseSession { session_id, session_generation }
            if session_id == b.id && session_generation == b.generation)
        );
        assert!(handle_completion(
            &ui,
            &shared,
            close_id,
            &Ok(AppResult::SessionClosed)
        ));
        assert_eq!(ui.get_tabs().row_count(), 1);
        assert_eq!(shared.borrow().sessions.current.as_ref().unwrap().key, a);
        assert_eq!(
            budget.used_bytes(),
            credit_a,
            "closing B releases only B's frame credit"
        );
        assert_eq!(observer.retired.borrow().len(), 1);
        assert_eq!(observer.retired.borrow()[0].session_id, b.id);
        let stale_b = rdp_frame(2, 2, vec![0x33; 16]);
        handle_notification(
            &ui,
            &shared,
            &AppNotification::RdpFrame {
                session_id: b.id,
                session_generation: b.generation,
                frame: stale_b.clone(),
            },
        );
        assert_eq!(
            observer.presented.borrow().len(),
            2,
            "closed B cannot publish a stale frame"
        );
        assert_eq!(observer.retired.borrow().len(), 2);
        assert!(Arc::ptr_eq(&observer.retired.borrow()[1].frame, &stale_b));
        ui.invoke_rdp_key_down("c".into(), 0, 0);
        let (_, command) = app
            .0
            .borrow_mut()
            .take_command()
            .expect("A remains usable after B closes");
        assert!(
            matches!(command, AppCommand::SessionInput { session_id, .. } if session_id == a.id)
        );
        assert_eq!(
            observer.presented.borrow().len(),
            2,
            "tab selection does not duplicate frame ACKs"
        );
    }

    #[cfg(feature = "ui-introspection")]
    #[test]
    fn browser_tab_click_focuses_mounted_rdp_surface_for_the_next_window_key() {
        use i_slint_backend_testing::ElementHandle;
        use slint::{
            LogicalSize,
            platform::{PointerEventButton, WindowEvent},
        };

        let observer = Rc::new(RecordingRdpPresentationObserver::default());
        let (ui, app, shared) = rdp_test_ui(observer);
        shared.borrow_mut().control =
            Some(cm_core::application::ApplicationControl::ControlledByThisApplication);
        shared.borrow_mut().bootstrap = Some(test_bootstrap_limits(8, 2));
        ui.window().set_size(LogicalSize::new(1280.0, 800.0));
        ui.show().expect("AppWindow shown by testing backend");

        let rdp = open_test_rdp_session(&ui, &app, &shared, SessionId(811), 41);
        handle_notification(
            &ui,
            &shared,
            &AppNotification::RdpFrame {
                session_id: rdp.id,
                session_generation: rdp.generation,
                frame: rdp_frame(2, 2, vec![0x11; 16]),
            },
        );
        let ssh = open_test_ssh_session(&ui, &app, &shared, SessionId(812), 42);
        handle_notification(
            &ui,
            &shared,
            &AppNotification::TerminalSurface {
                session_id: ssh.id,
                session_generation: ssh.generation,
                surface: snapshot("active ssh"),
            },
        );
        assert_eq!(current_key(&shared), Some(ssh));
        i_slint_backend_testing::mock_elapsed_time(LocalDuration::from_millis(2));

        let tab = ElementHandle::find_by_element_id(&ui, "AppWindow::tab-item")
            .next()
            .expect("first session tab");
        let touch = tab
            .query_descendants()
            .match_id("Tab::touch")
            .find_first()
            .expect("first session tab pointer target");
        touch.mock_single_click(PointerEventButton::Left);
        assert_eq!(current_key(&shared), Some(rdp));
        assert_eq!(ui.get_active_tab(), 0);
        assert!(ui.get_rdp_active());

        // The tab click changes `rdp-active` and mounts a new conditional
        // RdpSurface. Advance the posted focus timer before injecting a real
        // window key event; this proves the FocusScope routes input, not just
        // that the active-tab property or focus-request counter changed.
        i_slint_backend_testing::mock_elapsed_time(LocalDuration::from_millis(2));
        // The SSH surface also posts a layout resize while it is mounted.
        // Check and consume it before testing commands caused by window keys.
        while let Some((_, command)) = app.0.borrow_mut().take_command() {
            assert!(
                matches!(
                    command,
                    AppCommand::ResizeSession {
                        session_id,
                        session_generation,
                        ..
                    } if session_id == ssh.id && session_generation == ssh.generation
                ),
                "only the SSH layout resize may precede the window key"
            );
        }
        ui.window()
            .dispatch_event(WindowEvent::KeyPressed { text: "x".into() });
        ui.window()
            .dispatch_event(WindowEvent::KeyReleased { text: "x".into() });

        let (_, down) = app
            .0
            .borrow_mut()
            .take_command()
            .expect("focused RDP key-down");
        assert!(matches!(
            down,
            AppCommand::SessionInput {
                session_id,
                session_generation,
                input: cm_core::SessionInput::Rdp(events),
            } if session_id == rdp.id && session_generation == rdp.generation
                && events.iter().any(|event| matches!(event, RdpInputEvent::KeyDown { .. }))
        ));
        let (_, up) = app
            .0
            .borrow_mut()
            .take_command()
            .expect("focused RDP key-up");
        assert!(matches!(
            up,
            AppCommand::SessionInput {
                session_id,
                session_generation,
                input: cm_core::SessionInput::Rdp(events),
            } if session_id == rdp.id && session_generation == rdp.generation
                && events.iter().any(|event| matches!(event, RdpInputEvent::KeyUp { .. }))
        ));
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
            owner_content_revision: cm_core::TerminalContentRevision::new(
                std::num::NonZeroU64::new(1).unwrap(),
            ),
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

    fn terminal_search_surface(scrollback_len: u32, scroll_offset: u32) -> Arc<GridSnapshot> {
        let mut surface = snapshot("ab");
        let surface = Arc::make_mut(&mut surface);
        surface.scrollback_len = scrollback_len;
        surface.scroll_offset = scroll_offset.min(scrollback_len);
        Arc::new(surface.clone())
    }

    fn search_match(absolute_line: u64, start_column: u16) -> TerminalSearchMatch {
        TerminalSearchMatch {
            absolute_line,
            start_column,
            end_column: start_column + 1,
        }
    }

    fn complete_search_page(
        ui: &AppWindow,
        shared: &SharedUiState,
        request: RequestId,
        search_id: TerminalSearchId,
        revision: cm_core::TerminalContentRevision,
        matches: Vec<TerminalSearchMatch>,
        next_cursor: Option<TerminalSearchCursor>,
    ) {
        let result = Ok(AppResult::TerminalSearch(TerminalSearchReply::Result {
            search_id,
            owner_content_revision: revision,
            outcome: TerminalSearchOutcome::Page {
                matches,
                next_cursor,
                truncated: false,
            },
        }));
        assert!(handle_completion(ui, shared, request, &result));
    }

    #[test]
    fn application_search_submits_start_paginates_and_requires_both_viewport_signals() {
        let (ui, app, shared, key) = terminal_search_test_context(SessionId(920), 4);
        let revision = shared
            .borrow()
            .sessions
            .view(key)
            .unwrap()
            .latest
            .as_ref()
            .unwrap()
            .owner_content_revision;

        ui.invoke_session_find();
        assert!(ui.get_terminal_search_open());
        ui.invoke_search_edited("needle".into());
        let (start_request, start_command) = app
            .0
            .borrow_mut()
            .take_command()
            .expect("query edit submits C1 search start");
        let search_id = match start_command {
            AppCommand::StartTerminalSearch {
                session_id,
                session_generation,
                search_id,
                query,
                direction: TerminalSearchDirection::Forward,
                from,
            } => {
                assert_eq!(session_id, key.id);
                assert_eq!(session_generation, key.generation);
                assert_eq!(query, "needle");
                assert_eq!(
                    from.absolute_line, 0,
                    "initial Find starts at retained history"
                );
                assert_eq!(from.column, 0);
                assert_eq!(from.owner_content_revision, revision);
                assert_eq!(search_id.0[6] >> 4, 4, "search identifiers are UUID v4");
                assert_eq!(search_id.0[8] & 0xc0, 0x80, "UUID variant bits");
                search_id
            }
            other => panic!("expected StartTerminalSearch, got {other:?}"),
        };
        let cursor = TerminalSearchCursor {
            absolute_line: 11,
            column: 0,
            owner_content_revision: revision,
        };
        complete_search_page(
            &ui,
            &shared,
            start_request,
            search_id,
            revision,
            vec![search_match(10, 0)],
            Some(cursor),
        );

        let (viewport_request, viewport_command) = app
            .0
            .borrow_mut()
            .take_command()
            .expect("first page automatically positions first match");
        assert!(matches!(
            viewport_command,
            AppCommand::SetViewport {
                session_id,
                session_generation,
                offset: 10,
            } if session_id == key.id && session_generation == key.generation
        ));
        let (continue_request, continue_command) = app
            .0
            .borrow_mut()
            .take_command()
            .expect("paged search eagerly continues");
        assert!(matches!(
            continue_command,
            AppCommand::ContinueTerminalSearch {
                session_id,
                session_generation,
                search_id: continue_id,
                from,
            } if session_id == key.id
                && session_generation == key.generation
                && continue_id == search_id
                && from == cursor
        ));
        complete_search_page(
            &ui,
            &shared,
            continue_request,
            search_id,
            revision,
            vec![search_match(11, 1)],
            None,
        );
        assert!(
            app.0.borrow_mut().take_command().is_none(),
            "a page arriving while initial navigation is pending must not submit another viewport"
        );
        assert_eq!(shared.borrow().sessions.terminal_search.current, None);

        assert!(handle_completion(
            &ui,
            &shared,
            viewport_request,
            &Ok(AppResult::ViewportSet),
        ));
        assert_eq!(shared.borrow().sessions.terminal_search.current, None);
        let first_position = terminal_search_surface(20, 10);
        handle_notification(
            &ui,
            &shared,
            &AppNotification::TerminalSurface {
                session_id: key.id,
                session_generation: key.generation,
                surface: first_position,
            },
        );
        assert_eq!(shared.borrow().sessions.terminal_search.current, Some(0));

        ui.invoke_search_next();
        let (next_viewport_request, next_viewport_command) = app
            .0
            .borrow_mut()
            .take_command()
            .expect("Next submits viewport for the second match");
        assert!(matches!(
            next_viewport_command,
            AppCommand::SetViewport {
                session_id,
                session_generation,
                offset: 9,
            } if session_id == key.id && session_generation == key.generation
        ));
        let second_position = terminal_search_surface(20, 9);
        handle_notification(
            &ui,
            &shared,
            &AppNotification::TerminalSurface {
                session_id: key.id,
                session_generation: key.generation,
                surface: second_position,
            },
        );
        assert_eq!(
            shared.borrow().sessions.terminal_search.current,
            Some(0),
            "a newer matching snapshot alone cannot change the current result"
        );
        assert!(handle_completion(
            &ui,
            &shared,
            next_viewport_request,
            &Ok(AppResult::ViewportSet),
        ));
        assert_eq!(shared.borrow().sessions.terminal_search.current, Some(1));
    }

    #[test]
    fn application_search_cancel_and_generation_correlation_drop_late_pages() {
        let (ui, app, shared, key) = terminal_search_test_context(SessionId(921), 9);
        let revision = shared
            .borrow()
            .sessions
            .view(key)
            .unwrap()
            .latest
            .as_ref()
            .unwrap()
            .owner_content_revision;
        ui.invoke_session_find();
        ui.invoke_search_edited("needle".into());
        let (start_request, start_command) =
            app.0.borrow_mut().take_command().expect("search start");
        let search_id = match start_command {
            AppCommand::StartTerminalSearch { search_id, .. } => search_id,
            other => panic!("expected StartTerminalSearch, got {other:?}"),
        };

        ui.invoke_search_close();
        let (_, cancel_command) = app
            .0
            .borrow_mut()
            .take_command()
            .expect("closing Find submits owner Cancel");
        assert!(matches!(
            cancel_command,
            AppCommand::CancelTerminalSearch {
                session_id,
                session_generation,
                search_id: cancel_id,
            } if session_id == key.id
                && session_generation == key.generation
                && cancel_id == search_id
        ));
        let late_page = Ok(AppResult::TerminalSearch(TerminalSearchReply::Result {
            search_id,
            owner_content_revision: revision,
            outcome: TerminalSearchOutcome::Page {
                matches: vec![search_match(0, 0)],
                next_cursor: None,
                truncated: false,
            },
        }));
        assert!(!handle_completion(&ui, &shared, start_request, &late_page));
        assert!(shared.borrow().sessions.terminal_search.matches.is_empty());

        ui.invoke_search_edited(SharedString::default());
        ui.invoke_session_find();
        ui.invoke_search_edited("fresh".into());
        let (generation_request, generation_command) = app
            .0
            .borrow_mut()
            .take_command()
            .expect("second search start");
        let generation_search_id = match generation_command {
            AppCommand::StartTerminalSearch { search_id, .. } => search_id,
            other => panic!("expected StartTerminalSearch, got {other:?}"),
        };
        let tab_id = shared
            .borrow()
            .sessions
            .terminal_search
            .target
            .unwrap()
            .tab_id;
        {
            let mut state = shared.borrow_mut();
            state.sessions.terminal_search.target = Some(TerminalSearchTarget {
                key: SessionKey {
                    generation: key.generation + 1,
                    ..key
                },
                tab_id,
                pane: 0,
            });
        }
        let late_generation_page = Ok(AppResult::TerminalSearch(TerminalSearchReply::Result {
            search_id: generation_search_id,
            owner_content_revision: revision,
            outcome: TerminalSearchOutcome::Page {
                matches: vec![search_match(0, 0)],
                next_cursor: None,
                truncated: false,
            },
        }));
        assert!(handle_completion(
            &ui,
            &shared,
            generation_request,
            &late_generation_page,
        ));
        assert!(shared.borrow().sessions.terminal_search.matches.is_empty());
    }

    #[test]
    fn terminal_search_highlights_follow_open_target_revision_and_viewport() {
        let key = SessionKey {
            id: SessionId(1),
            generation: 7,
        };
        let mut surface = snapshot("ab");
        {
            let surface = Arc::make_mut(&mut surface);
            surface.size.rows = 2;
            surface.cells.extend([Cell::default(), Cell::default()]);
            surface.scrollback_len = 20;
            surface.scroll_offset = 10;
        }
        let revision = surface.owner_content_revision;
        let mut search = TerminalSearchUiState {
            open: true,
            target: Some(TerminalSearchTarget {
                key,
                tab_id: 3,
                pane: 0,
            }),
            revision: Some(revision),
            matches: vec![
                TerminalSearchMatch {
                    absolute_line: 10,
                    start_column: 0,
                    end_column: 1,
                },
                TerminalSearchMatch {
                    absolute_line: 11,
                    start_column: 1,
                    end_column: 2,
                },
                TerminalSearchMatch {
                    absolute_line: 12,
                    start_column: 0,
                    end_column: 2,
                },
            ],
            current: Some(1),
            ..TerminalSearchUiState::default()
        };

        let (visible, current) = search_render_data(&search, key, &surface);
        assert_eq!(
            visible
                .iter()
                .map(|matched| matched.absolute_line)
                .collect::<Vec<_>>(),
            [10, 11]
        );
        assert_eq!(current, Some(1));

        search.open = false;
        assert_eq!(
            search_render_data(&search, key, &surface),
            (Vec::new(), None)
        );
        search.open = true;
        search.target = Some(TerminalSearchTarget {
            key: SessionKey {
                generation: 8,
                ..key
            },
            tab_id: 3,
            pane: 0,
        });
        assert_eq!(
            search_render_data(&search, key, &surface),
            (Vec::new(), None)
        );
        search.target = Some(TerminalSearchTarget {
            key,
            tab_id: 3,
            pane: 0,
        });
        search.revision = Some(cm_core::TerminalContentRevision::new(
            std::num::NonZeroU64::new(2).unwrap(),
        ));
        assert_eq!(
            search_render_data(&search, key, &surface),
            (Vec::new(), None)
        );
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
        install_test_view(
            &shared,
            SessionView {
                key,
                title: "Session".into(),
                kind: ConnectionKind::Ssh,
                status: "connecting".into(),
                saved_connection_id: None,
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
                surface_serial: 0,
                selection: crate::selection::PaneSelectionState::default(),
            },
        );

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
        install_test_view(
            &shared,
            SessionView {
                key,
                title: "Session".into(),
                kind: ConnectionKind::Ssh,
                status: "connecting".into(),
                saved_connection_id: None,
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
                surface_serial: 0,
                selection: crate::selection::PaneSelectionState::default(),
            },
        );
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
        install_test_view(
            &shared,
            SessionView {
                key,
                title: "Session".into(),
                kind: ConnectionKind::Ssh,
                status: "connected".into(),
                saved_connection_id: None,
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
                surface_serial: 0,
                selection: crate::selection::PaneSelectionState::default(),
            },
        );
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
        install_test_view(
            &shared,
            SessionView {
                key,
                title: "Session".into(),
                kind: ConnectionKind::Ssh,
                status: "connected".into(),
                saved_connection_id: None,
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
                surface_serial: 0,
                selection: crate::selection::PaneSelectionState::default(),
            },
        );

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
        install_test_view(
            &shared,
            SessionView {
                key,
                title: "Session".into(),
                kind: ConnectionKind::Ssh,
                // A complete surface may arrive while the lifecycle event is
                // still Connecting; it is presentable and must release its ACK.
                status: "connecting".into(),
                saved_connection_id: None,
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
                surface_serial: 0,
                selection: crate::selection::PaneSelectionState::default(),
            },
        );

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
        install_test_view(
            &shared,
            SessionView {
                key,
                title: "Session".into(),
                kind: ConnectionKind::Ssh,
                status: "connected".into(),
                saved_connection_id: None,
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
                surface_serial: 0,
                selection: crate::selection::PaneSelectionState::default(),
            },
        );
        ui.set_tabs(ModelRc::from(Rc::new(VecModel::from(vec![TabItem {
            title: "Failure test".into(),
            id: 1,
            status: "connected".into(),
            image: Image::default(),
            pane_count: 1,
            is_home: false,
            can_duplicate: false,
            move_targets: Default::default(),
            color_label: 0,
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
        ui.invoke_pointer(1, 1, 1.0, 1.0, 0, 640.0, 480.0);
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
            cm_core::ConnectionSettings::Ssh(cm_core::SshSettings::new(
                "127.0.0.1",
                22,
                "tester",
                cm_core::SshAuthMethod::Password,
            )),
            None,
            0,
            0,
            0,
        )
        .unwrap();
        shared.borrow_mut().workspace = Some(cm_core::application::WorkspaceDto {
            recovery_required: Box::new([]),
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
                color_label: 0,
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
            saved_connection_id: None,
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
            saved_connection_id: None,
            rdp_resize_ready: false,
        }));
        assert!(handle_completion(&ui, &shared, open_request, &opened));
        assert!(matches!(
            app.0
                .borrow_mut()
                .take_command()
                .expect("fresh terminal snapshot request")
                .1,
            AppCommand::SetViewport {
                session_id: SessionId(71),
                session_generation: 4,
                offset: 0
            }
        ));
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
                saved_connection_id: None,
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
            id: 1,
            status: "connected".into(),
            image: Image::default(),
            pane_count: 1,
            is_home: false,
            can_duplicate: false,
            move_targets: Default::default(),
            color_label: 0,
        }]))));
        ui.set_active_tab(0);

        let key = SessionKey {
            id: SessionId(u64::MAX),
            generation: 7,
        };
        install_test_view(
            &shared,
            SessionView {
                key,
                title: "Session".into(),
                kind: ConnectionKind::Ssh,
                status: "connected".into(),
                saved_connection_id: None,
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
                surface_serial: 0,
                selection: crate::selection::PaneSelectionState::default(),
            },
        );

        let mut first = snapshot("A");
        Arc::make_mut(&mut first).mouse_tracking = true;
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

        // The narrow 2×1 rendered frame is centered with `contain`; use the
        // surface center so this callback test clicks the image, not a side
        // letterbox region.
        ui.invoke_pointer(1, 1, 320.0, 240.0, 0, 640.0, 480.0);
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
        ui.set_settings_confirm_close_active_tab(false);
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

    #[test]
    fn terminal_background_tracks_terminal_theme_independently_of_app_theme() {
        let observer = Rc::new(RecordingRdpPresentationObserver::default());
        let (ui, _app, shared) = rdp_test_ui(observer);
        crate::application_ui::preferences::wire_preferences(&ui, &shared);

        let dark_rgb = TerminalTheme::dark().bg;
        let light_rgb = TerminalTheme::light().bg;
        let current_rgb = |ui: &AppWindow| {
            let color = ui.get_terminal_background().color();
            (color.red(), color.green(), color.blue())
        };

        assert_eq!(current_rgb(&ui), dark_rgb);

        let mut prefs = test_bootstrap_limits(4, 2).preferences;
        prefs.theme = cm_core::ThemeMode::Light;
        prefs.terminal_theme = cm_core::TerminalTheme::Dark;
        crate::application_ui::preferences::install_preferences(&ui, &prefs, &shared);
        assert!(!ui.get_dark_mode());
        assert_eq!(current_rgb(&ui), dark_rgb);

        ui.invoke_settings_terminal_theme_changed(1);
        assert_eq!(current_rgb(&ui), light_rgb);

        prefs.theme = cm_core::ThemeMode::Dark;
        prefs.terminal_theme = cm_core::TerminalTheme::Light;
        crate::application_ui::preferences::install_preferences(&ui, &prefs, &shared);
        assert!(ui.get_dark_mode());
        assert_eq!(current_rgb(&ui), light_rgb);

        ui.invoke_settings_terminal_theme_changed(0);
        assert_eq!(current_rgb(&ui), dark_rgb);
    }

    #[test]
    fn pane_focus_rollback_keeps_settled_session_color() {
        let observer = Rc::new(RecordingRdpPresentationObserver::default());
        let (ui, app, shared) = rdp_test_ui(observer);
        shared.borrow_mut().bootstrap = Some(test_bootstrap_limits(8, 2));

        let first = open_test_ssh_session(&ui, &app, &shared, SessionId(901), 1);

        let mut red_conn = cm_core::Connection::new(
            ConnectionId::new(901),
            None,
            "Red Host".into(),
            ConnectionKind::Ssh,
            cm_core::ConnectionSettings::Ssh(cm_core::SshSettings::new(
                "red.example.com",
                22,
                "alice",
                cm_core::SshAuthMethod::Password,
            )),
            None,
            0,
            0,
            0,
        )
        .unwrap();
        red_conn.color = Some(cm_core::ColorLabel::Red);

        let mut blue_conn = cm_core::Connection::new(
            ConnectionId::new(902),
            None,
            "Blue Host".into(),
            ConnectionKind::Ssh,
            cm_core::ConnectionSettings::Ssh(cm_core::SshSettings::new(
                "blue.example.com",
                22,
                "bob",
                cm_core::SshAuthMethod::Password,
            )),
            None,
            0,
            0,
            0,
        )
        .unwrap();
        blue_conn.color = Some(cm_core::ColorLabel::Blue);

        shared.borrow_mut().workspace = Some(cm_core::application::WorkspaceDto {
            recovery_required: Box::new([]),
            revision: cm_core::application::WorkspaceRevision(1),
            groups: Vec::new(),
            connections: vec![red_conn.clone(), blue_conn.clone()],
            credentials: Vec::new(),
            credential_folders: Vec::new(),
        });

        if let Some(view) = shared.borrow_mut().sessions.view_mut(first) {
            view.saved_connection_id = Some(red_conn.id);
        }
        refresh_session_colors(&ui, &shared);

        ui.invoke_connect_in_split_row("902".into());
        let (open_request, _) = app
            .0
            .borrow_mut()
            .take_command()
            .expect("split open request");
        let second = SessionKey {
            id: SessionId(902),
            generation: 2,
        };
        assert!(handle_completion(
            &ui,
            &shared,
            open_request,
            &Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                id: second.id,
                generation: second.generation,
                kind: ConnectionKind::Ssh,
                status: cm_core::application::ApplicationSessionStatus::Connected,
                saved_connection_id: Some(blue_conn.id),
                rdp_resize_ready: false,
            }))
        ));
        let _ = app.0.borrow_mut().take_command();
        refresh_session_colors(&ui, &shared);

        let red_idx = crate::tree::color_label_to_idx(Some(cm_core::ColorLabel::Red));
        let blue_idx = crate::tree::color_label_to_idx(Some(cm_core::ColorLabel::Blue));
        assert_eq!(current_key(&shared), Some(second));
        assert_eq!(ui.get_tabs().row_data(0).unwrap().color_label, blue_idx);

        // Initiate close on pane 0 without completing it so select_session_tab
        // rejects focusing pane 0 and on_pane_focused rolls back to pane 1.
        ui.invoke_pane_disconnect(0);
        let _ = app
            .0
            .borrow_mut()
            .take_command()
            .expect("pending pane close request");

        ui.invoke_pane_focused(0);

        assert_eq!(current_key(&shared), Some(second));
        assert_eq!(
            ui.get_tabs().row_data(0).unwrap().color_label,
            blue_idx,
            "rejected pane-focus rollback must keep the settled pane's tab colour, not the rejected pane's colour ({red_idx})"
        );
        assert_eq!(
            ui.get_pane_cells().row_data(0).unwrap().color_label,
            red_idx
        );
        assert_eq!(
            ui.get_pane_cells().row_data(1).unwrap().color_label,
            blue_idx
        );
    }

    #[test]
    fn browser_split_frame_updates_use_set_row_data_without_replacing_model() {
        let observer = Rc::new(RecordingRdpPresentationObserver::default());
        let (ui, app, shared) = rdp_test_ui(observer);
        shared.borrow_mut().bootstrap = Some(test_bootstrap_limits(8, 2));
        let first = open_test_ssh_session(&ui, &app, &shared, SessionId(911), 1);

        let cells_ptr = |model: &ModelRc<crate::PaneCell>| -> *const VecModel<crate::PaneCell> {
            model
                .as_any()
                .downcast_ref::<VecModel<crate::PaneCell>>()
                .expect("pane-cells backed by VecModel") as *const _
        };
        let dividers_ptr =
            |model: &ModelRc<crate::PaneDivider>| -> *const VecModel<crate::PaneDivider> {
                model
                    .as_any()
                    .downcast_ref::<VecModel<crate::PaneDivider>>()
                    .expect("pane-dividers backed by VecModel") as *const _
            };

        let initial_cells_ptr = cells_ptr(&ui.get_pane_cells());
        let initial_dividers_ptr = dividers_ptr(&ui.get_pane_dividers());

        ui.invoke_connect_in_split_row("421".into());
        let (open_request, _) = app
            .0
            .borrow_mut()
            .take_command()
            .expect("split open request");
        let second = SessionKey {
            id: SessionId(912),
            generation: 2,
        };
        assert!(handle_completion(
            &ui,
            &shared,
            open_request,
            &Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                id: second.id,
                generation: second.generation,
                kind: ConnectionKind::Ssh,
                status: cm_core::application::ApplicationSessionStatus::Connecting,
                saved_connection_id: None,
                rdp_resize_ready: false,
            }))
        ));
        let _ = app.0.borrow_mut().take_command();
        assert_eq!(ui.get_pane_cells().row_count(), 2);
        assert_eq!(
            cells_ptr(&ui.get_pane_cells()),
            initial_cells_ptr,
            "pane-cells ModelRc must stay bound to the persistent VecModel across split open"
        );
        assert_eq!(
            dividers_ptr(&ui.get_pane_dividers()),
            initial_dividers_ptr,
            "pane-dividers ModelRc must stay bound to the persistent VecModel across split open"
        );

        let set_vec_after_open = shared.borrow().sessions.pane_cells_set_vec_count;
        let set_row_before_ticks = shared.borrow().sessions.pane_cells_set_row_data_count;

        // Frame + scrollback tick on pane 1 must use set_row_data without set_vec.
        let mut snap = snapshot("X");
        Arc::make_mut(&mut snap).scrollback_len = 42;
        Arc::make_mut(&mut snap).scroll_offset = 7;
        handle_notification(
            &ui,
            &shared,
            &AppNotification::TerminalSurface {
                session_id: second.id,
                session_generation: second.generation,
                surface: snap,
            },
        );
        assert_eq!(
            shared.borrow().sessions.pane_cells_set_vec_count,
            set_vec_after_open,
            "terminal frame tick must not call set_vec"
        );
        assert!(
            shared.borrow().sessions.pane_cells_set_row_data_count > set_row_before_ticks,
            "terminal frame tick must update live PaneCell row via set_row_data"
        );
        let row1 = ui.get_pane_cells().row_data(1).unwrap();
        assert_eq!(row1.scrollback_len, 42);
        assert_eq!(row1.scroll_offset, 7);
        assert!(row1.scroll_rev > 0);

        // Status change tick on pane 1 must also use set_row_data without set_vec.
        let set_row_before_status = shared.borrow().sessions.pane_cells_set_row_data_count;
        handle_notification(
            &ui,
            &shared,
            &AppNotification::SessionChanged {
                session_id: second.id,
                session_generation: second.generation,
                status: cm_core::application::ApplicationSessionStatus::Connected,
            },
        );
        assert_eq!(
            shared.borrow().sessions.pane_cells_set_vec_count,
            set_vec_after_open,
            "status tick must not call set_vec"
        );
        assert!(
            shared.borrow().sessions.pane_cells_set_row_data_count > set_row_before_status,
            "status tick must update live PaneCell row via set_row_data"
        );
        assert_eq!(
            ui.get_pane_cells().row_data(1).unwrap().status.as_str(),
            "connected"
        );

        // Frame tick on unfocused pane 0 also uses set_row_data without set_vec.
        let set_row_before_pane0 = shared.borrow().sessions.pane_cells_set_row_data_count;
        handle_notification(
            &ui,
            &shared,
            &AppNotification::TerminalSurface {
                session_id: first.id,
                session_generation: first.generation,
                surface: snapshot("Y"),
            },
        );
        assert_eq!(
            shared.borrow().sessions.pane_cells_set_vec_count,
            set_vec_after_open,
            "unfocused pane frame tick must not call set_vec"
        );
        assert!(shared.borrow().sessions.pane_cells_set_row_data_count > set_row_before_pane0);

        // Geometry change (divider move) calls set_vec on the same persistent VecModel.
        ui.invoke_pane_divider_moved(0, 0.35);
        assert!(
            shared.borrow().sessions.pane_cells_set_vec_count > set_vec_after_open,
            "geometry change must rebuild via set_vec"
        );
        assert_eq!(
            cells_ptr(&ui.get_pane_cells()),
            initial_cells_ptr,
            "pane-cells ModelRc must still never be replaced after divider move"
        );
        assert!((ui.get_pane_cells().row_data(0).unwrap().w - 0.35).abs() < 1e-4);
    }

    #[test]
    fn browser_session_pane_group_supports_multipane_tree_dividers_and_resize() {
        let observer = Rc::new(RecordingRdpPresentationObserver::default());
        let (ui, app, shared) = rdp_test_ui(observer);
        shared.borrow_mut().bootstrap = Some(test_bootstrap_limits(8, 2));

        // Split, manip, move, and drag capabilities are wired; deferred flags remain false.
        assert!(ui.get_pane_split_available());
        assert!(ui.get_pane_manip_available());
        assert!(ui.get_pane_move_available());
        assert!(ui.get_session_drag_available());
        assert!(!ui.get_pane_detach_available());
        assert!(!ui.get_pane_broadcast_available());
        assert!(!ui.get_qc_save_available());
        assert!(!ui.get_layouts_available());

        let first = open_test_ssh_session(&ui, &app, &shared, SessionId(921), 1);

        // Open pane 1 (HSplit After pane 0) -> 2 equal panes.
        ui.invoke_connect_in_split_row("421".into());
        let (req2, _) = app.0.borrow_mut().take_command().expect("split 2 request");
        let second = SessionKey {
            id: SessionId(922),
            generation: 2,
        };
        assert!(handle_completion(
            &ui,
            &shared,
            req2,
            &Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                id: second.id,
                generation: second.generation,
                kind: ConnectionKind::Ssh,
                status: cm_core::application::ApplicationSessionStatus::Connected,
                saved_connection_id: None,
                rdp_resize_ready: false,
            }))
        ));
        let _ = app.0.borrow_mut().take_command();

        // Open pane 2 (HSplit After pane 1) -> 3 autobalanced 1/3 panes, 2 dividers.
        ui.invoke_connect_in_split_row("421".into());
        let (req3, _) = app.0.borrow_mut().take_command().expect("split 3 request");
        let third = SessionKey {
            id: SessionId(923),
            generation: 3,
        };
        assert!(handle_completion(
            &ui,
            &shared,
            req3,
            &Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                id: third.id,
                generation: third.generation,
                kind: ConnectionKind::Ssh,
                status: cm_core::application::ApplicationSessionStatus::Connected,
                saved_connection_id: None,
                rdp_resize_ready: false,
            }))
        ));
        let _ = app.0.borrow_mut().take_command();

        assert_eq!(ui.get_tabs().row_data(0).unwrap().pane_count, 3);
        assert_eq!(ui.get_pane_cells().row_count(), 3);
        assert_eq!(ui.get_pane_dividers().row_count(), 2);
        for row in 0..3 {
            let w = ui.get_pane_cells().row_data(row).unwrap().w;
            assert!((w - (1.0 / 3.0)).abs() < 1e-3, "pane {row} width = {w}");
        }

        // Open pane 3 via VSplit Side::Before targeting pane 1 -> 4 panes, 3 dividers.
        let group_id = shared.borrow().sessions.group_for_key(first).unwrap();
        let tab_row_id = shared.borrow().sessions.pane_groups[&group_id].row_id;
        open_saved_connection(
            &ui,
            &shared,
            ConnectionId::new(421),
            OpenPlacement::Split {
                group: group_id,
                tab_row_id,
                anchor: second,
                target_pane: 1,
                layout: PaneLayout::VSplit,
                side: Side::Before,
            },
        );
        let (req4, _) = app.0.borrow_mut().take_command().expect("split 4 request");
        let fourth = SessionKey {
            id: SessionId(924),
            generation: 4,
        };
        assert!(handle_completion(
            &ui,
            &shared,
            req4,
            &Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                id: fourth.id,
                generation: fourth.generation,
                kind: ConnectionKind::Ssh,
                status: cm_core::application::ApplicationSessionStatus::Connected,
                saved_connection_id: None,
                rdp_resize_ready: false,
            }))
        ));
        let _ = app.0.borrow_mut().take_command();

        assert_eq!(ui.get_pane_cells().row_count(), 4);
        assert_eq!(ui.get_pane_dividers().row_count(), 3);
        let cell1 = ui.get_pane_cells().row_data(1).unwrap();
        let cell3 = ui.get_pane_cells().row_data(3).unwrap();
        assert!(
            cell3.y < cell1.y,
            "Side::Before VSplit must place new pane 3 above target pane 1"
        );

        // Resize divider 1 (not divider 0) via on_pane_divider_moved.
        let before_ratio = ui.get_pane_dividers().row_data(1).unwrap().ratio;
        let new_ratio = if (before_ratio - 0.7).abs() > 0.05 {
            0.7
        } else {
            0.3
        };
        ui.invoke_pane_divider_moved(1, new_ratio);
        let after_ratio = ui.get_pane_dividers().row_data(1).unwrap().ratio;
        assert!((after_ratio - new_ratio).abs() < 1e-4);

        // Closing pane 1 renumbers leaves densely and keeps panes.len() == pane_group.count().
        ui.invoke_pane_disconnect(1);
        let (close_req, _) = app.0.borrow_mut().take_command().expect("close pane 1");
        assert!(handle_completion(
            &ui,
            &shared,
            close_req,
            &Ok(AppResult::SessionClosed)
        ));
        assert_eq!(ui.get_pane_cells().row_count(), 3);
        assert_eq!(ui.get_pane_dividers().row_count(), 2);
        let state = shared.borrow();
        let group = &state.sessions.pane_groups[&group_id];
        assert_eq!(group.panes.len(), 3);
        assert_eq!(group.pane_group.count(), 3);
        assert_eq!(group.panes, vec![first, third, fourth]);
    }

    #[test]
    fn browser_tab_rename_persists_across_bootstrap_and_pane_focus_and_clears_on_empty() {
        let observer = Rc::new(RecordingRdpPresentationObserver::default());
        let (ui, app, shared) = rdp_test_ui(observer);
        assert!(ui.get_tab_management_available());
        shared.borrow_mut().bootstrap = Some(test_bootstrap_limits(8, 2));

        let first = open_test_ssh_session(&ui, &app, &shared, SessionId(941), 1);
        ui.invoke_connect_in_split_row("421".into());
        let (req2, _) = app.0.borrow_mut().take_command().expect("split open");
        let second = SessionKey {
            id: SessionId(942),
            generation: 2,
        };
        assert!(handle_completion(
            &ui,
            &shared,
            req2,
            &Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                id: second.id,
                generation: second.generation,
                kind: ConnectionKind::Ssh,
                status: cm_core::application::ApplicationSessionStatus::Connected,
                saved_connection_id: None,
                rdp_resize_ready: false,
            }))
        ));
        let _ = app.0.borrow_mut().take_command();

        ui.invoke_open_tab_rename(0);
        assert!(ui.get_tab_rename_open());
        ui.invoke_commit_tab_rename("  Ops Deck  ".into());
        assert!(!ui.get_tab_rename_open());
        assert_eq!(
            ui.get_tabs().row_data(0).unwrap().title.as_str(),
            "Ops Deck"
        );

        // Preserved across pane focus switches.
        ui.invoke_pane_focused(0);
        assert_eq!(
            ui.get_tabs().row_data(0).unwrap().title.as_str(),
            "Ops Deck"
        );
        ui.invoke_pane_focused(1);
        assert_eq!(
            ui.get_tabs().row_data(0).unwrap().title.as_str(),
            "Ops Deck"
        );

        // Preserved across reconcile_bootstrap_roster.
        reconcile_bootstrap_roster(
            &ui,
            &shared,
            &[
                cm_core::application::SessionDto {
                    id: first.id,
                    generation: first.generation,
                    kind: ConnectionKind::Ssh,
                    status: cm_core::application::ApplicationSessionStatus::Connected,
                    saved_connection_id: None,
                    rdp_resize_ready: false,
                },
                cm_core::application::SessionDto {
                    id: second.id,
                    generation: second.generation,
                    kind: ConnectionKind::Ssh,
                    status: cm_core::application::ApplicationSessionStatus::Connected,
                    saved_connection_id: None,
                    rdp_resize_ready: false,
                },
            ],
        );
        assert_eq!(
            ui.get_tabs().row_data(0).unwrap().title.as_str(),
            "Ops Deck"
        );

        // Cancel leaves title untouched.
        ui.invoke_open_tab_rename(0);
        assert_eq!(ui.get_tab_rename_text().as_str(), "Ops Deck");
        ui.invoke_cancel_tab_rename();
        assert!(!ui.get_tab_rename_open());
        assert_eq!(
            ui.get_tabs().row_data(0).unwrap().title.as_str(),
            "Ops Deck"
        );

        // Empty commit restores automatic title.
        ui.invoke_open_tab_rename(0);
        ui.invoke_commit_tab_rename("   ".into());
        assert_eq!(
            ui.get_tabs().row_data(0).unwrap().title.as_str(),
            "Qualification SSH"
        );
    }

    #[test]
    fn browser_tab_close_confirmation_close_many_and_dont_ask_again() {
        let observer = Rc::new(RecordingRdpPresentationObserver::default());
        let (ui, app, shared) = rdp_test_ui(observer);
        crate::application_ui::preferences::wire_preferences(&ui, &shared);
        let bootstrap = test_bootstrap_limits(8, 2);
        {
            let mut state = shared.borrow_mut();
            state.revision = Some(bootstrap.workspace_revision);
            state.control = Some(bootstrap.control);
            state.bootstrap = Some(bootstrap.clone());
        }
        crate::application_ui::preferences::install_preferences(
            &ui,
            &bootstrap.preferences,
            &shared,
        );
        ui.set_workspace_writable(true);
        assert!(ui.get_settings_confirm_close_active_tab());

        let k1 = open_test_ssh_session(&ui, &app, &shared, SessionId(951), 1);
        let k2 = open_test_ssh_session(&ui, &app, &shared, SessionId(952), 1);
        let k3 = open_test_ssh_session(&ui, &app, &shared, SessionId(953), 1);
        while app.0.borrow_mut().take_command().is_some() {}
        assert_eq!(ui.get_tabs().row_count(), 3);

        // Single active tab close prompts and cancel aborts without CloseSession.
        ui.invoke_close_tab(1);
        assert!(ui.get_close_confirm_open());
        assert_eq!(ui.get_close_confirm_focus_index(), 1);
        assert!(app.0.borrow_mut().take_command().is_none());
        ui.invoke_close_confirm_cancel();
        assert!(!ui.get_close_confirm_open());
        assert!(app.0.borrow_mut().take_command().is_none());

        // Close tabs to the right prompts for 2 tabs and closes k2 & k3 on accept.
        ui.invoke_tab_close_right(0);
        assert!(ui.get_close_confirm_open());
        assert_eq!(ui.get_close_confirm_title().as_str(), "Close 2 tabs?");
        ui.invoke_close_confirm_accept();
        assert!(!ui.get_close_confirm_open());
        let mut closed_ids = Vec::new();
        while let Some((_, cmd)) = app.0.borrow_mut().take_command() {
            if let AppCommand::CloseSession { session_id, .. } = cmd {
                closed_ids.push(session_id);
            }
        }
        assert_eq!(closed_ids, vec![k2.id, k3.id]);

        // Close others with "Don't ask again" persists confirm_close_active_tab = false.
        ui.invoke_tab_close_others(1);
        assert!(ui.get_close_confirm_open());
        ui.set_close_confirm_dont_ask(true);
        ui.invoke_close_confirm_accept();
        assert!(!ui.get_settings_confirm_close_active_tab());
        let mut saw_pref = false;
        let mut saw_k1_close = false;
        while let Some((_, cmd)) = app.0.borrow_mut().take_command() {
            match cmd {
                AppCommand::Mutate {
                    operation: cm_core::application::WorkspaceMutation::SetPreferences { value },
                    ..
                } if !value.confirm_close_active_tab => saw_pref = true,
                AppCommand::CloseSession { session_id, .. } if session_id == k1.id => {
                    saw_k1_close = true
                }
                _ => {}
            }
        }
        assert!(saw_pref, "Don't ask again must persist SetPreferences");
        assert!(saw_k1_close);

        // Next close on a fresh active tab proceeds immediately with no dialog.
        let k4 = open_test_ssh_session(&ui, &app, &shared, SessionId(954), 1);
        while app.0.borrow_mut().take_command().is_some() {}
        let k4_idx = tab_index(&shared, k4).expect("k4 tab index");
        ui.invoke_close_tab(k4_idx as i32);
        assert!(!ui.get_close_confirm_open());
        assert!(matches!(
            app.0.borrow_mut().take_command().map(|(_, c)| c),
            Some(AppCommand::CloseSession { session_id, .. }) if session_id == k4.id
        ));
    }

    #[test]
    fn browser_move_tab_reorders_tab_order_and_tracks_active_tab() {
        let observer = Rc::new(RecordingRdpPresentationObserver::default());
        let (ui, app, shared) = rdp_test_ui(observer);
        shared.borrow_mut().bootstrap = Some(test_bootstrap_limits(8, 2));

        let k1 = open_test_ssh_session(&ui, &app, &shared, SessionId(961), 1);
        let k2 = open_test_ssh_session(&ui, &app, &shared, SessionId(962), 1);
        let k3 = open_test_ssh_session(&ui, &app, &shared, SessionId(963), 1);
        ui.invoke_open_tab_rename(0);
        ui.invoke_commit_tab_rename("Tab A".into());
        ui.invoke_open_tab_rename(1);
        ui.invoke_commit_tab_rename("Tab B".into());
        ui.invoke_open_tab_rename(2);
        ui.invoke_commit_tab_rename("Tab C".into());

        ui.invoke_request_tab_select(1);
        assert_eq!(ui.get_active_tab(), 1);
        assert_eq!(current_key(&shared), Some(k2));

        ui.invoke_move_tab(1, 0);
        assert_eq!(ui.get_active_tab(), 0);
        assert_eq!(ui.get_tabs().row_data(0).unwrap().title.as_str(), "Tab B");
        assert_eq!(ui.get_tabs().row_data(1).unwrap().title.as_str(), "Tab A");
        assert_eq!(ui.get_tabs().row_data(2).unwrap().title.as_str(), "Tab C");
        assert_eq!(shared.borrow().sessions.key_at(0), Some(k2));
        assert_eq!(shared.borrow().sessions.key_at(1), Some(k1));
        assert_eq!(shared.borrow().sessions.key_at(2), Some(k3));
    }

    #[test]
    fn browser_new_tab_button_home_toggle_and_session_recents() {
        let observer = Rc::new(RecordingRdpPresentationObserver::default());
        let (ui, app, shared) = rdp_test_ui(observer);
        ui.set_launchpad_recents(ModelRc::from(
            shared.borrow().launchpad_recents_model.clone(),
        ));
        ui.set_new_tab_recents(ModelRc::from(shared.borrow().new_tab_recents_model.clone()));

        assert!(ui.get_new_tab_available());
        assert!(ui.get_pane_split_available());
        assert!(ui.get_pane_manip_available());
        assert!(ui.get_pane_move_available());
        assert!(ui.get_session_drag_available());
        assert!(!ui.get_pane_detach_available());
        assert!(!ui.get_pane_broadcast_available());
        assert!(!ui.get_qc_save_available());
        assert!(!ui.get_layouts_available());

        let mut bootstrap = test_bootstrap_limits(8, 2);
        let mut connections = Vec::new();
        for idx in 1..=6i64 {
            connections.push(
                cm_core::Connection::new(
                    ConnectionId::new(1000 + idx),
                    None,
                    format!("Server {idx}"),
                    ConnectionKind::Ssh,
                    cm_core::ConnectionSettings::Ssh(cm_core::SshSettings::new(
                        format!("srv{idx}.example.com"),
                        22,
                        "ops",
                        cm_core::SshAuthMethod::Password,
                    )),
                    None,
                    idx,
                    0,
                    0,
                )
                .unwrap(),
            );
        }
        bootstrap.workspace.connections = connections;
        shared.borrow_mut().workspace = Some(bootstrap.workspace.clone());
        shared.borrow_mut().bootstrap = Some(bootstrap.clone());

        // Without local-terminal-available, '+' opens Launchpad/Home instead of dead-clicking.
        ui.set_local_terminal_available(false);
        ui.set_launchpad_open(false);
        ui.invoke_new_tab();
        assert!(ui.get_launchpad_open());
        assert!(app.0.borrow_mut().take_command().is_none());

        // With local-terminal-available + Capability::GatewayTerminal, '+' spawns GatewayTerminal.
        bootstrap
            .capabilities
            .push(cm_core::application::Capability::GatewayTerminal);
        shared.borrow_mut().bootstrap = Some(bootstrap);
        ui.set_local_terminal_available(true);
        ui.invoke_new_tab();
        let (local_req, local_cmd) = app
            .0
            .borrow_mut()
            .take_command()
            .expect("GatewayTerminal open");
        assert!(matches!(
            local_cmd,
            AppCommand::OpenSession {
                target: SessionTarget::GatewayTerminal,
                ..
            }
        ));
        assert!(handle_completion(
            &ui,
            &shared,
            local_req,
            &Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                id: SessionId(970),
                generation: 1,
                kind: ConnectionKind::LocalTerminal,
                status: cm_core::application::ApplicationSessionStatus::Connected,
                saved_connection_id: None,
                rdp_resize_ready: false,
            }))
        ));
        let _ = app.0.borrow_mut().take_command();
        assert!(!ui.get_launchpad_open());

        // Opening Home shows Launchpad; re-clicking the already-active tab clears Launchpad.
        ui.invoke_open_home_tab();
        assert!(ui.get_launchpad_open());
        ui.invoke_request_tab_select(0);
        assert!(!ui.get_launchpad_open());

        // Record 6 saved connection opens -> launchpad-recents holds 6, new-tab-recents caps at top 5.
        for idx in 1..=6i64 {
            open_saved_connection(
                &ui,
                &shared,
                ConnectionId::new(1000 + idx),
                OpenPlacement::NewTab,
            );
            let _ = app.0.borrow_mut().take_command();
        }
        assert_eq!(ui.get_launchpad_recents().row_count(), 6);
        assert_eq!(ui.get_new_tab_recents().row_count(), 5);
        assert_eq!(
            ui.get_new_tab_recents().row_data(0).unwrap().name.as_str(),
            "Server 6"
        );
        assert_eq!(
            ui.get_new_tab_recents().row_data(4).unwrap().name.as_str(),
            "Server 2"
        );

        // Activating a recent from the '+' context menu opens that exact saved connection.
        ui.invoke_open_new_tab_recent("1003".into());
        let (_, recent_cmd) = app
            .0
            .borrow_mut()
            .take_command()
            .expect("open new-tab recent");
        assert!(matches!(
            recent_cmd,
            AppCommand::OpenSession {
                target: SessionTarget::Saved(id),
                ..
            } if id == ConnectionId::new(1003)
        ));
        assert_eq!(
            ui.get_new_tab_recents().row_data(0).unwrap().name.as_str(),
            "Server 3"
        );

        // Deleting Server 3 (1003) and Server 6 (1006) via authoritative workspace
        // install prunes them from UiState::session_recents and both UI models.
        let mut pruned_ws = shared.borrow().workspace.clone().expect("workspace");
        pruned_ws.revision = cm_core::application::WorkspaceRevision(2);
        pruned_ws
            .connections
            .retain(|c| c.id != ConnectionId::new(1003) && c.id != ConnectionId::new(1006));
        crate::application_ui::events::install_workspace(&ui, &shared, pruned_ws);
        assert!(
            !shared
                .borrow()
                .session_recents
                .iter()
                .any(|(id, _)| *id == ConnectionId::new(1003) || *id == ConnectionId::new(1006)),
            "deleted ConnectionIds must be pruned from session_recents"
        );
        assert_eq!(ui.get_launchpad_recents().row_count(), 4);
        assert_eq!(ui.get_new_tab_recents().row_count(), 4);
        assert_eq!(
            ui.get_new_tab_recents().row_data(0).unwrap().name.as_str(),
            "Server 5"
        );
    }

    #[test]
    fn browser_read_only_close_confirm_hides_dont_ask_and_skips_preferences() {
        let observer = Rc::new(RecordingRdpPresentationObserver::default());
        let (ui, app, shared) = rdp_test_ui(observer);
        crate::application_ui::preferences::wire_preferences(&ui, &shared);
        let bootstrap = test_bootstrap_limits(8, 2);
        {
            let mut state = shared.borrow_mut();
            state.revision = Some(bootstrap.workspace_revision);
            state.control = Some(bootstrap.control);
            state.bootstrap = Some(bootstrap.clone());
        }
        crate::application_ui::preferences::install_preferences(
            &ui,
            &bootstrap.preferences,
            &shared,
        );
        ui.set_workspace_writable(true);

        let _k1 = open_test_ssh_session(&ui, &app, &shared, SessionId(981), 1);
        while app.0.borrow_mut().take_command().is_some() {}
        // Transition to read-only before invoking close confirmation.
        shared.borrow_mut().control =
            Some(cm_core::application::ApplicationControl::ReadOnlyOtherApplication);
        ui.set_workspace_writable(false);

        ui.invoke_close_tab(0);
        assert!(ui.get_close_confirm_open());
        assert!(
            !ui.get_close_confirm_allow_dont_ask(),
            "read-only browser must hide Don't ask again in CloseConfirmationDialog"
        );

        // Even if forced true before accepting, confirm_close_active_tab stays true
        // and desired_preferences is never latched.
        ui.set_close_confirm_dont_ask(true);
        ui.invoke_close_confirm_accept();
        assert!(ui.get_settings_confirm_close_active_tab());
        assert!(shared.borrow().desired_preferences.is_none());
        while let Some((_, cmd)) = app.0.borrow_mut().take_command() {
            assert!(
                !matches!(
                    cmd,
                    AppCommand::Mutate {
                        operation: cm_core::application::WorkspaceMutation::SetPreferences { .. },
                        ..
                    }
                ),
                "read-only close accept must never submit SetPreferences"
            );
        }
    }

    #[test]
    fn browser_split_open_refreshes_auto_tab_title_and_preserves_custom_title() {
        let observer = Rc::new(RecordingRdpPresentationObserver::default());
        let (ui, app, shared) = rdp_test_ui(observer);
        shared.borrow_mut().bootstrap = Some(test_bootstrap_limits(8, 2));

        let _first = open_test_ssh_session(&ui, &app, &shared, SessionId(991), 1);
        let beta = cm_core::Connection::new(
            ConnectionId::new(992),
            None,
            "Host Beta".into(),
            ConnectionKind::Ssh,
            cm_core::ConnectionSettings::Ssh(cm_core::SshSettings::new(
                "beta.example.com",
                22,
                "ops",
                cm_core::SshAuthMethod::Password,
            )),
            None,
            1,
            0,
            0,
        )
        .unwrap();
        let gamma = cm_core::Connection::new(
            ConnectionId::new(993),
            None,
            "Host Gamma".into(),
            ConnectionKind::Ssh,
            cm_core::ConnectionSettings::Ssh(cm_core::SshSettings::new(
                "gamma.example.com",
                22,
                "ops",
                cm_core::SshAuthMethod::Password,
            )),
            None,
            2,
            0,
            0,
        )
        .unwrap();
        if let Some(ws) = shared.borrow_mut().workspace.as_mut() {
            ws.connections.push(beta);
            ws.connections.push(gamma);
        }

        // Auto title updates to newly focused split pane's title ("Host Beta").
        ui.invoke_connect_in_split_row("992".into());
        let (req2, _) = app.0.borrow_mut().take_command().expect("split beta");
        assert!(handle_completion(
            &ui,
            &shared,
            req2,
            &Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                id: SessionId(992),
                generation: 1,
                kind: ConnectionKind::Ssh,
                status: cm_core::application::ApplicationSessionStatus::Connected,
                saved_connection_id: Some(ConnectionId::new(992)),
                rdp_resize_ready: false,
            }))
        ));
        let _ = app.0.borrow_mut().take_command();
        assert_eq!(
            ui.get_tabs().row_data(0).unwrap().title.as_str(),
            "Host Beta"
        );

        // Custom title is preserved when another focused split pane opens ("Host Gamma").
        ui.invoke_open_tab_rename(0);
        ui.invoke_commit_tab_rename("Pinned Deck".into());
        assert_eq!(
            ui.get_tabs().row_data(0).unwrap().title.as_str(),
            "Pinned Deck"
        );

        ui.invoke_connect_in_split_row("993".into());
        let (req3, _) = app.0.borrow_mut().take_command().expect("split gamma");
        assert!(handle_completion(
            &ui,
            &shared,
            req3,
            &Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                id: SessionId(993),
                generation: 1,
                kind: ConnectionKind::Ssh,
                status: cm_core::application::ApplicationSessionStatus::Connected,
                saved_connection_id: Some(ConnectionId::new(993)),
                rdp_resize_ready: false,
            }))
        ));
        let _ = app.0.borrow_mut().take_command();
        assert_eq!(
            ui.get_tabs().row_data(0).unwrap().title.as_str(),
            "Pinned Deck"
        );
    }

    fn test_ssh_conn(id: i64, name: &str) -> cm_core::Connection {
        cm_core::Connection::new(
            ConnectionId::new(id),
            None,
            name.into(),
            ConnectionKind::Ssh,
            cm_core::ConnectionSettings::Ssh(cm_core::SshSettings::new(
                format!("h{id}.example.com"),
                22,
                "ops",
                cm_core::SshAuthMethod::Password,
            )),
            None,
            id,
            0,
            0,
        )
        .unwrap()
    }

    fn test_rdp_conn(id: i64, name: &str) -> cm_core::Connection {
        cm_core::Connection::new(
            ConnectionId::new(id),
            None,
            name.into(),
            ConnectionKind::Rdp,
            cm_core::ConnectionSettings::Rdp(cm_core::RdpSettings {
                host: format!("rdp{id}.example.com"),
                port: 3389,
                domain: None,
                username: Some("admin".into()),
                width: MAX_RDP_FRAME_WIDTH,
                height: MAX_RDP_FRAME_HEIGHT,
                color_depth: 32,
            }),
            None,
            id,
            0,
            0,
        )
        .unwrap()
    }

    #[test]
    fn browser_default_split_decision_picker_and_pane_limit_toast() {
        let observer = Rc::new(RecordingRdpPresentationObserver::default());
        let (ui, app, shared) = rdp_test_ui(observer);
        crate::application_ui::palette::wire(&ui, &shared);

        assert!(ui.get_pane_split_available());
        assert!(ui.get_pane_manip_available());
        assert!(ui.get_session_drag_available());
        assert_eq!(ui.get_max_panes(), MAX_PANES as i32);

        let mut bootstrap = test_bootstrap_limits(8, 2);
        bootstrap
            .capabilities
            .push(cm_core::application::Capability::GatewayTerminal);
        bootstrap.workspace.connections = vec![
            test_ssh_conn(2101, "Prod SSH"),
            test_rdp_conn(2102, "Win RDP"),
        ];
        shared.borrow_mut().workspace = Some(bootstrap.workspace.clone());
        shared.borrow_mut().bootstrap = Some(bootstrap);
        shared.borrow_mut().control =
            Some(cm_core::application::ApplicationControl::ControlledByThisApplication);
        ui.set_local_terminal_available(true);

        // 1. Saved SSH pane -> Split right opens the same saved connection in HSplit.
        open_saved_connection(&ui, &shared, ConnectionId::new(2101), OpenPlacement::NewTab);
        let (req1, _) = app.0.borrow_mut().take_command().expect("open saved ssh");
        assert!(handle_completion(
            &ui,
            &shared,
            req1,
            &Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                id: SessionId(2101),
                generation: 1,
                kind: ConnectionKind::Ssh,
                status: cm_core::application::ApplicationSessionStatus::Connected,
                saved_connection_id: Some(ConnectionId::new(2101)),
                rdp_resize_ready: false,
            }))
        ));
        let _ = app.0.borrow_mut().take_command();

        ui.invoke_split_pane_h();
        let (req2, cmd2) = app.0.borrow_mut().take_command().expect("same-conn split");
        assert!(matches!(
            cmd2,
            AppCommand::OpenSession {
                target: SessionTarget::Saved(id),
                ..
            } if id == ConnectionId::new(2101)
        ));
        assert!(handle_completion(
            &ui,
            &shared,
            req2,
            &Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                id: SessionId(2102),
                generation: 1,
                kind: ConnectionKind::Ssh,
                status: cm_core::application::ApplicationSessionStatus::Connected,
                saved_connection_id: Some(ConnectionId::new(2101)),
                rdp_resize_ready: false,
            }))
        ));
        let _ = app.0.borrow_mut().take_command();
        assert_eq!(ui.get_pane_cells().row_count(), 2);

        // 2. Quick-connect SSH pane -> Split down opens SplitPicker with QuickConnect hint.
        shared
            .borrow_mut()
            .sessions
            .current
            .as_mut()
            .unwrap()
            .saved_connection_id = None;
        ui.invoke_split_pane_v();
        assert!(ui.get_palette_open());
        assert_eq!(
            ui.get_palette_hint().as_str(),
            crate::pane_split::SplitPickerReason::QuickConnect.hint()
        );
        assert!(app.0.borrow_mut().take_command().is_none());

        // Filtering in SplitPicker and activating "Local shell" opens GatewayTerminal in VSplit.
        ui.invoke_palette_edited("Local shell".into());
        assert!(ui.get_palette_actions().row_count() >= 1);
        ui.set_palette_open(false);
        ui.invoke_palette_activated(0);
        let (req3, cmd3) = app
            .0
            .borrow_mut()
            .take_command()
            .expect("split picker local shell");
        assert!(matches!(
            cmd3,
            AppCommand::OpenSession {
                target: SessionTarget::GatewayTerminal,
                ..
            }
        ));
        assert!(handle_completion(
            &ui,
            &shared,
            req3,
            &Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                id: SessionId(2103),
                generation: 1,
                kind: ConnectionKind::LocalTerminal,
                status: cm_core::application::ApplicationSessionStatus::Connected,
                saved_connection_id: None,
                rdp_resize_ready: false,
            }))
        ));
        let _ = app.0.borrow_mut().take_command();
        assert_eq!(ui.get_pane_cells().row_count(), 3);

        // 3. Unsaved GatewayTerminal pane -> Split right spawns GatewayTerminal directly.
        ui.invoke_split_pane_h();
        let (req4, cmd4) = app
            .0
            .borrow_mut()
            .take_command()
            .expect("default local split");
        assert!(matches!(
            cmd4,
            AppCommand::OpenSession {
                target: SessionTarget::GatewayTerminal,
                ..
            }
        ));
        assert!(handle_completion(
            &ui,
            &shared,
            req4,
            &Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                id: SessionId(2104),
                generation: 1,
                kind: ConnectionKind::LocalTerminal,
                status: cm_core::application::ApplicationSessionStatus::Connected,
                saved_connection_id: None,
                rdp_resize_ready: false,
            }))
        ));
        let _ = app.0.borrow_mut().take_command();
        assert_eq!(ui.get_pane_cells().row_count(), 4);

        // 4. Saved RDP pane -> Split right opens SplitPicker with RDP hint (never silent duplicate).
        shared.borrow_mut().sessions.current.as_mut().unwrap().kind = ConnectionKind::Rdp;
        shared
            .borrow_mut()
            .sessions
            .current
            .as_mut()
            .unwrap()
            .saved_connection_id = Some(ConnectionId::new(2102));
        ui.invoke_split_pane_h();
        assert!(ui.get_palette_open());
        assert_eq!(
            ui.get_palette_hint().as_str(),
            crate::pane_split::SplitPickerReason::Rdp.hint()
        );
        ui.set_palette_open(false);
        ui.invoke_palette_closed();

        // 5. Fill up to MAX_PANES (6) and verify pane-limit toast on both split and split-with.
        for next_id in [2105u64, 2106] {
            open_saved_connection_in_split(
                &ui,
                &shared,
                ConnectionId::new(2101),
                PaneLayout::HSplit,
                Side::After,
            );
            let (req, _) = app.0.borrow_mut().take_command().expect("fill pane");
            assert!(handle_completion(
                &ui,
                &shared,
                req,
                &Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                    id: SessionId(next_id),
                    generation: 1,
                    kind: ConnectionKind::Ssh,
                    status: cm_core::application::ApplicationSessionStatus::Connected,
                    saved_connection_id: Some(ConnectionId::new(2101)),
                    rdp_resize_ready: false,
                }))
            ));
            let _ = app.0.borrow_mut().take_command();
        }
        assert_eq!(ui.get_pane_cells().row_count(), MAX_PANES);

        let toasts_before = shared.borrow().toast_model.row_count();
        ui.invoke_split_pane_h();
        assert!(app.0.borrow_mut().take_command().is_none());
        assert!(!ui.get_palette_open());
        assert_eq!(shared.borrow().toast_model.row_count(), toasts_before + 1);
        assert_eq!(
            shared
                .borrow()
                .toast_model
                .row_data(toasts_before)
                .unwrap()
                .message
                .as_str(),
            "This tab already has the maximum of 6 panes."
        );

        ui.invoke_split_pane_v_with();
        assert!(!ui.get_palette_open());
        assert_eq!(shared.borrow().toast_model.row_count(), toasts_before + 2);
        assert_eq!(
            shared
                .borrow()
                .toast_model
                .row_data(toasts_before + 1)
                .unwrap()
                .message
                .as_str(),
            "This tab already has the maximum of 6 panes."
        );
    }

    #[test]
    fn browser_split_floor_guard_refuses_sliver_and_clamps_dividers() {
        let observer = Rc::new(RecordingRdpPresentationObserver::default());
        let (ui, app, shared) = rdp_test_ui(observer);
        crate::application_ui::palette::wire(&ui, &shared);

        let mut bootstrap = test_bootstrap_limits(8, 2);
        bootstrap.workspace.connections = vec![test_ssh_conn(2201, "Prod SSH")];
        shared.borrow_mut().workspace = Some(bootstrap.workspace.clone());
        shared.borrow_mut().bootstrap = Some(bootstrap);
        shared.borrow_mut().control =
            Some(cm_core::application::ApplicationControl::ControlledByThisApplication);

        open_saved_connection(&ui, &shared, ConnectionId::new(2201), OpenPlacement::NewTab);
        let (req1, _) = app.0.borrow_mut().take_command().expect("open root ssh");
        assert!(handle_completion(
            &ui,
            &shared,
            req1,
            &Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                id: SessionId(2201),
                generation: 1,
                kind: ConnectionKind::Ssh,
                status: cm_core::application::ApplicationSessionStatus::Connected,
                saved_connection_id: Some(ConnectionId::new(2201)),
                rdp_resize_ready: false,
            }))
        ));
        let _ = app.0.borrow_mut().take_command();

        // Simulate a 1024x720 browser split area.
        ui.invoke_split_area_resized(1024.0, 720.0);

        let mut next_id = 2202u64;
        let mut refused = false;
        let toasts_before = shared.borrow().toast_model.row_count();
        for step in 0..(MAX_PANES - 1) {
            if step % 2 == 0 {
                ui.invoke_split_pane_h();
            } else {
                ui.invoke_split_pane_v();
            }
            let pending = app.0.borrow_mut().take_command();
            if let Some((req, _)) = pending {
                assert!(handle_completion(
                    &ui,
                    &shared,
                    req,
                    &Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                        id: SessionId(next_id),
                        generation: 1,
                        kind: ConnectionKind::Ssh,
                        status: cm_core::application::ApplicationSessionStatus::Connected,
                        saved_connection_id: Some(ConnectionId::new(2201)),
                        rdp_resize_ready: false,
                    }))
                ));
                let _ = app.0.borrow_mut().take_command();
                next_id += 1;
            } else {
                refused = true;
                break;
            }
        }
        assert!(
            refused,
            "alternating browser splits at 1024x720 must refuse sliver"
        );
        assert_eq!(shared.borrow().toast_model.row_count(), toasts_before + 1);
        let toast = shared.borrow().toast_model.row_data(toasts_before).unwrap();
        assert_eq!(toast.kind, 2, "refusal toast must be warning kind");
        assert_eq!(
            toast.message.as_str(),
            crate::pane_split::PANE_TOO_SMALL_TOAST
        );

        // Split-with picker must also refuse immediately when too small.
        let toasts_before_picker = shared.borrow().toast_model.row_count();
        ui.invoke_split_pane_h_with();
        assert!(!ui.get_palette_open());
        assert_eq!(
            shared.borrow().toast_model.row_count(),
            toasts_before_picker + 1
        );

        // Divider clamping on a 644x404 split area prevents squashing below 160x96.
        ui.invoke_split_area_resized(644.0, 404.0);
        let (gid, root_min) = {
            let mut state = shared.borrow_mut();
            let gid = state.sessions.tab_order[0];
            let group = state.sessions.pane_groups.get_mut(&gid).unwrap();
            while group.panes.len() > 2 {
                let last = group.panes.len() - 1;
                let _ = group.remove_pane(last);
            }
            let limits = pane_extent_limits(&ui, 644.0, 404.0);
            let (min_r, _) = group.pane_group.divider_ratio_bounds(0, limits).unwrap();
            (gid, min_r)
        };
        let _ = gid;
        ui.invoke_pane_divider_moved(0, 0.15);
        assert!(
            (ui.get_pane_cells().row_data(0).unwrap().w - root_min).abs() < 1e-4,
            "divider drag must clamp HSplit to min floor ratio"
        );
    }

    #[test]
    fn browser_floor_guard_refuses_move_resplit_zoomed_and_drag_preview() {
        let observer = Rc::new(RecordingRdpPresentationObserver::default());
        let (ui, app, shared) = rdp_test_ui(observer);
        crate::application_ui::palette::wire(&ui, &shared);

        let mut bootstrap = test_bootstrap_limits(8, 2);
        bootstrap.workspace.connections = vec![test_ssh_conn(2301, "Prod SSH")];
        shared.borrow_mut().workspace = Some(bootstrap.workspace.clone());
        shared.borrow_mut().bootstrap = Some(bootstrap);
        shared.borrow_mut().control =
            Some(cm_core::application::ApplicationControl::ControlledByThisApplication);

        // Open Tab 0 with 2 HSplit panes and Tab 1 with 1 pane at a wide area.
        ui.invoke_split_area_resized(1200.0, 800.0);
        let open_conn = |id: u64, placement: OpenPlacement| {
            open_saved_connection(&ui, &shared, ConnectionId::new(2301), placement);
            let req = app.0.borrow_mut().take_command().expect("open cmd").0;
            assert!(handle_completion(
                &ui,
                &shared,
                req,
                &Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                    id: SessionId(id),
                    generation: 1,
                    kind: ConnectionKind::Ssh,
                    status: cm_core::application::ApplicationSessionStatus::Connected,
                    saved_connection_id: Some(ConnectionId::new(2301)),
                    rdp_resize_ready: false,
                }))
            ));
            let _ = app.0.borrow_mut().take_command();
        };
        open_conn(2301, OpenPlacement::NewTab);
        ui.invoke_split_pane_h();
        let req2 = app.0.borrow_mut().take_command().expect("split cmd").0;
        assert!(handle_completion(
            &ui,
            &shared,
            req2,
            &Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                id: SessionId(2302),
                generation: 1,
                kind: ConnectionKind::Ssh,
                status: cm_core::application::ApplicationSessionStatus::Connected,
                saved_connection_id: Some(ConnectionId::new(2301)),
                rdp_resize_ready: false,
            }))
        ));
        let _ = app.0.borrow_mut().take_command();
        open_conn(2303, OpenPlacement::NewTab);
        // Select Tab 0 (2 panes).
        ui.set_active_tab(0);
        ui.invoke_split_area_resized(400.0, 400.0);

        let toast_count = || shared.borrow().toast_model.row_count();
        let last_toast = || {
            shared
                .borrow()
                .toast_model
                .row_data(toast_count() - 1)
                .unwrap()
        };

        // 1) move_browser_pane_to_tab (Tab 1 -> Tab 0 HSplit = 3 panes in 400px) refused.
        let before = toast_count();
        assert!(!move_browser_pane_to_tab(
            &ui,
            &shared,
            BrowserPaneMoveSpec {
                src_tab: 1,
                src_pane: 0,
                dst_tab: 0,
                dst_pane: 0,
                layout: PaneLayout::HSplit,
                side: Side::After,
            },
        ));
        assert_eq!(toast_count(), before + 1);
        assert_eq!(last_toast().kind, 2);
        assert_eq!(
            last_toast().message.as_str(),
            crate::pane_split::PANE_TOO_SMALL_TOAST
        );
        assert_eq!(shared.borrow().sessions.tab_order.len(), 2);

        // 2) Zoomed tab refuses sub-floor split without clearing zoomed_pane.
        let gid0 = shared.borrow().sessions.tab_order[0];
        shared
            .borrow_mut()
            .sessions
            .pane_groups
            .get_mut(&gid0)
            .unwrap()
            .zoomed_pane = Some(0);
        assert_eq!(
            active_tab_split_check(&ui, &shared.borrow(), PaneLayout::HSplit),
            SplitCheck::TooSmall
        );
        let before = toast_count();
        ui.invoke_split_pane_h();
        assert!(app.0.borrow_mut().take_command().is_none());
        assert_eq!(toast_count(), before + 1);
        assert_eq!(last_toast().kind, 2);
        assert_eq!(
            last_toast().message.as_str(),
            crate::pane_split::PANE_TOO_SMALL_TOAST
        );
        assert_eq!(
            shared.borrow().sessions.pane_groups[&gid0].zoomed_pane,
            Some(0)
        );
        let before = toast_count();
        ui.invoke_split_pane_h_with();
        assert!(!ui.get_palette_open());
        assert_eq!(toast_count(), before + 1);
        assert_eq!(
            shared.borrow().sessions.pane_groups[&gid0].zoomed_pane,
            Some(0)
        );
        let before = toast_count();
        assert!(
            build_active_split_placement_at(&ui, &shared, None, PaneLayout::HSplit, Side::After)
                .is_none()
        );
        assert_eq!(toast_count(), before + 1);
        shared
            .borrow_mut()
            .sessions
            .pane_groups
            .get_mut(&gid0)
            .unwrap()
            .zoomed_pane = None;

        // 3) Drag hover previews reject sub-floor edge zones (tab dock & tree-to-session).
        let gutter = ui.global::<crate::Theme>().get_pane_split_gutter();
        {
            let state = shared.borrow();
            let geom = DropPointerGeometry {
                pointer_x: 10.0,
                pointer_y: 200.0,
                area_w: 400.0,
                area_h: 400.0,
                split_gutter: gutter,
            };
            let (dock_ov, dock_hit) = evaluate_browser_tab_dock_hit(&ui, &state, 1, geom);
            assert!(dock_hit.is_none());
            assert!(!dock_ov.visible);
            assert_eq!(dock_ov.hint, crate::pane_split::PANE_TOO_SMALL_TOAST);

            let (tree_ov, tree_hit) = evaluate_browser_tree_session_hit(&ui, &state, geom);
            assert!(tree_hit.is_none());
            assert!(!tree_ov.visible);
            assert_eq!(tree_ov.hint, crate::pane_split::PANE_TOO_SMALL_TOAST);
        }

        // 4) Intra-tab resplit_browser_pane_within_active_tab & evaluate_browser_pane_drag_hit
        //    refuse sub-floor edge re-split while keeping Center swap allowed.
        ui.invoke_split_area_resized(300.0, 400.0);
        let before = toast_count();
        assert!(!resplit_browser_pane_within_active_tab(
            &ui,
            &shared,
            1,
            0,
            PaneLayout::HSplit,
            Side::Before,
        ));
        assert_eq!(toast_count(), before + 1);
        assert_eq!(last_toast().kind, 2);
        assert_eq!(
            last_toast().message.as_str(),
            crate::pane_split::PANE_TOO_SMALL_TOAST
        );
        {
            let state = shared.borrow();
            let edge_geom = DropPointerGeometry {
                pointer_x: 6.0,
                pointer_y: 200.0,
                area_w: 300.0,
                area_h: 400.0,
                split_gutter: gutter,
            };
            let (edge_ov, edge_hit) = evaluate_browser_pane_drag_hit(&ui, &state, 1, edge_geom);
            assert!(edge_hit.is_none());
            assert!(!edge_ov.visible);
            assert_eq!(edge_ov.hint, crate::pane_split::PANE_TOO_SMALL_TOAST);

            let center_geom = DropPointerGeometry {
                pointer_x: 75.0,
                pointer_y: 200.0,
                area_w: 300.0,
                area_h: 400.0,
                split_gutter: gutter,
            };
            let (center_ov, center_hit) =
                evaluate_browser_pane_drag_hit(&ui, &state, 1, center_geom);
            assert!(center_ov.visible, "Center swap must remain allowed");
            assert_eq!(center_hit, Some((0, crate::pane_drag::DropZone::Center)));
        }
    }

    #[test]
    fn browser_split_and_picker_enforce_read_only_authority_gate() {
        let observer = Rc::new(RecordingRdpPresentationObserver::default());
        let (ui, app, shared) = rdp_test_ui(observer);
        crate::application_ui::palette::wire(&ui, &shared);

        let mut bootstrap = test_bootstrap_limits(8, 2);
        bootstrap
            .capabilities
            .push(cm_core::application::Capability::GatewayTerminal);
        bootstrap.workspace.connections = vec![test_ssh_conn(2201, "Alpha")];
        shared.borrow_mut().workspace = Some(bootstrap.workspace.clone());
        shared.borrow_mut().bootstrap = Some(bootstrap);
        shared.borrow_mut().control =
            Some(cm_core::application::ApplicationControl::ControlledByThisApplication);
        ui.set_local_terminal_available(true);

        open_saved_connection(&ui, &shared, ConnectionId::new(2201), OpenPlacement::NewTab);
        let (req, _) = app.0.borrow_mut().take_command().expect("open alpha");
        assert!(handle_completion(
            &ui,
            &shared,
            req,
            &Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                id: SessionId(2201),
                generation: 1,
                kind: ConnectionKind::Ssh,
                status: cm_core::application::ApplicationSessionStatus::Connected,
                saved_connection_id: Some(ConnectionId::new(2201)),
                rdp_resize_ready: false,
            }))
        ));
        let _ = app.0.borrow_mut().take_command();

        // Open SplitPicker while writable, then lose authority before activating.
        ui.invoke_split_pane_h_with();
        assert!(ui.get_palette_open());
        shared.borrow_mut().session_recents.clear();
        shared.borrow_mut().control =
            Some(cm_core::application::ApplicationControl::ReadOnlyOtherApplication);

        ui.set_palette_open(false);
        ui.invoke_palette_activated(0); // Local shell or saved connection
        assert!(app.0.borrow_mut().take_command().is_none());
        assert!(shared.borrow().session_recents.is_empty());

        // Direct split, split-with, Ctrl+Shift+\, Ctrl+Shift+-, and ConnectInSplitSaved all toast read-only.
        let cs = crate::input::MOD_CTRL | crate::input::MOD_SHIFT;
        let toasts_before = shared.borrow().toast_model.row_count();
        ui.invoke_split_pane_h();
        ui.invoke_split_pane_v();
        ui.invoke_split_pane_h_with();
        ui.invoke_key_input("\\".into(), 0, cs);
        ui.invoke_key_input("-".into(), 0, cs);
        open_saved_connection_in_split(
            &ui,
            &shared,
            ConnectionId::new(2201),
            PaneLayout::HSplit,
            Side::After,
        );
        assert!(app.0.borrow_mut().take_command().is_none());
        assert!(!ui.get_palette_open());
        assert!(shared.borrow().session_recents.is_empty());
        assert_eq!(shared.borrow().toast_model.row_count(), toasts_before + 6);
        assert!(
            shared
                .borrow()
                .toast_model
                .row_data(toasts_before)
                .unwrap()
                .message
                .contains("read-only")
        );
    }

    #[test]
    fn browser_ctrl_shift_shortcuts_shift_page_scroll_and_rdp_suppression() {
        let observer = Rc::new(RecordingRdpPresentationObserver::default());
        let (ui, app, shared) = rdp_test_ui(observer);
        crate::application_ui::palette::wire(&ui, &shared);

        let mut bootstrap = test_bootstrap_limits(8, 2);
        bootstrap
            .capabilities
            .push(cm_core::application::Capability::GatewayTerminal);
        bootstrap.workspace.connections = vec![
            test_ssh_conn(2301, "Term Left"),
            test_rdp_conn(2302, "Win Right"),
        ];
        // Open terminal pane 0 and split RDP pane 1.
        let k0 = open_test_ssh_session(&ui, &app, &shared, SessionId(2301), 1);
        let snap = terminal_search_surface(100, 0);
        {
            let mut state = shared.borrow_mut();
            state.workspace = Some(bootstrap.workspace.clone());
            state.bootstrap = Some(bootstrap);
            state.control =
                Some(cm_core::application::ApplicationControl::ControlledByThisApplication);
            let view = state.sessions.current.as_mut().unwrap();
            view.latest = Some(snap);
            view.surface_valid = true;
            view.size = TerminalSize { cols: 80, rows: 24 };
            view.saved_connection_id = Some(ConnectionId::new(2301));
        }
        ui.set_local_terminal_available(true);

        // SessionActionsMenu opens even for connecting / disconnected tabs when authority is held.
        {
            shared
                .borrow_mut()
                .sessions
                .current
                .as_mut()
                .unwrap()
                .status = "connecting".into();
        }
        ui.invoke_open_session_actions();
        assert!(ui.get_session_actions_open());
        assert!(!ui.get_session_actions_terminal());
        ui.set_session_actions_open(false);
        {
            shared
                .borrow_mut()
                .sessions
                .current
                .as_mut()
                .unwrap()
                .status = "connected".into();
        }

        // Shift+PageUp scrolls locally by 24 rows; Shift+PageDown returns to 0; plain PageUp sends Key::PageUp.
        ui.invoke_key_input("".into(), 11, crate::input::MOD_SHIFT);
        let (_, up_cmd) = app.0.borrow_mut().take_command().expect("shift pgup");
        assert!(matches!(
            up_cmd,
            AppCommand::SetViewport {
                session_id,
                offset: 24,
                ..
            } if session_id == k0.id
        ));
        ui.invoke_key_input("".into(), 12, crate::input::MOD_SHIFT);
        let (_, dn_cmd) = app.0.borrow_mut().take_command().expect("shift pgdn");
        assert!(matches!(
            dn_cmd,
            AppCommand::SetViewport {
                session_id,
                offset: 0,
                ..
            } if session_id == k0.id
        ));
        ui.invoke_key_input("".into(), 11, 0);
        let (_, plain_cmd) = app.0.borrow_mut().take_command().expect("plain pgup");
        assert!(matches!(
            plain_cmd,
            AppCommand::SessionInput {
                input: cm_core::SessionInput::Key(cm_core::KeyEvent {
                    key: cm_core::Key::PageUp,
                    ..
                }),
                ..
            }
        ));

        // Open RDP pane 1 on the right via split.
        open_saved_connection_in_split(
            &ui,
            &shared,
            ConnectionId::new(2302),
            PaneLayout::HSplit,
            Side::After,
        );
        let (req_rdp, _) = app.0.borrow_mut().take_command().expect("open rdp split");
        let k1 = SessionKey {
            id: SessionId(2302),
            generation: 1,
        };
        assert!(handle_completion(
            &ui,
            &shared,
            req_rdp,
            &Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                id: k1.id,
                generation: k1.generation,
                kind: ConnectionKind::Rdp,
                status: cm_core::application::ApplicationSessionStatus::Connected,
                saved_connection_id: Some(ConnectionId::new(2302)),
                rdp_resize_ready: true,
            }))
        ));
        let _ = app.0.borrow_mut().take_command();
        // Give RDP pane a valid frame so RDP input submits cleanly.
        assert!(handle_notification(
            &ui,
            &shared,
            &AppNotification::RdpFrame {
                session_id: k1.id,
                session_generation: k1.generation,
                frame: Arc::new(FrameUpdate {
                    width: 2,
                    height: 2,
                    rgba: vec![0x11; 16],
                }),
            },
        ));
        while app.0.borrow_mut().take_command().is_some() {}

        // On RDP pane 1: Ctrl+Shift+\ releases modifiers, opens SplitPicker (RDP hint),
        // and suppresses the matching backslash key-up without leaking it to RDP.
        let cs = crate::input::MOD_CTRL | crate::input::MOD_SHIFT;
        ui.invoke_rdp_key_down("|".into(), 0, cs);
        assert!(ui.get_palette_open());
        assert_eq!(
            ui.get_palette_hint().as_str(),
            crate::pane_split::SplitPickerReason::Rdp.hint()
        );
        // Modifier release events were submitted to the RDP session.
        let (_, release_cmd) = app.0.borrow_mut().take_command().expect("rdp release keys");
        assert!(matches!(
            release_cmd,
            AppCommand::SessionInput {
                session_id,
                input: cm_core::SessionInput::Rdp(events),
                ..
            } if session_id == k1.id && !events.is_empty()
        ));
        ui.set_palette_open(false);
        ui.invoke_palette_closed();
        // Release of '\' / '|' is suppressed and sends zero RDP input.
        ui.invoke_rdp_key_up("\\".into(), 0, cs);
        assert!(app.0.borrow_mut().take_command().is_none());

        // On RDP pane 1: Ctrl+Shift+Left moves focus to terminal pane 0 and suppresses Left key-up.
        ui.invoke_rdp_key_down("".into(), 7, cs);
        assert_eq!(current_key(&shared), Some(k0));
        assert_eq!(ui.get_active_pane(), 0);
        // Drain modifier release on pane 1; Left key-up must send nothing.
        while app.0.borrow_mut().take_command().is_some() {}
        ui.invoke_rdp_key_up("".into(), 7, cs);
        assert!(app.0.borrow_mut().take_command().is_none());

        // On Terminal pane 0: Ctrl+Shift+Right moves focus back to pane 1,
        // Ctrl+Shift+W closes focused pane 1, and global Ctrl+Shift+E toggles sidebar.
        ui.invoke_key_input("".into(), 8, cs);
        assert_eq!(current_key(&shared), Some(k1));
        assert_eq!(ui.get_active_pane(), 1);

        ui.invoke_rdp_key_down("W".into(), 0, cs);
        let mut saw_close_k1 = false;
        while let Some((_, cmd)) = app.0.borrow_mut().take_command() {
            if matches!(cmd, AppCommand::CloseSession { session_id, .. } if session_id == k1.id) {
                saw_close_k1 = true;
            }
        }
        assert!(saw_close_k1, "Ctrl+Shift+W must close focused pane 1");

        // Global Ctrl+Shift: Arrows pass through on Home/global (false), E toggles sidebar (true),
        // and unwired B/D return false while their flags are false (Enter also passes through on Home).
        assert!(!ui.invoke_global_shortcut_pressed("".into(), 7, cs));
        assert!(!ui.invoke_global_shortcut_pressed("b".into(), 0, cs));
        assert!(!ui.invoke_global_shortcut_pressed("d".into(), 0, cs));
        assert!(!ui.invoke_global_shortcut_pressed("".into(), 1, cs));
    }

    #[test]
    fn browser_zoom_skips_hidden_sibling_raster_retires_credits_and_catches_up_on_restore() {
        let rdp_observer = Rc::new(RecordingRdpPresentationObserver::default());
        let term_observer = Rc::new(RecordingPresentationObserver::default());
        let (ui, app, shared) = rdp_test_ui(rdp_observer.clone());
        shared.borrow_mut().terminal_presentation_observer = term_observer.clone();
        *term_observer.window.borrow_mut() = Some(ui.as_weak());

        let mut bootstrap = test_bootstrap_limits(8, 2);
        bootstrap.workspace.connections = vec![
            test_ssh_conn(2401, "Term 0"),
            test_ssh_conn(2402, "Term 1"),
            test_rdp_conn(2403, "RDP 2"),
        ];
        shared.borrow_mut().workspace = Some(bootstrap.workspace.clone());
        shared.borrow_mut().bootstrap = Some(bootstrap);
        shared.borrow_mut().control =
            Some(cm_core::application::ApplicationControl::ControlledByThisApplication);

        // Open pane 0 (SSH), split pane 1 (SSH), split pane 2 (RDP).
        open_saved_connection(&ui, &shared, ConnectionId::new(2401), OpenPlacement::NewTab);
        let (req0, _) = app.0.borrow_mut().take_command().expect("open 0");
        let k0 = SessionKey {
            id: SessionId(2401),
            generation: 1,
        };
        assert!(handle_completion(
            &ui,
            &shared,
            req0,
            &Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                id: k0.id,
                generation: k0.generation,
                kind: ConnectionKind::Ssh,
                status: cm_core::application::ApplicationSessionStatus::Connected,
                saved_connection_id: Some(ConnectionId::new(2401)),
                rdp_resize_ready: false,
            }))
        ));
        let _ = app.0.borrow_mut().take_command();

        open_saved_connection_in_split(
            &ui,
            &shared,
            ConnectionId::new(2402),
            PaneLayout::HSplit,
            Side::After,
        );
        let (req1, _) = app.0.borrow_mut().take_command().expect("open 1");
        let k1 = SessionKey {
            id: SessionId(2402),
            generation: 1,
        };
        assert!(handle_completion(
            &ui,
            &shared,
            req1,
            &Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                id: k1.id,
                generation: k1.generation,
                kind: ConnectionKind::Ssh,
                status: cm_core::application::ApplicationSessionStatus::Connected,
                saved_connection_id: Some(ConnectionId::new(2402)),
                rdp_resize_ready: false,
            }))
        ));
        let _ = app.0.borrow_mut().take_command();

        open_saved_connection_in_split(
            &ui,
            &shared,
            ConnectionId::new(2403),
            PaneLayout::VSplit,
            Side::After,
        );
        let (req2, _) = app.0.borrow_mut().take_command().expect("open 2");
        let k2 = SessionKey {
            id: SessionId(2403),
            generation: 1,
        };
        assert!(handle_completion(
            &ui,
            &shared,
            req2,
            &Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                id: k2.id,
                generation: k2.generation,
                kind: ConnectionKind::Rdp,
                status: cm_core::application::ApplicationSessionStatus::Connected,
                saved_connection_id: Some(ConnectionId::new(2403)),
                rdp_resize_ready: true,
            }))
        ));
        while app.0.borrow_mut().take_command().is_some() {}

        // Focus pane 0 and deliver initial visible frames to all 3 panes.
        ui.invoke_pane_focused(0);
        let s0_init = snapshot("a0");
        let s1_init = snapshot("b0");
        let r2_init = rdp_frame(2, 2, vec![0x10; 16]);
        present_terminal_surface(&ui, &shared, k0, &s0_init);
        present_terminal_surface(&ui, &shared, k1, &s1_init);
        present_rdp_frame(&ui, &shared, k2, &r2_init);

        assert_eq!(
            shared.borrow().sessions.terminal_raster_counts.get(&k0),
            Some(&1)
        );
        assert_eq!(
            shared.borrow().sessions.terminal_raster_counts.get(&k1),
            Some(&1)
        );
        assert_eq!(
            shared.borrow().sessions.rdp_raster_counts.get(&k2),
            Some(&1)
        );

        // Zoom focused pane 0: pane-zoomed is true, 1 cell shown, 0 dividers.
        ui.invoke_toggle_pane_zoom();
        assert!(ui.get_pane_zoomed());
        assert_eq!(ui.get_pane_cells().row_count(), 1);
        assert_eq!(ui.get_pane_cells().row_data(0).unwrap().pane, 0);
        assert_eq!(ui.get_pane_dividers().row_count(), 0);

        // Hidden siblings receive multiple updates while zoomed:
        // - Zero rasterizations on k1 and k2!
        // - Every frame is still presented (credit ACK) and overwritten frames retired!
        let term_presented_before = term_observer.presented.borrow().len();
        let term_retired_before = term_observer.retired.borrow().len();
        let rdp_presented_before = rdp_observer.presented.borrow().len();
        let rdp_retired_before = rdp_observer.retired.borrow().len();

        let s1_z1 = snapshot("b1");
        let s1_z2 = snapshot("b2");
        present_terminal_surface(&ui, &shared, k1, &s1_z1);
        present_terminal_surface(&ui, &shared, k1, &s1_z2);
        assert_eq!(
            shared.borrow().sessions.terminal_raster_counts.get(&k1),
            Some(&1),
            "hidden terminal sibling must skip rasterization while zoomed"
        );
        assert_eq!(
            term_observer.presented.borrow().len(),
            term_presented_before + 2,
            "hidden terminal sibling must still advance observer presentation ACKs"
        );
        assert_eq!(
            term_observer.retired.borrow().len(),
            term_retired_before + 2,
            "superseded hidden terminal snapshots must be retired immediately"
        );

        let r2_z1 = rdp_frame(2, 2, vec![0x20; 16]);
        let r2_z2 = rdp_frame(2, 2, vec![0x30; 16]);
        present_rdp_frame(&ui, &shared, k2, &r2_z1);
        present_rdp_frame(&ui, &shared, k2, &r2_z2);
        assert_eq!(
            shared.borrow().sessions.rdp_raster_counts.get(&k2),
            Some(&1),
            "hidden RDP sibling must skip rasterization while zoomed"
        );
        assert_eq!(
            rdp_observer.presented.borrow().len(),
            rdp_presented_before + 2,
            "hidden RDP sibling must still advance observer presentation ACKs"
        );
        assert_eq!(
            rdp_observer.retired.borrow().len(),
            rdp_retired_before + 1,
            "overwritten deferred RDP source must be retired immediately"
        );

        // Visible zoomed pane 0 still rasterizes normally.
        let s0_z1 = snapshot("a1");
        present_terminal_surface(&ui, &shared, k0, &s0_z1);
        assert_eq!(
            shared.borrow().sessions.terminal_raster_counts.get(&k0),
            Some(&2)
        );

        // Restore zoom: hidden siblings rasterize one catch-up frame immediately,
        // old pre-zoom RDP frame source is retired, and presented count does not double-count.
        ui.invoke_restore_pane_zoom();
        assert!(!ui.get_pane_zoomed());
        assert_eq!(ui.get_pane_cells().row_count(), 3);
        assert_eq!(ui.get_pane_dividers().row_count(), 2);
        assert_eq!(
            shared.borrow().sessions.terminal_raster_counts.get(&k1),
            Some(&2),
            "hidden terminal sibling must render catch-up frame on restore"
        );
        assert_eq!(
            shared.borrow().sessions.rdp_raster_counts.get(&k2),
            Some(&2),
            "hidden RDP sibling must render catch-up frame on restore"
        );
        assert_eq!(
            rdp_observer.presented.borrow().len(),
            rdp_presented_before + 2,
            "catch-up restore must not double-acknowledge deferred RDP frame"
        );
        assert_eq!(
            rdp_observer.retired.borrow().len(),
            rdp_retired_before + 2,
            "old pre-zoom RDP source must retire once catch-up frame replaces it"
        );
    }

    #[test]
    fn browser_equalize_swap_and_keyboard_divider_resize_including_rdp_suppression() {
        let observer = Rc::new(RecordingRdpPresentationObserver::default());
        let (ui, app, shared) = rdp_test_ui(observer);
        crate::application_ui::palette::wire(&ui, &shared);

        let mut bootstrap = test_bootstrap_limits(8, 2);
        bootstrap.workspace.connections = vec![
            test_ssh_conn(2501, "Left SSH"),
            test_rdp_conn(2502, "Right RDP"),
        ];
        shared.borrow_mut().workspace = Some(bootstrap.workspace.clone());
        shared.borrow_mut().bootstrap = Some(bootstrap);
        shared.borrow_mut().control =
            Some(cm_core::application::ApplicationControl::ControlledByThisApplication);

        // Open pane 0 (SSH) + pane 1 (RDP) in HSplit.
        open_saved_connection(&ui, &shared, ConnectionId::new(2501), OpenPlacement::NewTab);
        let (req0, _) = app.0.borrow_mut().take_command().expect("open 0");
        let k0 = SessionKey {
            id: SessionId(2501),
            generation: 1,
        };
        assert!(handle_completion(
            &ui,
            &shared,
            req0,
            &Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                id: k0.id,
                generation: k0.generation,
                kind: ConnectionKind::Ssh,
                status: cm_core::application::ApplicationSessionStatus::Connected,
                saved_connection_id: Some(ConnectionId::new(2501)),
                rdp_resize_ready: false,
            }))
        ));
        let _ = app.0.borrow_mut().take_command();

        open_saved_connection_in_split(
            &ui,
            &shared,
            ConnectionId::new(2502),
            PaneLayout::HSplit,
            Side::After,
        );
        let (req1, _) = app.0.borrow_mut().take_command().expect("open 1");
        let k1 = SessionKey {
            id: SessionId(2502),
            generation: 1,
        };
        assert!(handle_completion(
            &ui,
            &shared,
            req1,
            &Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                id: k1.id,
                generation: k1.generation,
                kind: ConnectionKind::Rdp,
                status: cm_core::application::ApplicationSessionStatus::Connected,
                saved_connection_id: Some(ConnectionId::new(2502)),
                rdp_resize_ready: true,
            }))
        ));
        let _ = app.0.borrow_mut().take_command();
        present_rdp_frame(&ui, &shared, k1, &rdp_frame(2, 2, vec![0x44; 16]));
        while app.0.borrow_mut().take_command().is_some() {}

        // Focused on RDP pane 1 (x = 0.5). Ctrl+Shift+Alt+Left moves divider left by 0.05,
        // releases modifiers, and suppresses Left key-up.
        let csa = crate::input::MOD_CTRL | crate::input::MOD_SHIFT | crate::input::MOD_ALT;
        ui.invoke_rdp_key_down("".into(), 7, csa);
        assert!(
            (ui.get_pane_dividers().row_data(0).unwrap().ratio - 0.45).abs() < 1e-4,
            "Ctrl+Shift+Alt+Left must shrink split ratio to 0.45"
        );
        assert!(
            app.0.borrow_mut().take_command().is_some(),
            "RDP modifier release must be submitted"
        );
        while app.0.borrow_mut().take_command().is_some() {}
        ui.invoke_rdp_key_up("".into(), 7, csa);
        assert!(app.0.borrow_mut().take_command().is_none());

        // Repeated Ctrl+Shift+Alt+Left clamps strictly at MIN_SPLIT_RATIO.
        for _ in 0..20 {
            ui.invoke_rdp_key_down("".into(), 7, csa);
        }
        while app.0.borrow_mut().take_command().is_some() {}
        assert!((ui.get_pane_dividers().row_data(0).unwrap().ratio - MIN_SPLIT_RATIO).abs() < 1e-4);

        // Equalize restores 0.50 / 0.50.
        ui.invoke_equalize_panes();
        assert!((ui.get_pane_dividers().row_data(0).unwrap().ratio - 0.5).abs() < 1e-4);

        // Ctrl+Shift+Enter on RDP toggles zoom, suppresses Enter key-up, and restores on second press.
        let cs = crate::input::MOD_CTRL | crate::input::MOD_SHIFT;
        ui.invoke_rdp_key_down("".into(), 1, cs);
        assert!(ui.get_pane_zoomed());
        while app.0.borrow_mut().take_command().is_some() {}
        ui.invoke_rdp_key_up("".into(), 1, cs);
        assert!(app.0.borrow_mut().take_command().is_none());
        ui.invoke_rdp_key_down("".into(), 1, cs);
        assert!(!ui.get_pane_zoomed());

        // Swap with next pane puts pane 1 on the left (x = 0.0) and pane 0 on the right (x = 0.5),
        // keeping focus on pane 1.
        let cell1_before = (0..ui.get_pane_cells().row_count())
            .filter_map(|i| ui.get_pane_cells().row_data(i))
            .find(|c| c.pane == 1)
            .unwrap();
        assert!((cell1_before.x - 0.5).abs() < 1e-4);
        ui.invoke_swap_with_next_pane();
        let cell1_after = (0..ui.get_pane_cells().row_count())
            .filter_map(|i| ui.get_pane_cells().row_data(i))
            .find(|c| c.pane == 1)
            .unwrap();
        assert!((cell1_after.x - 0.0).abs() < 1e-4);
        assert_eq!(ui.get_active_pane(), 1);

        // Directional swap right via shared helper swaps pane 1 back to x = 0.5.
        assert!(swap_browser_pane_dir(&ui, &shared, FocusDir::Right));
        let cell1_back = (0..ui.get_pane_cells().row_count())
            .filter_map(|i| ui.get_pane_cells().row_data(i))
            .find(|c| c.pane == 1)
            .unwrap();
        assert!((cell1_back.x - 0.5).abs() < 1e-4);
    }

    #[test]
    fn browser_pane_join_and_separate_across_tabs_preserve_live_sessions_and_enforce_guards() {
        let observer = Rc::new(RecordingRdpPresentationObserver::default());
        let (ui, app, shared) = rdp_test_ui(observer);
        crate::application_ui::palette::wire(&ui, &shared);

        assert!(ui.get_pane_move_available());
        assert!(ui.get_session_drag_available());

        let mut c1 = test_ssh_conn(2601, "Alpha SSH");
        c1.color = Some(cm_core::ColorLabel::Red);
        let mut c2 = test_ssh_conn(2602, "Beta SSH");
        c2.color = Some(cm_core::ColorLabel::Blue);
        let c3 = test_rdp_conn(2603, "Gamma RDP");

        let mut bootstrap = test_bootstrap_limits(8, 2);
        bootstrap.workspace.connections = vec![c1, c2, c3];
        shared.borrow_mut().workspace = Some(bootstrap.workspace.clone());
        shared.borrow_mut().bootstrap = Some(bootstrap);
        shared.borrow_mut().control =
            Some(cm_core::application::ApplicationControl::ControlledByThisApplication);

        // Open 3 tabs: Tab 0 (Alpha SSH), Tab 1 (Beta SSH), Tab 2 (Gamma RDP).
        let open_tab = |conn_id: i64, sid: u64, kind: ConnectionKind| {
            open_saved_connection(
                &ui,
                &shared,
                ConnectionId::new(conn_id),
                OpenPlacement::NewTab,
            );
            let (req, _) = app.0.borrow_mut().take_command().expect("open tab");
            let key = SessionKey {
                id: SessionId(sid),
                generation: 1,
            };
            assert!(handle_completion(
                &ui,
                &shared,
                req,
                &Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                    id: key.id,
                    generation: key.generation,
                    kind,
                    status: cm_core::application::ApplicationSessionStatus::Connected,
                    saved_connection_id: Some(ConnectionId::new(conn_id)),
                    rdp_resize_ready: kind == ConnectionKind::Rdp,
                }))
            ));
            while app.0.borrow_mut().take_command().is_some() {}
            key
        };

        let k0 = open_tab(2601, 2601, ConnectionKind::Ssh);
        let k1 = open_tab(2602, 2602, ConnectionKind::Ssh);
        let k2 = open_tab(2603, 2603, ConnectionKind::Rdp);

        // Give Tab 1 a terminal snapshot + active text selection, and Tab 2 an RDP frame.
        let beta_snap = terminal_search_surface(42, 0);
        present_terminal_surface(&ui, &shared, k1, &beta_snap);
        {
            let mut state = shared.borrow_mut();
            let now = LocalInstant::now();
            let view = state.sessions.view_mut(k1).unwrap();
            let _ = view
                .selection
                .on_pointer(1, 1, (0, 0), Some(&beta_snap), now);
            let _ = view
                .selection
                .on_pointer(1, 3, (0, 1), Some(&beta_snap), now);
            let _ = view
                .selection
                .on_pointer(1, 2, (0, 1), Some(&beta_snap), now);
            assert!(view.selection.selection().is_some());
        }
        present_rdp_frame(&ui, &shared, k2, &rdp_frame(2, 2, vec![0x55; 16]));
        while app.0.borrow_mut().take_command().is_some() {}

        assert_eq!(ui.get_tabs().row_count(), 3);
        assert!(ui.get_has_move_target_tabs());
        let tab0_id = ui.get_tabs().row_data(0).unwrap().id;
        let tab1_id = ui.get_tabs().row_data(1).unwrap().id;
        let tab2_id = ui.get_tabs().row_data(2).unwrap().id;
        assert_eq!(
            ui.get_tabs().row_data(1).unwrap().move_targets.row_count(),
            4
        );

        // 1. Join Tab 1 (Beta SSH) into Tab 0 (Alpha SSH) via tab-move-into-split (HSplit).
        ui.invoke_tab_move_into_split(tab1_id, tab0_id, 1);
        assert!(
            app.0.borrow_mut().take_command().is_none(),
            "client-side join must submit zero gateway commands"
        );
        assert_eq!(ui.get_tabs().row_count(), 2);
        assert_eq!(ui.get_active_tab(), 0);
        assert_eq!(ui.get_tabs().row_data(0).unwrap().pane_count, 2);
        assert_eq!(ui.get_pane_cells().row_count(), 2);
        assert_eq!(current_key(&shared), Some(k1));
        assert_eq!(
            ui.get_tabs().row_data(0).unwrap().move_targets.row_count(),
            0,
            "multi-pane tab has no Move into split submenu targets"
        );
        // Preserved live snapshot, selection, and colour on moved Beta pane.
        {
            let state = shared.borrow();
            let view = state.sessions.view(k1).unwrap();
            assert_eq!(view.latest.as_ref().unwrap().scrollback_len, 42);
            assert!(view.selection.selection().is_some());
            assert_eq!(
                session_color_label(&state, view),
                crate::tree::color_label_to_idx(Some(cm_core::ColorLabel::Blue))
            );
        }

        // 2. Move pane 1 (Beta) into Tab 1 (Gamma RDP) via MovePaneTarget palette picker!
        ui.invoke_open_move_pane_to_tab(1);
        assert!(ui.get_palette_open());
        assert_eq!(
            ui.get_palette_placeholder().as_str(),
            crate::palette::MOVE_PANE_PALETTE_PLACEHOLDER
        );
        ui.invoke_palette_edited("below gamma".into());
        assert_eq!(ui.get_palette_actions().row_count(), 1);
        assert_eq!(
            ui.get_palette_actions().row_data(0).unwrap().label.as_str(),
            "Below Gamma RDP"
        );
        ui.invoke_palette_activated(0);
        assert!(
            app.0.borrow_mut().take_command().is_none(),
            "MovePaneToTab must submit zero gateway commands"
        );
        assert_eq!(ui.get_tabs().row_count(), 2);
        assert_eq!(ui.get_tabs().row_data(0).unwrap().pane_count, 1);
        assert_eq!(ui.get_tabs().row_data(1).unwrap().pane_count, 2);
        assert_eq!(ui.get_active_tab(), 1);
        assert_eq!(ui.get_pane_layout(), 2); // VSplit
        // RDP sibling frame remained intact.
        assert!(
            shared
                .borrow()
                .sessions
                .view(k2)
                .unwrap()
                .rdp_frame
                .is_some()
        );

        // 3. Separate focused pane 1 (Beta) back to its own new tab via on_pane_move_to_new_tab.
        ui.invoke_pane_move_to_new_tab(1);
        assert!(app.0.borrow_mut().take_command().is_none());
        assert_eq!(ui.get_tabs().row_count(), 3);
        assert_eq!(ui.get_active_tab(), 2); // inserted immediately after source tab 1
        assert_eq!(current_key(&shared), Some(k1));
        assert_eq!(ui.get_pane_cells().row_count(), 0);

        // 4. Separating a single-pane tab is refused with exact toast.
        let toasts_before = shared.borrow().toast_model.row_count();
        ui.invoke_pane_move_to_new_tab(0);
        assert_eq!(ui.get_tabs().row_count(), 3);
        assert_eq!(shared.borrow().toast_model.row_count(), toasts_before + 1);
        assert_eq!(
            shared
                .borrow()
                .toast_model
                .row_data(toasts_before)
                .unwrap()
                .message
                .as_str(),
            "This tab only has one pane."
        );

        // 5. Palette JoinTab joins active single-pane tab (Beta) into Gamma RDP.
        join_active_browser_tab_into_tab_id(
            &ui,
            &shared,
            tab2_id as u32,
            PaneLayout::HSplit,
            Side::After,
        );
        assert_eq!(ui.get_tabs().row_count(), 2);
        assert_eq!(ui.get_tabs().row_data(1).unwrap().pane_count, 2);
        assert_eq!(current_key(&shared), Some(k1));

        // 6. Enforces MAX_PANES when destination is already full.
        for extra in 1..=(MAX_PANES - 2) {
            let sid = 2610 + extra as u64;
            open_saved_connection_in_split(
                &ui,
                &shared,
                ConnectionId::new(2601),
                PaneLayout::HSplit,
                Side::After,
            );
            let (req, _) = app.0.borrow_mut().take_command().expect("fill dst tab");
            assert!(handle_completion(
                &ui,
                &shared,
                req,
                &Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                    id: SessionId(sid),
                    generation: 1,
                    kind: ConnectionKind::Ssh,
                    status: cm_core::application::ApplicationSessionStatus::Connected,
                    saved_connection_id: Some(ConnectionId::new(2601)),
                    rdp_resize_ready: false,
                }))
            ));
            while app.0.borrow_mut().take_command().is_some() {}
        }
        assert_eq!(
            ui.get_tabs().row_data(1).unwrap().pane_count,
            MAX_PANES as i32
        );
        assert_eq!(
            ui.get_tabs().row_data(0).unwrap().move_targets.row_count(),
            0,
            "full destination tab must be excluded from move_targets"
        );
        let toasts_before_full = shared.borrow().toast_model.row_count();
        assert!(!move_browser_pane_to_tab(
            &ui,
            &shared,
            BrowserPaneMoveSpec {
                src_tab: 0,
                src_pane: 0,
                dst_tab: 1,
                dst_pane: 0,
                layout: PaneLayout::HSplit,
                side: Side::After,
            },
        ));
        assert_eq!(
            shared.borrow().toast_model.row_count(),
            toasts_before_full + 1
        );
        assert_eq!(
            shared
                .borrow()
                .toast_model
                .row_data(toasts_before_full)
                .unwrap()
                .message
                .as_str(),
            "This tab already has the maximum of 6 panes."
        );
        assert_eq!(k0.id, SessionId(2601));
    }

    #[test]
    fn browser_tab_dock_pane_rearrange_tree_session_drag_and_overlay_cleanup() {
        let observer = Rc::new(RecordingRdpPresentationObserver::default());
        let (ui, app, shared) = rdp_test_ui(observer);

        assert!(ui.get_session_drag_available());
        assert!(!ui.get_pane_detach_available());
        assert!(!ui.get_pane_broadcast_available());
        assert!(!ui.get_qc_save_available());
        assert!(!ui.get_layouts_available());

        let mut bootstrap = test_bootstrap_limits(8, 2);
        bootstrap.workspace.connections = vec![
            test_ssh_conn(2701, "Alpha"),
            test_ssh_conn(2702, "Beta"),
            test_ssh_conn(2703, "Gamma"),
        ];
        shared.borrow_mut().workspace = Some(bootstrap.workspace.clone());
        shared.borrow_mut().bootstrap = Some(bootstrap);
        shared.borrow_mut().control =
            Some(cm_core::application::ApplicationControl::ControlledByThisApplication);

        let open_tab = |conn_id: i64, sid: u64| {
            open_saved_connection(
                &ui,
                &shared,
                ConnectionId::new(conn_id),
                OpenPlacement::NewTab,
            );
            let (req, _) = app.0.borrow_mut().take_command().expect("open tab");
            let key = SessionKey {
                id: SessionId(sid),
                generation: 1,
            };
            assert!(handle_completion(
                &ui,
                &shared,
                req,
                &Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                    id: key.id,
                    generation: key.generation,
                    kind: ConnectionKind::Ssh,
                    status: cm_core::application::ApplicationSessionStatus::Connected,
                    saved_connection_id: Some(ConnectionId::new(conn_id)),
                    rdp_resize_ready: false,
                }))
            ));
            while app.0.borrow_mut().take_command().is_some() {}
            key
        };

        let _k0 = open_tab(2701, 2701);
        let k1 = open_tab(2702, 2702);
        // Active tab is Tab 1 (Beta). Dragging active tab 1 shows HINT_DRAG_ACTIVE_TAB.
        ui.invoke_tab_dock_move(1, 50.0, 200.0, 1000.0, 600.0);
        assert!(ui.get_drop_drag_active());
        assert!(!ui.get_drop_zone_visible());
        assert_eq!(
            ui.get_drag_status_hint().as_str(),
            crate::pane_drag::HINT_DRAG_ACTIVE_TAB
        );
        ui.invoke_tab_dock_cancel();
        assert!(!ui.get_drop_drag_active());
        assert!(ui.get_drag_status_hint().is_empty());

        // Drag background Tab 0 (Alpha) onto center 40% of Tab 1 (EdgeOnly) -> no preview, drop cancels.
        ui.invoke_tab_dock_move(0, 500.0, 300.0, 1000.0, 600.0);
        assert!(ui.get_drop_drag_active());
        assert!(!ui.get_drop_zone_visible());
        ui.invoke_tab_dock_drop(0, 500.0, 300.0, 1000.0, 600.0);
        assert_eq!(ui.get_tabs().row_count(), 2);

        // Drag background Tab 0 (Alpha) onto Left edge (x=50 of 1000) -> preview left half, drop joins Left (Side::Before)!
        ui.invoke_tab_dock_move(0, 50.0, 300.0, 1000.0, 600.0);
        assert!(ui.get_drop_zone_visible());
        assert!((ui.get_drop_zone_x() - 0.0).abs() < 1e-3);
        assert!((ui.get_drop_zone_w() - 500.0).abs() < 1e-3);
        ui.invoke_tab_dock_drop(0, 50.0, 300.0, 1000.0, 600.0);
        assert!(app.0.borrow_mut().take_command().is_none());
        assert!(!ui.get_drop_drag_active());
        assert_eq!(ui.get_tabs().row_count(), 1);
        assert_eq!(ui.get_pane_cells().row_count(), 2);
        // Dropped Alpha (new pane 1) is on the Left (x = 0.0) and Beta (pane 0) is on the Right (x = 0.5).
        let cell1 = (0..2)
            .filter_map(|i| ui.get_pane_cells().row_data(i))
            .find(|c| c.pane == 1)
            .unwrap();
        assert!((cell1.x - 0.0).abs() < 1e-4);

        // C5 pane-header rearrange: drag pane 1 onto Center 40% of pane 0 (x=750, y=300 in 1000x600) -> swap!
        ui.invoke_pane_drag_move(1, 750.0, 300.0, 1000.0, 600.0);
        assert!(ui.get_drop_zone_visible());
        ui.invoke_pane_drag_drop(1, 750.0, 300.0, 1000.0, 600.0);
        assert!(!ui.get_drop_drag_active());
        let cell1_swapped = (0..2)
            .filter_map(|i| ui.get_pane_cells().row_data(i))
            .find(|c| c.pane == 1)
            .unwrap();
        assert!(
            (cell1_swapped.x - 0.5).abs() < 1e-4,
            "center drop must swap pane 1 onto the right half"
        );
        assert_eq!(ui.get_active_pane(), 1);

        // C5 pane-header rearrange: drag pane 1 onto Bottom 30% edge of pane 0 (x=250, y=540) -> VSplit!
        ui.invoke_pane_drag_drop(1, 250.0, 540.0, 1000.0, 600.0);
        assert!(app.0.borrow_mut().take_command().is_none());
        assert_eq!(ui.get_pane_layout(), 2); // VSplit
        assert_eq!(ui.get_pane_cells().row_count(), 2);

        // Tree-to-session split drag: drag Gamma (2703) onto Right edge of top pane (pane 0: y=150, x=950).
        ui.invoke_tree_session_drag_move("2703".into(), 950.0, 150.0, 1000.0, 600.0);
        assert!(ui.get_drop_zone_visible());
        ui.invoke_tree_session_drag_drop("2703".into(), 950.0, 150.0, 1000.0, 600.0);
        assert!(!ui.get_drop_drag_active());
        let (req_gamma, cmd_gamma) = app
            .0
            .borrow_mut()
            .take_command()
            .expect("tree-to-session split open");
        assert!(matches!(
            cmd_gamma,
            AppCommand::OpenSession {
                target: SessionTarget::Saved(id),
                ..
            } if id == ConnectionId::new(2703)
        ));
        assert!(handle_completion(
            &ui,
            &shared,
            req_gamma,
            &Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                id: SessionId(2703),
                generation: 1,
                kind: ConnectionKind::Ssh,
                status: cm_core::application::ApplicationSessionStatus::Connected,
                saved_connection_id: Some(ConnectionId::new(2703)),
                rdp_resize_ready: false,
            }))
        ));
        while app.0.borrow_mut().take_command().is_some() {}
        assert_eq!(ui.get_pane_cells().row_count(), 3);

        // Overlay cleanup on zoom transition & reconcile_bootstrap_roster.
        ui.invoke_pane_drag_move(0, 750.0, 150.0, 1000.0, 600.0);
        assert!(ui.get_drop_drag_active());
        ui.invoke_toggle_pane_zoom();
        assert!(!ui.get_drop_drag_active());
        assert!(!ui.get_drop_zone_visible());
        ui.invoke_restore_pane_zoom();

        ui.invoke_pane_drag_move(0, 750.0, 150.0, 1000.0, 600.0);
        assert!(ui.get_drop_drag_active());
        reconcile_bootstrap_roster(
            &ui,
            &shared,
            &[cm_core::application::SessionDto {
                id: k1.id,
                generation: k1.generation,
                kind: ConnectionKind::Ssh,
                status: cm_core::application::ApplicationSessionStatus::Connected,
                saved_connection_id: Some(ConnectionId::new(2702)),
                rdp_resize_ready: false,
            }],
        );
        assert!(!ui.get_drop_drag_active());
        assert!(!ui.get_drop_zone_visible());

        // Tree-to-session drag enforces read-only / control-loss gating (zero OpenSession, zero recents pollution).
        shared.borrow_mut().session_recents.clear();
        shared.borrow_mut().control =
            Some(cm_core::application::ApplicationControl::ReadOnlyOtherApplication);
        ui.invoke_tree_session_drag_move("2703".into(), 950.0, 300.0, 1000.0, 600.0);
        assert!(!ui.get_drop_zone_visible());
        assert!(ui.get_drag_status_hint().contains("read-only"));

        let toasts_before = shared.borrow().toast_model.row_count();
        ui.invoke_tree_session_drag_drop("2703".into(), 950.0, 300.0, 1000.0, 600.0);
        assert!(!ui.get_drop_drag_active());
        assert!(app.0.borrow_mut().take_command().is_none());
        assert!(shared.borrow().session_recents.is_empty());
        assert_eq!(shared.borrow().toast_model.row_count(), toasts_before + 1);
        assert!(
            shared
                .borrow()
                .toast_model
                .row_data(toasts_before)
                .unwrap()
                .message
                .contains("read-only")
        );
    }

    #[test]
    fn browser_zoom_suspend_retires_deferred_rdp_and_background_close_catches_up() {
        let rdp_observer = Rc::new(RecordingRdpPresentationObserver::default());
        let (ui, app, shared) = rdp_test_ui(rdp_observer.clone());

        let mut bootstrap = test_bootstrap_limits(8, 2);
        bootstrap.workspace.connections = vec![
            test_ssh_conn(2801, "SSH A"),
            test_rdp_conn(2802, "RDP A"),
            test_ssh_conn(2803, "SSH B"),
        ];
        shared.borrow_mut().workspace = Some(bootstrap.workspace.clone());
        shared.borrow_mut().bootstrap = Some(bootstrap);
        shared.borrow_mut().control =
            Some(cm_core::application::ApplicationControl::ControlledByThisApplication);

        let open_new = |conn_id: i64, sid: u64, kind: ConnectionKind| {
            open_saved_connection(
                &ui,
                &shared,
                ConnectionId::new(conn_id),
                OpenPlacement::NewTab,
            );
            let (req, _) = app.0.borrow_mut().take_command().expect("open");
            let key = SessionKey {
                id: SessionId(sid),
                generation: 1,
            };
            assert!(handle_completion(
                &ui,
                &shared,
                req,
                &Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                    id: key.id,
                    generation: key.generation,
                    kind,
                    status: cm_core::application::ApplicationSessionStatus::Connected,
                    saved_connection_id: Some(ConnectionId::new(conn_id)),
                    rdp_resize_ready: kind == ConnectionKind::Rdp,
                }))
            ));
            while app.0.borrow_mut().take_command().is_some() {}
            key
        };

        // Tab 0: SSH A (pane 0) + RDP A (pane 1).
        let k0 = open_new(2801, 2801, ConnectionKind::Ssh);
        open_saved_connection_in_split(
            &ui,
            &shared,
            ConnectionId::new(2802),
            PaneLayout::HSplit,
            Side::After,
        );
        let (req_rdp, _) = app.0.borrow_mut().take_command().expect("open rdp split");
        let k_rdp = SessionKey {
            id: SessionId(2802),
            generation: 1,
        };
        assert!(handle_completion(
            &ui,
            &shared,
            req_rdp,
            &Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                id: k_rdp.id,
                generation: k_rdp.generation,
                kind: ConnectionKind::Rdp,
                status: cm_core::application::ApplicationSessionStatus::Connected,
                saved_connection_id: Some(ConnectionId::new(2802)),
                rdp_resize_ready: true,
            }))
        ));
        while app.0.borrow_mut().take_command().is_some() {}

        // Present initial visible RDP frame, focus SSH pane 0, and zoom Tab 0.
        let init_rdp = rdp_frame(2, 2, vec![0x11; 16]);
        present_rdp_frame(&ui, &shared, k_rdp, &init_rdp);
        ui.invoke_pane_focused(0);
        ui.invoke_toggle_pane_zoom();
        assert!(ui.get_pane_zoomed());

        // Deliver a hidden RDP frame while zoomed -> stored in zoom_deferred_rdp, not rasterized.
        let deferred_1 = rdp_frame(2, 2, vec![0x22; 16]);
        present_rdp_frame(&ui, &shared, k_rdp, &deferred_1);
        assert_eq!(
            shared.borrow().sessions.rdp_raster_counts.get(&k_rdp),
            Some(&1)
        );
        assert!(
            shared
                .borrow()
                .sessions
                .zoom_deferred_rdp
                .contains_key(&k_rdp)
        );

        // 1. suspend_for_reconnect drains zoom_deferred_rdp and retires deferred_1 cleanly.
        let retired_before = rdp_observer.retired.borrow().len();
        suspend_for_reconnect(&ui.as_weak(), &shared);
        assert!(shared.borrow().sessions.zoom_deferred_rdp.is_empty());
        assert!(shared.borrow().sessions.zoom_deferred_terminal.is_empty());
        // Both init_rdp (from view.rdp_frame) and deferred_1 (from zoom_deferred_rdp) were retired.
        assert_eq!(rdp_observer.retired.borrow().len(), retired_before + 2);
        assert!(
            rdp_observer
                .retired
                .borrow()
                .iter()
                .any(|entry| Arc::ptr_eq(&entry.frame, &deferred_1)),
            "deferred RDP frame must be retired on suspend_for_reconnect"
        );

        // 2. If a deferred RDP frame is present while view.status == "reconnecting",
        // catch_up_zoom_deferred_panes must retire it without rasterizing or marking surface_valid.
        let stale_reconnecting = rdp_frame(2, 2, vec![0x33; 16]);
        let tab0_gid = shared.borrow().sessions.tab_order[0];
        {
            let mut state = shared.borrow_mut();
            state
                .sessions
                .pane_groups
                .get_mut(&tab0_gid)
                .unwrap()
                .zoomed_pane = None;
            state
                .sessions
                .zoom_deferred_rdp
                .insert(k_rdp, stale_reconnecting.clone());
        }
        let retired_before_recon = rdp_observer.retired.borrow().len();
        catch_up_zoom_deferred_panes(&ui, &shared, tab0_gid);
        assert_eq!(
            shared.borrow().sessions.rdp_raster_counts.get(&k_rdp),
            Some(&1)
        );
        assert!(!shared.borrow().sessions.view(k_rdp).unwrap().surface_valid);
        assert_eq!(
            rdp_observer.retired.borrow().len(),
            retired_before_recon + 1
        );
        assert!(Arc::ptr_eq(
            &rdp_observer.retired.borrow().last().unwrap().frame,
            &stale_reconnecting
        ));

        // 3. Background zoomed tab: closing the zoomed pane catches up surviving RDP sibling immediately.
        {
            let mut state = shared.borrow_mut();
            state.sessions.view_mut(k0).unwrap().status = "connected".into();
            state.sessions.view_mut(k_rdp).unwrap().status = "connected".into();
            state
                .sessions
                .pane_groups
                .get_mut(&tab0_gid)
                .unwrap()
                .zoomed_pane = Some(0);
        }
        // Open Tab 1 so Tab 0 becomes a background zoomed tab.
        let _k_other = open_new(2803, 2803, ConnectionKind::Ssh);
        assert_eq!(ui.get_active_tab(), 1);
        let bg_deferred = rdp_frame(2, 2, vec![0x44; 16]);
        present_rdp_frame(&ui, &shared, k_rdp, &bg_deferred);
        assert_eq!(
            shared.borrow().sessions.rdp_raster_counts.get(&k_rdp),
            Some(&1)
        );
        // Close zoomed pane k0 in background Tab 0 -> Tab 0 auto-unzooms and catches up k_rdp!
        close_session_view(&ui, &shared, k0);
        assert_eq!(
            shared.borrow().sessions.rdp_raster_counts.get(&k_rdp),
            Some(&2),
            "closing zoomed pane in background tab must catch up surviving deferred RDP sibling"
        );
        assert!(shared.borrow().sessions.zoom_deferred_rdp.is_empty());
        assert!(
            shared
                .borrow()
                .sessions
                .view(k_rdp)
                .unwrap()
                .rdp_frame
                .as_ref()
                .is_some_and(|f| Arc::ptr_eq(&f.source, &bg_deferred))
        );

        // 4. Residual zoom_deferred_rdp entry on visible path is retired on next present_rdp_frame.
        let residual = rdp_frame(2, 2, vec![0x55; 16]);
        let fresh = rdp_frame(2, 2, vec![0x66; 16]);
        shared
            .borrow_mut()
            .sessions
            .zoom_deferred_rdp
            .insert(k_rdp, residual.clone());
        let retired_before_vis = rdp_observer.retired.borrow().len();
        present_rdp_frame(&ui, &shared, k_rdp, &fresh);
        assert!(shared.borrow().sessions.zoom_deferred_rdp.is_empty());
        assert!(
            rdp_observer.retired.borrow()[retired_before_vis..]
                .iter()
                .any(|entry| Arc::ptr_eq(&entry.frame, &residual)),
            "visible present_rdp_frame must retire any residual deferred RDP frame"
        );
    }

    #[test]
    fn browser_terminal_search_target_remaps_across_join_separate_resplit_and_sibling_close() {
        let observer = Rc::new(RecordingRdpPresentationObserver::default());
        let (ui, app, shared) = rdp_test_ui(observer);

        let mut bootstrap = test_bootstrap_limits(8, 2);
        bootstrap
            .capabilities
            .push(cm_core::application::Capability::Search);
        bootstrap.workspace.connections = vec![
            test_ssh_conn(2901, "Alpha"),
            test_ssh_conn(2902, "Beta"),
            test_ssh_conn(2903, "Gamma"),
        ];
        shared.borrow_mut().workspace = Some(bootstrap.workspace.clone());
        shared.borrow_mut().bootstrap = Some(bootstrap);
        shared.borrow_mut().control =
            Some(cm_core::application::ApplicationControl::ControlledByThisApplication);

        let open_new = |conn_id: i64, sid: u64| {
            open_saved_connection(
                &ui,
                &shared,
                ConnectionId::new(conn_id),
                OpenPlacement::NewTab,
            );
            let (req, _) = app.0.borrow_mut().take_command().expect("open");
            let key = SessionKey {
                id: SessionId(sid),
                generation: 1,
            };
            assert!(handle_completion(
                &ui,
                &shared,
                req,
                &Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                    id: key.id,
                    generation: key.generation,
                    kind: ConnectionKind::Ssh,
                    status: cm_core::application::ApplicationSessionStatus::Connected,
                    saved_connection_id: Some(ConnectionId::new(conn_id)),
                    rdp_resize_ready: false,
                }))
            ));
            while app.0.borrow_mut().take_command().is_some() {}
            present_terminal_surface(&ui, &shared, key, &terminal_search_surface(20, 0));
            key
        };

        let k0 = open_new(2901, 2901);
        let k1 = open_new(2902, 2902);
        // Active is Tab 1 (k1). Open terminal Find on k1.
        open_terminal_search(&ui, &shared);
        assert!(ui.get_terminal_search_open());
        let assert_search_live = |expected_pane: usize| {
            let target = shared
                .borrow()
                .sessions
                .terminal_search
                .target
                .expect("search target");
            assert_eq!(target.key, k1);
            assert_eq!(target.pane, expected_pane);
            assert!(
                terminal_search_target_is_live(&ui, &shared, target),
                "Find target must stay live after pane move/re-split/close"
            );
            edit_terminal_search(&ui, &shared, "needle");
            assert_ne!(
                ui.get_terminal_search_status().as_str(),
                "Search target ended"
            );
            while app.0.borrow_mut().take_command().is_some() {}
        };

        // 1. Cross-tab join: Tab 1 (k1) joins Tab 0 (k0) -> k1 is now Tab 0 pane 1.
        assert!(move_browser_pane_to_tab(
            &ui,
            &shared,
            BrowserPaneMoveSpec {
                src_tab: 1,
                src_pane: 0,
                dst_tab: 0,
                dst_pane: 0,
                layout: PaneLayout::HSplit,
                side: Side::After,
            },
        ));
        assert_search_live(1);

        // 2. C5 outer-edge re-split: re-split pane 1 (k1) onto Top edge of pane 0 (k0) -> k1 stays pane 1.
        assert!(resplit_browser_pane_within_active_tab(
            &ui,
            &shared,
            1,
            0,
            PaneLayout::VSplit,
            Side::Before,
        ));
        assert_search_live(1);

        // 3. Earlier sibling close: close pane 0 (k0) -> k1 shifts from pane 1 to pane 0.
        close_session_view(&ui, &shared, k0);
        assert_search_live(0);

        // 4. Separate: open k2 in a split alongside k1, focus k1 (pane 0), open Find on k1,
        // then separate k1 into a new tab -> k1 moves to new tab row_id, pane 0 with Find still live!
        open_saved_connection_in_split(
            &ui,
            &shared,
            ConnectionId::new(2903),
            PaneLayout::HSplit,
            Side::After,
        );
        let (req_k2, _) = app.0.borrow_mut().take_command().expect("open split k2");
        assert!(handle_completion(
            &ui,
            &shared,
            req_k2,
            &Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                id: SessionId(2903),
                generation: 1,
                kind: ConnectionKind::Ssh,
                status: cm_core::application::ApplicationSessionStatus::Connected,
                saved_connection_id: Some(ConnectionId::new(2903)),
                rdp_resize_ready: false,
            }))
        ));
        while app.0.borrow_mut().take_command().is_some() {}
        ui.invoke_pane_focused(0);
        open_terminal_search(&ui, &shared);
        assert_search_live(0);
        assert!(move_browser_pane_to_new_tab(&ui, &shared, 0, 0));
        assert_search_live(0);
    }

    #[test]
    fn browser_pane_join_and_separate_repaint_sibling_terminal_cursors() {
        let observer = Rc::new(RecordingRdpPresentationObserver::default());
        let (ui, app, shared) = rdp_test_ui(observer);

        let mut bootstrap = test_bootstrap_limits(8, 2);
        bootstrap.workspace.connections =
            vec![test_ssh_conn(3001, "Alpha"), test_ssh_conn(3002, "Beta")];
        shared.borrow_mut().workspace = Some(bootstrap.workspace.clone());
        shared.borrow_mut().bootstrap = Some(bootstrap);
        shared.borrow_mut().control =
            Some(cm_core::application::ApplicationControl::ControlledByThisApplication);

        let open_new = |conn_id: i64, sid: u64| {
            open_saved_connection(
                &ui,
                &shared,
                ConnectionId::new(conn_id),
                OpenPlacement::NewTab,
            );
            let (req, _) = app.0.borrow_mut().take_command().expect("open");
            let key = SessionKey {
                id: SessionId(sid),
                generation: 1,
            };
            assert!(handle_completion(
                &ui,
                &shared,
                req,
                &Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                    id: key.id,
                    generation: key.generation,
                    kind: ConnectionKind::Ssh,
                    status: cm_core::application::ApplicationSessionStatus::Connected,
                    saved_connection_id: Some(ConnectionId::new(conn_id)),
                    rdp_resize_ready: false,
                }))
            ));
            while app.0.borrow_mut().take_command().is_some() {}
            present_terminal_surface(&ui, &shared, key, &snapshot("hi"));
            key
        };

        let k0 = open_new(3001, 3001);
        let k1 = open_new(3002, 3002);
        // Active is Tab 1 (k1). Tab 0 (k0) is a background tab whose focused pane is k0.
        let k0_rasters_before_join = *shared
            .borrow()
            .sessions
            .terminal_raster_counts
            .get(&k0)
            .unwrap();

        // Join active Tab 1 (k1) into background Tab 0 (k0): k0 loses focus in Tab 0
        // and must repaint (solid -> hollow cursor) even though old_current was k1.
        assert!(move_browser_pane_to_tab(
            &ui,
            &shared,
            BrowserPaneMoveSpec {
                src_tab: 1,
                src_pane: 0,
                dst_tab: 0,
                dst_pane: 0,
                layout: PaneLayout::HSplit,
                side: Side::After,
            },
        ));
        assert_eq!(current_key(&shared), Some(k1));
        let k0_rasters_after_join = *shared
            .borrow()
            .sessions
            .terminal_raster_counts
            .get(&k0)
            .unwrap();
        assert_eq!(
            k0_rasters_after_join,
            k0_rasters_before_join + 1,
            "destination tab's previously focused terminal pane must repaint unfocused cursor on join"
        );

        // Separate focused pane 1 (k1) to a new tab: k0 becomes focused pane 0 in Tab 0
        // and must repaint (hollow -> solid cursor) even though old_current was k1.
        assert!(move_browser_pane_to_new_tab(&ui, &shared, 0, 1));
        assert_eq!(current_key(&shared), Some(k1));
        let k0_rasters_after_sep = *shared
            .borrow()
            .sessions
            .terminal_raster_counts
            .get(&k0)
            .unwrap();
        assert_eq!(
            k0_rasters_after_sep,
            k0_rasters_after_join + 1,
            "source tab's newly focused terminal pane must repaint focused cursor on separate"
        );
    }

    #[test]
    fn browser_lifecycle_boundaries_cancel_active_drags_even_with_same_active_tab_index() {
        let observer = Rc::new(RecordingRdpPresentationObserver::default());
        let (ui, app, shared) = rdp_test_ui(observer);

        let mut bootstrap = test_bootstrap_limits(8, 2);
        bootstrap.workspace.connections =
            vec![test_ssh_conn(3101, "Tab 0"), test_ssh_conn(3102, "Tab 1")];
        shared.borrow_mut().workspace = Some(bootstrap.workspace.clone());
        shared.borrow_mut().bootstrap = Some(bootstrap);
        shared.borrow_mut().control =
            Some(cm_core::application::ApplicationControl::ControlledByThisApplication);

        let open_new = |conn_id: i64, sid: u64| {
            open_saved_connection(
                &ui,
                &shared,
                ConnectionId::new(conn_id),
                OpenPlacement::NewTab,
            );
            let (req, _) = app.0.borrow_mut().take_command().expect("open");
            let key = SessionKey {
                id: SessionId(sid),
                generation: 1,
            };
            assert!(handle_completion(
                &ui,
                &shared,
                req,
                &Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                    id: key.id,
                    generation: key.generation,
                    kind: ConnectionKind::Ssh,
                    status: cm_core::application::ApplicationSessionStatus::Connected,
                    saved_connection_id: Some(ConnectionId::new(conn_id)),
                    rdp_resize_ready: false,
                }))
            ));
            while app.0.borrow_mut().take_command().is_some() {}
            key
        };

        let k0 = open_new(3101, 3101);
        let k1 = open_new(3102, 3102);
        select_session_tab(&ui, &shared, 0);
        assert_eq!(ui.get_active_tab(), 0);

        // 1. clear_browser_drop_overlay alone must NOT bump drop_drag_cancel_rev
        // (so tree-to-session -> back-to-tree dragging keeps conn-tree reorder alive).
        let rev0 = ui.get_drop_drag_cancel_rev();
        clear_browser_drop_overlay(&ui, &shared);
        assert_eq!(ui.get_drop_drag_cancel_rev(), rev0);

        // 2. Closing Tab 0 shifts Tab 1 into active_tab == 0 (same numeric index)
        // and MUST still bump drop_drag_cancel_rev via cancel-active-drags.
        close_session_view(&ui, &shared, k0);
        assert_eq!(ui.get_active_tab(), 0);
        let rev1 = ui.get_drop_drag_cancel_rev();
        assert!(rev1 > rev0, "close_session_view must cancel active drags");

        // 3. open_home_view cancels active drags.
        open_home_view(&ui, &shared);
        let rev2 = ui.get_drop_drag_cancel_rev();
        assert!(rev2 > rev1, "open_home_view must cancel active drags");

        // 4. suspend_for_reconnect cancels active drags.
        suspend_for_reconnect(&ui.as_weak(), &shared);
        let rev3 = ui.get_drop_drag_cancel_rev();
        assert!(
            rev3 > rev2,
            "suspend_for_reconnect must cancel active drags"
        );

        // 5. reconcile_bootstrap_roster cancels active drags.
        reconcile_bootstrap_roster(
            &ui,
            &shared,
            &[cm_core::application::SessionDto {
                id: k1.id,
                generation: k1.generation,
                kind: ConnectionKind::Ssh,
                status: cm_core::application::ApplicationSessionStatus::Connected,
                saved_connection_id: Some(ConnectionId::new(3102)),
                rdp_resize_ready: false,
            }],
        );
        let rev4 = ui.get_drop_drag_cancel_rev();
        assert!(
            rev4 > rev3,
            "reconcile_bootstrap_roster must cancel active drags"
        );
    }

    #[test]
    fn browser_terminal_scrollbar_scrub_single_and_unfocused_split_pane() {
        let observer = Rc::new(RecordingRdpPresentationObserver::default());
        let (ui, app, shared) = rdp_test_ui(observer);

        let mut bootstrap = test_bootstrap_limits(8, 2);
        bootstrap.workspace.connections =
            vec![test_ssh_conn(3201, "Alpha"), test_ssh_conn(3202, "Beta")];
        shared.borrow_mut().workspace = Some(bootstrap.workspace.clone());
        shared.borrow_mut().bootstrap = Some(bootstrap);
        shared.borrow_mut().control =
            Some(cm_core::application::ApplicationControl::ControlledByThisApplication);

        // 1. Open single-pane terminal session and deliver a scrollback snapshot.
        open_saved_connection(&ui, &shared, ConnectionId::new(3201), OpenPlacement::NewTab);
        let (req0, _) = app.0.borrow_mut().take_command().expect("open pane 0");
        let k0 = SessionKey {
            id: SessionId(3201),
            generation: 1,
        };
        assert!(handle_completion(
            &ui,
            &shared,
            req0,
            &Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                id: k0.id,
                generation: k0.generation,
                kind: ConnectionKind::Ssh,
                status: cm_core::application::ApplicationSessionStatus::Connected,
                saved_connection_id: Some(ConnectionId::new(3201)),
                rdp_resize_ready: false,
            }))
        ));
        while app.0.borrow_mut().take_command().is_some() {}
        present_terminal_surface(&ui, &shared, k0, &terminal_search_surface(100, 0));
        assert_eq!(ui.get_term_scrollback_len(), 100);
        assert_eq!(ui.get_term_scroll_offset(), 0);
        assert!(ui.get_term_view_rows() > 0);

        // Non-finite ratios are ignored without submitting SetViewport.
        ui.invoke_scroll_scrub(f32::NAN);
        ui.invoke_scroll_scrub(f32::INFINITY);
        ui.invoke_scroll_scrub(f32::NEG_INFINITY);
        assert!(app.0.borrow_mut().take_command().is_none());

        // Midpoint, underflow (-1.0 -> top/oldest), overflow (2.0 -> live tail).
        ui.invoke_scroll_scrub(0.5);
        assert!(matches!(
            app.0.borrow_mut().take_command(),
            Some((_, AppCommand::SetViewport { session_id, session_generation, offset: 50 }))
                if session_id == k0.id && session_generation == k0.generation
        ));
        ui.invoke_scroll_scrub(-1.0);
        assert!(matches!(
            app.0.borrow_mut().take_command(),
            Some((_, AppCommand::SetViewport { session_id, session_generation, offset: 100 }))
                if session_id == k0.id && session_generation == k0.generation
        ));
        ui.invoke_scroll_scrub(2.0);
        assert!(matches!(
            app.0.borrow_mut().take_command(),
            Some((_, AppCommand::SetViewport { session_id, session_generation, offset: 0 }))
                if session_id == k0.id && session_generation == k0.generation
        ));

        // Presenting updated snapshot refreshes single-pane scrollbar offset.
        present_terminal_surface(&ui, &shared, k0, &terminal_search_surface(100, 50));
        assert_eq!(ui.get_term_scroll_offset(), 50);

        // 2. Split tab with a second terminal pane (pane 1 becomes focused; pane 0 unfocused).
        open_saved_connection_in_split(
            &ui,
            &shared,
            ConnectionId::new(3202),
            PaneLayout::HSplit,
            Side::After,
        );
        let (req1, _) = app.0.borrow_mut().take_command().expect("open pane 1");
        let k1 = SessionKey {
            id: SessionId(3202),
            generation: 1,
        };
        assert!(handle_completion(
            &ui,
            &shared,
            req1,
            &Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                id: k1.id,
                generation: k1.generation,
                kind: ConnectionKind::Ssh,
                status: cm_core::application::ApplicationSessionStatus::Connected,
                saved_connection_id: Some(ConnectionId::new(3202)),
                rdp_resize_ready: false,
            }))
        ));
        while app.0.borrow_mut().take_command().is_some() {}
        present_terminal_surface(&ui, &shared, k0, &terminal_search_surface(80, 0));
        present_terminal_surface(&ui, &shared, k1, &terminal_search_surface(80, 0));
        assert_eq!(ui.get_active_pane(), 1);
        assert_eq!(current_key(&shared), Some(k1));

        // Non-finite and out-of-bounds pane scrubs do nothing and do not steal focus.
        ui.invoke_pane_scroll_scrub(0, f32::NAN);
        ui.invoke_pane_scroll_scrub(0, f32::INFINITY);
        ui.invoke_pane_scroll_scrub(0, f32::NEG_INFINITY);
        ui.invoke_pane_scroll_scrub(-1, 0.5);
        ui.invoke_pane_scroll_scrub(9, 0.5);
        assert!(app.0.borrow_mut().take_command().is_none());
        assert_eq!(ui.get_active_pane(), 1);
        assert_eq!(current_key(&shared), Some(k1));

        // Scrubbing unfocused pane 0 updates its viewport without stealing focus from pane 1.
        ui.invoke_pane_scroll_scrub(0, 0.25);
        assert!(matches!(
            app.0.borrow_mut().take_command(),
            Some((_, AppCommand::SetViewport { session_id, session_generation, offset: 60 }))
                if session_id == k0.id && session_generation == k0.generation
        ));
        assert_eq!(ui.get_active_pane(), 1);
        assert_eq!(current_key(&shared), Some(k1));

        ui.invoke_pane_scroll_scrub(0, -1.0);
        assert!(matches!(
            app.0.borrow_mut().take_command(),
            Some((_, AppCommand::SetViewport { session_id, session_generation, offset: 80 }))
                if session_id == k0.id && session_generation == k0.generation
        ));
        ui.invoke_pane_scroll_scrub(0, 2.0);
        assert!(matches!(
            app.0.borrow_mut().take_command(),
            Some((_, AppCommand::SetViewport { session_id, session_generation, offset: 0 }))
                if session_id == k0.id && session_generation == k0.generation
        ));
        assert_eq!(ui.get_active_pane(), 1);
        assert_eq!(current_key(&shared), Some(k1));

        // Snapshot update on unfocused pane 0 repaints in place via set_row_data (no set_vec).
        let set_vec_before = shared.borrow().sessions.pane_cells_set_vec_count;
        let set_row_before = shared.borrow().sessions.pane_cells_set_row_data_count;
        present_terminal_surface(&ui, &shared, k0, &terminal_search_surface(80, 60));
        assert_eq!(
            shared.borrow().sessions.pane_cells_set_vec_count,
            set_vec_before,
            "unfocused split-pane scroll update must not call set_vec"
        );
        assert!(
            shared.borrow().sessions.pane_cells_set_row_data_count > set_row_before,
            "unfocused split-pane scroll update must use set_row_data"
        );
        assert_eq!(ui.get_pane_cells().row_data(0).unwrap().scroll_offset, 60);
        assert_eq!(ui.get_active_pane(), 1);
        assert_eq!(current_key(&shared), Some(k1));
    }

    #[test]
    fn browser_error_overlay_and_tab_context_menu_session_lifecycle() {
        let observer = Rc::new(RecordingRdpPresentationObserver::default());
        let (ui, app, shared) = rdp_test_ui(observer);

        let mut bootstrap = test_bootstrap_limits(4, 2);
        bootstrap
            .capabilities
            .push(cm_core::application::Capability::GatewayTerminal);
        bootstrap.workspace.connections = vec![
            test_ssh_conn(3301, "Prod SSH"),
            test_ssh_conn(3302, "Stage SSH"),
        ];
        shared.borrow_mut().workspace = Some(bootstrap.workspace.clone());
        shared.borrow_mut().bootstrap = Some(bootstrap.clone());
        shared.borrow_mut().control =
            Some(cm_core::application::ApplicationControl::ControlledByThisApplication);
        ui.set_local_terminal_available(true);
        ui.set_workspace_writable(true);

        // Helper to pop latest toast text.
        let latest_toast = || {
            let model = shared.borrow().toast_model.clone();
            let count = model.row_count();
            (count > 0).then(|| model.row_data(count - 1).unwrap().message.to_string())
        };

        // 1. Open saved SSH tab -> can_duplicate must be true while controlled.
        open_saved_connection(&ui, &shared, ConnectionId::new(3301), OpenPlacement::NewTab);
        let (req0, _) = app.0.borrow_mut().take_command().expect("open saved");
        let k0 = SessionKey {
            id: SessionId(3301),
            generation: 1,
        };
        assert!(handle_completion(
            &ui,
            &shared,
            req0,
            &Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                id: k0.id,
                generation: k0.generation,
                kind: ConnectionKind::Ssh,
                status: cm_core::application::ApplicationSessionStatus::Connected,
                saved_connection_id: Some(ConnectionId::new(3301)),
                rdp_resize_ready: false,
            }))
        ));
        while app.0.borrow_mut().take_command().is_some() {}
        assert_eq!(ui.get_tabs().row_count(), 1);
        let initial_tab_row_id = ui.get_tabs().row_data(0).unwrap().id;
        assert!(ui.get_tabs().row_data(0).unwrap().can_duplicate);

        // Losing controller authority flips can_duplicate to false and blocks duplicate/reconnect/edit.
        shared.borrow_mut().control =
            Some(cm_core::application::ApplicationControl::ReadOnlyOtherApplication);
        ui.set_workspace_writable(false);
        refresh_session_actions(&ui, &shared);
        assert!(!ui.get_tabs().row_data(0).unwrap().can_duplicate);

        ui.invoke_tab_duplicate(0);
        assert!(app.0.borrow_mut().take_command().is_none());
        assert!(latest_toast().unwrap().contains("read-only"));

        // Fail k0 -> ErrorOverlay appears.
        handle_notification(
            &ui,
            &shared,
            &AppNotification::SessionFailed {
                session_id: k0.id,
                session_generation: k0.generation,
                reason: cm_core::application::SessionFailureKind::Disconnected,
            },
        );
        assert!(ui.get_overlay_error());

        // Read-only guards on on_reconnect, on_tab_reconnect, and on_edit_failed_profile.
        ui.invoke_reconnect();
        assert!(app.0.borrow_mut().take_command().is_none());
        ui.invoke_tab_reconnect(0);
        assert!(app.0.borrow_mut().take_command().is_none());
        ui.invoke_edit_failed_profile();
        assert!(!ui.get_profile_editor_open());

        // Authority latched closed also blocks even if control is ControlledByThisApplication.
        shared.borrow_mut().control =
            Some(cm_core::application::ApplicationControl::ControlledByThisApplication);
        shared.borrow_mut().authority_latched_closed = true;
        ui.set_workspace_writable(true);
        refresh_session_actions(&ui, &shared);
        assert!(!ui.get_tabs().row_data(0).unwrap().can_duplicate);
        ui.invoke_reconnect();
        assert!(app.0.borrow_mut().take_command().is_none());
        ui.invoke_edit_failed_profile();
        assert!(!ui.get_profile_editor_open());

        // Restore live control.
        shared.borrow_mut().authority_latched_closed = false;
        refresh_session_actions(&ui, &shared);
        assert!(ui.get_tabs().row_data(0).unwrap().can_duplicate);

        // 2. ErrorOverlay "Edit connection" opens ProfileEditor for saved connection 3301.
        ui.invoke_edit_failed_profile();
        assert!(ui.get_profile_editor_open());
        assert_eq!(ui.get_profile_form().id, "3301");
        assert_eq!(ui.get_profile_form().name, "Prod SSH");
        ui.set_profile_editor_open(false);

        // 3. ErrorOverlay "Reconnect" replaces k0 in-place (even when max_sessions == 1!).
        shared
            .borrow_mut()
            .bootstrap
            .as_mut()
            .unwrap()
            .limits
            .max_sessions = 1;
        ui.invoke_reconnect();
        let (close_req, close_cmd) = app.0.borrow_mut().take_command().expect("CloseSession");
        assert!(matches!(
            close_cmd,
            AppCommand::CloseSession { session_id, session_generation }
                if session_id == k0.id && session_generation == k0.generation
        ));
        let (open_req, open_cmd) = app.0.borrow_mut().take_command().expect("OpenSession");
        assert!(matches!(
            open_cmd,
            AppCommand::OpenSession { target: SessionTarget::Saved(id), .. }
                if id == ConnectionId::new(3301)
        ));
        assert!(ui.get_overlay_connecting());
        assert!(!ui.get_overlay_error());

        // Close completes before Open: tab stays alive (no Launchpad flash, no duplicate).
        assert!(handle_completion(
            &ui,
            &shared,
            close_req,
            &Ok(AppResult::SessionClosed)
        ));
        assert_eq!(ui.get_tabs().row_count(), 1);
        assert_eq!(ui.get_tabs().row_data(0).unwrap().id, initial_tab_row_id);

        // Open completes with replacement session k0_v2 -> re-associated in-place!
        let k0_v2 = SessionKey {
            id: SessionId(3301),
            generation: 2,
        };
        assert!(handle_completion(
            &ui,
            &shared,
            open_req,
            &Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                id: k0_v2.id,
                generation: k0_v2.generation,
                kind: ConnectionKind::Ssh,
                status: cm_core::application::ApplicationSessionStatus::Connected,
                saved_connection_id: Some(ConnectionId::new(3301)),
                rdp_resize_ready: false,
            }))
        ));
        while app.0.borrow_mut().take_command().is_some() {}
        assert_eq!(
            ui.get_tabs().row_count(),
            1,
            "reconnect must not duplicate tab"
        );
        assert_eq!(ui.get_tabs().row_data(0).unwrap().id, initial_tab_row_id);
        assert_eq!(current_key(&shared), Some(k0_v2));
        assert!(!ui.get_overlay_error());
        assert!(!ui.get_overlay_connecting());

        // 4. Tab context menu "Duplicate" opens a second tab for saved connection 3301.
        shared
            .borrow_mut()
            .bootstrap
            .as_mut()
            .unwrap()
            .limits
            .max_sessions = 4;
        ui.invoke_tab_duplicate(0);
        let (dup_req, dup_cmd) = app.0.borrow_mut().take_command().expect("duplicate open");
        assert!(matches!(
            dup_cmd,
            AppCommand::OpenSession { target: SessionTarget::Saved(id), .. }
                if id == ConnectionId::new(3301)
        ));
        let k_dup = SessionKey {
            id: SessionId(3305),
            generation: 1,
        };
        assert!(handle_completion(
            &ui,
            &shared,
            dup_req,
            &Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                id: k_dup.id,
                generation: k_dup.generation,
                kind: ConnectionKind::Ssh,
                status: cm_core::application::ApplicationSessionStatus::Connected,
                saved_connection_id: Some(ConnectionId::new(3301)),
                rdp_resize_ready: false,
            }))
        ));
        while app.0.borrow_mut().take_command().is_some() {}
        assert_eq!(ui.get_tabs().row_count(), 2);

        // 5. Tab context menu "Disconnect" honours CloseConfirmationDialog.
        ui.set_settings_confirm_close_active_tab(true);
        ui.invoke_tab_disconnect(1);
        assert!(ui.get_close_confirm_open());
        assert!(app.0.borrow_mut().take_command().is_none());
        ui.invoke_close_confirm_accept();
        let (disc_req, disc_cmd) = app.0.borrow_mut().take_command().expect("disconnect close");
        assert!(matches!(
            disc_cmd,
            AppCommand::CloseSession { session_id, session_generation }
                if session_id == k_dup.id && session_generation == k_dup.generation
        ));
        assert!(handle_completion(
            &ui,
            &shared,
            disc_req,
            &Ok(AppResult::SessionClosed)
        ));
        assert_eq!(ui.get_tabs().row_count(), 1);

        // 6. GatewayTerminal tab: can_duplicate == true when local-terminal-available,
        //    and background tab_reconnect replaces it in place.
        open_gateway_terminal_new_tab(&ui, &shared);
        let (gt_req, gt_cmd) = app.0.borrow_mut().take_command().expect("open local");
        assert!(matches!(
            gt_cmd,
            AppCommand::OpenSession {
                target: SessionTarget::GatewayTerminal,
                ..
            }
        ));
        let k_local = SessionKey {
            id: SessionId(3310),
            generation: 1,
        };
        assert!(handle_completion(
            &ui,
            &shared,
            gt_req,
            &Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                id: k_local.id,
                generation: k_local.generation,
                kind: ConnectionKind::LocalTerminal,
                status: cm_core::application::ApplicationSessionStatus::Connected,
                saved_connection_id: None,
                rdp_resize_ready: false,
            }))
        ));
        while app.0.borrow_mut().take_command().is_some() {}
        assert_eq!(ui.get_tabs().row_count(), 2);
        let local_row_id = ui.get_tabs().row_data(1).unwrap().id;
        assert!(ui.get_tabs().row_data(1).unwrap().can_duplicate);

        // Switch focus back to tab 0, then trigger tab_reconnect on background local tab (idx 1).
        select_session_tab(&ui, &shared, 0);
        assert_eq!(current_key(&shared), Some(k0_v2));
        ui.invoke_tab_reconnect(1);
        let (lc_close_req, lc_close_cmd) = app.0.borrow_mut().take_command().expect("close local");
        assert!(matches!(
            lc_close_cmd,
            AppCommand::CloseSession { session_id, .. } if session_id == k_local.id
        ));
        let (lc_open_req, lc_open_cmd) = app.0.borrow_mut().take_command().expect("reopen local");
        assert!(matches!(
            lc_open_cmd,
            AppCommand::OpenSession {
                target: SessionTarget::GatewayTerminal,
                ..
            }
        ));
        let k_local_v2 = SessionKey {
            id: SessionId(3310),
            generation: 2,
        };
        assert!(handle_completion(
            &ui,
            &shared,
            lc_close_req,
            &Ok(AppResult::SessionClosed)
        ));
        assert!(handle_completion(
            &ui,
            &shared,
            lc_open_req,
            &Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                id: k_local_v2.id,
                generation: k_local_v2.generation,
                kind: ConnectionKind::LocalTerminal,
                status: cm_core::application::ApplicationSessionStatus::Connected,
                saved_connection_id: None,
                rdp_resize_ready: false,
            }))
        ));
        while app.0.borrow_mut().take_command().is_some() {}
        assert_eq!(ui.get_tabs().row_count(), 2);
        assert_eq!(ui.get_tabs().row_data(1).unwrap().id, local_row_id);
        assert_eq!(current_key(&shared), Some(k0_v2));

        // 7. Unsaved quick-connect SSH tab: can_duplicate == false, reconnect/duplicate/edit toast clearly.
        open_quick_connect_session(
            &ui,
            &shared,
            SessionTarget::QuickConnect {
                target: cm_core::application::QuickConnectSettings::Ssh {
                    host: "qc.example".into(),
                    port: 22,
                    username: "alice".into(),
                },
                auth: cm_core::application::QuickConnectAuth::SshPassword(Secret::from_string(
                    "pw".into(),
                )),
            },
            "qc.example".into(),
            ConnectionKind::Ssh,
        );
        let (qc_req, _) = app.0.borrow_mut().take_command().expect("open qc");
        let k_qc = SessionKey {
            id: SessionId(3320),
            generation: 1,
        };
        assert!(handle_completion(
            &ui,
            &shared,
            qc_req,
            &Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                id: k_qc.id,
                generation: k_qc.generation,
                kind: ConnectionKind::Ssh,
                status: cm_core::application::ApplicationSessionStatus::Connected,
                saved_connection_id: None,
                rdp_resize_ready: false,
            }))
        ));
        while app.0.borrow_mut().take_command().is_some() {}
        assert_eq!(ui.get_tabs().row_count(), 3);
        assert!(!ui.get_tabs().row_data(2).unwrap().can_duplicate);

        ui.invoke_tab_duplicate(2);
        assert!(app.0.borrow_mut().take_command().is_none());
        assert!(latest_toast().unwrap().contains("cannot be duplicated"));

        ui.invoke_reconnect();
        assert!(app.0.borrow_mut().take_command().is_none());
        assert!(
            latest_toast()
                .unwrap()
                .contains("without re-entering the password")
        );

        ui.invoke_edit_failed_profile();
        assert!(!ui.get_profile_editor_open());
        assert!(
            latest_toast()
                .unwrap()
                .contains("not linked to a saved connection")
        );

        // 8. Deleted saved connection: can_duplicate drops to false, edit & reconnect toast clearly.
        select_session_tab(&ui, &shared, 0);
        shared
            .borrow_mut()
            .workspace
            .as_mut()
            .unwrap()
            .connections
            .retain(|c| c.id != ConnectionId::new(3301));
        refresh_tab_can_duplicate(&ui, &shared);
        assert!(!ui.get_tabs().row_data(0).unwrap().can_duplicate);

        ui.invoke_edit_failed_profile();
        assert!(!ui.get_profile_editor_open());
        assert!(
            latest_toast()
                .unwrap()
                .contains("no longer in the workspace")
        );

        ui.invoke_reconnect();
        assert!(app.0.borrow_mut().take_command().is_none());
        assert!(
            latest_toast()
                .unwrap()
                .contains("no longer in the workspace")
        );
    }

    #[test]
    fn browser_reconnect_survives_stale_session_and_blocks_pane_moves() {
        let observer = Rc::new(RecordingRdpPresentationObserver::default());
        let (ui, app, shared) = rdp_test_ui(observer);

        let mut bootstrap = test_bootstrap_limits(8, 2);
        bootstrap.workspace.connections = vec![
            test_ssh_conn(3401, "Pane Zero"),
            test_ssh_conn(3402, "Pane One"),
            test_ssh_conn(3403, "Other Tab"),
        ];
        shared.borrow_mut().workspace = Some(bootstrap.workspace.clone());
        shared.borrow_mut().bootstrap = Some(bootstrap);
        shared.borrow_mut().control =
            Some(cm_core::application::ApplicationControl::ControlledByThisApplication);
        ui.set_workspace_writable(true);

        // Open Tab 0 with k0, then split with k1, then open Tab 1 with k2.
        open_saved_connection(&ui, &shared, ConnectionId::new(3401), OpenPlacement::NewTab);
        let (req0, _) = app.0.borrow_mut().take_command().expect("open k0");
        let k0 = SessionKey {
            id: SessionId(3401),
            generation: 1,
        };
        assert!(handle_completion(
            &ui,
            &shared,
            req0,
            &Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                id: k0.id,
                generation: k0.generation,
                kind: ConnectionKind::Ssh,
                status: cm_core::application::ApplicationSessionStatus::Connected,
                saved_connection_id: Some(ConnectionId::new(3401)),
                rdp_resize_ready: false,
            }))
        ));
        while app.0.borrow_mut().take_command().is_some() {}

        open_saved_connection_in_split(
            &ui,
            &shared,
            ConnectionId::new(3402),
            PaneLayout::HSplit,
            Side::After,
        );
        let (req1, _) = app.0.borrow_mut().take_command().expect("open k1");
        let k1 = SessionKey {
            id: SessionId(3402),
            generation: 1,
        };
        assert!(handle_completion(
            &ui,
            &shared,
            req1,
            &Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                id: k1.id,
                generation: k1.generation,
                kind: ConnectionKind::Ssh,
                status: cm_core::application::ApplicationSessionStatus::Connected,
                saved_connection_id: Some(ConnectionId::new(3402)),
                rdp_resize_ready: false,
            }))
        ));
        while app.0.borrow_mut().take_command().is_some() {}

        open_saved_connection(&ui, &shared, ConnectionId::new(3403), OpenPlacement::NewTab);
        let (req2, _) = app.0.borrow_mut().take_command().expect("open k2");
        let k2 = SessionKey {
            id: SessionId(3403),
            generation: 1,
        };
        assert!(handle_completion(
            &ui,
            &shared,
            req2,
            &Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                id: k2.id,
                generation: k2.generation,
                kind: ConnectionKind::Ssh,
                status: cm_core::application::ApplicationSessionStatus::Connected,
                saved_connection_id: Some(ConnectionId::new(3403)),
                rdp_resize_ready: false,
            }))
        ));
        while app.0.borrow_mut().take_command().is_some() {}

        // Switch to Tab 0 and focus pane 0 (k0).
        select_session_tab(&ui, &shared, 0);
        assert!(focus_browser_pane(&ui, &shared, 0));
        present_terminal_surface(&ui, &shared, k0, &terminal_search_surface(50, 0));
        assert!(shared.borrow().sessions.view(k0).unwrap().surface_valid);

        // Queue in-flight ResizeSession and SetViewport on k0 BEFORE reconnect starts.
        resize_view_from_surface(&ui, &shared, k0, 900.0, 500.0);
        let (stale_resize_req, resize_cmd) =
            app.0.borrow_mut().take_command().expect("in-flight resize");
        assert!(matches!(resize_cmd, AppCommand::ResizeSession { .. }));

        set_viewport(&ui, &shared, k0, 10);
        let (stale_vp_req, vp_cmd) = app
            .0
            .borrow_mut()
            .take_command()
            .expect("in-flight viewport");
        assert!(matches!(vp_cmd, AppCommand::SetViewport { offset: 10, .. }));

        // Start reconnect on Tab 0 (focused pane 0 = k0).
        ui.invoke_tab_reconnect(0);
        let (close_req, close_cmd) = app
            .0
            .borrow_mut()
            .take_command()
            .expect("CloseForReconnect");
        assert!(matches!(
            close_cmd,
            AppCommand::CloseSession { session_id, .. } if session_id == k0.id
        ));
        let (open_req, open_cmd) = app
            .0
            .borrow_mut()
            .take_command()
            .expect("OpenPlacement::Replace");
        assert!(matches!(
            open_cmd,
            AppCommand::OpenSession { target: SessionTarget::Saved(id), .. }
                if id == ConnectionId::new(3401)
        ));

        // 1. Surface was immediately retired when transitioning k0 to connecting.
        assert!(!shared.borrow().sessions.view(k0).unwrap().surface_valid);
        assert!(shared.borrow().sessions.view(k0).unwrap().latest.is_none());

        // 2. Outbound resize and viewport on k0 are suppressed while reconnect is pending.
        resize_view_from_surface(&ui, &shared, k0, 1100.0, 600.0);
        set_viewport(&ui, &shared, k0, 20);
        assert!(app.0.borrow_mut().take_command().is_none());

        // 3. Moving, separating, swapping, or re-splitting reconnecting pane k0 is blocked.
        assert!(!move_browser_pane_to_tab(
            &ui,
            &shared,
            BrowserPaneMoveSpec {
                src_tab: 0,
                src_pane: 0,
                dst_tab: 1,
                dst_pane: 0,
                layout: PaneLayout::HSplit,
                side: Side::After,
            },
        ));
        assert!(!move_browser_pane_to_new_tab(&ui, &shared, 0, 0));
        assert!(!resplit_browser_pane_within_active_tab(
            &ui,
            &shared,
            0,
            1,
            PaneLayout::VSplit,
            Side::After,
        ));
        assert!(!swap_browser_panes_in_active_tab(&ui, &shared, 0, 1));
        assert_eq!(ui.get_tabs().row_count(), 2);
        assert_eq!(ui.get_tabs().row_data(0).unwrap().pane_count, 2);

        // 4. StaleSession errors on in-flight resize/viewport do NOT destroy placeholder k0.
        assert!(handle_completion(
            &ui,
            &shared,
            stale_resize_req,
            &Err(AppError::StaleSession)
        ));
        assert!(handle_completion(
            &ui,
            &shared,
            stale_vp_req,
            &Err(AppError::StaleSession)
        ));
        assert!(shared.borrow().sessions.view(k0).is_some());
        assert_eq!(ui.get_tabs().row_data(0).unwrap().pane_count, 2);

        // 5. Completing CloseForReconnect + OpenPlacement::Replace attaches k0_v2 cleanly.
        assert!(handle_completion(
            &ui,
            &shared,
            close_req,
            &Ok(AppResult::SessionClosed)
        ));
        let k0_v2 = SessionKey {
            id: SessionId(3401),
            generation: 2,
        };
        assert!(handle_completion(
            &ui,
            &shared,
            open_req,
            &Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                id: k0_v2.id,
                generation: k0_v2.generation,
                kind: ConnectionKind::Ssh,
                status: cm_core::application::ApplicationSessionStatus::Connected,
                saved_connection_id: Some(ConnectionId::new(3401)),
                rdp_resize_ready: false,
            }))
        ));
        // Only the initial SetViewport(0) is emitted — never a CloseSession for k0_v2.
        let mut saw_close_replacement = false;
        while let Some((_, cmd)) = app.0.borrow_mut().take_command() {
            if matches!(cmd, AppCommand::CloseSession { session_id, .. } if session_id == k0_v2.id)
            {
                saw_close_replacement = true;
            }
        }
        assert!(
            !saw_close_replacement,
            "replacement session must not be closed after StaleSession on old key"
        );
        assert_eq!(current_key(&shared), Some(k0_v2));
        let gid0 = shared.borrow().sessions.tab_order[0];
        assert_eq!(
            shared.borrow().sessions.pane_groups[&gid0].panes,
            vec![k0_v2, k1]
        );
    }

    #[test]
    fn browser_background_split_tab_reconnect_updates_tab_and_preserves_foreground_search_and_challenge()
     {
        let observer = Rc::new(RecordingRdpPresentationObserver::default());
        let (ui, app, shared) = rdp_test_ui(observer);

        let mut bootstrap = test_bootstrap_limits(8, 2);
        bootstrap
            .capabilities
            .push(cm_core::application::Capability::Search);
        let mut bg_alpha = test_ssh_conn(3501, "Bg Alpha");
        bg_alpha.color = Some(cm_core::ColorLabel::Red);
        bootstrap.workspace.connections = vec![
            bg_alpha,
            test_ssh_conn(3502, "Bg Beta"),
            test_ssh_conn(3503, "Fg Gamma"),
        ];
        shared.borrow_mut().workspace = Some(bootstrap.workspace.clone());
        shared.borrow_mut().bootstrap = Some(bootstrap);
        shared.borrow_mut().control =
            Some(cm_core::application::ApplicationControl::ControlledByThisApplication);
        ui.set_workspace_writable(true);

        // Open Tab 0 as a 2-pane split (k0 + k1), focused on pane 0 (k0).
        open_saved_connection(&ui, &shared, ConnectionId::new(3501), OpenPlacement::NewTab);
        let (req0, _) = app.0.borrow_mut().take_command().expect("open k0");
        let k0 = SessionKey {
            id: SessionId(3501),
            generation: 1,
        };
        assert!(handle_completion(
            &ui,
            &shared,
            req0,
            &Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                id: k0.id,
                generation: k0.generation,
                kind: ConnectionKind::Ssh,
                status: cm_core::application::ApplicationSessionStatus::Connected,
                saved_connection_id: Some(ConnectionId::new(3501)),
                rdp_resize_ready: false,
            }))
        ));
        while app.0.borrow_mut().take_command().is_some() {}

        open_saved_connection_in_split(
            &ui,
            &shared,
            ConnectionId::new(3502),
            PaneLayout::HSplit,
            Side::After,
        );
        let (req1, _) = app.0.borrow_mut().take_command().expect("open k1");
        let k1 = SessionKey {
            id: SessionId(3502),
            generation: 1,
        };
        assert!(handle_completion(
            &ui,
            &shared,
            req1,
            &Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                id: k1.id,
                generation: k1.generation,
                kind: ConnectionKind::Ssh,
                status: cm_core::application::ApplicationSessionStatus::Connected,
                saved_connection_id: Some(ConnectionId::new(3502)),
                rdp_resize_ready: false,
            }))
        ));
        while app.0.borrow_mut().take_command().is_some() {}
        assert!(focus_browser_pane(&ui, &shared, 0));

        // Open foreground Tab 1 (k2) and open terminal Find on k2.
        open_saved_connection(&ui, &shared, ConnectionId::new(3503), OpenPlacement::NewTab);
        let (req2, _) = app.0.borrow_mut().take_command().expect("open k2");
        let k2 = SessionKey {
            id: SessionId(3503),
            generation: 1,
        };
        assert!(handle_completion(
            &ui,
            &shared,
            req2,
            &Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                id: k2.id,
                generation: k2.generation,
                kind: ConnectionKind::Ssh,
                status: cm_core::application::ApplicationSessionStatus::Connected,
                saved_connection_id: Some(ConnectionId::new(3503)),
                rdp_resize_ready: false,
            }))
        ));
        while app.0.borrow_mut().take_command().is_some() {}
        present_terminal_surface(&ui, &shared, k2, &terminal_search_surface(20, 0));
        open_terminal_search(&ui, &shared);
        assert!(ui.get_terminal_search_open());
        assert_eq!(current_key(&shared), Some(k2));

        // Reconnect background split Tab 0 (focused pane 0 = k0).
        ui.invoke_tab_reconnect(0);
        let (close_req, _) = app.0.borrow_mut().take_command().expect("close bg k0");
        let (open_req, _) = app.0.borrow_mut().take_command().expect("open bg k0_v2");
        assert_eq!(ui.get_tabs().row_data(0).unwrap().status, "connecting");
        assert!(ui.get_terminal_search_open());

        // Deliver an early host-key challenge for the incoming background replacement session k0_v2.
        let k0_v2 = SessionKey {
            id: SessionId(3501),
            generation: 2,
        };
        let challenge_id = ChallengeId(77);
        assert!(handle_notification(
            &ui,
            &shared,
            &AppNotification::ChallengeIssued {
                challenge: cm_core::application::ChallengeDto {
                    challenge_id,
                    session_id: k0_v2.id,
                    session_generation: k0_v2.generation,
                    remaining_ms: 10_000,
                    kind: ChallengeKind::SshHost {
                        host: "bg-alpha.example:22".into(),
                        fingerprint: "SHA256:bg-test".into(),
                        changed: false,
                    },
                },
            },
        ));
        assert!(!ui.get_host_key_open());

        // Complete CloseForReconnect + OpenPlacement::Replace for background split Tab 0.
        assert!(handle_completion(
            &ui,
            &shared,
            close_req,
            &Ok(AppResult::SessionClosed)
        ));
        assert!(handle_completion(
            &ui,
            &shared,
            open_req,
            &Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                id: k0_v2.id,
                generation: k0_v2.generation,
                kind: ConnectionKind::Ssh,
                status: cm_core::application::ApplicationSessionStatus::Connected,
                saved_connection_id: Some(ConnectionId::new(3501)),
                rdp_resize_ready: false,
            }))
        ));
        while app.0.borrow_mut().take_command().is_some() {}

        // Background split Tab 0 row updated cleanly (not stuck at "connecting").
        let bg_row = ui.get_tabs().row_data(0).unwrap();
        assert_eq!(bg_row.status, "connected");
        assert_eq!(bg_row.title, "Bg Alpha");
        assert_eq!(bg_row.color_label, 1);
        assert!(bg_row.can_duplicate);

        // Foreground Tab 1 Find bar stays open & host-key modal did NOT steal foreground.
        assert_eq!(current_key(&shared), Some(k2));
        assert!(ui.get_terminal_search_open());
        assert_eq!(
            shared
                .borrow()
                .sessions
                .terminal_search
                .target
                .map(|t| t.key),
            Some(k2)
        );
        assert!(
            !ui.get_host_key_open(),
            "background reconnect challenge must not pop over foreground tab"
        );
        assert!(
            shared
                .borrow()
                .sessions
                .pending_challenges
                .contains_key(&k0_v2)
        );

        // Switching to Tab 0 activates the retained challenge for k0_v2.
        select_session_tab(&ui, &shared, 0);
        assert!(ui.get_host_key_open());
    }

    #[test]
    fn browser_edit_failed_profile_never_falls_back_to_stale_target_on_active_unsaved_session() {
        let observer = Rc::new(RecordingRdpPresentationObserver::default());
        let (ui, app, shared) = rdp_test_ui(observer);

        let mut bootstrap = test_bootstrap_limits(4, 2);
        bootstrap.workspace.connections = vec![test_ssh_conn(3601, "Saved Host")];
        shared.borrow_mut().workspace = Some(bootstrap.workspace.clone());
        shared.borrow_mut().bootstrap = Some(bootstrap);
        shared.borrow_mut().control =
            Some(cm_core::application::ApplicationControl::ControlledByThisApplication);
        ui.set_workspace_writable(true);

        // Open an unsaved Quick Connect session.
        open_quick_connect_session(
            &ui,
            &shared,
            SessionTarget::QuickConnect {
                target: cm_core::application::QuickConnectSettings::Ssh {
                    host: "unsaved.example".into(),
                    port: 22,
                    username: "alice".into(),
                },
                auth: cm_core::application::QuickConnectAuth::SshPassword(Secret::from_string(
                    "pw".into(),
                )),
            },
            "unsaved.example".into(),
            ConnectionKind::Ssh,
        );
        let (qc_req, _) = app.0.borrow_mut().take_command().expect("open qc");
        let k_qc = SessionKey {
            id: SessionId(3610),
            generation: 1,
        };
        assert!(handle_completion(
            &ui,
            &shared,
            qc_req,
            &Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                id: k_qc.id,
                generation: k_qc.generation,
                kind: ConnectionKind::Ssh,
                status: cm_core::application::ApplicationSessionStatus::Connected,
                saved_connection_id: None,
                rdp_resize_ready: false,
            }))
        ));
        while app.0.borrow_mut().take_command().is_some() {}

        // Plant a stale last_failed_open_target while an active unsaved session is current.
        shared.borrow_mut().sessions.last_failed_open_target =
            Some(BrowserReconnectTarget::Saved(ConnectionId::new(3601)));

        ui.invoke_edit_failed_profile();
        assert!(
            !ui.get_profile_editor_open(),
            "active unsaved session must never fall back to a stale failed saved profile"
        );

        // reconcile_bootstrap_roster clears any stale last_failed_open_target.
        reconcile_bootstrap_roster(&ui, &shared, &[]);
        assert!(shared.borrow().sessions.last_failed_open_target.is_none());
    }

    #[test]
    fn browser_split_pane_auto_axis_selects_and_falls_back() {
        let observer = Rc::new(RecordingRdpPresentationObserver::default());
        let (ui, app, shared) = rdp_test_ui(observer);

        let mut bootstrap = test_bootstrap_limits(6, 6);
        bootstrap.workspace.connections = vec![test_ssh_conn(4101, "Prod SSH")];
        shared.borrow_mut().workspace = Some(bootstrap.workspace.clone());
        shared.borrow_mut().bootstrap = Some(bootstrap);
        shared.borrow_mut().control =
            Some(cm_core::application::ApplicationControl::ControlledByThisApplication);
        ui.set_pane_split_available(true);

        open_saved_connection(&ui, &shared, ConnectionId::new(4101), OpenPlacement::NewTab);
        let (req1, _) = app.0.borrow_mut().take_command().expect("open saved ssh");
        assert!(handle_completion(
            &ui,
            &shared,
            req1,
            &Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                id: SessionId(4101),
                generation: 1,
                kind: ConnectionKind::Ssh,
                status: cm_core::application::ApplicationSessionStatus::Connected,
                saved_connection_id: Some(ConnectionId::new(4101)),
                rdp_resize_ready: false,
            }))
        ));
        while app.0.borrow_mut().take_command().is_some() {}

        // 1. Wide area (1024x720) -> HSplit.
        {
            let mut state = shared.borrow_mut();
            state.sessions.session_area_w = 1024.0;
            state.sessions.session_area_h = 720.0;
        }
        ui.invoke_split_pane();
        let (req2, _) = app.0.borrow_mut().take_command().expect("auto HSplit");
        let placement2 = match shared.borrow().sessions.pending.get(&req2) {
            Some(SessionAction::Open {
                placement: OpenPlacement::Split { layout, .. },
                ..
            }) => *layout,
            other => panic!("expected Split pending action, got {other:?}"),
        };
        assert_eq!(placement2, PaneLayout::HSplit);
        assert!(handle_completion(
            &ui,
            &shared,
            req2,
            &Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                id: SessionId(4102),
                generation: 1,
                kind: ConnectionKind::Ssh,
                status: cm_core::application::ApplicationSessionStatus::Connected,
                saved_connection_id: Some(ConnectionId::new(4101)),
                rdp_resize_ready: false,
            }))
        ));
        while app.0.borrow_mut().take_command().is_some() {}

        // 2. Focused right pane is 506x684 (tall) -> VSplit.
        ui.invoke_split_pane();
        let (req3, _) = app.0.borrow_mut().take_command().expect("auto VSplit");
        let placement3 = match shared.borrow().sessions.pending.get(&req3) {
            Some(SessionAction::Open {
                placement: OpenPlacement::Split { layout, .. },
                ..
            }) => *layout,
            other => panic!("expected Split pending action, got {other:?}"),
        };
        assert_eq!(placement3, PaneLayout::VSplit);
        assert!(handle_completion(
            &ui,
            &shared,
            req3,
            &Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                id: SessionId(4103),
                generation: 1,
                kind: ConnectionKind::Ssh,
                status: cm_core::application::ApplicationSessionStatus::Connected,
                saved_connection_id: Some(ConnectionId::new(4101)),
                rdp_resize_ready: false,
            }))
        ));
        while app.0.borrow_mut().take_command().is_some() {}

        // 3. Primary HSplit fails width floor (320 wide -> 154 < 160), but
        //    height (600) fits VSplit -> falls back to VSplit on pane 2.
        //    Using a single-pane group in a fresh tab makes the geometry exact.
        open_saved_connection(&ui, &shared, ConnectionId::new(4101), OpenPlacement::NewTab);
        let (req4, _) = app.0.borrow_mut().take_command().expect("open tab 2");
        assert!(handle_completion(
            &ui,
            &shared,
            req4,
            &Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                id: SessionId(4104),
                generation: 1,
                kind: ConnectionKind::Ssh,
                status: cm_core::application::ApplicationSessionStatus::Connected,
                saved_connection_id: Some(ConnectionId::new(4101)),
                rdp_resize_ready: false,
            }))
        ));
        while app.0.borrow_mut().take_command().is_some() {}
        {
            let mut state = shared.borrow_mut();
            state.sessions.session_area_w = 320.0;
            state.sessions.session_area_h = 260.0;
        }
        ui.invoke_split_pane();
        let (req5, _) = app.0.borrow_mut().take_command().expect("fallback VSplit");
        let placement5 = match shared.borrow().sessions.pending.get(&req5) {
            Some(SessionAction::Open {
                placement: OpenPlacement::Split { layout, .. },
                ..
            }) => *layout,
            other => panic!("expected Split pending action, got {other:?}"),
        };
        assert_eq!(placement5, PaneLayout::VSplit);

        // 4. Both axes TooSmall (300x200) -> warning toast and no command.
        let toasts_before = ui.get_toasts().row_count();
        {
            let mut state = shared.borrow_mut();
            state.sessions.session_area_w = 300.0;
            state.sessions.session_area_h = 200.0;
        }
        ui.invoke_split_pane();
        assert!(app.0.borrow_mut().take_command().is_none());
        assert_eq!(ui.get_toasts().row_count(), toasts_before + 1);
        assert_eq!(
            ui.get_toasts()
                .row_data(toasts_before)
                .unwrap()
                .message
                .as_str(),
            crate::pane_split::PANE_TOO_SMALL_TOAST
        );
    }

    #[test]
    fn browser_searchable_overlays_filter_respect_capabilities_and_original_tab_index() {
        let observer = Rc::new(RecordingRdpPresentationObserver::default());
        let (ui, _app, _shared) = rdp_test_ui(observer);

        // Simulate browser capability gates: split & move on, copy-all/detach/broadcast off.
        ui.set_session_actions_terminal(true);
        ui.set_session_actions_rdp(false);
        ui.set_session_copy_all_available(false);
        ui.set_session_terminal_paste_available(true);
        ui.set_pane_split_available(true);
        ui.set_pane_manip_available(true);
        ui.set_pane_move_available(true);
        ui.set_pane_detach_available(false);
        ui.set_pane_broadcast_available(false);

        // Hidden capabilities must never appear when searching.
        for hidden_query in ["scrollback", "detach", "broadcast", "alt+tab"] {
            ui.set_session_actions_query(hidden_query.into());
            ui.invoke_session_actions_edited(hidden_query.into());
            assert_eq!(
                ui.get_session_actions_entries().row_count(),
                0,
                "browser-gated query {hidden_query:?} must yield 0 matches"
            );
            assert!(!ui.get_session_actions_has_divider());
        }

        // Visible terminal + split actions still filter case-insensitively with no orphan divider.
        ui.set_session_actions_query("SPLIT".into());
        ui.invoke_session_actions_edited("SPLIT".into());
        let entries = ui.get_session_actions_entries();
        assert_eq!(entries.row_count(), 5);
        assert_eq!(entries.row_data(0).unwrap().label.as_str(), "Split pane");
        assert!(!ui.get_session_actions_has_divider());

        // Refresh clears stale selection index when list shrinks.
        ui.set_session_actions_selected(4);
        ui.set_session_actions_query("find".into());
        ui.invoke_session_actions_edited("find".into());
        assert_eq!(ui.get_session_actions_entries().row_count(), 1);
        assert_eq!(ui.get_session_actions_selected(), 0);

        // TabListMenu filtering keeps original tab indices (including duplicates).
        let tabs: Vec<TabItem> = ["Home", "alpha", "dup-box", "beta", "dup-box"]
            .iter()
            .enumerate()
            .map(|(i, title)| TabItem {
                id: i as i32,
                title: (*title).into(),
                is_home: i == 0,
                pane_count: 1,
                ..Default::default()
            })
            .collect();
        ui.set_tabs(ModelRc::from(Rc::new(VecModel::from(tabs))));
        ui.set_active_tab(4);
        ui.set_tab_list_query("DUP".into());
        ui.invoke_tab_list_edited("DUP".into());
        let filtered = ui.get_tab_list_entries();
        assert_eq!(filtered.row_count(), 2);
        assert_eq!(filtered.row_data(0).unwrap().tab_idx, 2);
        assert!(!filtered.row_data(0).unwrap().is_active);
        assert_eq!(filtered.row_data(1).unwrap().tab_idx, 4);
        assert!(filtered.row_data(1).unwrap().is_active);

        ui.set_tab_list_query("missing-tab".into());
        ui.invoke_tab_list_edited("missing-tab".into());
        assert_eq!(ui.get_tab_list_entries().row_count(), 0);
        assert_eq!(ui.get_tab_list_selected(), 0);
    }
}
