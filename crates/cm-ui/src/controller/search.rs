//! Bounded owner-paged terminal search (`Ctrl⇧F`): per-tab search state and
//! the wiring for the search
//! overlay's callbacks + the `Ctrl⇧F` / in-overlay keyboard shortcuts.
//!
//! Search behavior:
//! - Search targets the pane that was focused when the overlay opened. The
//!   stable pane index keeps split-pane Find aligned with the same contextual
//!   action target as Copy/Paste and RDP send-key commands.
//! - One captured terminal pane and owner-content revision are used for each
//!   search; results are paged within the owner's two-second scan window.

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::mpsc::Receiver;
#[cfg(not(target_arch = "wasm32"))]
use std::time::Instant;
#[cfg(target_arch = "wasm32")]
use web_time::Instant;

use cm_session::{Session, SessionInput};
use slint::{ComponentHandle, SharedString};

use crate::AppWindow;
use crate::input;

use super::*;

pub(super) fn wire_search(ctx: &Ctx) {
    wire_search_edited(ctx);
    wire_search_next(ctx);
    wire_search_prev(ctx);
    wire_search_close(ctx);
    wire_search_retry(ctx);
}

fn wire_search_retry(ctx: &Ctx) {
    ctx.ui.on_search_retry({
        let state = ctx.state.clone();
        let weak = ctx.ui.as_weak();
        move || {
            if let Some(ui) = weak.upgrade() {
                retry_search(&ui, &state);
            }
        }
    });
}

fn wire_search_edited(ctx: &Ctx) {
    ctx.ui.on_search_edited({
        let state = ctx.state.clone();
        let weak = ctx.ui.as_weak();
        move |query| {
            if let Some(ui) = weak.upgrade() {
                edit_search_query(&ui, &state, query.to_string());
            }
        }
    });
}

fn wire_search_next(ctx: &Ctx) {
    ctx.ui.on_search_next({
        let state = ctx.state.clone();
        let weak = ctx.ui.as_weak();
        move || {
            if let Some(ui) = weak.upgrade() {
                advance_search(&ui, &state, true);
            }
        }
    });
}

fn wire_search_prev(ctx: &Ctx) {
    ctx.ui.on_search_prev({
        let state = ctx.state.clone();
        let weak = ctx.ui.as_weak();
        move || {
            if let Some(ui) = weak.upgrade() {
                advance_search(&ui, &state, false);
            }
        }
    });
}

fn wire_search_close(ctx: &Ctx) {
    ctx.ui.on_search_close({
        let state = ctx.state.clone();
        let weak = ctx.ui.as_weak();
        move || {
            if let Some(ui) = weak.upgrade() {
                close_search(&ui, &state);
            }
        }
    });
}

fn repaint_search_panes(st: &mut State, ui: &AppWindow, panes: &[usize]) {
    let active = st.active;
    let dirty: BTreeSet<usize> = panes.iter().copied().collect();
    if dirty.is_empty() {
        return;
    }
    let Some(pane_count) = st.tabs.get(active).map(|tab| tab.pane_group.count()) else {
        return;
    };
    if pane_count > 1 {
        panes::sync_pane_cells_in_place_for_state(st, Some(&dirty));
    } else if dirty.contains(&0) {
        let target = st.target_px();
        if let Some(tab) = st.tabs.get_mut(active)
            && matches!(
                tab.primary_pane().session.surface(),
                cm_session::Surface::TerminalGrid(_)
            )
            && let Some(snap) = tab.primary_pane().last.clone()
            && let Some(img) = sessions::render_pane_frame(tab, 0, &snap, target, true)
        {
            ui.set_frame(img);
        }
    }
}

/// Open the search overlay for the pane that was focused at invocation.
pub(super) fn open_search(ui: &AppWindow, state: &Rc<RefCell<State>>) {
    {
        let mut st = state.borrow_mut();
        let active = st.active;
        let Some(tab) = st.tabs.get_mut(active) else {
            return;
        };
        if tab.is_empty {
            return;
        }
        let target = tab.pane_group.focused();
        let was_open = tab.search.is_open();
        let old_target = tab.search.target_pane();
        let is_terminal = tab.pane(target).is_some_and(|pane| {
            matches!(pane.session.surface(), cm_session::Surface::TerminalGrid(_))
        });
        if !is_terminal {
            return;
        }
        let has_snapshot = tab.pane(target).is_some_and(|pane| pane.last.is_some());
        if has_snapshot {
            if was_open
                && old_target != target
                && let Some((search, old_pane)) = tab.search_and_pane_mut(old_target)
            {
                search.cancel(old_pane.session.as_ref());
            }
            if let Some((search, pane)) = tab.search_and_pane_mut(target)
                && let Some(snapshot) = pane.last.as_deref()
            {
                let session: &dyn Session = pane.session.as_ref();
                search.open(target, pane.endpoint_id, session, snapshot);
            }
            if was_open && old_target != target {
                repaint_search_panes(&mut st, ui, &[old_target, target]);
            } else {
                repaint_search_panes(&mut st, ui, &[target]);
            }
        }
        st.wake_if_live();
    }
    ui.set_terminal_search_open(true);
    refresh_search_ui(ui, state);
}

pub(super) fn close_search(ui: &AppWindow, state: &Rc<RefCell<State>>) {
    ui.set_terminal_search_open(false);
    let mut st = state.borrow_mut();
    let active = st.active;
    let mut repaint_pane = None;
    if let Some(tab) = st.tabs.get_mut(active) {
        let target = tab.search.target_pane();
        if let Some((search, pane)) = tab.search_and_pane_mut(target) {
            search.close(pane.session.as_ref());
            repaint_pane = Some(target);
        }
    }
    if let Some(pane_id) = repaint_pane {
        repaint_search_panes(&mut st, ui, &[pane_id]);
        st.wake_if_live();
    }
}

fn retry_search(ui: &AppWindow, state: &Rc<RefCell<State>>) {
    let mut st = state.borrow_mut();
    let active = st.active;
    let mut repaint_pane = None;
    if let Some(tab) = st.tabs.get_mut(active) {
        let target = tab.search.target_pane();
        if let Some((search, pane)) = tab.search_and_pane_mut(target)
            && search.target_endpoint == Some(pane.endpoint_id)
            && let Some(snapshot) = pane.last.as_deref()
        {
            search.retry(pane.session.as_ref(), snapshot);
            repaint_pane = Some(target);
        }
    }
    if let Some(pane_id) = repaint_pane {
        repaint_search_panes(&mut st, ui, &[pane_id]);
        st.wake_if_live();
    }
    drop(st);
    refresh_search_ui(ui, state);
}

fn edit_search_query(ui: &AppWindow, state: &Rc<RefCell<State>>, query: String) {
    ui.set_terminal_search_query(SharedString::from(query.as_str()));
    {
        let mut st = state.borrow_mut();
        let active = st.active;
        let mut repaint_pane = None;
        if let Some(tab) = st.tabs.get_mut(active) {
            let target = tab.search.target_pane();
            if let Some((search, pane)) = tab.search_and_pane_mut(target)
                && search.target_endpoint == Some(pane.endpoint_id)
                && let Some(snapshot) = pane.last.as_deref()
            {
                let session: &dyn Session = pane.session.as_ref();
                search.set_query(query, session, snapshot);
                repaint_pane = Some(target);
            }
        }
        if let Some(pane_id) = repaint_pane {
            repaint_search_panes(&mut st, ui, &[pane_id]);
            st.wake_if_live();
        }
    }
    refresh_search_ui(ui, state);
}

fn advance_search(ui: &AppWindow, state: &Rc<RefCell<State>>, forward: bool) {
    let mut st = state.borrow_mut();
    let active = st.active;
    let Some(tab) = st.tabs.get_mut(active) else {
        return;
    };
    let target = tab.search.target_pane();
    if !tab
        .pane(target)
        .is_some_and(|pane| tab.search.targets_endpoint(pane.endpoint_id))
    {
        return;
    }
    let snapshot_revision = tab
        .pane(target)
        .and_then(|pane| pane.last.as_deref())
        .map(|snapshot| snapshot.owner_content_revision);
    if snapshot_revision.is_some() && snapshot_revision != tab.search.owner_revision() {
        let mut changed = false;
        if let Some((search, pane)) = tab.search_and_pane_mut(target)
            && let Some(snapshot) = pane.last.as_deref()
        {
            changed = search.surface_changed(pane.session.as_ref(), snapshot);
        }
        if changed {
            repaint_search_panes(&mut st, ui, &[target]);
        }
        drop(st);
        refresh_search_ui(ui, state);
        return;
    }
    let Some(target_line) = tab.search.advance(forward) else {
        return;
    };
    let Some(pane) = tab.pane(target) else {
        return;
    };
    let Some(last) = pane.last.as_deref() else {
        return;
    };
    let offset = offset_to_show_line(last.scrollback_len, target_line);
    admit_session_input(pane.session.as_ref(), SessionInput::Scroll(offset));
    repaint_search_panes(&mut st, ui, &[target]);
    st.wake_if_live();
    drop(st);
    refresh_search_ui(ui, state);
}

fn refresh_search_ui(ui: &AppWindow, state: &Rc<RefCell<State>>) {
    let st = state.borrow();
    refresh_search_ui_from(ui, &st);
}

/// Push the active tab's current match count / current-match index to the UI
/// (the overlay's "N/M" readout). Takes `&State` directly (rather than
/// `&Rc<RefCell<State>>`) so `sessions::tick_tab` — which already holds a
/// `&mut State` borrow — can call it without a second, conflicting borrow.
pub(super) fn refresh_search_ui_from(ui: &AppWindow, st: &State) {
    let Some(tab) = st.tabs.get(st.active) else {
        return;
    };
    ui.set_terminal_search_match_count(tab.search.matches().len() as i32);
    ui.set_terminal_search_current_index(tab.search.current().map_or(-1, |i| i as i32));
    ui.set_terminal_search_status(SharedString::from(tab.search.status()));
    ui.set_terminal_search_retry_enabled(tab.search.retry_enabled());
}

/// Route to the search overlay's editing keys while the terminal FocusScope
/// remains focused (`sessions.rs`'s `wire_key_input` checks
/// `ui.get_terminal_search_open` before ordinary session input).
/// `Ctrl⇧F` here closes the overlay (opening it is handled by the ordinary
/// Ctrl⇧ dispatch table when *not* already open).
pub(super) fn handle_search_key(
    ui: &AppWindow,
    state: &Rc<RefCell<State>>,
    text: &str,
    special: i32,
    mods: i32,
) {
    if let Some(chord) = input::event_to_key_chord(text, special, mods)
        && state
            .borrow()
            .keymap
            .matches(cm_core::ShortcutId::FindInTerminal, chord)
    {
        close_search(ui, state);
        return;
    }
    match special {
        4 => close_search(ui, state), // Escape
        1 if mods & input::MOD_SHIFT != 0 => advance_search(ui, state, false), // Shift+Enter -> prev
        1 => advance_search(ui, state, true),                                  // Enter -> next
        3 if mods & (input::MOD_CTRL | input::MOD_ALT) == 0 => {
            // Backspace.
            let mut q = ui.get_terminal_search_query().to_string();
            q.pop();
            edit_search_query(ui, state, q);
        }
        0 if mods & (input::MOD_CTRL | input::MOD_ALT) == 0 && !text.is_empty() => {
            let q = format!("{}{}", ui.get_terminal_search_query(), text);
            edit_search_query(ui, state, q);
        }
        _ => {}
    }
}

fn offset_to_show_line(scrollback_len: u32, absolute_line: u64) -> u32 {
    let line = u32::try_from(absolute_line).unwrap_or(u32::MAX);
    scrollback_len.saturating_sub(line)
}

const MAX_RETAINED_SEARCH_MATCHES: usize = 5000;
const TERMINAL_SEARCH_DEADLINE: std::time::Duration = std::time::Duration::from_secs(2);
fn fresh_search_id() -> cm_core::TerminalSearchId {
    cm_core::TerminalSearchId(*uuid::Uuid::new_v4().as_bytes())
}

/// Per-tab bounded-page search state. It retains at most the owner contract's
/// 5,000 returned matches and one pending request for the captured pane.
#[derive(Default)]
pub(crate) struct SearchState {
    open: bool,
    target_pane: usize,
    target_endpoint: Option<cm_core::SessionEndpointId>,
    query: String,
    matches: Vec<cm_core::TerminalSearchMatch>,
    current: Option<usize>,
    pending: Option<Receiver<cm_core::TerminalSearchReply>>,
    search_id: Option<cm_core::TerminalSearchId>,
    owner_revision: Option<cm_core::TerminalContentRevision>,
    next_cursor: Option<cm_core::TerminalSearchCursor>,
    started: Option<Instant>,
    status: String,
    retry_enabled: bool,
    /// Monotonic revision bumped whenever visible search highlight state
    /// (open/closed, target pane/endpoint, matches, current index, owner
    /// revision) changes.
    revision: u64,
}

impl SearchState {
    fn bump_revision(&mut self) {
        self.revision = self.revision.wrapping_add(1);
    }

    pub(crate) fn revision(&self) -> u64 {
        self.revision
    }

    pub(crate) fn is_open(&self) -> bool {
        self.open
    }

    pub(crate) fn has_pending(&self) -> bool {
        self.pending.is_some()
    }

    pub(crate) fn matches(&self) -> &[cm_core::TerminalSearchMatch] {
        &self.matches
    }

    pub(crate) fn current(&self) -> Option<usize> {
        self.current
    }

    pub(crate) fn target_pane(&self) -> usize {
        self.target_pane
    }

    pub(crate) fn targets_endpoint(&self, endpoint: cm_core::SessionEndpointId) -> bool {
        self.target_endpoint == Some(endpoint)
    }

    pub(crate) fn applies_to(&self, pane: usize) -> bool {
        self.open && self.target_pane == pane
    }

    fn current_match(&self) -> Option<cm_core::TerminalSearchMatch> {
        self.current.and_then(|i| self.matches.get(i)).cloned()
    }

    /// Open the overlay and start a bounded owner-paged terminal search.
    pub(crate) fn open(
        &mut self,
        target_pane: usize,
        target_endpoint: cm_core::SessionEndpointId,
        session: &dyn Session,
        snapshot: &cm_core::GridSnapshot,
    ) {
        self.open = true;
        self.target_pane = target_pane;
        self.target_endpoint = Some(target_endpoint);
        self.start(session, snapshot);
        self.bump_revision();
    }

    /// Close the overlay. Deliberately keeps `query`/`matches` (reopening
    /// resumes the last search rather than starting blank — common find-bar
    /// UX); only `open` and the in-flight request are reset.
    pub(crate) fn close(&mut self, session: &dyn Session) {
        self.open = false;
        self.cancel(session);
        self.pending = None;
        self.bump_revision();
    }

    /// Synchronize search state when a pane at dense index `closed_id` is
    /// removed from its tab.
    ///
    /// - If `closed_id == self.target_pane`, closes/cancels any active search
    ///   against `closed_session`, clears `target_endpoint`, and returns `true`
    ///   so callers can close/refresh the active tab's UI search overlay.
    /// - If `closed_id < self.target_pane`, shifts `target_pane` down by one to
    ///   follow `PaneGroup`'s dense renumbering and returns `false`.
    /// - If `closed_id > self.target_pane`, leaves search untouched and returns
    ///   `false`.
    pub(crate) fn on_pane_removed(
        &mut self,
        closed_id: usize,
        closed_session: &dyn Session,
    ) -> bool {
        if closed_id == self.target_pane {
            self.close(closed_session);
            self.target_endpoint = None;
            true
        } else if closed_id < self.target_pane {
            self.target_pane -= 1;
            self.bump_revision();
            false
        } else {
            false
        }
    }

    /// Remap `target_pane` in lockstep with an intra-tab pane re-split that
    /// removes `source_pane` and appends it at `new_pane_idx` (`count - 1`).
    pub(crate) fn on_pane_moved_intra_tab(&mut self, source_pane: usize, new_pane_idx: usize) {
        if !self.is_open() && self.target_endpoint.is_none() {
            return;
        }
        let remapped = crate::pane_drag::remap_pane_id_after_intra_tab_move(
            self.target_pane,
            source_pane,
            new_pane_idx,
        );
        if remapped != self.target_pane {
            self.target_pane = remapped;
            self.bump_revision();
        }
    }

    pub(crate) fn set_query(
        &mut self,
        query: String,
        session: &dyn Session,
        snapshot: &cm_core::GridSnapshot,
    ) {
        self.cancel(session);
        self.query = query;
        self.matches.clear();
        self.current = None;
        self.start(session, snapshot);
    }

    fn cancel(&mut self, session: &dyn Session) {
        if let Some(search_id) = self.search_id.take() {
            let (tx, _rx) = std::sync::mpsc::channel();
            session.search_terminal(cm_core::TerminalSearchOperation::Cancel { search_id }, tx);
        }
        self.next_cursor = None;
        self.started = None;
    }

    fn start(&mut self, session: &dyn Session, snapshot: &cm_core::GridSnapshot) {
        self.cancel(session);
        self.matches.clear();
        self.current = None;
        self.pending = None;
        self.next_cursor = None;
        self.retry_enabled = false;
        self.status.clear();
        self.owner_revision = Some(snapshot.owner_content_revision);
        self.bump_revision();
        if self.query.is_empty() {
            self.search_id = None;
            return;
        }
        let search_id = fresh_search_id();
        self.search_id = Some(search_id);
        self.started = Some(Instant::now());
        self.status = "Searching terminal history…".into();
        let cursor = cm_core::TerminalSearchCursor {
            absolute_line: u64::from(
                snapshot
                    .scrollback_len
                    .saturating_sub(snapshot.scroll_offset),
            ),
            column: 0,
            owner_content_revision: snapshot.owner_content_revision,
        };
        let (tx, rx) = std::sync::mpsc::channel();
        session.search_terminal(
            cm_core::TerminalSearchOperation::Start {
                search_id,
                query: self.query.clone(),
                direction: cm_core::TerminalSearchDirection::Forward,
                from: cursor,
            },
            tx,
        );
        self.pending = Some(rx);
    }

    /// Drain a pending buffer-text reply, if one has arrived, and recompute
    /// matches. Call once per tick while `is_open` (mirrors how
    /// `sessions::tick_tab` polls snapshot channels). Returns `true` if the
    /// match list was (re)computed, so the caller knows to force a render and
    /// refresh the overlay's match-count UI.
    pub(crate) fn poll(&mut self, session: &dyn Session) -> bool {
        let timed_out = self
            .started
            .is_some_and(|start| start.elapsed() >= TERMINAL_SEARCH_DEADLINE);
        let Some(rx) = &self.pending else {
            return false;
        };
        let reply = match rx.try_recv() {
            Ok(reply) => reply,
            Err(std::sync::mpsc::TryRecvError::Empty) if timed_out => {
                if let Some(search_id) = self.search_id.take() {
                    let (tx, _rx) = std::sync::mpsc::channel();
                    session.search_terminal(
                        cm_core::TerminalSearchOperation::Cancel { search_id },
                        tx,
                    );
                }
                self.pending = None;
                self.next_cursor = None;
                self.status = "Partial results — search time limit reached".into();
                self.retry_enabled = true;
                self.bump_revision();
                return true;
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => return false,
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                self.fail("Search response unavailable — retry search");
                self.bump_revision();
                return true;
            }
        };
        self.pending = None;
        let Some(expected_id) = self.search_id else {
            return false;
        };
        match reply {
            cm_core::TerminalSearchReply::Result {
                search_id,
                owner_content_revision,
                outcome,
            } if search_id == expected_id
                && self.owner_revision == Some(owner_content_revision) =>
            {
                match outcome {
                    cm_core::TerminalSearchOutcome::Page {
                        matches,
                        next_cursor,
                        truncated,
                    } => {
                        let previous_len = self.matches.len();
                        let remaining = MAX_RETAINED_SEARCH_MATCHES.saturating_sub(previous_len);
                        self.matches.extend(matches.into_iter().take(remaining));
                        if self.current.is_none() && !self.matches.is_empty() {
                            self.current = Some(0);
                        }
                        self.next_cursor = next_cursor;
                        if truncated || self.matches.len() >= MAX_RETAINED_SEARCH_MATCHES {
                            self.status = "Partial results — result limit reached".into();
                            self.retry_enabled = false;
                            self.next_cursor = None;
                        } else if self.next_cursor.is_some()
                            && self
                                .started
                                .is_some_and(|start| start.elapsed() < TERMINAL_SEARCH_DEADLINE)
                        {
                            self.status = "Searching terminal history…".into();
                            let cursor = self.next_cursor.expect("checked cursor");
                            let (tx, rx) = std::sync::mpsc::channel();
                            session.search_terminal(
                                cm_core::TerminalSearchOperation::Continue {
                                    search_id: expected_id,
                                    from: cursor,
                                },
                                tx,
                            );
                            self.pending = Some(rx);
                        } else if self.next_cursor.is_some() {
                            self.status = "Partial results — search time limit reached".into();
                            self.retry_enabled = true;
                            self.next_cursor = None;
                        } else {
                            self.status = if self.matches.is_empty() {
                                "No matches"
                            } else {
                                "Search complete"
                            }
                            .into();
                        }
                    }
                    cm_core::TerminalSearchOutcome::StaleSurface { .. } => {
                        self.fail("Terminal changed — retry search")
                    }
                    cm_core::TerminalSearchOutcome::SearchExpired => {
                        self.fail("Search expired — retry search")
                    }
                    cm_core::TerminalSearchOutcome::InvalidStream => {
                        self.fail("Search became invalid — retry search")
                    }
                    cm_core::TerminalSearchOutcome::ResourceLimit => {
                        self.fail("Search limit reached — retry search")
                    }
                    cm_core::TerminalSearchOutcome::NotTerminal => {
                        self.fail("This pane does not support terminal search")
                    }
                }
            }
            cm_core::TerminalSearchReply::Rejected { search_id, outcome }
                if search_id == expected_id =>
            {
                self.fail(match outcome {
                    cm_core::TerminalSearchOutcome::NotTerminal => {
                        "This pane does not support terminal search"
                    }
                    cm_core::TerminalSearchOutcome::ResourceLimit => {
                        "Search limit reached — retry search"
                    }
                    _ => "Search could not start — retry search",
                });
            }
            cm_core::TerminalSearchReply::Result { .. }
            | cm_core::TerminalSearchReply::Rejected { .. }
            | cm_core::TerminalSearchReply::Cancelled { .. } => {
                self.fail("Search response expired or no longer matches — retry search");
            }
        }
        self.bump_revision();
        true
    }

    fn fail(&mut self, message: &str) {
        self.pending = None;
        self.next_cursor = None;
        self.status = message.into();
        self.retry_enabled = true;
    }

    pub(crate) fn status(&self) -> &str {
        &self.status
    }
    pub(crate) fn retry_enabled(&self) -> bool {
        self.retry_enabled
    }
    pub(crate) fn owner_revision(&self) -> Option<cm_core::TerminalContentRevision> {
        self.owner_revision
    }

    pub(crate) fn surface_changed(
        &mut self,
        session: &dyn Session,
        snapshot: &cm_core::GridSnapshot,
    ) -> bool {
        if !self.open || self.owner_revision == Some(snapshot.owner_content_revision) {
            return false;
        }
        self.cancel(session);
        self.pending = None;
        self.matches.clear();
        self.current = None;
        self.status = "Terminal changed — retry search".into();
        self.retry_enabled = true;
        self.bump_revision();
        true
    }

    pub(crate) fn retry(&mut self, session: &dyn Session, snapshot: &cm_core::GridSnapshot) {
        self.cancel(session);
        self.start(session, snapshot);
    }

    /// Move to the next/previous match (wrapping). Returns the absolute
    /// buffer row to scroll into view, if there is a match to go to.
    pub(crate) fn advance(&mut self, forward: bool) -> Option<u64> {
        if self.matches.is_empty() {
            return None;
        }
        let n = self.matches.len();
        self.current = Some(match self.current {
            None => 0,
            Some(i) if forward => (i + 1) % n,
            Some(i) => (i + n - 1) % n,
        });
        self.bump_revision();
        self.current_match().map(|m| m.absolute_line)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    // ── SearchState ───────────────────────────────────────────────────────

    /// A no-op `Session` stub, just enough to exercise `SearchState` without
    /// spinning up a real engine/session thread.
    struct NoopSession {
        surface: cm_session::Surface,
        cancellation: cm_core::SessionCancelHandle,
        search_outcomes: std::sync::Mutex<VecDeque<cm_core::TerminalSearchOutcome>>,
        search_operations: std::sync::Mutex<Vec<cm_core::TerminalSearchOperation>>,
        search_id_overrides: std::sync::Mutex<VecDeque<cm_core::TerminalSearchId>>,
    }
    impl NoopSession {
        fn new() -> Self {
            Self::with_outcomes([])
        }

        fn with_outcomes(
            outcomes: impl IntoIterator<Item = cm_core::TerminalSearchOutcome>,
        ) -> Self {
            let (_tx, rx) = cm_core::latest::latest_channel::<
                cm_core::StagedArc<cm_core::terminal::GridSnapshot>,
            >();
            Self {
                surface: cm_session::Surface::TerminalGrid(rx),
                cancellation: cm_core::SessionCancelHandle::new(|| {}),
                search_outcomes: std::sync::Mutex::new(outcomes.into_iter().collect()),
                search_operations: std::sync::Mutex::new(Vec::new()),
                search_id_overrides: std::sync::Mutex::new(VecDeque::new()),
            }
        }

        fn override_next_search_reply_id(&self, id: cm_core::TerminalSearchId) {
            self.search_id_overrides.lock().unwrap().push_back(id);
        }
    }
    impl Session for NoopSession {
        fn cancel_handle(&self) -> &cm_core::SessionCancelHandle {
            &self.cancellation
        }
        fn surface(&self) -> &cm_session::Surface {
            &self.surface
        }
        fn rdp_resize_ready(&self) -> bool {
            false
        }
        fn take_rdp_resize_ready_event(&self) -> bool {
            false
        }
        fn status(&self) -> cm_session::SessionStatus {
            cm_session::SessionStatus::Connected
        }
        fn shutdown(&self) {}
        fn try_admit(&self, _command: cm_core::SessionCommand) -> cm_core::AdmissionResult {
            cm_core::AdmissionResult::Accepted { sequence: 1 }
        }
        fn search_terminal(
            &self,
            operation: cm_core::TerminalSearchOperation,
            reply: std::sync::mpsc::Sender<cm_core::TerminalSearchReply>,
        ) {
            self.search_operations
                .lock()
                .unwrap()
                .push(operation.clone());
            match operation {
                cm_core::TerminalSearchOperation::Start {
                    search_id, from, ..
                }
                | cm_core::TerminalSearchOperation::Continue { search_id, from } => {
                    let reply_id = self
                        .search_id_overrides
                        .lock()
                        .unwrap()
                        .pop_front()
                        .unwrap_or(search_id);
                    let outcome = self
                        .search_outcomes
                        .lock()
                        .unwrap()
                        .pop_front()
                        .unwrap_or_else(|| cm_core::TerminalSearchOutcome::Page {
                            matches: vec![
                                cm_core::TerminalSearchMatch {
                                    absolute_line: 0,
                                    start_column: 0,
                                    end_column: 4,
                                },
                                cm_core::TerminalSearchMatch {
                                    absolute_line: 1,
                                    start_column: 0,
                                    end_column: 4,
                                },
                            ],
                            next_cursor: None,
                            truncated: false,
                        });
                    let _ = reply.send(cm_core::TerminalSearchReply::Result {
                        search_id: reply_id,
                        owner_content_revision: from.owner_content_revision,
                        outcome,
                    });
                }
                cm_core::TerminalSearchOperation::Cancel { search_id } => {
                    let _ = reply.send(cm_core::TerminalSearchReply::Cancelled { search_id });
                }
            }
        }
        fn request_terminal_buffer_export(
            &self,
            reply: std::sync::mpsc::Sender<cm_core::TerminalBufferExportReply>,
        ) {
            let _ = reply.send(cm_core::TerminalBufferExportReply::NotTerminal);
        }
    }

    fn snapshot() -> cm_core::GridSnapshot {
        cm_core::GridSnapshot {
            owner_content_revision: cm_core::TerminalContentRevision::new(
                std::num::NonZeroU64::new(1).unwrap(),
            ),
            size: cm_core::TerminalSize { rows: 2, cols: 5 },
            cells: vec![cm_core::Cell::default(); 10],
            cursor: cm_core::CursorState {
                row: 0,
                col: 0,
                visible: false,
                shape: cm_core::CursorShape::Block,
            },
            scrollback_len: 0,
            scroll_offset: 0,
            mouse_tracking: false,
        }
    }

    #[test]
    fn search_state_open_query_poll_finds_matches() {
        let session = NoopSession::new();
        let mut s = SearchState::default();
        assert!(!s.is_open());
        let snapshot = snapshot();
        s.open(0, cm_core::SessionEndpointId(1), &session, &snapshot);
        assert!(s.is_open());
        s.set_query("line".to_owned(), &session, &snapshot);
        assert!(s.poll(&session), "poll should pick up the queued reply");
        assert_eq!(s.matches().len(), 2);
        assert_eq!(s.current(), Some(0));
    }

    #[test]
    fn search_state_advance_wraps_and_reports_none_with_no_matches() {
        let session = NoopSession::new();
        let mut s = SearchState::default();
        // No query yet -> no matches -> advance is a no-op.
        assert_eq!(s.advance(true), None);

        let snapshot = snapshot();
        s.open(0, cm_core::SessionEndpointId(1), &session, &snapshot);
        s.set_query("l".to_owned(), &session, &snapshot);
        s.poll(&session);
        assert!(s.matches().len() >= 2, "fixture page should have two hits");
        let first = s.advance(true).unwrap();
        // Cycling forward through every remaining match, plus one more, must
        // wrap back around to the first match (regardless of whether any two
        // matches happen to share the same row).
        for _ in 1..s.matches().len() {
            s.advance(true);
        }
        assert_eq!(s.advance(true), Some(first));
    }

    #[test]
    fn search_state_close_keeps_query_but_drops_pending() {
        let session = NoopSession::new();
        let mut s = SearchState::default();
        let snapshot = snapshot();
        s.open(0, cm_core::SessionEndpointId(1), &session, &snapshot);
        s.set_query("hello".to_owned(), &session, &snapshot);
        s.close(&session);
        assert!(!s.is_open());
        assert!(s.pending.is_none());
        assert_eq!(s.query, "hello");
        assert!(
            !s.poll(&session),
            "a queued reply from the closed search is dropped"
        );
        assert!(s.matches().is_empty());
        let operations = session.search_operations.lock().unwrap();
        let start_id = operations.iter().find_map(|operation| match operation {
            cm_core::TerminalSearchOperation::Start { search_id, .. } => Some(*search_id),
            _ => None,
        });
        assert!(start_id.is_some());
        assert!(operations.iter().any(|operation| {
            matches!(operation, cm_core::TerminalSearchOperation::Cancel { search_id } if Some(*search_id) == start_id)
        }));
    }

    #[test]
    fn search_pages_eagerly_one_at_a_time_and_stops_at_match_limit() {
        let snapshot = snapshot();
        let continuation = cm_core::TerminalSearchCursor {
            absolute_line: 7,
            column: 2,
            owner_content_revision: snapshot.owner_content_revision,
        };
        let session = NoopSession::with_outcomes([
            cm_core::TerminalSearchOutcome::Page {
                matches: vec![cm_core::TerminalSearchMatch {
                    absolute_line: 1,
                    start_column: 0,
                    end_column: 1,
                }],
                next_cursor: Some(continuation),
                truncated: false,
            },
            cm_core::TerminalSearchOutcome::Page {
                matches: vec![cm_core::TerminalSearchMatch {
                    absolute_line: 2,
                    start_column: 0,
                    end_column: 1,
                }],
                next_cursor: None,
                truncated: false,
            },
        ]);
        let mut search = SearchState::default();
        search.open(0, cm_core::SessionEndpointId(1), &session, &snapshot);
        search.set_query("x".into(), &session, &snapshot);

        assert!(search.poll(&session));
        assert_eq!(search.matches().len(), 1);
        assert!(search.pending.is_some(), "the next page must be in flight");
        let operations = session.search_operations.lock().unwrap();
        assert_eq!(operations.len(), 2);
        assert!(matches!(
            &operations[0],
            cm_core::TerminalSearchOperation::Start { .. }
        ));
        assert!(
            matches!(&operations[1], cm_core::TerminalSearchOperation::Continue { from, .. } if *from == continuation)
        );
        drop(operations);

        assert!(search.poll(&session));
        assert_eq!(search.matches().len(), 2);
        assert!(search.pending.is_none());
        assert_eq!(search.status(), "Search complete");

        let large_session = NoopSession::with_outcomes([cm_core::TerminalSearchOutcome::Page {
            matches: vec![
                cm_core::TerminalSearchMatch {
                    absolute_line: 3,
                    start_column: 0,
                    end_column: 1,
                };
                MAX_RETAINED_SEARCH_MATCHES + 1
            ],
            next_cursor: None,
            truncated: false,
        }]);
        let mut bounded = SearchState::default();
        bounded.open(0, cm_core::SessionEndpointId(1), &large_session, &snapshot);
        bounded.set_query("x".into(), &large_session, &snapshot);
        assert!(bounded.poll(&large_session));
        assert_eq!(bounded.matches().len(), MAX_RETAINED_SEARCH_MATCHES);
        assert!(bounded.status().contains("result limit"));
    }

    #[test]
    fn stale_revision_cancels_queued_page_before_it_can_add_highlights() {
        let snapshot = snapshot();
        let session = NoopSession::with_outcomes([cm_core::TerminalSearchOutcome::Page {
            matches: vec![cm_core::TerminalSearchMatch {
                absolute_line: 1,
                start_column: 0,
                end_column: 1,
            }],
            next_cursor: None,
            truncated: false,
        }]);
        let mut search = SearchState::default();
        search.open(0, cm_core::SessionEndpointId(1), &session, &snapshot);
        search.set_query("x".into(), &session, &snapshot);
        let changed = cm_core::GridSnapshot {
            owner_content_revision: cm_core::TerminalContentRevision::new(
                std::num::NonZeroU64::new(2).unwrap(),
            ),
            ..snapshot
        };
        assert!(search.surface_changed(&session, &changed));
        assert_eq!(search.matches().len(), 0);
        assert!(!search.poll(&session));
        assert_eq!(search.matches().len(), 0);
        assert!(search.retry_enabled());
        assert!(
            session
                .search_operations
                .lock()
                .unwrap()
                .iter()
                .any(|op| { matches!(op, cm_core::TerminalSearchOperation::Cancel { .. }) })
        );
    }

    #[test]
    fn late_reply_with_superseded_search_id_never_adds_matches() {
        let snapshot = snapshot();
        let session = NoopSession::new();
        session.override_next_search_reply_id(cm_core::TerminalSearchId([0xA5; 16]));
        let mut search = SearchState::default();
        search.open(0, cm_core::SessionEndpointId(1), &session, &snapshot);
        search.set_query("new query".into(), &session, &snapshot);

        assert!(search.poll(&session));
        assert!(search.matches().is_empty());
        assert!(search.retry_enabled());
        assert!(search.status().contains("no longer matches"));
    }

    #[test]
    fn on_pane_removed_shifts_target_down_when_earlier_pane_closes() {
        let snapshot = snapshot();
        let closed_session = NoopSession::new();
        let target_session = NoopSession::new();
        let target_endpoint = cm_core::SessionEndpointId(42);
        let mut search = SearchState::default();
        search.open(2, target_endpoint, &target_session, &snapshot);
        search.set_query("line".into(), &target_session, &snapshot);
        assert!(search.poll(&target_session));
        assert_eq!(search.matches().len(), 2);

        // Removing pane 0 (< target 2) shifts target_pane down to 1 without closing.
        assert!(!search.on_pane_removed(0, &closed_session));
        assert!(search.is_open());
        assert_eq!(search.target_pane(), 1);
        assert!(search.targets_endpoint(target_endpoint));
        assert!(search.applies_to(1));
        assert!(!search.applies_to(2));
        assert!(
            closed_session.search_operations.lock().unwrap().is_empty(),
            "closing an unrelated pane must not cancel search"
        );
        assert_eq!(search.advance(true), Some(1));

        // Removing pane 2 (> target 1) leaves target_pane at 1.
        assert!(!search.on_pane_removed(2, &closed_session));
        assert!(search.is_open());
        assert_eq!(search.target_pane(), 1);
        assert!(search.targets_endpoint(target_endpoint));
    }

    #[test]
    fn on_pane_removed_closes_and_cancels_when_target_pane_closes() {
        let snapshot = snapshot();
        let target_session = NoopSession::new();
        let target_endpoint = cm_core::SessionEndpointId(7);
        let mut search = SearchState::default();
        search.open(1, target_endpoint, &target_session, &snapshot);
        search.set_query("needle".into(), &target_session, &snapshot);
        assert!(search.is_open());

        assert!(search.on_pane_removed(1, &target_session));
        assert!(!search.is_open());
        assert!(!search.targets_endpoint(target_endpoint));
        assert!(!search.applies_to(1));
        assert!(
            target_session
                .search_operations
                .lock()
                .unwrap()
                .iter()
                .any(|op| matches!(op, cm_core::TerminalSearchOperation::Cancel { .. })),
            "closing the searched pane must cancel its in-flight search"
        );
    }

    #[test]
    fn on_pane_moved_intra_tab_remaps_closed_search_when_target_endpoint_is_retained() {
        let snapshot = snapshot();
        let session = NoopSession::new();
        let target_endpoint = cm_core::SessionEndpointId(99);
        let mut search = SearchState::default();

        // Pristine closed search (target_endpoint == None) stays untouched.
        search.on_pane_moved_intra_tab(0, 2);
        assert_eq!(search.target_pane(), 0);

        // Open on pane 1, then close so target_endpoint is retained for resume.
        search.open(1, target_endpoint, &session, &snapshot);
        search.close(&session);
        assert!(!search.is_open());
        assert!(search.targets_endpoint(target_endpoint));

        // Moving pane 0 -> end (index 2) shifts closed target_pane 1 -> 0.
        search.on_pane_moved_intra_tab(0, 2);
        assert_eq!(search.target_pane(), 0);
        assert!(search.targets_endpoint(target_endpoint));

        // Moving pane 0 (now the closed target) -> end (index 2) remaps target_pane 0 -> 2.
        search.on_pane_moved_intra_tab(0, 2);
        assert_eq!(search.target_pane(), 2);
        assert!(search.targets_endpoint(target_endpoint));
    }
}
