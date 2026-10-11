//! libghostty-vt adapter for the [`cm_core::TerminalEngine`] port.
//!
//! Wraps libghostty-vt's `Terminal` plus its key/mouse encoders, mapping
//! between our minimal [`cm_core::terminal`] value types and libghostty's FFI
//! types. No `unsafe` here — the safe `libghostty-vt` wrapper is used
//! throughout.
//!
//! Threading: like the underlying `Terminal`, [`LibghosttyEngine`] is
//! `!Send + !Sync` (it holds an FFI pointer). It is owned by a single thread;
//! only bytes and [`GridSnapshot`]s cross thread boundaries.
//!
//! Build note: this adapter is compiled from Ghostty source via zig **0.15.2**
//! (not 0.16.0). On Windows debug builds set
//! `LIBGHOSTTY_VT_SYS_OPTIMIZE=ReleaseSafe` to avoid a Debug-mode crash.

use std::cell::RefCell;
use std::rc::Rc;

use crate::MAX_TERMINAL_HISTORY_BYTES_PER_PANE;
use cm_core::TerminalOptions;
use cm_core::terminal::{
    BufferCellRef, BufferRowAccessError, BufferRowVisit, BufferVisitStop, Cell, CellAttrs, Color,
    CursorShape, CursorState, GridSnapshot, Key, KeyEvent, KeyModifiers, MouseAction, MouseButton,
    MouseEvent, RetainedBufferInfo, RetainedBufferInfoError, RevisionExhausted, TerminalCellWidth,
    TerminalContentRevision, TerminalEngine, TerminalFeedOutcome, TerminalResizeOutcome,
    TerminalSize, UnsupportedCellReason,
};
use libghostty_vt::screen::CellWide;
use libghostty_vt::style::{Style as VtStyle, StyleColor, Underline};
use libghostty_vt::terminal::{Mode, Options, Point, PointCoordinate, Terminal};
use libghostty_vt::{key, mouse};

/// Nominal cell pixel size used for `resize` (libghostty wants pixel metrics
/// for in-band size reports). The renderer supplies real metrics in; until
/// then these placeholders only affect pixel-coordinate reporting.
const NOMINAL_CELL_PX_W: u32 = 8;
const NOMINAL_CELL_PX_H: u32 = 16;

/// Grapheme-cluster scratch buffer length. 16 codepoints comfortably covers a
/// base char plus combining marks / ZWJ emoji sequences.
const GRAPHEME_BUF_LEN: usize = 16;
const MAX_GRAPHEME_UTF8_BYTES: usize = GRAPHEME_BUF_LEN * 4;

/// libghostty's C option is documented by the Rust wrapper as a line count,
/// but Ghostty's backing screen interprets it as a byte budget. There is no
/// row-pruning hook in the public API, and arbitrary grapheme/style payloads
/// make a guaranteed bytes-per-row conversion impossible. Use one explicit,
/// lazy 64 MiB backing-store ceiling for every enabled terminal and separately
/// enforce the configured line ceiling in snapshots and whole-buffer text.
/// Thus the public contract is the smaller of the line and memory ceilings;
/// dense rows can retain fewer lines, without unbounded per-pane memory.
/// Maximum retained host-query response bytes produced by one terminal feed.
pub(crate) const MAX_TERMINAL_RESPONSE_BYTES: usize = 64 * 1024;

fn scrollback_memory_budget(max_lines: usize) -> usize {
    if max_lines == 0 {
        0
    } else {
        MAX_TERMINAL_HISTORY_BYTES_PER_PANE
    }
}

/// Errors constructing a [`LibghosttyEngine`].
#[derive(Debug, thiserror::Error)]
pub enum EngineError {
    /// libghostty-vt failed to allocate/initialize the terminal.
    #[error("libghostty-vt terminal init failed: {0}")]
    Init(String),
}

/// A [`TerminalEngine`] backed by libghostty-vt.
#[derive(Debug)]
pub struct LibghosttyEngine {
    term: Terminal<'static, 'static>,
    size: TerminalSize,
    max_scrollback_lines: usize,
    content_revision: TerminalContentRevision,
    /// Bytes the terminal wants written back to the PTY (replies to host
    /// queries such as DSR/`CSI 6 n`). Filled by the `on_pty_write` callback
    /// during `feed`; drained by [`take_responses`](TerminalEngine::take_responses).
    /// Shared (`Rc`) because the callback and the engine both reference it; both
    /// stay on the single owner thread, so `!Send` is fine.
    responses: Rc<RefCell<ResponseBuffer>>,
}

#[derive(Debug)]
struct ResponseBuffer {
    bytes: Vec<u8>,
    overflowed: bool,
}

fn append_response(buffer: &mut ResponseBuffer, data: &[u8]) {
    if buffer
        .bytes
        .len()
        .checked_add(data.len())
        .is_none_or(|len| len > MAX_TERMINAL_RESPONSE_BYTES)
    {
        buffer.overflowed = true;
    } else {
        buffer.bytes.extend_from_slice(data);
    }
}

impl LibghosttyEngine {
    /// Create an engine with the given initial grid size.
    ///
    /// # Errors
    /// Returns [`EngineError::Init`] if libghostty-vt cannot allocate the
    /// terminal (e.g. zero-sized grid or out of memory).
    pub fn new(size: TerminalSize, options: TerminalOptions) -> Result<Self, EngineError> {
        let mut term = Terminal::new(Options {
            cols: size.cols,
            rows: size.rows,
            max_scrollback: scrollback_memory_budget(options.max_scrollback),
        })
        .map_err(|e| EngineError::Init(format!("{e:?}")))?;

        // Capture the terminal's PTY-write replies (e.g. the DSR cursor-position
        // report) so the session can forward them to the PTY. Required on Windows:
        // ConPTY queries `CSI 6 n` at startup and stalls ~3 s if unanswered (B7).
        let responses = Rc::new(RefCell::new(ResponseBuffer {
            bytes: Vec::with_capacity(MAX_TERMINAL_RESPONSE_BYTES),
            overflowed: false,
        }));
        let sink = responses.clone();
        term.on_pty_write(move |_term, data: &[u8]| {
            append_response(&mut sink.borrow_mut(), data);
        })
        .map_err(|e| EngineError::Init(format!("on_pty_write: {e:?}")))?;

        Ok(Self {
            term,
            size,
            max_scrollback_lines: options.max_scrollback,
            content_revision: TerminalContentRevision::new(std::num::NonZeroU64::MIN),
            responses,
        })
    }

    /// Read one cell at `point` (generalized from the
    /// `Point::Active`-only form so [`snapshot`](TerminalEngine::snapshot) can
    /// address `Point::Screen` rows for a scrolled-back view too).
    fn read_cell(&self, point: Point) -> Cell {
        let Ok(grid) = self.term.grid_ref(point) else {
            return Cell::default();
        };

        let mut buf = ['\0'; GRAPHEME_BUF_LEN];
        let grapheme = match grid.graphemes(&mut buf) {
            Ok(n) => {
                let utf8_len = buf[..n].iter().map(|ch| ch.len_utf8()).sum();
                let mut text = String::with_capacity(utf8_len);
                for ch in &buf[..n] {
                    text.push(*ch);
                }
                text
            }
            Err(_) => String::new(),
        };

        let width = match grid.cell().and_then(libghostty_vt::screen::Cell::wide) {
            Ok(CellWide::Wide) => 2,
            // Narrow + both spacer kinds render as a single (often empty) cell.
            _ => 1,
        };

        let (fg, bg, attrs) = grid.style().map(map_style).unwrap_or((
            Color::Default,
            Color::Default,
            CellAttrs::empty(),
        ));

        Cell {
            grapheme,
            fg,
            bg,
            attrs,
            width,
        }
    }

    fn try_encode_key(&self, ev: &KeyEvent) -> Result<Vec<u8>, libghostty_vt::Error> {
        let mut encoder = key::Encoder::new()?;
        // Honor active terminal modes (application-cursor, keypad, etc.).
        encoder.set_options_from_terminal(&self.term);

        let mut event = key::Event::new()?;
        event.set_action(key::Action::Press);

        let (gkey, text, unshifted) = map_key(ev.key, ev.mods);
        event.set_key(gkey);
        if let Some(cp) = unshifted {
            event.set_unshifted_codepoint(cp);
        }
        event.set_mods(map_mods(ev.mods));
        if let Some(t) = text {
            event.set_utf8(Some(t));
        }

        let mut out = Vec::new();
        encoder.encode_to_vec(&event, &mut out)?;
        Ok(out)
    }

    fn try_encode_mouse(&self, ev: &MouseEvent) -> Result<Vec<u8>, libghostty_vt::Error> {
        let mut encoder = mouse::Encoder::new()?;
        // Inherit the active tracking mode + wire format from the terminal.
        encoder.set_options_from_terminal(&self.term);
        // 1x1 px cells make surface-space positions equal to cell indices, so
        // cell-based formats (X10/normal/SGR) encode the right column/row.
        encoder.set_size(mouse::EncoderSize {
            screen_width: u32::from(self.size.cols),
            screen_height: u32::from(self.size.rows),
            cell_width: 1,
            cell_height: 1,
            padding_top: 0,
            padding_bottom: 0,
            padding_right: 0,
            padding_left: 0,
        });

        let mut event = mouse::Event::new()?;
        event.set_action(map_mouse_action(ev.action));
        event.set_button(Some(map_mouse_button(ev.button)));
        event.set_mods(map_mods(ev.mods));
        event.set_position(mouse::Position {
            x: f32::from(ev.col) + 0.5,
            y: f32::from(ev.row) + 0.5,
        });

        let mut out = Vec::new();
        encoder.encode_to_vec(&event, &mut out)?;
        Ok(out)
    }

    pub(crate) fn take_response_overflowed(&mut self) -> bool {
        std::mem::replace(&mut self.responses.borrow_mut().overflowed, false)
    }
}

impl TerminalEngine for LibghosttyEngine {
    fn snapshot_allocation_upper_bound(&self) -> Option<usize> {
        std::mem::size_of::<GridSnapshot>()
            .checked_add(2 * std::mem::size_of::<usize>())?
            .checked_add(
                self.size
                    .cell_count()
                    .checked_mul(std::mem::size_of::<Cell>() + MAX_GRAPHEME_UTF8_BYTES)?,
            )
    }

    fn feed(&mut self, bytes: &[u8]) -> Result<TerminalFeedOutcome, RevisionExhausted> {
        if bytes.is_empty() {
            return Ok(TerminalFeedOutcome::Unchanged {
                revision: self.content_revision,
            });
        }
        let next_revision = self
            .content_revision
            .checked_next()
            .ok_or(RevisionExhausted)?;
        // vt_write never fails and never panics on malformed input.
        let mut responses = self.responses.borrow_mut();
        let capacity = responses.bytes.capacity();
        if capacity < MAX_TERMINAL_RESPONSE_BYTES {
            responses
                .bytes
                .reserve_exact(MAX_TERMINAL_RESPONSE_BYTES - capacity);
        }
        drop(responses);
        self.term.vt_write(bytes);
        self.content_revision = next_revision;
        Ok(TerminalFeedOutcome::Applied {
            revision: next_revision,
        })
    }

    fn resize(&mut self, size: TerminalSize) -> Result<TerminalResizeOutcome, RevisionExhausted> {
        if size == self.size {
            return Ok(TerminalResizeOutcome::Unchanged {
                revision: self.content_revision,
            });
        }
        let next_revision = self
            .content_revision
            .checked_next()
            .ok_or(RevisionExhausted)?;
        if self
            .term
            .resize(size.cols, size.rows, NOMINAL_CELL_PX_W, NOMINAL_CELL_PX_H)
            .is_ok()
        {
            self.size = size;
            self.content_revision = next_revision;
            Ok(TerminalResizeOutcome::Applied {
                revision: next_revision,
                size,
            })
        } else {
            Ok(TerminalResizeOutcome::Rejected {
                revision: self.content_revision,
            })
        }
    }

    fn snapshot(&self, scroll_offset: u32) -> GridSnapshot {
        let scrollback_len = self.scrollback_len();
        let offset = scroll_offset.min(scrollback_len);

        let mut cells = Vec::with_capacity(self.size.cell_count());
        if offset == 0 {
            // Live tail: identical to the earlier `Point::Active` reads, kept
            // as its own branch so the well-exercised behavior/tests are
            // untouched when nobody has scrolled.
            for y in 0..self.size.rows {
                for x in 0..self.size.cols {
                    cells.push(
                        self.read_cell(Point::Active(PointCoordinate { x, y: u32::from(y) })),
                    );
                }
            }
        } else {
            // Scrolled back: address the full screen (scrollback + active).
            // `top` is the absolute row (oldest-first) of the viewport's first
            // visible row; `total_rows` already accounts for scrollback +
            // the active region, so this is exactly `scrollback_len - offset`.
            let total_rows = u32::try_from(self.term.total_rows().unwrap_or(0)).unwrap_or(0);
            let top = total_rows
                .saturating_sub(u32::from(self.size.rows))
                .saturating_sub(offset);
            for y in 0..self.size.rows {
                for x in 0..self.size.cols {
                    cells.push(self.read_cell(Point::Screen(PointCoordinate {
                        x,
                        y: top + u32::from(y),
                    })));
                }
            }
        }

        let cursor = CursorState {
            row: self.term.cursor_y().unwrap_or(0),
            col: self.term.cursor_x().unwrap_or(0),
            // The active-area cursor is off-screen whenever the viewport is
            // scrolled back; DECTCEM visibility only matters at the tail.
            visible: offset == 0 && self.term.is_cursor_visible().unwrap_or(true),
            // DECSCUSR cursor shape is exposed via libghostty's render-state
            // API, wired with the renderer in; default to Block for now.
            shape: CursorShape::Block,
        };

        GridSnapshot {
            owner_content_revision: self.content_revision,
            size: self.size,
            cells,
            cursor,
            scrollback_len,
            scroll_offset: offset,
            mouse_tracking: self.term.is_mouse_tracking().unwrap_or(false),
        }
    }

    fn scrollback_len(&self) -> u32 {
        let retained = self
            .term
            .scrollback_rows()
            .unwrap_or(0)
            .min(self.max_scrollback_lines);
        u32::try_from(retained).unwrap_or(u32::MAX)
    }

    fn retained_buffer_info(&self) -> Result<RetainedBufferInfo, RetainedBufferInfoError> {
        let scrollback = self
            .term
            .scrollback_rows()
            .map_err(|_| RetainedBufferInfoError::EngineQueryFailed)?
            .min(self.max_scrollback_lines);
        let scrollback_rows =
            u32::try_from(scrollback).map_err(|_| RetainedBufferInfoError::RowCountOverflow)?;
        let active_rows = self.size.rows;
        let row_count = scrollback_rows
            .checked_add(u32::from(active_rows))
            .ok_or(RetainedBufferInfoError::RowCountOverflow)?;
        let total_rows = u32::try_from(
            self.term
                .total_rows()
                .map_err(|_| RetainedBufferInfoError::EngineQueryFailed)?,
        )
        .map_err(|_| RetainedBufferInfoError::RowCountOverflow)?;
        if total_rows < row_count {
            return Err(RetainedBufferInfoError::InconsistentRetainedWindow);
        }
        Ok(RetainedBufferInfo {
            content_revision: self.content_revision,
            row_count,
            column_count: self.size.cols,
            scrollback_rows,
            active_rows,
        })
    }

    fn visit_retained_row(
        &self,
        row: u32,
        start_column: u16,
        max_cells: u16,
        max_grapheme_utf8_bytes: u32,
        visitor: &mut dyn FnMut(u16, BufferCellRef<'_>) -> std::ops::ControlFlow<()>,
    ) -> Result<BufferRowVisit, BufferRowAccessError> {
        let info = self
            .retained_buffer_info()
            .map_err(|_| BufferRowAccessError::InconsistentRetainedWindow)?;
        if row >= info.row_count {
            return Err(BufferRowAccessError::RowOutOfRange);
        }
        if start_column >= info.column_count {
            return Err(BufferRowAccessError::ColumnOutOfRange);
        }
        let total_rows = u32::try_from(
            self.term
                .total_rows()
                .map_err(|_| BufferRowAccessError::InconsistentRetainedWindow)?,
        )
        .map_err(|_| BufferRowAccessError::InconsistentRetainedWindow)?;
        let first_screen_row = total_rows
            .checked_sub(info.row_count)
            .ok_or(BufferRowAccessError::InconsistentRetainedWindow)?;
        let screen_row = first_screen_row
            .checked_add(row)
            .ok_or(BufferRowAccessError::InconsistentRetainedWindow)?;
        let mut next_column;
        let mut visited_cells = 0u16;
        let mut grapheme_utf8_bytes = 0u32;
        let mut column = start_column;
        while column < info.column_count {
            if visited_cells >= max_cells {
                return Ok(BufferRowVisit {
                    next_column: column,
                    visited_cells,
                    grapheme_utf8_bytes,
                    stop: BufferVisitStop::CellLimit,
                });
            }
            let point = Point::Screen(PointCoordinate {
                x: column,
                y: screen_row,
            });
            let grid = self
                .term
                .grid_ref(point)
                .map_err(|_| BufferRowAccessError::CellUnavailable)?;
            let mut buf = ['\0'; GRAPHEME_BUF_LEN];
            let count = match grid.graphemes(&mut buf) {
                Ok(count) => count,
                Err(libghostty_vt::Error::OutOfSpace { .. }) => {
                    return Err(BufferRowAccessError::UnsupportedCell(
                        UnsupportedCellReason::GraphemeExceedsInlineCapacity,
                    ));
                }
                Err(_) => {
                    return Err(BufferRowAccessError::UnsupportedCell(
                        UnsupportedCellReason::GraphemeReadFailed,
                    ));
                }
            };
            let cell = grid
                .cell()
                .map_err(|_| BufferRowAccessError::CellUnavailable)?;
            let width = match cell.wide().map_err(|_| {
                BufferRowAccessError::UnsupportedCell(UnsupportedCellReason::WidthUnavailable)
            })? {
                CellWide::Narrow => TerminalCellWidth::Narrow,
                CellWide::Wide => TerminalCellWidth::Wide,
                CellWide::SpacerTail => TerminalCellWidth::SpacerTail,
                CellWide::SpacerHead => TerminalCellWidth::SpacerHead,
            };
            let cell_bytes: u32 = buf[..count].iter().map(|ch| ch.len_utf8() as u32).sum();
            let Some(total_bytes) = grapheme_utf8_bytes.checked_add(cell_bytes) else {
                return Err(BufferRowAccessError::UnsupportedCell(
                    UnsupportedCellReason::WidthUnavailable,
                ));
            };
            if total_bytes > max_grapheme_utf8_bytes {
                return Ok(BufferRowVisit {
                    next_column: column,
                    visited_cells,
                    grapheme_utf8_bytes: total_bytes,
                    stop: BufferVisitStop::ByteLimit,
                });
            }
            grapheme_utf8_bytes = total_bytes;
            let flow = visitor(
                column,
                BufferCellRef {
                    grapheme: &buf[..count],
                    width,
                },
            );
            visited_cells += 1;
            next_column = column.saturating_add(1);
            if flow.is_break() {
                return Ok(BufferRowVisit {
                    next_column,
                    visited_cells,
                    grapheme_utf8_bytes,
                    stop: BufferVisitStop::VisitorStopped,
                });
            }
            column = next_column;
        }
        Ok(BufferRowVisit {
            next_column: info.column_count,
            visited_cells,
            grapheme_utf8_bytes,
            stop: BufferVisitStop::RowComplete,
        })
    }

    fn encode_key(&self, ev: &KeyEvent) -> Vec<u8> {
        self.try_encode_key(ev).unwrap_or_default()
    }

    fn encode_mouse(&self, ev: &MouseEvent) -> Vec<u8> {
        self.try_encode_mouse(ev).unwrap_or_default()
    }

    fn bracketed_paste_enabled(&self) -> bool {
        self.term.mode(Mode::BRACKETED_PASTE).unwrap_or(false)
    }

    fn take_responses(&mut self) -> Vec<u8> {
        let mut responses = self.responses.borrow_mut();
        if responses.bytes.is_empty() {
            Vec::new()
        } else {
            std::mem::take(&mut responses.bytes)
        }
    }
}

fn map_color(c: StyleColor) -> Color {
    match c {
        StyleColor::None => Color::Default,
        StyleColor::Palette(p) => Color::Palette(p.0),
        StyleColor::Rgb(rgb) => Color::Rgb {
            r: rgb.r,
            g: rgb.g,
            b: rgb.b,
        },
    }
}

fn map_style(style: VtStyle) -> (Color, Color, CellAttrs) {
    let mut attrs = CellAttrs::empty();
    if style.bold {
        attrs |= CellAttrs::BOLD;
    }
    if style.faint {
        attrs |= CellAttrs::DIM;
    }
    if style.italic {
        attrs |= CellAttrs::ITALIC;
    }
    if !matches!(style.underline, Underline::None) {
        // Non-single underline styles collapse to a single underline flag.
        attrs |= CellAttrs::UNDERLINE;
    }
    if style.blink {
        attrs |= CellAttrs::BLINK;
    }
    if style.inverse {
        attrs |= CellAttrs::REVERSE;
    }
    if style.invisible {
        attrs |= CellAttrs::HIDDEN;
    }
    if style.strikethrough {
        attrs |= CellAttrs::STRIKETHROUGH;
    }
    // `overline` has no representation in our minimal CellAttrs surface.
    (map_color(style.fg_color), map_color(style.bg_color), attrs)
}

fn map_mods(mods: KeyModifiers) -> key::Mods {
    let mut m = key::Mods::empty();
    if mods.ctrl {
        m |= key::Mods::CTRL;
    }
    if mods.alt {
        m |= key::Mods::ALT;
    }
    if mods.shift {
        m |= key::Mods::SHIFT;
    }
    if mods.sup {
        m |= key::Mods::SUPER;
    }
    m
}

/// Map an ASCII letter/digit to its physical [`key::Key`] so the encoder can
/// derive control sequences (e.g. Ctrl-C). Returns `Unidentified` otherwise —
/// the printable text still flows through `utf8`.
fn char_to_key(c: char) -> key::Key {
    match c.to_ascii_lowercase() {
        'a' => key::Key::A,
        'b' => key::Key::B,
        'c' => key::Key::C,
        'd' => key::Key::D,
        'e' => key::Key::E,
        'f' => key::Key::F,
        'g' => key::Key::G,
        'h' => key::Key::H,
        'i' => key::Key::I,
        'j' => key::Key::J,
        'k' => key::Key::K,
        'l' => key::Key::L,
        'm' => key::Key::M,
        'n' => key::Key::N,
        'o' => key::Key::O,
        'p' => key::Key::P,
        'q' => key::Key::Q,
        'r' => key::Key::R,
        's' => key::Key::S,
        't' => key::Key::T,
        'u' => key::Key::U,
        'v' => key::Key::V,
        'w' => key::Key::W,
        'x' => key::Key::X,
        'y' => key::Key::Y,
        'z' => key::Key::Z,
        '0' => key::Key::Digit0,
        '1' => key::Key::Digit1,
        '2' => key::Key::Digit2,
        '3' => key::Key::Digit3,
        '4' => key::Key::Digit4,
        '5' => key::Key::Digit5,
        '6' => key::Key::Digit6,
        '7' => key::Key::Digit7,
        '8' => key::Key::Digit8,
        '9' => key::Key::Digit9,
        _ => key::Key::Unidentified,
    }
}

fn function_key(n: u8) -> key::Key {
    match n {
        1 => key::Key::F1,
        2 => key::Key::F2,
        3 => key::Key::F3,
        4 => key::Key::F4,
        5 => key::Key::F5,
        6 => key::Key::F6,
        7 => key::Key::F7,
        8 => key::Key::F8,
        9 => key::Key::F9,
        10 => key::Key::F10,
        11 => key::Key::F11,
        12 => key::Key::F12,
        _ => key::Key::Unidentified,
    }
}

/// Map a logical key + mods to `(physical key, optional utf8 text, optional
/// unshifted codepoint)`. For printable characters without Ctrl/Alt we pass the
/// text through; with Ctrl/Alt we pass `None` and let the encoder derive the
/// control sequence from the logical key (matching the vectors).
fn map_key(key: Key, mods: KeyModifiers) -> (key::Key, Option<String>, Option<char>) {
    match key {
        Key::Char(c) => {
            let unshifted = Some(c.to_ascii_lowercase());
            let text = if mods.ctrl || mods.alt {
                None
            } else {
                Some(c.to_string())
            };
            (char_to_key(c), text, unshifted)
        }
        Key::Enter => (key::Key::Enter, None, None),
        Key::Tab => (key::Key::Tab, None, None),
        Key::Backspace => (key::Key::Backspace, None, None),
        Key::Escape => (key::Key::Escape, None, None),
        Key::Up => (key::Key::ArrowUp, None, None),
        Key::Down => (key::Key::ArrowDown, None, None),
        Key::Left => (key::Key::ArrowLeft, None, None),
        Key::Right => (key::Key::ArrowRight, None, None),
        Key::Home => (key::Key::Home, None, None),
        Key::End => (key::Key::End, None, None),
        Key::PageUp => (key::Key::PageUp, None, None),
        Key::PageDown => (key::Key::PageDown, None, None),
        Key::Insert => (key::Key::Insert, None, None),
        Key::Delete => (key::Key::Delete, None, None),
        Key::F(n) => (function_key(n), None, None),
    }
}

fn map_mouse_action(action: MouseAction) -> mouse::Action {
    match action {
        MouseAction::Press => mouse::Action::Press,
        MouseAction::Release => mouse::Action::Release,
        MouseAction::Move => mouse::Action::Motion,
    }
}

fn map_mouse_button(button: MouseButton) -> mouse::Button {
    match button {
        MouseButton::Left => mouse::Button::Left,
        MouseButton::Middle => mouse::Button::Middle,
        MouseButton::Right => mouse::Button::Right,
        // Wheel up/down are reported as buttons 4/5 in the X11/SGR protocols.
        MouseButton::ScrollUp => mouse::Button::Four,
        MouseButton::ScrollDown => mouse::Button::Five,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn response_builder_stays_at_cap_and_marks_overflow() {
        let mut buffer = ResponseBuffer {
            bytes: Vec::with_capacity(MAX_TERMINAL_RESPONSE_BYTES),
            overflowed: false,
        };
        append_response(&mut buffer, &vec![7; MAX_TERMINAL_RESPONSE_BYTES]);
        assert_eq!(buffer.bytes.len(), MAX_TERMINAL_RESPONSE_BYTES);
        assert_eq!(buffer.bytes.capacity(), MAX_TERMINAL_RESPONSE_BYTES);
        append_response(&mut buffer, b"x");
        assert!(buffer.overflowed);
        assert_eq!(buffer.bytes.len(), MAX_TERMINAL_RESPONSE_BYTES);
        assert_eq!(buffer.bytes.capacity(), MAX_TERMINAL_RESPONSE_BYTES);
    }

    fn engine(rows: u16, cols: u16) -> LibghosttyEngine {
        LibghosttyEngine::new(TerminalSize { rows, cols }, TerminalOptions::default())
            .expect("engine init")
    }

    fn engine_with_scrollback(rows: u16, cols: u16, max_scrollback: usize) -> LibghosttyEngine {
        LibghosttyEngine::new(
            TerminalSize { rows, cols },
            TerminalOptions { max_scrollback },
        )
        .expect("engine init")
    }

    fn feed_test(e: &mut LibghosttyEngine, bytes: &[u8]) {
        let _ = e.feed(bytes).expect("revision has room for test feed");
    }

    fn resize_test(e: &mut LibghosttyEngine, size: TerminalSize) {
        let _ = e.resize(size).expect("revision has room for test resize");
    }

    fn retained_lines(e: &LibghosttyEngine) -> Vec<String> {
        let info = e.retained_buffer_info().expect("retained window");
        (0..info.row_count)
            .map(|row| {
                let mut line = String::new();
                let visit = e
                    .visit_retained_row(row, 0, u16::MAX, u32::MAX, &mut |_, cell| {
                        line.extend(cell.grapheme);
                        std::ops::ControlFlow::Continue(())
                    })
                    .expect("row is readable");
                assert_eq!(visit.stop, BufferVisitStop::RowComplete);
                line.trim_end().to_owned()
            })
            .collect()
    }

    fn cell_at(snap: &GridSnapshot, row: u16, col: u16) -> &Cell {
        &snap.cells[usize::from(row) * usize::from(snap.size.cols) + usize::from(col)]
    }

    #[test]
    fn dsr_cursor_position_report_is_answered() {
        // B7: ConPTY/conhost sends `CSI 6 n` at startup and stalls ~3 s until the
        // terminal replies with a cursor-position report. The engine must surface
        // that reply via `take_responses` so the session can write it to the PTY.
        let mut e = engine(24, 80);
        assert!(e.take_responses().is_empty(), "no reply before any query");
        // Move the cursor to row 3, col 5 (1-based CSI), then request CPR.
        feed_test(&mut e, b"\x1b[3;5H\x1b[6n");
        let reply = e.take_responses();
        assert_eq!(
            reply, b"\x1b[3;5R",
            "expected a CPR for the current cursor cell"
        );
        // Draining is one-shot.
        assert!(e.take_responses().is_empty());
    }

    #[test]
    fn plain_text_and_cursor() {
        let mut e = engine(6, 20);
        feed_test(&mut e, b"Hello");
        let snap = e.snapshot(0);
        assert_eq!(cell_at(&snap, 0, 0).grapheme, "H");
        assert_eq!(cell_at(&snap, 0, 4).grapheme, "o");
        assert_eq!(snap.cursor.row, 0);
        assert_eq!(snap.cursor.col, 5);
        assert!(snap.cursor.visible);
    }

    #[test]
    fn sgr_attrs_and_truecolor() {
        let mut e = engine(4, 20);
        // bold + italic + underline + reverse + truecolor fg, one char.
        feed_test(&mut e, b"\x1b[1;3;4;7m\x1b[38;2;10;20;30mX\x1b[0m");
        let c = e.snapshot(0);
        let cell = cell_at(&c, 0, 0);
        assert_eq!(cell.grapheme, "X");
        assert!(cell.attrs.bold());
        assert!(cell.attrs.italic());
        assert!(cell.attrs.underline());
        assert!(cell.attrs.reverse());
        assert_eq!(
            cell.fg,
            Color::Rgb {
                r: 10,
                g: 20,
                b: 30
            }
        );
    }

    #[test]
    fn clears_ed_el() {
        let mut e = engine(4, 10);
        feed_test(&mut e, b"abc\x1b[1;1H\x1b[K"); // write, home, erase-to-EOL
        assert_eq!(cell_at(&e.snapshot(0), 0, 0).grapheme, "");
        feed_test(&mut e, b"xyz\x1b[2J"); // write, erase display
        assert_eq!(cell_at(&e.snapshot(0), 0, 0).grapheme, "");
    }

    #[test]
    fn line_wrap() {
        let mut e = engine(4, 8);
        feed_test(&mut e, b"ABCDEFGHIJKL"); // 12 chars into 8 cols
        let s = e.snapshot(0);
        assert_eq!(cell_at(&s, 0, 7).grapheme, "H");
        assert_eq!(cell_at(&s, 1, 0).grapheme, "I");
        assert_eq!(cell_at(&s, 1, 3).grapheme, "L");
    }

    #[test]
    fn cjk_wide_and_emoji() {
        let mut e = engine(4, 20);
        feed_test(&mut e, "中a😀".as_bytes());
        let s = e.snapshot(0);
        let wide = cell_at(&s, 0, 0);
        assert_eq!(wide.grapheme, "中");
        assert_eq!(wide.width, 2);
        // The cell after a wide cell is a spacer: empty grapheme, width 1.
        let spacer = cell_at(&s, 0, 1);
        assert!(spacer.grapheme.is_empty());
        assert_eq!(spacer.width, 1);
        assert_eq!(cell_at(&s, 0, 2).grapheme, "a");
        assert_eq!(cell_at(&s, 0, 3).grapheme, "😀");
    }

    #[test]
    fn resize_reflow_lossless() {
        let mut e = engine(6, 20);
        feed_test(&mut e, b"0123456789ABCDEFGHIJ"); // exactly 20 cols
        assert_eq!(cell_at(&e.snapshot(0), 0, 19).grapheme, "J");

        resize_test(&mut e, TerminalSize { rows: 6, cols: 10 });
        let s = e.snapshot(0);
        assert_eq!(s.size.cols, 10);
        assert_eq!(cell_at(&s, 0, 0).grapheme, "0");
        assert_eq!(cell_at(&s, 0, 9).grapheme, "9");
        assert_eq!(cell_at(&s, 1, 0).grapheme, "A");
        assert_eq!(cell_at(&s, 1, 9).grapheme, "J");

        resize_test(&mut e, TerminalSize { rows: 6, cols: 20 });
        let s = e.snapshot(0);
        assert_eq!(cell_at(&s, 0, 0).grapheme, "0");
        assert_eq!(cell_at(&s, 0, 19).grapheme, "J");
    }

    #[test]
    fn encode_keys() {
        let e = engine(4, 10);
        // Plain letter -> the character.
        assert_eq!(
            e.encode_key(&KeyEvent {
                key: Key::Char('a'),
                mods: KeyModifiers::default(),
            }),
            b"a"
        );
        // Ctrl-C -> ETX (0x03).
        assert_eq!(
            e.encode_key(&KeyEvent {
                key: Key::Char('c'),
                mods: KeyModifiers {
                    ctrl: true,
                    ..Default::default()
                },
            }),
            vec![0x03]
        );
        // Up arrow -> CSI A.
        assert_eq!(
            e.encode_key(&KeyEvent {
                key: Key::Up,
                mods: KeyModifiers::default(),
            }),
            b"\x1b[A"
        );
        // Enter -> CR.
        assert_eq!(
            e.encode_key(&KeyEvent {
                key: Key::Enter,
                mods: KeyModifiers::default(),
            }),
            b"\r"
        );
    }

    #[test]
    fn encode_mouse_sgr() {
        let mut e = engine(10, 40);
        // Enable normal mouse tracking (?1000) + SGR extended mode (?1006).
        feed_test(&mut e, b"\x1b[?1000h\x1b[?1006h");
        let bytes = e.encode_mouse(&MouseEvent {
            button: MouseButton::Left,
            action: MouseAction::Press,
            row: 2,
            col: 3,
            mods: KeyModifiers::default(),
        });
        // SGR press at 1-based col;row = 4;3.
        assert_eq!(bytes, b"\x1b[<0;4;3M");
    }

    #[test]
    fn bracketed_paste_enabled_tracks_decset_2004() {
        let mut e = engine(10, 40);
        assert!(!e.bracketed_paste_enabled(), "off by default");
        feed_test(&mut e, b"\x1b[?2004h");
        assert!(e.bracketed_paste_enabled());
        feed_test(&mut e, b"\x1b[?2004l");
        assert!(!e.bracketed_paste_enabled());
    }

    // ──: scrollback offset / follow-tail / bounded retained-row access ─

    /// Feed `n` numbered lines ("L0".."L{n-1}"), each on its own row.
    fn feed_numbered_lines(e: &mut LibghosttyEngine, n: usize) {
        for i in 0..n {
            feed_test(e, format!("L{i}\r\n").as_bytes());
        }
    }

    #[test]
    fn snapshot_zero_offset_matches_tail_and_reports_no_scrollback_yet() {
        let mut e = engine(4, 10);
        feed_test(&mut e, b"hi");
        let s = e.snapshot(0);
        assert_eq!(s.scrollback_len, 0);
        assert_eq!(s.scroll_offset, 0);
        assert_eq!(cell_at(&s, 0, 0).grapheme, "h");
        assert!(s.cursor.visible);
    }

    #[test]
    fn snapshot_allocation_bound_covers_current_grid_after_rejected_resize() {
        let mut e = engine(4, 10);
        let original_size = e.size;
        assert!(matches!(
            e.resize(TerminalSize { rows: 0, cols: 0 }),
            Ok(TerminalResizeOutcome::Rejected { .. })
        ));
        let snapshot = e.snapshot(0);
        assert_eq!(snapshot.size, original_size);

        let actual_capacity = std::mem::size_of::<GridSnapshot>()
            + 2 * std::mem::size_of::<usize>()
            + snapshot.cells.capacity() * std::mem::size_of::<Cell>()
            + snapshot
                .cells
                .iter()
                .map(|cell| cell.grapheme.capacity())
                .sum::<usize>();
        let bound = e
            .snapshot_allocation_upper_bound()
            .expect("current grid has a bounded allocation");
        assert!(
            actual_capacity <= bound,
            "actual snapshot capacity {actual_capacity} exceeds preallocation bound {bound}"
        );
    }

    #[test]
    fn snapshot_at_offset_shows_scrolled_history() {
        // 4 rows: enough lines scroll old content into history.
        let mut e = engine(4, 10);
        feed_numbered_lines(&mut e, 10);

        let tail = e.snapshot(0);
        assert!(
            tail.scrollback_len > 0,
            "10 lines into a 4-row grid must scroll"
        );
        assert_eq!(tail.scroll_offset, 0);

        // Scroll all the way back: the oldest retained line ("L0") is visible.
        let max = tail.scrollback_len;
        let scrolled = e.snapshot(max);
        assert_eq!(scrolled.scroll_offset, max);
        assert_eq!(cell_at(&scrolled, 0, 0).grapheme, "L");
        assert_eq!(cell_at(&scrolled, 0, 1).grapheme, "0");
    }

    #[test]
    fn zero_scrollback_limit_disables_retained_history() {
        let mut e = engine_with_scrollback(4, 10, 0);
        feed_numbered_lines(&mut e, 10);

        assert_eq!(e.scrollback_len(), 0);
        assert_eq!(e.snapshot(u32::MAX).scroll_offset, 0);
        assert_eq!(retained_lines(&e).len(), 4, "only active rows are retained");
    }

    #[test]
    fn configured_scrollback_limit_is_enforced_exactly() {
        let mut e = engine_with_scrollback(4, 10, 3);
        feed_numbered_lines(&mut e, 20);

        assert_eq!(e.scrollback_len(), 3);
        assert_eq!(e.snapshot(u32::MAX).scroll_offset, 3);
        assert_eq!(retained_lines(&e).len(), 7, "history plus four active rows");
    }

    #[test]
    fn default_limit_retains_exactly_ten_thousand_short_lines() {
        let mut e = engine(4, 16);
        feed_numbered_lines(&mut e, 10_100);

        assert_eq!(e.scrollback_len(), 10_000);
        assert_eq!(retained_lines(&e).len(), 10_004);
    }

    #[test]
    fn scrollback_memory_budget_is_hard_bounded_for_extreme_limits() {
        assert_eq!(scrollback_memory_budget(0), 0);
        assert_eq!(
            scrollback_memory_budget(1),
            MAX_TERMINAL_HISTORY_BYTES_PER_PANE
        );
        assert_eq!(
            scrollback_memory_budget(cm_core::MAX_SCROLLBACK_LIMIT),
            MAX_TERMINAL_HISTORY_BYTES_PER_PANE
        );
        assert_eq!(
            scrollback_memory_budget(1_000_000),
            MAX_TERMINAL_HISTORY_BYTES_PER_PANE
        );
        assert_eq!(
            scrollback_memory_budget(usize::MAX),
            MAX_TERMINAL_HISTORY_BYTES_PER_PANE
        );
    }

    #[test]
    fn pathological_long_line_stays_within_the_line_and_memory_caps() {
        let mut e = engine_with_scrollback(4, 10, cm_core::MAX_SCROLLBACK_LIMIT);
        feed_test(&mut e, &vec![b'x'; 256 * 1024]);

        assert!(e.scrollback_len() <= cm_core::MAX_SCROLLBACK_LIMIT as u32);
        assert_eq!(
            scrollback_memory_budget(e.max_scrollback_lines),
            MAX_TERMINAL_HISTORY_BYTES_PER_PANE
        );
    }

    #[test]
    fn dense_max_width_rows_respect_the_configured_line_ceiling() {
        let requested_lines = 32;
        let mut e = engine_with_scrollback(4, u16::MAX, requested_lines);
        let mut row = vec![b'x'; usize::from(u16::MAX)];
        row.extend_from_slice(b"\r\n");
        for _ in 0..100 {
            feed_test(&mut e, &row);
        }

        assert_eq!(e.scrollback_len(), requested_lines as u32);
        assert_eq!(retained_lines(&e).len(), requested_lines + 4);
        assert_eq!(
            scrollback_memory_budget(e.max_scrollback_lines),
            MAX_TERMINAL_HISTORY_BYTES_PER_PANE
        );
    }

    #[test]
    fn snapshot_offset_clamps_beyond_available_scrollback() {
        let mut e = engine(4, 10);
        feed_numbered_lines(&mut e, 10);
        let scrollback_len = e.snapshot(0).scrollback_len;
        // A wildly out-of-range request clamps rather than erroring/panicking.
        let far = e.snapshot(9_999);
        assert_eq!(far.scroll_offset, scrollback_len);
    }

    #[test]
    fn cursor_hidden_while_scrolled_back_visible_at_tail() {
        let mut e = engine(4, 10);
        feed_numbered_lines(&mut e, 10);
        let tail = e.snapshot(0);
        assert!(tail.cursor.visible);
        let scrolled = e.snapshot(tail.scrollback_len);
        assert!(
            !scrolled.cursor.visible,
            "the active-area cursor is off-screen once scrolled back"
        );
    }

    #[test]
    fn mouse_tracking_flag_tracks_decset_1000() {
        let mut e = engine(10, 40);
        assert!(!e.snapshot(0).mouse_tracking, "off by default");
        feed_test(&mut e, b"\x1b[?1000h");
        assert!(e.snapshot(0).mouse_tracking);
        feed_test(&mut e, b"\x1b[?1000l");
        assert!(!e.snapshot(0).mouse_tracking);
    }

    #[test]
    fn retained_row_visitor_covers_scrollback_and_active_oldest_first() {
        let mut e = engine(4, 10);
        feed_numbered_lines(&mut e, 10);
        let lines = retained_lines(&e);
        assert!(lines.len() >= 10, "expected at least the 10 fed lines");
        assert_eq!(lines[0], "L0", "oldest retained line comes first");
        assert!(
            lines.iter().any(|l| l == "L9"),
            "the newest line is included"
        );
    }

    #[test]
    fn retained_row_visitor_reads_empty_active_rows_without_allocation_failure() {
        let e = engine(4, 10);
        let lines = retained_lines(&e);
        assert_eq!(lines.len(), 4);
        assert!(lines.iter().all(String::is_empty));
    }
}
