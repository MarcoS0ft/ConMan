//! Direct C ABI adapter for Ghostty's stable `libghostty-vt` (`vt-1.1.0`,
//! `GHOSTTY_VT_1.0`) implementing [`cm_core::TerminalEngine`].
//!
//! All raw FFI declarations live in [`ffi`]; this module wraps them in narrow
//! RAII handles that enforce four `unsafe` invariants:
//!
//! 1. **`on_pty_write` lifecycle & panic safety**: the response buffer is
//!    heap-allocated (`Box<RefCell<ResponseBuffer>>`) so its address is stable
//!    across moves of [`LibghosttyEngine`]. The C trampoline wraps execution in
//!    `catch_unwind` and checks `userdata`/`data`/`len` before forming a slice.
//!    [`Drop`] clears `WRITE_PTY` and `USERDATA` to `NULL` and calls
//!    `ghostty_terminal_free` **before** dropping the boxed buffer.
//! 2. **`!Send + !Sync`**: the terminal handle is stored as
//!    `NonNull<ffi::GhosttyTerminalImpl>` (inherently `!Send + !Sync`), keeping
//!    each engine pinned to its owner thread.
//! 3. **`GhosttyResult` & `GHOSTTY_OUT_OF_SPACE`**: output slots are only
//!    assumed initialized after `res == GHOSTTY_SUCCESS`; codepoints decode via
//!    `char::from_u32(cp).unwrap_or('\u{FFFD}')`; buffer-too-small results are
//!    handled explicitly.
//! 4. **Sized structs & tagged unions**: `GhosttyMouseEncoderSize.size` is
//!    always set to `size_of::<Self>()`, `GhosttyPoint` zero-initializes its
//!    union padding, and `GhosttyStyleColorValue` fields are only read after
//!    matching `tag`.
//!
//! Build note: `crates/cm-session/build.rs` builds Ghostty `vt-1.1.0` from
//! source via Zig **0.17.1**. On Windows debug builds set
//! `LIBGHOSTTY_VT_SYS_OPTIMIZE=ReleaseSafe` to avoid a Debug-mode crash.

mod ffi;

use std::cell::RefCell;
use std::ffi::c_void;
use std::fmt;
use std::mem::{MaybeUninit, size_of};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr::{self, NonNull};

use crate::MAX_TERMINAL_HISTORY_BYTES_PER_PANE;
use cm_core::TerminalOptions;
use cm_core::terminal::{
    BufferCellRef, BufferRowAccessError, BufferRowVisit, BufferVisitStop, Cell, CellAttrs, Color,
    CursorShape, CursorState, GridSnapshot, Key, KeyEvent, KeyModifiers, MouseAction, MouseButton,
    MouseEvent, RetainedBufferInfo, RetainedBufferInfoError, RevisionExhausted, TerminalCellWidth,
    TerminalContentRevision, TerminalEngine, TerminalFeedOutcome, TerminalResizeOutcome,
    TerminalSize, UnsupportedCellReason,
};

/// Nominal cell pixel size used for `resize` (libghostty wants pixel metrics
/// for in-band size reports). The renderer supplies real metrics in; until
/// then these placeholders only affect pixel-coordinate reporting.
const NOMINAL_CELL_PX_W: u32 = 8;
const NOMINAL_CELL_PX_H: u32 = 16;

/// Grapheme-cluster scratch buffer length. 16 codepoints comfortably covers a
/// base char plus combining marks / ZWJ emoji sequences.
const GRAPHEME_BUF_LEN: usize = 16;
const MAX_GRAPHEME_UTF8_BYTES: usize = GRAPHEME_BUF_LEN * 4;

/// Initial stack buffer for encoded key/mouse escape sequences.
const ENCODE_STACK_BUF_LEN: usize = 128;

/// Upper bound on a single Ghostty standard page allocation in bytes (Ghostty's
/// standard page is ~400 KiB). Used to add one page of headroom to
/// `GHOSTTY_TERMINAL_OPT_SCROLLBACK_MAX_LINES` so Ghostty's whole-page pruning
/// never undershoots the configured line limit while still bounding retained
/// pages well below the 64 MiB byte ceiling.
const GHOSTTY_STD_PAGE_BYTES_UPPER_BOUND: usize = 512 * 1024;

/// Maximum retained host-query response bytes produced by one terminal feed.
pub(crate) const MAX_TERMINAL_RESPONSE_BYTES: usize = 64 * 1024;

/// Ghostty prunes scrollback only at whole-page granularity (~400 KB per page),
/// so we configure both `SCROLLBACK_MAX_BYTES` (64 MiB hard backing-store cap,
/// or 0 when disabled) and `SCROLLBACK_MAX_LINES` (configured limit plus one
/// page of headroom so whole-page pruning never undershoots `max_lines`), while
/// still clamping reported scrollback rows to `options.max_scrollback` in
/// software so the public line limit is exact.
fn scrollback_memory_budget(max_lines: usize) -> usize {
    if max_lines == 0 {
        0
    } else {
        MAX_TERMINAL_HISTORY_BYTES_PER_PANE
    }
}

fn scrollback_line_budget(max_lines: usize, cols: u16) -> usize {
    if max_lines == 0 {
        return 0;
    }
    let min_bytes_per_row = usize::from(cols.max(1))
        .saturating_mul(size_of::<ffi::GhosttyCell>())
        .saturating_add(size_of::<u64>());
    let one_page_rows =
        (GHOSTTY_STD_PAGE_BYTES_UPPER_BOUND / min_bytes_per_row).clamp(1, usize::from(u16::MAX));
    max_lines.saturating_add(one_page_rows)
}

/// Errors constructing a [`LibghosttyEngine`].
#[derive(Debug, thiserror::Error)]
pub enum EngineError {
    /// libghostty-vt failed to allocate/initialize the terminal.
    #[error("libghostty-vt terminal init failed: {0}")]
    Init(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FfiError {
    Result(ffi::GhosttyResult),
    NullHandle,
}

#[inline]
fn check_result(res: ffi::GhosttyResult) -> Result<(), FfiError> {
    if res == ffi::GHOSTTY_SUCCESS {
        Ok(())
    } else {
        Err(FfiError::Result(res))
    }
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

#[allow(unsafe_code)]
extern "C" fn on_pty_write_trampoline(
    _terminal: ffi::GhosttyTerminal,
    userdata: *mut c_void,
    data: *const u8,
    len: usize,
) {
    // Never unwind across an `extern "C"` boundary.
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if userdata.is_null() || data.is_null() || len == 0 {
            return;
        }
        // SAFETY: `userdata` is a heap-pinned `Box<RefCell<ResponseBuffer>>`
        // owned by `LibghosttyEngine`, which clears this callback and frees
        // the terminal before dropping the box. `data` is non-null and valid
        // for `len` bytes for the duration of the synchronous callback.
        let sink = unsafe { &*(userdata as *const RefCell<ResponseBuffer>) };
        let bytes = unsafe { std::slice::from_raw_parts(data, len) };
        if let Ok(mut buffer) = sink.try_borrow_mut() {
            append_response(&mut buffer, bytes);
        }
    }));
}

// ── RAII wrappers for owned libghostty-vt handles ──────────────────────────

struct KeyEventHandle(NonNull<ffi::GhosttyKeyEventImpl>);

#[allow(unsafe_code)]
impl KeyEventHandle {
    fn new() -> Result<Self, FfiError> {
        let mut raw: ffi::GhosttyKeyEvent = ptr::null_mut();
        // SAFETY: passing NULL allocator uses Ghostty's default allocator;
        // `raw` is a valid out-pointer.
        check_result(unsafe { ffi::ghostty_key_event_new(ptr::null(), &mut raw) })?;
        NonNull::new(raw).map(Self).ok_or(FfiError::NullHandle)
    }

    fn as_ptr(&self) -> ffi::GhosttyKeyEvent {
        self.0.as_ptr()
    }
}

#[allow(unsafe_code)]
impl Drop for KeyEventHandle {
    fn drop(&mut self) {
        // SAFETY: handle was allocated by `ghostty_key_event_new` and is freed once.
        unsafe { ffi::ghostty_key_event_free(self.0.as_ptr()) };
    }
}

struct KeyEncoderHandle(NonNull<ffi::GhosttyKeyEncoderImpl>);

#[allow(unsafe_code)]
impl KeyEncoderHandle {
    fn new() -> Result<Self, FfiError> {
        let mut raw: ffi::GhosttyKeyEncoder = ptr::null_mut();
        // SAFETY: passing NULL allocator uses Ghostty's default allocator;
        // `raw` is a valid out-pointer.
        check_result(unsafe { ffi::ghostty_key_encoder_new(ptr::null(), &mut raw) })?;
        NonNull::new(raw).map(Self).ok_or(FfiError::NullHandle)
    }

    fn as_ptr(&self) -> ffi::GhosttyKeyEncoder {
        self.0.as_ptr()
    }
}

#[allow(unsafe_code)]
impl Drop for KeyEncoderHandle {
    fn drop(&mut self) {
        // SAFETY: handle was allocated by `ghostty_key_encoder_new` and is freed once.
        unsafe { ffi::ghostty_key_encoder_free(self.0.as_ptr()) };
    }
}

struct MouseEventHandle(NonNull<ffi::GhosttyMouseEventImpl>);

#[allow(unsafe_code)]
impl MouseEventHandle {
    fn new() -> Result<Self, FfiError> {
        let mut raw: ffi::GhosttyMouseEvent = ptr::null_mut();
        // SAFETY: passing NULL allocator uses Ghostty's default allocator;
        // `raw` is a valid out-pointer.
        check_result(unsafe { ffi::ghostty_mouse_event_new(ptr::null(), &mut raw) })?;
        NonNull::new(raw).map(Self).ok_or(FfiError::NullHandle)
    }

    fn as_ptr(&self) -> ffi::GhosttyMouseEvent {
        self.0.as_ptr()
    }
}

#[allow(unsafe_code)]
impl Drop for MouseEventHandle {
    fn drop(&mut self) {
        // SAFETY: handle was allocated by `ghostty_mouse_event_new` and is freed once.
        unsafe { ffi::ghostty_mouse_event_free(self.0.as_ptr()) };
    }
}

struct MouseEncoderHandle(NonNull<ffi::GhosttyMouseEncoderImpl>);

#[allow(unsafe_code)]
impl MouseEncoderHandle {
    fn new() -> Result<Self, FfiError> {
        let mut raw: ffi::GhosttyMouseEncoder = ptr::null_mut();
        // SAFETY: passing NULL allocator uses Ghostty's default allocator;
        // `raw` is a valid out-pointer.
        check_result(unsafe { ffi::ghostty_mouse_encoder_new(ptr::null(), &mut raw) })?;
        NonNull::new(raw).map(Self).ok_or(FfiError::NullHandle)
    }

    fn as_ptr(&self) -> ffi::GhosttyMouseEncoder {
        self.0.as_ptr()
    }
}

#[allow(unsafe_code)]
impl Drop for MouseEncoderHandle {
    fn drop(&mut self) {
        // SAFETY: handle was allocated by `ghostty_mouse_encoder_new` and is freed once.
        unsafe { ffi::ghostty_mouse_encoder_free(self.0.as_ptr()) };
    }
}

/// Guard used during [`LibghosttyEngine::new`] so partial initialization errors
/// always unregister callbacks and free the terminal without leaking.
struct TerminalInitGuard(Option<NonNull<ffi::GhosttyTerminalImpl>>);

#[allow(unsafe_code)]
impl TerminalInitGuard {
    fn new(cols: u16, rows: u16) -> Result<Self, FfiError> {
        let mut raw: ffi::GhosttyTerminal = ptr::null_mut();
        // SAFETY: NULL allocator uses default allocator; `raw` is a valid out-pointer.
        check_result(unsafe { ffi::ghostty_terminal_new(ptr::null(), &mut raw, cols, rows) })?;
        let ptr = NonNull::new(raw).ok_or(FfiError::NullHandle)?;
        Ok(Self(Some(ptr)))
    }

    fn as_ptr(&self) -> ffi::GhosttyTerminal {
        self.0.expect("guard holds live terminal").as_ptr()
    }

    fn into_raw(mut self) -> NonNull<ffi::GhosttyTerminalImpl> {
        self.0.take().expect("guard holds live terminal")
    }
}

#[allow(unsafe_code)]
impl Drop for TerminalInitGuard {
    fn drop(&mut self) {
        if let Some(ptr) = self.0.take() {
            // SAFETY: clear callbacks before freeing the terminal handle.
            unsafe {
                let _ = ffi::ghostty_terminal_set(
                    ptr.as_ptr(),
                    ffi::GHOSTTY_TERMINAL_OPT_WRITE_PTY,
                    ptr::null(),
                );
                let _ = ffi::ghostty_terminal_set(
                    ptr.as_ptr(),
                    ffi::GHOSTTY_TERMINAL_OPT_USERDATA,
                    ptr::null(),
                );
                ffi::ghostty_terminal_free(ptr.as_ptr());
            }
        }
    }
}

/// A [`TerminalEngine`] backed directly by Ghostty's `libghostty-vt` `vt-1.1.0`
/// C ABI.
pub struct LibghosttyEngine {
    /// Non-null pointer to the C terminal handle (makes this type `!Send + !Sync`).
    term: NonNull<ffi::GhosttyTerminalImpl>,
    size: TerminalSize,
    max_scrollback_lines: usize,
    content_revision: TerminalContentRevision,
    /// Bytes the terminal wants written back to the PTY (replies to host
    /// queries such as DSR/`CSI 6 n`). Heap-allocated so its address stays
    /// stable when `LibghosttyEngine` moves. `Drop` clears the C callbacks and
    /// frees `term` before this box is dropped.
    responses: Box<RefCell<ResponseBuffer>>,
}

impl fmt::Debug for LibghosttyEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LibghosttyEngine")
            .field("size", &self.size)
            .field("max_scrollback_lines", &self.max_scrollback_lines)
            .field("content_revision", &self.content_revision)
            .finish_non_exhaustive()
    }
}

#[allow(unsafe_code)]
impl Drop for LibghosttyEngine {
    fn drop(&mut self) {
        // SAFETY: Unregister the PTY-write callback and userdata pointer, then
        // free the terminal BEFORE Rust drops `self.responses`, so Ghostty can
        // never dereference `responses` after deallocation.
        unsafe {
            let _ = ffi::ghostty_terminal_set(
                self.term.as_ptr(),
                ffi::GHOSTTY_TERMINAL_OPT_WRITE_PTY,
                ptr::null(),
            );
            let _ = ffi::ghostty_terminal_set(
                self.term.as_ptr(),
                ffi::GHOSTTY_TERMINAL_OPT_USERDATA,
                ptr::null(),
            );
            ffi::ghostty_terminal_free(self.term.as_ptr());
        }
    }
}

#[allow(unsafe_code)]
impl LibghosttyEngine {
    /// Create an engine with the given initial grid size.
    ///
    /// # Errors
    /// Returns [`EngineError::Init`] if libghostty-vt cannot allocate the
    /// terminal (e.g. zero-sized grid or out of memory).
    pub fn new(size: TerminalSize, options: TerminalOptions) -> Result<Self, EngineError> {
        let guard = TerminalInitGuard::new(size.cols, size.rows)
            .map_err(|e| EngineError::Init(format!("{e:?}")))?;

        let max_bytes = scrollback_memory_budget(options.max_scrollback);
        // SAFETY: `GHOSTTY_TERMINAL_OPT_SCROLLBACK_MAX_BYTES` expects `const size_t*`.
        check_result(unsafe {
            ffi::ghostty_terminal_set(
                guard.as_ptr(),
                ffi::GHOSTTY_TERMINAL_OPT_SCROLLBACK_MAX_BYTES,
                (&raw const max_bytes).cast::<c_void>(),
            )
        })
        .map_err(|e| EngineError::Init(format!("scrollback_max_bytes: {e:?}")))?;

        let max_lines = scrollback_line_budget(options.max_scrollback, size.cols);
        // SAFETY: `GHOSTTY_TERMINAL_OPT_SCROLLBACK_MAX_LINES` expects `const size_t*`.
        check_result(unsafe {
            ffi::ghostty_terminal_set(
                guard.as_ptr(),
                ffi::GHOSTTY_TERMINAL_OPT_SCROLLBACK_MAX_LINES,
                (&raw const max_lines).cast::<c_void>(),
            )
        })
        .map_err(|e| EngineError::Init(format!("scrollback_max_lines: {e:?}")))?;

        // Capture the terminal's PTY-write replies (e.g. the DSR cursor-position
        // report) so the session can forward them to the PTY. Required on Windows:
        // ConPTY queries `CSI 6 n` at startup and stalls ~3 s if unanswered (B7).
        let responses = Box::new(RefCell::new(ResponseBuffer {
            bytes: Vec::with_capacity(MAX_TERMINAL_RESPONSE_BYTES),
            overflowed: false,
        }));
        let userdata = (&raw const *responses).cast::<c_void>();

        // SAFETY: `GHOSTTY_TERMINAL_OPT_USERDATA` takes the `void*` directly.
        // `responses` is moved into `Self` and outlives `term` (freed in `Drop`).
        check_result(unsafe {
            ffi::ghostty_terminal_set(guard.as_ptr(), ffi::GHOSTTY_TERMINAL_OPT_USERDATA, userdata)
        })
        .map_err(|e| EngineError::Init(format!("userdata: {e:?}")))?;

        let write_pty_cb: ffi::GhosttyTerminalWritePtyFn = on_pty_write_trampoline;
        // SAFETY: `GHOSTTY_TERMINAL_OPT_WRITE_PTY` takes the function pointer directly.
        check_result(unsafe {
            ffi::ghostty_terminal_set(
                guard.as_ptr(),
                ffi::GHOSTTY_TERMINAL_OPT_WRITE_PTY,
                write_pty_cb as *const c_void,
            )
        })
        .map_err(|e| EngineError::Init(format!("on_pty_write: {e:?}")))?;

        Ok(Self {
            term: guard.into_raw(),
            size,
            max_scrollback_lines: options.max_scrollback,
            content_revision: TerminalContentRevision::new(std::num::NonZeroU64::MIN),
            responses,
        })
    }

    fn get_terminal_u16(&self, data: ffi::GhosttyTerminalData) -> Result<u16, FfiError> {
        let mut out = MaybeUninit::<u16>::uninit();
        // SAFETY: `data` selects a `uint16_t*` output slot; `assume_init` runs only on success.
        check_result(unsafe {
            ffi::ghostty_terminal_get(self.term.as_ptr(), data, out.as_mut_ptr().cast())
        })?;
        Ok(unsafe { out.assume_init() })
    }

    fn get_terminal_usize(&self, data: ffi::GhosttyTerminalData) -> Result<usize, FfiError> {
        let mut out = MaybeUninit::<usize>::uninit();
        // SAFETY: `data` selects a `size_t*` output slot; `assume_init` runs only on success.
        check_result(unsafe {
            ffi::ghostty_terminal_get(self.term.as_ptr(), data, out.as_mut_ptr().cast())
        })?;
        Ok(unsafe { out.assume_init() })
    }

    fn get_terminal_bool(&self, data: ffi::GhosttyTerminalData) -> Result<bool, FfiError> {
        let mut out = MaybeUninit::<bool>::uninit();
        // SAFETY: `data` selects a `bool*` output slot; `assume_init` runs only on success.
        check_result(unsafe {
            ffi::ghostty_terminal_get(self.term.as_ptr(), data, out.as_mut_ptr().cast())
        })?;
        Ok(unsafe { out.assume_init() })
    }

    fn get_terminal_mode(&self, mode: ffi::GhosttyMode) -> Result<bool, FfiError> {
        let mut config = ffi::GhosttyTerminalModeConfig { mode, value: false };
        // SAFETY: `GHOSTTY_TERMINAL_DATA_MODE` reads `config.mode` and writes `config.value`.
        check_result(unsafe {
            ffi::ghostty_terminal_get(
                self.term.as_ptr(),
                ffi::GHOSTTY_TERMINAL_DATA_MODE,
                (&raw mut config).cast(),
            )
        })?;
        Ok(config.value)
    }

    fn grid_ref(&self, point: ffi::GhosttyPoint) -> Result<ffi::GhosttyGridRef, FfiError> {
        let mut grid_ref = ffi::GhosttyGridRef {
            node: ptr::null_mut(),
            x: 0,
            y: 0,
        };
        // SAFETY: `point` has zero-initialized union padding; `grid_ref` is only
        // used while `self` is borrowed and before any mutating terminal call.
        check_result(unsafe {
            ffi::ghostty_terminal_grid_ref(self.term.as_ptr(), point, &mut grid_ref)
        })?;
        Ok(grid_ref)
    }

    fn grid_ref_cell(&self, grid_ref: &ffi::GhosttyGridRef) -> Result<ffi::GhosttyCell, FfiError> {
        let mut cell = MaybeUninit::<ffi::GhosttyCell>::uninit();
        // SAFETY: `grid_ref` was returned by `ghostty_terminal_grid_ref` for `self`
        // with no intervening terminal mutation; `assume_init` runs only on success.
        check_result(unsafe { ffi::ghostty_grid_ref_cell(grid_ref, cell.as_mut_ptr()) })?;
        Ok(unsafe { cell.assume_init() })
    }

    fn cell_wide(&self, cell: ffi::GhosttyCell) -> Result<ffi::GhosttyCellWide, FfiError> {
        let mut wide = MaybeUninit::<ffi::GhosttyCellWide>::uninit();
        // SAFETY: `GHOSTTY_CELL_DATA_WIDE` writes a `GhosttyCellWide` (`c_int`).
        check_result(unsafe {
            ffi::ghostty_cell_get(cell, ffi::GHOSTTY_CELL_DATA_WIDE, wide.as_mut_ptr().cast())
        })?;
        Ok(unsafe { wide.assume_init() })
    }

    fn grid_ref_style(
        &self,
        grid_ref: &ffi::GhosttyGridRef,
    ) -> Result<ffi::GhosttyStyle, FfiError> {
        let mut style = MaybeUninit::<ffi::GhosttyStyle>::uninit();
        // SAFETY: `grid_ref` is valid for `self`; `GhosttyStyle` has fixed layout
        // with no `size` field; `assume_init` runs only on success.
        check_result(unsafe { ffi::ghostty_grid_ref_style(grid_ref, style.as_mut_ptr()) })?;
        Ok(unsafe { style.assume_init() })
    }

    fn grid_ref_graphemes_inline(
        &self,
        grid_ref: &ffi::GhosttyGridRef,
        out: &mut [u32; GRAPHEME_BUF_LEN],
    ) -> Result<usize, ffi::GhosttyResult> {
        let mut written: usize = 0;
        // SAFETY: `out` has capacity `GRAPHEME_BUF_LEN`; `written` is a valid out-pointer.
        let res = unsafe {
            ffi::ghostty_grid_ref_graphemes(grid_ref, out.as_mut_ptr(), out.len(), &mut written)
        };
        if res == ffi::GHOSTTY_SUCCESS {
            Ok(written.min(out.len()))
        } else {
            Err(res)
        }
    }

    /// Read a cell's grapheme string for [`snapshot`](TerminalEngine::snapshot),
    /// handling `GHOSTTY_OUT_OF_SPACE` gracefully while staying within
    /// `MAX_GRAPHEME_UTF8_BYTES` so `snapshot_allocation_upper_bound` holds.
    fn read_cell_grapheme(&self, grid_ref: &ffi::GhosttyGridRef) -> String {
        let mut stack = [0u32; GRAPHEME_BUF_LEN];
        let mut written: usize = 0;
        // SAFETY: `stack` has capacity `GRAPHEME_BUF_LEN`; `written` is a valid out-pointer.
        let res = unsafe {
            ffi::ghostty_grid_ref_graphemes(grid_ref, stack.as_mut_ptr(), stack.len(), &mut written)
        };
        if res == ffi::GHOSTTY_SUCCESS {
            return decode_codepoints(&stack[..written.min(stack.len())]);
        }
        if res == ffi::GHOSTTY_OUT_OF_SPACE && written > 0 {
            let mut heap = vec![0u32; written];
            let mut actual: usize = 0;
            // SAFETY: `heap` has exact capacity `written` reported by Ghostty.
            let retry = unsafe {
                ffi::ghostty_grid_ref_graphemes(
                    grid_ref,
                    heap.as_mut_ptr(),
                    heap.len(),
                    &mut actual,
                )
            };
            if retry == ffi::GHOSTTY_SUCCESS {
                let clamped = actual.min(heap.len()).min(GRAPHEME_BUF_LEN);
                return decode_codepoints(&heap[..clamped]);
            }
        }
        String::new()
    }

    /// Read one cell at `point` (generalized from the
    /// `Point::Active`-only form so [`snapshot`](TerminalEngine::snapshot) can
    /// address `Point::Screen` rows for a scrolled-back view too).
    fn read_cell(&self, point: ffi::GhosttyPoint) -> Cell {
        let Ok(grid) = self.grid_ref(point) else {
            return Cell::default();
        };

        let grapheme = self.read_cell_grapheme(&grid);

        let width = match self.grid_ref_cell(&grid).and_then(|c| self.cell_wide(c)) {
            Ok(ffi::GHOSTTY_CELL_WIDE_WIDE) => 2,
            // Narrow + both spacer kinds render as a single (often empty) cell.
            _ => 1,
        };

        let (fg, bg, attrs) = self.grid_ref_style(&grid).map(map_style).unwrap_or((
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

    fn try_encode_key(&self, ev: &KeyEvent) -> Result<Vec<u8>, FfiError> {
        let encoder = KeyEncoderHandle::new()?;
        // SAFETY: both handles are valid non-null pointers.
        check_result(unsafe {
            ffi::ghostty_key_encoder_set_from_terminal(encoder.as_ptr(), self.term.as_ptr())
        })?;

        // Declare `text` before `event` so `event` is dropped first: Ghostty
        // borrows the UTF-8 slice without copying it.
        let (gkey, text, unshifted) = map_key(ev.key, ev.mods);
        let event = KeyEventHandle::new()?;
        // SAFETY: `event` is valid; all setters return `GhosttyResult`.
        check_result(unsafe {
            ffi::ghostty_key_event_set_action(event.as_ptr(), ffi::GHOSTTY_KEY_ACTION_PRESS)
        })?;
        check_result(unsafe { ffi::ghostty_key_event_set_key(event.as_ptr(), gkey) })?;
        if let Some(cp) = unshifted {
            check_result(unsafe {
                ffi::ghostty_key_event_set_unshifted_codepoint(event.as_ptr(), u32::from(cp))
            })?;
        }
        check_result(unsafe {
            ffi::ghostty_key_event_set_mods(event.as_ptr(), map_mods(ev.mods))
        })?;
        if let Some(ref utf8) = text {
            let bytes = utf8.as_bytes();
            let s = ffi::GhosttyString {
                ptr: bytes.as_ptr(),
                len: bytes.len(),
            };
            // SAFETY: `utf8` outlives `event` because `event` is dropped first.
            check_result(unsafe { ffi::ghostty_key_event_set_utf8(event.as_ptr(), s) })?;
        }

        encode_with_retry(|buf, written| {
            // SAFETY: `encoder` and `event` are valid; `buf` is valid for `buf.len()` bytes.
            unsafe {
                ffi::ghostty_key_encoder_encode(
                    encoder.as_ptr(),
                    event.as_ptr(),
                    buf.as_mut_ptr(),
                    buf.len(),
                    written,
                )
            }
        })
    }

    fn try_encode_mouse(&self, ev: &MouseEvent) -> Result<Vec<u8>, FfiError> {
        let encoder = MouseEncoderHandle::new()?;
        // SAFETY: both handles are valid non-null pointers.
        check_result(unsafe {
            ffi::ghostty_mouse_encoder_set_from_terminal(encoder.as_ptr(), self.term.as_ptr())
        })?;

        // 1x1 px cells make surface-space positions equal to cell indices, so
        // cell-based formats (X10/normal/SGR) encode the right column/row.
        let size_ctx = ffi::GhosttyMouseEncoderSize {
            size: size_of::<ffi::GhosttyMouseEncoderSize>(),
            screen_width: u32::from(self.size.cols),
            screen_height: u32::from(self.size.rows),
            cell_width: 1,
            cell_height: 1,
            padding_top: 0,
            padding_bottom: 0,
            padding_right: 0,
            padding_left: 0,
        };
        // SAFETY: `GHOSTTY_MOUSE_ENCODER_OPT_SIZE` expects `const GhosttyMouseEncoderSize*`
        // with `size == sizeof(GhosttyMouseEncoderSize)`.
        check_result(unsafe {
            ffi::ghostty_mouse_encoder_set(
                encoder.as_ptr(),
                ffi::GHOSTTY_MOUSE_ENCODER_OPT_SIZE,
                (&raw const size_ctx).cast::<c_void>(),
            )
        })?;

        let event = MouseEventHandle::new()?;
        // SAFETY: `event` is valid; all setters return `GhosttyResult`.
        check_result(unsafe {
            ffi::ghostty_mouse_event_set_action(event.as_ptr(), map_mouse_action(ev.action))
        })?;
        check_result(unsafe {
            ffi::ghostty_mouse_event_set_button(event.as_ptr(), map_mouse_button(ev.button))
        })?;
        check_result(unsafe {
            ffi::ghostty_mouse_event_set_mods(event.as_ptr(), map_mods(ev.mods))
        })?;
        check_result(unsafe {
            ffi::ghostty_mouse_event_set_position(
                event.as_ptr(),
                ffi::GhosttyMousePosition {
                    x: f32::from(ev.col) + 0.5,
                    y: f32::from(ev.row) + 0.5,
                },
            )
        })?;

        encode_with_retry(|buf, written| {
            // SAFETY: `encoder` and `event` are valid; `buf` is valid for `buf.len()` bytes.
            unsafe {
                ffi::ghostty_mouse_encoder_encode(
                    encoder.as_ptr(),
                    event.as_ptr(),
                    buf.as_mut_ptr(),
                    buf.len(),
                    written,
                )
            }
        })
    }

    pub(crate) fn take_response_overflowed(&mut self) -> bool {
        std::mem::replace(&mut self.responses.borrow_mut().overflowed, false)
    }
}

fn decode_codepoints(codepoints: &[u32]) -> String {
    let utf8_len = codepoints
        .iter()
        .map(|&cp| char::from_u32(cp).unwrap_or('\u{FFFD}').len_utf8())
        .sum();
    let mut text = String::with_capacity(utf8_len);
    for &cp in codepoints {
        text.push(char::from_u32(cp).unwrap_or('\u{FFFD}'));
    }
    text
}

fn encode_with_retry(
    mut encode: impl FnMut(&mut [u8], &mut usize) -> ffi::GhosttyResult,
) -> Result<Vec<u8>, FfiError> {
    let mut stack = [0u8; ENCODE_STACK_BUF_LEN];
    let mut written: usize = 0;
    let res = encode(&mut stack, &mut written);
    if res == ffi::GHOSTTY_SUCCESS {
        return Ok(stack[..written.min(stack.len())].to_vec());
    }
    if res == ffi::GHOSTTY_OUT_OF_SPACE {
        let mut heap = vec![0u8; written];
        let mut actual: usize = 0;
        check_result(encode(&mut heap, &mut actual))?;
        heap.truncate(actual);
        return Ok(heap);
    }
    Err(FfiError::Result(res))
}

#[allow(unsafe_code)]
impl TerminalEngine for LibghosttyEngine {
    fn snapshot_allocation_upper_bound(&self) -> Option<usize> {
        size_of::<GridSnapshot>()
            .checked_add(2 * size_of::<usize>())?
            .checked_add(
                self.size
                    .cell_count()
                    .checked_mul(size_of::<Cell>() + MAX_GRAPHEME_UTF8_BYTES)?,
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
        let mut responses = self.responses.borrow_mut();
        let capacity = responses.bytes.capacity();
        if capacity < MAX_TERMINAL_RESPONSE_BYTES {
            responses
                .bytes
                .reserve_exact(MAX_TERMINAL_RESPONSE_BYTES - capacity);
        }
        drop(responses);
        // SAFETY: `self.term` is valid; `bytes` is valid for `bytes.len()` bytes;
        // `self.responses` borrow is dropped before invoking C callbacks.
        unsafe {
            ffi::ghostty_terminal_vt_write(self.term.as_ptr(), bytes.as_ptr(), bytes.len());
        }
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
        // SAFETY: `self.term` is valid; Ghostty rejects invalid dimensions (e.g. 0x0)
        // with `GHOSTTY_INVALID_VALUE`.
        let res = unsafe {
            ffi::ghostty_terminal_resize(
                self.term.as_ptr(),
                size.cols,
                size.rows,
                NOMINAL_CELL_PX_W,
                NOMINAL_CELL_PX_H,
            )
        };
        if res == ffi::GHOSTTY_SUCCESS {
            let cols_changed = size.cols != self.size.cols;
            self.size = size;
            if cols_changed && self.max_scrollback_lines > 0 {
                let max_lines = scrollback_line_budget(self.max_scrollback_lines, size.cols);
                // SAFETY: `GHOSTTY_TERMINAL_OPT_SCROLLBACK_MAX_LINES` expects `const size_t*`.
                let _ = unsafe {
                    ffi::ghostty_terminal_set(
                        self.term.as_ptr(),
                        ffi::GHOSTTY_TERMINAL_OPT_SCROLLBACK_MAX_LINES,
                        (&raw const max_lines).cast::<c_void>(),
                    )
                };
            }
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
            for y in 0..self.size.rows {
                for x in 0..self.size.cols {
                    cells.push(self.read_cell(ffi::GhosttyPoint::active(x, u32::from(y))));
                }
            }
        } else {
            let total_rows = u32::try_from(
                self.get_terminal_usize(ffi::GHOSTTY_TERMINAL_DATA_TOTAL_ROWS)
                    .unwrap_or(0),
            )
            .unwrap_or(0);
            let top = total_rows
                .saturating_sub(u32::from(self.size.rows))
                .saturating_sub(offset);
            for y in 0..self.size.rows {
                for x in 0..self.size.cols {
                    cells.push(self.read_cell(ffi::GhosttyPoint::screen(x, top + u32::from(y))));
                }
            }
        }

        let cursor = CursorState {
            row: self
                .get_terminal_u16(ffi::GHOSTTY_TERMINAL_DATA_CURSOR_Y)
                .unwrap_or(0),
            col: self
                .get_terminal_u16(ffi::GHOSTTY_TERMINAL_DATA_CURSOR_X)
                .unwrap_or(0),
            // The active-area cursor is off-screen whenever the viewport is
            // scrolled back; DECTCEM visibility only matters at the tail.
            visible: offset == 0
                && self
                    .get_terminal_bool(ffi::GHOSTTY_TERMINAL_DATA_CURSOR_VISIBLE)
                    .unwrap_or(true),
            // DECSCUSR cursor shape is exposed via libghostty's render-state
            // API; default to Block for now.
            shape: CursorShape::Block,
        };

        GridSnapshot {
            owner_content_revision: self.content_revision,
            size: self.size,
            cells,
            cursor,
            scrollback_len,
            scroll_offset: offset,
            mouse_tracking: self
                .get_terminal_bool(ffi::GHOSTTY_TERMINAL_DATA_MOUSE_TRACKING)
                .unwrap_or(false),
        }
    }

    fn scrollback_len(&self) -> u32 {
        let retained = self
            .get_terminal_usize(ffi::GHOSTTY_TERMINAL_DATA_SCROLLBACK_ROWS)
            .unwrap_or(0)
            .min(self.max_scrollback_lines);
        u32::try_from(retained).unwrap_or(u32::MAX)
    }

    fn retained_buffer_info(&self) -> Result<RetainedBufferInfo, RetainedBufferInfoError> {
        let scrollback = self
            .get_terminal_usize(ffi::GHOSTTY_TERMINAL_DATA_SCROLLBACK_ROWS)
            .map_err(|_| RetainedBufferInfoError::EngineQueryFailed)?
            .min(self.max_scrollback_lines);
        let scrollback_rows =
            u32::try_from(scrollback).map_err(|_| RetainedBufferInfoError::RowCountOverflow)?;
        let active_rows = self.size.rows;
        let row_count = scrollback_rows
            .checked_add(u32::from(active_rows))
            .ok_or(RetainedBufferInfoError::RowCountOverflow)?;
        let total_rows = u32::try_from(
            self.get_terminal_usize(ffi::GHOSTTY_TERMINAL_DATA_TOTAL_ROWS)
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
            self.get_terminal_usize(ffi::GHOSTTY_TERMINAL_DATA_TOTAL_ROWS)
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
            let grid = self
                .grid_ref(ffi::GhosttyPoint::screen(column, screen_row))
                .map_err(|_| BufferRowAccessError::CellUnavailable)?;
            let mut raw_cps = [0u32; GRAPHEME_BUF_LEN];
            let count = match self.grid_ref_graphemes_inline(&grid, &mut raw_cps) {
                Ok(count) => count,
                Err(ffi::GHOSTTY_OUT_OF_SPACE) => {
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
            let mut buf = ['\0'; GRAPHEME_BUF_LEN];
            for (dst, &cp) in buf.iter_mut().zip(&raw_cps[..count]) {
                *dst = char::from_u32(cp).unwrap_or('\u{FFFD}');
            }
            let cell = self
                .grid_ref_cell(&grid)
                .map_err(|_| BufferRowAccessError::CellUnavailable)?;
            let width = match self.cell_wide(cell).map_err(|_| {
                BufferRowAccessError::UnsupportedCell(UnsupportedCellReason::WidthUnavailable)
            })? {
                ffi::GHOSTTY_CELL_WIDE_NARROW => TerminalCellWidth::Narrow,
                ffi::GHOSTTY_CELL_WIDE_WIDE => TerminalCellWidth::Wide,
                ffi::GHOSTTY_CELL_WIDE_SPACER_TAIL => TerminalCellWidth::SpacerTail,
                ffi::GHOSTTY_CELL_WIDE_SPACER_HEAD => TerminalCellWidth::SpacerHead,
                _ => {
                    return Err(BufferRowAccessError::UnsupportedCell(
                        UnsupportedCellReason::WidthUnavailable,
                    ));
                }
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
        self.get_terminal_mode(ffi::GHOSTTY_MODE_BRACKETED_PASTE)
            .unwrap_or(false)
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

#[allow(unsafe_code)]
fn map_color(c: ffi::GhosttyStyleColor) -> Color {
    match c.tag {
        ffi::GHOSTTY_STYLE_COLOR_NONE => Color::Default,
        ffi::GHOSTTY_STYLE_COLOR_PALETTE => {
            // SAFETY: `tag == GHOSTTY_STYLE_COLOR_PALETTE` guarantees `value.palette` is active.
            Color::Palette(unsafe { c.value.palette })
        }
        ffi::GHOSTTY_STYLE_COLOR_RGB => {
            // SAFETY: `tag == GHOSTTY_STYLE_COLOR_RGB` guarantees `value.rgb` is active.
            let rgb = unsafe { c.value.rgb };
            Color::Rgb {
                r: rgb.r,
                g: rgb.g,
                b: rgb.b,
            }
        }
        _ => Color::Default,
    }
}

fn map_style(style: ffi::GhosttyStyle) -> (Color, Color, CellAttrs) {
    let mut attrs = CellAttrs::empty();
    if style.flags & ffi::GHOSTTY_STYLE_FLAG_BOLD != 0 {
        attrs |= CellAttrs::BOLD;
    }
    if style.flags & ffi::GHOSTTY_STYLE_FLAG_FAINT != 0 {
        attrs |= CellAttrs::DIM;
    }
    if style.flags & ffi::GHOSTTY_STYLE_FLAG_ITALIC != 0 {
        attrs |= CellAttrs::ITALIC;
    }
    let underline = ((style.flags & ffi::GHOSTTY_STYLE_UNDERLINE_MASK)
        >> ffi::GHOSTTY_STYLE_UNDERLINE_SHIFT) as std::ffi::c_int;
    if underline != ffi::GHOSTTY_SGR_UNDERLINE_NONE {
        // Non-single underline styles collapse to a single underline flag.
        attrs |= CellAttrs::UNDERLINE;
    }
    if style.flags & ffi::GHOSTTY_STYLE_FLAG_BLINK != 0 {
        attrs |= CellAttrs::BLINK;
    }
    if style.flags & ffi::GHOSTTY_STYLE_FLAG_INVERSE != 0 {
        attrs |= CellAttrs::REVERSE;
    }
    if style.flags & ffi::GHOSTTY_STYLE_FLAG_INVISIBLE != 0 {
        attrs |= CellAttrs::HIDDEN;
    }
    if style.flags & ffi::GHOSTTY_STYLE_FLAG_STRIKETHROUGH != 0 {
        attrs |= CellAttrs::STRIKETHROUGH;
    }
    // `overline` has no representation in our minimal CellAttrs surface.
    (map_color(style.fg_color), map_color(style.bg_color), attrs)
}

fn map_mods(mods: KeyModifiers) -> ffi::GhosttyMods {
    let mut m: ffi::GhosttyMods = 0;
    if mods.ctrl {
        m |= ffi::GHOSTTY_MODS_CTRL;
    }
    if mods.alt {
        m |= ffi::GHOSTTY_MODS_ALT;
    }
    if mods.shift {
        m |= ffi::GHOSTTY_MODS_SHIFT;
    }
    if mods.sup {
        m |= ffi::GHOSTTY_MODS_SUPER;
    }
    m
}

/// Map an ASCII letter/digit to its physical `GhosttyKey` so the encoder can
/// derive control sequences (e.g. Ctrl-C). Returns `GHOSTTY_KEY_UNIDENTIFIED`
/// otherwise — the printable text still flows through `utf8`.
fn char_to_key(c: char) -> ffi::GhosttyKey {
    match c.to_ascii_lowercase() {
        'a' => ffi::GHOSTTY_KEY_A,
        'b' => ffi::GHOSTTY_KEY_B,
        'c' => ffi::GHOSTTY_KEY_C,
        'd' => ffi::GHOSTTY_KEY_D,
        'e' => ffi::GHOSTTY_KEY_E,
        'f' => ffi::GHOSTTY_KEY_F,
        'g' => ffi::GHOSTTY_KEY_G,
        'h' => ffi::GHOSTTY_KEY_H,
        'i' => ffi::GHOSTTY_KEY_I,
        'j' => ffi::GHOSTTY_KEY_J,
        'k' => ffi::GHOSTTY_KEY_K,
        'l' => ffi::GHOSTTY_KEY_L,
        'm' => ffi::GHOSTTY_KEY_M,
        'n' => ffi::GHOSTTY_KEY_N,
        'o' => ffi::GHOSTTY_KEY_O,
        'p' => ffi::GHOSTTY_KEY_P,
        'q' => ffi::GHOSTTY_KEY_Q,
        'r' => ffi::GHOSTTY_KEY_R,
        's' => ffi::GHOSTTY_KEY_S,
        't' => ffi::GHOSTTY_KEY_T,
        'u' => ffi::GHOSTTY_KEY_U,
        'v' => ffi::GHOSTTY_KEY_V,
        'w' => ffi::GHOSTTY_KEY_W,
        'x' => ffi::GHOSTTY_KEY_X,
        'y' => ffi::GHOSTTY_KEY_Y,
        'z' => ffi::GHOSTTY_KEY_Z,
        '0' => ffi::GHOSTTY_KEY_DIGIT_0,
        '1' => ffi::GHOSTTY_KEY_DIGIT_1,
        '2' => ffi::GHOSTTY_KEY_DIGIT_2,
        '3' => ffi::GHOSTTY_KEY_DIGIT_3,
        '4' => ffi::GHOSTTY_KEY_DIGIT_4,
        '5' => ffi::GHOSTTY_KEY_DIGIT_5,
        '6' => ffi::GHOSTTY_KEY_DIGIT_6,
        '7' => ffi::GHOSTTY_KEY_DIGIT_7,
        '8' => ffi::GHOSTTY_KEY_DIGIT_8,
        '9' => ffi::GHOSTTY_KEY_DIGIT_9,
        _ => ffi::GHOSTTY_KEY_UNIDENTIFIED,
    }
}

fn function_key(n: u8) -> ffi::GhosttyKey {
    match n {
        1 => ffi::GHOSTTY_KEY_F1,
        2 => ffi::GHOSTTY_KEY_F2,
        3 => ffi::GHOSTTY_KEY_F3,
        4 => ffi::GHOSTTY_KEY_F4,
        5 => ffi::GHOSTTY_KEY_F5,
        6 => ffi::GHOSTTY_KEY_F6,
        7 => ffi::GHOSTTY_KEY_F7,
        8 => ffi::GHOSTTY_KEY_F8,
        9 => ffi::GHOSTTY_KEY_F9,
        10 => ffi::GHOSTTY_KEY_F10,
        11 => ffi::GHOSTTY_KEY_F11,
        12 => ffi::GHOSTTY_KEY_F12,
        _ => ffi::GHOSTTY_KEY_UNIDENTIFIED,
    }
}

/// Map a logical key + mods to `(physical key, optional utf8 text, optional
/// unshifted codepoint)`. For printable characters without Ctrl/Alt we pass the
/// text through; with Ctrl/Alt we pass `None` and let the encoder derive the
/// control sequence from the logical key.
fn map_key(key: Key, mods: KeyModifiers) -> (ffi::GhosttyKey, Option<String>, Option<char>) {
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
        Key::Enter => (ffi::GHOSTTY_KEY_ENTER, None, None),
        Key::Tab => (ffi::GHOSTTY_KEY_TAB, None, None),
        Key::Backspace => (ffi::GHOSTTY_KEY_BACKSPACE, None, None),
        Key::Escape => (ffi::GHOSTTY_KEY_ESCAPE, None, None),
        Key::Up => (ffi::GHOSTTY_KEY_ARROW_UP, None, None),
        Key::Down => (ffi::GHOSTTY_KEY_ARROW_DOWN, None, None),
        Key::Left => (ffi::GHOSTTY_KEY_ARROW_LEFT, None, None),
        Key::Right => (ffi::GHOSTTY_KEY_ARROW_RIGHT, None, None),
        Key::Home => (ffi::GHOSTTY_KEY_HOME, None, None),
        Key::End => (ffi::GHOSTTY_KEY_END, None, None),
        Key::PageUp => (ffi::GHOSTTY_KEY_PAGE_UP, None, None),
        Key::PageDown => (ffi::GHOSTTY_KEY_PAGE_DOWN, None, None),
        Key::Insert => (ffi::GHOSTTY_KEY_INSERT, None, None),
        Key::Delete => (ffi::GHOSTTY_KEY_DELETE, None, None),
        Key::F(n) => (function_key(n), None, None),
    }
}

fn map_mouse_action(action: MouseAction) -> ffi::GhosttyMouseAction {
    match action {
        MouseAction::Press => ffi::GHOSTTY_MOUSE_ACTION_PRESS,
        MouseAction::Release => ffi::GHOSTTY_MOUSE_ACTION_RELEASE,
        MouseAction::Move => ffi::GHOSTTY_MOUSE_ACTION_MOTION,
    }
}

fn map_mouse_button(button: MouseButton) -> ffi::GhosttyMouseButton {
    match button {
        MouseButton::Left => ffi::GHOSTTY_MOUSE_BUTTON_LEFT,
        MouseButton::Middle => ffi::GHOSTTY_MOUSE_BUTTON_MIDDLE,
        MouseButton::Right => ffi::GHOSTTY_MOUSE_BUTTON_RIGHT,
        // Wheel up/down are reported as buttons 4/5 in the X11/SGR protocols.
        MouseButton::ScrollUp => ffi::GHOSTTY_MOUSE_BUTTON_FOUR,
        MouseButton::ScrollDown => ffi::GHOSTTY_MOUSE_BUTTON_FIVE,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fmt::Write as _;
    use std::mem::{align_of, offset_of};
    use std::path::Path;
    use std::process::Command;

    // Compile-time proof that `LibghosttyEngine` is neither `Send` nor `Sync`.
    #[test]
    fn engine_is_neither_send_nor_sync() {
        trait NotSend {
            const IS_NOT_SEND: bool = true;
        }
        impl<T: ?Sized> NotSend for T {}
        #[allow(dead_code)]
        struct SendMarker<T: ?Sized>(std::marker::PhantomData<T>);
        impl<T: Send + ?Sized> SendMarker<T> {
            #[allow(dead_code)]
            const IS_NOT_SEND: bool = false;
        }

        trait NotSync {
            const IS_NOT_SYNC: bool = true;
        }
        impl<T: ?Sized> NotSync for T {}
        #[allow(dead_code)]
        struct SyncMarker<T: ?Sized>(std::marker::PhantomData<T>);
        impl<T: Sync + ?Sized> SyncMarker<T> {
            #[allow(dead_code)]
            const IS_NOT_SYNC: bool = false;
        }

        // If `LibghosttyEngine` ever implemented `Send` or `Sync`, the inherent
        // constant on `SendMarker`/`SyncMarker` would shadow the trait constant
        // and turn these assertions into compile-time failures.
        const {
            assert!(<SendMarker<LibghosttyEngine>>::IS_NOT_SEND);
            assert!(<SyncMarker<LibghosttyEngine>>::IS_NOT_SYNC);
        }
    }

    /// Compile-time C11 `_Static_assert` verification of every struct/union
    /// size, alignment, field offset, enum/constant value, and all 33 extern
    /// function prototypes against the built `ghostty/vt.h` headers.
    #[test]
    fn c_abi_layout_and_prototypes_match_vt_headers() {
        let include_dir = Path::new(env!("OUT_DIR"))
            .join("ghostty-install")
            .join("include");
        assert!(
            include_dir.join("ghostty").join("vt.h").is_file(),
            "missing installed ghostty/vt.h under {}",
            include_dir.display()
        );

        let mut c = String::new();
        c.push_str("#include <stddef.h>\n#include <stdint.h>\n#include <stdbool.h>\n#include <ghostty/vt.h>\n\n");

        macro_rules! check_layout {
            ($c_ty:expr, $r_ty:ty $(, ($c_field:expr, $r_field:ident))*) => {
                writeln!(
                    c,
                    "_Static_assert(sizeof({}) == {}, \"sizeof {}\");",
                    $c_ty,
                    size_of::<$r_ty>(),
                    $c_ty
                )
                .unwrap();
                writeln!(
                    c,
                    "_Static_assert(_Alignof({}) == {}, \"alignof {}\");",
                    $c_ty,
                    align_of::<$r_ty>(),
                    $c_ty
                )
                .unwrap();
                $(
                    writeln!(
                        c,
                        "_Static_assert(offsetof({}, {}) == {}, \"offsetof {}.{}\");",
                        $c_ty,
                        $c_field,
                        offset_of!($r_ty, $r_field),
                        $c_ty,
                        $c_field
                    )
                    .unwrap();
                )*
            };
        }

        macro_rules! check_const {
            ($c_expr:expr, $r_val:expr) => {
                writeln!(
                    c,
                    "_Static_assert((int64_t)({}) == (int64_t)({}), \"const {}\");",
                    $c_expr,
                    i64::from($r_val),
                    $c_expr
                )
                .unwrap();
            };
        }

        check_layout!("GhosttyResult", ffi::GhosttyResult);
        check_layout!(
            "GhosttyString",
            ffi::GhosttyString,
            ("ptr", ptr),
            ("len", len)
        );
        check_layout!(
            "GhosttyColorRgb",
            ffi::GhosttyColorRgb,
            ("r", r),
            ("g", g),
            ("b", b)
        );
        check_layout!("GhosttyColorPaletteIndex", ffi::GhosttyColorPaletteIndex);
        check_layout!("GhosttyStyleColorValue", ffi::GhosttyStyleColorValue);
        check_layout!(
            "GhosttyStyleColor",
            ffi::GhosttyStyleColor,
            ("tag", tag),
            ("value", value)
        );
        check_layout!("GhosttyStyleFlags", ffi::GhosttyStyleFlags);
        check_layout!(
            "GhosttyStyle",
            ffi::GhosttyStyle,
            ("fg_color", fg_color),
            ("bg_color", bg_color),
            ("underline_color", underline_color),
            ("flags", flags),
            ("reserved", reserved)
        );
        check_layout!(
            "GhosttyPointCoordinate",
            ffi::GhosttyPointCoordinate,
            ("x", x),
            ("y", y)
        );
        check_layout!("GhosttyPointTag", ffi::GhosttyPointTag);
        check_layout!("GhosttyPointValue", ffi::GhosttyPointValue);
        check_layout!(
            "GhosttyPoint",
            ffi::GhosttyPoint,
            ("tag", tag),
            ("value", value)
        );
        check_layout!(
            "GhosttyGridRef",
            ffi::GhosttyGridRef,
            ("node", node),
            ("x", x),
            ("y", y)
        );
        check_layout!("GhosttyCell", ffi::GhosttyCell);
        check_layout!("GhosttyCellWide", ffi::GhosttyCellWide);
        check_layout!("GhosttyCellData", ffi::GhosttyCellData);
        check_layout!("GhosttyMode", ffi::GhosttyMode);
        check_layout!(
            "GhosttyTerminalModeConfig",
            ffi::GhosttyTerminalModeConfig,
            ("mode", mode),
            ("value", value)
        );
        check_layout!("GhosttyTerminalOption", ffi::GhosttyTerminalOption);
        check_layout!("GhosttyTerminalData", ffi::GhosttyTerminalData);
        check_layout!("GhosttyMods", ffi::GhosttyMods);
        check_layout!("GhosttyKeyAction", ffi::GhosttyKeyAction);
        check_layout!("GhosttyKey", ffi::GhosttyKey);
        check_layout!("GhosttyMouseAction", ffi::GhosttyMouseAction);
        check_layout!("GhosttyMouseButton", ffi::GhosttyMouseButton);
        check_layout!(
            "GhosttyMousePosition",
            ffi::GhosttyMousePosition,
            ("x", x),
            ("y", y)
        );
        check_layout!(
            "GhosttyMouseEncoderSize",
            ffi::GhosttyMouseEncoderSize,
            ("size", size),
            ("screen_width", screen_width),
            ("screen_height", screen_height),
            ("cell_width", cell_width),
            ("cell_height", cell_height),
            ("padding_top", padding_top),
            ("padding_bottom", padding_bottom),
            ("padding_right", padding_right),
            ("padding_left", padding_left)
        );
        check_layout!("GhosttyMouseEncoderOption", ffi::GhosttyMouseEncoderOption);

        // Result codes
        check_const!("GHOSTTY_SUCCESS", ffi::GHOSTTY_SUCCESS);
        check_const!("GHOSTTY_OUT_OF_SPACE", ffi::GHOSTTY_OUT_OF_SPACE);

        // Style color tags, flags, underline
        check_const!("GHOSTTY_STYLE_COLOR_NONE", ffi::GHOSTTY_STYLE_COLOR_NONE);
        check_const!(
            "GHOSTTY_STYLE_COLOR_PALETTE",
            ffi::GHOSTTY_STYLE_COLOR_PALETTE
        );
        check_const!("GHOSTTY_STYLE_COLOR_RGB", ffi::GHOSTTY_STYLE_COLOR_RGB);
        check_const!("GHOSTTY_STYLE_FLAG_BOLD", ffi::GHOSTTY_STYLE_FLAG_BOLD);
        check_const!("GHOSTTY_STYLE_FLAG_ITALIC", ffi::GHOSTTY_STYLE_FLAG_ITALIC);
        check_const!("GHOSTTY_STYLE_FLAG_FAINT", ffi::GHOSTTY_STYLE_FLAG_FAINT);
        check_const!("GHOSTTY_STYLE_FLAG_BLINK", ffi::GHOSTTY_STYLE_FLAG_BLINK);
        check_const!(
            "GHOSTTY_STYLE_FLAG_INVERSE",
            ffi::GHOSTTY_STYLE_FLAG_INVERSE
        );
        check_const!(
            "GHOSTTY_STYLE_FLAG_INVISIBLE",
            ffi::GHOSTTY_STYLE_FLAG_INVISIBLE
        );
        check_const!(
            "GHOSTTY_STYLE_FLAG_STRIKETHROUGH",
            ffi::GHOSTTY_STYLE_FLAG_STRIKETHROUGH
        );
        check_const!(
            "GHOSTTY_STYLE_UNDERLINE_SHIFT",
            ffi::GHOSTTY_STYLE_UNDERLINE_SHIFT
        );
        check_const!(
            "GHOSTTY_STYLE_UNDERLINE_MASK",
            ffi::GHOSTTY_STYLE_UNDERLINE_MASK
        );
        check_const!(
            "GHOSTTY_SGR_UNDERLINE_NONE",
            ffi::GHOSTTY_SGR_UNDERLINE_NONE
        );

        // Points & cells
        check_const!("GHOSTTY_POINT_TAG_ACTIVE", ffi::GHOSTTY_POINT_TAG_ACTIVE);
        check_const!("GHOSTTY_POINT_TAG_SCREEN", ffi::GHOSTTY_POINT_TAG_SCREEN);
        check_const!("GHOSTTY_CELL_WIDE_NARROW", ffi::GHOSTTY_CELL_WIDE_NARROW);
        check_const!("GHOSTTY_CELL_WIDE_WIDE", ffi::GHOSTTY_CELL_WIDE_WIDE);
        check_const!(
            "GHOSTTY_CELL_WIDE_SPACER_TAIL",
            ffi::GHOSTTY_CELL_WIDE_SPACER_TAIL
        );
        check_const!(
            "GHOSTTY_CELL_WIDE_SPACER_HEAD",
            ffi::GHOSTTY_CELL_WIDE_SPACER_HEAD
        );
        check_const!("GHOSTTY_CELL_DATA_WIDE", ffi::GHOSTTY_CELL_DATA_WIDE);

        // Modes & terminal opts/data (`GHOSTTY_MODE_BRACKETED_PASTE` expands to
        // a `static inline` call to `ghostty_mode_new`, checked in `_check_prototypes`).
        check_const!(
            "GHOSTTY_TERMINAL_OPT_USERDATA",
            ffi::GHOSTTY_TERMINAL_OPT_USERDATA
        );
        check_const!(
            "GHOSTTY_TERMINAL_OPT_WRITE_PTY",
            ffi::GHOSTTY_TERMINAL_OPT_WRITE_PTY
        );
        check_const!(
            "GHOSTTY_TERMINAL_OPT_SCROLLBACK_MAX_BYTES",
            ffi::GHOSTTY_TERMINAL_OPT_SCROLLBACK_MAX_BYTES
        );
        check_const!(
            "GHOSTTY_TERMINAL_OPT_SCROLLBACK_MAX_LINES",
            ffi::GHOSTTY_TERMINAL_OPT_SCROLLBACK_MAX_LINES
        );
        check_const!(
            "GHOSTTY_TERMINAL_DATA_CURSOR_X",
            ffi::GHOSTTY_TERMINAL_DATA_CURSOR_X
        );
        check_const!(
            "GHOSTTY_TERMINAL_DATA_CURSOR_Y",
            ffi::GHOSTTY_TERMINAL_DATA_CURSOR_Y
        );
        check_const!(
            "GHOSTTY_TERMINAL_DATA_CURSOR_VISIBLE",
            ffi::GHOSTTY_TERMINAL_DATA_CURSOR_VISIBLE
        );
        check_const!(
            "GHOSTTY_TERMINAL_DATA_MOUSE_TRACKING",
            ffi::GHOSTTY_TERMINAL_DATA_MOUSE_TRACKING
        );
        check_const!(
            "GHOSTTY_TERMINAL_DATA_TOTAL_ROWS",
            ffi::GHOSTTY_TERMINAL_DATA_TOTAL_ROWS
        );
        check_const!(
            "GHOSTTY_TERMINAL_DATA_SCROLLBACK_ROWS",
            ffi::GHOSTTY_TERMINAL_DATA_SCROLLBACK_ROWS
        );
        check_const!(
            "GHOSTTY_TERMINAL_DATA_MODE",
            ffi::GHOSTTY_TERMINAL_DATA_MODE
        );

        // Mods & keys
        check_const!("GHOSTTY_MODS_SHIFT", ffi::GHOSTTY_MODS_SHIFT);
        check_const!("GHOSTTY_MODS_CTRL", ffi::GHOSTTY_MODS_CTRL);
        check_const!("GHOSTTY_MODS_ALT", ffi::GHOSTTY_MODS_ALT);
        check_const!("GHOSTTY_MODS_SUPER", ffi::GHOSTTY_MODS_SUPER);
        check_const!("GHOSTTY_KEY_ACTION_PRESS", ffi::GHOSTTY_KEY_ACTION_PRESS);
        check_const!("GHOSTTY_KEY_UNIDENTIFIED", ffi::GHOSTTY_KEY_UNIDENTIFIED);
        check_const!("GHOSTTY_KEY_DIGIT_0", ffi::GHOSTTY_KEY_DIGIT_0);
        check_const!("GHOSTTY_KEY_DIGIT_1", ffi::GHOSTTY_KEY_DIGIT_1);
        check_const!("GHOSTTY_KEY_DIGIT_2", ffi::GHOSTTY_KEY_DIGIT_2);
        check_const!("GHOSTTY_KEY_DIGIT_3", ffi::GHOSTTY_KEY_DIGIT_3);
        check_const!("GHOSTTY_KEY_DIGIT_4", ffi::GHOSTTY_KEY_DIGIT_4);
        check_const!("GHOSTTY_KEY_DIGIT_5", ffi::GHOSTTY_KEY_DIGIT_5);
        check_const!("GHOSTTY_KEY_DIGIT_6", ffi::GHOSTTY_KEY_DIGIT_6);
        check_const!("GHOSTTY_KEY_DIGIT_7", ffi::GHOSTTY_KEY_DIGIT_7);
        check_const!("GHOSTTY_KEY_DIGIT_8", ffi::GHOSTTY_KEY_DIGIT_8);
        check_const!("GHOSTTY_KEY_DIGIT_9", ffi::GHOSTTY_KEY_DIGIT_9);
        check_const!("GHOSTTY_KEY_A", ffi::GHOSTTY_KEY_A);
        check_const!("GHOSTTY_KEY_B", ffi::GHOSTTY_KEY_B);
        check_const!("GHOSTTY_KEY_C", ffi::GHOSTTY_KEY_C);
        check_const!("GHOSTTY_KEY_D", ffi::GHOSTTY_KEY_D);
        check_const!("GHOSTTY_KEY_E", ffi::GHOSTTY_KEY_E);
        check_const!("GHOSTTY_KEY_F", ffi::GHOSTTY_KEY_F);
        check_const!("GHOSTTY_KEY_G", ffi::GHOSTTY_KEY_G);
        check_const!("GHOSTTY_KEY_H", ffi::GHOSTTY_KEY_H);
        check_const!("GHOSTTY_KEY_I", ffi::GHOSTTY_KEY_I);
        check_const!("GHOSTTY_KEY_J", ffi::GHOSTTY_KEY_J);
        check_const!("GHOSTTY_KEY_K", ffi::GHOSTTY_KEY_K);
        check_const!("GHOSTTY_KEY_L", ffi::GHOSTTY_KEY_L);
        check_const!("GHOSTTY_KEY_M", ffi::GHOSTTY_KEY_M);
        check_const!("GHOSTTY_KEY_N", ffi::GHOSTTY_KEY_N);
        check_const!("GHOSTTY_KEY_O", ffi::GHOSTTY_KEY_O);
        check_const!("GHOSTTY_KEY_P", ffi::GHOSTTY_KEY_P);
        check_const!("GHOSTTY_KEY_Q", ffi::GHOSTTY_KEY_Q);
        check_const!("GHOSTTY_KEY_R", ffi::GHOSTTY_KEY_R);
        check_const!("GHOSTTY_KEY_S", ffi::GHOSTTY_KEY_S);
        check_const!("GHOSTTY_KEY_T", ffi::GHOSTTY_KEY_T);
        check_const!("GHOSTTY_KEY_U", ffi::GHOSTTY_KEY_U);
        check_const!("GHOSTTY_KEY_V", ffi::GHOSTTY_KEY_V);
        check_const!("GHOSTTY_KEY_W", ffi::GHOSTTY_KEY_W);
        check_const!("GHOSTTY_KEY_X", ffi::GHOSTTY_KEY_X);
        check_const!("GHOSTTY_KEY_Y", ffi::GHOSTTY_KEY_Y);
        check_const!("GHOSTTY_KEY_Z", ffi::GHOSTTY_KEY_Z);
        check_const!("GHOSTTY_KEY_BACKSPACE", ffi::GHOSTTY_KEY_BACKSPACE);
        check_const!("GHOSTTY_KEY_ENTER", ffi::GHOSTTY_KEY_ENTER);
        check_const!("GHOSTTY_KEY_TAB", ffi::GHOSTTY_KEY_TAB);
        check_const!("GHOSTTY_KEY_DELETE", ffi::GHOSTTY_KEY_DELETE);
        check_const!("GHOSTTY_KEY_END", ffi::GHOSTTY_KEY_END);
        check_const!("GHOSTTY_KEY_HOME", ffi::GHOSTTY_KEY_HOME);
        check_const!("GHOSTTY_KEY_INSERT", ffi::GHOSTTY_KEY_INSERT);
        check_const!("GHOSTTY_KEY_PAGE_DOWN", ffi::GHOSTTY_KEY_PAGE_DOWN);
        check_const!("GHOSTTY_KEY_PAGE_UP", ffi::GHOSTTY_KEY_PAGE_UP);
        check_const!("GHOSTTY_KEY_ARROW_DOWN", ffi::GHOSTTY_KEY_ARROW_DOWN);
        check_const!("GHOSTTY_KEY_ARROW_LEFT", ffi::GHOSTTY_KEY_ARROW_LEFT);
        check_const!("GHOSTTY_KEY_ARROW_RIGHT", ffi::GHOSTTY_KEY_ARROW_RIGHT);
        check_const!("GHOSTTY_KEY_ARROW_UP", ffi::GHOSTTY_KEY_ARROW_UP);
        check_const!("GHOSTTY_KEY_ESCAPE", ffi::GHOSTTY_KEY_ESCAPE);
        check_const!("GHOSTTY_KEY_F1", ffi::GHOSTTY_KEY_F1);
        check_const!("GHOSTTY_KEY_F2", ffi::GHOSTTY_KEY_F2);
        check_const!("GHOSTTY_KEY_F3", ffi::GHOSTTY_KEY_F3);
        check_const!("GHOSTTY_KEY_F4", ffi::GHOSTTY_KEY_F4);
        check_const!("GHOSTTY_KEY_F5", ffi::GHOSTTY_KEY_F5);
        check_const!("GHOSTTY_KEY_F6", ffi::GHOSTTY_KEY_F6);
        check_const!("GHOSTTY_KEY_F7", ffi::GHOSTTY_KEY_F7);
        check_const!("GHOSTTY_KEY_F8", ffi::GHOSTTY_KEY_F8);
        check_const!("GHOSTTY_KEY_F9", ffi::GHOSTTY_KEY_F9);
        check_const!("GHOSTTY_KEY_F10", ffi::GHOSTTY_KEY_F10);
        check_const!("GHOSTTY_KEY_F11", ffi::GHOSTTY_KEY_F11);
        check_const!("GHOSTTY_KEY_F12", ffi::GHOSTTY_KEY_F12);

        // Mouse
        check_const!(
            "GHOSTTY_MOUSE_ACTION_PRESS",
            ffi::GHOSTTY_MOUSE_ACTION_PRESS
        );
        check_const!(
            "GHOSTTY_MOUSE_ACTION_RELEASE",
            ffi::GHOSTTY_MOUSE_ACTION_RELEASE
        );
        check_const!(
            "GHOSTTY_MOUSE_ACTION_MOTION",
            ffi::GHOSTTY_MOUSE_ACTION_MOTION
        );
        check_const!("GHOSTTY_MOUSE_BUTTON_LEFT", ffi::GHOSTTY_MOUSE_BUTTON_LEFT);
        check_const!(
            "GHOSTTY_MOUSE_BUTTON_RIGHT",
            ffi::GHOSTTY_MOUSE_BUTTON_RIGHT
        );
        check_const!(
            "GHOSTTY_MOUSE_BUTTON_MIDDLE",
            ffi::GHOSTTY_MOUSE_BUTTON_MIDDLE
        );
        check_const!("GHOSTTY_MOUSE_BUTTON_FOUR", ffi::GHOSTTY_MOUSE_BUTTON_FOUR);
        check_const!("GHOSTTY_MOUSE_BUTTON_FIVE", ffi::GHOSTTY_MOUSE_BUTTON_FIVE);
        check_const!(
            "GHOSTTY_MOUSE_ENCODER_OPT_SIZE",
            ffi::GHOSTTY_MOUSE_ENCODER_OPT_SIZE
        );

        // Exact C prototype checks for all 33 bound extern "C" functions.
        c.push_str(
            r#"
void _check_prototypes(void) {
    GhosttyResult (*f01)(const GhosttyAllocator*, GhosttyTerminal*, uint16_t, uint16_t) = &ghostty_terminal_new;
    void (*f02)(GhosttyTerminal) = &ghostty_terminal_free;
    GhosttyResult (*f03)(GhosttyTerminal, uint16_t, uint16_t, uint32_t, uint32_t) = &ghostty_terminal_resize;
    GhosttyResult (*f04)(GhosttyTerminal, GhosttyTerminalOption, const void*) = &ghostty_terminal_set;
    void (*f05)(GhosttyTerminal, const uint8_t*, size_t) = &ghostty_terminal_vt_write;
    GhosttyResult (*f06)(GhosttyTerminal, GhosttyTerminalData, void*) = &ghostty_terminal_get;
    GhosttyResult (*f07)(GhosttyTerminal, GhosttyPoint, GhosttyGridRef*) = &ghostty_terminal_grid_ref;
    GhosttyResult (*f08)(const GhosttyGridRef*, GhosttyCell*) = &ghostty_grid_ref_cell;
    GhosttyResult (*f09)(const GhosttyGridRef*, uint32_t*, size_t, size_t*) = &ghostty_grid_ref_graphemes;
    GhosttyResult (*f10)(const GhosttyGridRef*, GhosttyStyle*) = &ghostty_grid_ref_style;
    GhosttyResult (*f11)(GhosttyCell, GhosttyCellData, void*) = &ghostty_cell_get;
    GhosttyResult (*f12)(const GhosttyAllocator*, GhosttyKeyEvent*) = &ghostty_key_event_new;
    void (*f13)(GhosttyKeyEvent) = &ghostty_key_event_free;
    GhosttyResult (*f14)(GhosttyKeyEvent, GhosttyKeyAction) = &ghostty_key_event_set_action;
    GhosttyResult (*f15)(GhosttyKeyEvent, GhosttyKey) = &ghostty_key_event_set_key;
    GhosttyResult (*f16)(GhosttyKeyEvent, GhosttyMods) = &ghostty_key_event_set_mods;
    GhosttyResult (*f17)(GhosttyKeyEvent, GhosttyString) = &ghostty_key_event_set_utf8;
    GhosttyResult (*f18)(GhosttyKeyEvent, uint32_t) = &ghostty_key_event_set_unshifted_codepoint;
    GhosttyResult (*f19)(const GhosttyAllocator*, GhosttyKeyEncoder*) = &ghostty_key_encoder_new;
    void (*f20)(GhosttyKeyEncoder) = &ghostty_key_encoder_free;
    GhosttyResult (*f21)(GhosttyKeyEncoder, GhosttyTerminal) = &ghostty_key_encoder_set_from_terminal;
    GhosttyResult (*f22)(GhosttyKeyEncoder, GhosttyKeyEvent, uint8_t*, size_t, size_t*) = &ghostty_key_encoder_encode;
    GhosttyResult (*f23)(const GhosttyAllocator*, GhosttyMouseEvent*) = &ghostty_mouse_event_new;
    void (*f24)(GhosttyMouseEvent) = &ghostty_mouse_event_free;
    GhosttyResult (*f25)(GhosttyMouseEvent, GhosttyMouseAction) = &ghostty_mouse_event_set_action;
    GhosttyResult (*f26)(GhosttyMouseEvent, GhosttyMouseButton) = &ghostty_mouse_event_set_button;
    GhosttyResult (*f27)(GhosttyMouseEvent, GhosttyMods) = &ghostty_mouse_event_set_mods;
    GhosttyResult (*f28)(GhosttyMouseEvent, GhosttyMousePosition) = &ghostty_mouse_event_set_position;
    GhosttyResult (*f29)(const GhosttyAllocator*, GhosttyMouseEncoder*) = &ghostty_mouse_encoder_new;
    void (*f30)(GhosttyMouseEncoder) = &ghostty_mouse_encoder_free;
    GhosttyResult (*f31)(GhosttyMouseEncoder, GhosttyMouseEncoderOption, const void*) = &ghostty_mouse_encoder_set;
    GhosttyResult (*f32)(GhosttyMouseEncoder, GhosttyTerminal) = &ghostty_mouse_encoder_set_from_terminal;
    GhosttyResult (*f33)(GhosttyMouseEncoder, GhosttyMouseEvent, uint8_t*, size_t, size_t*) = &ghostty_mouse_encoder_encode;
    GhosttyMode (*m01)(uint16_t, bool) = &ghostty_mode_new;
    GhosttyMode m_bp = GHOSTTY_MODE_BRACKETED_PASTE;
    (void)f01; (void)f02; (void)f03; (void)f04; (void)f05; (void)f06; (void)f07; (void)f08;
    (void)f09; (void)f10; (void)f11; (void)f12; (void)f13; (void)f14; (void)f15; (void)f16;
    (void)f17; (void)f18; (void)f19; (void)f20; (void)f21; (void)f22; (void)f23; (void)f24;
    (void)f25; (void)f26; (void)f27; (void)f28; (void)f29; (void)f30; (void)f31; (void)f32;
    (void)f33; (void)m01; (void)m_bp;
}
"#,
        );

        let dir = tempfile::tempdir().expect("tempdir for C ABI check");
        let src = dir.path().join("abi_check.c");
        let obj = dir.path().join("abi_check.o");
        std::fs::write(&src, &c).expect("write abi_check.c");

        let output = Command::new("zig")
            .env("ZIG_GLOBAL_CACHE_DIR", dir.path().join("zig-cache"))
            .env("ZIG_LOCAL_CACHE_DIR", dir.path().join("zig-local-cache"))
            .arg("cc")
            .arg("-std=c11")
            .arg("-Wall")
            .arg("-Wextra")
            .arg("-Werror")
            .arg("-c")
            .arg("-I")
            .arg(&include_dir)
            .arg(&src)
            .arg("-o")
            .arg(&obj)
            .output()
            .expect("failed to execute `zig cc` for C ABI verification");
        assert!(
            output.status.success(),
            "C ABI verification failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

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

    // ── scrollback offset / follow-tail / bounded retained-row access ──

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

        let actual_capacity = size_of::<GridSnapshot>()
            + 2 * size_of::<usize>()
            + snapshot.cells.capacity() * size_of::<Cell>()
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
    fn scrollback_line_clamping_survives_whole_page_pruning() {
        // Feed well past Ghostty's whole-page pruning threshold (~20k short
        // lines into a 4x16 grid) and verify ConMan still retains and clamps to
        // the exact configured 10,000-line ceiling without undershooting.
        let mut e = engine(4, 16);
        feed_numbered_lines(&mut e, 20_000);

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

    // ── vt-1.1.0 regression tests ─────────────────────────────────────────

    #[test]
    fn grapheme_out_of_space_falls_back_in_snapshot_and_reports_in_visitor() {
        let mut e = engine(4, 20);
        // Enable grapheme clustering (DEC mode 2027) and write a base character
        // followed by 20 combining acute accents (21 codepoints > GRAPHEME_BUF_LEN=16).
        let mut seq = String::from("\x1b[?2027ha");
        for _ in 0..20 {
            seq.push('\u{0301}');
        }
        feed_test(&mut e, seq.as_bytes());

        // `snapshot()` must handle `GHOSTTY_OUT_OF_SPACE` gracefully and still
        // stay within `snapshot_allocation_upper_bound()`.
        let snap = e.snapshot(0);
        let cell = cell_at(&snap, 0, 0);
        assert!(
            cell.grapheme.starts_with('a'),
            "expected base char preserved after OutOfSpace fallback, got {:?}",
            cell.grapheme
        );
        assert!(
            cell.grapheme.chars().count() <= GRAPHEME_BUF_LEN,
            "snapshot grapheme must stay bounded to GRAPHEME_BUF_LEN"
        );
        assert!(
            cell.grapheme.len() <= MAX_GRAPHEME_UTF8_BYTES,
            "snapshot grapheme bytes must stay within MAX_GRAPHEME_UTF8_BYTES"
        );

        // `visit_retained_row()` must surface `GraphemeExceedsInlineCapacity`.
        let err = e
            .visit_retained_row(0, 0, u16::MAX, u32::MAX, &mut |_, _| {
                std::ops::ControlFlow::Continue(())
            })
            .expect_err("overlong grapheme cluster should report GraphemeExceedsInlineCapacity");
        assert_eq!(
            err,
            BufferRowAccessError::UnsupportedCell(
                UnsupportedCellReason::GraphemeExceedsInlineCapacity
            )
        );
    }

    #[test]
    fn narrowing_row_with_grapheme_and_osc8_hyperlink_under_release_safe() {
        // Exercises Ghostty's ReleaseSafe reflow path when narrowing a row that
        // carries both a multi-codepoint grapheme cluster and an OSC 8 hyperlink.
        let mut e = engine(6, 24);
        feed_test(
            &mut e,
            "\x1b[?2027hprefix \x1b]8;;https://example.com/conman\x07e\u{0301}👨‍👩‍👧‍👦link\x1b]8;;\x07 suffix"
                .as_bytes(),
        );
        resize_test(&mut e, TerminalSize { rows: 6, cols: 10 });
        resize_test(&mut e, TerminalSize { rows: 6, cols: 6 });
        let s = e.snapshot(0);
        let joined: String = s.cells.iter().map(|c| c.grapheme.as_str()).collect();
        assert!(
            joined.contains("prefix"),
            "lost prefix after narrow reflow: {joined:?}"
        );
        assert!(
            joined.contains("link"),
            "lost hyperlink text after narrow reflow: {joined:?}"
        );
        assert!(
            joined.contains("suffix"),
            "lost suffix after narrow reflow: {joined:?}"
        );
    }

    #[test]
    fn widening_wrapped_rows_across_page_boundaries() {
        // Feed enough wrapped lines to span multiple internal Ghostty pages,
        // then widen the viewport and verify rows unwrap cleanly without panic
        // or corruption.
        let mut e = engine(8, 12);
        for i in 0..400 {
            let line = format!("ROW{i:04}-ABCDEFGHIJKL\r\n");
            feed_test(&mut e, line.as_bytes());
        }
        resize_test(&mut e, TerminalSize { rows: 8, cols: 32 });
        let lines = retained_lines(&e);
        assert!(
            lines.iter().any(|l| l == "ROW0399-ABCDEFGHIJKL"),
            "expected newest wrapped row to unwrap cleanly across page boundaries; tail={:?}",
            &lines[lines.len().saturating_sub(8)..]
        );
        // Also widen back and forth once more.
        resize_test(&mut e, TerminalSize { rows: 8, cols: 10 });
        resize_test(&mut e, TerminalSize { rows: 8, cols: 40 });
        let lines_after = retained_lines(&e);
        assert!(
            lines_after.iter().any(|l| l == "ROW0399-ABCDEFGHIJKL"),
            "expected row to survive second narrow->wide reflow"
        );
    }

    #[test]
    fn engine_move_preserves_on_pty_write_userdata_pointer() {
        // Boxed ResponseBuffer address must remain stable even when
        // LibghosttyEngine is moved to another stack frame/box.
        let e = engine(10, 40);
        let mut moved = Box::new(e);
        feed_test(&mut moved, b"\x1b[4;7H\x1b[6n");
        assert_eq!(moved.take_responses(), b"\x1b[4;7R");
    }

    #[test]
    fn on_pty_write_trampoline_guards_null_and_empty_inputs() {
        let mut buf = Box::new(RefCell::new(ResponseBuffer {
            bytes: Vec::with_capacity(64),
            overflowed: false,
        }));
        let userdata = (&raw mut *buf).cast::<c_void>();
        // Null userdata, null data, and zero length must all be no-ops.
        on_pty_write_trampoline(ptr::null_mut(), ptr::null_mut(), b"abc".as_ptr(), 3);
        on_pty_write_trampoline(ptr::null_mut(), userdata, ptr::null(), 3);
        on_pty_write_trampoline(ptr::null_mut(), userdata, b"abc".as_ptr(), 0);
        assert!(buf.borrow().bytes.is_empty());

        // Valid payload is captured.
        on_pty_write_trampoline(ptr::null_mut(), userdata, b"ok".as_ptr(), 2);
        assert_eq!(buf.borrow().bytes, b"ok");
    }

    #[test]
    fn encode_with_retry_grows_on_out_of_space() {
        let payload = vec![b'z'; ENCODE_STACK_BUF_LEN + 37];
        let mut calls = 0usize;
        let encoded = encode_with_retry(|buf, written| {
            calls += 1;
            *written = payload.len();
            if buf.len() < payload.len() {
                ffi::GHOSTTY_OUT_OF_SPACE
            } else {
                buf[..payload.len()].copy_from_slice(&payload);
                ffi::GHOSTTY_SUCCESS
            }
        })
        .expect("retry succeeds with dynamically sized buffer");
        assert_eq!(calls, 2);
        assert_eq!(encoded, payload);
    }

    #[test]
    fn decode_codepoints_replaces_invalid_scalars_with_fffd() {
        assert_eq!(
            decode_codepoints(&[u32::from('A'), 0xD800, 0x110000, u32::from('Z')]),
            "A\u{FFFD}\u{FFFD}Z"
        );
    }

    #[test]
    fn encode_key_respects_application_cursor_mode() {
        let mut e = engine(10, 40);
        let up = KeyEvent {
            key: Key::Up,
            mods: KeyModifiers::default(),
        };
        assert_eq!(e.encode_key(&up), b"\x1b[A");
        feed_test(&mut e, b"\x1b[?1h");
        assert_eq!(e.encode_key(&up), b"\x1bOA");
        feed_test(&mut e, b"\x1b[?1l");
        assert_eq!(e.encode_key(&up), b"\x1b[A");
    }

    #[test]
    fn style_flags_palette_and_curly_underline_decode_accurately() {
        let mut e = engine(4, 20);
        // Dim (2) + curly underline (4:3) + blink (5) + hidden (8) + strikethrough (9)
        // + 256-color palette fg (196) + 256-color palette bg (21).
        feed_test(&mut e, b"\x1b[2;4:3;5;8;9;38;5;196;48;5;21mQ\x1b[0m");
        let snap = e.snapshot(0);
        let cell = cell_at(&snap, 0, 0);
        assert_eq!(cell.grapheme, "Q");
        assert!(cell.attrs.dim());
        assert!(cell.attrs.underline());
        assert!(cell.attrs.blink());
        assert!(cell.attrs.hidden());
        assert!(cell.attrs.strikethrough());
        assert_eq!(cell.fg, Color::Palette(196));
        assert_eq!(cell.bg, Color::Palette(21));
    }

    #[test]
    fn zero_dimension_terminal_init_returns_error() {
        assert!(
            LibghosttyEngine::new(
                TerminalSize { rows: 0, cols: 80 },
                TerminalOptions::default()
            )
            .is_err()
        );
        assert!(
            LibghosttyEngine::new(
                TerminalSize { rows: 24, cols: 0 },
                TerminalOptions::default()
            )
            .is_err()
        );
    }
}
