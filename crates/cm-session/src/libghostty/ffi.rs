//! Minimal, strictly-typed Rust FFI declarations for Ghostty's stable
//! `libghostty-vt` `vt-1.1.0` C ABI (`GHOSTTY_VT_1.0`).
//!
//! Only the subset of types, constants, and functions exercised by ConMan's
//! [`LibghosttyEngine`](super::LibghosttyEngine) adapter is declared here.
//! Every struct/union layout, field offset, enum constant, and extern function
//! prototype is verified against the built `ghostty/vt.h` headers via C11
//! `_Static_assert` in [`super::tests`].

#![allow(unsafe_code)]

use std::ffi::{c_int, c_void};

// ── Opaque handle types ────────────────────────────────────────────────────

#[repr(C)]
pub(super) struct GhosttyAllocator {
    _private: [u8; 0],
}

#[repr(C)]
pub(super) struct GhosttyTerminalImpl {
    _private: [u8; 0],
}
pub(super) type GhosttyTerminal = *mut GhosttyTerminalImpl;

#[repr(C)]
pub(super) struct GhosttyKeyEventImpl {
    _private: [u8; 0],
}
pub(super) type GhosttyKeyEvent = *mut GhosttyKeyEventImpl;

#[repr(C)]
pub(super) struct GhosttyKeyEncoderImpl {
    _private: [u8; 0],
}
pub(super) type GhosttyKeyEncoder = *mut GhosttyKeyEncoderImpl;

#[repr(C)]
pub(super) struct GhosttyMouseEventImpl {
    _private: [u8; 0],
}
pub(super) type GhosttyMouseEvent = *mut GhosttyMouseEventImpl;

#[repr(C)]
pub(super) struct GhosttyMouseEncoderImpl {
    _private: [u8; 0],
}
pub(super) type GhosttyMouseEncoder = *mut GhosttyMouseEncoderImpl;

// ── Core result & string types (types.h) ───────────────────────────────────

pub(super) type GhosttyResult = c_int;
pub(super) const GHOSTTY_SUCCESS: GhosttyResult = 0;
pub(super) const GHOSTTY_OUT_OF_SPACE: GhosttyResult = -3;

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct GhosttyString {
    pub(super) ptr: *const u8,
    pub(super) len: usize,
}

// ── Colors & cell styles (color.h, style.h) ────────────────────────────────

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub(super) struct GhosttyColorRgb {
    pub(super) r: u8,
    pub(super) g: u8,
    pub(super) b: u8,
}

pub(super) type GhosttyColorPaletteIndex = u8;

pub(super) const GHOSTTY_STYLE_COLOR_NONE: u8 = 0;
pub(super) const GHOSTTY_STYLE_COLOR_PALETTE: u8 = 1;
pub(super) const GHOSTTY_STYLE_COLOR_RGB: u8 = 2;

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) union GhosttyStyleColorValue {
    pub(super) palette: GhosttyColorPaletteIndex,
    pub(super) rgb: GhosttyColorRgb,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct GhosttyStyleColor {
    pub(super) tag: u8,
    pub(super) value: GhosttyStyleColorValue,
}

pub(super) type GhosttyStyleFlags = u16;
pub(super) const GHOSTTY_STYLE_FLAG_BOLD: GhosttyStyleFlags = 1 << 0;
pub(super) const GHOSTTY_STYLE_FLAG_ITALIC: GhosttyStyleFlags = 1 << 1;
pub(super) const GHOSTTY_STYLE_FLAG_FAINT: GhosttyStyleFlags = 1 << 2;
pub(super) const GHOSTTY_STYLE_FLAG_BLINK: GhosttyStyleFlags = 1 << 3;
pub(super) const GHOSTTY_STYLE_FLAG_INVERSE: GhosttyStyleFlags = 1 << 4;
pub(super) const GHOSTTY_STYLE_FLAG_INVISIBLE: GhosttyStyleFlags = 1 << 5;
pub(super) const GHOSTTY_STYLE_FLAG_STRIKETHROUGH: GhosttyStyleFlags = 1 << 6;
pub(super) const GHOSTTY_STYLE_UNDERLINE_SHIFT: u32 = 8;
pub(super) const GHOSTTY_STYLE_UNDERLINE_MASK: GhosttyStyleFlags =
    0x7 << GHOSTTY_STYLE_UNDERLINE_SHIFT;

pub(super) const GHOSTTY_SGR_UNDERLINE_NONE: c_int = 0;

/// Fixed 16-byte terminal cell style (`style.h`).
#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct GhosttyStyle {
    pub(super) fg_color: GhosttyStyleColor,
    pub(super) bg_color: GhosttyStyleColor,
    pub(super) underline_color: GhosttyStyleColor,
    pub(super) flags: GhosttyStyleFlags,
    pub(super) reserved: u16,
}

// ── Grid coordinates, references, and cells (point.h, grid_ref.h, screen.h) ─

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub(super) struct GhosttyPointCoordinate {
    pub(super) x: u16,
    pub(super) y: u32,
}

pub(super) type GhosttyPointTag = c_int;
pub(super) const GHOSTTY_POINT_TAG_ACTIVE: GhosttyPointTag = 0;
pub(super) const GHOSTTY_POINT_TAG_SCREEN: GhosttyPointTag = 2;

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) union GhosttyPointValue {
    pub(super) coordinate: GhosttyPointCoordinate,
    pub(super) _padding: [u64; 2],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct GhosttyPoint {
    pub(super) tag: GhosttyPointTag,
    pub(super) value: GhosttyPointValue,
}

impl GhosttyPoint {
    pub(super) fn active(x: u16, y: u32) -> Self {
        Self::with_coordinate(GHOSTTY_POINT_TAG_ACTIVE, x, y)
    }

    pub(super) fn screen(x: u16, y: u32) -> Self {
        Self::with_coordinate(GHOSTTY_POINT_TAG_SCREEN, x, y)
    }

    fn with_coordinate(tag: GhosttyPointTag, x: u16, y: u32) -> Self {
        // Zero-initialize the full 16-byte union padding before writing the
        // coordinate variant so no uninitialized bytes cross the C ABI.
        let mut value = GhosttyPointValue { _padding: [0; 2] };
        value.coordinate = GhosttyPointCoordinate { x, y };
        Self { tag, value }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct GhosttyGridRef {
    pub(super) node: *mut c_void,
    pub(super) x: u16,
    pub(super) y: u16,
}

pub(super) type GhosttyCell = u64;

pub(super) type GhosttyCellWide = c_int;
pub(super) const GHOSTTY_CELL_WIDE_NARROW: GhosttyCellWide = 0;
pub(super) const GHOSTTY_CELL_WIDE_WIDE: GhosttyCellWide = 1;
pub(super) const GHOSTTY_CELL_WIDE_SPACER_TAIL: GhosttyCellWide = 2;
pub(super) const GHOSTTY_CELL_WIDE_SPACER_HEAD: GhosttyCellWide = 3;

pub(super) type GhosttyCellData = c_int;
pub(super) const GHOSTTY_CELL_DATA_WIDE: GhosttyCellData = 3;

// ── Modes & terminal options/queries (modes.h, terminal.h) ─────────────────

pub(super) type GhosttyMode = u16;

pub(super) const fn ghostty_mode_new(value: u16, ansi: bool) -> GhosttyMode {
    (value & 0x7FFF) | ((ansi as u16) << 15)
}

pub(super) const GHOSTTY_MODE_BRACKETED_PASTE: GhosttyMode = ghostty_mode_new(2004, false);

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct GhosttyTerminalModeConfig {
    pub(super) mode: GhosttyMode,
    pub(super) value: bool,
}

pub(super) type GhosttyTerminalWritePtyFn =
    extern "C" fn(terminal: GhosttyTerminal, userdata: *mut c_void, data: *const u8, len: usize);

pub(super) type GhosttyTerminalOption = c_int;
pub(super) const GHOSTTY_TERMINAL_OPT_USERDATA: GhosttyTerminalOption = 1;
pub(super) const GHOSTTY_TERMINAL_OPT_WRITE_PTY: GhosttyTerminalOption = 2;
pub(super) const GHOSTTY_TERMINAL_OPT_SCROLLBACK_MAX_BYTES: GhosttyTerminalOption = 28;
pub(super) const GHOSTTY_TERMINAL_OPT_SCROLLBACK_MAX_LINES: GhosttyTerminalOption = 29;

pub(super) type GhosttyTerminalData = c_int;
pub(super) const GHOSTTY_TERMINAL_DATA_CURSOR_X: GhosttyTerminalData = 3;
pub(super) const GHOSTTY_TERMINAL_DATA_CURSOR_Y: GhosttyTerminalData = 4;
pub(super) const GHOSTTY_TERMINAL_DATA_CURSOR_VISIBLE: GhosttyTerminalData = 7;
pub(super) const GHOSTTY_TERMINAL_DATA_MOUSE_TRACKING: GhosttyTerminalData = 11;
pub(super) const GHOSTTY_TERMINAL_DATA_TOTAL_ROWS: GhosttyTerminalData = 14;
pub(super) const GHOSTTY_TERMINAL_DATA_SCROLLBACK_ROWS: GhosttyTerminalData = 15;
pub(super) const GHOSTTY_TERMINAL_DATA_MODE: GhosttyTerminalData = 37;

// ── Key encoding (key/event.h, key/encoder.h) ──────────────────────────────

pub(super) type GhosttyMods = u16;
pub(super) const GHOSTTY_MODS_SHIFT: GhosttyMods = 1 << 0;
pub(super) const GHOSTTY_MODS_CTRL: GhosttyMods = 1 << 1;
pub(super) const GHOSTTY_MODS_ALT: GhosttyMods = 1 << 2;
pub(super) const GHOSTTY_MODS_SUPER: GhosttyMods = 1 << 3;

pub(super) type GhosttyKeyAction = c_int;
pub(super) const GHOSTTY_KEY_ACTION_PRESS: GhosttyKeyAction = 1;

pub(super) type GhosttyKey = c_int;
pub(super) const GHOSTTY_KEY_UNIDENTIFIED: GhosttyKey = 0;
pub(super) const GHOSTTY_KEY_DIGIT_0: GhosttyKey = 6;
pub(super) const GHOSTTY_KEY_DIGIT_1: GhosttyKey = 7;
pub(super) const GHOSTTY_KEY_DIGIT_2: GhosttyKey = 8;
pub(super) const GHOSTTY_KEY_DIGIT_3: GhosttyKey = 9;
pub(super) const GHOSTTY_KEY_DIGIT_4: GhosttyKey = 10;
pub(super) const GHOSTTY_KEY_DIGIT_5: GhosttyKey = 11;
pub(super) const GHOSTTY_KEY_DIGIT_6: GhosttyKey = 12;
pub(super) const GHOSTTY_KEY_DIGIT_7: GhosttyKey = 13;
pub(super) const GHOSTTY_KEY_DIGIT_8: GhosttyKey = 14;
pub(super) const GHOSTTY_KEY_DIGIT_9: GhosttyKey = 15;
pub(super) const GHOSTTY_KEY_A: GhosttyKey = 20;
pub(super) const GHOSTTY_KEY_B: GhosttyKey = 21;
pub(super) const GHOSTTY_KEY_C: GhosttyKey = 22;
pub(super) const GHOSTTY_KEY_D: GhosttyKey = 23;
pub(super) const GHOSTTY_KEY_E: GhosttyKey = 24;
pub(super) const GHOSTTY_KEY_F: GhosttyKey = 25;
pub(super) const GHOSTTY_KEY_G: GhosttyKey = 26;
pub(super) const GHOSTTY_KEY_H: GhosttyKey = 27;
pub(super) const GHOSTTY_KEY_I: GhosttyKey = 28;
pub(super) const GHOSTTY_KEY_J: GhosttyKey = 29;
pub(super) const GHOSTTY_KEY_K: GhosttyKey = 30;
pub(super) const GHOSTTY_KEY_L: GhosttyKey = 31;
pub(super) const GHOSTTY_KEY_M: GhosttyKey = 32;
pub(super) const GHOSTTY_KEY_N: GhosttyKey = 33;
pub(super) const GHOSTTY_KEY_O: GhosttyKey = 34;
pub(super) const GHOSTTY_KEY_P: GhosttyKey = 35;
pub(super) const GHOSTTY_KEY_Q: GhosttyKey = 36;
pub(super) const GHOSTTY_KEY_R: GhosttyKey = 37;
pub(super) const GHOSTTY_KEY_S: GhosttyKey = 38;
pub(super) const GHOSTTY_KEY_T: GhosttyKey = 39;
pub(super) const GHOSTTY_KEY_U: GhosttyKey = 40;
pub(super) const GHOSTTY_KEY_V: GhosttyKey = 41;
pub(super) const GHOSTTY_KEY_W: GhosttyKey = 42;
pub(super) const GHOSTTY_KEY_X: GhosttyKey = 43;
pub(super) const GHOSTTY_KEY_Y: GhosttyKey = 44;
pub(super) const GHOSTTY_KEY_Z: GhosttyKey = 45;
pub(super) const GHOSTTY_KEY_BACKSPACE: GhosttyKey = 53;
pub(super) const GHOSTTY_KEY_ENTER: GhosttyKey = 58;
pub(super) const GHOSTTY_KEY_TAB: GhosttyKey = 64;
pub(super) const GHOSTTY_KEY_DELETE: GhosttyKey = 68;
pub(super) const GHOSTTY_KEY_END: GhosttyKey = 69;
pub(super) const GHOSTTY_KEY_HOME: GhosttyKey = 71;
pub(super) const GHOSTTY_KEY_INSERT: GhosttyKey = 72;
pub(super) const GHOSTTY_KEY_PAGE_DOWN: GhosttyKey = 73;
pub(super) const GHOSTTY_KEY_PAGE_UP: GhosttyKey = 74;
pub(super) const GHOSTTY_KEY_ARROW_DOWN: GhosttyKey = 75;
pub(super) const GHOSTTY_KEY_ARROW_LEFT: GhosttyKey = 76;
pub(super) const GHOSTTY_KEY_ARROW_RIGHT: GhosttyKey = 77;
pub(super) const GHOSTTY_KEY_ARROW_UP: GhosttyKey = 78;
pub(super) const GHOSTTY_KEY_ESCAPE: GhosttyKey = 120;
pub(super) const GHOSTTY_KEY_F1: GhosttyKey = 121;
pub(super) const GHOSTTY_KEY_F2: GhosttyKey = 122;
pub(super) const GHOSTTY_KEY_F3: GhosttyKey = 123;
pub(super) const GHOSTTY_KEY_F4: GhosttyKey = 124;
pub(super) const GHOSTTY_KEY_F5: GhosttyKey = 125;
pub(super) const GHOSTTY_KEY_F6: GhosttyKey = 126;
pub(super) const GHOSTTY_KEY_F7: GhosttyKey = 127;
pub(super) const GHOSTTY_KEY_F8: GhosttyKey = 128;
pub(super) const GHOSTTY_KEY_F9: GhosttyKey = 129;
pub(super) const GHOSTTY_KEY_F10: GhosttyKey = 130;
pub(super) const GHOSTTY_KEY_F11: GhosttyKey = 131;
pub(super) const GHOSTTY_KEY_F12: GhosttyKey = 132;

// ── Mouse encoding (mouse/event.h, mouse/encoder.h) ────────────────────────

pub(super) type GhosttyMouseAction = c_int;
pub(super) const GHOSTTY_MOUSE_ACTION_PRESS: GhosttyMouseAction = 0;
pub(super) const GHOSTTY_MOUSE_ACTION_RELEASE: GhosttyMouseAction = 1;
pub(super) const GHOSTTY_MOUSE_ACTION_MOTION: GhosttyMouseAction = 2;

pub(super) type GhosttyMouseButton = c_int;
pub(super) const GHOSTTY_MOUSE_BUTTON_LEFT: GhosttyMouseButton = 1;
pub(super) const GHOSTTY_MOUSE_BUTTON_RIGHT: GhosttyMouseButton = 2;
pub(super) const GHOSTTY_MOUSE_BUTTON_MIDDLE: GhosttyMouseButton = 3;
pub(super) const GHOSTTY_MOUSE_BUTTON_FOUR: GhosttyMouseButton = 4;
pub(super) const GHOSTTY_MOUSE_BUTTON_FIVE: GhosttyMouseButton = 5;

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct GhosttyMousePosition {
    pub(super) x: f32,
    pub(super) y: f32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct GhosttyMouseEncoderSize {
    pub(super) size: usize,
    pub(super) screen_width: u32,
    pub(super) screen_height: u32,
    pub(super) cell_width: u32,
    pub(super) cell_height: u32,
    pub(super) padding_top: u32,
    pub(super) padding_bottom: u32,
    pub(super) padding_right: u32,
    pub(super) padding_left: u32,
}

pub(super) type GhosttyMouseEncoderOption = c_int;
pub(super) const GHOSTTY_MOUSE_ENCODER_OPT_SIZE: GhosttyMouseEncoderOption = 3;

// ── C ABI functions (33 functions) ─────────────────────────────────────────

unsafe extern "C" {
    // terminal.h
    pub(super) fn ghostty_terminal_new(
        allocator: *const GhosttyAllocator,
        terminal: *mut GhosttyTerminal,
        cols: u16,
        rows: u16,
    ) -> GhosttyResult;
    pub(super) fn ghostty_terminal_free(terminal: GhosttyTerminal);
    pub(super) fn ghostty_terminal_resize(
        terminal: GhosttyTerminal,
        cols: u16,
        rows: u16,
        cell_width_px: u32,
        cell_height_px: u32,
    ) -> GhosttyResult;
    pub(super) fn ghostty_terminal_set(
        terminal: GhosttyTerminal,
        option: GhosttyTerminalOption,
        value: *const c_void,
    ) -> GhosttyResult;
    pub(super) fn ghostty_terminal_vt_write(terminal: GhosttyTerminal, data: *const u8, len: usize);
    pub(super) fn ghostty_terminal_get(
        terminal: GhosttyTerminal,
        data: GhosttyTerminalData,
        out: *mut c_void,
    ) -> GhosttyResult;
    pub(super) fn ghostty_terminal_grid_ref(
        terminal: GhosttyTerminal,
        point: GhosttyPoint,
        out_ref: *mut GhosttyGridRef,
    ) -> GhosttyResult;

    // grid_ref.h
    pub(super) fn ghostty_grid_ref_cell(
        r: *const GhosttyGridRef,
        out_cell: *mut GhosttyCell,
    ) -> GhosttyResult;
    pub(super) fn ghostty_grid_ref_graphemes(
        r: *const GhosttyGridRef,
        buf: *mut u32,
        buf_len: usize,
        out_written: *mut usize,
    ) -> GhosttyResult;
    pub(super) fn ghostty_grid_ref_style(
        r: *const GhosttyGridRef,
        out_style: *mut GhosttyStyle,
    ) -> GhosttyResult;

    // screen.h
    pub(super) fn ghostty_cell_get(
        cell: GhosttyCell,
        data: GhosttyCellData,
        out: *mut c_void,
    ) -> GhosttyResult;

    // key/event.h
    pub(super) fn ghostty_key_event_new(
        allocator: *const GhosttyAllocator,
        event: *mut GhosttyKeyEvent,
    ) -> GhosttyResult;
    pub(super) fn ghostty_key_event_free(event: GhosttyKeyEvent);
    pub(super) fn ghostty_key_event_set_action(
        event: GhosttyKeyEvent,
        action: GhosttyKeyAction,
    ) -> GhosttyResult;
    pub(super) fn ghostty_key_event_set_key(
        event: GhosttyKeyEvent,
        key: GhosttyKey,
    ) -> GhosttyResult;
    pub(super) fn ghostty_key_event_set_mods(
        event: GhosttyKeyEvent,
        mods: GhosttyMods,
    ) -> GhosttyResult;
    pub(super) fn ghostty_key_event_set_utf8(
        event: GhosttyKeyEvent,
        utf8: GhosttyString,
    ) -> GhosttyResult;
    pub(super) fn ghostty_key_event_set_unshifted_codepoint(
        event: GhosttyKeyEvent,
        codepoint: u32,
    ) -> GhosttyResult;

    // key/encoder.h
    pub(super) fn ghostty_key_encoder_new(
        allocator: *const GhosttyAllocator,
        encoder: *mut GhosttyKeyEncoder,
    ) -> GhosttyResult;
    pub(super) fn ghostty_key_encoder_free(encoder: GhosttyKeyEncoder);
    pub(super) fn ghostty_key_encoder_set_from_terminal(
        encoder: GhosttyKeyEncoder,
        terminal: GhosttyTerminal,
    ) -> GhosttyResult;
    pub(super) fn ghostty_key_encoder_encode(
        encoder: GhosttyKeyEncoder,
        event: GhosttyKeyEvent,
        buf: *mut u8,
        buf_len: usize,
        out_written: *mut usize,
    ) -> GhosttyResult;

    // mouse/event.h
    pub(super) fn ghostty_mouse_event_new(
        allocator: *const GhosttyAllocator,
        event: *mut GhosttyMouseEvent,
    ) -> GhosttyResult;
    pub(super) fn ghostty_mouse_event_free(event: GhosttyMouseEvent);
    pub(super) fn ghostty_mouse_event_set_action(
        event: GhosttyMouseEvent,
        action: GhosttyMouseAction,
    ) -> GhosttyResult;
    pub(super) fn ghostty_mouse_event_set_button(
        event: GhosttyMouseEvent,
        button: GhosttyMouseButton,
    ) -> GhosttyResult;
    pub(super) fn ghostty_mouse_event_set_mods(
        event: GhosttyMouseEvent,
        mods: GhosttyMods,
    ) -> GhosttyResult;
    pub(super) fn ghostty_mouse_event_set_position(
        event: GhosttyMouseEvent,
        position: GhosttyMousePosition,
    ) -> GhosttyResult;

    // mouse/encoder.h
    pub(super) fn ghostty_mouse_encoder_new(
        allocator: *const GhosttyAllocator,
        encoder: *mut GhosttyMouseEncoder,
    ) -> GhosttyResult;
    pub(super) fn ghostty_mouse_encoder_free(encoder: GhosttyMouseEncoder);
    pub(super) fn ghostty_mouse_encoder_set(
        encoder: GhosttyMouseEncoder,
        option: GhosttyMouseEncoderOption,
        value: *const c_void,
    ) -> GhosttyResult;
    pub(super) fn ghostty_mouse_encoder_set_from_terminal(
        encoder: GhosttyMouseEncoder,
        terminal: GhosttyTerminal,
    ) -> GhosttyResult;
    pub(super) fn ghostty_mouse_encoder_encode(
        encoder: GhosttyMouseEncoder,
        event: GhosttyMouseEvent,
        buf: *mut u8,
        buf_len: usize,
        out_written: *mut usize,
    ) -> GhosttyResult;
}
