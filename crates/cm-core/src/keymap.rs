//! Platform-neutral, validated keyboard shortcut model (`Keymap`).
//!
//! Stores the closed 24-action [`ShortcutId`] set, canonical [`KeyChord`]
//! parsing/serialization, safe-chord validation, conflict formatting, and the
//! two-pass swap-safe loader used by `SettingsService::load_with_warnings`.
//! Zero Slint types, zero heap allocations inside [`KeyChord`], and 100%
//! `wasm32-unknown-unknown` compatible.

use std::fmt::{Display, Formatter};
use std::ops::{BitOr, BitOrAssign};
use std::str::FromStr;

/// Canonical value serialized in `conman.ini` when an optional shortcut is
/// explicitly unbound.
pub const UNBOUND_VALUE: &str = "none";

/// Dispatch scope of a configurable shortcut action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ShortcutScope {
    /// Active from any focus context (unless a blocking modal is open).
    Global,
    /// Tab navigation shortcuts (`NextTab`, `PrevTab`, `JumpToHome`).
    TabNavigation,
    /// Available both on shell chrome (Home/Settings) and active sessions.
    ShellAndSession,
    /// Active on terminal and RDP sessions (and safe no-op on Home).
    Session,
    /// Pane focus/resize/zoom spatial actions; yield to focused text inputs.
    PaneSpatial,
    /// Terminal-only actions (never intercepted on RDP sessions).
    TerminalOnly,
}

/// Closed set of 24 configurable single-chord shortcut actions.
///
/// Indexed tab jumping (`Ctrl+1` through `Ctrl+9`) remains a fixed,
/// non-rebindable family reserved by safe-chord validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(u8)]
pub enum ShortcutId {
    CommandPalette = 0,
    OpenSettings = 1,
    NextTab = 2,
    PrevTab = 3,
    JumpToHome = 4,
    NewTab = 5,
    ToggleSidePanel = 6,
    SplitRight = 7,
    SplitDown = 8,
    ClosePane = 9,
    DetachPane = 10,
    BroadcastInput = 11,
    ZoomPane = 12,
    FocusPaneLeft = 13,
    FocusPaneRight = 14,
    FocusPaneUp = 15,
    FocusPaneDown = 16,
    ResizePaneLeft = 17,
    ResizePaneRight = 18,
    ResizePaneUp = 19,
    ResizePaneDown = 20,
    FindInTerminal = 21,
    CopySelection = 22,
    Paste = 23,
}

impl ShortcutId {
    /// Number of configurable shortcut actions.
    pub const COUNT: usize = 24;

    /// Canonical order matching the frozen architecture specification.
    pub const ALL: [Self; Self::COUNT] = [
        Self::CommandPalette,
        Self::OpenSettings,
        Self::NextTab,
        Self::PrevTab,
        Self::JumpToHome,
        Self::NewTab,
        Self::ToggleSidePanel,
        Self::SplitRight,
        Self::SplitDown,
        Self::ClosePane,
        Self::DetachPane,
        Self::BroadcastInput,
        Self::ZoomPane,
        Self::FocusPaneLeft,
        Self::FocusPaneRight,
        Self::FocusPaneUp,
        Self::FocusPaneDown,
        Self::ResizePaneLeft,
        Self::ResizePaneRight,
        Self::ResizePaneUp,
        Self::ResizePaneDown,
        Self::FindInTerminal,
        Self::CopySelection,
        Self::Paste,
    ];

    /// Dense array index in `0..Self::COUNT`.
    #[must_use]
    pub const fn index(self) -> usize {
        self as usize
    }

    /// Convert a dense index in `0..Self::COUNT` back into a [`ShortcutId`].
    #[must_use]
    pub const fn from_index(index: usize) -> Option<Self> {
        if index < Self::COUNT {
            Some(Self::ALL[index])
        } else {
            None
        }
    }

    /// Flat hyphenated key used in `conman.ini`.
    #[must_use]
    pub const fn config_key(self) -> &'static str {
        match self {
            Self::CommandPalette => "shortcut-command-palette",
            Self::OpenSettings => "shortcut-open-settings",
            Self::NextTab => "shortcut-next-tab",
            Self::PrevTab => "shortcut-prev-tab",
            Self::JumpToHome => "shortcut-jump-to-home",
            Self::NewTab => "shortcut-new-tab",
            Self::ToggleSidePanel => "shortcut-toggle-side-panel",
            Self::SplitRight => "shortcut-split-right",
            Self::SplitDown => "shortcut-split-down",
            Self::ClosePane => "shortcut-close-pane",
            Self::DetachPane => "shortcut-detach-pane",
            Self::BroadcastInput => "shortcut-broadcast-input",
            Self::ZoomPane => "shortcut-zoom-pane",
            Self::FocusPaneLeft => "shortcut-focus-pane-left",
            Self::FocusPaneRight => "shortcut-focus-pane-right",
            Self::FocusPaneUp => "shortcut-focus-pane-up",
            Self::FocusPaneDown => "shortcut-focus-pane-down",
            Self::ResizePaneLeft => "shortcut-resize-pane-left",
            Self::ResizePaneRight => "shortcut-resize-pane-right",
            Self::ResizePaneUp => "shortcut-resize-pane-up",
            Self::ResizePaneDown => "shortcut-resize-pane-down",
            Self::FindInTerminal => "shortcut-find-in-terminal",
            Self::CopySelection => "shortcut-copy-selection",
            Self::Paste => "shortcut-paste",
        }
    }

    /// Human-readable action label matching Settings and conflict messages.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::CommandPalette => "Open command palette",
            Self::OpenSettings => "Open settings",
            Self::NextTab => "Switch to next tab",
            Self::PrevTab => "Switch to previous tab",
            Self::JumpToHome => "Jump to Home",
            Self::NewTab => "Open new local tab",
            Self::ToggleSidePanel => "Toggle the side panel",
            Self::SplitRight => "Split right",
            Self::SplitDown => "Split down",
            Self::ClosePane => "Close focused pane",
            Self::DetachPane => "Detach session (keep alive)",
            Self::BroadcastInput => "Toggle broadcast to all panes",
            Self::ZoomPane => "Zoom focused pane",
            Self::FocusPaneLeft => "Focus pane left",
            Self::FocusPaneRight => "Focus pane right",
            Self::FocusPaneUp => "Focus pane up",
            Self::FocusPaneDown => "Focus pane down",
            Self::ResizePaneLeft => "Resize pane left",
            Self::ResizePaneRight => "Resize pane right",
            Self::ResizePaneUp => "Resize pane up",
            Self::ResizePaneDown => "Resize pane down",
            Self::FindInTerminal => "Find in terminal",
            Self::CopySelection => "Copy selection",
            Self::Paste => "Paste",
        }
    }

    /// Only [`Self::CommandPalette`] and [`Self::OpenSettings`] are essential
    /// and cannot be unbound (`"none"`). Both may still be rebound or reset.
    #[must_use]
    pub const fn is_essential(self) -> bool {
        matches!(self, Self::CommandPalette | Self::OpenSettings)
    }

    /// Dispatch scope of this shortcut action.
    #[must_use]
    pub const fn scope(self) -> ShortcutScope {
        match self {
            Self::CommandPalette | Self::OpenSettings => ShortcutScope::Global,
            Self::NextTab | Self::PrevTab | Self::JumpToHome => ShortcutScope::TabNavigation,
            Self::NewTab | Self::ToggleSidePanel => ShortcutScope::ShellAndSession,
            Self::SplitRight
            | Self::SplitDown
            | Self::ClosePane
            | Self::DetachPane
            | Self::BroadcastInput
            | Self::FindInTerminal => ShortcutScope::Session,
            Self::ZoomPane
            | Self::FocusPaneLeft
            | Self::FocusPaneRight
            | Self::FocusPaneUp
            | Self::FocusPaneDown
            | Self::ResizePaneLeft
            | Self::ResizePaneRight
            | Self::ResizePaneUp
            | Self::ResizePaneDown => ShortcutScope::PaneSpatial,
            Self::CopySelection | Self::Paste => ShortcutScope::TerminalOnly,
        }
    }

    /// Built-in default [`KeyChord`] for this action.
    #[must_use]
    pub const fn default_chord(self) -> KeyChord {
        const C: ModifierFlags = ModifierFlags::CTRL;
        const CS: ModifierFlags = ModifierFlags::CTRL.union(ModifierFlags::SHIFT);
        const CSA: ModifierFlags = ModifierFlags::CTRL
            .union(ModifierFlags::SHIFT)
            .union(ModifierFlags::ALT);
        match self {
            Self::CommandPalette => KeyChord::new(C, KeyToken::K),
            Self::OpenSettings => KeyChord::new(C, KeyToken::Comma),
            Self::NextTab => KeyChord::new(C, KeyToken::Tab),
            Self::PrevTab => KeyChord::new(CS, KeyToken::Tab),
            Self::JumpToHome => KeyChord::new(C, KeyToken::Digit0),
            Self::NewTab => KeyChord::new(CS, KeyToken::T),
            Self::ToggleSidePanel => KeyChord::new(CS, KeyToken::E),
            Self::SplitRight => KeyChord::new(CS, KeyToken::Backslash),
            Self::SplitDown => KeyChord::new(CS, KeyToken::Minus),
            Self::ClosePane => KeyChord::new(CS, KeyToken::W),
            Self::DetachPane => KeyChord::new(CS, KeyToken::D),
            Self::BroadcastInput => KeyChord::new(CS, KeyToken::B),
            Self::ZoomPane => KeyChord::new(CS, KeyToken::Enter),
            Self::FocusPaneLeft => KeyChord::new(CS, KeyToken::Left),
            Self::FocusPaneRight => KeyChord::new(CS, KeyToken::Right),
            Self::FocusPaneUp => KeyChord::new(CS, KeyToken::Up),
            Self::FocusPaneDown => KeyChord::new(CS, KeyToken::Down),
            Self::ResizePaneLeft => KeyChord::new(CSA, KeyToken::Left),
            Self::ResizePaneRight => KeyChord::new(CSA, KeyToken::Right),
            Self::ResizePaneUp => KeyChord::new(CSA, KeyToken::Up),
            Self::ResizePaneDown => KeyChord::new(CSA, KeyToken::Down),
            Self::FindInTerminal => KeyChord::new(CS, KeyToken::F),
            Self::CopySelection => KeyChord::new(CS, KeyToken::C),
            Self::Paste => KeyChord::new(CS, KeyToken::V),
        }
    }
}

/// Bitmask of bindable shortcut modifiers (`Meta`/`Super` is intentionally
/// excluded because OS window managers reserve it).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct ModifierFlags(u8);

impl ModifierFlags {
    pub const NONE: Self = Self(0);
    pub const CTRL: Self = Self(1 << 0);
    pub const SHIFT: Self = Self(1 << 1);
    pub const ALT: Self = Self(1 << 2);
    const ALL_MASK: u8 = Self::CTRL.0 | Self::SHIFT.0 | Self::ALT.0;

    /// Raw modifier bitmask (`CTRL = 1`, `SHIFT = 2`, `ALT = 4`).
    #[must_use]
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// Construct flags keeping only recognized bindable modifier bits.
    #[must_use]
    pub const fn from_bits_truncate(bits: u8) -> Self {
        Self(bits & Self::ALL_MASK)
    }

    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    #[must_use]
    pub const fn without(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }

    #[must_use]
    pub const fn ctrl(self) -> bool {
        self.contains(Self::CTRL)
    }

    #[must_use]
    pub const fn shift(self) -> bool {
        self.contains(Self::SHIFT)
    }

    #[must_use]
    pub const fn alt(self) -> bool {
        self.contains(Self::ALT)
    }
}

impl BitOr for ModifierFlags {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        self.union(rhs)
    }
}

impl BitOrAssign for ModifierFlags {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

/// Closed, layout-normalized physical/logical key token.
///
/// `Escape` is deliberately excluded so `Esc` always cancels modals, overlays,
/// and shortcut recording.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(u8)]
pub enum KeyToken {
    // Letters (canonical uppercase A..Z)
    A,
    B,
    C,
    D,
    E,
    F,
    G,
    H,
    I,
    J,
    K,
    L,
    M,
    N,
    O,
    P,
    Q,
    R,
    S,
    T,
    U,
    V,
    W,
    X,
    Y,
    Z,
    // Top-row digits
    Digit0,
    Digit1,
    Digit2,
    Digit3,
    Digit4,
    Digit5,
    Digit6,
    Digit7,
    Digit8,
    Digit9,
    // US-layout printable punctuation + Space (unshifted base keys)
    Minus,
    Equal,
    BracketLeft,
    BracketRight,
    Backslash,
    Semicolon,
    Quote,
    Backquote,
    Comma,
    Period,
    Slash,
    Space,
    // Navigation & editing
    Enter,
    Tab,
    Backspace,
    Delete,
    Insert,
    Home,
    End,
    PageUp,
    PageDown,
    Up,
    Down,
    Left,
    Right,
    // Function keys
    F1,
    F2,
    F3,
    F4,
    F5,
    F6,
    F7,
    F8,
    F9,
    F10,
    F11,
    F12,
}

impl KeyToken {
    /// Total number of bindable key tokens.
    pub const COUNT: usize = 73;

    /// Every bindable [`KeyToken`] variant in declaration order.
    pub const ALL: [Self; Self::COUNT] = [
        Self::A,
        Self::B,
        Self::C,
        Self::D,
        Self::E,
        Self::F,
        Self::G,
        Self::H,
        Self::I,
        Self::J,
        Self::K,
        Self::L,
        Self::M,
        Self::N,
        Self::O,
        Self::P,
        Self::Q,
        Self::R,
        Self::S,
        Self::T,
        Self::U,
        Self::V,
        Self::W,
        Self::X,
        Self::Y,
        Self::Z,
        Self::Digit0,
        Self::Digit1,
        Self::Digit2,
        Self::Digit3,
        Self::Digit4,
        Self::Digit5,
        Self::Digit6,
        Self::Digit7,
        Self::Digit8,
        Self::Digit9,
        Self::Minus,
        Self::Equal,
        Self::BracketLeft,
        Self::BracketRight,
        Self::Backslash,
        Self::Semicolon,
        Self::Quote,
        Self::Backquote,
        Self::Comma,
        Self::Period,
        Self::Slash,
        Self::Space,
        Self::Enter,
        Self::Tab,
        Self::Backspace,
        Self::Delete,
        Self::Insert,
        Self::Home,
        Self::End,
        Self::PageUp,
        Self::PageDown,
        Self::Up,
        Self::Down,
        Self::Left,
        Self::Right,
        Self::F1,
        Self::F2,
        Self::F3,
        Self::F4,
        Self::F5,
        Self::F6,
        Self::F7,
        Self::F8,
        Self::F9,
        Self::F10,
        Self::F11,
        Self::F12,
    ];

    /// Canonical display/serialization token string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::A => "A",
            Self::B => "B",
            Self::C => "C",
            Self::D => "D",
            Self::E => "E",
            Self::F => "F",
            Self::G => "G",
            Self::H => "H",
            Self::I => "I",
            Self::J => "J",
            Self::K => "K",
            Self::L => "L",
            Self::M => "M",
            Self::N => "N",
            Self::O => "O",
            Self::P => "P",
            Self::Q => "Q",
            Self::R => "R",
            Self::S => "S",
            Self::T => "T",
            Self::U => "U",
            Self::V => "V",
            Self::W => "W",
            Self::X => "X",
            Self::Y => "Y",
            Self::Z => "Z",
            Self::Digit0 => "0",
            Self::Digit1 => "1",
            Self::Digit2 => "2",
            Self::Digit3 => "3",
            Self::Digit4 => "4",
            Self::Digit5 => "5",
            Self::Digit6 => "6",
            Self::Digit7 => "7",
            Self::Digit8 => "8",
            Self::Digit9 => "9",
            Self::Minus => "-",
            Self::Equal => "=",
            Self::BracketLeft => "[",
            Self::BracketRight => "]",
            Self::Backslash => "\\",
            Self::Semicolon => ";",
            Self::Quote => "'",
            Self::Backquote => "`",
            Self::Comma => ",",
            Self::Period => ".",
            Self::Slash => "/",
            Self::Space => "Space",
            Self::Enter => "Enter",
            Self::Tab => "Tab",
            Self::Backspace => "Backspace",
            Self::Delete => "Delete",
            Self::Insert => "Insert",
            Self::Home => "Home",
            Self::End => "End",
            Self::PageUp => "PageUp",
            Self::PageDown => "PageDown",
            Self::Up => "Up",
            Self::Down => "Down",
            Self::Left => "Left",
            Self::Right => "Right",
            Self::F1 => "F1",
            Self::F2 => "F2",
            Self::F3 => "F3",
            Self::F4 => "F4",
            Self::F5 => "F5",
            Self::F6 => "F6",
            Self::F7 => "F7",
            Self::F8 => "F8",
            Self::F9 => "F9",
            Self::F10 => "F10",
            Self::F11 => "F11",
            Self::F12 => "F12",
        }
    }

    /// Returns `true` for `F1` through `F12`.
    #[must_use]
    pub const fn is_function_key(self) -> bool {
        matches!(
            self,
            Self::F1
                | Self::F2
                | Self::F3
                | Self::F4
                | Self::F5
                | Self::F6
                | Self::F7
                | Self::F8
                | Self::F9
                | Self::F10
                | Self::F11
                | Self::F12
        )
    }

    /// Parse a single ASCII key token with optional `Shift` normalization for
    /// US-QWERTY shifted punctuation and digits.
    pub fn from_token_with_mods(token: &str, shift: bool) -> Result<Self, TokenParseError> {
        if token.len() == 1 {
            let byte = token.as_bytes()[0];
            if let Some(letter) = letter_from_ascii(byte) {
                return Ok(letter);
            }
            if let Some(digit) = digit_from_ascii(byte) {
                return Ok(digit);
            }
            if let Some(base) = shifted_us_symbol_to_base(byte) {
                return if shift {
                    Ok(base)
                } else {
                    Err(TokenParseError::ShiftedSymbolRequiresShift)
                };
            }
            if let Some(punct) = unshifted_punctuation_from_ascii(byte) {
                return Ok(punct);
            }
            return Err(TokenParseError::Unknown);
        }

        match token.to_ascii_lowercase().as_str() {
            "esc" | "escape" => Err(TokenParseError::EscapeReserved),
            "plus" => Ok(Self::Equal),
            "space" => Ok(Self::Space),
            "enter" | "return" => Ok(Self::Enter),
            "tab" => Ok(Self::Tab),
            "backspace" => Ok(Self::Backspace),
            "delete" | "del" => Ok(Self::Delete),
            "insert" | "ins" => Ok(Self::Insert),
            "home" => Ok(Self::Home),
            "end" => Ok(Self::End),
            "pageup" | "pgup" => Ok(Self::PageUp),
            "pagedown" | "pgdn" => Ok(Self::PageDown),
            "up" | "uparrow" => Ok(Self::Up),
            "down" | "downarrow" => Ok(Self::Down),
            "left" | "leftarrow" => Ok(Self::Left),
            "right" | "rightarrow" => Ok(Self::Right),
            "f1" => Ok(Self::F1),
            "f2" => Ok(Self::F2),
            "f3" => Ok(Self::F3),
            "f4" => Ok(Self::F4),
            "f5" => Ok(Self::F5),
            "f6" => Ok(Self::F6),
            "f7" => Ok(Self::F7),
            "f8" => Ok(Self::F8),
            "f9" => Ok(Self::F9),
            "f10" => Ok(Self::F10),
            "f11" => Ok(Self::F11),
            "f12" => Ok(Self::F12),
            _ => Err(TokenParseError::Unknown),
        }
    }
}

impl Display for KeyToken {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Low-level parse failure returned by [`KeyToken::from_token_with_mods`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenParseError {
    EscapeReserved,
    ShiftedSymbolRequiresShift,
    Unknown,
}

const fn letter_from_ascii(byte: u8) -> Option<KeyToken> {
    match byte.to_ascii_uppercase() {
        b'A' => Some(KeyToken::A),
        b'B' => Some(KeyToken::B),
        b'C' => Some(KeyToken::C),
        b'D' => Some(KeyToken::D),
        b'E' => Some(KeyToken::E),
        b'F' => Some(KeyToken::F),
        b'G' => Some(KeyToken::G),
        b'H' => Some(KeyToken::H),
        b'I' => Some(KeyToken::I),
        b'J' => Some(KeyToken::J),
        b'K' => Some(KeyToken::K),
        b'L' => Some(KeyToken::L),
        b'M' => Some(KeyToken::M),
        b'N' => Some(KeyToken::N),
        b'O' => Some(KeyToken::O),
        b'P' => Some(KeyToken::P),
        b'Q' => Some(KeyToken::Q),
        b'R' => Some(KeyToken::R),
        b'S' => Some(KeyToken::S),
        b'T' => Some(KeyToken::T),
        b'U' => Some(KeyToken::U),
        b'V' => Some(KeyToken::V),
        b'W' => Some(KeyToken::W),
        b'X' => Some(KeyToken::X),
        b'Y' => Some(KeyToken::Y),
        b'Z' => Some(KeyToken::Z),
        _ => None,
    }
}

const fn digit_from_ascii(byte: u8) -> Option<KeyToken> {
    match byte {
        b'0' => Some(KeyToken::Digit0),
        b'1' => Some(KeyToken::Digit1),
        b'2' => Some(KeyToken::Digit2),
        b'3' => Some(KeyToken::Digit3),
        b'4' => Some(KeyToken::Digit4),
        b'5' => Some(KeyToken::Digit5),
        b'6' => Some(KeyToken::Digit6),
        b'7' => Some(KeyToken::Digit7),
        b'8' => Some(KeyToken::Digit8),
        b'9' => Some(KeyToken::Digit9),
        _ => None,
    }
}

const fn unshifted_punctuation_from_ascii(byte: u8) -> Option<KeyToken> {
    match byte {
        b'-' => Some(KeyToken::Minus),
        b'=' => Some(KeyToken::Equal),
        b'[' => Some(KeyToken::BracketLeft),
        b']' => Some(KeyToken::BracketRight),
        b'\\' => Some(KeyToken::Backslash),
        b';' => Some(KeyToken::Semicolon),
        b'\'' => Some(KeyToken::Quote),
        b'`' => Some(KeyToken::Backquote),
        b',' => Some(KeyToken::Comma),
        b'.' => Some(KeyToken::Period),
        b'/' => Some(KeyToken::Slash),
        _ => None,
    }
}

const fn shifted_us_symbol_to_base(byte: u8) -> Option<KeyToken> {
    match byte {
        b'|' => Some(KeyToken::Backslash),
        b'_' => Some(KeyToken::Minus),
        b'+' => Some(KeyToken::Equal),
        b'<' => Some(KeyToken::Comma),
        b'>' => Some(KeyToken::Period),
        b'?' => Some(KeyToken::Slash),
        b':' => Some(KeyToken::Semicolon),
        b'"' => Some(KeyToken::Quote),
        b'{' => Some(KeyToken::BracketLeft),
        b'}' => Some(KeyToken::BracketRight),
        b'~' => Some(KeyToken::Backquote),
        b'!' => Some(KeyToken::Digit1),
        b'@' => Some(KeyToken::Digit2),
        b'#' => Some(KeyToken::Digit3),
        b'$' => Some(KeyToken::Digit4),
        b'%' => Some(KeyToken::Digit5),
        b'^' => Some(KeyToken::Digit6),
        b'&' => Some(KeyToken::Digit7),
        b'*' => Some(KeyToken::Digit8),
        b'(' => Some(KeyToken::Digit9),
        b')' => Some(KeyToken::Digit0),
        _ => None,
    }
}

/// A layout-normalized, heap-free keyboard chord (2 bytes `Copy`).
///
/// Canonical `Display` modifier order is `Ctrl` → `Shift` → `Alt`, joined with
/// `+`, followed by the canonical [`KeyToken`] name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct KeyChord {
    pub mods: ModifierFlags,
    pub key: KeyToken,
}

impl KeyChord {
    #[must_use]
    pub const fn new(mods: ModifierFlags, key: KeyToken) -> Self {
        Self { mods, key }
    }
}

impl Display for KeyChord {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        if self.mods.ctrl() {
            f.write_str("Ctrl+")?;
        }
        if self.mods.shift() {
            f.write_str("Shift+")?;
        }
        if self.mods.alt() {
            f.write_str("Alt+")?;
        }
        f.write_str(self.key.as_str())
    }
}

impl FromStr for KeyChord {
    type Err = ShortcutValidationError;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(ShortcutValidationError::Empty);
        }

        let (modifier_parts, key_token) = split_chord_parts(trimmed)?;
        let mut mods = ModifierFlags::NONE;

        for raw_mod in modifier_parts {
            let part = raw_mod.trim();
            if part.is_empty() {
                return Err(ShortcutValidationError::UnknownToken {
                    input: trimmed.to_owned(),
                    token: String::new(),
                });
            }
            let (flag, canonical_name) = match part.to_ascii_lowercase().as_str() {
                "ctrl" | "control" => (ModifierFlags::CTRL, "Ctrl"),
                "shift" => (ModifierFlags::SHIFT, "Shift"),
                "alt" => (ModifierFlags::ALT, "Alt"),
                "meta" | "super" | "win" | "cmd" | "command" => {
                    return Err(ShortcutValidationError::MetaReserved);
                }
                _ => {
                    return Err(ShortcutValidationError::UnknownToken {
                        input: trimmed.to_owned(),
                        token: part.to_owned(),
                    });
                }
            };
            if mods.contains(flag) {
                return Err(ShortcutValidationError::DuplicateModifier(canonical_name));
            }
            mods |= flag;
        }

        let key =
            KeyToken::from_token_with_mods(key_token, mods.shift()).map_err(|err| match err {
                TokenParseError::EscapeReserved => ShortcutValidationError::EscapeReserved,
                TokenParseError::ShiftedSymbolRequiresShift => {
                    ShortcutValidationError::ShiftedSymbolRequiresShift {
                        input: trimmed.to_owned(),
                        token: key_token.to_owned(),
                    }
                }
                TokenParseError::Unknown => ShortcutValidationError::UnknownToken {
                    input: trimmed.to_owned(),
                    token: key_token.to_owned(),
                },
            })?;

        Ok(Self::new(mods, key))
    }
}

fn split_chord_parts(trimmed: &str) -> Result<(Vec<&str>, &str), ShortcutValidationError> {
    if trimmed == "+" {
        return Ok((Vec::new(), "+"));
    }

    // Handle shifted '+' written literally (e.g. "Ctrl+Shift++" or "Ctrl+Shift+ +").
    if let Some(without_final_plus) = trimmed.strip_suffix('+') {
        let before_ws = without_final_plus.trim_end();
        if let Some(prefix) = before_ws.strip_suffix('+') {
            if prefix.is_empty() {
                return Err(ShortcutValidationError::UnknownToken {
                    input: trimmed.to_owned(),
                    token: String::new(),
                });
            }
            return Ok((prefix.split('+').collect(), "+"));
        }
        return Err(ShortcutValidationError::MissingKey(trimmed.to_owned()));
    }

    let mut parts: Vec<&str> = trimmed.split('+').collect();
    let Some(last) = parts.pop() else {
        return Err(ShortcutValidationError::Empty);
    };
    let key = last.trim();
    if key.is_empty() {
        return Err(ShortcutValidationError::MissingKey(trimmed.to_owned()));
    }
    Ok((parts, key))
}

/// Errors produced when parsing, validating, unbinding, or assigning shortcuts.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ShortcutValidationError {
    #[error("shortcut cannot be empty")]
    Empty,
    #[error("Escape is reserved and cannot be used in shortcuts")]
    EscapeReserved,
    #[error("Meta/Super shortcuts are reserved by the operating system")]
    MetaReserved,
    #[error("duplicate modifier `{0}` in shortcut")]
    DuplicateModifier(&'static str),
    #[error("shortcut `{0}` is missing a key")]
    MissingKey(String),
    #[error("unknown key or modifier `{token}` in shortcut `{input}`")]
    UnknownToken { input: String, token: String },
    #[error("shifted symbol `{token}` requires Shift modifier in shortcut `{input}`")]
    ShiftedSymbolRequiresShift { input: String, token: String },
    #[error("shortcut `{chord}` is reserved or unsafe: {reason}")]
    UnsafeChord {
        chord: KeyChord,
        reason: &'static str,
    },
    #[error("'{label}' is essential and cannot be unbound")]
    EssentialCannotBeUnbound { id: ShortcutId, label: &'static str },
    #[error("{chord} is already assigned to '{existing_label}'")]
    Conflict {
        chord: KeyChord,
        existing: ShortcutId,
        existing_label: &'static str,
    },
}

/// Format a configuration / CLI diagnostic for a chord collision.
#[must_use]
pub fn format_config_conflict(chord: KeyChord, existing: ShortcutId) -> String {
    format!(
        "{chord} conflicts with {} ('{}')",
        existing.config_key(),
        existing.label()
    )
}

/// Warning emitted by [`Keymap::load_from_overrides`] when a hand-edited
/// shortcut entry fails validation or conflicts with another binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeymapWarning {
    pub id: ShortcutId,
    pub value: String,
    pub message: String,
}

/// Cross-key duplicate/conflict error returned by [`Keymap::validate_overrides`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeymapConflict {
    pub id: ShortcutId,
    pub existing: ShortcutId,
    pub chord: KeyChord,
    pub message: String,
}

/// Enforce the frozen safe-chord modifier × key matrix.
pub fn validate_safe_chord(chord: KeyChord) -> Result<(), ShortcutValidationError> {
    let key = chord.key;
    let ctrl = chord.mods.ctrl();
    let shift = chord.mods.shift();
    let alt = chord.mods.alt();

    let reject = |reason: &'static str| Err(ShortcutValidationError::UnsafeChord { chord, reason });

    match (ctrl, shift, alt) {
        (false, false, false) => {
            if key.is_function_key() {
                Ok(())
            } else {
                reject("bare keys other than F1-F12 are reserved for typing and navigation")
            }
        }
        (false, true, false) => {
            if key.is_function_key() {
                Ok(())
            } else {
                reject(
                    "Shift without Ctrl/Alt is reserved except on F1-F12 (protects typing, \
                     Shift+Insert paste, scrollback paging, and focus traversal)",
                )
            }
        }
        (true, false, false) => match key {
            KeyToken::K
            | KeyToken::Digit0
            | KeyToken::Tab
            | KeyToken::PageUp
            | KeyToken::PageDown
            | KeyToken::Home
            | KeyToken::End
            | KeyToken::Up
            | KeyToken::Down
            | KeyToken::Insert
            | KeyToken::Delete
            | KeyToken::Comma
            | KeyToken::Period
            | KeyToken::Semicolon
            | KeyToken::Quote
            | KeyToken::Slash
            | KeyToken::Minus
            | KeyToken::Equal
            | KeyToken::BracketRight
            | KeyToken::Backquote => Ok(()),
            k if k.is_function_key() => Ok(()),
            KeyToken::Digit1
            | KeyToken::Digit2
            | KeyToken::Digit3
            | KeyToken::Digit4
            | KeyToken::Digit5
            | KeyToken::Digit6
            | KeyToken::Digit7
            | KeyToken::Digit8
            | KeyToken::Digit9 => reject("Ctrl+1 through Ctrl+9 are reserved for tab switching"),
            KeyToken::BracketLeft => reject("Ctrl+[ sends Escape (0x1B) in terminals"),
            KeyToken::Backslash => reject("Ctrl+\\ sends SIGQUIT (0x1C) in terminals"),
            KeyToken::Space => reject("Ctrl+Space is reserved for NUL, IME, and multiplexers"),
            KeyToken::Left | KeyToken::Right | KeyToken::Backspace => {
                reject("word navigation/deletion chords are reserved by shells and text inputs")
            }
            KeyToken::Enter => reject("Ctrl+Enter is reserved"),
            _ => reject("Ctrl+letter chords other than Ctrl+K are reserved for terminal control"),
        },
        (false, false, true) => match key {
            KeyToken::Enter
            | KeyToken::Up
            | KeyToken::Down
            | KeyToken::Left
            | KeyToken::Right
            | KeyToken::Home
            | KeyToken::End
            | KeyToken::PageUp
            | KeyToken::PageDown
            | KeyToken::Insert
            | KeyToken::Delete => Ok(()),
            k if k.is_function_key() && k != KeyToken::F4 => Ok(()),
            KeyToken::F4 => reject("Alt+F4 is reserved by the OS to close windows"),
            KeyToken::Tab => reject("Alt+Tab is reserved by the OS window switcher"),
            KeyToken::Space => reject("Alt+Space is reserved by the OS window menu"),
            KeyToken::Backspace => reject("Alt+Backspace is reserved for backward-kill-word"),
            _ => reject("Alt+printable chords are reserved for shell editing and AltGr characters"),
        },
        (true, true, false) => Ok(()),
        (true, false, true) => match key {
            KeyToken::Delete => reject("Ctrl+Alt+Delete is reserved by the host OS"),
            KeyToken::End => reject("Ctrl+Alt+End is reserved for RDP Ctrl+Alt+Delete synthesis"),
            _ => Ok(()),
        },
        (true, true, true) => Ok(()),
        (false, true, true) => match key {
            KeyToken::Enter
            | KeyToken::Tab
            | KeyToken::Up
            | KeyToken::Down
            | KeyToken::Left
            | KeyToken::Right
            | KeyToken::Home
            | KeyToken::End
            | KeyToken::PageUp
            | KeyToken::PageDown => Ok(()),
            k if k.is_function_key() => Ok(()),
            _ => reject("Shift+Alt with printable or edit keys is reserved"),
        },
    }
}

/// Validated 24-slot keymap guaranteeing:
/// 1. `CommandPalette` and `OpenSettings` are always bound (`Some(_)`).
/// 2. Every active [`KeyChord`] passes [`validate_safe_chord`].
/// 3. Strict 1:1 uniqueness across all bound chords (`lookup` is unambiguous).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Keymap {
    bindings: [Option<KeyChord>; ShortcutId::COUNT],
}

impl Default for Keymap {
    fn default() -> Self {
        let mut bindings = [None; ShortcutId::COUNT];
        for id in ShortcutId::ALL {
            bindings[id.index()] = Some(id.default_chord());
        }
        Self { bindings }
    }
}

impl Keymap {
    /// Parse a single `conman.ini` value for `id` (`"none"` unbinds optional
    /// actions; non-empty values are parsed and checked against the safe-chord
    /// blocklist). Empty string handling (reset to default) is owned by the
    /// caller (`SettingKey::validate_value` / loader).
    pub fn parse_binding(
        id: ShortcutId,
        raw: &str,
    ) -> Result<Option<KeyChord>, ShortcutValidationError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(ShortcutValidationError::Empty);
        }
        if trimmed.eq_ignore_ascii_case(UNBOUND_VALUE) {
            return if id.is_essential() {
                Err(ShortcutValidationError::EssentialCannotBeUnbound {
                    id,
                    label: id.label(),
                })
            } else {
                Ok(None)
            };
        }
        let chord = trimmed.parse::<KeyChord>()?;
        validate_safe_chord(chord)?;
        Ok(Some(chord))
    }

    /// Return the currently assigned chord for `id`, or `None` when unbound.
    #[must_use]
    pub const fn get(&self, id: ShortcutId) -> Option<KeyChord> {
        self.bindings[id.index()]
    }

    /// Reverse lookup from a chord to its owning [`ShortcutId`].
    #[must_use]
    pub fn lookup(&self, chord: KeyChord) -> Option<ShortcutId> {
        ShortcutId::ALL
            .into_iter()
            .find(|&id| self.bindings[id.index()] == Some(chord))
    }

    /// Returns `true` when `id` is currently bound to `chord`.
    #[must_use]
    pub fn matches(&self, id: ShortcutId, chord: KeyChord) -> bool {
        self.bindings[id.index()] == Some(chord)
    }

    /// Returns `true` when `id` differs from its built-in default chord.
    #[must_use]
    pub fn is_modified(&self, id: ShortcutId) -> bool {
        self.bindings[id.index()] != Some(id.default_chord())
    }

    /// Returns `true` when any binding differs from its built-in default.
    #[must_use]
    pub fn any_modified(&self) -> bool {
        ShortcutId::ALL.into_iter().any(|id| self.is_modified(id))
    }

    /// Iterate over all 24 `(ShortcutId, Option<KeyChord>)` bindings in
    /// canonical order.
    pub fn bindings(&self) -> impl Iterator<Item = (ShortcutId, Option<KeyChord>)> + '_ {
        ShortcutId::ALL
            .into_iter()
            .map(|id| (id, self.bindings[id.index()]))
    }

    /// Canonical `conman.ini` value for `id` (chord string or `"none"`).
    #[must_use]
    pub fn to_config_value(&self, id: ShortcutId) -> String {
        match self.bindings[id.index()] {
            Some(chord) => chord.to_string(),
            None => UNBOUND_VALUE.to_owned(),
        }
    }

    /// Bind `id` to `chord`, enforcing safe-chord rules and 1:1 uniqueness.
    /// Rebinding `id` to its own current chord is a clean no-op.
    pub fn bind(&mut self, id: ShortcutId, chord: KeyChord) -> Result<(), ShortcutValidationError> {
        validate_safe_chord(chord)?;
        if self.bindings[id.index()] == Some(chord) {
            return Ok(());
        }
        if let Some(existing) = self.lookup(chord)
            && existing != id
        {
            return Err(ShortcutValidationError::Conflict {
                chord,
                existing,
                existing_label: existing.label(),
            });
        }
        self.bindings[id.index()] = Some(chord);
        Ok(())
    }

    /// Unbind an optional shortcut action.
    pub fn unbind(&mut self, id: ShortcutId) -> Result<(), ShortcutValidationError> {
        if id.is_essential() {
            return Err(ShortcutValidationError::EssentialCannotBeUnbound {
                id,
                label: id.label(),
            });
        }
        self.bindings[id.index()] = None;
        Ok(())
    }

    /// Reset a single shortcut back to its built-in default (fails with
    /// [`ShortcutValidationError::Conflict`] if another action currently holds
    /// that default chord).
    pub fn reset(&mut self, id: ShortcutId) -> Result<(), ShortcutValidationError> {
        self.bind(id, id.default_chord())
    }

    /// Swap the bindings of two shortcut actions without triggering a spurious
    /// duplicate-chord conflict. Rejects swapping an essential with an unbound
    /// action.
    pub fn swap(&mut self, a: ShortcutId, b: ShortcutId) -> Result<(), ShortcutValidationError> {
        if a == b {
            return Ok(());
        }
        let val_a = self.bindings[a.index()];
        let val_b = self.bindings[b.index()];
        if a.is_essential() && val_b.is_none() {
            return Err(ShortcutValidationError::EssentialCannotBeUnbound {
                id: a,
                label: a.label(),
            });
        }
        if b.is_essential() && val_a.is_none() {
            return Err(ShortcutValidationError::EssentialCannotBeUnbound {
                id: b,
                label: b.label(),
            });
        }
        self.bindings[a.index()] = val_b;
        self.bindings[b.index()] = val_a;
        Ok(())
    }

    /// Reset every shortcut back to its built-in default.
    pub fn reset_all(&mut self) {
        *self = Self::default();
    }

    /// Two-pass, swap-safe, fail-soft loader for `conman.ini` shortcut entries.
    ///
    /// Pass 1 parses and validates each present non-empty entry independently.
    /// Invalid values emit a [`KeymapWarning`] and fall back to default.
    /// Pass 2 reserves untouched and fallback defaults first (so swaps clear
    /// cleanly and essential fallbacks can never be stolen), then commits valid
    /// explicit overrides in [`ShortcutId::ALL`] order.
    #[must_use]
    pub fn load_from_overrides<I, S>(raw_overrides: I) -> (Self, Vec<KeymapWarning>)
    where
        I: IntoIterator<Item = (ShortcutId, Option<S>)>,
        S: AsRef<str>,
    {
        let mut raw_slots: [Option<String>; ShortcutId::COUNT] = std::array::from_fn(|_| None);
        for (id, value) in raw_overrides {
            raw_slots[id.index()] = value
                .map(|v| v.as_ref().to_owned())
                .filter(|v| !v.is_empty());
        }

        let mut warnings = Vec::new();
        let candidates = parse_pass(&raw_slots, &mut warnings);

        let mut resolved = [None; ShortcutId::COUNT];

        // Step 2a: Reserve defaults for untouched entries, Pass 1 fallbacks,
        // and any entry explicitly assigned to its own built-in default so
        // another entry with a lower index can never steal its default and
        // evict it.
        for id in ShortcutId::ALL {
            match candidates[id.index()] {
                Candidate::Default => {
                    resolved[id.index()] = Some(id.default_chord());
                }
                Candidate::Explicit(chord) if chord == id.default_chord() => {
                    resolved[id.index()] = Some(chord);
                }
                Candidate::Explicit(_) | Candidate::ExplicitUnbound => {}
            }
        }

        // Step 2b: Commit valid explicit overrides in canonical order.
        for id in ShortcutId::ALL {
            let Candidate::Explicit(chord) = candidates[id.index()] else {
                continue;
            };
            if resolved[id.index()] == Some(chord) {
                continue;
            }
            if let Some(owner) = owner_of(&resolved, chord) {
                let raw = raw_slots[id.index()].clone().unwrap_or_default();
                let mut message = format_config_conflict(chord, owner);
                let default_chord = id.default_chord();
                match owner_of(&resolved, default_chord) {
                    None => resolved[id.index()] = Some(default_chord),
                    Some(default_holder) if id.is_essential() => {
                        // Only the other essential can hold `id`'s default here
                        // because essentials are processed first (indices 0, 1).
                        let holder_default = default_holder.default_chord();
                        let holder_raw = raw_slots[default_holder.index()]
                            .clone()
                            .unwrap_or_default();
                        resolved[default_holder.index()] = Some(holder_default);
                        resolved[id.index()] = Some(default_chord);
                        warnings.push(KeymapWarning {
                            id: default_holder,
                            value: holder_raw,
                            message: format!(
                                "reverted to default {holder_default} to keep '{}' bound",
                                id.label()
                            ),
                        });
                    }
                    Some(default_holder) => {
                        // Default was already claimed by an earlier valid
                        // override; leave this optional action unbound to
                        // preserve strict 1:1 uniqueness.
                        message.push_str(&format!(
                            "; fallback default {default_chord} is held by {} ('{}'), leaving {} unbound",
                            default_holder.config_key(),
                            default_holder.label(),
                            id.config_key()
                        ));
                        resolved[id.index()] = None;
                    }
                }
                warnings.push(KeymapWarning {
                    id,
                    value: raw,
                    message,
                });
            } else {
                resolved[id.index()] = Some(chord);
            }
        }

        (Self { bindings: resolved }, warnings)
    }

    /// Strict cross-key duplicate/conflict check for `conmanctl config validate`.
    ///
    /// Expects every present non-empty entry to have already passed per-key
    /// `SettingKey::validate_value` (invalid entries are ignored here so the
    /// caller reports per-key errors once). Swaps produce `Ok(())`.
    pub fn validate_overrides<I, S>(raw_overrides: I) -> Result<(), Vec<KeymapConflict>>
    where
        I: IntoIterator<Item = (ShortcutId, Option<S>)>,
        S: AsRef<str>,
    {
        let mut raw_slots: [Option<String>; ShortcutId::COUNT] = std::array::from_fn(|_| None);
        for (id, value) in raw_overrides {
            raw_slots[id.index()] = value
                .map(|v| v.as_ref().to_owned())
                .filter(|v| !v.is_empty());
        }

        let mut candidates = [Candidate::Default; ShortcutId::COUNT];
        for id in ShortcutId::ALL {
            if let Some(raw) = &raw_slots[id.index()] {
                match Self::parse_binding(id, raw) {
                    Ok(Some(chord)) => candidates[id.index()] = Candidate::Explicit(chord),
                    Ok(None) => candidates[id.index()] = Candidate::ExplicitUnbound,
                    Err(_) => candidates[id.index()] = Candidate::Default,
                }
            }
        }

        let mut assigned = [None; ShortcutId::COUNT];
        for id in ShortcutId::ALL {
            match candidates[id.index()] {
                Candidate::Default => {
                    assigned[id.index()] = Some(id.default_chord());
                }
                Candidate::Explicit(chord) if chord == id.default_chord() => {
                    assigned[id.index()] = Some(chord);
                }
                Candidate::Explicit(_) | Candidate::ExplicitUnbound => {}
            }
        }

        let mut conflicts = Vec::new();
        for id in ShortcutId::ALL {
            let Candidate::Explicit(chord) = candidates[id.index()] else {
                continue;
            };
            if assigned[id.index()] == Some(chord) {
                continue;
            }
            if let Some(existing) = owner_of(&assigned, chord)
                && existing != id
            {
                conflicts.push(KeymapConflict {
                    id,
                    existing,
                    chord,
                    message: format_config_conflict(chord, existing),
                });
            } else {
                assigned[id.index()] = Some(chord);
            }
        }

        if conflicts.is_empty() {
            Ok(())
        } else {
            Err(conflicts)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Candidate {
    Default,
    ExplicitUnbound,
    Explicit(KeyChord),
}

fn parse_pass(
    raw_slots: &[Option<String>; ShortcutId::COUNT],
    warnings: &mut Vec<KeymapWarning>,
) -> [Candidate; ShortcutId::COUNT] {
    let mut candidates = [Candidate::Default; ShortcutId::COUNT];
    for id in ShortcutId::ALL {
        let Some(raw) = &raw_slots[id.index()] else {
            continue;
        };
        match Keymap::parse_binding(id, raw) {
            Ok(Some(chord)) => candidates[id.index()] = Candidate::Explicit(chord),
            Ok(None) => candidates[id.index()] = Candidate::ExplicitUnbound,
            Err(err) => {
                warnings.push(KeymapWarning {
                    id,
                    value: raw.clone(),
                    message: err.to_string(),
                });
                candidates[id.index()] = Candidate::Default;
            }
        }
    }
    candidates
}

fn owner_of(slots: &[Option<KeyChord>; ShortcutId::COUNT], chord: KeyChord) -> Option<ShortcutId> {
    ShortcutId::ALL
        .into_iter()
        .find(|&id| slots[id.index()] == Some(chord))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn key_chord_is_compact_two_byte_copy_type() {
        assert_eq!(std::mem::size_of::<KeyToken>(), 1);
        assert_eq!(std::mem::size_of::<ModifierFlags>(), 1);
        assert_eq!(std::mem::size_of::<KeyChord>(), 2);
    }

    #[test]
    fn all_24_defaults_are_unique_safe_and_round_trip_canonically() {
        let mut seen_chords = HashSet::new();
        let mut seen_keys = HashSet::new();
        let keymap = Keymap::default();

        for (index, id) in ShortcutId::ALL.into_iter().enumerate() {
            assert_eq!(id.index(), index);
            assert_eq!(ShortcutId::from_index(index), Some(id));
            assert!(
                seen_keys.insert(id.config_key()),
                "duplicate config key {}",
                id.config_key()
            );
            assert!(id.config_key().starts_with("shortcut-"));
            assert!(!id.label().is_empty());

            let chord = id.default_chord();
            assert!(
                seen_chords.insert(chord),
                "duplicate default chord {chord} on {id:?}"
            );
            validate_safe_chord(chord)
                .unwrap_or_else(|e| panic!("default {chord} for {id:?} must be safe: {e}"));
            let serialized = chord.to_string();
            let reparsed: KeyChord = serialized.parse().unwrap();
            assert_eq!(reparsed, chord);
            assert_eq!(keymap.lookup(chord), Some(id));
            assert_eq!(keymap.get(id), Some(chord));
            assert!(!keymap.is_modified(id));
        }

        assert_eq!(ShortcutId::from_index(ShortcutId::COUNT), None);
        assert!(!keymap.any_modified());
        assert_eq!(
            ShortcutId::ALL
                .into_iter()
                .filter(|id| id.is_essential())
                .collect::<Vec<_>>(),
            vec![ShortcutId::CommandPalette, ShortcutId::OpenSettings]
        );
    }

    #[test]
    fn canonical_display_and_lenient_parse_normalize_chords() {
        let cases = [
            ("Ctrl+Shift+\\", "Ctrl+Shift+\\"),
            ("Ctrl+Shift+|", "Ctrl+Shift+\\"),
            ("Ctrl+Shift+-", "Ctrl+Shift+-"),
            ("Ctrl+Shift+_", "Ctrl+Shift+-"),
            ("Ctrl+Shift+=", "Ctrl+Shift+="),
            ("Ctrl+Shift+Plus", "Ctrl+Shift+="),
            ("Ctrl+Shift++", "Ctrl+Shift+="),
            ("Ctrl+Shift+ +", "Ctrl+Shift+="),
            ("ctrl+alt+left", "Ctrl+Alt+Left"),
            ("Alt+Control+LeftArrow", "Ctrl+Alt+Left"),
            ("alt+shift+ctrl+down", "Ctrl+Shift+Alt+Down"),
            ("Ctrl+,", "Ctrl+,"),
            ("Ctrl+Shift+<", "Ctrl+Shift+,"),
            ("Ctrl+Shift+>", "Ctrl+Shift+."),
            ("Ctrl+Shift+?", "Ctrl+Shift+/"),
            ("Ctrl+Shift+:", "Ctrl+Shift+;"),
            ("Ctrl+Shift+\"", "Ctrl+Shift+'"),
            ("Ctrl+Shift+{", "Ctrl+Shift+["),
            ("Ctrl+Shift+}", "Ctrl+Shift+]"),
            ("Ctrl+Shift+~", "Ctrl+Shift+`"),
            ("Ctrl+Shift+!", "Ctrl+Shift+1"),
            ("Ctrl+Shift+)", "Ctrl+Shift+0"),
            ("Ctrl+Return", "Ctrl+Enter"),
            ("Alt+Del", "Alt+Delete"),
            ("Ctrl+Ins", "Ctrl+Insert"),
            ("Ctrl+PgUp", "Ctrl+PageUp"),
            ("Ctrl+PgDn", "Ctrl+PageDown"),
            ("ctrl+shift+k", "Ctrl+Shift+K"),
            ("f11", "F11"),
            ("shift+f5", "Shift+F5"),
            ("Ctrl+Plus", "Ctrl+="),
            ("UpArrow", "Up"),
            ("RightArrow", "Right"),
        ];
        for (input, expected) in cases {
            let parsed: KeyChord = input
                .parse()
                .unwrap_or_else(|e| panic!("expected `{input}` to parse: {e}"));
            assert_eq!(parsed.to_string(), expected, "input `{input}`");
        }

        for n in 1..=12 {
            let s = format!("F{n}");
            let chord: KeyChord = s.parse().unwrap();
            assert_eq!(chord.to_string(), s);
            validate_safe_chord(chord).unwrap();
        }
    }

    #[test]
    fn parser_rejects_escape_meta_duplicates_and_malformed_inputs() {
        assert_eq!("".parse::<KeyChord>(), Err(ShortcutValidationError::Empty));
        assert_eq!(
            "   ".parse::<KeyChord>(),
            Err(ShortcutValidationError::Empty)
        );
        for esc in ["Escape", "Esc", "Ctrl+Escape", "Ctrl+Shift+Esc"] {
            assert_eq!(
                esc.parse::<KeyChord>(),
                Err(ShortcutValidationError::EscapeReserved),
                "input `{esc}`"
            );
        }
        for meta in ["Meta+K", "Super+K", "Win+K", "Cmd+K", "Command+Enter"] {
            assert_eq!(
                meta.parse::<KeyChord>(),
                Err(ShortcutValidationError::MetaReserved),
                "input `{meta}`"
            );
        }
        assert!(matches!(
            "Ctrl+Ctrl+K".parse::<KeyChord>(),
            Err(ShortcutValidationError::DuplicateModifier("Ctrl"))
        ));
        assert!(matches!(
            "Shift+Shift+F1".parse::<KeyChord>(),
            Err(ShortcutValidationError::DuplicateModifier("Shift"))
        ));
        assert!(matches!(
            "Alt+Alt+Enter".parse::<KeyChord>(),
            Err(ShortcutValidationError::DuplicateModifier("Alt"))
        ));
        assert!(matches!(
            "Ctrl+Shift+".parse::<KeyChord>(),
            Err(ShortcutValidationError::MissingKey(_))
        ));
        assert!(matches!(
            "Ctrl+|".parse::<KeyChord>(),
            Err(ShortcutValidationError::ShiftedSymbolRequiresShift { .. })
        ));
        assert!(matches!(
            "Ctrl++K".parse::<KeyChord>(),
            Err(ShortcutValidationError::UnknownToken { .. })
        ));
        assert!(matches!(
            "+K".parse::<KeyChord>(),
            Err(ShortcutValidationError::UnknownToken { .. })
        ));
        assert!(matches!(
            "++".parse::<KeyChord>(),
            Err(ShortcutValidationError::UnknownToken { .. })
        ));
        assert!(matches!(
            "none".parse::<KeyChord>(),
            Err(ShortcutValidationError::UnknownToken { .. })
        ));
        assert!(matches!(
            "Ctrl+F13".parse::<KeyChord>(),
            Err(ShortcutValidationError::UnknownToken { .. })
        ));
    }

    #[test]
    fn safe_chord_blocklist_matches_frozen_matrix() {
        let rejected = [
            // Bare non-F keys
            "A",
            "0",
            "Enter",
            "Tab",
            "Space",
            "Backspace",
            "Delete",
            "Insert",
            "Home",
            "End",
            "PageUp",
            "PageDown",
            "Up",
            "Down",
            "Left",
            "Right",
            "-",
            // Shift + non-F
            "Shift+A",
            "Shift+1",
            "Shift+Insert",
            "Shift+PageUp",
            "Shift+PageDown",
            "Shift+Tab",
            "Shift+Enter",
            "Shift+Left",
            // Ctrl hazards
            "Ctrl+A",
            "Ctrl+B",
            "Ctrl+C",
            "Ctrl+D",
            "Ctrl+E",
            "Ctrl+F",
            "Ctrl+H",
            "Ctrl+I",
            "Ctrl+J",
            "Ctrl+L",
            "Ctrl+M",
            "Ctrl+N",
            "Ctrl+P",
            "Ctrl+Q",
            "Ctrl+R",
            "Ctrl+S",
            "Ctrl+U",
            "Ctrl+V",
            "Ctrl+W",
            "Ctrl+X",
            "Ctrl+Y",
            "Ctrl+Z",
            "Ctrl+1",
            "Ctrl+2",
            "Ctrl+3",
            "Ctrl+4",
            "Ctrl+5",
            "Ctrl+6",
            "Ctrl+7",
            "Ctrl+8",
            "Ctrl+9",
            "Ctrl+[",
            "Ctrl+\\",
            "Ctrl+Space",
            "Ctrl+Left",
            "Ctrl+Right",
            "Ctrl+Backspace",
            "Ctrl+Enter",
            // Alt hazards
            "Alt+A",
            "Alt+B",
            "Alt+F",
            "Alt+D",
            "Alt+.",
            "Alt+F4",
            "Alt+Tab",
            "Alt+Space",
            "Alt+Backspace",
            // Ctrl+Alt OS/RDP hazards
            "Ctrl+Alt+Delete",
            "Ctrl+Alt+End",
            // Shift+Alt printable/edit hazards
            "Shift+Alt+A",
            "Shift+Alt+Delete",
            "Shift+Alt+Insert",
        ];
        for raw in rejected {
            let chord: KeyChord = raw.parse().unwrap();
            assert!(
                validate_safe_chord(chord).is_err(),
                "expected `{raw}` ({chord}) to be rejected"
            );
        }

        let allowed = [
            "F1",
            "F12",
            "Shift+F1",
            "Shift+F12",
            "Ctrl+K",
            "Ctrl+,",
            "Ctrl+0",
            "Ctrl+Tab",
            "Ctrl+F10",
            "Ctrl+PageUp",
            "Ctrl+PageDown",
            "Ctrl+Home",
            "Ctrl+End",
            "Ctrl+Up",
            "Ctrl+Down",
            "Ctrl+Insert",
            "Ctrl+Delete",
            "Ctrl+.",
            "Ctrl+;",
            "Ctrl+'",
            "Ctrl+/",
            "Ctrl+-",
            "Ctrl+=",
            "Ctrl+]",
            "Ctrl+`",
            "Alt+Enter",
            "Alt+Left",
            "Alt+Right",
            "Alt+Up",
            "Alt+Down",
            "Alt+Home",
            "Alt+End",
            "Alt+PageUp",
            "Alt+PageDown",
            "Alt+Insert",
            "Alt+Delete",
            "Alt+F1",
            "Alt+F3",
            "Alt+F5",
            "Alt+F12",
            "Ctrl+Alt+Left",
            "Ctrl+Alt+C",
            "Ctrl+Alt+B",
            "Ctrl+Shift+A",
            "Ctrl+Shift+\\",
            "Ctrl+Shift+Alt+Left",
            "Ctrl+Shift+Alt+A",
            "Shift+Alt+Enter",
            "Shift+Alt+Tab",
            "Shift+Alt+F6",
            "Shift+Alt+Left",
        ];
        for raw in allowed {
            let chord: KeyChord = raw.parse().unwrap();
            validate_safe_chord(chord)
                .unwrap_or_else(|e| panic!("expected `{raw}` ({chord}) to be allowed: {e}"));
        }

        // Ctrl+Shift and Ctrl+Shift+Alt allow every KeyToken.
        for key in KeyToken::ALL {
            validate_safe_chord(KeyChord::new(
                ModifierFlags::CTRL | ModifierFlags::SHIFT,
                key,
            ))
            .unwrap();
            validate_safe_chord(KeyChord::new(
                ModifierFlags::CTRL | ModifierFlags::SHIFT | ModifierFlags::ALT,
                key,
            ))
            .unwrap();
        }
    }

    #[test]
    fn essentials_cannot_be_unbound_while_optional_shortcuts_accept_none() {
        let mut keymap = Keymap::default();
        for id in ShortcutId::ALL {
            if id.is_essential() {
                assert!(matches!(
                    Keymap::parse_binding(id, "none"),
                    Err(ShortcutValidationError::EssentialCannotBeUnbound { .. })
                ));
                assert!(matches!(
                    Keymap::parse_binding(id, "NONE"),
                    Err(ShortcutValidationError::EssentialCannotBeUnbound { .. })
                ));
                assert!(matches!(
                    keymap.unbind(id),
                    Err(ShortcutValidationError::EssentialCannotBeUnbound { .. })
                ));
            } else {
                assert_eq!(Keymap::parse_binding(id, "none"), Ok(None));
                assert_eq!(Keymap::parse_binding(id, "NoNe"), Ok(None));
                keymap.unbind(id).unwrap();
                assert_eq!(keymap.get(id), None);
                assert_eq!(keymap.to_config_value(id), "none");
                assert!(keymap.is_modified(id));
            }
        }
        assert!(keymap.get(ShortcutId::CommandPalette).is_some());
        assert!(keymap.get(ShortcutId::OpenSettings).is_some());
    }

    #[test]
    fn bind_conflict_message_and_swap_helper() {
        let mut keymap = Keymap::default();
        let err = keymap
            .bind(
                ShortcutId::SplitRight,
                ShortcutId::ClosePane.default_chord(),
            )
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            "Ctrl+Shift+W is already assigned to 'Close focused pane'"
        );

        // Self-rebind is a clean no-op.
        keymap
            .bind(
                ShortcutId::SplitRight,
                ShortcutId::SplitRight.default_chord(),
            )
            .unwrap();

        // Swap works without conflict.
        keymap
            .swap(ShortcutId::SplitRight, ShortcutId::SplitDown)
            .unwrap();
        assert_eq!(
            keymap.get(ShortcutId::SplitRight),
            Some("Ctrl+Shift+-".parse().unwrap())
        );
        assert_eq!(
            keymap.get(ShortcutId::SplitDown),
            Some("Ctrl+Shift+\\".parse().unwrap())
        );

        // Swapping an essential with an unbound optional action is rejected.
        keymap.unbind(ShortcutId::DetachPane).unwrap();
        assert!(matches!(
            keymap.swap(ShortcutId::CommandPalette, ShortcutId::DetachPane),
            Err(ShortcutValidationError::EssentialCannotBeUnbound { .. })
        ));
    }

    #[test]
    fn two_pass_loader_handles_swaps_conflicts_malformed_and_essentials() {
        // (a) 2-way swap produces 0 warnings.
        let (swapped, warnings) = Keymap::load_from_overrides([
            (ShortcutId::SplitRight, Some("Ctrl+Shift+-")),
            (ShortcutId::SplitDown, Some("Ctrl+Shift+\\")),
        ]);
        assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");
        assert_eq!(
            swapped.get(ShortcutId::SplitRight),
            Some("Ctrl+Shift+-".parse().unwrap())
        );
        assert_eq!(
            swapped.get(ShortcutId::SplitDown),
            Some("Ctrl+Shift+\\".parse().unwrap())
        );

        // (b) Duplicate explicit chords warn naming the conflicting action.
        let (duped, warnings) = Keymap::load_from_overrides([
            (ShortcutId::SplitRight, Some("F11")),
            (ShortcutId::ZoomPane, Some("F11")),
        ]);
        assert_eq!(warnings.len(), 1);
        assert_eq!(warnings[0].id, ShortcutId::ZoomPane);
        assert!(warnings[0].message.contains("shortcut-split-right"));
        assert!(warnings[0].message.contains("Split right"));
        assert_eq!(
            duped.get(ShortcutId::SplitRight),
            Some("F11".parse().unwrap())
        );
        assert_eq!(
            duped.get(ShortcutId::ZoomPane),
            Some(ShortcutId::ZoomPane.default_chord())
        );

        // (c) Single-line override stealing an untouched default warns & reverts.
        let (stolen, warnings) =
            Keymap::load_from_overrides([(ShortcutId::SplitRight, Some("Ctrl+Shift+W"))]);
        assert_eq!(warnings.len(), 1);
        assert_eq!(warnings[0].id, ShortcutId::SplitRight);
        assert!(warnings[0].message.contains("shortcut-close-pane"));
        assert!(warnings[0].message.contains("Close focused pane"));
        assert_eq!(
            stolen.get(ShortcutId::SplitRight),
            Some(ShortcutId::SplitRight.default_chord())
        );
        assert_eq!(
            stolen.get(ShortcutId::ClosePane),
            Some(ShortcutId::ClosePane.default_chord())
        );

        // (d) Malformed / blocked values warn independently and never drop essentials.
        let (malformed, warnings) = Keymap::load_from_overrides([
            (ShortcutId::CommandPalette, Some("none")),
            (ShortcutId::OpenSettings, Some("Meta+K")),
            (ShortcutId::SplitRight, Some("Ctrl+C")),
            (ShortcutId::DetachPane, Some("none")),
        ]);
        assert_eq!(warnings.len(), 3);
        assert_eq!(
            malformed.get(ShortcutId::CommandPalette),
            Some(ShortcutId::CommandPalette.default_chord())
        );
        assert_eq!(
            malformed.get(ShortcutId::OpenSettings),
            Some(ShortcutId::OpenSettings.default_chord())
        );
        assert_eq!(
            malformed.get(ShortcutId::SplitRight),
            Some(ShortcutId::SplitRight.default_chord())
        );
        assert_eq!(malformed.get(ShortcutId::DetachPane), None);

        // (e) Essential fallback cannot be stolen by a non-essential override.
        let (protected, warnings) = Keymap::load_from_overrides([
            (ShortcutId::CommandPalette, Some("none")),
            (ShortcutId::SplitRight, Some("Ctrl+K")),
        ]);
        assert_eq!(warnings.len(), 2);
        assert_eq!(
            protected.get(ShortcutId::CommandPalette),
            Some(ShortcutId::CommandPalette.default_chord())
        );
        assert_eq!(
            protected.get(ShortcutId::SplitRight),
            Some(ShortcutId::SplitRight.default_chord())
        );

        // (f) CommandPalette claiming OpenSettings's default while OpenSettings
        // collides with an untouched default still keeps both essentials bound.
        let (both_essential, warnings) = Keymap::load_from_overrides([
            (ShortcutId::CommandPalette, Some("Ctrl+,")),
            (ShortcutId::OpenSettings, Some("Ctrl+Shift+W")),
        ]);
        assert!(!warnings.is_empty());
        assert_eq!(
            both_essential.get(ShortcutId::CommandPalette),
            Some(ShortcutId::CommandPalette.default_chord())
        );
        assert_eq!(
            both_essential.get(ShortcutId::OpenSettings),
            Some(ShortcutId::OpenSettings.default_chord())
        );
        assert_eq!(
            both_essential.get(ShortcutId::ClosePane),
            Some(ShortcutId::ClosePane.default_chord())
        );

        // (g) CommandPalette explicitly assigned to OpenSettings's default while
        // OpenSettings explicitly repeats its own default keeps OpenSettings on Ctrl+,.
        let (own_default, warnings) = Keymap::load_from_overrides([
            (ShortcutId::CommandPalette, Some("Ctrl+,")),
            (ShortcutId::OpenSettings, Some("Ctrl+,")),
        ]);
        assert_eq!(warnings.len(), 1);
        assert_eq!(warnings[0].id, ShortcutId::CommandPalette);
        assert_eq!(
            own_default.get(ShortcutId::OpenSettings),
            Some("Ctrl+,".parse().unwrap())
        );
        assert_eq!(
            own_default.get(ShortcutId::CommandPalette),
            Some("Ctrl+K".parse().unwrap())
        );

        // (h) Non-essential A (lower index) claiming B's default while B explicitly
        // repeats its own default keeps B on its own default and warns on A.
        let (non_essential_own, warnings) = Keymap::load_from_overrides([
            (ShortcutId::SplitRight, Some("Ctrl+Shift+-")),
            (ShortcutId::SplitDown, Some("Ctrl+Shift+-")),
        ]);
        assert_eq!(warnings.len(), 1);
        assert_eq!(warnings[0].id, ShortcutId::SplitRight);
        assert!(warnings[0].message.contains("shortcut-split-down"));
        assert!(warnings[0].message.contains("Split down"));
        assert_eq!(
            non_essential_own.get(ShortcutId::SplitDown),
            Some("Ctrl+Shift+-".parse().unwrap())
        );
        assert_eq!(
            non_essential_own.get(ShortcutId::SplitRight),
            Some("Ctrl+Shift+\\".parse().unwrap())
        );
    }

    #[test]
    fn three_way_swaps_and_broken_essential_cycle() {
        // Cycle direction 1: SplitRight -> SplitDown -> ClosePane -> SplitRight.
        let overrides_fwd = [
            (ShortcutId::SplitRight, Some("Ctrl+Shift+-")),
            (ShortcutId::SplitDown, Some("Ctrl+Shift+W")),
            (ShortcutId::ClosePane, Some("Ctrl+Shift+\\")),
        ];
        let (fwd, warnings) = Keymap::load_from_overrides(overrides_fwd);
        assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");
        assert_eq!(
            fwd.get(ShortcutId::SplitRight),
            Some("Ctrl+Shift+-".parse().unwrap())
        );
        assert_eq!(
            fwd.get(ShortcutId::SplitDown),
            Some("Ctrl+Shift+W".parse().unwrap())
        );
        assert_eq!(
            fwd.get(ShortcutId::ClosePane),
            Some("Ctrl+Shift+\\".parse().unwrap())
        );
        Keymap::validate_overrides(overrides_fwd).unwrap();

        // Cycle direction 2: SplitRight -> ClosePane -> SplitDown -> SplitRight.
        let overrides_rev = [
            (ShortcutId::SplitRight, Some("Ctrl+Shift+W")),
            (ShortcutId::ClosePane, Some("Ctrl+Shift+-")),
            (ShortcutId::SplitDown, Some("Ctrl+Shift+\\")),
        ];
        let (rev, warnings) = Keymap::load_from_overrides(overrides_rev);
        assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");
        assert_eq!(
            rev.get(ShortcutId::SplitRight),
            Some("Ctrl+Shift+W".parse().unwrap())
        );
        assert_eq!(
            rev.get(ShortcutId::ClosePane),
            Some("Ctrl+Shift+-".parse().unwrap())
        );
        assert_eq!(
            rev.get(ShortcutId::SplitDown),
            Some("Ctrl+Shift+\\".parse().unwrap())
        );
        Keymap::validate_overrides(overrides_rev).unwrap();

        // Broken 3-way cycle involving an essential and an invalid third leg:
        // CommandPalette claims SplitRight's default, SplitRight claims
        // ClosePane's default, and ClosePane fails Pass 1 (Ctrl+C blocked).
        let (broken, warnings) = Keymap::load_from_overrides([
            (ShortcutId::CommandPalette, Some("Ctrl+Shift+\\")),
            (ShortcutId::SplitRight, Some("Ctrl+Shift+W")),
            (ShortcutId::ClosePane, Some("Ctrl+C")),
        ]);
        assert_eq!(warnings.len(), 2);
        let split_warning = warnings
            .iter()
            .find(|w| w.id == ShortcutId::SplitRight)
            .expect("expected conflict warning on SplitRight");
        assert!(split_warning.message.contains("shortcut-close-pane"));
        assert!(
            split_warning
                .message
                .contains("fallback default Ctrl+Shift+\\ is held by shortcut-command-palette"),
            "got: {}",
            split_warning.message
        );
        assert!(
            split_warning
                .message
                .contains("leaving shortcut-split-right unbound"),
            "got: {}",
            split_warning.message
        );
        assert_eq!(
            broken.get(ShortcutId::CommandPalette),
            Some("Ctrl+Shift+\\".parse().unwrap())
        );
        assert_eq!(broken.get(ShortcutId::SplitRight), None);
        assert_eq!(
            broken.get(ShortcutId::ClosePane),
            Some(ShortcutId::ClosePane.default_chord())
        );
    }

    #[test]
    fn validate_overrides_allows_swaps_and_catches_duplicates() {
        Keymap::validate_overrides([
            (ShortcutId::SplitRight, Some("Ctrl+Shift+-")),
            (ShortcutId::SplitDown, Some("Ctrl+Shift+\\")),
        ])
        .unwrap();

        let conflicts = Keymap::validate_overrides([
            (ShortcutId::SplitRight, Some("F11")),
            (ShortcutId::ZoomPane, Some("F11")),
        ])
        .unwrap_err();
        assert_eq!(conflicts.len(), 1);
        assert_eq!(conflicts[0].id, ShortcutId::ZoomPane);
        assert_eq!(conflicts[0].existing, ShortcutId::SplitRight);
        assert_eq!(
            conflicts[0].message,
            "F11 conflicts with shortcut-split-right ('Split right')"
        );

        let stolen = Keymap::validate_overrides([(ShortcutId::SplitRight, Some("Ctrl+Shift+W"))])
            .unwrap_err();
        assert_eq!(stolen.len(), 1);
        assert_eq!(stolen[0].existing, ShortcutId::ClosePane);

        // Explicit own-default reservation blames the lower-index thief (A), not B.
        let own_non_essential = Keymap::validate_overrides([
            (ShortcutId::SplitRight, Some("Ctrl+Shift+-")),
            (ShortcutId::SplitDown, Some("Ctrl+Shift+-")),
        ])
        .unwrap_err();
        assert_eq!(own_non_essential.len(), 1);
        assert_eq!(own_non_essential[0].id, ShortcutId::SplitRight);
        assert_eq!(own_non_essential[0].existing, ShortcutId::SplitDown);

        let own_essential = Keymap::validate_overrides([
            (ShortcutId::CommandPalette, Some("Ctrl+,")),
            (ShortcutId::OpenSettings, Some("Ctrl+,")),
        ])
        .unwrap_err();
        assert_eq!(own_essential.len(), 1);
        assert_eq!(own_essential[0].id, ShortcutId::CommandPalette);
        assert_eq!(own_essential[0].existing, ShortcutId::OpenSettings);
    }
}
