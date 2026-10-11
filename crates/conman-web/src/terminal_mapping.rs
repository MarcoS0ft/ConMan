//! Value-only bridge between the frozen C1 grid and the CMTS v2 wire codec.
//!
//! The transport owner calls the decoder only after a TerminalSnapshot permit
//! reaches `AckRequired`; the caller retains the decoded snapshot until the UI
//! reports that exact allocation was presented.

use cm_core::{Cell, CellAttrs, Color, CursorShape, GridSnapshot, TerminalSize};
use cm_web_protocol::terminal::{
    CursorShape as WireCursorShape, MAX_TERMINAL_COLS, MAX_TERMINAL_DECODED_OWNED_BYTES,
    MAX_TERMINAL_ROWS, TerminalColor, TerminalSnapshotError, decode_terminal_snapshot,
};
#[cfg(test)]
use cm_web_protocol::{
    DecimalU64,
    terminal::{TerminalCell, TerminalSnapshot, encode_terminal_snapshot},
};

#[cfg(test)]
pub(crate) fn encode_grid_snapshot(
    source: &GridSnapshot,
) -> Result<Vec<u8>, TerminalSnapshotError> {
    let snapshot = TerminalSnapshot {
        owner_content_revision: DecimalU64(source.owner_content_revision.get()),
        rows: source.size.rows,
        cols: source.size.cols,
        cursor_row: source.cursor.row,
        cursor_col: source.cursor.col,
        cursor_shape: cursor_shape_to_wire(source.cursor.shape),
        cursor_visible: source.cursor.visible,
        mouse_tracking: source.mouse_tracking,
        scrollback_len: source.scrollback_len,
        scroll_offset: source.scroll_offset,
        cells: source
            .cells
            .iter()
            .map(|cell| TerminalCell {
                foreground: color_to_wire(cell.fg),
                background: color_to_wire(cell.bg),
                attributes: cell.attrs.bits(),
                width: cell.width,
                grapheme: cell.grapheme.clone(),
            })
            .collect(),
    };
    encode_terminal_snapshot(&snapshot)
}

pub(crate) fn decode_grid_snapshot(
    bytes: &[u8],
) -> Result<(GridSnapshot, usize), TerminalSnapshotError> {
    let (source, _) = decode_terminal_snapshot(bytes)?;
    let cells: Vec<Cell> = source
        .cells
        .into_iter()
        .map(|cell| Cell {
            grapheme: cell.grapheme,
            fg: color_from_wire(cell.foreground),
            bg: color_from_wire(cell.background),
            attrs: attrs_from_bits(cell.attributes),
            width: cell.width,
        })
        .collect();
    let cell_bytes = cells
        .capacity()
        .checked_mul(std::mem::size_of::<Cell>())
        .ok_or(TerminalSnapshotError::LengthOverflow)?;
    let grapheme_bytes = cells
        .iter()
        .try_fold(0usize, |total, cell| {
            total.checked_add(cell.grapheme.capacity())
        })
        .ok_or(TerminalSnapshotError::LengthOverflow)?;
    let owned_bytes = cell_bytes
        .checked_add(grapheme_bytes)
        .ok_or(TerminalSnapshotError::LengthOverflow)?;
    let maximum = MAX_TERMINAL_DECODED_OWNED_BYTES
        .checked_add(
            usize::from(MAX_TERMINAL_ROWS)
                .checked_mul(usize::from(MAX_TERMINAL_COLS))
                .and_then(|cells| cells.checked_mul(std::mem::size_of::<Cell>()))
                .ok_or(TerminalSnapshotError::LengthOverflow)?,
        )
        .ok_or(TerminalSnapshotError::LengthOverflow)?;
    if owned_bytes > maximum {
        return Err(TerminalSnapshotError::DecodedCapacityExceeded);
    }
    Ok((
        GridSnapshot {
            owner_content_revision: cm_core::TerminalContentRevision::new(
                std::num::NonZeroU64::new(source.owner_content_revision.0)
                    .ok_or(TerminalSnapshotError::InvalidOwnerContentRevision)?,
            ),
            size: TerminalSize {
                rows: source.rows,
                cols: source.cols,
            },
            cells,
            cursor: cm_core::CursorState {
                row: source.cursor_row,
                col: source.cursor_col,
                visible: source.cursor_visible,
                shape: cursor_shape_from_wire(source.cursor_shape),
            },
            scrollback_len: source.scrollback_len,
            scroll_offset: source.scroll_offset,
            mouse_tracking: source.mouse_tracking,
        },
        owned_bytes,
    ))
}

#[cfg(test)]
fn color_to_wire(color: Color) -> TerminalColor {
    match color {
        Color::Default => TerminalColor::Default,
        Color::Palette(value) => TerminalColor::Palette(value),
        Color::Rgb { r, g, b } => TerminalColor::Rgb {
            red: r,
            green: g,
            blue: b,
        },
    }
}

fn color_from_wire(color: TerminalColor) -> Color {
    match color {
        TerminalColor::Default => Color::Default,
        TerminalColor::Palette(value) => Color::Palette(value),
        TerminalColor::Rgb { red, green, blue } => Color::Rgb {
            r: red,
            g: green,
            b: blue,
        },
    }
}

#[cfg(test)]
fn cursor_shape_to_wire(shape: CursorShape) -> WireCursorShape {
    match shape {
        CursorShape::Block => WireCursorShape::Block,
        CursorShape::Underline => WireCursorShape::Underline,
        CursorShape::Bar => WireCursorShape::Bar,
    }
}

fn cursor_shape_from_wire(shape: WireCursorShape) -> CursorShape {
    match shape {
        WireCursorShape::Block => CursorShape::Block,
        WireCursorShape::Underline => CursorShape::Underline,
        WireCursorShape::Bar => CursorShape::Bar,
    }
}

fn attrs_from_bits(bits: u16) -> CellAttrs {
    let mut attrs = CellAttrs::empty();
    for (bit, value) in [
        (1 << 0, CellAttrs::BOLD),
        (1 << 1, CellAttrs::DIM),
        (1 << 2, CellAttrs::ITALIC),
        (1 << 3, CellAttrs::UNDERLINE),
        (1 << 4, CellAttrs::BLINK),
        (1 << 5, CellAttrs::REVERSE),
        (1 << 6, CellAttrs::HIDDEN),
        (1 << 7, CellAttrs::STRIKETHROUGH),
    ] {
        if bits & bit != 0 {
            attrs.insert(value);
        }
    }
    attrs
}

#[cfg(test)]
mod tests {
    use super::{MAX_TERMINAL_DECODED_OWNED_BYTES, decode_grid_snapshot, encode_grid_snapshot};
    use cm_core::{
        Cell, CellAttrs, Color, CursorShape, CursorState, GridSnapshot, TerminalContentRevision,
        TerminalSize,
    };

    #[test]
    fn cmts_round_trip_preserves_grid_presentation_and_viewport() {
        let mut attrs = CellAttrs::empty();
        attrs.insert(CellAttrs::BOLD);
        attrs.insert(CellAttrs::ITALIC);
        attrs.insert(CellAttrs::STRIKETHROUGH);
        let source = GridSnapshot {
            owner_content_revision: TerminalContentRevision::new(
                std::num::NonZeroU64::new(7).unwrap(),
            ),
            size: TerminalSize { rows: 1, cols: 2 },
            cells: vec![
                Cell {
                    grapheme: "界".into(),
                    fg: Color::Rgb { r: 1, g: 2, b: 3 },
                    bg: Color::Palette(17),
                    attrs,
                    width: 2,
                },
                Cell::default(),
            ],
            cursor: CursorState {
                row: 0,
                col: 1,
                visible: true,
                shape: CursorShape::Bar,
            },
            scrollback_len: 80,
            scroll_offset: 7,
            mouse_tracking: true,
        };
        let bytes = encode_grid_snapshot(&source).unwrap();
        let (decoded, capacity) = decode_grid_snapshot(&bytes).unwrap();
        assert_eq!(decoded, source);
        assert!(capacity <= MAX_TERMINAL_DECODED_OWNED_BYTES);
    }
}
