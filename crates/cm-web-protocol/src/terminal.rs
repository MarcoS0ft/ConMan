//! Bounded full-snapshot codec for browser terminal surfaces (CMTS v2).
//!
//! CMTS v2 uses a 40-byte header: the CMTS v1 fields and zero reserved word
//! occupy bytes 0..31, and a nonzero little-endian owner content revision
//! occupies bytes 32..39. Cell data begins at byte 40. CMTS v1 is rejected.
//!
//! This is a wire DTO codec. Native terminal/grid objects must be mapped into
//! these value types by their owner; this module does not serialize native
//! structs or define transport, delta, or acknowledgement behavior.

use crate::DecimalU64;
use std::str;

pub const TERMINAL_SNAPSHOT_HEADER_BYTES: usize = 40;
pub const MAX_TERMINAL_SNAPSHOT_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_TERMINAL_DECODED_OWNED_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_TERMINAL_ROWS: u16 = 256;
pub const MAX_TERMINAL_COLS: u16 = 512;
pub const MAX_TERMINAL_GRAPHEME_BYTES: usize = 4096;
const MAGIC: &[u8; 4] = b"CMTS";
const VERSION: u16 = 2;
const ATTR_MASK: u16 = 0x00ff;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TerminalColor {
    Default,
    Palette(u8),
    Rgb { red: u8, green: u8, blue: u8 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CursorShape {
    Block,
    Underline,
    Bar,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TerminalCell {
    pub foreground: TerminalColor,
    pub background: TerminalColor,
    /// The wire-defined low eight attribute bits.
    pub attributes: u16,
    /// Display width in terminal columns; valid values are 1 and 2.
    pub width: u8,
    /// One UTF-8 grapheme cluster, or empty for a continuation/blank cell.
    pub grapheme: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TerminalSnapshot {
    /// Native owner identity for terminal content; never the gateway sequence.
    pub owner_content_revision: DecimalU64,
    pub rows: u16,
    pub cols: u16,
    pub cursor_row: u16,
    pub cursor_col: u16,
    pub cursor_shape: CursorShape,
    pub cursor_visible: bool,
    pub mouse_tracking: bool,
    pub scrollback_len: u32,
    pub scroll_offset: u32,
    /// Row-major, exactly `rows * cols` cells.
    pub cells: Vec<TerminalCell>,
}

/// Borrowed cell fields for encoding native snapshots without first cloning
/// every grapheme into an owned wire DTO.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TerminalCellRef<'a> {
    pub foreground: TerminalColor,
    pub background: TerminalColor,
    pub attributes: u16,
    pub width: u8,
    pub grapheme: &'a str,
}

impl<'a> From<&'a TerminalCell> for TerminalCellRef<'a> {
    fn from(cell: &'a TerminalCell) -> Self {
        Self {
            foreground: cell.foreground,
            background: cell.background,
            attributes: cell.attributes,
            width: cell.width,
            grapheme: &cell.grapheme,
        }
    }
}

/// Header values shared by the owned DTO and native borrowed encoders.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TerminalSnapshotHeader {
    pub owner_content_revision: DecimalU64,
    pub rows: u16,
    pub cols: u16,
    pub cursor_row: u16,
    pub cursor_col: u16,
    pub cursor_shape: CursorShape,
    pub cursor_visible: bool,
    pub mouse_tracking: bool,
    pub scrollback_len: u32,
    pub scroll_offset: u32,
}

impl From<&TerminalSnapshot> for TerminalSnapshotHeader {
    fn from(snapshot: &TerminalSnapshot) -> Self {
        Self {
            owner_content_revision: snapshot.owner_content_revision,
            rows: snapshot.rows,
            cols: snapshot.cols,
            cursor_row: snapshot.cursor_row,
            cursor_col: snapshot.cursor_col,
            cursor_shape: snapshot.cursor_shape,
            cursor_visible: snapshot.cursor_visible,
            mouse_tracking: snapshot.mouse_tracking,
            scrollback_len: snapshot.scrollback_len,
            scroll_offset: snapshot.scroll_offset,
        }
    }
}

/// Actual heap capacities retained by a decoded snapshot. This is a bounded
/// structural accounting value, not a process RSS or allocator-overhead claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TerminalSnapshotCapacity {
    pub cell_slots: usize,
    pub cell_slot_bytes: usize,
    pub grapheme_bytes: usize,
    pub total_owned_bytes: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TerminalSnapshotError {
    TooShort,
    MessageTooLarge,
    InvalidMagic,
    UnsupportedVersion,
    InvalidDimensions,
    InvalidCursor,
    InvalidCursorShape,
    InvalidFlags,
    InvalidScrollback,
    InvalidOwnerContentRevision,
    InvalidCellCount,
    ReservedNonzero,
    InvalidColor,
    InvalidAttributes,
    InvalidWidth,
    GraphemeTooLarge,
    InvalidUtf8,
    TruncatedCell,
    TrailingBytes,
    DecodedCapacityExceeded,
    LengthOverflow,
    UnstableBorrowedView,
}

/// Decode a complete CMTS v2 snapshot. The entire byte stream is validated
/// before the first heap allocation is made.
pub fn decode_terminal_snapshot(
    bytes: &[u8],
) -> Result<(TerminalSnapshot, TerminalSnapshotCapacity), TerminalSnapshotError> {
    let (header, cells_offset) = validate_header(bytes)?;
    let mut cursor = cells_offset;
    let mut grapheme_bytes = 0usize;

    for _ in 0..header.cell_count {
        validate_cell(bytes, &mut cursor, &mut grapheme_bytes)?;
    }
    if cursor != bytes.len() {
        return Err(TerminalSnapshotError::TrailingBytes);
    }
    let cell_slots = header.cell_count;
    let cell_slot_bytes = cell_slots
        .checked_mul(std::mem::size_of::<TerminalCell>())
        .ok_or(TerminalSnapshotError::LengthOverflow)?;
    if cell_slot_bytes
        .checked_add(grapheme_bytes)
        .ok_or(TerminalSnapshotError::LengthOverflow)?
        > MAX_TERMINAL_DECODED_OWNED_BYTES
    {
        return Err(TerminalSnapshotError::DecodedCapacityExceeded);
    }

    let mut cells = Vec::with_capacity(cell_slots);
    cursor = cells_offset;
    for _ in 0..header.cell_count {
        cells.push(decode_cell(bytes, &mut cursor)?);
    }
    let actual_cell_slot_bytes = cells
        .capacity()
        .checked_mul(std::mem::size_of::<TerminalCell>())
        .ok_or(TerminalSnapshotError::LengthOverflow)?;
    let actual_grapheme_bytes = cells
        .iter()
        .try_fold(0usize, |total, cell| {
            total.checked_add(cell.grapheme.capacity())
        })
        .ok_or(TerminalSnapshotError::LengthOverflow)?;
    let total_owned_bytes = actual_cell_slot_bytes
        .checked_add(actual_grapheme_bytes)
        .ok_or(TerminalSnapshotError::LengthOverflow)?;
    if total_owned_bytes > MAX_TERMINAL_DECODED_OWNED_BYTES {
        return Err(TerminalSnapshotError::DecodedCapacityExceeded);
    }

    Ok((
        TerminalSnapshot {
            owner_content_revision: header.owner_content_revision,
            rows: header.rows,
            cols: header.cols,
            cursor_row: header.cursor_row,
            cursor_col: header.cursor_col,
            cursor_shape: header.cursor_shape,
            cursor_visible: header.cursor_visible,
            mouse_tracking: header.mouse_tracking,
            scrollback_len: header.scrollback_len,
            scroll_offset: header.scroll_offset,
            cells,
        },
        TerminalSnapshotCapacity {
            cell_slots,
            cell_slot_bytes: actual_cell_slot_bytes,
            grapheme_bytes: actual_grapheme_bytes,
            total_owned_bytes,
        },
    ))
}

/// Encode one full CMTS v2 snapshot after validating every field and the final
/// size. The output is one bounded contiguous wire payload.
pub fn encode_terminal_snapshot(
    snapshot: &TerminalSnapshot,
) -> Result<Vec<u8>, TerminalSnapshotError> {
    encode_terminal_snapshot_borrowed(
        TerminalSnapshotHeader::from(snapshot),
        snapshot.cells.len(),
        |index| snapshot.cells.get(index).map(TerminalCellRef::from),
    )
}

/// Encode a full snapshot by borrowing each cell from its owner. The caller
/// supplies the exact cell count and an indexed view so no intermediate cell
/// vector or grapheme copies are required. Header, cell and output limits are
/// the same as [`encode_terminal_snapshot`]. The indexed view must return the
/// same cells on both traversals. A changed total length is rejected; same-
/// length changes are the caller's responsibility, so callers should expose a
/// stable borrowed slice/view for the duration of this call.
pub fn encode_terminal_snapshot_borrowed<'a>(
    header: TerminalSnapshotHeader,
    cell_count: usize,
    mut cell_at: impl FnMut(usize) -> Option<TerminalCellRef<'a>>,
) -> Result<Vec<u8>, TerminalSnapshotError> {
    validate_header_fields(header, cell_count)?;
    let mut total = TERMINAL_SNAPSHOT_HEADER_BYTES;
    for index in 0..cell_count {
        let cell = cell_at(index).ok_or(TerminalSnapshotError::InvalidCellCount)?;
        validate_borrowed_cell(cell)?;
        total = total
            .checked_add(14)
            .and_then(|n| n.checked_add(cell.grapheme.len()))
            .ok_or(TerminalSnapshotError::LengthOverflow)?;
    }
    if total > MAX_TERMINAL_SNAPSHOT_BYTES {
        return Err(TerminalSnapshotError::MessageTooLarge);
    }
    let mut output = Vec::new();
    output
        .try_reserve_exact(total)
        .map_err(|_| TerminalSnapshotError::DecodedCapacityExceeded)?;
    if output.capacity() > MAX_TERMINAL_SNAPSHOT_BYTES {
        return Err(TerminalSnapshotError::MessageTooLarge);
    }
    output.extend_from_slice(MAGIC);
    put_u16(&mut output, VERSION);
    put_u16(&mut output, header.rows);
    put_u16(&mut output, header.cols);
    put_u16(&mut output, header.cursor_row);
    put_u16(&mut output, header.cursor_col);
    output.push(match header.cursor_shape {
        CursorShape::Block => 0,
        CursorShape::Underline => 1,
        CursorShape::Bar => 2,
    });
    output.push(u8::from(header.cursor_visible) | (u8::from(header.mouse_tracking) << 1));
    put_u32(&mut output, header.scrollback_len);
    put_u32(&mut output, header.scroll_offset);
    put_u32(&mut output, cell_count as u32);
    put_u32(&mut output, 0);
    put_u64(&mut output, header.owner_content_revision.0);
    for index in 0..cell_count {
        let cell = cell_at(index).ok_or(TerminalSnapshotError::InvalidCellCount)?;
        validate_borrowed_cell(cell)?;
        let cell_bytes = 14usize
            .checked_add(cell.grapheme.len())
            .ok_or(TerminalSnapshotError::LengthOverflow)?;
        let next_len = output
            .len()
            .checked_add(cell_bytes)
            .ok_or(TerminalSnapshotError::LengthOverflow)?;
        if next_len > total {
            return Err(TerminalSnapshotError::UnstableBorrowedView);
        }
        if next_len > MAX_TERMINAL_SNAPSHOT_BYTES {
            return Err(TerminalSnapshotError::MessageTooLarge);
        }
        put_color(&mut output, cell.foreground);
        put_color(&mut output, cell.background);
        put_u16(&mut output, cell.attributes);
        output.push(cell.width);
        output.push(0);
        put_u16(&mut output, cell.grapheme.len() as u16);
        output.extend_from_slice(cell.grapheme.as_bytes());
    }
    if output.len() != total {
        return Err(TerminalSnapshotError::UnstableBorrowedView);
    }
    Ok(output)
}

#[derive(Clone, Copy)]
struct Header {
    owner_content_revision: DecimalU64,
    rows: u16,
    cols: u16,
    cursor_row: u16,
    cursor_col: u16,
    cursor_shape: CursorShape,
    cursor_visible: bool,
    mouse_tracking: bool,
    scrollback_len: u32,
    scroll_offset: u32,
    cell_count: usize,
}

fn validate_header(bytes: &[u8]) -> Result<(Header, usize), TerminalSnapshotError> {
    if bytes.len() < TERMINAL_SNAPSHOT_HEADER_BYTES {
        return Err(TerminalSnapshotError::TooShort);
    }
    if bytes.len() > MAX_TERMINAL_SNAPSHOT_BYTES {
        return Err(TerminalSnapshotError::MessageTooLarge);
    }
    if &bytes[..4] != MAGIC {
        return Err(TerminalSnapshotError::InvalidMagic);
    }
    if get_u16(bytes, 4) != VERSION {
        return Err(TerminalSnapshotError::UnsupportedVersion);
    }
    let owner_content_revision = get_u64(bytes, 32);
    if owner_content_revision == 0 {
        return Err(TerminalSnapshotError::InvalidOwnerContentRevision);
    }
    let rows = get_u16(bytes, 6);
    let cols = get_u16(bytes, 8);
    if rows == 0 || rows > MAX_TERMINAL_ROWS || cols == 0 || cols > MAX_TERMINAL_COLS {
        return Err(TerminalSnapshotError::InvalidDimensions);
    }
    let cursor_row = get_u16(bytes, 10);
    let cursor_col = get_u16(bytes, 12);
    if cursor_row >= rows || cursor_col >= cols {
        return Err(TerminalSnapshotError::InvalidCursor);
    }
    let cursor_shape = match bytes[14] {
        0 => CursorShape::Block,
        1 => CursorShape::Underline,
        2 => CursorShape::Bar,
        _ => return Err(TerminalSnapshotError::InvalidCursorShape),
    };
    let flags = bytes[15];
    if flags & !0x03 != 0 {
        return Err(TerminalSnapshotError::InvalidFlags);
    }
    let scrollback_len = get_u32(bytes, 16);
    let scroll_offset = get_u32(bytes, 20);
    if scroll_offset > scrollback_len {
        return Err(TerminalSnapshotError::InvalidScrollback);
    }
    let cell_count = get_u32(bytes, 24) as usize;
    if cell_count != usize::from(rows) * usize::from(cols) {
        return Err(TerminalSnapshotError::InvalidCellCount);
    }
    if get_u32(bytes, 28) != 0 {
        return Err(TerminalSnapshotError::ReservedNonzero);
    }
    Ok((
        Header {
            owner_content_revision: DecimalU64(owner_content_revision),
            rows,
            cols,
            cursor_row,
            cursor_col,
            cursor_shape,
            cursor_visible: flags & 1 != 0,
            mouse_tracking: flags & 2 != 0,
            scrollback_len,
            scroll_offset,
            cell_count,
        },
        TERMINAL_SNAPSHOT_HEADER_BYTES,
    ))
}

fn validate_cell(
    bytes: &[u8],
    offset: &mut usize,
    grapheme_total: &mut usize,
) -> Result<(), TerminalSnapshotError> {
    let fixed_end = offset
        .checked_add(14)
        .ok_or(TerminalSnapshotError::LengthOverflow)?;
    if fixed_end > bytes.len() {
        return Err(TerminalSnapshotError::TruncatedCell);
    }
    validate_color(&bytes[*offset..*offset + 4])?;
    validate_color(&bytes[*offset + 4..*offset + 8])?;
    let attributes = get_u16(bytes, *offset + 8);
    if attributes & !ATTR_MASK != 0 {
        return Err(TerminalSnapshotError::InvalidAttributes);
    }
    if !matches!(bytes[*offset + 10], 1 | 2) {
        return Err(TerminalSnapshotError::InvalidWidth);
    }
    if bytes[*offset + 11] != 0 {
        return Err(TerminalSnapshotError::ReservedNonzero);
    }
    let grapheme_len = get_u16(bytes, *offset + 12) as usize;
    if grapheme_len > MAX_TERMINAL_GRAPHEME_BYTES {
        return Err(TerminalSnapshotError::GraphemeTooLarge);
    }
    let end = fixed_end
        .checked_add(grapheme_len)
        .ok_or(TerminalSnapshotError::LengthOverflow)?;
    if end > bytes.len() {
        return Err(TerminalSnapshotError::TruncatedCell);
    }
    str::from_utf8(&bytes[fixed_end..end]).map_err(|_| TerminalSnapshotError::InvalidUtf8)?;
    *grapheme_total = grapheme_total
        .checked_add(grapheme_len)
        .ok_or(TerminalSnapshotError::LengthOverflow)?;
    *offset = end;
    Ok(())
}

fn validate_color(bytes: &[u8]) -> Result<(), TerminalSnapshotError> {
    match bytes[0] {
        0 if bytes[1..].iter().all(|byte| *byte == 0) => Ok(()),
        1 if bytes[2..].iter().all(|byte| *byte == 0) => Ok(()),
        2 => Ok(()),
        0 | 1 => Err(TerminalSnapshotError::ReservedNonzero),
        _ => Err(TerminalSnapshotError::InvalidColor),
    }
}

fn decode_cell(bytes: &[u8], offset: &mut usize) -> Result<TerminalCell, TerminalSnapshotError> {
    let fixed_end = *offset + 14;
    let grapheme_len = get_u16(bytes, *offset + 12) as usize;
    let end = fixed_end + grapheme_len;
    let foreground = decode_color(&bytes[*offset..*offset + 4])?;
    let background = decode_color(&bytes[*offset + 4..*offset + 8])?;
    let attributes = get_u16(bytes, *offset + 8);
    // Cell layout is colors(8), attributes(2), width(1), reserved(1), len(2).
    let width = bytes[*offset + 10];
    let grapheme_start = *offset + 14;
    let grapheme = str::from_utf8(&bytes[grapheme_start..end])
        .map_err(|_| TerminalSnapshotError::InvalidUtf8)?
        .to_owned();
    *offset = end;
    Ok(TerminalCell {
        foreground,
        background,
        attributes,
        width,
        grapheme,
    })
}

fn decode_color(bytes: &[u8]) -> Result<TerminalColor, TerminalSnapshotError> {
    match bytes[0] {
        0 => Ok(TerminalColor::Default),
        1 => Ok(TerminalColor::Palette(bytes[1])),
        2 => Ok(TerminalColor::Rgb {
            red: bytes[1],
            green: bytes[2],
            blue: bytes[3],
        }),
        _ => Err(TerminalSnapshotError::InvalidColor),
    }
}

fn validate_header_fields(
    header: TerminalSnapshotHeader,
    cell_count: usize,
) -> Result<(), TerminalSnapshotError> {
    if header.owner_content_revision.0 == 0 {
        return Err(TerminalSnapshotError::InvalidOwnerContentRevision);
    }
    if header.rows == 0
        || header.rows > MAX_TERMINAL_ROWS
        || header.cols == 0
        || header.cols > MAX_TERMINAL_COLS
    {
        return Err(TerminalSnapshotError::InvalidDimensions);
    }
    if header.cursor_row >= header.rows || header.cursor_col >= header.cols {
        return Err(TerminalSnapshotError::InvalidCursor);
    }
    if header.scroll_offset > header.scrollback_len {
        return Err(TerminalSnapshotError::InvalidScrollback);
    }
    let expected = usize::from(header.rows) * usize::from(header.cols);
    if cell_count != expected {
        return Err(TerminalSnapshotError::InvalidCellCount);
    }
    Ok(())
}

fn validate_borrowed_cell(cell: TerminalCellRef<'_>) -> Result<(), TerminalSnapshotError> {
    if cell.attributes & !ATTR_MASK != 0 {
        return Err(TerminalSnapshotError::InvalidAttributes);
    }
    if !matches!(cell.width, 1 | 2) {
        return Err(TerminalSnapshotError::InvalidWidth);
    }
    if cell.grapheme.len() > MAX_TERMINAL_GRAPHEME_BYTES || cell.grapheme.len() > u16::MAX as usize
    {
        return Err(TerminalSnapshotError::GraphemeTooLarge);
    }
    Ok(())
}

fn put_color(output: &mut Vec<u8>, color: TerminalColor) {
    match color {
        TerminalColor::Default => output.extend_from_slice(&[0, 0, 0, 0]),
        TerminalColor::Palette(index) => output.extend_from_slice(&[1, index, 0, 0]),
        TerminalColor::Rgb { red, green, blue } => output.extend_from_slice(&[2, red, green, blue]),
    }
}

fn get_u16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([bytes[offset], bytes[offset + 1]])
}

fn get_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(
        bytes[offset..offset + 4]
            .try_into()
            .expect("validated field bounds"),
    )
}

fn get_u64(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(
        bytes[offset..offset + 8]
            .try_into()
            .expect("validated field bounds"),
    )
}

fn put_u16(output: &mut Vec<u8>, value: u16) {
    output.extend_from_slice(&value.to_le_bytes());
}
fn put_u32(output: &mut Vec<u8>, value: u32) {
    output.extend_from_slice(&value.to_le_bytes());
}
fn put_u64(output: &mut Vec<u8>, value: u64) {
    output.extend_from_slice(&value.to_le_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cell(
        foreground: TerminalColor,
        background: TerminalColor,
        attributes: u16,
        width: u8,
        grapheme: &str,
    ) -> TerminalCell {
        TerminalCell {
            foreground,
            background,
            attributes,
            width,
            grapheme: grapheme.to_owned(),
        }
    }

    fn sample() -> TerminalSnapshot {
        TerminalSnapshot {
            owner_content_revision: DecimalU64(0x0102_0304_0506_0708),
            rows: 2,
            cols: 2,
            cursor_row: 1,
            cursor_col: 0,
            cursor_shape: CursorShape::Bar,
            cursor_visible: true,
            mouse_tracking: true,
            scrollback_len: 700,
            scroll_offset: 42,
            cells: vec![
                cell(
                    TerminalColor::Default,
                    TerminalColor::Palette(4),
                    0x81,
                    1,
                    "A",
                ),
                cell(
                    TerminalColor::Rgb {
                        red: 1,
                        green: 128,
                        blue: 255,
                    },
                    TerminalColor::Default,
                    0x02,
                    2,
                    "界",
                ),
                cell(
                    TerminalColor::Palette(255),
                    TerminalColor::Rgb {
                        red: 9,
                        green: 8,
                        blue: 7,
                    },
                    0xff,
                    1,
                    "e\u{301}",
                ),
                cell(TerminalColor::Default, TerminalColor::Default, 0, 1, ""),
            ],
        }
    }

    fn encoded() -> Vec<u8> {
        encode_terminal_snapshot(&sample()).unwrap()
    }

    fn set_u16(bytes: &mut [u8], offset: usize, value: u16) {
        bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn set_u32(bytes: &mut [u8], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn set_u64(bytes: &mut [u8], offset: usize, value: u64) {
        bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }

    #[test]
    fn round_trip_preserves_unicode_colors_attributes_and_viewport() {
        let expected = sample();
        let wire = encode_terminal_snapshot(&expected).unwrap();
        assert_eq!(&wire[..4], b"CMTS");
        assert_eq!(get_u16(&wire, 4), 2);
        assert_eq!(get_u64(&wire, 32), expected.owner_content_revision.0);
        assert_eq!(&wire[32..40], &[8, 7, 6, 5, 4, 3, 2, 1]);
        assert_eq!(
            wire.len(),
            TERMINAL_SNAPSHOT_HEADER_BYTES + 4 * 14 + 1 + 3 + 3
        );

        let (actual, capacities) = decode_terminal_snapshot(&wire).unwrap();
        assert_eq!(actual, expected);
        assert_eq!(capacities.cell_slots, 4);
        assert_eq!(
            capacities.cell_slot_bytes,
            actual.cells.capacity() * std::mem::size_of::<TerminalCell>()
        );
        assert_eq!(
            capacities.grapheme_bytes,
            actual
                .cells
                .iter()
                .map(|cell| cell.grapheme.capacity())
                .sum::<usize>()
        );
        assert_eq!(
            capacities.total_owned_bytes,
            capacities.cell_slot_bytes + capacities.grapheme_bytes
        );
        assert!(capacities.total_owned_bytes <= MAX_TERMINAL_DECODED_OWNED_BYTES);
        assert_eq!(encode_terminal_snapshot(&actual).unwrap(), wire);
    }

    #[test]
    fn borrowed_encoder_matches_owned_bytes_without_grapheme_copies() {
        let expected = sample();
        let header = TerminalSnapshotHeader::from(&expected);
        let borrowed = encode_terminal_snapshot_borrowed(header, expected.cells.len(), |index| {
            expected.cells.get(index).map(TerminalCellRef::from)
        })
        .unwrap();
        assert_eq!(borrowed, encode_terminal_snapshot(&expected).unwrap());
        let (decoded, _) = decode_terminal_snapshot(&borrowed).unwrap();
        assert_eq!(decoded, expected);
    }

    #[test]
    fn borrowed_encoder_checks_count_and_cell_bounds_before_output() {
        let expected = sample();
        assert_eq!(
            encode_terminal_snapshot_borrowed(
                TerminalSnapshotHeader::from(&expected),
                expected.cells.len() - 1,
                |_| Some(TerminalCellRef::from(&expected.cells[0])),
            ),
            Err(TerminalSnapshotError::InvalidCellCount)
        );

        assert_eq!(
            encode_terminal_snapshot_borrowed(
                TerminalSnapshotHeader::from(&expected),
                expected.cells.len(),
                |index| {
                    let mut cell = TerminalCellRef::from(&expected.cells[index]);
                    if index == 2 {
                        cell.attributes = 0x100;
                    }
                    Some(cell)
                },
            ),
            Err(TerminalSnapshotError::InvalidAttributes)
        );

        let header = TerminalSnapshotHeader {
            owner_content_revision: DecimalU64(1),
            rows: 256,
            cols: 512,
            cursor_row: 0,
            cursor_col: 0,
            cursor_shape: CursorShape::Block,
            cursor_visible: false,
            mouse_tracking: false,
            scrollback_len: 0,
            scroll_offset: 0,
        };
        let large = "x".repeat(MAX_TERMINAL_GRAPHEME_BYTES);
        assert_eq!(
            encode_terminal_snapshot_borrowed(header, 256 * 512, |_| {
                Some(TerminalCellRef {
                    foreground: TerminalColor::Default,
                    background: TerminalColor::Default,
                    attributes: 0,
                    width: 1,
                    grapheme: &large,
                })
            }),
            Err(TerminalSnapshotError::MessageTooLarge)
        );
    }

    #[test]
    fn borrowed_encoder_rejects_changed_indexed_view() {
        let header = TerminalSnapshotHeader {
            owner_content_revision: DecimalU64(1),
            rows: 1,
            cols: 1,
            cursor_row: 0,
            cursor_col: 0,
            cursor_shape: CursorShape::Block,
            cursor_visible: false,
            mouse_tracking: false,
            scrollback_len: 0,
            scroll_offset: 0,
        };
        let mut pass = 0;
        assert_eq!(
            encode_terminal_snapshot_borrowed(header, 1, |_| {
                pass += 1;
                Some(TerminalCellRef {
                    foreground: TerminalColor::Default,
                    background: TerminalColor::Default,
                    attributes: 0,
                    width: 1,
                    grapheme: if pass == 1 { "" } else { "x" },
                })
            }),
            Err(TerminalSnapshotError::UnstableBorrowedView)
        );

        let mut pass = 0;
        assert_eq!(
            encode_terminal_snapshot_borrowed(header, 1, |_| {
                pass += 1;
                Some(TerminalCellRef {
                    foreground: TerminalColor::Default,
                    background: TerminalColor::Default,
                    attributes: 0,
                    width: 1,
                    grapheme: if pass == 1 { "x" } else { "" },
                })
            }),
            Err(TerminalSnapshotError::UnstableBorrowedView)
        );
    }

    #[test]
    fn rejects_header_bounds_and_reserved_fields() {
        let mut bytes = encoded();
        bytes[4] = 1;
        assert_eq!(
            decode_terminal_snapshot(&bytes),
            Err(TerminalSnapshotError::UnsupportedVersion)
        );

        let mut legacy_v1_layout = encoded();
        legacy_v1_layout[4..6].copy_from_slice(&1_u16.to_le_bytes());
        legacy_v1_layout.drain(32..40);
        assert_eq!(
            decode_terminal_snapshot(&legacy_v1_layout),
            Err(TerminalSnapshotError::UnsupportedVersion),
            "the old 32-byte CMTS v1 header is not accepted"
        );

        let mut bytes = encoded();
        set_u16(&mut bytes, 6, 0);
        assert_eq!(
            decode_terminal_snapshot(&bytes),
            Err(TerminalSnapshotError::InvalidDimensions)
        );

        let mut bytes = encoded();
        set_u16(&mut bytes, 10, 2);
        assert_eq!(
            decode_terminal_snapshot(&bytes),
            Err(TerminalSnapshotError::InvalidCursor)
        );

        let mut bytes = encoded();
        bytes[15] |= 0x80;
        assert_eq!(
            decode_terminal_snapshot(&bytes),
            Err(TerminalSnapshotError::InvalidFlags)
        );

        let mut bytes = encoded();
        set_u32(&mut bytes, 20, 701);
        assert_eq!(
            decode_terminal_snapshot(&bytes),
            Err(TerminalSnapshotError::InvalidScrollback)
        );

        let mut bytes = encoded();
        set_u32(&mut bytes, 24, 3);
        assert_eq!(
            decode_terminal_snapshot(&bytes),
            Err(TerminalSnapshotError::InvalidCellCount)
        );

        let mut bytes = encoded();
        set_u64(&mut bytes, 32, 0);
        assert_eq!(
            decode_terminal_snapshot(&bytes),
            Err(TerminalSnapshotError::InvalidOwnerContentRevision)
        );

        let mut bytes = encoded();
        bytes[31] = 1;
        assert_eq!(
            decode_terminal_snapshot(&bytes),
            Err(TerminalSnapshotError::ReservedNonzero)
        );
    }

    #[test]
    fn rejects_malformed_cell_fields_and_lengths() {
        let first = TERMINAL_SNAPSHOT_HEADER_BYTES;

        let mut bytes = encoded();
        bytes[first] = 9;
        assert_eq!(
            decode_terminal_snapshot(&bytes),
            Err(TerminalSnapshotError::InvalidColor)
        );

        let mut bytes = encoded();
        bytes[first + 1] = 1;
        assert_eq!(
            decode_terminal_snapshot(&bytes),
            Err(TerminalSnapshotError::ReservedNonzero)
        );

        let mut bytes = encoded();
        set_u16(&mut bytes, first + 8, 0x100);
        assert_eq!(
            decode_terminal_snapshot(&bytes),
            Err(TerminalSnapshotError::InvalidAttributes)
        );

        let mut bytes = encoded();
        bytes[first + 10] = 0;
        assert_eq!(
            decode_terminal_snapshot(&bytes),
            Err(TerminalSnapshotError::InvalidWidth)
        );

        let mut bytes = encoded();
        bytes[first + 11] = 1;
        assert_eq!(
            decode_terminal_snapshot(&bytes),
            Err(TerminalSnapshotError::ReservedNonzero)
        );

        let mut bytes = encoded();
        set_u16(
            &mut bytes,
            first + 12,
            (MAX_TERMINAL_GRAPHEME_BYTES + 1) as u16,
        );
        assert_eq!(
            decode_terminal_snapshot(&bytes),
            Err(TerminalSnapshotError::GraphemeTooLarge)
        );

        let mut bytes = encoded();
        bytes[first + 14] = 0xff;
        assert_eq!(
            decode_terminal_snapshot(&bytes),
            Err(TerminalSnapshotError::InvalidUtf8)
        );

        let mut bytes = encoded();
        bytes.pop();
        assert_eq!(
            decode_terminal_snapshot(&bytes),
            Err(TerminalSnapshotError::TruncatedCell)
        );

        let mut bytes = encoded();
        bytes.push(0);
        assert_eq!(
            decode_terminal_snapshot(&bytes),
            Err(TerminalSnapshotError::TrailingBytes)
        );
    }

    #[test]
    fn rejects_oversize_payload_before_parsing_and_invalid_encode_values() {
        let mut bytes = vec![0; MAX_TERMINAL_SNAPSHOT_BYTES + 1];
        assert_eq!(
            decode_terminal_snapshot(&bytes),
            Err(TerminalSnapshotError::MessageTooLarge)
        );
        bytes.clear();

        let mut snapshot = sample();
        snapshot.cells[0].grapheme = "x".repeat(MAX_TERMINAL_GRAPHEME_BYTES + 1);
        assert_eq!(
            encode_terminal_snapshot(&snapshot),
            Err(TerminalSnapshotError::GraphemeTooLarge)
        );

        let mut snapshot = sample();
        snapshot.scroll_offset = snapshot.scrollback_len + 1;
        assert_eq!(
            encode_terminal_snapshot(&snapshot),
            Err(TerminalSnapshotError::InvalidScrollback)
        );

        let mut snapshot = sample();
        snapshot.owner_content_revision = DecimalU64(0);
        assert_eq!(
            encode_terminal_snapshot(&snapshot),
            Err(TerminalSnapshotError::InvalidOwnerContentRevision)
        );
    }

    #[test]
    fn maximum_grid_decodes_with_reported_owned_capacity_below_limit() {
        let rows = MAX_TERMINAL_ROWS;
        let cols = MAX_TERMINAL_COLS;
        let count = usize::from(rows) * usize::from(cols);
        let mut wire = Vec::with_capacity(TERMINAL_SNAPSHOT_HEADER_BYTES + count * 14);
        wire.extend_from_slice(MAGIC);
        put_u16(&mut wire, VERSION);
        put_u16(&mut wire, rows);
        put_u16(&mut wire, cols);
        put_u16(&mut wire, 0);
        put_u16(&mut wire, 0);
        wire.extend_from_slice(&[0, 0]);
        put_u32(&mut wire, 0);
        put_u32(&mut wire, 0);
        put_u32(&mut wire, count as u32);
        put_u32(&mut wire, 0);
        put_u64(&mut wire, 1);
        for _ in 0..count {
            wire.extend_from_slice(&[0; 10]);
            wire.extend_from_slice(&[1, 0]);
            put_u16(&mut wire, 0);
        }
        let (snapshot, capacity) = decode_terminal_snapshot(&wire).unwrap();
        assert_eq!(snapshot.cells.len(), count);
        assert_eq!(capacity.cell_slots, count);
        assert_eq!(capacity.grapheme_bytes, 0);
        assert!(capacity.total_owned_bytes <= MAX_TERMINAL_DECODED_OWNED_BYTES);
    }
}
