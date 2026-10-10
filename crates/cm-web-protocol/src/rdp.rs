//! Bounded CMRF v1 framing for lossless RDP framebuffer tiles.
//!
//! This module validates framing and PNG declarations without decoding image
//! data. Consumers must still validate PNG CRCs and decompression limits.
//!
//! The complete payload is at most 16 MiB and uses little-endian fields. Its
//! 48-byte header is: `CMRF`, version `u16=1`, header length `u16=48`, flags
//! `u16` (bit 0 means delta), zero reserved `u16`, stream epoch, frame sequence,
//! and base sequence as `u64` (base zero means keyframe), width/height as
//! `u16`, rectangle count `u16`, zero reserved `u16`, and total PNG bytes
//! `u32`. Each rectangle is tag `u8=1`, zero reserved `u8`, x/y/width/height
//! `u16`, PNG length `u32`, then one PNG. The 12-byte end record is tag
//! `u8=0xff`, three zero bytes, rectangle count `u16`, zero `u16`, and total
//! PNG bytes `u32`. Rectangles are strictly increasing row-major cells of a
//! 64x64 grid, clipped at right/bottom edges. A keyframe covers every cell;
//! a delta has at least one cell and may cover all cells. A delta's base is
//! the last completely presented and acknowledged frame, never a queued or
//! merely decoded frame. Dimensions are fixed within a stream epoch and
//! capped at 1920x1080; they may change only on a higher-epoch full keyframe.
//! PNG CRC and complete decoder validation are consumer duties.

use std::convert::TryInto;

pub const MAX_RDP_FRAME_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_RDP_WIDTH: u16 = 1920;
pub const MAX_RDP_HEIGHT: u16 = 1080;
pub const RDP_TILE_SIZE: u16 = 64;
pub const MAX_RDP_TILE_PNG_BYTES: usize = 20 * 1024;
pub const CMRF_HEADER_BYTES: usize = 48;
pub const CMRF_RECT_HEADER_BYTES: usize = 14;
pub const CMRF_END_BYTES: usize = 12;

const CMRF_MAGIC: &[u8; 4] = b"CMRF";
const CMRF_VERSION: u16 = 1;
const FLAG_DELTA: u16 = 1;
const RECT_TAG: u8 = 1;
const END_TAG: u8 = 0xff;
const PNG_SIGNATURE: &[u8; 8] = b"\x89PNG\r\n\x1a\n";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RdpFrameHeader {
    pub stream_epoch: u64,
    pub frame_sequence: u64,
    /// `None` identifies a keyframe; deltas name their acknowledged base.
    pub base_sequence: Option<u64>,
    pub width: u16,
    pub height: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RdpPngTile<'a> {
    pub x: u16,
    pub y: u16,
    pub width: u16,
    pub height: u16,
    pub png: &'a [u8],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RdpFrameError {
    TooShort,
    TooLarge,
    InvalidMagic,
    UnsupportedVersion,
    InvalidHeader,
    InvalidFlags,
    InvalidDimensions,
    InvalidSequence,
    InvalidRectangleCount,
    InvalidRectangle,
    InvalidPngHeader,
    PngTileTooLarge,
    InvalidEnd,
    TrailingBytes,
    StaleEpoch,
    StaleBaseline,
    AllocationFailed,
}

#[derive(Debug)]
pub struct RdpFrame<'a> {
    header: RdpFrameHeader,
    bytes: &'a [u8],
    rectangle_count: u16,
    total_png_bytes: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RdpFrameRect<'a> {
    pub x: u16,
    pub y: u16,
    pub width: u16,
    pub height: u16,
    pub png: &'a [u8],
}

#[derive(Debug)]
pub struct RdpFrameRects<'a> {
    bytes: &'a [u8],
    offset: usize,
    remaining: u16,
}

impl RdpFrame<'_> {
    pub const fn header(&self) -> RdpFrameHeader {
        self.header
    }

    pub const fn rectangle_count(&self) -> u16 {
        self.rectangle_count
    }

    pub const fn total_png_bytes(&self) -> u32 {
        self.total_png_bytes
    }

    pub fn rectangles(&self) -> RdpFrameRects<'_> {
        RdpFrameRects {
            bytes: self.bytes,
            offset: CMRF_HEADER_BYTES,
            remaining: self.rectangle_count,
        }
    }

    /// Check the frame against the current gateway stream and presented base.
    /// A keyframe replaces any base; a delta must match it exactly.
    pub fn validate_baseline(
        &self,
        current_epoch: u64,
        acknowledged_sequence: Option<u64>,
    ) -> Result<(), RdpFrameError> {
        if self.header.stream_epoch != current_epoch {
            return Err(RdpFrameError::StaleEpoch);
        }
        if self.header.base_sequence.is_some() && self.header.base_sequence != acknowledged_sequence
        {
            return Err(RdpFrameError::StaleBaseline);
        }
        Ok(())
    }
}

impl<'a> Iterator for RdpFrameRects<'a> {
    type Item = RdpFrameRect<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        // `parse_rdp_frame` validates the complete borrowed record before it
        // constructs this iterator, so these bounded reads cannot fail.
        let record = &self.bytes[self.offset..];
        let png_len = read_u32(record, 10) as usize;
        let png_start = CMRF_RECT_HEADER_BYTES;
        let png_end = png_start + png_len;
        let rect = RdpFrameRect {
            x: read_u16(record, 2),
            y: read_u16(record, 4),
            width: read_u16(record, 6),
            height: read_u16(record, 8),
            png: &record[png_start..png_end],
        };
        self.offset += CMRF_RECT_HEADER_BYTES + png_len;
        self.remaining -= 1;
        Some(rect)
    }
}

/// Parse and strictly validate a CMRF v1 frame without copying its PNG bytes.
pub fn parse_rdp_frame(bytes: &[u8]) -> Result<RdpFrame<'_>, RdpFrameError> {
    if bytes.len() < CMRF_HEADER_BYTES + CMRF_END_BYTES {
        return Err(RdpFrameError::TooShort);
    }
    if bytes.len() > MAX_RDP_FRAME_BYTES {
        return Err(RdpFrameError::TooLarge);
    }
    if &bytes[..4] != CMRF_MAGIC {
        return Err(RdpFrameError::InvalidMagic);
    }
    if read_u16(bytes, 4) != CMRF_VERSION {
        return Err(RdpFrameError::UnsupportedVersion);
    }
    if read_u16(bytes, 6) as usize != CMRF_HEADER_BYTES
        || read_u16(bytes, 10) != 0
        || read_u16(bytes, 42) != 0
    {
        return Err(RdpFrameError::InvalidHeader);
    }
    let flags = read_u16(bytes, 8);
    if flags & !FLAG_DELTA != 0 {
        return Err(RdpFrameError::InvalidFlags);
    }
    let stream_epoch = read_u64(bytes, 12);
    let frame_sequence = read_u64(bytes, 20);
    let raw_base = read_u64(bytes, 28);
    if stream_epoch == 0 || frame_sequence == 0 {
        return Err(RdpFrameError::InvalidSequence);
    }
    let is_delta = flags & FLAG_DELTA != 0;
    if is_delta != (raw_base != 0) {
        return Err(RdpFrameError::InvalidSequence);
    }
    let header = RdpFrameHeader {
        stream_epoch,
        frame_sequence,
        base_sequence: is_delta.then_some(raw_base),
        width: read_u16(bytes, 36),
        height: read_u16(bytes, 38),
    };
    validate_dimensions(header.width, header.height)?;
    if header
        .base_sequence
        .is_some_and(|base| base >= frame_sequence)
    {
        return Err(RdpFrameError::InvalidSequence);
    }

    let rectangle_count = read_u16(bytes, 40);
    let max_rectangles = tile_columns(header.width) * tile_rows(header.height);
    if rectangle_count == 0 || usize::from(rectangle_count) > max_rectangles {
        return Err(RdpFrameError::InvalidRectangleCount);
    }
    if header.base_sequence.is_none() && usize::from(rectangle_count) != max_rectangles {
        return Err(RdpFrameError::InvalidRectangleCount);
    }

    let declared_png_bytes = read_u32(bytes, 44);
    let mut offset = CMRF_HEADER_BYTES;
    let mut png_sum = 0usize;
    let mut previous_tile = None;
    for _ in 0..rectangle_count {
        let record_header = bytes
            .get(offset..offset + CMRF_RECT_HEADER_BYTES)
            .ok_or(RdpFrameError::TooShort)?;
        if record_header[0] != RECT_TAG || record_header[1] != 0 {
            return Err(RdpFrameError::InvalidRectangle);
        }
        let x = read_u16(record_header, 2);
        let y = read_u16(record_header, 4);
        let width = read_u16(record_header, 6);
        let height = read_u16(record_header, 8);
        let png_len = read_u32(record_header, 10) as usize;
        let tile_index = validate_tile(header.width, header.height, x, y, width, height)?;
        if previous_tile.is_some_and(|previous| tile_index <= previous) {
            return Err(RdpFrameError::InvalidRectangle);
        }
        previous_tile = Some(tile_index);
        if png_len > MAX_RDP_TILE_PNG_BYTES {
            return Err(RdpFrameError::PngTileTooLarge);
        }
        let png_start = offset + CMRF_RECT_HEADER_BYTES;
        let png_end = png_start
            .checked_add(png_len)
            .ok_or(RdpFrameError::TooLarge)?;
        let png = bytes
            .get(png_start..png_end)
            .ok_or(RdpFrameError::TooShort)?;
        validate_png_header(png, width, height)?;
        png_sum = png_sum
            .checked_add(png_len)
            .ok_or(RdpFrameError::TooLarge)?;
        offset = png_end;
    }

    let end = bytes
        .get(offset..offset + CMRF_END_BYTES)
        .ok_or(RdpFrameError::TooShort)?;
    if end[0] != END_TAG
        || end[1..4] != [0, 0, 0]
        || read_u16(end, 4) != rectangle_count
        || read_u16(end, 6) != 0
        || read_u32(end, 8) as usize != png_sum
        || png_sum != declared_png_bytes as usize
    {
        return Err(RdpFrameError::InvalidEnd);
    }
    if offset + CMRF_END_BYTES != bytes.len() {
        return Err(RdpFrameError::TrailingBytes);
    }

    Ok(RdpFrame {
        header,
        bytes,
        rectangle_count,
        total_png_bytes: declared_png_bytes,
    })
}

/// Encode a complete CMRF v1 payload from borrowed PNG tile buffers.
pub fn encode_rdp_frame(
    header: RdpFrameHeader,
    tiles: &[RdpPngTile<'_>],
) -> Result<Vec<u8>, RdpFrameError> {
    validate_dimensions(header.width, header.height)?;
    if header.stream_epoch == 0
        || header.frame_sequence == 0
        || header
            .base_sequence
            .is_some_and(|base| base == 0 || base >= header.frame_sequence)
    {
        return Err(RdpFrameError::InvalidSequence);
    }
    let count = tiles.len();
    let max_rectangles = tile_columns(header.width) * tile_rows(header.height);
    if count == 0
        || count > max_rectangles
        || (header.base_sequence.is_none() && count != max_rectangles)
    {
        return Err(RdpFrameError::InvalidRectangleCount);
    }
    let mut png_sum = 0usize;
    let mut previous_tile = None;
    for tile in tiles {
        let tile_index = validate_tile(
            header.width,
            header.height,
            tile.x,
            tile.y,
            tile.width,
            tile.height,
        )?;
        if previous_tile.is_some_and(|previous| tile_index <= previous) {
            return Err(RdpFrameError::InvalidRectangle);
        }
        previous_tile = Some(tile_index);
        if tile.png.len() > MAX_RDP_TILE_PNG_BYTES {
            return Err(RdpFrameError::PngTileTooLarge);
        }
        validate_png_header(tile.png, tile.width, tile.height)?;
        png_sum = png_sum
            .checked_add(tile.png.len())
            .ok_or(RdpFrameError::TooLarge)?;
    }
    let total = CMRF_HEADER_BYTES
        .checked_add(
            count
                .checked_mul(CMRF_RECT_HEADER_BYTES)
                .ok_or(RdpFrameError::TooLarge)?,
        )
        .and_then(|size| size.checked_add(png_sum))
        .and_then(|size| size.checked_add(CMRF_END_BYTES))
        .ok_or(RdpFrameError::TooLarge)?;
    if total > MAX_RDP_FRAME_BYTES || png_sum > u32::MAX as usize || count > u16::MAX as usize {
        return Err(RdpFrameError::TooLarge);
    }
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(total)
        .map_err(|_| RdpFrameError::AllocationFailed)?;
    if bytes.capacity() > MAX_RDP_FRAME_BYTES {
        return Err(RdpFrameError::AllocationFailed);
    }

    bytes.extend_from_slice(CMRF_MAGIC);
    put_u16(&mut bytes, CMRF_VERSION);
    put_u16(&mut bytes, CMRF_HEADER_BYTES as u16);
    put_u16(
        &mut bytes,
        if header.base_sequence.is_some() {
            FLAG_DELTA
        } else {
            0
        },
    );
    put_u16(&mut bytes, 0);
    put_u64(&mut bytes, header.stream_epoch);
    put_u64(&mut bytes, header.frame_sequence);
    put_u64(&mut bytes, header.base_sequence.unwrap_or(0));
    put_u16(&mut bytes, header.width);
    put_u16(&mut bytes, header.height);
    put_u16(&mut bytes, count as u16);
    put_u16(&mut bytes, 0);
    put_u32(&mut bytes, png_sum as u32);
    for tile in tiles {
        bytes.push(RECT_TAG);
        bytes.push(0);
        put_u16(&mut bytes, tile.x);
        put_u16(&mut bytes, tile.y);
        put_u16(&mut bytes, tile.width);
        put_u16(&mut bytes, tile.height);
        put_u32(&mut bytes, tile.png.len() as u32);
        bytes.extend_from_slice(tile.png);
    }
    bytes.push(END_TAG);
    bytes.extend_from_slice(&[0, 0, 0]);
    put_u16(&mut bytes, count as u16);
    put_u16(&mut bytes, 0);
    put_u32(&mut bytes, png_sum as u32);
    debug_assert_eq!(bytes.len(), total);
    Ok(bytes)
}

fn validate_dimensions(width: u16, height: u16) -> Result<(), RdpFrameError> {
    if width == 0 || height == 0 || width > MAX_RDP_WIDTH || height > MAX_RDP_HEIGHT {
        Err(RdpFrameError::InvalidDimensions)
    } else {
        Ok(())
    }
}

fn tile_columns(width: u16) -> usize {
    usize::from(width).div_ceil(usize::from(RDP_TILE_SIZE))
}

fn tile_rows(height: u16) -> usize {
    usize::from(height).div_ceil(usize::from(RDP_TILE_SIZE))
}

fn validate_tile(
    frame_width: u16,
    frame_height: u16,
    x: u16,
    y: u16,
    width: u16,
    height: u16,
) -> Result<usize, RdpFrameError> {
    if width == 0
        || height == 0
        || x >= frame_width
        || y >= frame_height
        || !x.is_multiple_of(RDP_TILE_SIZE)
        || !y.is_multiple_of(RDP_TILE_SIZE)
    {
        return Err(RdpFrameError::InvalidRectangle);
    }
    let expected_width = (frame_width - x).min(RDP_TILE_SIZE);
    let expected_height = (frame_height - y).min(RDP_TILE_SIZE);
    if width != expected_width || height != expected_height {
        return Err(RdpFrameError::InvalidRectangle);
    }
    let row = usize::from(y / RDP_TILE_SIZE);
    let column = usize::from(x / RDP_TILE_SIZE);
    row.checked_mul(tile_columns(frame_width))
        .and_then(|index| index.checked_add(column))
        .ok_or(RdpFrameError::InvalidRectangle)
}

fn validate_png_header(png: &[u8], width: u16, height: u16) -> Result<(), RdpFrameError> {
    if png.len() < 33
        || &png[..8] != PNG_SIGNATURE
        || read_u32_be(png, 8) != 13
        || &png[12..16] != b"IHDR"
    {
        return Err(RdpFrameError::InvalidPngHeader);
    }
    if read_u32_be(png, 16) != u32::from(width)
        || read_u32_be(png, 20) != u32::from(height)
        || png[24] != 8
        || png[25] != 6
        || png[26..29] != [0, 0, 0]
    {
        return Err(RdpFrameError::InvalidPngHeader);
    }
    Ok(())
}

fn read_u16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(bytes[offset..offset + 2].try_into().expect("validated u16"))
}

fn read_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().expect("validated u32"))
}

fn read_u32_be(bytes: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes(bytes[offset..offset + 4].try_into().expect("validated u32"))
}

fn read_u64(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().expect("validated u64"))
}

fn put_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn put_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn put_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_png(width: u16, height: u16) -> Vec<u8> {
        let mut png = Vec::from(PNG_SIGNATURE.as_slice());
        png.extend_from_slice(&13_u32.to_be_bytes());
        png.extend_from_slice(b"IHDR");
        png.extend_from_slice(&u32::from(width).to_be_bytes());
        png.extend_from_slice(&u32::from(height).to_be_bytes());
        png.extend_from_slice(&[8, 6, 0, 0, 0]);
        png.extend_from_slice(&[0; 4]); // CRC is validated by the browser decoder.
        png.extend_from_slice(&[0; 12]); // bounded body placeholder for protocol tests.
        png
    }

    fn one_tile(png: &[u8]) -> RdpPngTile<'_> {
        RdpPngTile {
            x: 0,
            y: 0,
            width: 16,
            height: 16,
            png,
        }
    }

    #[test]
    fn cmrf_v1_one_pixel_keyframe_matches_fixed_wire_golden() {
        // A minimal fixed RGBA8 IHDR fixture. Full PNG CRC/stream validation is
        // intentionally performed by the downstream image decoder.
        const PNG: [u8; 33] = [
            0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48,
            0x44, 0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        const EXPECTED: [u8; 107] = [
            // Fixed 48-byte CMRF header.
            0x43, 0x4d, 0x52, 0x46, 0x01, 0x00, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x01, 0x00,
            0x00, 0x00, 0x21, 0x00, 0x00, 0x00,
            // One 1x1 rectangle descriptor and its borrowed PNG bytes.
            0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x21, 0x00, 0x00, 0x00,
            0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48,
            0x44, 0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, // Fixed 12-byte END record.
            0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x21, 0x00, 0x00, 0x00,
        ];
        let header = RdpFrameHeader {
            stream_epoch: 1,
            frame_sequence: 2,
            base_sequence: None,
            width: 1,
            height: 1,
        };
        let encoded = encode_rdp_frame(
            header,
            &[RdpPngTile {
                x: 0,
                y: 0,
                width: 1,
                height: 1,
                png: PNG.as_slice(),
            }],
        )
        .unwrap();
        assert_eq!(encoded.as_slice(), EXPECTED.as_slice());
        assert_eq!(
            &EXPECTED[..CMRF_HEADER_BYTES],
            &[
                0x43, 0x4d, 0x52, 0x46, 0x01, 0x00, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x01, 0x00,
                0x00, 0x00, 0x21, 0x00, 0x00, 0x00,
            ]
        );
        assert_eq!(
            &EXPECTED[48..62],
            &[
                0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x21, 0x00, 0x00, 0x00
            ]
        );
        assert_eq!(
            &EXPECTED[EXPECTED.len() - CMRF_END_BYTES..],
            &[
                0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x21, 0x00, 0x00, 0x00
            ]
        );

        let parsed = parse_rdp_frame(&EXPECTED).unwrap();
        assert_eq!(parsed.header(), header);
        assert_eq!(parsed.rectangle_count(), 1);
        assert_eq!(parsed.total_png_bytes(), PNG.len() as u32);
        assert_eq!(
            parsed.rectangles().next(),
            Some(RdpFrameRect {
                x: 0,
                y: 0,
                width: 1,
                height: 1,
                png: PNG.as_slice(),
            })
        );
    }

    #[test]
    fn keyframe_and_delta_round_trip_borrow_png_tiles() {
        let png = test_png(16, 16);
        let tile = one_tile(&png);
        let keyframe = encode_rdp_frame(
            RdpFrameHeader {
                stream_epoch: 2,
                frame_sequence: 1,
                base_sequence: None,
                width: 16,
                height: 16,
            },
            &[tile],
        )
        .unwrap();
        let parsed = parse_rdp_frame(&keyframe).unwrap();
        assert_eq!(parsed.header().base_sequence, None);
        assert_eq!(parsed.rectangle_count(), 1);
        assert_eq!(parsed.rectangles().next().unwrap().png, png);
        parsed.validate_baseline(2, None).unwrap();

        let delta = encode_rdp_frame(
            RdpFrameHeader {
                stream_epoch: 2,
                frame_sequence: 2,
                base_sequence: Some(1),
                width: 16,
                height: 16,
            },
            &[tile],
        )
        .unwrap();
        let parsed = parse_rdp_frame(&delta).unwrap();
        assert_eq!(parsed.header().base_sequence, Some(1));
        parsed.validate_baseline(2, Some(1)).unwrap();
        assert_eq!(
            parsed.validate_baseline(2, Some(9)),
            Err(RdpFrameError::StaleBaseline)
        );
        assert_eq!(
            parsed.validate_baseline(3, Some(1)),
            Err(RdpFrameError::StaleEpoch)
        );
    }

    #[test]
    fn keyframe_requires_complete_tile_grid_but_delta_may_cover_all_tiles() {
        let png = test_png(64, 64);
        let tile = RdpPngTile {
            x: 0,
            y: 0,
            width: 64,
            height: 64,
            png: &png,
        };
        assert_eq!(
            encode_rdp_frame(
                RdpFrameHeader {
                    stream_epoch: 1,
                    frame_sequence: 1,
                    base_sequence: None,
                    width: 128,
                    height: 64
                },
                &[tile]
            ),
            Err(RdpFrameError::InvalidRectangleCount)
        );
        let second_png = test_png(64, 64);
        let tiles = [
            tile,
            RdpPngTile {
                x: 64,
                y: 0,
                width: 64,
                height: 64,
                png: &second_png,
            },
        ];
        let all_tiles_delta = encode_rdp_frame(
            RdpFrameHeader {
                stream_epoch: 1,
                frame_sequence: 2,
                base_sequence: Some(1),
                width: 128,
                height: 64,
            },
            &tiles,
        )
        .unwrap();
        assert_eq!(
            parse_rdp_frame(&all_tiles_delta).unwrap().rectangle_count(),
            2
        );
    }

    #[test]
    fn parser_rejects_bad_bounds_order_end_and_trailing_bytes() {
        let png = test_png(16, 16);
        let tile = one_tile(&png);
        let encoded = encode_rdp_frame(
            RdpFrameHeader {
                stream_epoch: 1,
                frame_sequence: 1,
                base_sequence: None,
                width: 16,
                height: 16,
            },
            &[tile],
        )
        .unwrap();
        let mut bad = encoded.clone();
        bad[48 + 2..48 + 4].copy_from_slice(&1_u16.to_le_bytes());
        assert_eq!(
            parse_rdp_frame(&bad).unwrap_err(),
            RdpFrameError::InvalidRectangle
        );
        let mut bad = encoded.clone();
        let end = bad.len() - CMRF_END_BYTES;
        bad[end + 4..end + 6].copy_from_slice(&2_u16.to_le_bytes());
        assert_eq!(
            parse_rdp_frame(&bad).unwrap_err(),
            RdpFrameError::InvalidEnd
        );
        let mut bad = encoded;
        bad.push(0);
        assert_eq!(
            parse_rdp_frame(&bad).unwrap_err(),
            RdpFrameError::TrailingBytes
        );
    }
}
