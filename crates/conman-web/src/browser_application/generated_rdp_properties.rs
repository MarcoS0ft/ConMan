//! Deterministic generated properties for the bounded RDP frame decoder.

use std::sync::Arc;

use cm_web_protocol::{RdpFrameHeader, RdpPngTile};

use super::{RdpDecodeError, RdpFrameAnnouncement, decode_rdp_frame, decode_rdp_png_tile};

const EDGE_DIMENSIONS: &[(u16, u16)] = &[
    (1, 1),
    (1, 63),
    (1, 65),
    (63, 64),
    (64, 64),
    (65, 65),
    (127, 129),
    (129, 127),
];

fn announcement(epoch: u64, sequence: u64, base_sequence: Option<u64>) -> RdpFrameAnnouncement {
    let wire_session_id =
        cm_web_protocol::parse_strict(b"\"00000000-0000-4000-8000-000000000001\"")
            .expect("fixed test UUID is valid");
    RdpFrameAnnouncement {
        wire_session_id,
        generation: 1,
        frame_epoch: epoch,
        frame_sequence: sequence,
        base_sequence,
    }
}

fn generated_pixels(width: u16, height: u16, seed: u32) -> Vec<u8> {
    let mut pixels = Vec::with_capacity(usize::from(width) * usize::from(height) * 4);
    for y in 0..u32::from(height) {
        for x in 0..u32::from(width) {
            pixels.extend_from_slice(&[
                (x.wrapping_mul(17)
                    .wrapping_add(y.wrapping_mul(29))
                    .wrapping_add(seed * 13)
                    & 0xff) as u8,
                (x.wrapping_mul(11)
                    .wrapping_add(y.wrapping_mul(7))
                    .wrapping_add(seed * 31)
                    & 0xff) as u8,
                ((x ^ y ^ seed.wrapping_mul(19)) & 0xff) as u8,
                0xff,
            ]);
        }
    }
    pixels
}

fn png_rgba(width: u16, height: u16, pixels: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::new();
    {
        let mut encoder = png::Encoder::new(&mut bytes, u32::from(width), u32::from(height));
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        let mut writer = encoder.write_header().expect("bounded test PNG header");
        writer
            .write_image_data(pixels)
            .expect("bounded test PNG pixels");
    }
    bytes
}

fn tile_bounds(width: u16, height: u16, tile_index: usize) -> (u16, u16, u16, u16) {
    let tile_size = usize::from(cm_web_protocol::RDP_TILE_SIZE);
    let columns = usize::from(width).div_ceil(tile_size);
    let x = (tile_index % columns) * tile_size;
    let y = (tile_index / columns) * tile_size;
    (
        x as u16,
        y as u16,
        (usize::from(width) - x).min(tile_size) as u16,
        (usize::from(height) - y).min(tile_size) as u16,
    )
}

fn tile_pixels(canvas: &[u8], width: u16, bounds: (u16, u16, u16, u16)) -> Vec<u8> {
    let (x, y, tile_width, tile_height) = bounds;
    let mut pixels = Vec::with_capacity(usize::from(tile_width) * usize::from(tile_height) * 4);
    for row in usize::from(y)..usize::from(y + tile_height) {
        let start = (row * usize::from(width) + usize::from(x)) * 4;
        let end = start + usize::from(tile_width) * 4;
        pixels.extend_from_slice(&canvas[start..end]);
    }
    pixels
}

fn encoded_frame(
    width: u16,
    height: u16,
    sequence: u64,
    base_sequence: Option<u64>,
    canvas: &[u8],
    tile_indices: &[usize],
) -> Vec<u8> {
    let pngs: Vec<Vec<u8>> = tile_indices
        .iter()
        .map(|&index| {
            let bounds = tile_bounds(width, height, index);
            png_rgba(bounds.2, bounds.3, &tile_pixels(canvas, width, bounds))
        })
        .collect();
    let tiles: Vec<RdpPngTile<'_>> = tile_indices
        .iter()
        .zip(&pngs)
        .map(|(&index, png)| {
            let (x, y, tile_width, tile_height) = tile_bounds(width, height, index);
            RdpPngTile {
                x,
                y,
                width: tile_width,
                height: tile_height,
                png,
            }
        })
        .collect();
    cm_web_protocol::encode_rdp_frame(
        RdpFrameHeader {
            stream_epoch: 1,
            frame_sequence: sequence,
            base_sequence,
            width,
            height,
        },
        &tiles,
    )
    .expect("generated tile set is valid CMRF")
}

fn all_tile_indices(width: u16, height: u16) -> Vec<usize> {
    let tile_size = usize::from(cm_web_protocol::RDP_TILE_SIZE);
    let columns = usize::from(width).div_ceil(tile_size);
    let rows = usize::from(height).div_ceil(tile_size);
    (0..columns * rows).collect()
}

fn delta_tile_indices(tile_count: usize) -> Vec<usize> {
    let candidates = [0, (tile_count - 1) / 2, tile_count - 1];
    let mut selected = Vec::with_capacity(candidates.len());
    for index in candidates {
        if !selected.contains(&index) {
            selected.push(index);
        }
    }
    selected
}

fn apply_tiles(target: &mut [u8], source: &[u8], width: u16, height: u16, tiles: &[usize]) {
    for &index in tiles {
        let (x, y, tile_width, tile_height) = tile_bounds(width, height, index);
        for row in usize::from(y)..usize::from(y + tile_height) {
            let start = (row * usize::from(width) + usize::from(x)) * 4;
            let end = start + usize::from(tile_width) * 4;
            target[start..end].copy_from_slice(&source[start..end]);
        }
    }
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = 0u32.wrapping_sub(crc & 1);
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

fn set_ihdr_u32(png: &mut [u8], offset: usize, value: u32) {
    png[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
    let checksum = crc32(&png[12..29]);
    png[29..33].copy_from_slice(&checksum.to_be_bytes());
}

fn set_ihdr_byte(png: &mut [u8], offset: usize, value: u8) {
    png[offset] = value;
    let checksum = crc32(&png[12..29]);
    png[29..33].copy_from_slice(&checksum.to_be_bytes());
}

#[test]
fn generated_keyframes_and_deltas_match_independent_rgba_canvases() {
    for &(width, height) in EDGE_DIMENSIONS {
        for seed in 1..=2 {
            let initial_expected = generated_pixels(width, height, seed);
            let all_tiles = all_tile_indices(width, height);
            let keyframe_bytes =
                encoded_frame(width, height, 1, None, &initial_expected, &all_tiles);
            let keyframe = decode_rdp_frame(
                &keyframe_bytes,
                &announcement(1, 1, None),
                None,
                Some((width, height)),
            )
            .expect("generated full keyframe decodes");
            assert_eq!(
                keyframe.rgba, initial_expected,
                "keyframe {width}x{height} seed {seed}"
            );

            let selected_tiles = delta_tile_indices(all_tiles.len());
            let changed_pixels = generated_pixels(width, height, seed + 17);
            let mut updated_expected = initial_expected.clone();
            apply_tiles(
                &mut updated_expected,
                &changed_pixels,
                width,
                height,
                &selected_tiles,
            );
            let baseline = Arc::new(keyframe);
            let baseline_before = baseline.rgba.clone();
            let delta_bytes =
                encoded_frame(width, height, 2, Some(1), &changed_pixels, &selected_tiles);
            let delta = decode_rdp_frame(
                &delta_bytes,
                &announcement(1, 2, Some(1)),
                Some((1, 1, Arc::clone(&baseline))),
                Some((width, height)),
            )
            .expect("generated valid delta decodes");
            assert_eq!(
                delta.rgba, updated_expected,
                "delta {width}x{height} seed {seed}"
            );
            assert_eq!(
                baseline.rgba, baseline_before,
                "delta mutated baseline {width}x{height}"
            );

            let full_updated_bytes =
                encoded_frame(width, height, 3, None, &updated_expected, &all_tiles);
            let full_updated = decode_rdp_frame(
                &full_updated_bytes,
                &announcement(1, 3, None),
                None,
                Some((width, height)),
            )
            .expect("generated updated keyframe decodes");
            assert_eq!(
                delta.rgba, full_updated.rgba,
                "keyframe/delta mismatch {width}x{height} seed {seed}"
            );
        }
    }
}

#[test]
fn malformed_png_headers_and_bounds_are_rejected_from_small_payloads() {
    let valid = png_rgba(1, 1, &[1, 2, 3, 255]);
    let mut wrong_width = valid.clone();
    set_ihdr_u32(&mut wrong_width, 16, 2);
    let mut wrong_height = valid.clone();
    set_ihdr_u32(&mut wrong_height, 20, 2);
    let mut oversized_dimensions = valid.clone();
    set_ihdr_u32(&mut oversized_dimensions, 16, u32::MAX);
    let mut wrong_color = valid.clone();
    set_ihdr_byte(&mut wrong_color, 25, 2);
    let mut wrong_depth = valid.clone();
    set_ihdr_byte(&mut wrong_depth, 24, 16);
    let mut truncated = valid.clone();
    truncated.pop();
    let mut trailing = valid.clone();
    trailing.push(0x5a);

    for (name, bytes) in [
        ("width", wrong_width),
        ("height", wrong_height),
        ("oversized IHDR", oversized_dimensions),
        ("color", wrong_color),
        ("bit depth", wrong_depth),
        ("truncated", truncated),
        ("trailing", trailing),
    ] {
        assert!(bytes.len() < 256, "{name} case must stay small");
        assert_eq!(
            decode_rdp_png_tile(&bytes, 1, 1),
            Err(RdpDecodeError::Malformed),
            "accepted malformed {name} PNG"
        );
    }
}

#[test]
fn failed_delta_decode_keeps_the_acknowledged_baseline_immutable() {
    let width = 65;
    let height = 65;
    let pixels = generated_pixels(width, height, 5);
    let tiles = all_tile_indices(width, height);
    let keyframe_bytes = encoded_frame(width, height, 1, None, &pixels, &tiles);
    let decoded = decode_rdp_frame(
        &keyframe_bytes,
        &announcement(1, 1, None),
        None,
        Some((width, height)),
    )
    .expect("baseline keyframe decodes");
    let baseline = Arc::new(decoded);
    let baseline_before = baseline.rgba.clone();

    let changed = generated_pixels(width, height, 19);
    let mut invalid_delta = encoded_frame(width, height, 2, Some(1), &changed, &[tiles.len() - 1]);
    let png_start = cm_web_protocol::CMRF_HEADER_BYTES + cm_web_protocol::CMRF_RECT_HEADER_BYTES;
    let png_len = invalid_delta.len() - png_start - cm_web_protocol::CMRF_END_BYTES;
    invalid_delta[png_start + png_len - 1] ^= 0x01;
    assert_eq!(
        decode_rdp_frame(
            &invalid_delta,
            &announcement(1, 2, Some(1)),
            Some((1, 1, Arc::clone(&baseline))),
            Some((width, height)),
        )
        .unwrap_err(),
        RdpDecodeError::Malformed
    );
    assert_eq!(baseline.rgba, baseline_before);
}
