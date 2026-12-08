// Procedurally drawn Adatech shield icon (RGBA and .ico). This file is
// also `include!`d by build.rs to embed the icon into the executables,
// so it must stay self-contained.

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Glyph {
    Check,
    Exclaim,
}

pub const COLOR_GOOD: [u8; 3] = [22, 163, 74];
pub const COLOR_WARN: [u8; 3] = [234, 140, 0];
pub const COLOR_DANGER: [u8; 3] = [220, 38, 38];
pub const COLOR_BRAND: [u8; 3] = [37, 99, 235];

fn seg_dist(px: f32, py: f32, ax: f32, ay: f32, bx: f32, by: f32) -> f32 {
    let (dx, dy) = (bx - ax, by - ay);
    let t = (((px - ax) * dx + (py - ay) * dy) / (dx * dx + dy * dy)).clamp(0.0, 1.0);
    let (cx, cy) = (ax + t * dx, ay + t * dy);
    ((px - cx).powi(2) + (py - cy).powi(2)).sqrt()
}

/// 0 = outside, 1 = shield body, 2 = glyph.
fn sample(x: f32, y: f32, glyph: Glyph) -> u8 {
    let top_edge = 0.07 + 0.05 * (1.0 - ((x - 0.5) / 0.42).powi(2)).max(0.0);
    let bottom = 0.95;
    if y < top_edge || y > bottom {
        return 0;
    }
    let half = if y < 0.52 {
        0.42
    } else {
        let t = (y - 0.52) / (bottom - 0.52);
        0.42 * (1.0 - t.powf(1.6)).max(0.0).sqrt()
    };
    if (x - 0.5).abs() > half {
        return 0;
    }
    let on_glyph = match glyph {
        Glyph::Check => {
            seg_dist(x, y, 0.30, 0.52, 0.45, 0.67) < 0.065 || seg_dist(x, y, 0.45, 0.67, 0.71, 0.36) < 0.065
        }
        Glyph::Exclaim => {
            seg_dist(x, y, 0.5, 0.27, 0.5, 0.56) < 0.065 || ((x - 0.5).powi(2) + (y - 0.71).powi(2)).sqrt() < 0.07
        }
    };
    if on_glyph {
        2
    } else {
        1
    }
}

/// Anti-aliased RGBA pixels (row-major, top-down).
pub fn shield_rgba(size: u32, color: [u8; 3], glyph: Glyph) -> Vec<u8> {
    const SS: u32 = 4;
    let mut out = Vec::with_capacity((size * size * 4) as usize);
    for py in 0..size {
        for px in 0..size {
            let (mut body, mut gl) = (0u32, 0u32);
            for sy in 0..SS {
                for sx in 0..SS {
                    let x = (px as f32 + (sx as f32 + 0.5) / SS as f32) / size as f32;
                    let y = (py as f32 + (sy as f32 + 0.5) / SS as f32) / size as f32;
                    match sample(x, y, glyph) {
                        1 => body += 1,
                        2 => gl += 1,
                        _ => {}
                    }
                }
            }
            let total = SS * SS;
            let cover = body + gl;
            if cover == 0 {
                out.extend_from_slice(&[0, 0, 0, 0]);
                continue;
            }
            let yf = py as f32 / size as f32;
            let shade = 1.12 - 0.3 * yf;
            let base = color.map(|c| ((c as f32) * shade).min(255.0));
            let g = gl as f32 / cover as f32;
            let px_col = base.map(|c| (c * (1.0 - g) + 255.0 * g) as u8);
            let a = (255 * cover / total) as u8;
            out.extend_from_slice(&[px_col[0], px_col[1], px_col[2], a]);
        }
    }
    out
}

/// Builds a multi-size Windows .ico file (32-bit BMP entries).
pub fn ico_bytes(sizes: &[u32], color: [u8; 3], glyph: Glyph) -> Vec<u8> {
    let mut images: Vec<Vec<u8>> = Vec::new();
    for &s in sizes {
        let rgba = shield_rgba(s, color, glyph);
        let mask_row = s.div_ceil(32) * 4;
        let mut img = Vec::new();
        for v in [40u32, s, s * 2] {
            img.extend_from_slice(&v.to_le_bytes());
        }
        img.extend_from_slice(&1u16.to_le_bytes());
        img.extend_from_slice(&32u16.to_le_bytes());
        img.extend_from_slice(&0u32.to_le_bytes());
        img.extend_from_slice(&(s * s * 4 + mask_row * s).to_le_bytes());
        img.extend_from_slice(&[0u8; 16]);
        for y in (0..s).rev() {
            for x in 0..s {
                let i = ((y * s + x) * 4) as usize;
                img.extend_from_slice(&[rgba[i + 2], rgba[i + 1], rgba[i], rgba[i + 3]]);
            }
        }
        img.extend(std::iter::repeat(0u8).take((mask_row * s) as usize));
        images.push(img);
    }
    let mut out = Vec::new();
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&(sizes.len() as u16).to_le_bytes());
    let mut offset = 6 + 16 * sizes.len() as u32;
    for (i, &s) in sizes.iter().enumerate() {
        let dim = if s >= 256 { 0 } else { s as u8 };
        out.extend_from_slice(&[dim, dim, 0, 0]);
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&32u16.to_le_bytes());
        out.extend_from_slice(&(images[i].len() as u32).to_le_bytes());
        out.extend_from_slice(&offset.to_le_bytes());
        offset += images[i].len() as u32;
    }
    for img in images {
        out.extend_from_slice(&img);
    }
    out
}

// --- Minimal PNG encoder (for the Linux/macOS icon file). ------------
// Self-contained so build.rs can `include!` this file without extra crates:
// uses zlib "stored" (uncompressed) deflate blocks, with hand-rolled CRC-32
// and Adler-32. The icon is tiny, so the lack of compression is irrelevant.

#[allow(dead_code)]
fn crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 { (crc >> 1) ^ 0xEDB8_8320 } else { crc >> 1 };
        }
    }
    crc ^ 0xFFFF_FFFF
}

#[allow(dead_code)]
fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b): (u32, u32) = (1, 0);
    for &byte in data {
        a = (a + byte as u32) % 65521;
        b = (b + a) % 65521;
    }
    (b << 16) | a
}

#[allow(dead_code)]
fn zlib_stored(raw: &[u8]) -> Vec<u8> {
    let mut out = vec![0x78, 0x01]; // zlib header (deflate, default window)
    let mut i = 0usize;
    while i < raw.len() || raw.is_empty() {
        let chunk = (raw.len() - i).min(65535);
        let final_block = i + chunk >= raw.len();
        out.push(if final_block { 1 } else { 0 }); // BFINAL, BTYPE=00 (stored)
        out.extend_from_slice(&(chunk as u16).to_le_bytes());
        out.extend_from_slice(&(!(chunk as u16)).to_le_bytes());
        out.extend_from_slice(&raw[i..i + chunk]);
        i += chunk;
        if final_block {
            break;
        }
    }
    out.extend_from_slice(&adler32(raw).to_be_bytes());
    out
}

#[allow(dead_code)]
fn png_chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    let mut crc_input = Vec::with_capacity(4 + data.len());
    crc_input.extend_from_slice(kind);
    crc_input.extend_from_slice(data);
    out.extend_from_slice(&crc_input);
    out.extend_from_slice(&crc32(&crc_input).to_be_bytes());
}

/// Builds a valid 8-bit RGBA PNG of the shield icon.
#[allow(dead_code)]
pub fn png_bytes(size: u32, color: [u8; 3], glyph: Glyph) -> Vec<u8> {
    let rgba = shield_rgba(size, color, glyph);
    // Raw image data: each row prefixed with filter byte 0 (None).
    let mut raw = Vec::with_capacity((size * (1 + size * 4)) as usize);
    for y in 0..size {
        raw.push(0);
        let start = (y * size * 4) as usize;
        raw.extend_from_slice(&rgba[start..start + (size * 4) as usize]);
    }
    let mut out = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    let mut ihdr = Vec::new();
    ihdr.extend_from_slice(&size.to_be_bytes());
    ihdr.extend_from_slice(&size.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]); // bit depth 8, color type 6 (RGBA)
    png_chunk(&mut out, b"IHDR", &ihdr);
    png_chunk(&mut out, b"IDAT", &zlib_stored(&raw));
    png_chunk(&mut out, b"IEND", &[]);
    out
}
