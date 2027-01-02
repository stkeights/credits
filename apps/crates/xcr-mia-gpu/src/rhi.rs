// SPDX-License-Identifier: AGPL-3.0-only
//! Zero-dependency software framebuffer RHI: ARGB8888 pixel buffer, alpha compositing,
//! clipped rectangle fills, PPM export, and pure-Rust PNG export.

use std::io::Write as _;
use std::path::Path;

/// Straight-alpha 8-bit RGBA color.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Color {
    pub r: u8,
    pub g: u8,
    pub b: u8,
    pub a: u8,
}

impl Color {
    pub const TRANSPARENT: Self = Self {
        r: 0,
        g: 0,
        b: 0,
        a: 0,
    };
    pub const WHITE: Self = Self {
        r: 255,
        g: 255,
        b: 255,
        a: 255,
    };
    pub const BLACK: Self = Self {
        r: 0,
        g: 0,
        b: 0,
        a: 255,
    };

    #[must_use]
    pub const fn rgba(r: u8, g: u8, b: u8, a: u8) -> Self {
        Self { r, g, b, a }
    }

    #[must_use]
    pub const fn rgb(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b, a: 255 }
    }

    /// Constructs an opaque color from a 24-bit `0xRRGGBB` literal.
    #[must_use]
    pub const fn hex(rgb: u32) -> Self {
        Self {
            r: ((rgb >> 16) & 0xFF) as u8,
            g: ((rgb >> 8) & 0xFF) as u8,
            b: (rgb & 0xFF) as u8,
            a: 255,
        }
    }

    /// Constructs a color from a 24-bit `0xRRGGBB` literal and explicit alpha.
    #[must_use]
    pub const fn hex_alpha(rgb: u32, a: u8) -> Self {
        Self {
            r: ((rgb >> 16) & 0xFF) as u8,
            g: ((rgb >> 8) & 0xFF) as u8,
            b: (rgb & 0xFF) as u8,
            a,
        }
    }

    #[must_use]
    pub const fn with_alpha(self, a: u8) -> Self {
        Self { a, ..self }
    }

    /// Packs this color into `0xAARRGGBB` (`ARGB8888`) word order.
    #[must_use]
    pub const fn to_argb_u32(self) -> u32 {
        ((self.a as u32) << 24)
            | ((self.r as u32) << 16)
            | ((self.g as u32) << 8)
            | (self.b as u32)
    }

    /// Linearly interpolates each channel between `self` and `other` with `t` clamped to `[0, 1]`.
    #[must_use]
    pub fn lerp(self, other: Self, t: f32) -> Self {
        let t = t.clamp(0.0, 1.0);
        let lerp_u8 = |a: u8, b: u8| -> u8 {
            let af = f32::from(a);
            let bf = f32::from(b);
            (af + (bf - af) * t).round().clamp(0.0, 255.0) as u8
        };
        Self {
            r: lerp_u8(self.r, other.r),
            g: lerp_u8(self.g, other.g),
            b: lerp_u8(self.b, other.b),
            a: lerp_u8(self.a, other.a),
        }
    }
}

/// Integer pixel rectangle with top-left origin `(x, y)` and dimensions `(w, h)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct RectI {
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
}

impl RectI {
    #[must_use]
    pub const fn new(x: i32, y: i32, w: i32, h: i32) -> Self {
        Self { x, y, w, h }
    }

    /// Returns the intersection of `self` and `other`, or an empty rectangle when disjoint.
    #[must_use]
    pub const fn intersect(self, other: Self) -> Self {
        if self.w <= 0 || self.h <= 0 || other.w <= 0 || other.h <= 0 {
            return Self {
                x: 0,
                y: 0,
                w: 0,
                h: 0,
            };
        }
        let x0 = if self.x > other.x { self.x } else { other.x };
        let y0 = if self.y > other.y { self.y } else { other.y };
        let sx1 = (self.x as i64) + (self.w as i64);
        let ox1 = (other.x as i64) + (other.w as i64);
        let x1 = if sx1 < ox1 { sx1 } else { ox1 };
        let sy1 = (self.y as i64) + (self.h as i64);
        let oy1 = (other.y as i64) + (other.h as i64);
        let y1 = if sy1 < oy1 { sy1 } else { oy1 };
        let w = x1 - (x0 as i64);
        let h = y1 - (y0 as i64);
        if w <= 0 || h <= 0 {
            Self {
                x: x0,
                y: y0,
                w: 0,
                h: 0,
            }
        } else {
            let clamped_w = if w > i32::MAX as i64 {
                i32::MAX
            } else {
                w as i32
            };
            let clamped_h = if h > i32::MAX as i64 {
                i32::MAX
            } else {
                h as i32
            };
            Self {
                x: x0,
                y: y0,
                w: clamped_w,
                h: clamped_h,
            }
        }
    }

    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.w <= 0 || self.h <= 0
    }

    #[must_use]
    pub const fn contains(self, px: i32, py: i32) -> bool {
        if self.w <= 0 || self.h <= 0 {
            return false;
        }
        let x0 = self.x as i64;
        let y0 = self.y as i64;
        let x1 = x0 + (self.w as i64);
        let y1 = y0 + (self.h as i64);
        let px64 = px as i64;
        let py64 = py as i64;
        px64 >= x0 && px64 < x1 && py64 >= y0 && py64 < y1
    }
}

/// Supported pixel storage format for [`SoftwareFramebuffer`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PixelFormat {
    Argb8888,
}

/// Target viewport region inside a framebuffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Viewport {
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
}

/// CPU-resident `ARGB8888` (`0xAARRGGBB`) top-down software framebuffer.
#[derive(Clone, Debug)]
pub struct SoftwareFramebuffer {
    pub width: u32,
    pub height: u32,
    pub pixels: Vec<u32>,
}

impl SoftwareFramebuffer {
    #[must_use]
    pub fn new(width: u32, height: u32) -> Self {
        let len = (width as usize).saturating_mul(height as usize);
        Self {
            width,
            height,
            pixels: vec![0; len],
        }
    }

    pub fn resize(&mut self, width: u32, height: u32) {
        self.width = width;
        self.height = height;
        let len = (width as usize).saturating_mul(height as usize);
        self.pixels.resize(len, 0);
    }

    #[must_use]
    pub fn full_rect(&self) -> RectI {
        RectI::new(
            0,
            0,
            i32::try_from(self.width).unwrap_or(i32::MAX),
            i32::try_from(self.height).unwrap_or(i32::MAX),
        )
    }

    pub fn clear(&mut self, color: Color) {
        self.pixels.fill(color.to_argb_u32());
    }

    #[inline]
    pub fn put_pixel(&mut self, x: i32, y: i32, color: Color) {
        if x < 0 || y < 0 {
            return;
        }
        let ux = x as u32;
        let uy = y as u32;
        if ux >= self.width || uy >= self.height {
            return;
        }
        let idx = (uy as usize)
            .saturating_mul(self.width as usize)
            .saturating_add(ux as usize);
        if let Some(slot) = self.pixels.get_mut(idx) {
            *slot = color.to_argb_u32();
        }
    }

    /// Alpha-over composites `color` onto pixel `(x, y)`.
    #[inline]
    pub fn blend_pixel(&mut self, x: i32, y: i32, color: Color) {
        if color.a == 0 || x < 0 || y < 0 {
            return;
        }
        let ux = x as u32;
        let uy = y as u32;
        if ux >= self.width || uy >= self.height {
            return;
        }
        let idx = (uy as usize)
            .saturating_mul(self.width as usize)
            .saturating_add(ux as usize);
        if let Some(slot) = self.pixels.get_mut(idx) {
            *slot = blend_argb_over(*slot, color.r, color.g, color.b, color.a);
        }
    }

    /// Alpha-over composites `color` modulated by coverage `cov` (`0..=255`) for anti-aliased
    /// glyphs, strokes, and rounded corners.
    #[inline]
    pub fn blend_pixel_cov(&mut self, x: i32, y: i32, color: Color, cov: u8) {
        if cov == 0 || color.a == 0 {
            return;
        }
        let eff_a = if cov == 255 {
            color.a
        } else if color.a == 255 {
            cov
        } else {
            ((u32::from(color.a) * u32::from(cov) + 127) / 255) as u8
        };
        if eff_a == 0 {
            return;
        }
        self.blend_pixel(x, y, color.with_alpha(eff_a));
    }

    pub fn fill_rect(&mut self, rect: RectI, color: Color) {
        self.fill_rect_clipped(rect, color, self.full_rect());
    }

    pub fn fill_rect_clipped(&mut self, rect: RectI, color: Color, clip: RectI) {
        if color.a == 0 {
            return;
        }
        let bounds = rect.intersect(clip).intersect(self.full_rect());
        if bounds.is_empty() {
            return;
        }
        let x0 = bounds.x as usize;
        let x1 = x0.saturating_add(bounds.w as usize);
        let y0 = bounds.y as usize;
        let y1 = y0.saturating_add(bounds.h as usize);
        let stride = self.width as usize;

        if color.a == 255 {
            let argb = color.to_argb_u32();
            for y in y0..y1 {
                let row_start = y.saturating_mul(stride);
                let start = row_start.saturating_add(x0);
                let end = row_start.saturating_add(x1);
                if let Some(slice) = self.pixels.get_mut(start..end) {
                    slice.fill(argb);
                }
            }
        } else {
            for y in y0..y1 {
                let row_start = y.saturating_mul(stride);
                let start = row_start.saturating_add(x0);
                let end = row_start.saturating_add(x1);
                if let Some(slice) = self.pixels.get_mut(start..end) {
                    for slot in slice {
                        *slot = blend_argb_over(*slot, color.r, color.g, color.b, color.a);
                    }
                }
            }
        }
    }

    #[must_use]
    pub fn as_slice(&self) -> &[u32] {
        &self.pixels
    }

    #[must_use]
    pub fn as_mut_slice(&mut self) -> &mut [u32] {
        &mut self.pixels
    }

    /// Converts the framebuffer to tightly packed `RGBA8` (`[r, g, b, a]`) bytes.
    #[must_use]
    pub fn to_rgba_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.pixels.len().saturating_mul(4));
        for &px in &self.pixels {
            out.push(((px >> 16) & 0xFF) as u8);
            out.push(((px >> 8) & 0xFF) as u8);
            out.push((px & 0xFF) as u8);
            out.push(((px >> 24) & 0xFF) as u8);
        }
        out
    }

    /// Writes the framebuffer as a binary `P6` PPM image.
    pub fn write_ppm(&self, path: &Path) -> std::io::Result<()> {
        let mut file = std::fs::File::create(path)?;
        write!(file, "P6\n{} {}\n255\n", self.width, self.height)?;
        let mut rgb = Vec::with_capacity(self.pixels.len().saturating_mul(3));
        for &px in &self.pixels {
            rgb.push(((px >> 16) & 0xFF) as u8);
            rgb.push(((px >> 8) & 0xFF) as u8);
            rgb.push((px & 0xFF) as u8);
        }
        file.write_all(&rgb)
    }

    /// Writes the framebuffer as a standard 32-bit RGBA `.png` file using pure-Rust
    /// stored zlib DEFLATE blocks, IEEE CRC-32, and Adler-32.
    pub fn write_png(&self, path: &Path) -> std::io::Result<()> {
        let bytes = self.encode_png_bytes();
        std::fs::write(path, bytes)
    }

    #[must_use]
    pub(crate) fn encode_png_bytes(&self) -> Vec<u8> {
        const PNG_SIG: [u8; 8] = [137, 80, 78, 71, 13, 10, 26, 10];
        let w = self.width as usize;
        let h = self.height as usize;
        let row_bytes = w.saturating_mul(4);
        let raw_len = h.saturating_mul(row_bytes.saturating_add(1));

        let mut raw = Vec::with_capacity(raw_len);
        for y in 0..h {
            raw.push(0); // filter type 0 (None)
            let row_start = y.saturating_mul(w);
            let row_end = row_start.saturating_add(w);
            if let Some(row) = self.pixels.get(row_start..row_end) {
                for &px in row {
                    raw.push(((px >> 16) & 0xFF) as u8);
                    raw.push(((px >> 8) & 0xFF) as u8);
                    raw.push((px & 0xFF) as u8);
                    raw.push(((px >> 24) & 0xFF) as u8);
                }
            } else {
                raw.resize(raw.len().saturating_add(row_bytes), 0);
            }
        }

        // Encode raw scanlines into a valid zlib stream using uncompressed stored DEFLATE blocks.
        let mut zlib = Vec::with_capacity(raw.len().saturating_add(raw.len() / 65535 * 5 + 16));
        zlib.push(0x78); // CMF: DEFLATE, 32K window
        zlib.push(0x01); // FLG: FCHECK so (0x78 * 256 + 0x01) % 31 == 0
        if raw.is_empty() {
            zlib.push(0x01); // BFINAL=1, BTYPE=00 (stored)
            zlib.extend_from_slice(&0u16.to_le_bytes());
            zlib.extend_from_slice(&0xFFFFu16.to_le_bytes());
        } else {
            let mut offset = 0usize;
            while offset < raw.len() {
                let remaining = raw.len() - offset;
                let chunk_len = remaining.min(65535);
                let is_final = offset + chunk_len == raw.len();
                zlib.push(if is_final { 0x01 } else { 0x00 });
                let len_u16 = chunk_len as u16;
                let nlen_u16 = !len_u16;
                zlib.extend_from_slice(&len_u16.to_le_bytes());
                zlib.extend_from_slice(&nlen_u16.to_le_bytes());
                zlib.extend_from_slice(&raw[offset..offset + chunk_len]);
                offset += chunk_len;
            }
        }
        zlib.extend_from_slice(&adler32(&raw).to_be_bytes());

        let mut ihdr = [0u8; 13];
        ihdr[0..4].copy_from_slice(&self.width.to_be_bytes());
        ihdr[4..8].copy_from_slice(&self.height.to_be_bytes());
        ihdr[8] = 8; // bit depth
        ihdr[9] = 6; // color type: Truecolor with alpha (RGBA)
        ihdr[10] = 0; // compression method
        ihdr[11] = 0; // filter method
        ihdr[12] = 0; // interlace: none

        let mut out = Vec::with_capacity(PNG_SIG.len() + 25 + 12 + zlib.len() + 12);
        out.extend_from_slice(&PNG_SIG);
        write_png_chunk(&mut out, *b"IHDR", &ihdr);
        write_png_chunk(&mut out, *b"IDAT", &zlib);
        write_png_chunk(&mut out, *b"IEND", &[]);
        out
    }
}

#[inline]
fn blend_argb_over(dst: u32, src_r: u8, src_g: u8, src_b: u8, alpha: u8) -> u32 {
    if alpha == 0 {
        return dst;
    }
    if alpha == 255 {
        return 0xFF00_0000
            | (u32::from(src_r) << 16)
            | (u32::from(src_g) << 8)
            | u32::from(src_b);
    }
    let a = u32::from(alpha);
    let inv = 255 - a;
    let da = (dst >> 24) & 0xFF;
    let dr = (dst >> 16) & 0xFF;
    let dg = (dst >> 8) & 0xFF;
    let db = dst & 0xFF;
    let r = (u32::from(src_r) * a + dr * inv + 127) / 255;
    let g = (u32::from(src_g) * a + dg * inv + 127) / 255;
    let b = (u32::from(src_b) * a + db * inv + 127) / 255;
    let out_a = (a + (da * inv + 127) / 255).min(255);
    (out_a << 24) | (r << 16) | (g << 8) | b
}

fn crc32_update(mut crc: u32, data: &[u8]) -> u32 {
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    crc
}

fn write_png_chunk(out: &mut Vec<u8>, chunk_type: [u8; 4], data: &[u8]) {
    let len = u32::try_from(data.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&chunk_type);
    out.extend_from_slice(data);
    let crc = !crc32_update(crc32_update(0xFFFF_FFFF, &chunk_type), data);
    out.extend_from_slice(&crc.to_be_bytes());
}

fn adler32(data: &[u8]) -> u32 {
    const MOD_ADLER: u32 = 65521;
    let mut s1: u32 = 1;
    let mut s2: u32 = 0;
    for &b in data {
        s1 = (s1 + u32::from(b)) % MOD_ADLER;
        s2 = (s2 + s1) % MOD_ADLER;
    }
    (s2 << 16) | s1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn color_constructors_argb_and_lerp() {
        let c = Color::hex(0x1888B8);
        assert_eq!(c, Color::rgba(0x18, 0x88, 0xB8, 255));
        assert_eq!(c.to_argb_u32(), 0xFF18_88B8);
        assert_eq!(Color::hex_alpha(0x094D8E, 128).to_argb_u32(), 0x8009_4D8E);
        assert_eq!(Color::BLACK.lerp(Color::WHITE, 0.5), Color::rgb(128, 128, 128));
        assert_eq!(Color::BLACK.lerp(Color::WHITE, -1.0), Color::BLACK);
        assert_eq!(Color::BLACK.lerp(Color::WHITE, 2.0), Color::WHITE);
    }

    #[test]
    fn rect_intersect_and_contains() {
        let a = RectI::new(10, 20, 30, 40);
        let b = RectI::new(25, 35, 30, 40);
        let inter = a.intersect(b);
        assert_eq!(inter, RectI::new(25, 35, 15, 25));
        assert!(!inter.is_empty());
        assert!(inter.contains(25, 35));
        assert!(inter.contains(39, 59));
        assert!(!inter.contains(40, 59));
        assert!(!inter.contains(24, 35));

        let disjoint = a.intersect(RectI::new(100, 100, 10, 10));
        assert!(disjoint.is_empty());
    }

    #[test]
    fn framebuffer_blending_and_clipping() {
        let mut fb = SoftwareFramebuffer::new(8, 8);
        fb.clear(Color::rgb(0, 0, 100));

        // Clipped solid fill only paints inside clip.
        fb.fill_rect_clipped(
            RectI::new(0, 0, 8, 8),
            Color::rgb(200, 0, 0),
            RectI::new(2, 2, 4, 4),
        );
        assert_eq!(fb.as_slice()[0], Color::rgb(0, 0, 100).to_argb_u32());
        assert_eq!(
            fb.as_slice()[2 * 8 + 2],
            Color::rgb(200, 0, 0).to_argb_u32()
        );
        assert_eq!(
            fb.as_slice()[6 * 8 + 6],
            Color::rgb(0, 0, 100).to_argb_u32()
        );

        // Alpha-over blend with coverage at (2, 2): 50% green over (200, 0, 0).
        fb.blend_pixel_cov(2, 2, Color::rgba(0, 200, 0, 255), 128);
        let blended = fb.as_slice()[2 * 8 + 2];
        let r = (blended >> 16) & 0xFF;
        let g = (blended >> 8) & 0xFF;
        let b = blended & 0xFF;
        assert!((98..=102).contains(&r), "unexpected blended red: {r}");
        assert!((98..=102).contains(&g), "unexpected blended green: {g}");
        assert_eq!(b, 0);

        let rgba = fb.to_rgba_bytes();
        assert_eq!(rgba.len(), 8 * 8 * 4);
        assert_eq!(&rgba[0..4], &[0, 0, 100, 255]);
    }

    #[test]
    fn framebuffer_png_encoding_chunks_and_crc_validity() {
        let mut fb = SoftwareFramebuffer::new(4, 3);
        fb.clear(Color::hex(0x1888B8));
        fb.put_pixel(1, 1, Color::WHITE);

        let png = fb.encode_png_bytes();
        assert_eq!(&png[0..8], &[137, 80, 78, 71, 13, 10, 26, 10]);

        // Walk every chunk and verify structure + CRC-32.
        let mut pos = 8usize;
        let mut chunk_names = Vec::new();
        while pos < png.len() {
            let len = u32::from_be_bytes([png[pos], png[pos + 1], png[pos + 2], png[pos + 3]])
                as usize;
            let ty = [png[pos + 4], png[pos + 5], png[pos + 6], png[pos + 7]];
            let data = &png[pos + 8..pos + 8 + len];
            let stored_crc = u32::from_be_bytes([
                png[pos + 8 + len],
                png[pos + 9 + len],
                png[pos + 10 + len],
                png[pos + 11 + len],
            ]);
            let calc_crc = !crc32_update(crc32_update(0xFFFF_FFFF, &ty), data);
            assert_eq!(stored_crc, calc_crc, "CRC mismatch in chunk {:?}", ty);

            if &ty == b"IHDR" {
                assert_eq!(len, 13);
                assert_eq!(u32::from_be_bytes([data[0], data[1], data[2], data[3]]), 4);
                assert_eq!(u32::from_be_bytes([data[4], data[5], data[6], data[7]]), 3);
                assert_eq!(data[8], 8);
                assert_eq!(data[9], 6);
            } else if &ty == b"IDAT" {
                assert!(data.len() >= 11);
                assert_eq!(data[0], 0x78);
                assert_eq!(data[1], 0x01);
                assert_eq!((u16::from(data[0]) * 256 + u16::from(data[1])) % 31, 0);
            }
            chunk_names.push(ty);
            pos += 12 + len;
        }
        assert_eq!(pos, png.len());
        assert_eq!(chunk_names, vec![*b"IHDR", *b"IDAT", *b"IEND"]);
    }
}
