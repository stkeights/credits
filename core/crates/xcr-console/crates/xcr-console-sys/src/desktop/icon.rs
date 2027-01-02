// SPDX-License-Identifier: AGPL-3.0-only
//! Programmatic zero-dependency Credits (`∀`) desktop & system-tray icon rasterizer.
//!
//! Renders an anti-aliased rounded-square brand badge with the Credits `∀` mark and a live
//! status indicator dot (emerald green when mining is active, muted slate when idle) into
//! BGRA (Win32 `HICON` DIB), ARGB big-endian (Linux `StatusNotifierItem` D-Bus `IconPixmap`),
//! and `u32` `0xAARRGGBB` (X11 `_NET_WM_ICON`) buffers.

#![forbid(unsafe_code)]

/// Maximum icon side length accepted by the rasterizer (`256×256` px).
const MAX_ICON_SIZE: u32 = 256;

/// Evaluates `[r, g, b, a]` straight-alpha RGBA for a single pixel `(px, py)` in a `size × size`
/// Credits `∀` badge.
fn sample_credits_pixel(px: u32, py: u32, size: u32, mining: bool) -> [u8; 4] {
    let s = f32::from(size.min(MAX_ICON_SIZE) as u16);
    // 2×2 supersampling for crisp anti-aliased diagonals and rounded corners at 16–64 px.
    let mut acc_r = 0.0_f32;
    let mut acc_g = 0.0_f32;
    let mut acc_b = 0.0_f32;
    let mut acc_a = 0.0_f32;

    for sy in 0..2 {
        for sx in 0..2 {
            let u = (px as f32 + 0.25 + 0.5 * (sx as f32)) / s;
            let v = (py as f32 + 0.25 + 0.5 * (sy as f32)) / s;
            let [r, g, b, a] = eval_credits_uv(u, v, mining);
            acc_r += r * a;
            acc_g += g * a;
            acc_b += b * a;
            acc_a += a;
        }
    }

    let a = (acc_a * 0.25).clamp(0.0, 1.0);
    if a <= 0.001 {
        return [0, 0, 0, 0];
    }
    let inv_a = 1.0 / (a * 4.0);
    let r = (acc_r * inv_a * 255.0).round().clamp(0.0, 255.0) as u8;
    let g = (acc_g * inv_a * 255.0).round().clamp(0.0, 255.0) as u8;
    let b = (acc_b * inv_a * 255.0).round().clamp(0.0, 255.0) as u8;
    let alpha = (a * 255.0).round().clamp(0.0, 255.0) as u8;
    [r, g, b, alpha]
}

/// Signed distance to a rounded rectangle centered at `(0.5, 0.5)` with half-size `half` and corner
/// radius `radius`. Negative inside, positive outside.
#[inline]
fn sd_rounded_box(u: f32, v: f32, half: f32, radius: f32) -> f32 {
    let dx = (u - 0.5).abs() - (half - radius);
    let dy = (v - 0.5).abs() - (half - radius);
    let ox = dx.max(0.0);
    let oy = dy.max(0.0);
    (ox * ox + oy * oy).sqrt() + dx.max(dy).min(0.0) - radius
}

/// Unsigned distance from point `(u, v)` to line segment `(ax, ay) -> (bx, by)`.
#[inline]
fn dist_segment(u: f32, v: f32, ax: f32, ay: f32, bx: f32, by: f32) -> f32 {
    let vx = bx - ax;
    let vy = by - ay;
    let wx = u - ax;
    let wy = v - ay;
    let len_sq = vx * vx + vy * vy;
    let t = if len_sq > 1e-9 {
        ((wx * vx + wy * vy) / len_sq).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let dx = wx - vx * t;
    let dy = wy - vy * t;
    (dx * dx + dy * dy).sqrt()
}

/// Linear interpolation between two RGB tuples in `[0.0, 1.0]`.
#[inline]
fn mix_rgb(a: [f32; 3], b: [f32; 3], t: f32) -> [f32; 3] {
    let t = t.clamp(0.0, 1.0);
    [
        a[0] + (b[0] - a[0]) * t,
        a[1] + (b[1] - a[1]) * t,
        a[2] + (b[2] - a[2]) * t,
    ]
}

/// Evaluates `[r, g, b, a]` in normalized `[0.0, 1.0]` coordinates.
fn eval_credits_uv(u: f32, v: f32, mining: bool) -> [f32; 4] {
    // 1. Live mining / idle status dot in bottom-right corner (overlays badge corner cleanly).
    let dot_cx = 0.79_f32;
    let dot_cy = 0.79_f32;
    let dot_d = ((u - dot_cx).powi(2) + (v - dot_cy).powi(2)).sqrt();
    let dot_r = 0.145_f32;
    let halo_r = 0.205_f32;

    if dot_d <= dot_r {
        let base = if mining {
            // Emerald green (#34D399) with subtle bright core (#6EE7B7)
            let core = (1.0 - dot_d / dot_r).clamp(0.0, 1.0);
            mix_rgb([0.16, 0.78, 0.56], [0.43, 0.91, 0.72], core * 0.65)
        } else {
            // Muted slate (#64748B)
            [0.39, 0.45, 0.55]
        };
        return [base[0], base[1], base[2], 1.0];
    }
    if dot_d <= halo_r {
        return [0.043, 0.059, 0.098, 1.0];
    }

    // 2. Main rounded-square badge body.
    let sd = sd_rounded_box(u, v, 0.46, 0.13);
    if sd > 0.0 {
        return [0.0, 0.0, 0.0, 0.0];
    }

    // Brand gradient: deep midnight indigo (#0B1426) -> ocean teal (#0F5C73) with top sheen.
    let grad_t = (0.55 * u + 0.75 * v).clamp(0.0, 1.0);
    let mut rgb = mix_rgb([0.055, 0.106, 0.204], [0.055, 0.365, 0.455], grad_t);

    // Subtle radial teal glow near top-left.
    let glow_d = ((u - 0.30).powi(2) + (v - 0.24).powi(2)).sqrt();
    let glow = (1.0 - glow_d * 1.45).clamp(0.0, 1.0);
    rgb = mix_rgb(rgb, [0.078, 0.722, 0.651], glow * 0.28);

    // Crisp inner rim highlight.
    if sd > -0.032 {
        rgb = mix_rgb(rgb, [0.220, 0.741, 0.973], 0.42);
    }

    // 3. Geometric Credits `∀` (inverted-A) glyph in crisp white (#F8FAFC).
    let d_left = dist_segment(u, v, 0.26, 0.23, 0.49, 0.75);
    let d_right = dist_segment(u, v, 0.72, 0.23, 0.49, 0.75);
    let d_bar = dist_segment(u, v, 0.34, 0.46, 0.64, 0.46);
    let glyph_d = d_left.min(d_right).min(d_bar);
    let half_stroke = 0.058_f32;
    if glyph_d <= half_stroke {
        rgb = [0.973, 0.980, 0.988];
    }

    [rgb[0], rgb[1], rgb[2], 1.0]
}

/// Renders a `size × size` Credits `∀` icon as straight-alpha BGRA bytes (`4 * size * size`)
/// suitable for Win32 32-bit `CreateDIBSection` / `CreateIconIndirect` icons.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub fn render_credits_icon_bgra(size: u32, mining: bool) -> Vec<u8> {
    let n = size.clamp(8, MAX_ICON_SIZE);
    let mut out = Vec::with_capacity((n as usize) * (n as usize) * 4);
    for y in 0..n {
        for x in 0..n {
            let [r, g, b, a] = sample_credits_pixel(x, y, n, mining);
            out.push(b);
            out.push(g);
            out.push(r);
            out.push(a);
        }
    }
    out
}

/// Renders a `size × size` Credits `∀` icon as big-endian ARGB bytes (`4 * size * size`)
/// as required by the freedesktop / KDE `org.kde.StatusNotifierItem` `IconPixmap` specification.
#[cfg_attr(not(any(unix, test)), allow(dead_code))]
pub fn render_credits_icon_argb_be(size: u32, mining: bool) -> Vec<u8> {
    let n = size.clamp(8, MAX_ICON_SIZE);
    let mut out = Vec::with_capacity((n as usize) * (n as usize) * 4);
    for y in 0..n {
        for x in 0..n {
            let [r, g, b, a] = sample_credits_pixel(x, y, n, mining);
            out.push(a);
            out.push(r);
            out.push(g);
            out.push(b);
        }
    }
    out
}

/// Renders a `size × size` Credits `∀` icon as `0xAARRGGBB` `u32` words for X11 `_NET_WM_ICON`.
#[cfg_attr(not(any(unix, test)), allow(dead_code))]
pub fn render_credits_icon_argb_u32(size: u32, mining: bool) -> Vec<u32> {
    let n = size.clamp(8, MAX_ICON_SIZE);
    let mut out = Vec::with_capacity((n as usize) * (n as usize));
    for y in 0..n {
        for x in 0..n {
            let [r, g, b, a] = sample_credits_pixel(x, y, n, mining);
            let word = (u32::from(a) << 24)
                | (u32::from(r) << 16)
                | (u32::from(g) << 8)
                | u32::from(b);
            out.push(word);
        }
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn credits_icon_renders_exact_sizes_transparent_corners_and_mining_indicator_delta() {
        let idle = render_credits_icon_bgra(32, false);
        let mining = render_credits_icon_bgra(32, true);
        assert_eq!(idle.len(), 32 * 32 * 4);
        assert_eq!(mining.len(), 32 * 32 * 4);

        // Top-left outer corner (0, 0) lies outside the rounded badge and is transparent.
        assert_eq!(idle[3], 0);
        assert_eq!(mining[3], 0);

        // Bottom-right status dot (25, 25) is bright emerald when mining vs muted slate when idle.
        let idx = (25 * 32 + 25) * 4;
        assert_eq!(mining[idx + 3], 255);
        assert!(
            mining[idx + 1] > idle[idx + 1] + 50,
            "mining status dot must have noticeably stronger green channel"
        );

        let argb_be = render_credits_icon_argb_be(24, true);
        assert_eq!(argb_be.len(), 24 * 24 * 4);
        let argb_u32 = render_credits_icon_argb_u32(16, false);
        assert_eq!(argb_u32.len(), 16 * 16);
    }
}
