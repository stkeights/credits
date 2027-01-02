// SPDX-License-Identifier: AGPL-3.0-only
//! Programmatic zero-dependency Credits (`∀`) desktop & tray icon rasterizer.

/// Renders a crisp, anti-aliased straight-alpha `RGBA8` (`4 * size * size` bytes) Credits `∀`
/// emblem on a deep Credits cerulean gradient (`#1888b8` top to `#094d8e` bottom) rounded-square
/// badge with subtle `#4aa8de` highlight ring and pure-white geometric `∀` strokes.
#[must_use]
pub fn generate_credits_icon_rgba(size: u32) -> Vec<u8> {
    if size == 0 {
        return Vec::new();
    }
    let n = size.min(512);
    let samples = if n <= 64 { 4u32 } else { 2u32 };
    let inv_samples = 1.0 / (samples as f32);
    let total_samples = (samples * samples) as f32;
    let s = n as f32;

    let mut out = Vec::with_capacity((n as usize).saturating_mul(n as usize).saturating_mul(4));
    for py in 0..n {
        for px in 0..n {
            let mut acc_r = 0.0_f32;
            let mut acc_g = 0.0_f32;
            let mut acc_b = 0.0_f32;
            let mut acc_a = 0.0_f32;

            for sy in 0..samples {
                for sx in 0..samples {
                    let u = (px as f32 + ((sx as f32) + 0.5) * inv_samples) / s;
                    let v = (py as f32 + ((sy as f32) + 0.5) * inv_samples) / s;
                    let [r, g, b, a] = eval_credits_badge(u, v);
                    acc_r += r * a;
                    acc_g += g * a;
                    acc_b += b * a;
                    acc_a += a;
                }
            }

            let alpha_norm = (acc_a / total_samples).clamp(0.0, 1.0);
            if alpha_norm <= 0.001 {
                out.extend_from_slice(&[0, 0, 0, 0]);
            } else {
                let inv_a = 1.0 / acc_a;
                let r = (acc_r * inv_a * 255.0).round().clamp(0.0, 255.0) as u8;
                let g = (acc_g * inv_a * 255.0).round().clamp(0.0, 255.0) as u8;
                let b = (acc_b * inv_a * 255.0).round().clamp(0.0, 255.0) as u8;
                let a = (alpha_norm * 255.0).round().clamp(0.0, 255.0) as u8;
                out.extend_from_slice(&[r, g, b, a]);
            }
        }
    }
    out
}

/// Evaluates `[r, g, b, a]` in `[0.0, 1.0]` for normalized coordinates `(u, v)`.
fn eval_credits_badge(u: f32, v: f32) -> [f32; 4] {
    // Rounded-square badge centered at (0.5, 0.5).
    let sd = sd_rounded_box(u, v, 0.46, 0.16);
    if sd > 0.0 {
        return [0.0, 0.0, 0.0, 0.0];
    }

    // Deep Credits cerulean gradient: #1888b8 (top) -> #094d8e (bottom).
    const TOP_CERULEAN: [f32; 3] = [24.0 / 255.0, 136.0 / 255.0, 184.0 / 255.0];
    const BOTTOM_CERULEAN: [f32; 3] = [9.0 / 255.0, 77.0 / 255.0, 142.0 / 255.0];
    const HIGHLIGHT_RING: [f32; 3] = [74.0 / 255.0, 168.0 / 255.0, 222.0 / 255.0];

    let grad_t = ((v - 0.04) / 0.92).clamp(0.0, 1.0);
    let mut rgb = mix_rgb(TOP_CERULEAN, BOTTOM_CERULEAN, grad_t);

    // Subtle #4aa8de highlight ring along the inner perimeter of the badge.
    if sd > -0.042 {
        let rim = ((sd + 0.042) / 0.042).clamp(0.0, 1.0);
        rgb = mix_rgb(rgb, HIGHLIGHT_RING, 0.35 + 0.35 * rim);
    }

    // Crisp pure-white geometric Credits `∀` (inverted-A) centered at u = 0.50.
    let d_left = dist_segment(u, v, 0.25, 0.22, 0.50, 0.78);
    let d_right = dist_segment(u, v, 0.75, 0.22, 0.50, 0.78);
    let d_bar = dist_segment(u, v, 0.35, 0.48, 0.65, 0.48);
    let glyph_d = d_left.min(d_right).min(d_bar);
    let half_stroke = 0.062_f32;
    if glyph_d <= half_stroke {
        rgb = [1.0, 1.0, 1.0];
    }

    [rgb[0], rgb[1], rgb[2], 1.0]
}

#[inline]
fn sd_rounded_box(u: f32, v: f32, half: f32, radius: f32) -> f32 {
    let dx = (u - 0.5).abs() - (half - radius);
    let dy = (v - 0.5).abs() - (half - radius);
    let ox = dx.max(0.0);
    let oy = dy.max(0.0);
    (ox * ox + oy * oy).sqrt() + dx.max(dy).min(0.0) - radius
}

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

#[inline]
fn mix_rgb(a: [f32; 3], b: [f32; 3], t: f32) -> [f32; 3] {
    let t = t.clamp(0.0, 1.0);
    [
        a[0] + (b[0] - a[0]) * t,
        a[1] + (b[1] - a[1]) * t,
        a[2] + (b[2] - a[2]) * t,
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credits_icon_is_non_empty_rounded_and_centered_forall() {
        let size = 32u32;
        let rgba = generate_credits_icon_rgba(size);
        assert_eq!(rgba.len(), (size * size * 4) as usize);

        // Outer corner (0, 0) lies outside the rounded badge and must be transparent.
        assert_eq!(rgba[3], 0);

        // Center pixel (16, 15) hits the pure-white `∀` crossbar.
        let center_idx = ((15 * size + 16) * 4) as usize;
        assert!(rgba[center_idx] >= 240, "expected white center R");
        assert!(rgba[center_idx + 1] >= 240, "expected white center G");
        assert!(rgba[center_idx + 2] >= 240, "expected white center B");
        assert_eq!(rgba[center_idx + 3], 255);

        // Top-middle background pixel (16, 5) should be Credits cerulean (blue > red).
        let bg_idx = ((5 * size + 16) * 4) as usize;
        assert_eq!(rgba[bg_idx + 3], 255);
        assert!(
            rgba[bg_idx + 2] > rgba[bg_idx],
            "expected cerulean badge background with blue > red"
        );

        // Horizontal symmetry check: left & right diagonal strokes match.
        let left_idx = ((10 * size + 10) * 4) as usize;
        let right_idx = ((10 * size + (size - 1 - 10)) * 4) as usize;
        assert_eq!(rgba[left_idx], rgba[right_idx]);
        assert_eq!(rgba[left_idx + 1], rgba[right_idx + 1]);
        assert_eq!(rgba[left_idx + 2], rgba[right_idx + 2]);
        assert_eq!(rgba[left_idx + 3], rgba[right_idx + 3]);

        assert!(generate_credits_icon_rgba(0).is_empty());
    }
}
