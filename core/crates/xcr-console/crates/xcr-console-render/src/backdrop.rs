// SPDX-License-Identifier: AGPL-3.0-only
//! Cached radial sky backdrop + sub-row smooth 60-FPS `∀` & mathematical glyph rain (`theme.js`).

use crate::canvas::{Canvas, Cell};
use crate::palette::{Rgb, TEAL, TEXT, WHITE, backdrop_bg, lerp};

/// Precomputed `(cols, rows)` sky gradient + `#1888b8` radial glow so 60-FPS frames memcpy
/// the base grid in microseconds instead of recomputing per-cell `sqrt()` every tick.
#[derive(Clone, Default)]
pub struct BackdropCache {
    cols: usize,
    rows: usize,
    cells: Vec<Cell>,
}

impl BackdropCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub(crate) fn slice(&mut self, cols: usize, rows: usize) -> &[Cell] {
        let (cols, rows) = xcr_console_sys::clamp_canvas_size(cols, rows);
        if self.cols != cols || self.rows != rows || self.cells.len() != cols * rows {
            self.cols = cols;
            self.rows = rows;
            self.cells.clear();
            self.cells.reserve(cols * rows);
            for y in 0..rows {
                for x in 0..cols {
                    let bg = backdrop_bg(x, y, cols, rows);
                    self.cells.push(Cell {
                        ch: ' ',
                        fg: TEXT,
                        bg,
                        bold: false,
                    });
                }
            }
        }
        &self.cells
    }
}

const LEAD_GLYPH: char = '∀';
/// WGL4 / CP437 safe single-width mathematical & Greek symbols across Windows & Linux consoles.
const RAIN_SYMBOLS: &[char] = &[
    '∑', '∏', '∫', '∂', '∆', '√', '∞', '≡', '≠', '≈', '≤', '≥', '∩', '¬', 'λ', 'π', 'φ', 'ψ', 'ω',
    'Ω', 'Σ', 'Π', 'Φ', 'Ψ',
];
const RING_LEN: usize = 64;
const DEPTH_PATTERN: [f32; 8] = [0.08, 0.96, 0.30, 0.66, 0.14, 0.58, 0.92, 0.26];

const WAKE_ICE: Rgb = Rgb(0xd4, 0xec, 0xfa);
const WAKE_HOT: Rgb = Rgb(0xa4, 0xd6, 0xf2);
const WAKE_MID: Rgb = Rgb(0x4a, 0xa8, 0xde);

#[derive(Clone)]
struct Stream {
    col: usize,
    world_rows: f32,
    last_floor: i32,
    speed_rows: f32,
    z: f32,
    len: i32,
    gap: i32,
    depth: f32,
    ring: [char; RING_LEN],
}

/// Stateful ambient vertical `∀` rain with continuous sub-row head/wake interpolation.
#[derive(Clone)]
pub struct RainField {
    cols: usize,
    rows: usize,
    rng: u64,
    streams: Vec<Stream>,
}

impl RainField {
    pub fn new(cols: usize, rows: usize) -> Self {
        let mut field = Self {
            cols: 0,
            rows: 0,
            rng: 0x9e37_79b9_7f4a_7c15,
            streams: Vec::new(),
        };
        field.resize(cols, rows);
        field
    }

    fn next_u32(&mut self) -> u32 {
        let mut x = self.rng;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.rng = x;
        (x >> 32) as u32
    }

    fn next_f32(&mut self) -> f32 {
        (self.next_u32() as f32) / (u32::MAX as f32)
    }

    fn rand_sym(&mut self) -> char {
        let idx = (self.next_u32() as usize) % RAIN_SYMBOLS.len();
        RAIN_SYMBOLS[idx]
    }

    pub fn resize(&mut self, cols: usize, rows: usize) {
        let (cols, rows) = xcr_console_sys::clamp_canvas_size(cols, rows);
        if self.cols == cols && self.rows == rows {
            return;
        }
        self.cols = cols;
        self.rows = rows;
        let mut next = Vec::new();
        let mut s_idx = 0usize;
        let mut col = 1usize;
        while col < cols {
            if let Some(mut existing) = self.streams.get(s_idx).cloned() {
                existing.col = col;
                next.push(existing);
            } else {
                let base_z = DEPTH_PATTERN[s_idx & 7];
                let jitter = (self.next_f32() - 0.5) * 0.08;
                let z = (base_z + jitter).clamp(0.02, 1.0);
                let len = 9 + ((self.next_u32() % 13) as i32);
                let gap = 6 + ((self.next_u32() % 18) as i32);
                let cycle = (rows as i32) + len + gap + 2;
                let w0 = self.next_f32() * (cycle as f32);
                let mut ring = [RAIN_SYMBOLS[0]; RING_LEN];
                for slot in &mut ring {
                    *slot = self.rand_sym();
                }
                next.push(Stream {
                    col,
                    world_rows: w0,
                    last_floor: w0.floor() as i32,
                    speed_rows: 0.65 + z.powf(1.35) * 4.45,
                    z,
                    len,
                    gap,
                    depth: 0.22 + z * 0.66,
                    ring,
                });
            }
            s_idx += 1;
            col += 3;
        }
        self.streams = next;
    }

    /// Advances all descending `∀` heads and mutates trailing symbols (`dt` in seconds).
    pub fn step(&mut self, dt: f32) {
        if !dt.is_finite() || dt <= 0.0 {
            return;
        }
        let p_hot = 1.0 - (-dt * 8.5).exp();
        let p_mid = 1.0 - (-dt * 4.0).exp();
        for i in 0..self.streams.len() {
            let speed = self.streams[i].speed_rows;
            let prev = self.streams[i].last_floor;
            let mut next_w = self.streams[i].world_rows + speed * dt;
            let mut cur = next_w.floor() as i32;
            if cur > prev {
                let steps = (cur - prev).min(RING_LEN as i32);
                for offset in (cur - steps + 1)..=cur {
                    let sym = self.rand_sym();
                    self.streams[i].ring[(offset as usize) & (RING_LEN - 1)] = sym;
                }
            }
            let cycle = (self.rows as i32).max(1) + self.streams[i].len + self.streams[i].gap + 2;
            let period = cycle.saturating_mul(RING_LEN as i32).max(RING_LEN as i32);
            let period_f = period as f32;
            if !next_w.is_finite() {
                next_w = 0.0;
                cur = 0;
            } else if next_w >= period_f || next_w < 0.0 {
                let wraps = (next_w / period_f).floor() as i32;
                let shift = wraps.saturating_mul(period);
                next_w -= shift as f32;
                cur = next_w.floor() as i32;
            }
            self.streams[i].world_rows = next_w;
            self.streams[i].last_floor = cur;
            let len = self.streams[i].len as usize;
            for idx in 1..=len {
                let p = if idx <= 3 { p_hot } else { p_mid };
                if self.next_f32() < p {
                    let sym = self.rand_sym();
                    let slot = ((cur - idx as i32) as usize) & (RING_LEN - 1);
                    self.streams[i].ring[slot] = sym;
                }
            }
        }
    }

    /// Paints the sub-row interpolated `∀` rain streams onto `canvas`.
    pub fn paint(&self, canvas: &mut Canvas, content_width: usize) {
        let cols = canvas.cols;
        let rows = canvas.rows as i32;
        if cols == 0 || rows <= 0 {
            return;
        }
        let (y_min, y_max) = if rows >= 3 { (1, rows - 1) } else { (0, rows) };
        let mid_x = (cols as f32) * 0.5;
        let center_half = ((content_width as f32) * 0.5).min(mid_x);
        let quiet = if cols < 84 { 0.22 } else { 0.28 };

        for s in &self.streams {
            if s.col >= cols {
                continue;
            }
            let pad_top = s.gap + 1;
            let cycle = rows + s.len + s.gap + 2;
            let q = ((s.world_rows + pad_top as f32) / (cycle as f32)).floor();
            let head_world = s.world_rows - q * (cycle as f32);
            let head_floor = head_world.floor();
            let frac = (head_world - head_floor).clamp(0.0, 1.0);
            let head_row = head_floor as i32;

            let dist_center = ((s.col as f32) - mid_x).abs();
            let edge = ((dist_center - (center_half - 4.0)) / 12.0).clamp(0.0, 1.0);
            let gutter_boost = quiet + (1.0 - quiet) * edge * edge * (3.0 - 2.0 * edge);
            let base_alpha = s.depth * gutter_boost * 0.82;

            for idx in 1..=s.len {
                let cell_world = head_row - idx;
                if cell_world < y_min || cell_world >= y_max {
                    continue;
                }
                let delta = head_world - (cell_world as f32);
                if delta >= (s.len as f32) {
                    continue;
                }
                let fade_out = (1.0 - delta / (s.len as f32)).powf(1.55);
                let (tint, alpha) = if idx == 1 {
                    let wake_tint = lerp(WAKE_ICE, WAKE_HOT, frac);
                    let carry = 1.0 + 0.30 * (1.0 - frac);
                    (wake_tint, fade_out * base_alpha * carry)
                } else if delta <= 2.6 {
                    (WAKE_HOT, fade_out * base_alpha)
                } else if delta <= 6.2 {
                    let t = (delta - 2.6) / 3.6;
                    (lerp(WAKE_HOT, WAKE_MID, t), fade_out * base_alpha)
                } else {
                    let t = ((delta - 6.2) / 5.0).clamp(0.0, 1.0);
                    (lerp(WAKE_MID, TEAL, t), fade_out * base_alpha)
                };

                if alpha < 0.035 {
                    continue;
                }
                let y = cell_world as usize;
                let cell = canvas.cell_mut(s.col, y);
                let ring_idx = ((cell_world + (q as i32) * cycle) as usize) & (RING_LEN - 1);
                cell.ch = s.ring[ring_idx];
                cell.fg = lerp(cell.bg, tint, alpha.min(0.94));
                cell.bold = false;
            }

            if head_row >= y_min && head_row < y_max {
                let y = head_row as usize;
                let entry_scale = 0.45 + 0.55 * frac;
                let head_alpha = (base_alpha * 1.48 * entry_scale).clamp(0.10, 0.98);
                let cell = canvas.cell_mut(s.col, y);
                cell.ch = LEAD_GLYPH;
                cell.fg = lerp(cell.bg, WHITE, head_alpha);
                cell.bold = s.z > 0.45 && frac >= 0.25;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rain_world_rows_wraps_modulo_period_for_long_running_sessions() {
        let mut rain = RainField::new(80, 24);
        for _ in 0..200 {
            rain.step(500.0);
        }
        for s in &rain.streams {
            let cycle = 24 + s.len + s.gap + 2;
            let period = (cycle * (RING_LEN as i32)) as f32;
            assert!(
                s.world_rows.is_finite() && s.world_rows >= 0.0 && s.world_rows < period,
                "world_rows={} period={period}",
                s.world_rows
            );
        }
    }
}
