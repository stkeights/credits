// SPDX-License-Identifier: Apache-2.0
//! 2D TrueColor cell buffer, rounded frosted-glass cards, pills, and full-frame serialization.

use std::fmt::Write as _;

use xcr_console_sys::{is_unsafe_terminal_char, sanitize_terminal_preserve_spaces};

use crate::backdrop::{BackdropCache, RainField};
use crate::format::ellipsize;
use crate::palette::{Mode, Rgb, TEXT, Tone, WHITE, lerp, write_bg, write_fg};

#[inline]
pub(crate) fn safe_cell_char(ch: char) -> char {
    if is_unsafe_terminal_char(ch) {
        ' '
    } else {
        ch
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cell {
    pub ch: char,
    pub fg: Rgb,
    pub bg: Rgb,
    pub bold: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rect {
    pub x: usize,
    pub y: usize,
    pub w: usize,
    pub h: usize,
}

impl Rect {
    pub const fn new(x: usize, y: usize, w: usize, h: usize) -> Self {
        Self { x, y, w, h }
    }
}

#[derive(Clone, Debug)]
pub struct Span {
    pub text: String,
    pub fg: Rgb,
    pub pill: Option<Rgb>,
    pub bold: bool,
}

impl Span {
    pub fn plain(text: impl Into<String>, fg: Rgb) -> Self {
        Self {
            text: text.into(),
            fg,
            pill: None,
            bold: false,
        }
    }

    pub fn bold(text: impl Into<String>, fg: Rgb) -> Self {
        Self {
            text: text.into(),
            fg,
            pill: None,
            bold: true,
        }
    }

    pub fn pill(text: impl Into<String>, fg: Rgb, bg: Rgb, bold: bool) -> Self {
        Self {
            text: text.into(),
            fg,
            pill: Some(bg),
            bold,
        }
    }

    pub fn chip(tone: Tone, label: &str) -> Self {
        Self::pill(
            format!(" {} {label} ", tone.dot()),
            tone.fg(),
            tone.pill_bg(),
            true,
        )
    }
}

pub struct Canvas {
    pub cols: usize,
    pub rows: usize,
    pub cells: Vec<Cell>,
}

impl Canvas {
    /// Creates a frame using the cached sky backdrop + optional ambient `∀` rain.
    pub fn with_backdrop(
        cols: usize,
        rows: usize,
        content_width: usize,
        cache: &mut BackdropCache,
        rain: Option<&RainField>,
    ) -> Self {
        let cols = cols.max(1);
        let rows = rows.max(1);
        let cells = cache.slice(cols, rows).to_vec();
        let mut canvas = Self { cols, rows, cells };
        if let Some(rain) = rain {
            rain.paint(&mut canvas, content_width);
        }
        canvas
    }

    #[cfg(test)]
    pub(crate) fn new(
        cols: usize,
        rows: usize,
        content_width: usize,
        rain: Option<&RainField>,
    ) -> Self {
        let mut cache = BackdropCache::new();
        Self::with_backdrop(cols, rows, content_width, &mut cache, rain)
    }

    #[inline]
    pub(crate) fn cell_mut(&mut self, x: usize, y: usize) -> &mut Cell {
        &mut self.cells[y * self.cols + x]
    }

    /// Blends every cell's `fg` and `bg` toward `#040a14` by `amount` and clears `bold` so
    /// floating modal overlays sit over a dimmed live glass dashboard.
    pub fn dim_all(&mut self, amount: f32) {
        const SCRIM: Rgb = Rgb(0x04, 0x0a, 0x14);
        let t = amount.clamp(0.0, 1.0);
        for cell in &mut self.cells {
            cell.fg = lerp(cell.fg, SCRIM, t);
            cell.bg = lerp(cell.bg, SCRIM, t);
            cell.bold = false;
        }
    }

    /// Blends a translucent/opaque frosted surface over `rect` and clears background glyphs.
    pub fn fill_surface(&mut self, rect: Rect, surface: Rgb, alpha: f32) {
        let x_end = (rect.x + rect.w).min(self.cols);
        let y_end = (rect.y + rect.h).min(self.rows);
        for y in rect.y..y_end {
            for x in rect.x..x_end {
                let c = self.cell_mut(x, y);
                c.ch = ' ';
                c.fg = TEXT;
                c.bg = lerp(c.bg, surface, alpha);
                c.bold = false;
            }
        }
    }

    /// Fills `rect` with the 135° Credits brand gradient (`#1372a2` -> `#094d8e`).
    pub fn fill_gradient(&mut self, rect: Rect, c0: Rgb, c1: Rgb) {
        let x_end = (rect.x + rect.w).min(self.cols);
        let y_end = (rect.y + rect.h).min(self.rows);
        let denom = ((rect.w as f32) + (rect.h as f32) * 3.0).max(1.0);
        for y in rect.y..y_end {
            let dy = (y - rect.y) as f32;
            for x in rect.x..x_end {
                let dx = (x - rect.x) as f32;
                let t = ((dx + dy * 3.0) / denom).clamp(0.0, 1.0);
                let c = self.cell_mut(x, y);
                c.ch = ' ';
                c.fg = WHITE;
                c.bg = lerp(c0, c1, t);
                c.bold = false;
            }
        }
    }

    /// Draws a rounded card (`╭─ Title ── badge ─╮`) over a frosted surface (`credits.css` `.card`).
    pub fn draw_card(
        &mut self,
        rect: Rect,
        title: &str,
        right_badge: Option<&Span>,
        border_fg: Rgb,
        surface: Rgb,
        alpha: f32,
    ) {
        if rect.w < 4 || rect.h < 2 || rect.y >= self.rows || rect.x >= self.cols {
            return;
        }
        self.fill_surface(rect, surface, alpha);
        let x0 = rect.x;
        let x1 = (rect.x + rect.w - 1).min(self.cols - 1);
        let y0 = rect.y;
        let y1 = (rect.y + rect.h - 1).min(self.rows - 1);

        self.put_char(x0, y0, '╭', border_fg, false);
        self.put_char(x1, y0, '╮', border_fg, false);
        self.put_char(x0, y1, '╰', border_fg, false);
        self.put_char(x1, y1, '╯', border_fg, false);
        for x in (x0 + 1)..x1 {
            self.put_char(x, y0, '─', border_fg, false);
            self.put_char(x, y1, '─', border_fg, false);
        }
        for y in (y0 + 1)..y1 {
            self.put_char(x0, y, '│', border_fg, false);
            self.put_char(x1, y, '│', border_fg, false);
        }

        if !title.is_empty() && rect.w > 6 {
            let shown = ellipsize(title, rect.w.saturating_sub(6));
            self.put_char(x0 + 2, y0, ' ', TEXT, false);
            let end = self.put_str(x0 + 3, y0, rect.w.saturating_sub(6), &shown, TEXT, true);
            if end < x1 {
                self.put_char(end, y0, ' ', TEXT, false);
            }
        }

        if let Some(badge) = right_badge {
            let clean_badge = sanitize_terminal_preserve_spaces(&badge.text);
            let clean_title = sanitize_terminal_preserve_spaces(title);
            let bw = clean_badge.chars().count();
            if bw + clean_title.chars().count() + 8 < rect.w {
                let bx = x1.saturating_sub(bw + 2);
                self.put_spans(bx, y0, bw, std::slice::from_ref(badge));
            }
        }
    }

    pub fn put_char(&mut self, x: usize, y: usize, ch: char, fg: Rgb, bold: bool) {
        if x < self.cols && y < self.rows {
            let c = self.cell_mut(x, y);
            c.ch = safe_cell_char(ch);
            c.fg = fg;
            c.bold = bold;
        }
    }

    /// Writes `text` at `(x, y)`, clipping to `max_w` with `…`. Returns the next column index.
    pub fn put_str(
        &mut self,
        x: usize,
        y: usize,
        max_w: usize,
        text: &str,
        fg: Rgb,
        bold: bool,
    ) -> usize {
        if y >= self.rows || x >= self.cols || max_w == 0 {
            return x;
        }
        let avail = max_w.min(self.cols - x);
        let clean = sanitize_terminal_preserve_spaces(text);
        let clipped = ellipsize(&clean, avail);
        let mut cx = x;
        for ch in clipped.chars() {
            if cx >= self.cols {
                break;
            }
            let c = self.cell_mut(cx, y);
            c.ch = safe_cell_char(ch);
            c.fg = fg;
            c.bold = bold;
            cx += 1;
        }
        cx
    }

    /// Writes styled `Span`s left-to-right within `max_w` columns. Returns the next column index.
    pub fn put_spans(&mut self, x: usize, y: usize, max_w: usize, spans: &[Span]) -> usize {
        if y >= self.rows || x >= self.cols || max_w == 0 {
            return x;
        }
        let limit = x + max_w.min(self.cols - x);
        let mut cx = x;
        for span in spans {
            if cx >= limit {
                break;
            }
            let rem = limit - cx;
            let clean = sanitize_terminal_preserve_spaces(&span.text);
            let text = ellipsize(&clean, rem);
            for ch in text.chars() {
                if cx >= limit {
                    break;
                }
                let c = self.cell_mut(cx, y);
                c.ch = safe_cell_char(ch);
                c.fg = span.fg;
                if let Some(bg) = span.pill {
                    c.bg = bg;
                }
                c.bold = span.bold;
                cx += 1;
            }
        }
        cx
    }

    /// Right-aligns `spans` ending at `right_edge` (exclusive).
    pub fn put_spans_right(&mut self, right_edge: usize, y: usize, spans: &[Span]) {
        let total: usize = spans
            .iter()
            .map(|s| sanitize_terminal_preserve_spaces(&s.text).chars().count())
            .sum();
        let right_edge = right_edge.min(self.cols);
        let start = right_edge.saturating_sub(total);
        self.put_spans(start, y, right_edge - start, spans);
    }

    /// Serializes a complete full-screen frame for `mode`.
    pub fn render_full(&self, mode: Mode, cursor: Option<(usize, usize)>) -> String {
        if mode == Mode::Plain {
            let mut lines = Vec::with_capacity(self.rows);
            for y in 0..self.rows {
                let row: String = (0..self.cols)
                    .map(|x| safe_cell_char(self.cells[y * self.cols + x].ch))
                    .collect();
                lines.push(row.trim_end().to_owned());
            }
            while lines.last().is_some_and(String::is_empty) {
                lines.pop();
            }
            let mut out = lines.join("\n");
            out.push('\n');
            return out;
        }

        let mut out = String::with_capacity(self.cols * self.rows * 6);
        out.push_str("\x1b[?2026h\x1b[?25l\x1b[0m");

        for y in 0..self.rows {
            let _ = write!(out, "\x1b[{};1H", y + 1);
            let mut cur_fg: Option<Rgb> = None;
            let mut cur_bg: Option<Rgb> = None;
            let mut cur_bold = false;

            let x_limit = if y + 1 == self.rows && self.cols > 1 {
                self.cols - 1
            } else {
                self.cols
            };

            for x in 0..x_limit {
                let cell = self.cells[y * self.cols + x];
                if cell.bold != cur_bold {
                    if cell.bold {
                        out.push_str("\x1b[1m");
                    } else {
                        out.push_str("\x1b[22m");
                    }
                    cur_bold = cell.bold;
                }
                if cur_fg != Some(cell.fg) {
                    write_fg(&mut out, cell.fg, mode);
                    cur_fg = Some(cell.fg);
                }
                if cur_bg != Some(cell.bg) {
                    write_bg(&mut out, cell.bg, mode);
                    cur_bg = Some(cell.bg);
                }
                out.push(safe_cell_char(cell.ch));
            }

            if y + 1 == self.rows && self.cols > 1 {
                let last = self.cells[y * self.cols + (self.cols - 1)];
                if cur_bg != Some(last.bg) {
                    write_bg(&mut out, last.bg, mode);
                }
                out.push_str("\x1b[K");
            }
        }

        if let Some((cx, cy)) = cursor {
            let cx = cx.min(self.cols.saturating_sub(1));
            let cy = cy.min(self.rows.saturating_sub(1));
            let _ = write!(out, "\x1b[0m\x1b[{};{}H\x1b[?25h", cy + 1, cx + 1);
        } else {
            out.push_str("\x1b[0m");
        }
        out.push_str("\x1b[?2026l");
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::palette::{BORDER_STRONG, SURFACE_RAISED};

    #[test]
    fn backdrop_cache_dimming_and_modes_render_cleanly() {
        let mut cache = BackdropCache::new();
        for (cols, rows) in [(64, 22), (100, 30), (148, 44)] {
            let mut rain = RainField::new(cols, rows);
            rain.step(0.016);
            rain.step(0.016);
            let mut cached = Canvas::with_backdrop(cols, rows, 96, &mut cache, Some(&rain));
            let uncached = Canvas::new(cols, rows, 96, Some(&rain));
            assert_eq!(cached.cells, uncached.cells);

            cached.put_char(5, 5, 'X', WHITE, true);
            cached.dim_all(0.55);
            assert!(!cached.cells[5 * cols + 5].bold);
            assert!(cached.cells[5 * cols + 5].fg.0 < 200);

            cached.draw_card(
                Rect::new(4, 2, cols - 8, 6),
                "Node",
                Some(&Span::chip(Tone::Primary, "Mining")),
                BORDER_STRONG,
                SURFACE_RAISED,
                0.95,
            );

            let true_frame = cached.render_full(Mode::True, Some((10, rows - 1)));
            assert!(true_frame.starts_with("\x1b[?2026h"));
            assert!(true_frame.ends_with("\x1b[?2026l"));
            assert!(true_frame.contains("\x1b[38;2;"));
            assert!(true_frame.contains("\x1b[48;2;"));

            let ansi256_frame = cached.render_full(Mode::Ansi256, None);
            assert!(ansi256_frame.contains("\x1b[38;5;"));
            assert!(ansi256_frame.contains("\x1b[48;5;"));

            let plain_frame = cached.render_full(Mode::Plain, None);
            assert!(!plain_frame.contains('\x1b'));
            assert!(plain_frame.contains("Node"));
        }
    }

    #[test]
    fn canvas_boundary_filters_controls_escapes_bidi_and_unicode_tags() {
        let mut canvas = Canvas::new(40, 6, 40, None);
        canvas.put_char(0, 0, '\x1b', WHITE, false);
        canvas.put_char(1, 0, '\u{202e}', WHITE, false);
        canvas.put_char(2, 0, '\u{e0041}', WHITE, false);
        canvas.put_str(
            0,
            1,
            40,
            "\x1b]52;c;cHdu\u{009c}\x1bP1;2|dcs\x1b\\\u{061c}\u{2066}\u{200b}\u{feff}safe",
            WHITE,
            false,
        );
        canvas.put_spans(
            0,
            2,
            40,
            &[Span::plain("\x1b[31m\u{202e}\u{e0001}span-ok", WHITE)],
        );
        // Even direct mutation of a cell cannot emit raw controls/BiDi/Tags:
        canvas.cells[3 * 40].ch = '\x1b';
        canvas.cells[3 * 40 + 1].ch = '\u{202e}';
        canvas.cells[3 * 40 + 2].ch = '\u{e007f}';

        let plain = canvas.render_full(Mode::Plain, None);
        assert!(plain.contains("safe"), "plain={plain:?}");
        assert!(plain.contains("span-ok"), "plain={plain:?}");
        assert!(!plain.contains('\x1b'));
        assert!(!plain.contains('\u{202e}'));
        assert!(!plain.contains('\u{2066}'));
        assert!(!plain.contains('\u{061c}'));
        assert!(!plain.contains('\u{200b}'));
        assert!(!plain.contains('\u{feff}'));
        assert!(!plain.contains('\u{e0001}'));
        assert!(!plain.contains('\u{e0041}'));
        assert!(!plain.contains('\u{e007f}'));
    }
}
