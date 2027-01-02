// SPDX-License-Identifier: AGPL-3.0-only
//! 2D TrueColor cell buffer, rounded frosted-glass cards, pills, and full-frame serialization.

use std::fmt::Write as _;

use xcr_console_sys::{
    clamp_canvas_size, is_unsafe_terminal_char, sanitize_terminal_preserve_spaces,
};

use crate::backdrop::{BackdropCache, RainField};
use crate::format::ellipsize;
use crate::palette::{Mode, Rgb, TEXT, Tone, WHITE, lerp, mono_sgr_attrs, write_bg, write_fg};

/// Sentinel stored in the trailing cell (`x + 1`) occupied by a 2-column-wide glyph placed at `x`.
pub const WIDE_CONTINUATION: char = '\0';

/// Zero-dependency terminal display width for a Unicode scalar value:
/// - `0` for control/unsafe characters, combining marks, zero-width marks, and variation selectors.
/// - `2` for East Asian Wide, Fullwidth, Hangul syllables/initial Jamo, and wide Emoji ranges.
/// - `1` for all other printable glyphs (including ASCII, Greek, box-drawing, block bars, and `∀`).
#[inline]
pub fn char_display_width(ch: char) -> usize {
    if is_unsafe_terminal_char(ch) {
        return 0;
    }
    let cp = ch as u32;
    if is_zero_width_cp(cp) {
        return 0;
    }
    if is_wide_cp(cp) {
        return 2;
    }
    1
}

/// Total terminal column display width of `s`.
#[inline]
pub fn str_display_width(s: &str) -> usize {
    s.chars().map(char_display_width).sum()
}

#[inline]
fn is_zero_width_cp(cp: u32) -> bool {
    matches!(
        cp,
        0x0300..=0x036F
            | 0x0483..=0x0489
            | 0x0591..=0x05BD
            | 0x05BF
            | 0x05C1..=0x05C2
            | 0x05C4..=0x05C5
            | 0x05C7
            | 0x0610..=0x061A
            | 0x064B..=0x065F
            | 0x0670
            | 0x06D6..=0x06DC
            | 0x06DF..=0x06E4
            | 0x06E7..=0x06E8
            | 0x06EA..=0x06ED
            | 0x0711
            | 0x0730..=0x074A
            | 0x07A6..=0x07B0
            | 0x07EB..=0x07F3
            | 0x07FD
            | 0x0900..=0x0902
            | 0x093A
            | 0x093C
            | 0x0941..=0x0948
            | 0x094D
            | 0x0951..=0x0957
            | 0x0962..=0x0963
            | 0x0E31
            | 0x0E34..=0x0E3A
            | 0x0E47..=0x0E4E
            | 0x1160..=0x11FF
            | 0x1AB0..=0x1AFF
            | 0x1DC0..=0x1DFF
            | 0x20D0..=0x20FF
            | 0xFE00..=0xFE0F
            | 0xFE20..=0xFE2F
            | 0xE0100..=0xE01EF
    )
}

#[inline]
fn is_wide_cp(cp: u32) -> bool {
    matches!(
        cp,
        0x1100..=0x115F
            | 0x231A..=0x231B
            | 0x2329..=0x232A
            | 0x23E9..=0x23EC
            | 0x23F0
            | 0x23F3
            | 0x25FD..=0x25FE
            | 0x2614..=0x2615
            | 0x2648..=0x2653
            | 0x267F
            | 0x2693
            | 0x26A1
            | 0x26AA..=0x26AB
            | 0x26BD..=0x26BE
            | 0x26C4..=0x26C5
            | 0x26CE
            | 0x26D4
            | 0x26EA
            | 0x26F2..=0x26F3
            | 0x26F5
            | 0x26FA
            | 0x26FD
            | 0x2705
            | 0x270A..=0x270B
            | 0x2728
            | 0x274C
            | 0x274E
            | 0x2753..=0x2755
            | 0x2757
            | 0x2795..=0x2797
            | 0x27B0
            | 0x27BF
            | 0x2B1B..=0x2B1C
            | 0x2B50
            | 0x2B55
            | 0x2E80..=0x303E
            | 0x3040..=0x3247
            | 0x3250..=0x4DBF
            | 0x4E00..=0xA4CF
            | 0xA960..=0xA97F
            | 0xAC00..=0xD7A3
            | 0xF900..=0xFAFF
            | 0xFE10..=0xFE19
            | 0xFE30..=0xFE6F
            | 0xFF01..=0xFF60
            | 0xFFE0..=0xFFE6
            | 0x16FE0..=0x16FFF
            | 0x17000..=0x187FF
            | 0x18800..=0x18DF0
            | 0x1AFF0..=0x1B2FF
            | 0x1F004
            | 0x1F0CF
            | 0x1F18E
            | 0x1F191..=0x1F19A
            | 0x1F1E6..=0x1F1FF
            | 0x1F200..=0x1F2FF
            | 0x1F300..=0x1F64F
            | 0x1F680..=0x1F6FF
            | 0x1F900..=0x1F9FF
            | 0x1FA70..=0x1FAFF
            | 0x20000..=0x2FFFD
            | 0x30000..=0x3FFFD
    )
}

#[inline]
pub(crate) fn safe_cell_char(ch: char) -> char {
    if is_unsafe_terminal_char(ch) { ' ' } else { ch }
}

/// Wipes every cell in `cells` (including spare allocation capacity) with volatile writes to
/// blank space cells so sensitive UI modals cannot linger in framebuffer memory.
pub(crate) fn wipe_cell_vec(cells: &mut Vec<Cell>, clear: bool) {
    let orig_len = cells.len();
    let cap = cells.capacity();
    cells.resize(cap, Cell::default());
    xcr_secrets::zeroize_slice(cells);
    if clear {
        cells.clear();
    } else {
        cells.truncate(orig_len);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cell {
    pub ch: char,
    pub fg: Rgb,
    pub bg: Rgb,
    pub bold: bool,
}

impl Default for Cell {
    #[inline]
    fn default() -> Self {
        Self {
            ch: ' ',
            fg: Rgb(0, 0, 0),
            bg: Rgb(0, 0, 0),
            bold: false,
        }
    }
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
    /// Defensively clamps dimensions to `1..=MAX_TUI_COLS` × `1..=MAX_TUI_ROWS`.
    ///
    /// # Examples
    ///
    /// ```
    /// use xcr_console_render::{BackdropCache, Canvas, Mode, TEXT};
    ///
    /// let mut cache = BackdropCache::new();
    /// let mut canvas = Canvas::with_backdrop(32, 4, 32, &mut cache, None);
    /// canvas.put_str(0, 0, 32, "CREDITS", TEXT, true);
    /// let plain = canvas.render_full(Mode::Plain, None);
    /// assert!(plain.contains("CREDITS"));
    /// ```
    pub fn with_backdrop(
        cols: usize,
        rows: usize,
        content_width: usize,
        cache: &mut BackdropCache,
        rain: Option<&RainField>,
    ) -> Self {
        let (cols, rows) = clamp_canvas_size(cols, rows);
        let cells = cache.slice(cols, rows).to_vec();
        let mut canvas = Self { cols, rows, cells };
        if let Some(rain) = rain {
            rain.paint(&mut canvas, content_width);
        }
        canvas
    }

    /// Overwrites every cell's character and style with blank space using volatile writes
    /// (`xcr_secrets::zeroize_slice`) so recovery phrases and passphrases never linger in
    /// framebuffer memory after a sensitive modal closes.
    pub fn wipe_sensitive(&mut self) {
        wipe_cell_vec(&mut self.cells, false);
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

    fn clear_wide_overlap(&mut self, x: usize, y: usize) {
        if x >= self.cols || y >= self.rows {
            return;
        }
        let row_base = y * self.cols;
        let cur_ch = self.cells[row_base + x].ch;
        if cur_ch == WIDE_CONTINUATION && x > 0 {
            let left = &mut self.cells[row_base + (x - 1)];
            if char_display_width(safe_cell_char(left.ch)) == 2 {
                left.ch = ' ';
            }
        } else if char_display_width(safe_cell_char(cur_ch)) == 2 && x + 1 < self.cols {
            let right = &mut self.cells[row_base + (x + 1)];
            if right.ch == WIDE_CONTINUATION {
                right.ch = ' ';
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn write_glyph_at(
        &mut self,
        x: usize,
        y: usize,
        limit: usize,
        ch: char,
        fg: Rgb,
        pill_bg: Option<Rgb>,
        bold: bool,
    ) -> Option<usize> {
        if y >= self.rows || x >= self.cols || x >= limit {
            return None;
        }
        let safe = safe_cell_char(ch);
        let width = char_display_width(safe);
        if width == 0 {
            return Some(x);
        }
        if width == 2 {
            if x + 2 > limit || x + 2 > self.cols {
                return None;
            }
            self.clear_wide_overlap(x, y);
            self.clear_wide_overlap(x + 1, y);
            let bg = {
                let lead = self.cell_mut(x, y);
                lead.ch = safe;
                lead.fg = fg;
                if let Some(pbg) = pill_bg {
                    lead.bg = pbg;
                }
                lead.bold = bold;
                lead.bg
            };
            let cont = self.cell_mut(x + 1, y);
            cont.ch = WIDE_CONTINUATION;
            cont.fg = fg;
            cont.bg = bg;
            cont.bold = bold;
            return Some(x + 2);
        }
        self.clear_wide_overlap(x, y);
        let c = self.cell_mut(x, y);
        c.ch = safe;
        c.fg = fg;
        if let Some(pbg) = pill_bg {
            c.bg = pbg;
        }
        c.bold = bold;
        Some(x + 1)
    }

    /// Blends every cell's `fg` and `bg` toward `#060709` by `amount` and clears `bold` so
    /// floating modal overlays sit over a dimmed live glass dashboard.
    pub fn dim_all(&mut self, amount: f32) {
        const SCRIM: Rgb = Rgb(0x06, 0x07, 0x09);
        let t = amount.clamp(0.0, 1.0);
        for cell in &mut self.cells {
            cell.fg = lerp(cell.fg, SCRIM, t);
            cell.bg = lerp(cell.bg, SCRIM, t);
            cell.bold = false;
        }
    }

    /// Blends a translucent/opaque frosted surface over `rect` and clears background glyphs.
    pub fn fill_surface(&mut self, rect: Rect, surface: Rgb, alpha: f32) {
        let x_end = rect.x.saturating_add(rect.w).min(self.cols);
        let y_end = rect.y.saturating_add(rect.h).min(self.rows);
        for y in rect.y..y_end {
            if rect.x < x_end {
                self.clear_wide_overlap(rect.x, y);
                self.clear_wide_overlap(x_end - 1, y);
            }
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
        let x_end = rect.x.saturating_add(rect.w).min(self.cols);
        let y_end = rect.y.saturating_add(rect.h).min(self.rows);
        let denom = ((rect.w as f32) + (rect.h as f32) * 3.0).max(1.0);
        for y in rect.y..y_end {
            if rect.x < x_end {
                self.clear_wide_overlap(rect.x, y);
                self.clear_wide_overlap(x_end - 1, y);
            }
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
        let x1 = rect.x.saturating_add(rect.w - 1).min(self.cols - 1);
        let y0 = rect.y;
        let y1 = rect.y.saturating_add(rect.h - 1).min(self.rows - 1);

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
            let bw = str_display_width(&clean_badge);
            if bw + str_display_width(&clean_title) + 8 < rect.w {
                let bx = x1.saturating_sub(bw + 2);
                self.put_spans(bx, y0, bw, std::slice::from_ref(badge));
            }
        }
    }

    pub fn put_char(&mut self, x: usize, y: usize, ch: char, fg: Rgb, bold: bool) {
        let _ = self.write_glyph_at(x, y, self.cols, ch, fg, None, bold);
    }

    /// Writes `text` at `(x, y)`, clipping to `max_w` display columns with `…`.
    /// Wide glyphs advance by 2 columns (writing a [`WIDE_CONTINUATION`] sentinel cell) and
    /// never overflow `max_w` or the right border. Returns the next column index.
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
        let limit = x + avail;
        let clean = sanitize_terminal_preserve_spaces(text);
        let clipped = ellipsize(&clean, avail);
        let mut cx = x;
        for ch in clipped.chars() {
            match self.write_glyph_at(cx, y, limit, ch, fg, None, bold) {
                Some(next_x) => cx = next_x,
                None => break,
            }
        }
        cx
    }

    /// Writes styled `Span`s left-to-right within `max_w` display columns. Returns the next column index.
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
                match self.write_glyph_at(cx, y, limit, ch, span.fg, span.pill, span.bold) {
                    Some(next_x) => cx = next_x,
                    None => break,
                }
            }
        }
        cx
    }

    /// Right-aligns `spans` ending at `right_edge` (exclusive).
    pub fn put_spans_right(&mut self, right_edge: usize, y: usize, spans: &[Span]) {
        let total: usize = spans
            .iter()
            .map(|s| str_display_width(&sanitize_terminal_preserve_spaces(&s.text)))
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
                let row_base = y * self.cols;
                let mut row = String::with_capacity(self.cols);
                for x in 0..self.cols {
                    let cell = self.cells[row_base + x];
                    if cell.ch == WIDE_CONTINUATION
                        && x > 0
                        && char_display_width(safe_cell_char(self.cells[row_base + (x - 1)].ch))
                            == 2
                    {
                        continue;
                    }
                    let ch = safe_cell_char(cell.ch);
                    let w = char_display_width(ch);
                    if w == 0
                        || (w == 2
                            && (x + 1 >= self.cols
                                || self.cells[row_base + (x + 1)].ch != WIDE_CONTINUATION))
                    {
                        row.push(' ');
                    } else {
                        row.push(ch);
                    }
                }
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
            let mut cur_dim = false;
            let mut cur_rev = false;

            let x_limit = if y + 1 == self.rows && self.cols > 1 {
                self.cols - 1
            } else {
                self.cols
            };

            let row_base = y * self.cols;
            for x in 0..x_limit {
                let cell = self.cells[row_base + x];
                if cell.ch == WIDE_CONTINUATION
                    && x > 0
                    && char_display_width(safe_cell_char(self.cells[row_base + (x - 1)].ch)) == 2
                {
                    continue;
                }
                let raw_ch = safe_cell_char(cell.ch);
                let width = char_display_width(raw_ch);
                let emit_ch = if width == 2
                    && x + 1 < x_limit
                    && self.cells[row_base + (x + 1)].ch == WIDE_CONTINUATION
                {
                    raw_ch
                } else if width == 2 || width == 0 {
                    ' '
                } else {
                    raw_ch
                };

                if mode == Mode::Monochrome {
                    let (want_bold, want_dim, want_rev) =
                        mono_sgr_attrs(cell.fg, cell.bg, cell.bold);
                    if want_bold != cur_bold || want_dim != cur_dim || want_rev != cur_rev {
                        out.push_str("\x1b[0m");
                        if want_bold {
                            out.push_str("\x1b[1m");
                        }
                        if want_dim {
                            out.push_str("\x1b[2m");
                        }
                        if want_rev {
                            out.push_str("\x1b[7m");
                        }
                        cur_bold = want_bold;
                        cur_dim = want_dim;
                        cur_rev = want_rev;
                    }
                } else {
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
                }
                out.push(emit_ch);
            }

            if y + 1 == self.rows && self.cols > 1 {
                let last = self.cells[row_base + (self.cols - 1)];
                if mode == Mode::Monochrome {
                    if cur_bold || cur_dim || cur_rev {
                        out.push_str("\x1b[0m");
                    }
                } else if cur_bg != Some(last.bg) {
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

impl Drop for Canvas {
    fn drop(&mut self) {
        self.wipe_sensitive();
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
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

            let ansi16_frame = cached.render_full(Mode::Ansi16, None);
            assert!(ansi16_frame.starts_with("\x1b[?2026h"));
            assert!(!ansi16_frame.contains("\x1b[38;2;"));
            assert!(!ansi16_frame.contains("\x1b[38;5;"));
            assert!(!ansi16_frame.contains("\x1b[48;2;"));
            assert!(!ansi16_frame.contains("\x1b[48;5;"));

            let mono_frame = cached.render_full(Mode::Monochrome, None);
            assert!(mono_frame.starts_with("\x1b[?2026h"));
            assert!(mono_frame.contains("Node"));
            assert!(!mono_frame.contains("\x1b[38;2;"));
            assert!(!mono_frame.contains("\x1b[38;5;"));
            assert!(!mono_frame.contains("\x1b[48;2;"));
            assert!(!mono_frame.contains("\x1b[48;5;"));
            for code in (30..=37).chain(40..=47).chain(90..=97).chain(100..=107) {
                assert!(
                    !mono_frame.contains(&format!("\x1b[{code}m")),
                    "Mode::Monochrome emitted color SGR {code}"
                );
            }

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

    #[test]
    fn canvas_defensively_clamps_dimensions_to_max_tui_bounds() {
        let huge = Canvas::new(65535, 65535, 100, None);
        assert_eq!(huge.cols, usize::from(xcr_console_sys::MAX_TUI_COLS));
        assert_eq!(huge.rows, usize::from(xcr_console_sys::MAX_TUI_ROWS));
        assert_eq!(huge.cells.len(), 512 * 256);

        let tiny = Canvas::new(0, 0, 10, None);
        assert_eq!((tiny.cols, tiny.rows, tiny.cells.len()), (1, 1, 1));

        let rain = RainField::new(65535, 65535);
        let mut small = Canvas::new(80, 24, 80, Some(&rain));
        assert_eq!((small.cols, small.rows), (80, 24));
        small.wipe_sensitive();
    }

    #[test]
    fn canvas_wipe_sensitive_overwrites_all_cells_with_blank_default() {
        let mut canvas = Canvas::new(60, 6, 60, None);
        let phrase = "abandon ability able about above absent absorb abstract";
        canvas.put_str(2, 2, 56, phrase, WHITE, true);
        assert!(canvas.render_full(Mode::Plain, None).contains("abandon"));

        canvas.wipe_sensitive();
        assert_eq!(canvas.cells.len(), 60 * 6);
        assert!(canvas.cells.iter().all(|&c| c == Cell::default()));
        let plain = canvas.render_full(Mode::Plain, None);
        assert!(!plain.contains("abandon"));
        assert!(!plain.contains("abstract"));
    }

    #[test]
    fn wide_glyphs_advance_two_columns_and_preserve_card_borders() {
        assert_eq!(char_display_width('A'), 1);
        assert_eq!(char_display_width('∀'), 1);
        assert_eq!(char_display_width('╭'), 1);
        assert_eq!(char_display_width('你'), 2);
        assert_eq!(char_display_width('🚀'), 2);
        assert_eq!(char_display_width('Ａ'), 2);
        assert_eq!(char_display_width('\u{0301}'), 0);
        assert_eq!(char_display_width('\x1b'), 0);
        assert_eq!(char_display_width('\u{200b}'), 0);

        let mut canvas = Canvas::new(12, 3, 12, None);
        canvas.draw_card(
            Rect::new(0, 0, 12, 3),
            "",
            None,
            BORDER_STRONG,
            SURFACE_RAISED,
            1.0,
        );

        // Exact fit inside 10 inner columns (x=1..11): 1 + 2 + 2 + 2 + 2 + 1 = 10
        let end = canvas.put_str(1, 1, 10, "A你好世界Z", WHITE, false);
        assert_eq!(end, 11);
        assert_eq!(canvas.cells[12].ch, '│');
        assert_eq!(canvas.cells[12 + 1].ch, 'A');
        assert_eq!(canvas.cells[12 + 2].ch, '你');
        assert_eq!(canvas.cells[12 + 3].ch, WIDE_CONTINUATION);
        assert_eq!(canvas.cells[12 + 4].ch, '好');
        assert_eq!(canvas.cells[12 + 5].ch, WIDE_CONTINUATION);
        assert_eq!(canvas.cells[12 + 6].ch, '世');
        assert_eq!(canvas.cells[12 + 7].ch, WIDE_CONTINUATION);
        assert_eq!(canvas.cells[12 + 8].ch, '界');
        assert_eq!(canvas.cells[12 + 9].ch, WIDE_CONTINUATION);
        assert_eq!(canvas.cells[12 + 10].ch, 'Z');
        assert_eq!(canvas.cells[12 + 11].ch, '│');

        // Overwriting the continuation half clears the orphaned lead wide glyph:
        canvas.put_char(3, 1, 'x', WHITE, false);
        assert_eq!(canvas.cells[12 + 2].ch, ' ');
        assert_eq!(canvas.cells[12 + 3].ch, 'x');

        // Overflowing wide string clips with `…` and preserves right box border `│`:
        canvas.put_str(1, 1, 10, "你好世界你好世界", WHITE, false);
        assert_eq!(canvas.cells[12].ch, '│');
        assert_eq!(canvas.cells[12 + 11].ch, '│');

        // Wide char at the right edge (x = cols - 1) is safely skipped without panic or border damage:
        canvas.put_char(11, 1, '🚀', WHITE, false);
        assert_eq!(canvas.cells[12 + 11].ch, '│');

        let plain = canvas.render_full(Mode::Plain, None);
        assert!(!plain.contains('\0'));
        let mid_line = plain.lines().nth(1).expect("middle card row");
        assert!(mid_line.starts_with('│'), "mid_line={mid_line:?}");
        assert!(mid_line.ends_with('│'), "mid_line={mid_line:?}");
        assert!(mid_line.contains("你好世界…"), "mid_line={mid_line:?}");

        let true_frame = canvas.render_full(Mode::True, None);
        assert!(!true_frame.contains('\0'));
        assert!(true_frame.contains('你'));
    }
}
