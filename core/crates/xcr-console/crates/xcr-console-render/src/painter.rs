// SPDX-License-Identifier: AGPL-3.0-only
//! Double-buffered differential ANSI presenter (`?2026h`/`?2026l` synchronized output).

use std::fmt::Write as _;
use std::io::{self, Write};

use crate::canvas::{
    Canvas, Cell, WIDE_CONTINUATION, char_display_width, safe_cell_char, wipe_cell_vec,
};
use crate::palette::{Mode, Rgb, mono_sgr_attrs, write_bg, write_fg};

/// Wipes every byte of `s` (including spare capacity) with volatile writes via `xcr_secrets`.
fn wipe_string(s: &mut String) {
    let mut bytes = std::mem::take(s).into_bytes();
    xcr_secrets::zeroize_vec(&mut bytes);
    if let Ok(empty) = String::from_utf8(bytes) {
        *s = empty;
    }
}

/// Double-buffered differential ANSI painter for flicker-free 60-FPS terminal updates.
#[derive(Default)]
pub struct ScreenPainter {
    prev_cols: usize,
    prev_rows: usize,
    prev_cells: Vec<Cell>,
    prev_cursor: Option<(usize, usize)>,
    scratch: String,
}

impl ScreenPainter {
    pub fn new() -> Self {
        Self::default()
    }

    /// Wipes both `prev_cells` and `scratch` (including spare capacity) with volatile writes so
    /// sensitive UI frames (24-word recovery phrases, passphrases) never linger in memory, and
    /// forces the next `diff_into` / `present` call to repaint every cell.
    pub fn wipe_sensitive(&mut self) {
        wipe_cell_vec(&mut self.prev_cells, true);
        wipe_string(&mut self.scratch);
        self.prev_cols = 0;
        self.prev_rows = 0;
        self.prev_cursor = None;
    }

    /// Forces the next `diff_into` / `present` call to repaint every cell, wiping cached frame state.
    pub fn invalidate(&mut self) {
        self.wipe_sensitive();
    }

    /// Computes the minimal synchronized ANSI update from the previous presented frame to `canvas`.
    /// Returns `""` when zero cells and no cursor state changed.
    pub fn diff_into(
        &mut self,
        canvas: &Canvas,
        mode: Mode,
        cursor: Option<(usize, usize)>,
    ) -> &str {
        if mode == Mode::Plain {
            wipe_string(&mut self.scratch);
            self.scratch = canvas.render_full(Mode::Plain, cursor);
            return &self.scratch;
        }

        if (canvas.cols, canvas.rows) != (self.prev_cols, self.prev_rows)
            || self.prev_cells.len() != canvas.cells.len()
        {
            wipe_string(&mut self.scratch);
            self.scratch = canvas.render_full(mode, cursor);
            self.prev_cols = canvas.cols;
            self.prev_rows = canvas.rows;
            self.prev_cells.clone_from(&canvas.cells);
            self.prev_cursor = cursor;
            return &self.scratch;
        }

        if canvas.cells == self.prev_cells && cursor == self.prev_cursor {
            self.scratch.clear();
            return "";
        }

        let cols = canvas.cols;
        let rows = canvas.rows;
        self.scratch.clear();
        self.scratch.reserve(1024);
        self.scratch.push_str("\x1b[?2026h\x1b[?25l\x1b[0m");

        let mut cur_pos: Option<(usize, usize)> = None;
        let mut cur_fg: Option<Rgb> = None;
        let mut cur_bg: Option<Rgb> = None;
        let mut cur_bold = false;
        let mut cur_dim = false;
        let mut cur_rev = false;

        for y in 0..rows {
            let x_limit = if y + 1 == rows {
                cols.saturating_sub(1)
            } else {
                cols
            };
            let row_base = y * cols;
            for x in 0..x_limit {
                let idx = row_base + x;
                let cell = canvas.cells[idx];
                let is_valid_cont = cell.ch == WIDE_CONTINUATION
                    && x > 0
                    && char_display_width(safe_cell_char(canvas.cells[idx - 1].ch)) == 2;
                if is_valid_cont {
                    self.prev_cells[idx] = cell;
                    continue;
                }
                if cell == self.prev_cells[idx] {
                    continue;
                }
                let raw_ch = safe_cell_char(cell.ch);
                let width = char_display_width(raw_ch);
                let (emit_ch, advance) = if width == 2
                    && x + 1 < x_limit
                    && canvas.cells[idx + 1].ch == WIDE_CONTINUATION
                {
                    (raw_ch, 2)
                } else if width == 2 || width == 0 {
                    (' ', 1)
                } else {
                    (raw_ch, 1)
                };
                if cur_pos != Some((x, y)) {
                    let _ = write!(self.scratch, "\x1b[{};{}H", y + 1, x + 1);
                }
                if mode == Mode::Monochrome {
                    let (want_bold, want_dim, want_rev) =
                        mono_sgr_attrs(cell.fg, cell.bg, cell.bold);
                    if want_bold != cur_bold || want_dim != cur_dim || want_rev != cur_rev {
                        self.scratch.push_str("\x1b[0m");
                        if want_bold {
                            self.scratch.push_str("\x1b[1m");
                        }
                        if want_dim {
                            self.scratch.push_str("\x1b[2m");
                        }
                        if want_rev {
                            self.scratch.push_str("\x1b[7m");
                        }
                        cur_bold = want_bold;
                        cur_dim = want_dim;
                        cur_rev = want_rev;
                    }
                } else {
                    if cell.bold != cur_bold {
                        if cell.bold {
                            self.scratch.push_str("\x1b[1m");
                        } else {
                            self.scratch.push_str("\x1b[22m");
                        }
                        cur_bold = cell.bold;
                    }
                    if cur_fg != Some(cell.fg) {
                        write_fg(&mut self.scratch, cell.fg, mode);
                        cur_fg = Some(cell.fg);
                    }
                    if cur_bg != Some(cell.bg) {
                        write_bg(&mut self.scratch, cell.bg, mode);
                        cur_bg = Some(cell.bg);
                    }
                }
                self.scratch.push(emit_ch);
                cur_pos = Some((x + advance, y));
                self.prev_cells[idx] = cell;
            }
        }

        if cols > 1 && rows > 0 {
            let last_idx = (rows - 1) * cols + (cols - 1);
            let last_cell = canvas.cells[last_idx];
            if last_cell != self.prev_cells[last_idx] {
                if cur_pos != Some((cols - 1, rows - 1)) {
                    let _ = write!(self.scratch, "\x1b[{};{}H", rows, cols);
                }
                if mode == Mode::Monochrome {
                    if cur_bold || cur_dim || cur_rev {
                        self.scratch.push_str("\x1b[0m");
                    }
                } else if cur_bg != Some(last_cell.bg) {
                    write_bg(&mut self.scratch, last_cell.bg, mode);
                }
                self.scratch.push_str("\x1b[K");
                self.prev_cells[last_idx] = last_cell;
            }
        } else if cols == 1 && rows > 0 {
            let last_idx = rows - 1;
            let last_cell = canvas.cells[last_idx];
            if last_cell != self.prev_cells[last_idx] {
                let _ = write!(self.scratch, "\x1b[{};1H", rows);
                if mode == Mode::Monochrome {
                    if cur_bold || cur_dim || cur_rev {
                        self.scratch.push_str("\x1b[0m");
                    }
                } else if cur_bg != Some(last_cell.bg) {
                    write_bg(&mut self.scratch, last_cell.bg, mode);
                }
                self.scratch.push_str("\x1b[K");
                self.prev_cells[last_idx] = last_cell;
            }
        }

        if let Some((cx, cy)) = cursor {
            let cx = cx.min(cols.saturating_sub(1));
            let cy = cy.min(rows.saturating_sub(1));
            let _ = write!(self.scratch, "\x1b[0m\x1b[{};{}H\x1b[?25h", cy + 1, cx + 1);
        } else {
            self.scratch.push_str("\x1b[0m");
        }
        self.scratch.push_str("\x1b[?2026l");
        self.prev_cursor = cursor;
        &self.scratch
    }

    /// Flushes any differential frame changes to locked `stdout` in one single syscall batch.
    pub fn present(&mut self, canvas: &Canvas, mode: Mode, cursor: Option<(usize, usize)>) {
        let payload = self.diff_into(canvas, mode, cursor);
        if !payload.is_empty() {
            let stdout = io::stdout();
            let mut out = stdout.lock();
            let _ = out.write_all(payload.as_bytes());
            let _ = out.flush();
        }
    }
}

impl Drop for ScreenPainter {
    fn drop(&mut self) {
        self.wipe_sensitive();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backdrop::BackdropCache;
    use crate::canvas::{Rect, Span};
    use crate::palette::{BORDER, PRIMARY_SOFT, SURFACE, Tone, WHITE};

    #[test]
    fn screen_painter_emits_zero_bytes_when_idle_and_tiny_delta_on_single_cell_change() {
        let mut cache = BackdropCache::new();
        let mut painter = ScreenPainter::new();
        let mut canvas = Canvas::with_backdrop(100, 30, 88, &mut cache, None);
        canvas.draw_card(
            Rect::new(6, 3, 88, 10),
            "Credits Wallet",
            Some(&Span::chip(Tone::Success, "Synced")),
            BORDER,
            SURFACE,
            0.88,
        );

        let initial = painter.diff_into(&canvas, Mode::True, None);
        assert!(initial.starts_with("\x1b[?2026h\x1b[?25l"));
        assert!(initial.ends_with("\x1b[?2026l"));
        assert!(initial.len() > 2_000);

        assert_eq!(painter.diff_into(&canvas, Mode::True, None), "");

        canvas.put_char(14, 6, '∀', WHITE, true);
        let delta = painter.diff_into(&canvas, Mode::True, None);
        assert!(!delta.is_empty());
        assert!(
            delta.len() < 150,
            "expected < 150-byte delta, got {} bytes",
            delta.len()
        );
        assert!(delta.starts_with("\x1b[?2026h\x1b[?25l"));
        assert!(delta.ends_with("\x1b[?2026l"));
        assert!(delta.contains("\x1b[7;15H"));
        assert!(delta.contains('∀'));

        assert_eq!(painter.diff_into(&canvas, Mode::True, None), "");

        canvas.cells[29 * 100 + 99].bg = PRIMARY_SOFT;
        let corner_delta = painter.diff_into(&canvas, Mode::True, None);
        assert!(corner_delta.contains("\x1b[30;100H"));
        assert!(corner_delta.contains("\x1b[K"));
        assert_eq!(painter.diff_into(&canvas, Mode::True, None), "");

        let resized = Canvas::with_backdrop(110, 32, 92, &mut cache, None);
        let resize_out = painter.diff_into(&resized, Mode::True, Some((12, 31)));
        assert!(resize_out.len() > 2_000);
        assert!(resize_out.contains("\x1b[32;13H\x1b[?25h"));
        assert_eq!(painter.diff_into(&resized, Mode::True, Some((12, 31))), "");

        painter.invalidate();
        assert!(
            painter
                .diff_into(&resized, Mode::True, Some((12, 31)))
                .len()
                > 2_000
        );
    }

    #[test]
    fn screen_painter_wipe_sensitive_clears_prev_cells_and_scratch() {
        let mut cache = BackdropCache::new();
        let mut painter = ScreenPainter::new();
        let mut canvas = Canvas::with_backdrop(60, 8, 56, &mut cache, None);
        canvas.fill_surface(Rect::new(0, 0, 60, 8), SURFACE, 1.0);
        canvas.put_str(2, 2, 56, "zoo zebra young youth zero zone", WHITE, true);

        let frame = painter.diff_into(&canvas, Mode::True, Some((10, 2)));
        assert!(frame.contains("zebra"));
        assert!(!painter.prev_cells.is_empty());
        assert!(!painter.scratch.is_empty());

        painter.wipe_sensitive();
        assert!(painter.prev_cells.is_empty());
        assert!(painter.scratch.is_empty());
        assert_eq!((painter.prev_cols, painter.prev_rows), (0, 0));
        assert_eq!(painter.prev_cursor, None);

        // Next diff must perform a full repaint rather than returning empty:
        assert!(!painter.diff_into(&canvas, Mode::True, None).is_empty());
    }

    #[test]
    fn screen_painter_diff_handles_wide_glyph_transitions_without_cursor_drift() {
        let mut cache = BackdropCache::new();
        let mut painter = ScreenPainter::new();
        let mut canvas = Canvas::with_backdrop(20, 4, 20, &mut cache, None);
        canvas.fill_surface(Rect::new(0, 0, 20, 4), SURFACE, 1.0);
        canvas.put_str(2, 1, 10, "ABCDEF", WHITE, false);
        let initial = painter.diff_into(&canvas, Mode::True, None);
        assert!(!initial.contains('\0'));
        assert_eq!(painter.diff_into(&canvas, Mode::True, None), "");

        // On a uniform background, contiguous "你好世界" proves cur_pos advanced by +2 per wide glyph.
        canvas.put_str(2, 1, 10, "你好世界", WHITE, false);
        let wide_delta = painter.diff_into(&canvas, Mode::True, None);
        assert!(!wide_delta.is_empty());
        assert!(!wide_delta.contains('\0'));
        assert!(wide_delta.contains("你好世界"), "wide_delta={wide_delta:?}");
        assert_eq!(painter.diff_into(&canvas, Mode::True, None), "");

        canvas.put_str(2, 1, 10, "12345678", WHITE, false);
        let narrow_delta = painter.diff_into(&canvas, Mode::True, None);
        assert!(!narrow_delta.is_empty());
        assert!(!narrow_delta.contains('\0'));
        assert!(
            narrow_delta.contains("12345678"),
            "narrow_delta={narrow_delta:?}"
        );
        assert_eq!(painter.diff_into(&canvas, Mode::True, None), "");
    }

    #[test]
    fn resize_storm_clamps_to_512x256_and_presents_without_overflow_or_panic() {
        use crate::backdrop::RainField;
        use crate::format::{Tile, draw_tile_row};

        let mut cache = BackdropCache::new();
        let mut painter = ScreenPainter::new();
        let mut rain = RainField::new(80, 24);
        let storm = [
            (0usize, 0usize),
            (1, 1),
            (60, 20),
            (512, 256),
            (65_535, 65_535),
            (usize::MAX, usize::MAX),
            (1, 256),
            (512, 1),
            (80, 24),
            (144, 42),
        ];

        let mut prev_dims = None;
        for &(raw_cols, raw_rows) in &storm {
            rain.resize(raw_cols, raw_rows);
            rain.step(0.016);
            rain.step(f32::NAN);
            rain.step(f32::INFINITY);

            let mut canvas = Canvas::with_backdrop(
                raw_cols,
                raw_rows,
                raw_cols.min(132),
                &mut cache,
                Some(&rain),
            );
            assert!(canvas.cols >= 1 && canvas.cols <= usize::from(xcr_console_sys::MAX_TUI_COLS));
            assert!(canvas.rows >= 1 && canvas.rows <= usize::from(xcr_console_sys::MAX_TUI_ROWS));
            assert_eq!(canvas.cells.len(), canvas.cols * canvas.rows);

            // Hostile saturating rect bounds and tile rows must never overflow or panic:
            let (cols, rows) = (canvas.cols, canvas.rows);
            canvas.fill_surface(
                Rect::new(usize::MAX - 2, usize::MAX - 2, 10, 10),
                SURFACE,
                0.9,
            );
            draw_tile_row(
                &mut canvas,
                Rect::new(0, 0, cols, rows.min(5)),
                &[
                    Tile::new("Supply", "100.00B", "XCR", Tone::Primary),
                    Tile::new("Balance", "1.23B", "XCR", Tone::Success),
                ],
            );

            let frame = painter.diff_into(&canvas, Mode::True, Some((cols, rows)));
            if prev_dims != Some((cols, rows)) {
                assert!(
                    !frame.is_empty(),
                    "expected repaint on resize to {cols}x{rows}"
                );
            }
            prev_dims = Some((cols, rows));
            assert_eq!(
                painter.diff_into(&canvas, Mode::True, Some((cols, rows))),
                ""
            );
        }
    }
}
