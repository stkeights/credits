// SPDX-License-Identifier: Apache-2.0
//! Double-buffered differential ANSI presenter (`?2026h`/`?2026l` synchronized output).

use std::fmt::Write as _;
use std::io::{self, Write};

use crate::canvas::{Canvas, Cell};
use crate::palette::{Mode, Rgb, write_bg, write_fg};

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

    /// Forces the next `diff_into` / `present` call to repaint every cell.
    pub fn invalidate(&mut self) {
        self.prev_cells.clear();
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
            self.scratch = canvas.render_full(Mode::Plain, cursor);
            return &self.scratch;
        }

        if (canvas.cols, canvas.rows) != (self.prev_cols, self.prev_rows)
            || self.prev_cells.len() != canvas.cells.len()
        {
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
                if cell == self.prev_cells[idx] {
                    continue;
                }
                if cur_pos != Some((x, y)) {
                    let _ = write!(self.scratch, "\x1b[{};{}H", y + 1, x + 1);
                }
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
                self.scratch.push(crate::canvas::safe_cell_char(cell.ch));
                cur_pos = Some((x + 1, y));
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
                if cur_bg != Some(last_cell.bg) {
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
                if cur_bg != Some(last_cell.bg) {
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
}
