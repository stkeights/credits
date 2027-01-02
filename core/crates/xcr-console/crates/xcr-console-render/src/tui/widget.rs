// SPDX-License-Identifier: AGPL-3.0-only
//! Ratatui-inspired immediate-mode widgets (`Widget`, `StatefulWidget`, `Block`, `Tabs`,
//! `Paragraph`, `List`, `Table`, `Gauge`, `Sparkline`, `Clear`) rendered directly onto [`Canvas`].

use xcr_console_sys::sanitize_terminal_preserve_spaces;

use crate::canvas::{
    Canvas, Rect, char_display_width, safe_cell_char, str_display_width,
};
use crate::format::{ellipsize, wrap_words};
use crate::palette::{BORDER, MUTED, PRIMARY, SURFACE, SURFACE_SUNKEN, TEXT, WHITE, lerp};
use crate::tui::layout::{Constraint, Direction, Layout, Margin};
use crate::tui::style::{Alignment, Modifier, Style};

/// Core Ratatui-style immediate-mode widget trait rendering into a [`Canvas`] region.
pub trait Widget {
    fn render(self, area: Rect, buf: &mut Canvas);
}

/// Core Ratatui-style stateful immediate-mode widget trait (for scrollable lists/tables).
pub trait StatefulWidget {
    type State;

    fn render(self, area: Rect, buf: &mut Canvas, state: &mut Self::State);
}

impl Canvas {
    /// Renders any stateless [`Widget`] into `area`.
    #[inline]
    pub fn render_widget<W: Widget>(&mut self, widget: W, area: Rect) {
        widget.render(area, self);
    }

    /// Renders any stateful [`StatefulWidget`] into `area` using `state`.
    #[inline]
    pub fn render_stateful_widget<W: StatefulWidget>(
        &mut self,
        widget: W,
        area: Rect,
        state: &mut W::State,
    ) {
        widget.render(area, self, state);
    }

    /// Writes a single styled cell at `(x, y)`, respecting `Style` fg/bg/bold/dim/reversed.
    pub fn set_cell_styled(&mut self, x: usize, y: usize, ch: char, style: Style) {
        if x >= self.cols || y >= self.rows {
            return;
        }
        let safe = safe_cell_char(ch);
        let cell = self.cell_mut(x, y);
        let mut fg = style.fg.unwrap_or(cell.fg);
        let mut bg = style.bg.unwrap_or(cell.bg);
        if style.modifiers.contains(Modifier::DIM) {
            fg = lerp(fg, bg, 0.35);
        }
        if style.modifiers.contains(Modifier::REVERSED) {
            core::mem::swap(&mut fg, &mut bg);
        }
        cell.ch = safe;
        cell.fg = fg;
        cell.bg = bg;
        cell.bold = style.modifiers.contains(Modifier::BOLD);
    }

    /// Fills `area` with spaces using `style` (when `style.bg` is set, replaces cell bg).
    pub fn fill_styled(&mut self, area: Rect, style: Style) {
        let clipped = area.intersection(Rect::new(0, 0, self.cols, self.rows));
        if clipped.is_empty() {
            return;
        }
        for y in clipped.y..clipped.bottom() {
            for x in clipped.x..clipped.right() {
                self.set_cell_styled(x, y, ' ', style);
            }
        }
    }

    /// Renders a sanitized styled string at `(x, y)` clipped to `max_w` terminal columns.
    pub fn put_styled_str(
        &mut self,
        x: usize,
        y: usize,
        max_w: usize,
        text: &str,
        style: Style,
    ) -> usize {
        if y >= self.rows || x >= self.cols || max_w == 0 {
            return x;
        }
        let clean = sanitize_terminal_preserve_spaces(text);
        let limit = x.saturating_add(max_w).min(self.cols);
        let mut cx = x;
        for ch in clean.chars() {
            if cx >= limit {
                break;
            }
            let w = char_display_width(ch);
            if w == 0 {
                continue;
            }
            if w == 2 && cx + 2 > limit {
                break;
            }
            self.set_cell_styled(cx, y, ch, style);
            if w == 2 && cx + 1 < self.cols {
                let cell = self.cell_mut(cx, y);
                let (fg, bg, bold) = (cell.fg, cell.bg, cell.bold);
                let next = self.cell_mut(cx + 1, y);
                next.ch = crate::canvas::WIDE_CONTINUATION;
                next.fg = fg;
                next.bg = bg;
                next.bold = bold;
            }
            cx += w;
        }
        cx
    }
}

/// Clears a rectangular region with `SURFACE_SUNKEN` before rendering floating overlays.
#[derive(Clone, Copy, Debug, Default)]
pub struct Clear;

impl Widget for Clear {
    fn render(self, area: Rect, buf: &mut Canvas) {
        buf.fill_styled(area, Style::new().fg(TEXT).bg(SURFACE_SUNKEN));
    }
}

/// Border edge bitflags mirroring Ratatui's `Borders`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Borders(u8);

impl Borders {
    pub const NONE: Self = Self(0);
    pub const TOP: Self = Self(1 << 0);
    pub const RIGHT: Self = Self(1 << 1);
    pub const BOTTOM: Self = Self(1 << 2);
    pub const LEFT: Self = Self(1 << 3);
    pub const ALL: Self = Self(0b1111);

    #[inline]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    #[inline]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

/// Box-drawing border styles mirroring Ratatui's `BorderType`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BorderType {
    Plain,
    #[default]
    Rounded,
    Double,
    Thick,
}

impl BorderType {
    const fn symbols(self) -> (char, char, char, char, char, char) {
        // (top_left, top_right, bottom_left, bottom_right, horizontal, vertical)
        match self {
            Self::Plain => ('┌', '┐', '└', '┘', '─', '│'),
            Self::Rounded => ('╭', '╮', '╰', '╯', '─', '│'),
            Self::Double => ('╔', '╗', '╚', '╝', '═', '║'),
            Self::Thick => ('┏', '┓', '┗', '┛', '━', '┃'),
        }
    }
}

/// Framed container widget mirroring Ratatui's `Block`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Block<'a> {
    title: Option<&'a str>,
    title_bottom: Option<&'a str>,
    borders: Borders,
    border_type: BorderType,
    border_style: Style,
    title_style: Style,
    style: Style,
    padding: Margin,
}

impl Default for Block<'_> {
    fn default() -> Self {
        Self {
            title: None,
            title_bottom: None,
            borders: Borders::NONE,
            border_type: BorderType::Rounded,
            border_style: Style::new().fg(BORDER),
            title_style: Style::new().fg(TEXT).bold(),
            style: Style::new().fg(TEXT).bg(SURFACE),
            padding: Margin::default(),
        }
    }
}

impl<'a> Block<'a> {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn bordered() -> Self {
        Self::default().borders(Borders::ALL)
    }

    pub fn title(mut self, title: &'a str) -> Self {
        self.title = Some(title);
        self
    }

    pub fn title_bottom(mut self, title: &'a str) -> Self {
        self.title_bottom = Some(title);
        self
    }

    pub fn borders(mut self, borders: Borders) -> Self {
        self.borders = borders;
        self
    }

    pub fn border_type(mut self, border_type: BorderType) -> Self {
        self.border_type = border_type;
        self
    }

    pub fn border_style(mut self, style: Style) -> Self {
        self.border_style = style;
        self
    }

    pub fn title_style(mut self, style: Style) -> Self {
        self.title_style = style;
        self
    }

    pub fn style(mut self, style: Style) -> Self {
        self.style = style;
        self
    }

    pub fn padding(mut self, padding: Margin) -> Self {
        self.padding = padding;
        self
    }

    /// Computes the usable interior [`Rect`] after subtracting borders and padding.
    pub fn inner(&self, area: Rect) -> Rect {
        let left = usize::from(self.borders.contains(Borders::LEFT));
        let right = usize::from(self.borders.contains(Borders::RIGHT));
        let top = usize::from(self.borders.contains(Borders::TOP));
        let bottom = usize::from(self.borders.contains(Borders::BOTTOM));
        let x = area.x.saturating_add(left);
        let y = area.y.saturating_add(top);
        let w = area.w.saturating_sub(left + right);
        let h = area.h.saturating_sub(top + bottom);
        Rect::new(x, y, w, h).inner(self.padding)
    }
}

impl Widget for Block<'_> {
    fn render(self, area: Rect, buf: &mut Canvas) {
        let area = area.intersection(Rect::new(0, 0, buf.cols, buf.rows));
        if area.is_empty() {
            return;
        }
        buf.fill_styled(area, self.style);
        let (tl, tr, bl, br, horiz, vert) = self.border_type.symbols();
        let bstyle = self.style.patch(self.border_style);
        let x0 = area.x;
        let x1 = area.right().saturating_sub(1);
        let y0 = area.y;
        let y1 = area.bottom().saturating_sub(1);

        if self.borders.contains(Borders::TOP) {
            for x in x0..=x1 {
                buf.set_cell_styled(x, y0, horiz, bstyle);
            }
        }
        if self.borders.contains(Borders::BOTTOM) && y1 > y0 {
            for x in x0..=x1 {
                buf.set_cell_styled(x, y1, horiz, bstyle);
            }
        }
        if self.borders.contains(Borders::LEFT) {
            for y in y0..=y1 {
                buf.set_cell_styled(x0, y, vert, bstyle);
            }
        }
        if self.borders.contains(Borders::RIGHT) && x1 > x0 {
            for y in y0..=y1 {
                buf.set_cell_styled(x1, y, vert, bstyle);
            }
        }
        if self.borders.contains(Borders::TOP) && self.borders.contains(Borders::LEFT) {
            buf.set_cell_styled(x0, y0, tl, bstyle);
        }
        if self.borders.contains(Borders::TOP) && self.borders.contains(Borders::RIGHT) && x1 > x0 {
            buf.set_cell_styled(x1, y0, tr, bstyle);
        }
        if self.borders.contains(Borders::BOTTOM) && self.borders.contains(Borders::LEFT) && y1 > y0
        {
            buf.set_cell_styled(x0, y1, bl, bstyle);
        }
        if self.borders.contains(Borders::BOTTOM)
            && self.borders.contains(Borders::RIGHT)
            && x1 > x0
            && y1 > y0
        {
            buf.set_cell_styled(x1, y1, br, bstyle);
        }

        let tstyle = self.style.patch(self.title_style);
        if let Some(title) = self.title
            && self.borders.contains(Borders::TOP)
            && area.w > 4
        {
            let shown = ellipsize(title, area.w.saturating_sub(4));
            buf.put_styled_str(x0 + 2, y0, area.w.saturating_sub(4), &shown, tstyle);
        }
        if let Some(bottom) = self.title_bottom
            && self.borders.contains(Borders::BOTTOM)
            && area.h > 1
            && area.w > 4
        {
            let shown = ellipsize(bottom, area.w.saturating_sub(4));
            buf.put_styled_str(x0 + 2, y1, area.w.saturating_sub(4), &shown, tstyle);
        }
    }
}

/// Horizontal tab bar widget mirroring Ratatui's `Tabs`.
#[derive(Clone, Debug)]
pub struct Tabs<'a> {
    titles: Vec<&'a str>,
    selected: usize,
    style: Style,
    highlight_style: Style,
    divider: &'a str,
    block: Option<Block<'a>>,
}

impl<'a> Tabs<'a> {
    pub fn new(titles: Vec<&'a str>) -> Self {
        Self {
            titles,
            selected: 0,
            style: Style::new().fg(MUTED),
            highlight_style: Style::new().fg(WHITE).bold(),
            divider: " │ ",
            block: None,
        }
    }

    pub fn select(mut self, idx: usize) -> Self {
        self.selected = idx;
        self
    }

    pub fn style(mut self, style: Style) -> Self {
        self.style = style;
        self
    }

    pub fn highlight_style(mut self, style: Style) -> Self {
        self.highlight_style = style;
        self
    }

    pub fn divider(mut self, divider: &'a str) -> Self {
        self.divider = divider;
        self
    }

    pub fn block(mut self, block: Block<'a>) -> Self {
        self.block = Some(block);
        self
    }
}

impl Widget for Tabs<'_> {
    fn render(mut self, area: Rect, buf: &mut Canvas) {
        let inner = if let Some(b) = self.block.take() {
            let r = b.inner(area);
            b.render(area, buf);
            r
        } else {
            area
        };
        if inner.is_empty() {
            return;
        }
        buf.fill_styled(inner, self.style);
        let mut x = inner.x;
        let limit = inner.right();
        for (idx, title) in self.titles.iter().enumerate() {
            if x >= limit {
                break;
            }
            if idx > 0 {
                x = buf.put_styled_str(x, inner.y, limit.saturating_sub(x), self.divider, self.style);
            }
            let st = if idx == self.selected {
                self.style.patch(self.highlight_style)
            } else {
                self.style
            };
            x = buf.put_styled_str(x, inner.y, limit.saturating_sub(x), title, st);
        }
    }
}

/// Multi-line text widget mirroring Ratatui's `Paragraph`.
#[derive(Clone, Debug)]
pub struct Paragraph<'a> {
    text: &'a str,
    style: Style,
    wrap: bool,
    scroll: (usize, usize),
    alignment: Alignment,
    block: Option<Block<'a>>,
}

impl<'a> Paragraph<'a> {
    pub fn new(text: &'a str) -> Self {
        Self {
            text,
            style: Style::new().fg(TEXT),
            wrap: false,
            scroll: (0, 0),
            alignment: Alignment::Left,
            block: None,
        }
    }

    pub fn style(mut self, style: Style) -> Self {
        self.style = style;
        self
    }

    pub fn wrap(mut self, wrap: bool) -> Self {
        self.wrap = wrap;
        self
    }

    pub fn scroll(mut self, offset: (usize, usize)) -> Self {
        self.scroll = offset;
        self
    }

    pub fn alignment(mut self, alignment: Alignment) -> Self {
        self.alignment = alignment;
        self
    }

    pub fn block(mut self, block: Block<'a>) -> Self {
        self.block = Some(block);
        self
    }
}

impl Widget for Paragraph<'_> {
    fn render(mut self, area: Rect, buf: &mut Canvas) {
        let inner = if let Some(b) = self.block.take() {
            let r = b.inner(area);
            b.render(area, buf);
            r
        } else {
            area
        };
        if inner.is_empty() {
            return;
        }
        buf.fill_styled(inner, self.style);
        let mut lines: Vec<String> = Vec::new();
        for raw_line in self.text.split('\n') {
            let clean = raw_line.trim_end_matches('\r');
            if self.wrap {
                lines.extend(wrap_words(clean, inner.w));
            } else {
                lines.push(clean.to_owned());
            }
        }
        let (scroll_y, scroll_x) = self.scroll;
        for (row_idx, line) in lines.iter().skip(scroll_y).take(inner.h).enumerate() {
            let shifted: String = line.chars().skip(scroll_x).collect();
            let line_w = str_display_width(&shifted);
            let draw_x = match self.alignment {
                Alignment::Left => inner.x,
                Alignment::Center => inner.x.saturating_add(inner.w.saturating_sub(line_w) / 2),
                Alignment::Right => inner.x.saturating_add(inner.w.saturating_sub(line_w)),
            };
            let budget = inner.right().saturating_sub(draw_x);
            buf.put_styled_str(draw_x, inner.y + row_idx, budget, &shifted, self.style);
        }
    }
}

/// Persistent scroll/selection state for [`List`], mirroring Ratatui's `ListState`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ListState {
    selected: Option<usize>,
    offset: usize,
}

impl ListState {
    pub fn with_selected(selected: Option<usize>) -> Self {
        Self {
            selected,
            offset: 0,
        }
    }

    pub fn selected(&self) -> Option<usize> {
        self.selected
    }

    pub fn select(&mut self, index: Option<usize>) {
        self.selected = index;
        if index.is_none() {
            self.offset = 0;
        }
    }

    pub fn offset(&self) -> usize {
        self.offset
    }
}

/// Selectable scrollable list widget mirroring Ratatui's `List`.
#[derive(Clone, Debug)]
pub struct List<'a> {
    items: Vec<String>,
    style: Style,
    highlight_style: Style,
    highlight_symbol: &'a str,
    block: Option<Block<'a>>,
}

impl<'a> List<'a> {
    pub fn new(items: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self {
            items: items.into_iter().map(Into::into).collect(),
            style: Style::new().fg(TEXT),
            highlight_style: Style::new().fg(WHITE).bg(PRIMARY).bold(),
            highlight_symbol: "▸ ",
            block: None,
        }
    }

    pub fn style(mut self, style: Style) -> Self {
        self.style = style;
        self
    }

    pub fn highlight_style(mut self, style: Style) -> Self {
        self.highlight_style = style;
        self
    }

    pub fn highlight_symbol(mut self, symbol: &'a str) -> Self {
        self.highlight_symbol = symbol;
        self
    }

    pub fn block(mut self, block: Block<'a>) -> Self {
        self.block = Some(block);
        self
    }
}

impl StatefulWidget for List<'_> {
    type State = ListState;

    fn render(mut self, area: Rect, buf: &mut Canvas, state: &mut Self::State) {
        let inner = if let Some(b) = self.block.take() {
            let r = b.inner(area);
            b.render(area, buf);
            r
        } else {
            area
        };
        if inner.is_empty() {
            return;
        }
        buf.fill_styled(inner, self.style);
        if self.items.is_empty() {
            return;
        }
        let selected = state.selected.map(|s| s.min(self.items.len() - 1));
        state.selected = selected;
        if let Some(sel) = selected {
            if sel < state.offset {
                state.offset = sel;
            } else if sel >= state.offset.saturating_add(inner.h) {
                state.offset = sel.saturating_add(1).saturating_sub(inner.h);
            }
        }
        let max_offset = self.items.len().saturating_sub(inner.h);
        state.offset = state.offset.min(max_offset);

        let sym_w = str_display_width(self.highlight_symbol);
        let pad = " ".repeat(sym_w);
        for (vis_row, (idx, item)) in self
            .items
            .iter()
            .enumerate()
            .skip(state.offset)
            .take(inner.h)
            .enumerate()
        {
            let is_sel = selected == Some(idx);
            let row_style = if is_sel {
                self.style.patch(self.highlight_style)
            } else {
                self.style
            };
            let row_rect = Rect::new(inner.x, inner.y + vis_row, inner.w, 1);
            buf.fill_styled(row_rect, row_style);
            let prefix = if is_sel { self.highlight_symbol } else { &pad };
            let after = buf.put_styled_str(inner.x, inner.y + vis_row, inner.w, prefix, row_style);
            let rem = inner.right().saturating_sub(after);
            let shown = ellipsize(item, rem);
            buf.put_styled_str(after, inner.y + vis_row, rem, &shown, row_style);
        }
    }
}

impl Widget for List<'_> {
    fn render(self, area: Rect, buf: &mut Canvas) {
        let mut state = ListState::default();
        StatefulWidget::render(self, area, buf, &mut state);
    }
}

/// Persistent selection/scroll state for [`Table`], mirroring Ratatui's `TableState`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TableState {
    selected: Option<usize>,
    offset: usize,
}

impl TableState {
    pub fn with_selected(selected: Option<usize>) -> Self {
        Self {
            selected,
            offset: 0,
        }
    }

    pub fn selected(&self) -> Option<usize> {
        self.selected
    }

    pub fn select(&mut self, index: Option<usize>) {
        self.selected = index;
        if index.is_none() {
            self.offset = 0;
        }
    }

    pub fn offset(&self) -> usize {
        self.offset
    }
}

/// Columnar table widget mirroring Ratatui's `Table`.
#[derive(Clone, Debug)]
pub struct Table<'a> {
    header: Option<Vec<String>>,
    rows: Vec<Vec<String>>,
    widths: Vec<Constraint>,
    column_spacing: usize,
    style: Style,
    header_style: Style,
    highlight_style: Style,
    block: Option<Block<'a>>,
}

impl<'a> Table<'a> {
    pub fn new(rows: Vec<Vec<String>>, widths: impl Into<Vec<Constraint>>) -> Self {
        Self {
            header: None,
            rows,
            widths: widths.into(),
            column_spacing: 1,
            style: Style::new().fg(TEXT),
            header_style: Style::new().fg(MUTED).bold(),
            highlight_style: Style::new().fg(WHITE).bg(PRIMARY).bold(),
            block: None,
        }
    }

    pub fn header(mut self, header: Vec<String>) -> Self {
        self.header = Some(header);
        self
    }

    pub fn column_spacing(mut self, spacing: usize) -> Self {
        self.column_spacing = spacing;
        self
    }

    pub fn style(mut self, style: Style) -> Self {
        self.style = style;
        self
    }

    pub fn header_style(mut self, style: Style) -> Self {
        self.header_style = style;
        self
    }

    pub fn highlight_style(mut self, style: Style) -> Self {
        self.highlight_style = style;
        self
    }

    pub fn block(mut self, block: Block<'a>) -> Self {
        self.block = Some(block);
        self
    }
}

impl StatefulWidget for Table<'_> {
    type State = TableState;

    fn render(mut self, area: Rect, buf: &mut Canvas, state: &mut Self::State) {
        let inner = if let Some(b) = self.block.take() {
            let r = b.inner(area);
            b.render(area, buf);
            r
        } else {
            area
        };
        if inner.is_empty() || self.widths.is_empty() {
            return;
        }
        buf.fill_styled(inner, self.style);
        let col_rects = Layout::new(Direction::Horizontal, self.widths.clone())
            .spacing(self.column_spacing)
            .split(Rect::new(inner.x, inner.y, inner.w, 1));

        let mut body_y = inner.y;
        let mut body_h = inner.h;
        if let Some(ref hdr) = self.header {
            let hstyle = self.style.patch(self.header_style);
            for (cell_rect, text) in col_rects.iter().zip(hdr.iter()) {
                let shown = ellipsize(text, cell_rect.w);
                buf.put_styled_str(cell_rect.x, body_y, cell_rect.w, &shown, hstyle);
            }
            body_y = body_y.saturating_add(1);
            body_h = body_h.saturating_sub(1);
        }
        if body_h == 0 || self.rows.is_empty() {
            return;
        }
        let selected = state.selected.map(|s| s.min(self.rows.len() - 1));
        state.selected = selected;
        if let Some(sel) = selected {
            if sel < state.offset {
                state.offset = sel;
            } else if sel >= state.offset.saturating_add(body_h) {
                state.offset = sel.saturating_add(1).saturating_sub(body_h);
            }
        }
        state.offset = state.offset.min(self.rows.len().saturating_sub(body_h));

        for (vis_row, (idx, row)) in self
            .rows
            .iter()
            .enumerate()
            .skip(state.offset)
            .take(body_h)
            .enumerate()
        {
            let y = body_y + vis_row;
            let row_style = if selected == Some(idx) {
                self.style.patch(self.highlight_style)
            } else {
                self.style
            };
            buf.fill_styled(Rect::new(inner.x, y, inner.w, 1), row_style);
            for (cell_rect, text) in col_rects.iter().zip(row.iter()) {
                let shown = ellipsize(text, cell_rect.w);
                buf.put_styled_str(cell_rect.x, y, cell_rect.w, &shown, row_style);
            }
        }
    }
}

impl Widget for Table<'_> {
    fn render(self, area: Rect, buf: &mut Canvas) {
        let mut state = TableState::default();
        StatefulWidget::render(self, area, buf, &mut state);
    }
}

/// Sub-cell fractional progress bar mirroring Ratatui's `Gauge`.
#[derive(Clone, Debug)]
pub struct Gauge<'a> {
    ratio: f64,
    label: Option<String>,
    style: Style,
    gauge_style: Style,
    use_unicode: bool,
    block: Option<Block<'a>>,
}

impl<'a> Gauge<'a> {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn ratio(mut self, ratio: f64) -> Self {
        self.ratio = if ratio.is_finite() {
            ratio.clamp(0.0, 1.0)
        } else {
            0.0
        };
        self
    }

    pub fn percent(self, percent: u16) -> Self {
        self.ratio(f64::from(percent.min(100)) / 100.0)
    }

    pub fn label(mut self, label: impl Into<String>) -> Self {
        self.label = Some(label.into());
        self
    }

    pub fn style(mut self, style: Style) -> Self {
        self.style = style;
        self
    }

    pub fn gauge_style(mut self, style: Style) -> Self {
        self.gauge_style = style;
        self
    }

    pub fn use_unicode(mut self, unicode: bool) -> Self {
        self.use_unicode = unicode;
        self
    }

    pub fn block(mut self, block: Block<'a>) -> Self {
        self.block = Some(block);
        self
    }
}

impl Default for Gauge<'_> {
    fn default() -> Self {
        Self {
            ratio: 0.0,
            label: None,
            style: Style::new().fg(TEXT).bg(SURFACE_SUNKEN),
            gauge_style: Style::new().fg(PRIMARY).bg(SURFACE_SUNKEN),
            use_unicode: true,
            block: None,
        }
    }
}

impl Widget for Gauge<'_> {
    fn render(mut self, area: Rect, buf: &mut Canvas) {
        const BLOCKS: [char; 8] = [' ', '▏', '▎', '▍', '▌', '▋', '▊', '▉'];
        let inner = if let Some(b) = self.block.take() {
            let r = b.inner(area);
            b.render(area, buf);
            r
        } else {
            area
        };
        if inner.is_empty() {
            return;
        }
        buf.fill_styled(inner, self.style);
        let filled_eighths = ((inner.w as f64) * 8.0 * self.ratio).round() as usize;
        let full_cells = (filled_eighths / 8).min(inner.w);
        let rem_eighths = filled_eighths % 8;
        let gstyle = self.style.patch(self.gauge_style);

        for y in inner.y..inner.bottom() {
            for dx in 0..inner.w {
                let ch = if dx < full_cells {
                    '█'
                } else if dx == full_cells && rem_eighths > 0 && self.use_unicode {
                    BLOCKS[rem_eighths]
                } else {
                    ' '
                };
                if ch != ' ' {
                    buf.set_cell_styled(inner.x + dx, y, ch, gstyle);
                }
            }
        }

        let label = self
            .label
            .unwrap_or_else(|| format!("{}%", (self.ratio * 100.0).round() as u16));
        let label_w = str_display_width(&label);
        let cy = inner.y + inner.h / 2;
        let cx = inner.x.saturating_add(inner.w.saturating_sub(label_w) / 2);
        let label_style = Style::new().fg(WHITE).bold();
        buf.put_styled_str(cx, cy, inner.right().saturating_sub(cx), &label, label_style);
    }
}

/// Time-series vertical bar chart mirroring Ratatui's `Sparkline`.
#[derive(Clone, Debug)]
pub struct Sparkline<'a> {
    data: &'a [u64],
    max: Option<u64>,
    style: Style,
    block: Option<Block<'a>>,
}

impl<'a> Sparkline<'a> {
    pub fn new(data: &'a [u64]) -> Self {
        Self {
            data,
            max: None,
            style: Style::new().fg(PRIMARY),
            block: None,
        }
    }

    pub fn max(mut self, max: u64) -> Self {
        self.max = Some(max);
        self
    }

    pub fn style(mut self, style: Style) -> Self {
        self.style = style;
        self
    }

    pub fn block(mut self, block: Block<'a>) -> Self {
        self.block = Some(block);
        self
    }
}

impl Widget for Sparkline<'_> {
    fn render(mut self, area: Rect, buf: &mut Canvas) {
        const BARS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
        let inner = if let Some(b) = self.block.take() {
            let r = b.inner(area);
            b.render(area, buf);
            r
        } else {
            area
        };
        if inner.is_empty() || self.data.is_empty() {
            return;
        }
        buf.fill_styled(inner, self.style);
        let max_val = self
            .max
            .unwrap_or_else(|| self.data.iter().copied().max().unwrap_or(1))
            .max(1);
        let slice = if self.data.len() > inner.w {
            &self.data[self.data.len() - inner.w..]
        } else {
            self.data
        };
        let total_levels = inner.h.saturating_mul(8);
        for (dx, &v) in slice.iter().enumerate() {
            let clamped = v.min(max_val);
            let scaled = ((u128::from(clamped) * (total_levels as u128)) / u128::from(max_val))
                as usize;
            for row_from_bottom in 0..inner.h {
                let y = inner.bottom().saturating_sub(1 + row_from_bottom);
                let row_lo = row_from_bottom.saturating_mul(8);
                let level = scaled.saturating_sub(row_lo);
                if level == 0 {
                    continue;
                }
                let ch = if level >= 8 { '█' } else { BARS[level - 1] };
                buf.set_cell_styled(inner.x + dx, y, ch, self.style);
            }
        }
    }
}
