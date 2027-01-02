//! Immediate-over-retained declarative UI builder ([`Ui`], [`UiContext`], [`Response`])
//! backed by [`UiTree`], [`FontSystem`], [`UiInputState`], and the software [`rasterize_tree`]
//! pass.

use std::collections::HashMap;

use xcr_mia_gpu::{
    Color, KeyCode, SoftwareFramebuffer, WindowEvent, clipboard_get_text, clipboard_set_text,
};

use crate::canvas::CanvasDrawList;
use crate::font_atlas::{FontFamily, FontSystem};
use crate::input::{InputStreamEvent, UiInputState, WidgetId, hash_id};
use crate::layout::{
    Align, Direction, Edges, Justify, NodePayload, RectF, SizeSpec, Style, UiTree, solve_layout,
};
use crate::rasterizer::rasterize_tree;

/// Interaction & layout feedback returned by declarative widget calls.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Response {
    /// Resolved widget rectangle (from the previous frame during build, or estimated on frame 0).
    pub rect: RectF,
    /// `true` when the pointer is currently inside `rect`.
    pub hovered: bool,
    /// `true` on the frame a primary (left) click completed on this widget.
    pub clicked: bool,
    /// `true` on the frame a secondary (right) click completed on this widget.
    pub right_clicked: bool,
    /// `true` when this widget currently holds keyboard focus.
    pub focused: bool,
    /// `true` when Enter was pressed while this widget held keyboard focus.
    pub submitted: bool,
    /// `true` when this widget modified its bound value on this frame.
    pub changed: bool,
}

/// Top-level retained UI context owning [`FontSystem`], [`UiInputState`], and reusable [`UiTree`]
/// allocations across frames.
pub struct UiContext {
    pub fonts: FontSystem,
    pub input: UiInputState,
    pub tree: UiTree,
    prev_rects: HashMap<u64, RectF>,
    prev_content_heights: HashMap<u64, f32>,
    pending_canvases: Vec<(usize, usize, RectF)>,
}

impl Default for UiContext {
    fn default() -> Self {
        Self::new()
    }
}

impl UiContext {
    /// Initializes a new [`UiContext`] with all 4 embedded Credits fonts loaded.
    #[must_use]
    pub fn new() -> Self {
        Self {
            fonts: FontSystem::new(),
            input: UiInputState::new(),
            tree: UiTree::new(),
            prev_rects: HashMap::with_capacity(256),
            prev_content_heights: HashMap::with_capacity(32),
            pending_canvases: Vec::with_capacity(8),
        }
    }

    /// Feeds an OS [`WindowEvent`] into [`UiInputState`].
    pub fn feed_event(&mut self, event: &WindowEvent) {
        self.input.feed_event(event);
    }

    /// Begins a new frame by advancing timers and resetting per-frame hover flags.
    pub fn begin_frame(&mut self, dt_secs: f32) {
        self.input.begin_frame(dt_secs);
    }

    /// Completes the frame and clears single-frame input edges.
    pub fn end_frame(&mut self) {
        self.input.end_frame();
    }

    /// Runs a complete frame lifecycle: `begin_frame` -> build UI tree -> `solve_layout` ->
    /// `rasterize_tree` -> `end_frame`.
    pub fn run_frame(
        &mut self,
        fb: &mut SoftwareFramebuffer,
        dt_secs: f32,
        build_fn: impl FnOnce(&mut Ui<'_>),
    ) {
        self.begin_frame(dt_secs);
        self.build_and_layout(fb.width as f32, fb.height as f32, build_fn);
        self.render(fb);
        self.end_frame();
    }

    /// Builds the UI tree and solves layout for `(viewport_w, viewport_h)`.
    pub fn build_and_layout(
        &mut self,
        viewport_w: f32,
        viewport_h: f32,
        build_fn: impl FnOnce(&mut Ui<'_>),
    ) {
        self.tree.clear();
        self.pending_canvases.clear();

        let root_style = Style::col()
            .with_size(viewport_w, viewport_h)
            .with_align(Align::Stretch);
        let root_idx = self
            .tree
            .push_node(None, root_style, NodePayload::None, None, 0.0);

        {
            let mut ui = Ui {
                tree: &mut self.tree,
                fonts: &mut self.fonts,
                input: &mut self.input,
                prev_rects: &self.prev_rects,
                prev_content_heights: &self.prev_content_heights,
                pending_canvases: &mut self.pending_canvases,
                parent_stack: vec![root_idx],
                viewport_w,
                viewport_h,
            };
            build_fn(&mut ui);
        }

        solve_layout(&mut self.tree, viewport_w, viewport_h, &mut self.fonts);

        // Translate any canvas whose frame-0 estimated origin differed from its resolved rect.
        for &(node_idx, canvas_idx, recorded_rect) in &self.pending_canvases {
            if let (Some(&actual), Some(draw_list)) = (
                self.tree.rects.get(node_idx),
                self.tree.canvases.get_mut(canvas_idx),
            ) {
                let dx = actual.x - recorded_rect.x;
                let dy = actual.y - recorded_rect.y;
                if dx.abs() > 0.5 || dy.abs() > 0.5 {
                    draw_list.translate(dx, dy);
                }
            }
        }

        // Cache resolved bounds and scroll bounds for the next frame's hit testing & scrolling.
        self.prev_rects.clear();
        self.prev_content_heights.clear();
        for idx in 0..self.tree.len() {
            if let Some(id) = self.tree.widget_ids[idx] {
                self.prev_rects.insert(id, self.tree.rects[idx]);
            }
            if let Some(scroll_id) = self.tree.styles[idx].scrollable_id {
                let rect = self.tree.rects[idx];
                let content_h = self.tree.content_h[idx];
                self.prev_rects.insert(scroll_id, rect);
                self.prev_content_heights.insert(scroll_id, content_h);
                let max_scroll = (content_h - rect.h).max(0.0);
                let clamped = self.input.scroll_offset(scroll_id).clamp(0.0, max_scroll);
                self.input.set_scroll_offset(scroll_id, clamped);
            }
        }
    }

    /// Rasterizes the most recently laid-out [`UiTree`] into `fb`.
    pub fn render(&mut self, fb: &mut SoftwareFramebuffer) {
        rasterize_tree(&self.tree, fb, &mut self.fonts);
    }

    /// Returns the last resolved [`RectF`] for widget `id`, if present.
    #[must_use]
    pub fn widget_rect(&self, id: &str) -> Option<RectF> {
        self.prev_rects.get(&hash_id(id)).copied()
    }
}

/// Scoped immediate-mode UI builder handed to frame closures.
pub struct Ui<'a> {
    tree: &'a mut UiTree,
    fonts: &'a mut FontSystem,
    input: &'a mut UiInputState,
    prev_rects: &'a HashMap<u64, RectF>,
    prev_content_heights: &'a HashMap<u64, f32>,
    pending_canvases: &'a mut Vec<(usize, usize, RectF)>,
    parent_stack: Vec<usize>,
    viewport_w: f32,
    viewport_h: f32,
}

impl<'a> Ui<'a> {
    /// Current pointer `(x, y)` coordinates.
    #[must_use]
    pub const fn pointer(&self) -> (f32, f32) {
        self.input.pointer()
    }

    /// Current viewport `(width, height)` in pixels.
    #[must_use]
    pub const fn viewport_size(&self) -> (f32, f32) {
        (self.viewport_w, self.viewport_h)
    }

    /// Read-only access to the current frame's [`UiInputState`].
    #[must_use]
    pub const fn input(&self) -> &UiInputState {
        self.input
    }

    /// Mutable access to [`FontSystem`] for custom measurements during frame build.
    pub fn fonts(&mut self) -> &mut FontSystem {
        self.fonts
    }

    /// Programmatically focuses the widget identified by `id`.
    pub fn set_focus(&mut self, id: &str) {
        let wid = WidgetId(hash_id(id));
        self.input.focused_widget = Some(wid);
        self.input.cursor_blink_time = 0.0;
        self.input.clicked_focusable_this_frame = true;
    }

    /// Clears keyboard focus.
    pub fn clear_focus(&mut self) {
        self.input.focused_widget = None;
        self.input.select_all_widget = None;
    }

    /// Emits a horizontal row container (`Direction::Row`).
    pub fn row(&mut self, mut style: Style, f: impl FnOnce(&mut Ui<'_>)) -> Response {
        style.direction = Direction::Row;
        self.push_container(style, None, 0.0, f)
    }

    /// Emits a vertical column container (`Direction::Column`).
    pub fn col(&mut self, mut style: Style, f: impl FnOnce(&mut Ui<'_>)) -> Response {
        style.direction = Direction::Column;
        self.push_container(style, None, 0.0, f)
    }

    /// Emits a rounded card container (defaults to 12px radius and 16px padding if unset).
    pub fn card(&mut self, mut style: Style, f: impl FnOnce(&mut Ui<'_>)) -> Response {
        if style.radius <= 0.0 {
            style.radius = 12.0;
        }
        if style.padding == Edges::ZERO {
            style.padding = Edges::all(16.0);
        }
        self.push_container(style, None, 0.0, f)
    }

    /// Emits a single-hero vertical linear gradient card (`top_bg` -> `bottom_bg`) with rounded border.
    pub fn hero_card(
        &mut self,
        top_bg: Color,
        bottom_bg: Color,
        border: Color,
        mut style: Style,
        f: impl FnOnce(&mut Ui<'_>),
    ) -> Response {
        style.bg = top_bg;
        style.bg_gradient_bottom = Some(bottom_bg);
        style.border_color = border;
        if style.border_width <= 0.0 {
            style.border_width = 1.0;
        }
        if style.radius <= 0.0 {
            style.radius = 16.0;
        }
        if style.padding == Edges::ZERO {
            style.padding = Edges::all(20.0);
        }
        self.push_container(style, None, 0.0, f)
    }

    /// Emits a flexible spacer along the parent container's primary axis.
    pub fn spacer(&mut self, weight: f32) {
        let w = weight.max(0.0);
        let parent_dir = self.current_parent_direction();
        let spec = if (w - 1.0).abs() < 1e-4 {
            SizeSpec::Fill
        } else {
            SizeSpec::FillWeight(w)
        };
        let style = match parent_dir {
            Direction::Row => Style::row().with_width(spec).with_height(SizeSpec::Px(0.0)),
            Direction::Column => Style::col().with_width(SizeSpec::Px(0.0)).with_height(spec),
        };
        self.push_leaf(style, NodePayload::None, None);
    }

    /// Emits a crisp 1px divider perpendicular to the parent container's primary axis.
    pub fn divider(&mut self, color: Color) {
        let parent_dir = self.current_parent_direction();
        let style = match parent_dir {
            Direction::Column => Style::row()
                .with_width(SizeSpec::Fill)
                .with_height(SizeSpec::Px(1.0))
                .with_bg(color),
            Direction::Row => Style::col()
                .with_width(SizeSpec::Px(1.0))
                .with_height(SizeSpec::Fill)
                .with_bg(color),
        };
        self.push_leaf(style, NodePayload::None, None);
    }

    /// Emits a rounded pill badge with `UiMedium` typography.
    pub fn badge(&mut self, text: &str, fg: Color, bg: Color) {
        let style = Style::row()
            .with_bg(bg)
            .with_radius(999.0)
            .with_padding(Edges::xy(10.0, 4.0))
            .with_align(Align::Center);
        let payload = NodePayload::Text {
            text: text.to_owned(),
            family: FontFamily::UiMedium,
            px_size: 11.5,
            color: fg,
            ellipsize: false,
            center_x: true,
            center_y: true,
        };
        self.push_leaf(style, payload, None);
    }

    /// Emits a single-line `UiRegular` text label.
    pub fn label(&mut self, text: &str, px_size: f32, color: Color) {
        self.styled_label(text, FontFamily::UiRegular, px_size, color, false);
    }

    /// Emits a single-line `UiSemiBold` heading label.
    pub fn heading(&mut self, text: &str, px_size: f32, color: Color) {
        self.styled_label(text, FontFamily::UiSemiBold, px_size, color, false);
    }

    /// Emits a single-line `Mono` (`JetBrainsMono-Regular`) label.
    pub fn mono_label(&mut self, text: &str, px_size: f32, color: Color) {
        self.styled_label(text, FontFamily::Mono, px_size, color, false);
    }

    /// Emits a single-line text label with explicit [`FontFamily`] and optional ellipsis truncation.
    pub fn styled_label(
        &mut self,
        text: &str,
        family: FontFamily,
        px_size: f32,
        color: Color,
        ellipsize: bool,
    ) {
        let style = if ellipsize {
            Style::row().with_width(SizeSpec::Fill).with_clip(true)
        } else {
            Style::row()
        };
        let payload = NodePayload::Text {
            text: text.to_owned(),
            family,
            px_size,
            color,
            ellipsize,
            center_x: false,
            center_y: false,
        };
        self.push_leaf(style, payload, None);
    }

    /// Emits a multi-line word-wrapped text label filling available horizontal width.
    pub fn wrapped_label(&mut self, text: &str, family: FontFamily, px_size: f32, color: Color) {
        let style = Style::col().with_width(SizeSpec::Fill);
        let payload = NodePayload::WrappedText {
            text: text.to_owned(),
            family,
            px_size,
            color,
            lines: Vec::new(),
            wrapped_for_w: 0.0,
        };
        self.push_leaf(style, payload, None);
    }

    /// Emits an interactive clickable button with hover highlight and centered `UiMedium` label.
    pub fn button(
        &mut self,
        id: &str,
        label: &str,
        bg: Color,
        hover_bg: Color,
        fg: Color,
        mut style: Style,
    ) -> Response {
        let id_hash = hash_id(id);
        let resp = self.interact_clickable(id_hash);
        style.bg = if resp.hovered { hover_bg } else { bg };
        if style.radius <= 0.0 {
            style.radius = 8.0;
        }
        if style.padding == Edges::ZERO {
            style.padding = Edges::xy(14.0, 8.0);
        }
        if style.min_height <= 0.0 {
            style.min_height = 34.0;
        }
        let payload = NodePayload::Text {
            text: label.to_owned(),
            family: FontFamily::UiMedium,
            px_size: 13.5,
            color: fg,
            ellipsize: true,
            center_x: true,
            center_y: true,
        };
        self.push_leaf(style, payload, Some(id_hash));
        resp
    }

    /// Emits a square interactive icon button (ideal for compact copy/refresh/close controls).
    pub fn icon_button(
        &mut self,
        id: &str,
        icon: &str,
        bg: Color,
        hover_bg: Color,
        fg: Color,
        size: f32,
    ) -> Response {
        let id_hash = hash_id(id);
        let resp = self.interact_clickable(id_hash);
        let dim = size.max(24.0);
        let style = Style::row()
            .with_size(dim, dim)
            .with_bg(if resp.hovered { hover_bg } else { bg })
            .with_radius(8.0)
            .with_align(Align::Center)
            .with_justify(Justify::Center);
        let payload = NodePayload::Text {
            text: icon.to_owned(),
            family: FontFamily::UiMedium,
            px_size: (dim * 0.46).clamp(11.0, 20.0),
            color: fg,
            ellipsize: false,
            center_x: true,
            center_y: true,
        };
        self.push_leaf(style, payload, Some(id_hash));
        resp
    }

    /// Emits a sidebar navigation item with active left accent pill, icon glyph, and label.
    #[allow(clippy::too_many_arguments)]
    pub fn nav_item(
        &mut self,
        id: &str,
        icon: &str,
        label: &str,
        active: bool,
        accent: Color,
        text_color: Color,
        active_bg: Color,
        hover_bg: Color,
    ) -> Response {
        let id_hash = hash_id(id);
        let resp = self.interact_clickable(id_hash);
        let bg = if active {
            active_bg
        } else if resp.hovered {
            hover_bg
        } else {
            Color::TRANSPARENT
        };
        let fg = if active { accent } else { text_color };
        let style = Style::row()
            .with_width(SizeSpec::Fill)
            .with_height(SizeSpec::Px(38.0))
            .with_bg(bg)
            .with_radius(9.0)
            .with_padding(Edges::xy(10.0, 6.0))
            .with_gap(10.0)
            .with_align(Align::Center);

        self.push_container(style, Some(id_hash), 0.0, |ui| {
            // Subtle active vertical indicator pill.
            let pill_col = if active { accent } else { Color::TRANSPARENT };
            ui.push_leaf(
                Style::col()
                    .with_size(3.0, 18.0)
                    .with_bg(pill_col)
                    .with_radius(2.0),
                NodePayload::None,
                None,
            );
            ui.styled_label(icon, FontFamily::UiMedium, 14.0, fg, false);
            let family = if active {
                FontFamily::UiSemiBold
            } else {
                FontFamily::UiMedium
            };
            ui.styled_label(label, family, 13.5, fg, true);
        });
        resp
    }

    /// Emits a horizontal segmented tab bar, returning `Some(idx)` when a tab is clicked.
    #[allow(clippy::too_many_arguments)]
    pub fn tab_bar(
        &mut self,
        id: &str,
        tabs: &[&str],
        active_idx: usize,
        accent: Color,
        text_color: Color,
        surface_bg: Color,
    ) -> Option<usize> {
        let mut selected = None;
        let container_style = Style::row()
            .with_bg(surface_bg)
            .with_radius(10.0)
            .with_padding(Edges::all(4.0))
            .with_gap(4.0)
            .with_align(Align::Center);

        self.push_container(container_style, None, 0.0, |ui| {
            for (i, &tab_label) in tabs.iter().enumerate() {
                let tab_id = format!("{id}::tab_{i}");
                let id_hash = hash_id(&tab_id);
                let resp = ui.interact_clickable(id_hash);
                if resp.clicked {
                    selected = Some(i);
                }
                let is_active = i == active_idx;
                let bg = if is_active {
                    accent.with_alpha(36)
                } else if resp.hovered {
                    text_color.with_alpha(18)
                } else {
                    Color::TRANSPARENT
                };
                let fg = if is_active { accent } else { text_color };
                let tab_style = Style::row()
                    .with_bg(bg)
                    .with_radius(7.0)
                    .with_padding(Edges::xy(14.0, 6.0))
                    .with_min_size(0.0, 30.0)
                    .with_align(Align::Center);
                let payload = NodePayload::Text {
                    text: tab_label.to_owned(),
                    family: if is_active {
                        FontFamily::UiSemiBold
                    } else {
                        FontFamily::UiMedium
                    },
                    px_size: 13.0,
                    color: fg,
                    ellipsize: false,
                    center_x: true,
                    center_y: true,
                };
                ui.push_leaf(tab_style, payload, Some(id_hash));
            }
        });
        selected
    }

    /// Emits a smooth rounded horizontal progress bar (`fraction` clamped to `0.0..=1.0`).
    pub fn progress_bar(
        &mut self,
        fraction: f32,
        height: f32,
        track_color: Color,
        fill_color: Color,
    ) {
        let h = height.max(3.0);
        let style = Style::row()
            .with_width(SizeSpec::Fill)
            .with_height(SizeSpec::Px(h))
            .with_bg(track_color)
            .with_radius(h * 0.5)
            .with_clip(true);
        let payload = NodePayload::ProgressBar {
            fraction: fraction.clamp(0.0, 1.0),
            fill_color,
        };
        self.push_leaf(style, payload, None);
    }

    /// Emits an interactive boolean toggle switch pill that flips `*value` when clicked.
    pub fn toggle_switch(
        &mut self,
        id: &str,
        value: &mut bool,
        track_on: Color,
        track_off: Color,
        knob_color: Color,
    ) -> Response {
        let id_hash = hash_id(id);
        let mut resp = self.interact_clickable(id_hash);
        if resp.clicked {
            *value = !*value;
            resp.changed = true;
        }
        let style = Style::row().with_size(40.0, 22.0).with_radius(11.0);
        let payload = NodePayload::ToggleSwitch {
            on: *value,
            track_on,
            track_off,
            knob_color,
        };
        self.push_leaf(style, payload, Some(id_hash));
        resp
    }

    /// Emits a vertically scrollable viewport container clipped to its bounds with wheel scrolling
    /// and a subtle scrollbar thumb when content overflows.
    pub fn scroll_area(
        &mut self,
        id: &str,
        mut style: Style,
        f: impl FnOnce(&mut Ui<'_>),
    ) -> Response {
        let scroll_id = hash_id(id);
        let prev_rect = self.prev_rects.get(&scroll_id).copied().unwrap_or_default();
        let (px, py) = self.input.pointer();
        let hovered = prev_rect.contains(px, py);

        let mut offset = self.input.scroll_offset(scroll_id);
        if hovered && self.input.scroll_delta_y.abs() > 1e-4 {
            // Wheel dy > 0 scrolls up (decreases scroll_y); dy < 0 scrolls down (increases scroll_y).
            offset -= self.input.scroll_delta_y * 36.0;
            let content_h = self
                .prev_content_heights
                .get(&scroll_id)
                .copied()
                .unwrap_or(0.0);
            let max_scroll = (content_h - prev_rect.h).max(0.0);
            offset = offset.clamp(0.0, max_scroll);
            self.input.set_scroll_offset(scroll_id, offset);
        }

        style.direction = Direction::Column;
        style.clip = true;
        style.scrollable_id = Some(scroll_id);
        let resp = self.push_container(style, Some(scroll_id), offset, f);
        Response { hovered, ..resp }
    }

    /// Emits an editable single-line UTF-8 text input supporting Backspace, Delete, Left/Right,
    /// Home/End, Ctrl+A, Ctrl+C, Ctrl+V (clipboard paste), and Enter submission.
    pub fn text_input(
        &mut self,
        id: &str,
        value: &mut String,
        placeholder: &str,
        style: Style,
    ) -> Response {
        self.text_input_impl(id, value, placeholder, style, false)
    }

    /// Emits a masked secret input (`•` bullets) with Ctrl+C copy disabled and Ctrl+V paste enabled.
    pub fn secret_input(
        &mut self,
        id: &str,
        value: &mut String,
        placeholder: &str,
        style: Style,
    ) -> Response {
        self.text_input_impl(id, value, placeholder, style, true)
    }

    /// Emits an anti-aliased 2D vector canvas widget.
    ///
    /// Passes `(rect, pointer, &mut draw_list)` to `f`. On frame 0 (before the widget has a cached
    /// layout rectangle), an estimated rectangle is provided and recorded commands are automatically
    /// translated to the resolved layout origin after `solve_layout`.
    pub fn canvas(
        &mut self,
        id: &str,
        width: SizeSpec,
        height: SizeSpec,
        f: impl FnOnce(RectF, (f32, f32), &mut CanvasDrawList),
    ) -> Response {
        let id_hash = hash_id(id);
        let prev_rect = self.prev_rects.get(&id_hash).copied();
        let resp = self.interact_clickable_optional_cursor(id_hash, false);

        let recorded_rect = match prev_rect {
            Some(r) if !r.is_empty() => r,
            _ => {
                let est_w = match width {
                    SizeSpec::Px(px) => px,
                    SizeSpec::Percent(p) => self.viewport_w * SizeSpec::percent_fraction(p),
                    _ => (self.viewport_w * 0.6).max(200.0),
                };
                let est_h = match height {
                    SizeSpec::Px(px) => px,
                    SizeSpec::Percent(p) => self.viewport_h * SizeSpec::percent_fraction(p),
                    _ => 240.0,
                };
                RectF::new(0.0, 0.0, est_w, est_h)
            }
        };

        let mut draw_list = CanvasDrawList::new();
        f(recorded_rect, self.input.pointer(), &mut draw_list);

        let canvas_idx = self.tree.push_canvas(draw_list);
        let style = Style::col()
            .with_width(width)
            .with_height(height)
            .with_clip(true);
        let node_idx = self.push_leaf(style, NodePayload::Canvas(canvas_idx), Some(id_hash));
        self.pending_canvases
            .push((node_idx, canvas_idx, recorded_rect));

        Response {
            rect: recorded_rect,
            ..resp
        }
    }

    fn text_input_impl(
        &mut self,
        id: &str,
        value: &mut String,
        placeholder: &str,
        mut style: Style,
        secret: bool,
    ) -> Response {
        let id_hash = hash_id(id);
        let wid = WidgetId(id_hash);
        let prev_rect = self.prev_rects.get(&id_hash).copied().unwrap_or_default();
        let (px, py) = self.input.pointer();
        let hovered = prev_rect.contains(px, py);

        if hovered {
            self.input.hovered_widget = Some(wid);
            self.input.want_pointer_cursor = true;
        }

        let mut clicked = false;
        if hovered && self.input.mouse_just_pressed {
            self.input.focused_widget = Some(wid);
            self.input.active_widget = Some(wid);
            self.input.select_all_widget = None;
            self.input.cursor_blink_time = 0.0;
            self.input.clicked_focusable_this_frame = true;
            let end_char = value.chars().count();
            self.input.caret_positions.insert(id_hash, end_char);
        }
        if hovered && self.input.mouse_just_released && self.input.active_widget == Some(wid) {
            clicked = true;
        }

        let mut focused = self.input.focused_widget == Some(wid);
        let mut changed = false;
        let mut submitted = false;

        let mut caret = self
            .input
            .caret_positions
            .get(&id_hash)
            .copied()
            .unwrap_or_else(|| value.chars().count())
            .min(value.chars().count());

        if focused {
            let mut select_all = self.input.select_all_widget == Some(wid);
            let mut stream = std::mem::take(&mut self.input.input_stream);
            let key_events = std::mem::take(&mut self.input.key_events);
            let text_events = std::mem::take(&mut self.input.text_events);

            // If callers pushed directly to `text_events`/`key_events` without `feed_event`,
            // preserve that fallback path cleanly.
            if stream.is_empty() && (!text_events.is_empty() || !key_events.is_empty()) {
                for chunk in text_events {
                    stream.push(InputStreamEvent::Text(chunk));
                }
                for (k, m) in key_events {
                    stream.push(InputStreamEvent::Key(k, m));
                }
            }

            for ev in &stream {
                if !focused {
                    break;
                }
                match ev {
                    InputStreamEvent::Text(chunk) => {
                        let clean: String = chunk.chars().filter(|ch| !ch.is_control()).collect();
                        if clean.is_empty() {
                            continue;
                        }
                        if select_all {
                            value.clear();
                            caret = 0;
                            select_all = false;
                        }
                        let byte_idx = char_to_byte_index(value, caret);
                        value.insert_str(byte_idx, &clean);
                        caret += clean.chars().count();
                        changed = true;
                    }
                    InputStreamEvent::Key(key, mods) => match key {
                        KeyCode::Escape => {
                            self.input.focused_widget = None;
                            self.input.select_all_widget = None;
                            focused = false;
                            select_all = false;
                        }
                        KeyCode::Enter => {
                            submitted = true;
                        }
                        KeyCode::Left => {
                            select_all = false;
                            caret = caret.saturating_sub(1);
                        }
                        KeyCode::Right => {
                            select_all = false;
                            let len = value.chars().count();
                            caret = caret.saturating_add(1).min(len);
                        }
                        KeyCode::Home => {
                            select_all = false;
                            caret = 0;
                        }
                        KeyCode::End => {
                            select_all = false;
                            caret = value.chars().count();
                        }
                        KeyCode::Backspace => {
                            if select_all {
                                if !value.is_empty() {
                                    value.clear();
                                    changed = true;
                                }
                                caret = 0;
                                select_all = false;
                            } else if caret > 0 {
                                let start = char_to_byte_index(value, caret - 1);
                                let end = char_to_byte_index(value, caret);
                                if start < end && end <= value.len() {
                                    value.replace_range(start..end, "");
                                    caret -= 1;
                                    changed = true;
                                }
                            }
                        }
                        KeyCode::Delete => {
                            if select_all {
                                if !value.is_empty() {
                                    value.clear();
                                    changed = true;
                                }
                                caret = 0;
                                select_all = false;
                            } else {
                                let len = value.chars().count();
                                if caret < len {
                                    let start = char_to_byte_index(value, caret);
                                    let end = char_to_byte_index(value, caret + 1);
                                    if start < end && end <= value.len() {
                                        value.replace_range(start..end, "");
                                        changed = true;
                                    }
                                }
                            }
                        }
                        KeyCode::Char(c) if mods.ctrl => match c.to_ascii_lowercase() {
                            'a' => {
                                select_all = !value.is_empty();
                                caret = value.chars().count();
                            }
                            'c' => {
                                // Never copy masked secret inputs to OS clipboard.
                                if !secret && !value.is_empty() {
                                    let _ = clipboard_set_text(value);
                                }
                            }
                            'v' => {
                                if let Some(pasted) = clipboard_get_text() {
                                    let clean: String =
                                        pasted.chars().filter(|ch| !ch.is_control()).collect();
                                    if !clean.is_empty() {
                                        if select_all {
                                            value.clear();
                                            caret = 0;
                                            select_all = false;
                                        }
                                        let byte_idx = char_to_byte_index(value, caret);
                                        value.insert_str(byte_idx, &clean);
                                        caret += clean.chars().count();
                                        changed = true;
                                    }
                                }
                            }
                            _ => {}
                        },
                        _ => {}
                    },
                }
            }

            self.input.select_all_widget = if focused && select_all {
                Some(wid)
            } else {
                None
            };
            self.input.caret_positions.insert(id_hash, caret);
        }

        if style.height == SizeSpec::Auto {
            style.height = SizeSpec::Px(38.0);
        }
        if style.width == SizeSpec::Auto {
            style.width = SizeSpec::Fill;
        }
        if style.radius <= 0.0 {
            style.radius = 8.0;
        }
        if style.padding == Edges::ZERO {
            style.padding = Edges::xy(12.0, 6.0);
        }
        if style.bg == Color::TRANSPARENT {
            style.bg = Color::hex(0x0D1117);
        }
        if style.border_width <= 0.0 {
            style.border_width = 1.0;
        }
        if focused {
            style.border_color = Color::hex(0x38BDF8);
        } else if style.border_color == Color::TRANSPARENT {
            style.border_color = Color::hex(0x283244);
        }
        style.clip = true;

        let display_text = if secret {
            "•".repeat(value.chars().count())
        } else {
            value.clone()
        };

        let payload = NodePayload::TextInput {
            display_text,
            placeholder: placeholder.to_owned(),
            family: if secret {
                FontFamily::UiRegular
            } else {
                FontFamily::Mono
            },
            px_size: 13.5,
            text_color: Color::hex(0xF1F5F9),
            placeholder_color: Color::hex(0x64748B),
            caret_char_index: caret,
            focused,
            select_all: self.input.select_all_widget == Some(wid),
            show_caret: self.input.caret_visible(),
            caret_color: Color::hex(0x38BDF8),
            selection_color: Color::hex_alpha(0x38BDF8, 70),
        };
        self.push_leaf(style, payload, Some(id_hash));

        Response {
            rect: prev_rect,
            hovered,
            clicked,
            right_clicked: false,
            focused,
            submitted,
            changed,
        }
    }

    fn interact_clickable(&mut self, id_hash: u64) -> Response {
        self.interact_clickable_optional_cursor(id_hash, true)
    }

    fn interact_clickable_optional_cursor(&mut self, id_hash: u64, pointer_cursor: bool) -> Response {
        let wid = WidgetId(id_hash);
        let prev_rect = self.prev_rects.get(&id_hash).copied().unwrap_or_default();
        let (px, py) = self.input.pointer();
        let hovered = prev_rect.contains(px, py);

        if hovered {
            self.input.hovered_widget = Some(wid);
            if pointer_cursor {
                self.input.want_pointer_cursor = true;
            }
        }

        if hovered && self.input.mouse_just_pressed {
            self.input.active_widget = Some(wid);
        }
        let clicked =
            hovered && self.input.mouse_just_released && self.input.active_widget == Some(wid);

        if hovered && self.input.right_mouse_just_pressed {
            self.input.right_active_widget = Some(wid);
        }
        let right_clicked = hovered
            && self.input.right_mouse_just_released
            && self.input.right_active_widget == Some(wid);

        Response {
            rect: prev_rect,
            hovered,
            clicked,
            right_clicked,
            focused: self.input.focused_widget == Some(wid),
            submitted: false,
            changed: false,
        }
    }

    fn push_container(
        &mut self,
        style: Style,
        widget_id: Option<u64>,
        scroll_y: f32,
        f: impl FnOnce(&mut Ui<'_>),
    ) -> Response {
        let parent = self.parent_stack.last().copied();
        let idx = self
            .tree
            .push_node(parent, style, NodePayload::None, widget_id, scroll_y);
        self.parent_stack.push(idx);
        f(self);
        let _ = self.parent_stack.pop();

        let rect = widget_id
            .and_then(|id| self.prev_rects.get(&id).copied())
            .unwrap_or_default();
        let (px, py) = self.input.pointer();
        Response {
            rect,
            hovered: rect.contains(px, py),
            ..Response::default()
        }
    }

    fn push_leaf(&mut self, style: Style, payload: NodePayload, widget_id: Option<u64>) -> usize {
        let parent = self.parent_stack.last().copied();
        self.tree.push_node(parent, style, payload, widget_id, 0.0)
    }

    #[must_use]
    fn current_parent_direction(&self) -> Direction {
        self.parent_stack
            .last()
            .and_then(|&idx| self.tree.styles.get(idx))
            .map_or(Direction::Column, |s| s.direction)
    }
}

#[must_use]
fn char_to_byte_index(s: &str, char_idx: usize) -> usize {
    s.char_indices()
        .nth(char_idx)
        .map_or(s.len(), |(byte_idx, _)| byte_idx)
}
