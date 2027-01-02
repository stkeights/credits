//! Flexbox-style Structure-of-Arrays (SoA) UI tree and two-pass intrinsic-measure + top-down
//! layout solver producing exact [`RectF`] bounds per node.

use xcr_mia_gpu::{Color, RectI};

use crate::canvas::CanvasDrawList;
use crate::font_atlas::{FontFamily, FontSystem};

/// Floating-point layout rectangle in logical/physical pixel coordinates.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct RectF {
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
}

impl RectF {
    /// Creates a new [`RectF`].
    #[must_use]
    pub const fn new(x: f32, y: f32, w: f32, h: f32) -> Self {
        Self { x, y, w, h }
    }

    /// Right edge coordinate (`x + w`).
    #[must_use]
    pub fn right(self) -> f32 {
        self.x + self.w
    }

    /// Bottom edge coordinate (`y + h`).
    #[must_use]
    pub fn bottom(self) -> f32 {
        self.y + self.h
    }

    /// Horizontal center coordinate.
    #[must_use]
    pub fn center_x(self) -> f32 {
        self.x + self.w * 0.5
    }

    /// Vertical center coordinate.
    #[must_use]
    pub fn center_y(self) -> f32 {
        self.y + self.h * 0.5
    }

    /// Returns `true` if `w <= 0.0` or `h <= 0.0`.
    #[must_use]
    pub fn is_empty(self) -> bool {
        self.w <= 0.0 || self.h <= 0.0
    }

    /// Returns `true` if `(px, py)` lies inside this rectangle.
    #[must_use]
    pub fn contains(self, px: f32, py: f32) -> bool {
        px >= self.x && px < self.x + self.w && py >= self.y && py < self.y + self.h
    }

    /// Returns an inset copy of this rectangle shrunk by `edges`.
    #[must_use]
    pub fn inset(self, edges: Edges) -> Self {
        let x = self.x + edges.left;
        let y = self.y + edges.top;
        let w = (self.w - edges.horizontal()).max(0.0);
        let h = (self.h - edges.vertical()).max(0.0);
        Self { x, y, w, h }
    }

    /// Converts to an edge-snapped integer [`RectI`].
    #[must_use]
    pub fn to_rect_i(self) -> RectI {
        let x0 = self.x.round() as i32;
        let y0 = self.y.round() as i32;
        let x1 = (self.x + self.w).round() as i32;
        let y1 = (self.y + self.h).round() as i32;
        RectI::new(x0, y0, (x1 - x0).max(0), (y1 - y0).max(0))
    }

    /// Returns the intersection of two floating-point rectangles.
    #[must_use]
    pub fn intersect(self, other: Self) -> Self {
        let x0 = self.x.max(other.x);
        let y0 = self.y.max(other.y);
        let x1 = self.right().min(other.right());
        let y1 = self.bottom().min(other.bottom());
        Self::new(x0, y0, (x1 - x0).max(0.0), (y1 - y0).max(0.0))
    }
}

/// Primary layout axis for child flow inside a container.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Direction {
    #[default]
    Column,
    Row,
}

/// Cross-axis alignment of children inside a container.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Align {
    #[default]
    Start,
    Center,
    End,
    Stretch,
}

/// Main-axis distribution of children inside a container.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Justify {
    #[default]
    Start,
    Center,
    End,
    SpaceBetween,
}

/// Sizing constraint along a single axis.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub enum SizeSpec {
    /// Fit intrinsic content size.
    #[default]
    Auto,
    /// Exact pixel size.
    Px(f32),
    /// Expand to fill remaining space (weight `1.0`).
    Fill,
    /// Expand proportionally with the given flex weight.
    FillWeight(f32),
    /// Fraction of parent inner dimension (`0.0..=1.0` or `0.0..=100.0` — values `> 1.0` are treated as percentage `/ 100.0`).
    Percent(f32),
}

impl SizeSpec {
    #[must_use]
    pub fn flex_weight(self) -> f32 {
        match self {
            Self::Fill => 1.0,
            Self::FillWeight(w) => w.max(0.0),
            Self::Auto | Self::Px(_) | Self::Percent(_) => 0.0,
        }
    }

    #[must_use]
    pub fn is_flex(self) -> bool {
        matches!(self, Self::Fill | Self::FillWeight(_))
    }

    #[must_use]
    pub fn percent_fraction(p: f32) -> f32 {
        if p > 1.0 {
            (p * 0.01).clamp(0.0, 1.0)
        } else {
            p.clamp(0.0, 1.0)
        }
    }
}

/// Four-sided padding / inset values in pixels.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Edges {
    pub top: f32,
    pub right: f32,
    pub bottom: f32,
    pub left: f32,
}

impl Edges {
    pub const ZERO: Self = Self {
        top: 0.0,
        right: 0.0,
        bottom: 0.0,
        left: 0.0,
    };

    /// Uniform padding on all four sides.
    #[must_use]
    pub const fn all(v: f32) -> Self {
        Self {
            top: v,
            right: v,
            bottom: v,
            left: v,
        }
    }

    /// Symmetric horizontal (`x`) and vertical (`y`) padding.
    #[must_use]
    pub const fn xy(x: f32, y: f32) -> Self {
        Self {
            top: y,
            right: x,
            bottom: y,
            left: x,
        }
    }

    /// Explicit `(top, right, bottom, left)` padding.
    #[must_use]
    pub const fn new(top: f32, right: f32, bottom: f32, left: f32) -> Self {
        Self {
            top,
            right,
            bottom,
            left,
        }
    }

    /// Combined left + right inset.
    #[must_use]
    pub fn horizontal(self) -> f32 {
        self.left + self.right
    }

    /// Combined top + bottom inset.
    #[must_use]
    pub fn vertical(self) -> f32 {
        self.top + self.bottom
    }
}

/// Complete layout + visual style properties for a UI node.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Style {
    pub direction: Direction,
    pub align: Align,
    pub justify: Justify,
    pub width: SizeSpec,
    pub height: SizeSpec,
    pub bg: Color,
    pub bg_gradient_bottom: Option<Color>,
    pub border_color: Color,
    pub border_width: f32,
    pub radius: f32,
    pub padding: Edges,
    pub gap: f32,
    pub min_width: f32,
    pub min_height: f32,
    pub max_width: f32,
    pub max_height: f32,
    pub clip: bool,
    pub scrollable_id: Option<u64>,
}

impl Default for Style {
    fn default() -> Self {
        Self {
            direction: Direction::Column,
            align: Align::Start,
            justify: Justify::Start,
            width: SizeSpec::Auto,
            height: SizeSpec::Auto,
            bg: Color::TRANSPARENT,
            bg_gradient_bottom: None,
            border_color: Color::TRANSPARENT,
            border_width: 0.0,
            radius: 0.0,
            padding: Edges::ZERO,
            gap: 0.0,
            min_width: 0.0,
            min_height: 0.0,
            max_width: f32::INFINITY,
            max_height: f32::INFINITY,
            clip: false,
            scrollable_id: None,
        }
    }
}

impl Style {
    /// Column container defaults.
    #[must_use]
    pub fn col() -> Self {
        Self {
            direction: Direction::Column,
            ..Self::default()
        }
    }

    /// Row container defaults.
    #[must_use]
    pub fn row() -> Self {
        Self {
            direction: Direction::Row,
            ..Self::default()
        }
    }

    /// Sets horizontal sizing spec.
    #[must_use]
    pub const fn with_width(mut self, width: SizeSpec) -> Self {
        self.width = width;
        self
    }

    /// Sets vertical sizing spec.
    #[must_use]
    pub const fn with_height(mut self, height: SizeSpec) -> Self {
        self.height = height;
        self
    }

    /// Sets both width and height to fixed pixel values.
    #[must_use]
    pub const fn with_size(mut self, w: f32, h: f32) -> Self {
        self.width = SizeSpec::Px(w);
        self.height = SizeSpec::Px(h);
        self
    }

    /// Sets both width and height to [`SizeSpec::Fill`].
    #[must_use]
    pub const fn with_fill(mut self) -> Self {
        self.width = SizeSpec::Fill;
        self.height = SizeSpec::Fill;
        self
    }

    /// Sets solid background fill color.
    #[must_use]
    pub const fn with_bg(mut self, bg: Color) -> Self {
        self.bg = bg;
        self
    }

    /// Sets a vertical linear gradient background (`top` -> `bottom`).
    #[must_use]
    pub const fn with_gradient(mut self, top: Color, bottom: Color) -> Self {
        self.bg = top;
        self.bg_gradient_bottom = Some(bottom);
        self
    }

    /// Sets border color and pixel stroke width.
    #[must_use]
    pub const fn with_border(mut self, color: Color, width: f32) -> Self {
        self.border_color = color;
        self.border_width = width;
        self
    }

    /// Sets uniform corner radius in pixels.
    #[must_use]
    pub const fn with_radius(mut self, radius: f32) -> Self {
        self.radius = radius;
        self
    }

    /// Sets container padding.
    #[must_use]
    pub const fn with_padding(mut self, padding: Edges) -> Self {
        self.padding = padding;
        self
    }

    /// Sets inter-child spacing along the primary axis.
    #[must_use]
    pub const fn with_gap(mut self, gap: f32) -> Self {
        self.gap = gap;
        self
    }

    /// Sets cross-axis alignment.
    #[must_use]
    pub const fn with_align(mut self, align: Align) -> Self {
        self.align = align;
        self
    }

    /// Sets main-axis justification.
    #[must_use]
    pub const fn with_justify(mut self, justify: Justify) -> Self {
        self.justify = justify;
        self
    }

    /// Sets minimum width and height constraints.
    #[must_use]
    pub const fn with_min_size(mut self, min_w: f32, min_h: f32) -> Self {
        self.min_width = min_w;
        self.min_height = min_h;
        self
    }

    /// Sets maximum width and height constraints.
    #[must_use]
    pub const fn with_max_size(mut self, max_w: f32, max_h: f32) -> Self {
        self.max_width = max_w;
        self.max_height = max_h;
        self
    }

    /// Enables or disables child clipping to this node's bounds.
    #[must_use]
    pub const fn with_clip(mut self, clip: bool) -> Self {
        self.clip = clip;
        self
    }

    /// Marks this container as vertically scrollable with stable identifier `id`.
    #[must_use]
    pub const fn with_scroll(mut self, id: u64) -> Self {
        self.clip = true;
        self.scrollable_id = Some(id);
        self
    }
}

/// Optional leaf render payload attached to a UI tree node.
#[derive(Clone, Debug)]
pub enum NodePayload {
    /// Pure container or spacer box.
    None,
    /// Single-line (optionally ellipsized) text label.
    Text {
        text: String,
        family: FontFamily,
        px_size: f32,
        color: Color,
        ellipsize: bool,
        center_x: bool,
        center_y: bool,
    },
    /// Multi-line word-wrapped text block.
    WrappedText {
        text: String,
        family: FontFamily,
        px_size: f32,
        color: Color,
        /// Cached wrapped lines computed for the resolved layout width.
        lines: Vec<String>,
        wrapped_for_w: f32,
    },
    /// Text input display payload with optional blinking caret & selection highlight.
    TextInput {
        display_text: String,
        placeholder: String,
        family: FontFamily,
        px_size: f32,
        text_color: Color,
        placeholder_color: Color,
        caret_char_index: usize,
        focused: bool,
        select_all: bool,
        show_caret: bool,
        caret_color: Color,
        selection_color: Color,
    },
    /// Horizontal progress bar fill fraction (`0.0..=1.0`).
    ProgressBar {
        fraction: f32,
        fill_color: Color,
    },
    /// Boolean toggle switch pill.
    ToggleSwitch {
        on: bool,
        track_on: Color,
        track_off: Color,
        knob_color: Color,
    },
    /// Vector canvas draw list indexed into [`UiTree::canvases`].
    Canvas(usize),
}

/// Structure-of-Arrays (SoA) retained-per-frame UI tree with reusable backing buffers.
#[derive(Default)]
pub struct UiTree {
    pub parents: Vec<Option<usize>>,
    pub first_child: Vec<Option<usize>>,
    pub last_child: Vec<Option<usize>>,
    pub next_sibling: Vec<Option<usize>>,
    pub styles: Vec<Style>,
    pub intrinsic_w: Vec<f32>,
    pub intrinsic_h: Vec<f32>,
    pub content_h: Vec<f32>,
    pub scroll_y: Vec<f32>,
    pub rects: Vec<RectF>,
    pub payloads: Vec<NodePayload>,
    pub canvases: Vec<CanvasDrawList>,
    pub widget_ids: Vec<Option<u64>>,
}

impl UiTree {
    /// Creates an empty [`UiTree`] with pre-reserved capacity.
    #[must_use]
    pub fn new() -> Self {
        Self {
            parents: Vec::with_capacity(256),
            first_child: Vec::with_capacity(256),
            last_child: Vec::with_capacity(256),
            next_sibling: Vec::with_capacity(256),
            styles: Vec::with_capacity(256),
            intrinsic_w: Vec::with_capacity(256),
            intrinsic_h: Vec::with_capacity(256),
            content_h: Vec::with_capacity(256),
            scroll_y: Vec::with_capacity(256),
            rects: Vec::with_capacity(256),
            payloads: Vec::with_capacity(256),
            canvases: Vec::with_capacity(16),
            widget_ids: Vec::with_capacity(256),
        }
    }

    /// Clears all node arrays while preserving heap capacity across frames.
    pub fn clear(&mut self) {
        self.parents.clear();
        self.first_child.clear();
        self.last_child.clear();
        self.next_sibling.clear();
        self.styles.clear();
        self.intrinsic_w.clear();
        self.intrinsic_h.clear();
        self.content_h.clear();
        self.scroll_y.clear();
        self.rects.clear();
        self.payloads.clear();
        self.canvases.clear();
        self.widget_ids.clear();
    }

    /// Number of nodes currently stored in the tree.
    #[must_use]
    pub fn len(&self) -> usize {
        self.styles.len()
    }

    /// Returns `true` if the tree contains zero nodes.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.styles.is_empty()
    }

    /// Appends a new node under `parent` and returns its node index.
    pub fn push_node(
        &mut self,
        parent: Option<usize>,
        style: Style,
        payload: NodePayload,
        widget_id: Option<u64>,
        scroll_y: f32,
    ) -> usize {
        let idx = self.styles.len();
        self.parents.push(parent);
        self.first_child.push(None);
        self.last_child.push(None);
        self.next_sibling.push(None);
        self.styles.push(style);
        self.intrinsic_w.push(0.0);
        self.intrinsic_h.push(0.0);
        self.content_h.push(0.0);
        self.scroll_y.push(scroll_y);
        self.rects.push(RectF::default());
        self.payloads.push(payload);
        self.widget_ids.push(widget_id);

        if let Some(p) = parent
            && p < idx
        {
            if let Some(last) = self.last_child[p] {
                if last < idx {
                    self.next_sibling[last] = Some(idx);
                }
            } else {
                self.first_child[p] = Some(idx);
            }
            self.last_child[p] = Some(idx);
        }
        idx
    }

    /// Registers a [`CanvasDrawList`] and returns its index into `self.canvases`.
    pub fn push_canvas(&mut self, list: CanvasDrawList) -> usize {
        let idx = self.canvases.len();
        self.canvases.push(list);
        idx
    }

    /// Collects direct children of `node` into `out`.
    pub fn collect_children(&self, node: usize, out: &mut Vec<usize>) {
        out.clear();
        let mut cur = self.first_child.get(node).copied().flatten();
        let cap = self.len();
        let mut guard = 0usize;
        while let Some(c) = cur {
            if c >= cap || guard >= cap {
                break;
            }
            out.push(c);
            cur = self.next_sibling.get(c).copied().flatten();
            guard += 1;
        }
    }
}

/// Runs the two-pass Flexbox layout solver over `tree` for a `(viewport_w, viewport_h)` surface.
///
/// - Pass 1 (bottom-up): measures intrinsic leaf & container sizes.
/// - Pass 2 (top-down): distributes flex/percent space, re-wraps text to resolved widths, applies
///   alignment/justification, and computes exact [`RectF`] bounds per node.
pub fn solve_layout(tree: &mut UiTree, viewport_w: f32, viewport_h: f32, fonts: &mut FontSystem) {
    if tree.is_empty() {
        return;
    }

    // Pass 1: bottom-up intrinsic measurement (children always have index > parent in pre-order push).
    let count = tree.len();
    let mut children_buf = Vec::with_capacity(32);
    for idx in (0..count).rev() {
        measure_intrinsic_node(tree, idx, fonts, &mut children_buf);
    }

    // Pass 2: top-down exact rectangle resolution starting from root node 0.
    let root_rect = RectF::new(0.0, 0.0, viewport_w.max(0.0), viewport_h.max(0.0));
    tree.rects[0] = root_rect;
    resolve_node_children(tree, 0, fonts);
}

fn measure_intrinsic_node(
    tree: &mut UiTree,
    idx: usize,
    fonts: &mut FontSystem,
    children_buf: &mut Vec<usize>,
) {
    let style = tree.styles[idx];

    // Intrinsic leaf content dimensions (excluding padding).
    let (mut content_w, mut content_h) = match &tree.payloads[idx] {
        NodePayload::Text {
            text,
            family,
            px_size,
            ..
        } => fonts.measure_text(*family, *px_size, text),
        NodePayload::WrappedText {
            text,
            family,
            px_size,
            ..
        } => {
            if style.max_width.is_finite() && style.max_width > 0.0 {
                let inner_max = (style.max_width - style.padding.horizontal()).max(8.0);
                let lines = fonts.wrap_text(*family, *px_size, text, inner_max);
                let lh = fonts.line_height(*family, *px_size);
                let mut mw = 0.0f32;
                for l in &lines {
                    let (lw, _) = fonts.measure_text(*family, *px_size, l);
                    mw = mw.max(lw);
                }
                (mw, (lines.len().max(1) as f32) * lh)
            } else {
                fonts.measure_text(*family, *px_size, text)
            }
        }
        NodePayload::TextInput {
            family, px_size, ..
        } => {
            let lh = fonts.line_height(*family, *px_size);
            (120.0, lh)
        }
        NodePayload::ProgressBar { .. } => (100.0, 6.0),
        NodePayload::ToggleSwitch { .. } => (38.0, 20.0),
        NodePayload::None | NodePayload::Canvas(_) => (0.0, 0.0),
    };

    tree.collect_children(idx, children_buf);
    if !children_buf.is_empty() {
        let gap_total = style.gap * (children_buf.len().saturating_sub(1) as f32);
        match style.direction {
            Direction::Row => {
                let mut sum_w = gap_total;
                let mut max_h = 0.0f32;
                for &c in children_buf.iter() {
                    sum_w += tree.intrinsic_w[c];
                    max_h = max_h.max(tree.intrinsic_h[c]);
                }
                content_w = content_w.max(sum_w);
                content_h = content_h.max(max_h);
            }
            Direction::Column => {
                let mut max_w = 0.0f32;
                let mut sum_h = gap_total;
                for &c in children_buf.iter() {
                    max_w = max_w.max(tree.intrinsic_w[c]);
                    sum_h += tree.intrinsic_h[c];
                }
                content_w = content_w.max(max_w);
                content_h = content_h.max(sum_h);
            }
        }
    }

    let raw_w = match style.width {
        SizeSpec::Px(px) => px,
        SizeSpec::Auto | SizeSpec::Fill | SizeSpec::FillWeight(_) | SizeSpec::Percent(_) => {
            content_w + style.padding.horizontal()
        }
    };
    let raw_h = match style.height {
        SizeSpec::Px(px) => px,
        SizeSpec::Auto | SizeSpec::Fill | SizeSpec::FillWeight(_) | SizeSpec::Percent(_) => {
            content_h + style.padding.vertical()
        }
    };

    tree.intrinsic_w[idx] = clamp_dim(raw_w, style.min_width, style.max_width);
    tree.intrinsic_h[idx] = clamp_dim(raw_h, style.min_height, style.max_height);
}

fn recompute_wrapped_height(
    tree: &mut UiTree,
    idx: usize,
    resolved_w: f32,
    fonts: &mut FontSystem,
) -> f32 {
    let style = tree.styles[idx];
    if let SizeSpec::Px(px) = style.height {
        return clamp_dim(px, style.min_height, style.max_height);
    }

    let inner_w = (resolved_w - style.padding.horizontal()).max(8.0);

    // Leaf wrapped text update.
    if let NodePayload::WrappedText {
        text,
        family,
        px_size,
        lines,
        wrapped_for_w,
        ..
    } = &mut tree.payloads[idx]
    {
        if (*wrapped_for_w - inner_w).abs() > 0.5 || lines.is_empty() {
            *lines = fonts.wrap_text(*family, *px_size, text, inner_w);
            *wrapped_for_w = inner_w;
        }
        let lh = fonts.line_height(*family, *px_size);
        let h = (lines.len().max(1) as f32) * lh + style.padding.vertical();
        let clamped = clamp_dim(h, style.min_height, style.max_height);
        tree.intrinsic_h[idx] = clamped;
        return clamped;
    }

    // If this node is an Auto-height Column container, propagate width down to children so
    // nested cards/columns with wrapped paragraphs expand vertically without clipping.
    if style.direction == Direction::Column && matches!(style.height, SizeSpec::Auto) {
        let mut children = Vec::new();
        tree.collect_children(idx, &mut children);
        if !children.is_empty() {
            let mut sum_h = style.gap * (children.len().saturating_sub(1) as f32);
            for &c in &children {
                let cs = tree.styles[c];
                let cw = resolve_single_dim(cs.width, inner_w, tree.intrinsic_w[c], cs.min_width, cs.max_width, style.align == Align::Stretch);
                let ch = recompute_wrapped_height(tree, c, cw, fonts);
                sum_h += ch;
            }
            let total = clamp_dim(sum_h + style.padding.vertical(), style.min_height, style.max_height);
            tree.intrinsic_h[idx] = total;
            return total;
        }
    }

    tree.intrinsic_h[idx]
}

fn resolve_node_children(tree: &mut UiTree, parent: usize, fonts: &mut FontSystem) {
    let p_style = tree.styles[parent];
    let p_rect = tree.rects[parent];
    let inner = p_rect.inset(p_style.padding);

    // Ensure wrapped text on leaf nodes has its lines prepared for its own resolved width.
    if let NodePayload::WrappedText {
        text,
        family,
        px_size,
        lines,
        wrapped_for_w,
        ..
    } = &mut tree.payloads[parent]
    {
        let w = inner.w.max(8.0);
        if (*wrapped_for_w - w).abs() > 0.5 || lines.is_empty() {
            *lines = fonts.wrap_text(*family, *px_size, text, w);
            *wrapped_for_w = w;
        }
    }

    let mut children = Vec::new();
    tree.collect_children(parent, &mut children);
    if children.is_empty() {
        tree.content_h[parent] = p_style.padding.vertical();
        return;
    }

    let n = children.len();
    let total_gap = p_style.gap * (n.saturating_sub(1) as f32);
    let is_scrollable = p_style.scrollable_id.is_some();

    match p_style.direction {
        Direction::Row => {
            let mut fixed_w = 0.0f32;
            let mut flex_total = 0.0f32;
            let mut child_w = vec![0.0f32; n];

            for (i, &c) in children.iter().enumerate() {
                let cs = tree.styles[c];
                if cs.width.is_flex() {
                    flex_total += cs.width.flex_weight();
                } else {
                    let w = resolve_non_flex(cs.width, inner.w, tree.intrinsic_w[c], cs.min_width, cs.max_width);
                    child_w[i] = w;
                    fixed_w += w;
                }
            }

            let avail_flex = (inner.w - fixed_w - total_gap).max(0.0);
            if flex_total > 0.0 {
                for (i, &c) in children.iter().enumerate() {
                    let cs = tree.styles[c];
                    if cs.width.is_flex() {
                        let share = avail_flex * (cs.width.flex_weight() / flex_total);
                        child_w[i] = clamp_dim(share, cs.min_width, cs.max_width);
                    }
                }
            }

            let used_main: f32 = child_w.iter().sum::<f32>() + total_gap;
            let leftover = (inner.w - used_main).max(0.0);
            let (start_x, extra_gap) = justify_offsets(p_style.justify, inner.x, leftover, n);

            let mut cur_x = start_x;
            let mut max_child_h = 0.0f32;
            for (i, &c) in children.iter().enumerate() {
                let cs = tree.styles[c];
                let w = child_w[i];
                let nat_h = recompute_wrapped_height(tree, c, w, fonts);
                let h = resolve_single_dim(
                    cs.height,
                    inner.h,
                    nat_h,
                    cs.min_height,
                    cs.max_height,
                    p_style.align == Align::Stretch,
                );
                let cy = align_offset(p_style.align, inner.y, inner.h, h);
                tree.rects[c] = RectF::new(cur_x, cy, w, h);
                max_child_h = max_child_h.max(h);
                cur_x += w + p_style.gap + extra_gap;
            }
            tree.content_h[parent] = max_child_h + p_style.padding.vertical();
        }
        Direction::Column => {
            let mut child_w = vec![0.0f32; n];
            let mut child_h = vec![0.0f32; n];
            let mut fixed_h = 0.0f32;
            let mut flex_total = 0.0f32;

            for (i, &c) in children.iter().enumerate() {
                let cs = tree.styles[c];
                let w = resolve_single_dim(
                    cs.width,
                    inner.w,
                    tree.intrinsic_w[c],
                    cs.min_width,
                    cs.max_width,
                    p_style.align == Align::Stretch,
                );
                child_w[i] = w;
                let nat_h = recompute_wrapped_height(tree, c, w, fonts);

                if cs.height.is_flex() && !is_scrollable {
                    flex_total += cs.height.flex_weight();
                } else {
                    let h = if cs.height.is_flex() {
                        // Inside a scrollable viewport, flex children keep their natural height.
                        clamp_dim(nat_h, cs.min_height, cs.max_height)
                    } else {
                        resolve_non_flex(cs.height, inner.h, nat_h, cs.min_height, cs.max_height)
                    };
                    child_h[i] = h;
                    fixed_h += h;
                }
            }

            let avail_flex = (inner.h - fixed_h - total_gap).max(0.0);
            if flex_total > 0.0 {
                for (i, &c) in children.iter().enumerate() {
                    let cs = tree.styles[c];
                    if cs.height.is_flex() && !is_scrollable {
                        let share = avail_flex * (cs.height.flex_weight() / flex_total);
                        child_h[i] = clamp_dim(share, cs.min_height, cs.max_height);
                    }
                }
            }

            let used_main: f32 = child_h.iter().sum::<f32>() + total_gap;
            tree.content_h[parent] = used_main + p_style.padding.vertical();

            let max_scroll = (tree.content_h[parent] - p_rect.h).max(0.0);
            let applied_scroll = if is_scrollable {
                tree.scroll_y[parent].clamp(0.0, max_scroll)
            } else {
                0.0
            };
            tree.scroll_y[parent] = applied_scroll;

            let leftover = (inner.h - used_main).max(0.0);
            let (base_y, extra_gap) = if is_scrollable {
                (inner.y - applied_scroll, 0.0)
            } else {
                justify_offsets(p_style.justify, inner.y, leftover, n)
            };

            let mut cur_y = base_y;
            for (i, &c) in children.iter().enumerate() {
                let w = child_w[i];
                let h = child_h[i];
                let cx = align_offset(p_style.align, inner.x, inner.w, w);
                tree.rects[c] = RectF::new(cx, cur_y, w, h);
                cur_y += h + p_style.gap + extra_gap;
            }
        }
    }

    for c in children {
        resolve_node_children(tree, c, fonts);
    }
}

#[must_use]
fn clamp_dim(val: f32, min_v: f32, max_v: f32) -> f32 {
    let hi = if max_v.is_finite() {
        max_v.max(min_v)
    } else {
        f32::INFINITY
    };
    val.max(min_v).min(hi).max(0.0)
}

#[must_use]
fn resolve_non_flex(spec: SizeSpec, parent_inner: f32, intrinsic: f32, min_v: f32, max_v: f32) -> f32 {
    let raw = match spec {
        SizeSpec::Px(px) => px,
        SizeSpec::Percent(p) => parent_inner * SizeSpec::percent_fraction(p),
        SizeSpec::Auto | SizeSpec::Fill | SizeSpec::FillWeight(_) => intrinsic,
    };
    clamp_dim(raw, min_v, max_v)
}

#[must_use]
fn resolve_single_dim(
    spec: SizeSpec,
    parent_inner: f32,
    intrinsic: f32,
    min_v: f32,
    max_v: f32,
    stretch: bool,
) -> f32 {
    let raw = match spec {
        SizeSpec::Px(px) => px,
        SizeSpec::Percent(p) => parent_inner * SizeSpec::percent_fraction(p),
        SizeSpec::Fill | SizeSpec::FillWeight(_) => parent_inner,
        SizeSpec::Auto => {
            if stretch {
                parent_inner
            } else {
                intrinsic
            }
        }
    };
    clamp_dim(raw, min_v, max_v)
}

#[must_use]
fn align_offset(align: Align, start: f32, container_extent: f32, child_extent: f32) -> f32 {
    match align {
        Align::Start | Align::Stretch => start,
        Align::Center => start + (container_extent - child_extent) * 0.5,
        Align::End => start + (container_extent - child_extent),
    }
}

#[must_use]
fn justify_offsets(justify: Justify, start: f32, leftover: f32, count: usize) -> (f32, f32) {
    match justify {
        Justify::Start => (start, 0.0),
        Justify::Center => (start + leftover * 0.5, 0.0),
        Justify::End => (start + leftover, 0.0),
        Justify::SpaceBetween => {
            if count > 1 {
                (start, leftover / ((count - 1) as f32))
            } else {
                (start, 0.0)
            }
        }
    }
}
