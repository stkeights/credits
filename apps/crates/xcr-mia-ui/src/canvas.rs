//! Anti-aliased 2D vector drawing commands ([`CanvasCmd`]) and display list ([`CanvasDrawList`])
//! for interactive telemetry visualizations (live local mesh topology canvas, sparklines,
//! status rings, and vector annotations).

use xcr_mia_gpu::{Color, RectI, SoftwareFramebuffer};

use crate::font_atlas::{FontFamily, FontSystem};
use crate::layout::RectF;

/// A single anti-aliased 2D vector drawing command executed inside a canvas widget.
#[derive(Clone, Debug, PartialEq)]
pub enum CanvasCmd {
    /// Anti-aliased SDF capsule line segment.
    Line {
        x0: f32,
        y0: f32,
        x1: f32,
        y1: f32,
        thickness: f32,
        color: Color,
    },
    /// Anti-aliased dashed line segment (`dash` pixels on, `gap` pixels off).
    DashedLine {
        x0: f32,
        y0: f32,
        x1: f32,
        y1: f32,
        thickness: f32,
        dash: f32,
        gap: f32,
        color: Color,
    },
    /// Anti-aliased filled disk.
    CircleFill {
        cx: f32,
        cy: f32,
        radius: f32,
        color: Color,
    },
    /// Anti-aliased stroked circle ring.
    CircleStroke {
        cx: f32,
        cy: f32,
        radius: f32,
        thickness: f32,
        color: Color,
    },
    /// Anti-aliased rounded rectangle with optional fill and optional `(color, width)` stroke.
    RoundedRect {
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        radius: f32,
        fill: Option<Color>,
        stroke: Option<(Color, f32)>,
    },
    /// Telemetry time-series sparkline with smooth polyline and optional area fill under curve.
    Sparkline {
        rect: RectF,
        values: Vec<f32>,
        stroke_color: Color,
        fill_color: Option<Color>,
    },
    /// Anti-aliased typography label placed at `(x, y)` (centered if `align_center == true`).
    Text {
        x: f32,
        y: f32,
        family: FontFamily,
        px_size: f32,
        color: Color,
        text: String,
        align_center: bool,
    },
}

/// Command buffer recorded during UI build and rasterized during paint.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct CanvasDrawList {
    pub cmds: Vec<CanvasCmd>,
}

impl CanvasDrawList {
    /// Creates an empty [`CanvasDrawList`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            cmds: Vec::with_capacity(32),
        }
    }

    /// Clears recorded commands.
    pub fn clear(&mut self) {
        self.cmds.clear();
    }

    /// Returns `true` if no commands have been recorded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.cmds.is_empty()
    }

    /// Translates all recorded drawing commands by `(dx, dy)` pixels.
    pub fn translate(&mut self, dx: f32, dy: f32) {
        if dx.abs() < 1e-4 && dy.abs() < 1e-4 {
            return;
        }
        for cmd in &mut self.cmds {
            match cmd {
                CanvasCmd::Line { x0, y0, x1, y1, .. }
                | CanvasCmd::DashedLine { x0, y0, x1, y1, .. } => {
                    *x0 += dx;
                    *y0 += dy;
                    *x1 += dx;
                    *y1 += dy;
                }
                CanvasCmd::CircleFill { cx, cy, .. } | CanvasCmd::CircleStroke { cx, cy, .. } => {
                    *cx += dx;
                    *cy += dy;
                }
                CanvasCmd::RoundedRect { x, y, .. } | CanvasCmd::Text { x, y, .. } => {
                    *x += dx;
                    *y += dy;
                }
                CanvasCmd::Sparkline { rect, .. } => {
                    rect.x += dx;
                    rect.y += dy;
                }
            }
        }
    }

    /// Appends an anti-aliased line segment.
    pub fn line(&mut self, x0: f32, y0: f32, x1: f32, y1: f32, thickness: f32, color: Color) {
        self.cmds.push(CanvasCmd::Line {
            x0,
            y0,
            x1,
            y1,
            thickness,
            color,
        });
    }

    /// Appends an anti-aliased dashed line segment.
    #[allow(clippy::too_many_arguments)]
    pub fn dashed_line(
        &mut self,
        x0: f32,
        y0: f32,
        x1: f32,
        y1: f32,
        thickness: f32,
        dash: f32,
        gap: f32,
        color: Color,
    ) {
        self.cmds.push(CanvasCmd::DashedLine {
            x0,
            y0,
            x1,
            y1,
            thickness,
            dash,
            gap,
            color,
        });
    }

    /// Appends an anti-aliased filled circle.
    pub fn circle_fill(&mut self, cx: f32, cy: f32, radius: f32, color: Color) {
        self.cmds.push(CanvasCmd::CircleFill {
            cx,
            cy,
            radius,
            color,
        });
    }

    /// Appends an anti-aliased stroked circle ring.
    pub fn circle_stroke(
        &mut self,
        cx: f32,
        cy: f32,
        radius: f32,
        thickness: f32,
        color: Color,
    ) {
        self.cmds.push(CanvasCmd::CircleStroke {
            cx,
            cy,
            radius,
            thickness,
            color,
        });
    }

    /// Appends an anti-aliased rounded rectangle.
    #[allow(clippy::too_many_arguments)]
    pub fn rounded_rect(
        &mut self,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        radius: f32,
        fill: Option<Color>,
        stroke: Option<(Color, f32)>,
    ) {
        self.cmds.push(CanvasCmd::RoundedRect {
            x,
            y,
            w,
            h,
            radius,
            fill,
            stroke,
        });
    }

    /// Appends a sparkline chart inside `rect`.
    pub fn sparkline(
        &mut self,
        rect: RectF,
        values: Vec<f32>,
        stroke_color: Color,
        fill_color: Option<Color>,
    ) {
        self.cmds.push(CanvasCmd::Sparkline {
            rect,
            values,
            stroke_color,
            fill_color,
        });
    }

    /// Appends a vector text annotation.
    #[allow(clippy::too_many_arguments)]
    pub fn text(
        &mut self,
        x: f32,
        y: f32,
        family: FontFamily,
        px_size: f32,
        color: Color,
        text: impl Into<String>,
        align_center: bool,
    ) {
        self.cmds.push(CanvasCmd::Text {
            x,
            y,
            family,
            px_size,
            color,
            text: text.into(),
            align_center,
        });
    }

    /// Rasterizes every command in order onto `fb`, strictly clipped to `clip`.
    pub fn rasterize(&self, fb: &mut SoftwareFramebuffer, clip: RectI, fonts: &mut FontSystem) {
        if clip.is_empty() {
            return;
        }
        for cmd in &self.cmds {
            match cmd {
                CanvasCmd::Line {
                    x0,
                    y0,
                    x1,
                    y1,
                    thickness,
                    color,
                } => draw_aa_line(fb, clip, *x0, *y0, *x1, *y1, *thickness, *color),
                CanvasCmd::DashedLine {
                    x0,
                    y0,
                    x1,
                    y1,
                    thickness,
                    dash,
                    gap,
                    color,
                } => draw_dashed_line(fb, clip, *x0, *y0, *x1, *y1, *thickness, *dash, *gap, *color),
                CanvasCmd::CircleFill {
                    cx,
                    cy,
                    radius,
                    color,
                } => draw_circle_fill(fb, clip, *cx, *cy, *radius, *color),
                CanvasCmd::CircleStroke {
                    cx,
                    cy,
                    radius,
                    thickness,
                    color,
                } => draw_circle_stroke(fb, clip, *cx, *cy, *radius, *thickness, *color),
                CanvasCmd::RoundedRect {
                    x,
                    y,
                    w,
                    h,
                    radius,
                    fill,
                    stroke,
                } => {
                    let rect = RectF::new(*x, *y, *w, *h);
                    if let Some(fill_col) = *fill {
                        draw_sdf_rounded_rect_fill(fb, clip, rect, *radius, fill_col, None);
                    }
                    if let Some((stroke_col, stroke_w)) = *stroke {
                        draw_sdf_rounded_rect_stroke(fb, clip, rect, *radius, stroke_col, stroke_w);
                    }
                }
                CanvasCmd::Sparkline {
                    rect,
                    values,
                    stroke_color,
                    fill_color,
                } => draw_sparkline(fb, clip, *rect, values, *stroke_color, *fill_color),
                CanvasCmd::Text {
                    x,
                    y,
                    family,
                    px_size,
                    color,
                    text,
                    align_center,
                } => {
                    let (dx, dy) = if *align_center {
                        let (tw, th) = fonts.measure_text(*family, *px_size, text);
                        (*x - tw * 0.5, *y - th * 0.5)
                    } else {
                        (*x, *y)
                    };
                    fonts.draw_text(fb, clip, dx, dy, *family, *px_size, *color, text);
                }
            }
        }
    }
}

/// Signed distance to an axis-aligned rounded box centered at `(0, 0)` with half-extents `(hw, hh)`.
#[must_use]
pub(crate) fn sdf_rounded_box(px: f32, py: f32, half_w: f32, half_h: f32, radius: f32) -> f32 {
    let r = radius.clamp(0.0, half_w.min(half_h).max(0.0));
    let qx = px.abs() - half_w + r;
    let qy = py.abs() - half_h + r;
    let ox = qx.max(0.0);
    let oy = qy.max(0.0);
    (ox * ox + oy * oy).sqrt() + qx.max(qy).min(0.0) - r
}

/// Renders an SDF anti-aliased rounded rectangle with optional vertical linear gradient (`top` -> `bottom`).
pub(crate) fn draw_sdf_rounded_rect_fill(
    fb: &mut SoftwareFramebuffer,
    clip: RectI,
    rect: RectF,
    radius: f32,
    top_color: Color,
    bottom_color: Option<Color>,
) {
    if rect.is_empty() || clip.is_empty() {
        return;
    }
    if top_color.a == 0 && bottom_color.is_none_or(|c| c.a == 0) {
        return;
    }

    let bounds = rect.to_rect_i().intersect(clip);
    if bounds.is_empty() {
        return;
    }

    let r = radius.clamp(0.0, (rect.w.min(rect.h) * 0.5).max(0.0));
    if r <= 0.01 && bottom_color.is_none() {
        fb.fill_rect_clipped(rect.to_rect_i(), top_color, clip);
        return;
    }

    let cx = rect.center_x();
    let cy = rect.center_y();
    let hw = rect.w * 0.5;
    let hh = rect.h * 0.5;
    let inv_h = if rect.h > 1e-4 { 1.0 / rect.h } else { 0.0 };

    let x_end = bounds.x + bounds.w;
    let y_end = bounds.y + bounds.h;

    for py in bounds.y..y_end {
        let fy = (py as f32) + 0.5;
        let col = match bottom_color {
            Some(bot) => {
                let t = ((fy - rect.y) * inv_h).clamp(0.0, 1.0);
                top_color.lerp(bot, t)
            }
            None => top_color,
        };
        if col.a == 0 {
            continue;
        }
        let ly = fy - cy;
        let in_flat_y = ly.abs() <= (hh - r - 1.0);

        for px in bounds.x..x_end {
            let fx = (px as f32) + 0.5;
            let lx = fx - cx;
            if in_flat_y && lx.abs() <= (hw - 1.0) {
                fb.blend_pixel(px, py, col);
                continue;
            }
            let d = sdf_rounded_box(lx, ly, hw, hh, r);
            let cov = (0.5 - d).clamp(0.0, 1.0);
            if cov > 0.0 {
                let cov_u8 = (cov * 255.0).round() as u8;
                if cov_u8 == 255 {
                    fb.blend_pixel(px, py, col);
                } else if cov_u8 > 0 {
                    fb.blend_pixel_cov(px, py, col, cov_u8);
                }
            }
        }
    }
}

/// Renders an SDF anti-aliased inner rounded rectangle border with zero corner artifacts.
pub(crate) fn draw_sdf_rounded_rect_stroke(
    fb: &mut SoftwareFramebuffer,
    clip: RectI,
    rect: RectF,
    radius: f32,
    color: Color,
    border_width: f32,
) {
    if rect.is_empty() || clip.is_empty() || color.a == 0 || border_width <= 0.0 {
        return;
    }

    let bounds = rect.to_rect_i().intersect(clip);
    if bounds.is_empty() {
        return;
    }

    let cx = rect.center_x();
    let cy = rect.center_y();
    let hw = rect.w * 0.5;
    let hh = rect.h * 0.5;
    let r = radius.clamp(0.0, hw.min(hh).max(0.0));
    let bw = border_width.min(hw.min(hh));
    let inner_hw = (hw - bw).max(0.0);
    let inner_hh = (hh - bw).max(0.0);
    let inner_r = (r - bw).max(0.0);

    let x_end = bounds.x + bounds.w;
    let y_end = bounds.y + bounds.h;
    let skip_x0 = (rect.x + bw + r + 1.5).ceil() as i32;
    let skip_x1 = (rect.right() - bw - r - 1.5).floor() as i32;
    let skip_y0 = (rect.y + bw + 1.5).ceil() as i32;
    let skip_y1 = (rect.bottom() - bw - 1.5).floor() as i32;

    for py in bounds.y..y_end {
        let ly = (py as f32) + 0.5 - cy;
        let can_skip_mid = py >= skip_y0 && py < skip_y1 && skip_x0 < skip_x1;
        let mut px = bounds.x;
        while px < x_end {
            if can_skip_mid && px == skip_x0 {
                px = skip_x1.min(x_end);
                continue;
            }
            let lx = (px as f32) + 0.5 - cx;
            let d_outer = sdf_rounded_box(lx, ly, hw, hh, r);
            let outer_cov = (0.5 - d_outer).clamp(0.0, 1.0);
            if outer_cov > 0.0 {
                let d_inner = sdf_rounded_box(lx, ly, inner_hw, inner_hh, inner_r);
                let inner_cov = (0.5 - d_inner).clamp(0.0, 1.0);
                let ring_cov = (outer_cov - inner_cov).clamp(0.0, 1.0);
                let cov_u8 = (ring_cov * 255.0).round() as u8;
                if cov_u8 > 0 {
                    fb.blend_pixel_cov(px, py, color, cov_u8);
                }
            }
            px += 1;
        }
    }
}

/// Renders an SDF anti-aliased capsule line segment.
#[allow(clippy::too_many_arguments)]
fn draw_aa_line(
    fb: &mut SoftwareFramebuffer,
    clip: RectI,
    x0: f32,
    y0: f32,
    x1: f32,
    y1: f32,
    thickness: f32,
    color: Color,
) {
    if color.a == 0 || thickness <= 0.0 || clip.is_empty() {
        return;
    }
    let half_t = (thickness * 0.5).max(0.45);
    let pad = half_t + 1.5;
    let bx0 = (x0.min(x1) - pad).floor() as i32;
    let by0 = (y0.min(y1) - pad).floor() as i32;
    let bx1 = (x0.max(x1) + pad).ceil() as i32;
    let by1 = (y0.max(y1) + pad).ceil() as i32;
    let bounds = RectI::new(bx0, by0, (bx1 - bx0).max(0), (by1 - by0).max(0)).intersect(clip);
    if bounds.is_empty() {
        return;
    }

    let vx = x1 - x0;
    let vy = y1 - y0;
    let len_sq = vx * vx + vy * vy;

    for py in bounds.y..(bounds.y + bounds.h) {
        let fy = (py as f32) + 0.5;
        for px in bounds.x..(bounds.x + bounds.w) {
            let fx = (px as f32) + 0.5;
            let t = if len_sq > 1e-6 {
                (((fx - x0) * vx + (fy - y0) * vy) / len_sq).clamp(0.0, 1.0)
            } else {
                0.0
            };
            let dx = fx - (x0 + vx * t);
            let dy = fy - (y0 + vy * t);
            let dist = (dx * dx + dy * dy).sqrt() - half_t;
            let cov = (0.5 - dist).clamp(0.0, 1.0);
            if cov > 0.0 {
                let cov_u8 = (cov * 255.0).round() as u8;
                if cov_u8 > 0 {
                    fb.blend_pixel_cov(px, py, color, cov_u8);
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_dashed_line(
    fb: &mut SoftwareFramebuffer,
    clip: RectI,
    x0: f32,
    y0: f32,
    x1: f32,
    y1: f32,
    thickness: f32,
    dash: f32,
    gap: f32,
    color: Color,
) {
    let dx = x1 - x0;
    let dy = y1 - y0;
    let len = (dx * dx + dy * dy).sqrt();
    if len <= 1e-4 {
        return;
    }
    let dash_len = dash.max(1.0);
    let step = dash_len + gap.max(1.0);
    let ux = dx / len;
    let uy = dy / len;

    let mut dist = 0.0f32;
    let mut guard = 0u32;
    while dist < len && guard < 2048 {
        let seg_end = (dist + dash_len).min(len);
        draw_aa_line(
            fb,
            clip,
            x0 + ux * dist,
            y0 + uy * dist,
            x0 + ux * seg_end,
            y0 + uy * seg_end,
            thickness,
            color,
        );
        dist += step;
        guard += 1;
    }
}

fn draw_circle_fill(
    fb: &mut SoftwareFramebuffer,
    clip: RectI,
    cx: f32,
    cy: f32,
    radius: f32,
    color: Color,
) {
    if color.a == 0 || radius <= 0.0 || clip.is_empty() {
        return;
    }
    let pad = radius + 1.5;
    let x0 = (cx - pad).floor() as i32;
    let y0 = (cy - pad).floor() as i32;
    let x1 = (cx + pad).ceil() as i32;
    let y1 = (cy + pad).ceil() as i32;
    let bounds = RectI::new(x0, y0, (x1 - x0).max(0), (y1 - y0).max(0)).intersect(clip);
    if bounds.is_empty() {
        return;
    }

    for py in bounds.y..(bounds.y + bounds.h) {
        let dy = (py as f32) + 0.5 - cy;
        for px in bounds.x..(bounds.x + bounds.w) {
            let dx = (px as f32) + 0.5 - cx;
            let d = (dx * dx + dy * dy).sqrt() - radius;
            let cov = (0.5 - d).clamp(0.0, 1.0);
            if cov > 0.0 {
                let cov_u8 = (cov * 255.0).round() as u8;
                if cov_u8 == 255 {
                    fb.blend_pixel(px, py, color);
                } else if cov_u8 > 0 {
                    fb.blend_pixel_cov(px, py, color, cov_u8);
                }
            }
        }
    }
}

fn draw_circle_stroke(
    fb: &mut SoftwareFramebuffer,
    clip: RectI,
    cx: f32,
    cy: f32,
    radius: f32,
    thickness: f32,
    color: Color,
) {
    if color.a == 0 || radius <= 0.0 || thickness <= 0.0 || clip.is_empty() {
        return;
    }
    let half_t = (thickness * 0.5).max(0.45);
    let pad = radius + half_t + 1.5;
    let x0 = (cx - pad).floor() as i32;
    let y0 = (cy - pad).floor() as i32;
    let x1 = (cx + pad).ceil() as i32;
    let y1 = (cy + pad).ceil() as i32;
    let bounds = RectI::new(x0, y0, (x1 - x0).max(0), (y1 - y0).max(0)).intersect(clip);
    if bounds.is_empty() {
        return;
    }

    for py in bounds.y..(bounds.y + bounds.h) {
        let dy = (py as f32) + 0.5 - cy;
        for px in bounds.x..(bounds.x + bounds.w) {
            let dx = (px as f32) + 0.5 - cx;
            let d = ((dx * dx + dy * dy).sqrt() - radius).abs() - half_t;
            let cov = (0.5 - d).clamp(0.0, 1.0);
            if cov > 0.0 {
                let cov_u8 = (cov * 255.0).round() as u8;
                if cov_u8 > 0 {
                    fb.blend_pixel_cov(px, py, color, cov_u8);
                }
            }
        }
    }
}

fn draw_sparkline(
    fb: &mut SoftwareFramebuffer,
    clip: RectI,
    rect: RectF,
    values: &[f32],
    stroke_color: Color,
    fill_color: Option<Color>,
) {
    if rect.is_empty() || values.len() < 2 {
        return;
    }
    let local_clip = rect.to_rect_i().intersect(clip);
    if local_clip.is_empty() {
        return;
    }

    let mut min_v = f32::INFINITY;
    let mut max_v = f32::NEG_INFINITY;
    for &v in values {
        if v.is_finite() {
            min_v = min_v.min(v);
            max_v = max_v.max(v);
        }
    }
    if !min_v.is_finite() || !max_v.is_finite() {
        return;
    }
    let span = (max_v - min_v).max(1e-5);
    let pad_y = 2.0f32.min(rect.h * 0.15);
    let usable_h = (rect.h - pad_y * 2.0).max(1.0);
    let step_x = rect.w / ((values.len() - 1) as f32);

    let mut pts = Vec::with_capacity(values.len());
    for (i, &v) in values.iter().enumerate() {
        let clamped_v = if v.is_finite() { v } else { min_v };
        let norm = ((clamped_v - min_v) / span).clamp(0.0, 1.0);
        let px = rect.x + (i as f32) * step_x;
        let py = rect.bottom() - pad_y - norm * usable_h;
        pts.push((px, py));
    }

    // Optional soft vertical-gradient area fill beneath the sparkline.
    if let Some(fill) = fill_color
        && fill.a > 0
    {
        let bot_y = rect.bottom().ceil() as i32;
        for px in local_clip.x..(local_clip.x + local_clip.w) {
            let fx = (px as f32) + 0.5;
            let rel = ((fx - rect.x) / rect.w).clamp(0.0, 1.0) * ((pts.len() - 1) as f32);
            let idx = (rel.floor() as usize).min(pts.len() - 2);
            let frac = (rel - (idx as f32)).clamp(0.0, 1.0);
            let curve_y = pts[idx].1 + (pts[idx + 1].1 - pts[idx].1) * frac;
            let start_y = (curve_y.ceil() as i32).max(local_clip.y);
            let end_y = bot_y.min(local_clip.y + local_clip.h);
            let col_span = (rect.bottom() - curve_y).max(1.0);
            for py in start_y..end_y {
                let fade = 1.0 - (((py as f32) - curve_y) / col_span).clamp(0.0, 1.0);
                let a = ((f32::from(fill.a) * (0.20 + 0.80 * fade)).round() as u8).min(fill.a);
                if a > 0 {
                    fb.blend_pixel(px, py, fill.with_alpha(a));
                }
            }
        }
    }

    for seg in pts.windows(2) {
        draw_aa_line(
            fb,
            local_clip,
            seg[0].0,
            seg[0].1,
            seg[1].0,
            seg[1].1,
            1.75,
            stroke_color,
        );
    }
}
