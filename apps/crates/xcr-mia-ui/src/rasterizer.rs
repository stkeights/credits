//! Software framebuffer rasterizer for the laid-out [`UiTree`]:
//! - SDF anti-aliased rounded rectangles and concentric borders
//! - Vertical linear gradient fills clipped to rounded corners
//! - Hierarchical `RectI` viewport clipping and thin scrollbar thumbs
//! - Single-line ellipsized & multi-line wrapped typography via [`FontSystem`]
//! - Text inputs with selection highlight & blinking caret, progress bars, toggle switches,
//!   and inline [`CanvasDrawList`] telemetry canvases.

use xcr_mia_gpu::{Color, RectI, SoftwareFramebuffer};

use crate::canvas::{draw_sdf_rounded_rect_fill, draw_sdf_rounded_rect_stroke};
use crate::font_atlas::FontSystem;
use crate::layout::{NodePayload, RectF, UiTree};

/// Rasterizes the entire laid-out `tree` onto `fb` using `fonts`.
pub fn rasterize_tree(tree: &UiTree, fb: &mut SoftwareFramebuffer, fonts: &mut FontSystem) {
    if tree.is_empty() {
        return;
    }
    let root_clip = fb.full_rect();
    if root_clip.is_empty() {
        return;
    }
    rasterize_node(tree, 0, fb, root_clip, fonts);
}

fn rasterize_node(
    tree: &UiTree,
    idx: usize,
    fb: &mut SoftwareFramebuffer,
    parent_clip: RectI,
    fonts: &mut FontSystem,
) {
    if parent_clip.is_empty() {
        return;
    }
    let style = tree.styles[idx];
    let rect = tree.rects[idx];
    if rect.is_empty() {
        return;
    }

    let node_clip = if style.clip || style.scrollable_id.is_some() {
        rect.to_rect_i().intersect(parent_clip)
    } else {
        parent_clip
    };

    // 1. Background fill (solid or vertical linear gradient) with SDF rounded corners.
    if style.bg.a > 0 || style.bg_gradient_bottom.is_some_and(|c| c.a > 0) {
        draw_sdf_rounded_rect_fill(
            fb,
            parent_clip,
            rect,
            style.radius,
            style.bg,
            style.bg_gradient_bottom,
        );
    }

    // 2. Node-specific leaf payload.
    let inner = rect.inset(style.padding);
    let content_clip = rect.to_rect_i().intersect(node_clip);

    match &tree.payloads[idx] {
        NodePayload::None => {}
        NodePayload::Text {
            text,
            family,
            px_size,
            color,
            ellipsize,
            center_x,
            center_y,
        } => {
            if !content_clip.is_empty() && !text.is_empty() {
                let rendered = if *ellipsize && inner.w > 0.0 {
                    fonts.ellipsize_text(*family, *px_size, text, inner.w)
                } else {
                    text.clone()
                };
                let (tw, th) = fonts.measure_text(*family, *px_size, &rendered);
                let tx = if *center_x {
                    inner.x + ((inner.w - tw) * 0.5).max(0.0)
                } else {
                    inner.x
                };
                let ty = if *center_y {
                    inner.y + (inner.h - th) * 0.5
                } else {
                    inner.y
                };
                fonts.draw_text(fb, content_clip, tx, ty, *family, *px_size, *color, &rendered);
            }
        }
        NodePayload::WrappedText {
            text,
            family,
            px_size,
            color,
            lines,
            ..
        } => {
            if !content_clip.is_empty() && !text.is_empty() {
                let lh = fonts.line_height(*family, *px_size);
                let mut cur_y = inner.y;
                if lines.is_empty() {
                    let fallback_lines = fonts.wrap_text(*family, *px_size, text, inner.w.max(8.0));
                    for line in &fallback_lines {
                        fonts.draw_text(fb, content_clip, inner.x, cur_y, *family, *px_size, *color, line);
                        cur_y += lh;
                    }
                } else {
                    for line in lines {
                        if (cur_y as i32) <= content_clip.y + content_clip.h
                            && ((cur_y + lh) as i32) >= content_clip.y
                        {
                            fonts.draw_text(fb, content_clip, inner.x, cur_y, *family, *px_size, *color, line);
                        }
                        cur_y += lh;
                    }
                }
            }
        }
        NodePayload::TextInput {
            display_text,
            placeholder,
            family,
            px_size,
            text_color,
            placeholder_color,
            caret_char_index,
            focused,
            select_all,
            show_caret,
            caret_color,
            selection_color,
        } => {
            let input_clip = inner.to_rect_i().intersect(content_clip);
            if !input_clip.is_empty() {
                let lh = fonts.line_height(*family, *px_size);
                let text_y = inner.y + (inner.h - lh) * 0.5;

                if display_text.is_empty() {
                    if !placeholder.is_empty() {
                        fonts.draw_text(
                            fb,
                            input_clip,
                            inner.x,
                            text_y,
                            *family,
                            *px_size,
                            *placeholder_color,
                            placeholder,
                        );
                    }
                    if *focused && *show_caret {
                        let caret_rect = RectF::new(inner.x, text_y + 1.0, 1.5, (lh - 2.0).max(8.0));
                        draw_sdf_rounded_rect_fill(fb, input_clip, caret_rect, 0.5, *caret_color, None);
                    }
                } else {
                    let prefix: String = display_text.chars().take(*caret_char_index).collect();
                    let (caret_w, _) = fonts.measure_text(*family, *px_size, &prefix);
                    let (total_w, _) = fonts.measure_text(*family, *px_size, display_text);

                    // Horizontal pan if the caret moves past the right edge of the text field.
                    let pan_x = if caret_w > (inner.w - 4.0).max(0.0) {
                        caret_w - (inner.w - 4.0).max(0.0)
                    } else {
                        0.0
                    };
                    let draw_x = inner.x - pan_x;

                    if *focused && *select_all {
                        let sel_rect = RectF::new(draw_x, text_y, total_w.min(inner.w), lh);
                        draw_sdf_rounded_rect_fill(fb, input_clip, sel_rect, 2.0, *selection_color, None);
                    }

                    fonts.draw_text(
                        fb,
                        input_clip,
                        draw_x,
                        text_y,
                        *family,
                        *px_size,
                        *text_color,
                        display_text,
                    );

                    if *focused && *show_caret {
                        let caret_x = (draw_x + caret_w).max(inner.x);
                        let caret_rect = RectF::new(caret_x, text_y + 1.0, 1.5, (lh - 2.0).max(8.0));
                        draw_sdf_rounded_rect_fill(fb, input_clip, caret_rect, 0.5, *caret_color, None);
                    }
                }
            }
        }
        NodePayload::ProgressBar {
            fraction,
            fill_color,
        } => {
            let frac = fraction.clamp(0.0, 1.0);
            if frac > 0.0 {
                let fill_w = (rect.w * frac).max(if frac > 0.0 { 2.0 } else { 0.0 });
                let fill_rect = RectF::new(rect.x, rect.y, fill_w.min(rect.w), rect.h);
                draw_sdf_rounded_rect_fill(
                    fb,
                    content_clip,
                    fill_rect,
                    style.radius,
                    *fill_color,
                    None,
                );
            }
        }
        NodePayload::ToggleSwitch {
            on,
            track_on,
            track_off,
            knob_color,
        } => {
            let track_col = if *on { *track_on } else { *track_off };
            let r = rect.h * 0.5;
            draw_sdf_rounded_rect_fill(fb, content_clip, rect, r, track_col, None);
            let pad = 2.5f32;
            let knob_d = (rect.h - pad * 2.0).max(6.0);
            let knob_x = if *on {
                rect.right() - pad - knob_d
            } else {
                rect.x + pad
            };
            let knob_rect = RectF::new(knob_x, rect.y + pad, knob_d, knob_d);
            draw_sdf_rounded_rect_fill(fb, content_clip, knob_rect, knob_d * 0.5, *knob_color, None);
        }
        NodePayload::Canvas(canvas_idx) => {
            if let Some(canvas) = tree.canvases.get(*canvas_idx) {
                canvas.rasterize(fb, content_clip, fonts);
            }
        }
    }

    // 3. Children (clipped to `node_clip`).
    let child_clip = node_clip;
    if !child_clip.is_empty() {
        let mut child = tree.first_child.get(idx).copied().flatten();
        let cap = tree.len();
        let mut guard = 0usize;
        while let Some(c) = child {
            if c >= cap || guard >= cap {
                break;
            }
            // Quick vertical culling for off-screen children inside clipped scroll areas.
            let cr = tree.rects[c];
            let visible = !cr.is_empty()
                && (cr.right().ceil() as i32) >= child_clip.x
                && (cr.x.floor() as i32) <= child_clip.x + child_clip.w
                && (cr.bottom().ceil() as i32) >= child_clip.y
                && (cr.y.floor() as i32) <= child_clip.y + child_clip.h;
            if visible {
                rasterize_node(tree, c, fb, child_clip, fonts);
            }
            child = tree.next_sibling.get(c).copied().flatten();
            guard += 1;
        }
    }

    // 4. Subtle thin scrollbar thumb for overflowing scrollable containers.
    if style.scrollable_id.is_some() {
        let content_h = tree.content_h[idx];
        if content_h > rect.h + 1.0 && rect.h > 16.0 {
            let track_margin = 4.0f32;
            let track_h = (rect.h - track_margin * 2.0).max(8.0);
            let thumb_h = ((rect.h / content_h) * track_h).clamp(24.0, track_h);
            let max_scroll = (content_h - rect.h).max(1.0);
            let ratio = (tree.scroll_y[idx] / max_scroll).clamp(0.0, 1.0);
            let thumb_y = rect.y + track_margin + ratio * (track_h - thumb_h);
            let thumb_w = 5.0f32;
            let thumb_rect = RectF::new(rect.right() - thumb_w - 3.0, thumb_y, thumb_w, thumb_h);
            let thumb_col = Color::rgba(148, 163, 184, 110);
            draw_sdf_rounded_rect_fill(fb, parent_clip, thumb_rect, thumb_w * 0.5, thumb_col, None);
        }
    }

    // 5. Rounded border stroke drawn on top of children/content so corners stay crisp.
    if style.border_width > 0.0 && style.border_color.a > 0 {
        draw_sdf_rounded_rect_stroke(
            fb,
            parent_clip,
            rect,
            style.radius,
            style.border_color,
            style.border_width,
        );
    }
}
