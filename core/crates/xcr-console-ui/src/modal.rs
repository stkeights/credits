// SPDX-License-Identifier: Apache-2.0
//! Floating dimmed-backdrop modal overlay (`overlay_modal`) with secret `•` masking and cursor tracking.

use xcr_console_render::{
    BORDER_STRONG, Canvas, MUTED, PRIMARY, Rect, SUCCESS, SURFACE, SURFACE_SUNKEN, Span, TEXT,
    Tone, WHITE, address_span_rows, char_display_width, ellipsize, str_display_width, wrap_words,
};

use crate::chrome::kv_spans;
use crate::model::{DialogLine, ModalView, container_bounds};
use crate::sanitize::{
    sanitize_display_multiline, sanitize_display_preserve_spaces, sanitize_display_text,
};

/// Dims the entire live dashboard + `∀` rain behind an elevated centred modal card.
///
/// Returns `Some((cursor_x, cursor_y))` when `modal.input` is active so the terminal cursor tracks
/// typed characters (or secret `•` bullets) inside the sunken input well.
pub fn overlay_modal(canvas: &mut Canvas, modal: &ModalView<'_>) -> Option<(usize, usize)> {
    if canvas.cols < 16 || canvas.rows < 6 {
        return None;
    }

    canvas.dim_all(0.58);

    let (_, cw) = container_bounds(canvas.cols);
    let modal_w = cw.min(100).max(cw.min(48)).min(canvas.cols);
    let modal_x = (canvas.cols.saturating_sub(modal_w)) / 2;
    let inner_w = modal_w.saturating_sub(6).max(10);

    enum RenderedRow {
        Blank,
        Spans(Vec<Span>),
        Code(String),
    }

    let mut rendered: Vec<RenderedRow> = Vec::new();
    for item in modal.lines {
        match item {
            DialogLine::Blank => rendered.push(RenderedRow::Blank),
            DialogLine::Text(s) => {
                let clean = sanitize_display_multiline(s);
                for w in wrap_words(&clean, inner_w) {
                    rendered.push(RenderedRow::Spans(vec![Span::plain(w, TEXT)]));
                }
            }
            DialogLine::Muted(s) => {
                let clean = sanitize_display_multiline(s);
                for w in wrap_words(&clean, inner_w) {
                    rendered.push(RenderedRow::Spans(vec![Span::plain(w, MUTED)]));
                }
            }
            DialogLine::Chip(t, s) => {
                let clean = sanitize_display_text(s);
                rendered.push(RenderedRow::Spans(vec![Span::chip(*t, &clean)]));
            }
            DialogLine::KeyVal(k, v) => {
                let clean_k = sanitize_display_text(k);
                let clean_v = sanitize_display_text(v);
                let kw = str_display_width(&clean_k);
                let label_w = if kw < 11 { 11 } else { kw + 1 };
                let val_budget = inner_w.saturating_sub(label_w);
                rendered.push(RenderedRow::Spans(
                    kv_spans(&clean_k, &ellipsize(&clean_v, val_budget), TEXT).to_vec(),
                ));
            }
            DialogLine::Address(addr) => {
                let clean = sanitize_display_text(addr);
                for spans in address_span_rows(&clean, inner_w.saturating_sub(2)) {
                    rendered.push(RenderedRow::Spans(spans));
                }
            }
            DialogLine::Code(raw) => {
                let clean = sanitize_display_multiline(raw);
                for line in clean.lines() {
                    rendered.push(RenderedRow::Code(ellipsize(
                        line,
                        inner_w.saturating_sub(2),
                    )));
                }
            }
        }
    }

    let input_extra = if modal.input.is_some() { 3 } else { 1 };
    let max_card_h = canvas.rows.saturating_sub(2).max(5);
    let desired_h = rendered.len() + input_extra + 4;
    let card_h = desired_h.clamp(6, max_card_h);
    let card_y = (canvas.rows.saturating_sub(card_h)) / 2;

    let badge = Span::chip(
        modal.tone,
        match modal.tone {
            Tone::Success => "Ready",
            Tone::Warning => "Attention",
            Tone::Danger => "Error",
            Tone::Primary => "Action",
            Tone::Neutral => "Info",
        },
    );
    let border_c = match modal.tone {
        Tone::Warning | Tone::Danger => modal.tone.fg(),
        Tone::Success => SUCCESS,
        _ => BORDER_STRONG,
    };

    let clean_title = sanitize_display_text(modal.title);
    canvas.draw_card(
        Rect::new(modal_x, card_y, modal_w, card_h),
        &clean_title,
        Some(&badge),
        border_c,
        SURFACE,
        0.97,
    );

    let footer_y = card_y + card_h - 2;
    let body_top = card_y + 2;
    let body_bottom_excl = if modal.input.is_some() {
        footer_y.saturating_sub(2)
    } else {
        footer_y.saturating_sub(1)
    };

    // Anchor modal content to the top so 24-word backup cards and primary headings are never
    // cropped off the top on compact 24-row terminals.
    for (i, row) in rendered.iter().enumerate() {
        let ry = body_top + i;
        if ry >= body_bottom_excl {
            break;
        }
        match row {
            RenderedRow::Blank => {}
            RenderedRow::Spans(spans) => {
                canvas.put_spans(modal_x + 3, ry, inner_w, spans);
            }
            RenderedRow::Code(code) => {
                canvas.fill_surface(
                    Rect::new(modal_x + 2, ry, inner_w + 2, 1),
                    SURFACE_SUNKEN,
                    0.99,
                );
                canvas.put_str(modal_x + 3, ry, inner_w, code, WHITE, false);
            }
        }
    }

    let mut cursor = None;
    if let Some(inp) = &modal.input {
        let input_y = footer_y.saturating_sub(1);
        let label_y = input_y.saturating_sub(1);
        let clean_label = sanitize_display_text(inp.label);
        if label_y > card_y && label_y != input_y && !clean_label.is_empty() {
            canvas.put_str(modal_x + 3, label_y, inner_w, &clean_label, PRIMARY, true);
        }

        let well_x = modal_x + 3;
        let well_w = inner_w;
        canvas.fill_surface(Rect::new(well_x, input_y, well_w, 1), SURFACE_SUNKEN, 0.99);
        canvas.put_str(well_x + 1, input_y, 2, "▸ ", PRIMARY, true);

        let text_x = well_x + 3;
        let text_budget = well_w.saturating_sub(4).max(1);

        if inp.value.is_empty() {
            let clean_placeholder = sanitize_display_text(inp.placeholder);
            if !clean_placeholder.is_empty() {
                canvas.put_str(
                    text_x,
                    input_y,
                    text_budget,
                    &clean_placeholder,
                    MUTED,
                    false,
                );
            }
            cursor = Some((text_x.min(canvas.cols - 1), input_y.min(canvas.rows - 1)));
        } else {
            let shown = if inp.secret {
                let n = inp.value.chars().count();
                let visible_n = n.min(text_budget);
                "•".repeat(visible_n)
            } else {
                tail_display_width(inp.value, text_budget)
            };
            let end_x = canvas.put_str(text_x, input_y, text_budget, &shown, WHITE, true);
            let cx = end_x.min((well_x + well_w).saturating_sub(1));
            cursor = Some((cx.min(canvas.cols - 1), input_y.min(canvas.rows - 1)));
        }
    }

    let clean_footer = sanitize_display_text(modal.footer_hint);
    if !clean_footer.is_empty() && footer_y > card_y {
        canvas.put_str(modal_x + 3, footer_y, inner_w, &clean_footer, MUTED, false);
    }

    cursor
}

/// Returns the trailing suffix of `s` (after sanitizing unsafe terminal sequences while preserving
/// typed ASCII spaces) whose terminal display width is at most `max_cols`. Wide glyphs (CJK,
/// emoji) count as 2 columns and combining marks stay attached to their base glyph.
fn tail_display_width(s: &str, max_cols: usize) -> String {
    if max_cols == 0 {
        return String::new();
    }
    let clean = sanitize_display_preserve_spaces(s);
    if str_display_width(&clean) <= max_cols {
        return clean;
    }
    let mut clusters: Vec<(usize, usize)> = Vec::new();
    for (idx, ch) in clean.char_indices() {
        let w = char_display_width(ch);
        if w > 0 {
            clusters.push((idx, w));
        }
    }
    let mut used = 0usize;
    let mut start_byte = clean.len();
    for &(b_start, w) in clusters.iter().rev() {
        if used + w > max_cols {
            break;
        }
        used += w;
        start_byte = b_start;
    }
    clean[start_byte..].to_owned()
}
