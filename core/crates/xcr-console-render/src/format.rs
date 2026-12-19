// SPDX-License-Identifier: Apache-2.0
//! Currency, sparkline, address safety grouping, stat tile, and text-wrapping helpers.

use xcr_types::{Amount, BITS_PER_CREDIT, group_thousands};

use crate::canvas::{Canvas, Rect, Span, char_display_width, str_display_width};
use crate::palette::{BORDER, MUTED, PRIMARY, SURFACE, TEXT, Tone};

/// Plain text cut to `max` display columns, ending in `…` when it was longer.
pub fn ellipsize(s: &str, max: usize) -> String {
    if max == 0 {
        return String::new();
    }
    if str_display_width(s) <= max {
        return s.to_owned();
    }
    if max == 1 {
        return "…".to_owned();
    }
    let budget = max - 1;
    let mut keep = String::new();
    let mut used = 0usize;
    for ch in s.chars() {
        let w = char_display_width(ch);
        if used + w > budget {
            break;
        }
        keep.push(ch);
        used += w;
    }
    keep.push('…');
    keep
}

/// Word-wraps `text` into lines of at most `width` display columns.
pub fn wrap_words(text: &str, width: usize) -> Vec<String> {
    let width = width.max(8);
    let mut out = Vec::new();
    for raw_line in text.lines() {
        if raw_line.trim().is_empty() {
            out.push(String::new());
            continue;
        }
        let mut cur = String::new();
        let mut cur_len = 0usize;
        for word in raw_line.split_whitespace() {
            let wlen = str_display_width(word);
            if wlen > width {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                    cur_len = 0;
                }
                let mut chunk = String::new();
                let mut chunk_w = 0usize;
                for ch in word.chars() {
                    let cw = char_display_width(ch);
                    if chunk_w + cw > width && !chunk.is_empty() {
                        out.push(std::mem::take(&mut chunk));
                        chunk_w = 0;
                    }
                    chunk.push(ch);
                    chunk_w += cw;
                }
                if !chunk.is_empty() {
                    out.push(chunk);
                }
                continue;
            }
            let sep = usize::from(cur_len > 0);
            if cur_len + sep + wlen > width {
                out.push(std::mem::take(&mut cur));
                cur.push_str(word);
                cur_len = wlen;
            } else {
                if sep > 0 {
                    cur.push(' ');
                }
                cur.push_str(word);
                cur_len += sep + wlen;
            }
        }
        if !cur.is_empty() {
            out.push(cur);
        }
    }
    if out.is_empty() {
        out.push(String::new());
    }
    out
}

/// `1234567` as `1,234,567`.
pub fn group(n: u64) -> String {
    group_thousands(u128::from(n))
}

/// Formats a `u128` integer with thousands separators (`1234567` -> `1,234,567`).
pub fn group_u128(n: u128) -> String {
    group_thousands(n)
}

/// Formats the whole-XCR portion of `bits` (`bits / BITS_PER_CREDIT`) with thousands separators.
pub fn whole_credits(bits: u128) -> String {
    group_thousands(bits / BITS_PER_CREDIT)
}

/// Formats a Credits amount in base `bits` (`1 XCR = BITS_PER_CREDIT = 10^12 bits`) as
/// human-readable XCR without a ticker suffix (e.g. `"1.00"`, `"0.00001"`, `"1,234,567.89"`).
///
/// Uses [`Amount::display_parts`] so at least two fractional digits are always shown while
/// preserving every significant non-zero decimal place up to 12 decimals.
pub fn amount(bits: u128) -> String {
    let (whole, frac) = Amount::from_bits(bits).display_parts();
    format!("{whole}{frac}")
}

/// A row of block characters for a series of readings.
pub fn sparkline(values: &[f64], max_cols: usize) -> String {
    if values.is_empty() || max_cols == 0 {
        return String::new();
    }
    const BARS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    let slice = &values[values.len().saturating_sub(max_cols)..];
    let mut lo = f64::INFINITY;
    let mut hi = f64::NEG_INFINITY;
    for &v in slice {
        if v.is_finite() {
            lo = lo.min(v);
            hi = hi.max(v);
        }
    }
    let span = hi - lo;
    let valid_range =
        lo.is_finite() && hi.is_finite() && span.is_finite() && span.abs() >= f64::EPSILON;
    slice
        .iter()
        .map(|&v| {
            if !v.is_finite() || !valid_range {
                BARS[3]
            } else {
                let scaled = (((v - lo) / span) * 7.0).round();
                let idx = if scaled.is_finite() {
                    (scaled as isize).clamp(0, 7) as usize
                } else {
                    3
                };
                BARS[idx]
            }
        })
        .collect()
}

/// One figure with a caption, matching `.stat` in `credits.css` and `xcr-ui` stat tiles.
#[derive(Clone, Debug)]
pub struct Tile {
    pub label: String,
    pub value: String,
    pub sub: String,
    pub tone: Tone,
}

impl Tile {
    pub fn new(label: &str, value: impl Into<String>, sub: &str, tone: Tone) -> Self {
        Self {
            label: label.to_owned(),
            value: value.into(),
            sub: sub.to_owned(),
            tone,
        }
    }
}

/// Draws a responsive row of `tiles` across `rect` (`h` may be 4 or 5 rows).
pub fn draw_tile_row(canvas: &mut Canvas, rect: Rect, tiles: &[Tile]) {
    if tiles.is_empty() || rect.w < 12 || rect.h < 4 {
        return;
    }
    let n = tiles.len();
    let gap = 1usize;
    let total_gap = gap * n.saturating_sub(1);
    let base_w = rect.w.saturating_sub(total_gap) / n;
    let extra = rect.w.saturating_sub(total_gap) % n;

    let mut cx = rect.x;
    for (i, t) in tiles.iter().enumerate() {
        let tw = base_w + usize::from(i < extra);
        let trect = Rect::new(cx, rect.y, tw, rect.h);
        canvas.draw_card(trect, "", None, BORDER, SURFACE, 0.88);
        let inner = tw.saturating_sub(4);
        if inner > 0 {
            if rect.h >= 5 {
                canvas.put_str(
                    cx + 2,
                    rect.y + 1,
                    inner,
                    &t.label.to_uppercase(),
                    MUTED,
                    false,
                );
                canvas.put_str(cx + 2, rect.y + 2, inner, &t.value, t.tone.fg(), true);
                canvas.put_str(cx + 2, rect.y + 3, inner, &t.sub, MUTED, false);
            } else {
                canvas.put_str(
                    cx + 2,
                    rect.y,
                    inner,
                    &format!(" {} ", t.label.to_uppercase()),
                    MUTED,
                    false,
                );
                canvas.put_str(cx + 2, rect.y + 1, inner, &t.value, t.tone.fg(), true);
                canvas.put_str(cx + 2, rect.y + 2, inner, &t.sub, MUTED, false);
            }
        }
        cx += tw + gap;
    }
}

/// Formats a long address in 4-character groups with alternating contrast (`credits.css` `.address`)
/// and first/last groups highlighted in `PRIMARY` (`xcr-ui` address safety rule).
pub fn address_span_rows(text: &str, width: usize) -> Vec<Vec<Span>> {
    let width = width.max(12);
    let (prefix, body) = [
        "address/private:",
        "address/shielded:",
        "address:",
        "stealth:",
        "node:",
        "xcr:",
    ]
    .iter()
    .find_map(|p| text.strip_prefix(p).map(|rest| (*p, rest)))
    .unwrap_or(("", text));

    let chars: Vec<char> = body.chars().collect();
    let groups: Vec<String> = chars.chunks(4).map(|c| c.iter().collect()).collect();
    let last = groups.len().saturating_sub(1);

    let mut rows: Vec<Vec<Span>> = Vec::new();
    let mut row: Vec<Span> = Vec::new();
    let mut used = 0usize;

    if !prefix.is_empty() && prefix.chars().count() < width {
        row.push(Span::plain(prefix, MUTED));
        used = prefix.chars().count();
    }

    for (i, g) in groups.iter().enumerate() {
        let g_len = g.chars().count();
        let sep = usize::from(used > 0);
        if used + sep + g_len > width && !row.is_empty() {
            rows.push(std::mem::take(&mut row));
            used = 0;
        }
        if used > 0 {
            row.push(Span::plain(" ", MUTED));
            used += 1;
        }
        let span = if i == 0 || i == last {
            Span::bold(g.clone(), PRIMARY)
        } else if i % 2 == 1 {
            Span::plain(g.clone(), MUTED)
        } else {
            Span::plain(g.clone(), TEXT)
        };
        row.push(span);
        used += g_len;
    }
    if !row.is_empty() {
        rows.push(row);
    }
    rows
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::palette::{Rgb, index256};

    #[test]
    fn addresses_sparklines_and_formatting_helpers_behave() {
        assert_eq!(group(0), "0");
        assert_eq!(group(1_234_567), "1,234,567");
        assert_eq!(amount(20 * BITS_PER_CREDIT), "20.00");
        assert_eq!(
            amount(1_234_567 * BITS_PER_CREDIT + 890_000_000_000),
            "1,234,567.89"
        );
        assert_eq!(ellipsize("abcdef", 4), "abc…");
        assert_eq!(ellipsize("abc", 4), "abc");
        assert_eq!(ellipsize("你好世界", 5), "你好…");
        assert_eq!(ellipsize("你好世界", 4), "你…");
        assert_eq!(ellipsize("你好", 1), "…");
        assert_eq!(index256(Rgb(0, 0, 0)), 16);
        assert_eq!(index256(Rgb(255, 255, 255)), 231);

        let wrapped = wrap_words("你好世界你好世界", 8);
        assert_eq!(wrapped, vec!["你好世界", "你好世界"]);
        for line in &wrapped {
            assert!(str_display_width(line) <= 8);
        }

        let body = "0123456789abcdef".repeat(8);
        let rows = address_span_rows(&format!("address:{body}"), 40);
        assert!(rows.len() > 1);
        let mut recovered = String::new();
        for row in &rows {
            let width: usize = row.iter().map(|s| s.text.chars().count()).sum();
            assert!(width <= 40);
            for span in row {
                recovered.push_str(&span.text);
            }
        }
        assert_eq!(recovered.replace(' ', "").replace("address:", ""), body);

        assert_eq!(sparkline(&[1.0, 1.0], 10), "▄▄");
        let s: Vec<char> = sparkline(&[0.0, 5.0, 10.0], 10).chars().collect();
        assert_eq!((s[0], s[2]), ('▁', '█'));
        assert_eq!(sparkline(&[1.0, 2.0, 3.0, 4.0, 5.0], 3).chars().count(), 3);
        // Non-finite and extreme values never panic and stay within the 8 bar glyphs:
        assert_eq!(
            sparkline(
                &[f64::NAN, f64::INFINITY, f64::NEG_INFINITY, 0.0, 1e308],
                10
            )
            .chars()
            .count(),
            5
        );
    }

    #[test]
    fn amount_formats_twelve_decimal_u128_bits_without_overflow() {
        assert_eq!(BITS_PER_CREDIT, 1_000_000_000_000);
        assert_eq!(amount(0), "0.00");
        assert_eq!(amount(BITS_PER_CREDIT), "1.00");
        assert_eq!(amount(xcr_types::MIN_BASE_FEE_BITS), "0.00001");
        assert_eq!(amount(1_000_000), "0.000001");
        assert_eq!(amount(1), "0.000000000001");

        let over_u64_bits = u128::from(u64::MAX) + 1;
        assert_eq!(amount(over_u64_bits), "18,446,744.073709551616");

        let over_u64_xcr_bits = over_u64_bits * BITS_PER_CREDIT;
        assert_eq!(amount(over_u64_xcr_bits), "18,446,744,073,709,551,616.00");
        assert_eq!(
            whole_credits(over_u64_xcr_bits),
            "18,446,744,073,709,551,616"
        );
        assert_eq!(group_u128(over_u64_bits), "18,446,744,073,709,551,616");
        assert_eq!(
            amount(u128::MAX),
            "340,282,366,920,938,463,463,374,607.431768211455"
        );
    }
}
