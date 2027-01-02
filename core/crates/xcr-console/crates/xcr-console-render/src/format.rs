// SPDX-License-Identifier: AGPL-3.0-only
//! Currency, sparkline, address safety grouping, stat tile, and text-wrapping helpers.

use xcr_primitives::{Amount, BITS_PER_CREDIT, group_thousands};

use crate::canvas::{Canvas, Rect, Span, char_display_width, str_display_width};
use crate::palette::{BORDER, MUTED, PRIMARY, SURFACE, TEXT, Tone};

/// Plain text cut to `max` display columns, ending in `…` when it was longer.
///
/// # Examples
///
/// ```
/// use xcr_console_render::ellipsize;
///
/// assert_eq!(ellipsize("credits", 10), "credits");
/// assert_eq!(ellipsize("credits-console", 8), "credits…");
/// ```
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
///
/// # Examples
///
/// ```
/// use xcr_console_render::amount;
///
/// assert_eq!(amount(1_000_000_000_000), "1.00");
/// assert_eq!(amount(1_234_560_000_000_000), "1,234.56");
/// assert_eq!(amount(10_000_000), "0.00001");
/// ```
pub fn amount(bits: u128) -> String {
    let (whole, frac) = Amount::from_bits(bits).display_parts();
    format!("{whole}{frac}")
}

const COMPACT_SCALES: &[(u128, &str)] = &[
    (1_000_000_000_000_000_000_000_000, "Y"), // 10^24 (u128::MAX / BITS_PER_CREDIT ≈ 340.28Y)
    (1_000_000_000_000_000_000_000, "Z"),     // 10^21
    (1_000_000_000_000_000_000, "E"),         // 10^18
    (1_000_000_000_000_000, "P"),             // 10^15
    (1_000_000_000_000, "T"),                 // 10^12
    (1_000_000_000, "B"),                     // 10^9
    (1_000_000, "M"),                         // 10^6
    (1_000, "K"),                             // 10^3
];

/// Pure `u128` integer compact magnitude scaling (`K`, `M`, `B`, `T`, `P`, `E`, `Z`, `Y`) with
/// zero `u64` truncation, zero floating-point conversion, and zero scientific notation (`S5-M1`).
fn compact_whole_u128(whole: u128, max_cols: usize) -> String {
    for &(unit, suffix) in COMPACT_SCALES {
        if whole >= unit {
            let int_part = whole / unit;
            let rem = whole % unit;
            // `rem < unit <= 10^24`, so `rem * 100 < 10^26 << u128::MAX` (overflow-free).
            let dec2 = (rem * 100) / unit;
            let cand2 = format!("{int_part}.{dec2:02}{suffix}");
            if cand2.len() <= max_cols {
                return cand2;
            }
            let dec1 = (rem * 10) / unit;
            let cand1 = format!("{int_part}.{dec1}{suffix}");
            if cand1.len() <= max_cols {
                return cand1;
            }
            let cand0 = format!("{int_part}{suffix}");
            if cand0.len() <= max_cols {
                return cand0;
            }
            return ellipsize(&cand0, max_cols);
        }
    }
    ellipsize(&group_thousands(whole), max_cols)
}

/// Formats `bits` (`10^-12 XCR`) cleanly within `max_cols` columns (`S5-M1`):
/// - Returns full exact 12-decimal [`amount`] whenever it fits in `max_cols`.
/// - Falls back to exact 2-decimal precision (`whole.cc`, or `"<0.01"` for nonzero sub-cent dust)
///   when that fits cleanly.
/// - For multi-billion / 1,000-year values on narrow tiles (e.g. `100,000,000,000 XCR` in 15
///   cols), scales via pure `u128` integer math (`"100.00B"`, `"1.23B"`, up to `"340.28Y"`) so
///   integer magnitude digits are NEVER right-ellipsized away.
pub fn amount_compact(bits: u128, max_cols: usize) -> String {
    if max_cols == 0 {
        return String::new();
    }
    let full = amount(bits);
    if full.len() <= max_cols {
        return full;
    }
    let whole = bits / BITS_PER_CREDIT;
    let frac = bits % BITS_PER_CREDIT;
    let cent_bits = BITS_PER_CREDIT / 100;
    if whole == 0 && frac > 0 && frac < cent_bits {
        if "<0.01".len() <= max_cols {
            return "<0.01".to_owned();
        }
        return ellipsize("<0.01", max_cols);
    }
    let two_dec = format!("{}.{:02}", group_thousands(whole), frac / cent_bits);
    if two_dec.len() <= max_cols {
        return two_dec;
    }
    compact_whole_u128(whole, max_cols)
}

/// Formats whole credits (`bits / BITS_PER_CREDIT`) within `max_cols` columns (`S5-M1`), returning
/// full [`whole_credits`] when it fits and pure `u128` compact scaling (`100.00B`, `340.28Y`) on
/// narrow tiles so magnitude digits are never silently truncated.
pub fn whole_credits_compact(bits: u128, max_cols: usize) -> String {
    if max_cols == 0 {
        return String::new();
    }
    let full = whole_credits(bits);
    if full.len() <= max_cols {
        return full;
    }
    compact_whole_u128(bits / BITS_PER_CREDIT, max_cols)
}

/// Formats `bits` with an explicit `" XCR"` unit suffix guaranteed to stay visible within
/// `max_cols` columns (falling back to compact `u128` scaling before the unit could clip).
pub fn amount_xcr_compact(bits: u128, max_cols: usize) -> String {
    if max_cols <= 4 {
        return amount_compact(bits, max_cols);
    }
    format!("{} XCR", amount_compact(bits, max_cols - 4))
}

/// Computes the guaranteed inner text column width of each tile in a [`draw_tile_row`] spanning
/// `rect_w` across `tile_count` tiles.
#[inline]
pub const fn tile_inner_width(rect_w: usize, tile_count: usize) -> usize {
    if tile_count == 0 {
        return 0;
    }
    let total_gap = tile_count.saturating_sub(1);
    let base_w = rect_w.saturating_sub(total_gap) / tile_count;
    base_w.saturating_sub(4)
}

/// Formats a Unix timestamp (seconds since `1970-01-01T00:00:00Z`) as `"YYYY-MM-DD HH:MM UTC"`
/// using Howard Hinnant's exact civil-from-days algorithm in `i128` (`S5-M6`).
///
/// Overflow-free and panic-free across Year 2027, Year 3027, Year 9999, Year 10,000+, and
/// `u64::MAX` (never wraps signed `i64` timestamps).
pub fn format_utc_timestamp(unix_secs: u64) -> String {
    let days = i128::from(unix_secs / 86_400);
    let rem = unix_secs % 86_400;
    let hour = rem / 3_600;
    let min = (rem % 3_600) / 60;

    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i128::from(month <= 2);

    format!("{year:04}-{month:02}-{day:02} {hour:02}:{min:02} UTC")
}

/// Formats a remaining duration in seconds as a compact human-readable countdown (e.g.
/// `"11d 21h 15m"`, `"3h 05m"`, `"42m 10s"`, `"0s"`), overflow-free for multi-century intervals.
pub fn format_countdown(seconds_remaining: u64) -> String {
    let days = seconds_remaining / 86_400;
    let hours = (seconds_remaining % 86_400) / 3_600;
    let mins = (seconds_remaining % 3_600) / 60;
    let secs = seconds_remaining % 60;
    if days > 0 {
        format!("{days}d {hours:02}h {mins:02}m")
    } else if hours > 0 {
        format!("{hours}h {mins:02}m")
    } else if mins > 0 {
        format!("{mins}m {secs:02}s")
    } else {
        format!("{secs}s")
    }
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
        assert_eq!(amount(xcr_primitives::MIN_BASE_FEE_BITS), "0.00001");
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

    #[test]
    fn multi_billion_and_thousand_year_supply_format_exact_and_compact_without_truncation() {
        // 100,000,000,000 XCR = 10^23 bits (multi-billion / 1,000-year supply horizon, S5-M1).
        let hundred_billion_bits: u128 = 100_000_000_000u128 * BITS_PER_CREDIT;
        assert_eq!(hundred_billion_bits, 100_000_000_000_000_000_000_000u128);
        assert_eq!(amount(hundred_billion_bits), "100,000,000,000.00");
        assert_eq!(
            amount(hundred_billion_bits + 1),
            "100,000,000,000.000000000001"
        );
        assert_eq!(
            amount(hundred_billion_bits + 987_654_321_012),
            "100,000,000,000.987654321012"
        );
        assert_eq!(whole_credits(hundred_billion_bits), "100,000,000,000");

        // On an 80-col terminal, a 4-tile row has inner width 15 cols:
        assert_eq!(tile_inner_width(80, 4), 15);
        assert_eq!(amount_compact(hundred_billion_bits, 15), "100.00B");
        assert_eq!(
            whole_credits_compact(hundred_billion_bits, 15),
            "100,000,000,000"
        );
        assert_eq!(whole_credits_compact(hundred_billion_bits, 13), "100.00B");
        assert_eq!(amount_xcr_compact(hundred_billion_bits, 15), "100.00B XCR");
        assert_eq!(
            amount_xcr_compact(hundred_billion_bits, 30),
            "100,000,000,000.00 XCR"
        );

        let treasury_bits = 1_234_567_890u128 * BITS_PER_CREDIT + 120_000_000_000u128;
        assert_eq!(amount(treasury_bits), "1,234,567,890.12");
        assert_eq!(amount_compact(treasury_bits, 15), "1.23B");
        assert_eq!(amount_compact(treasury_bits, 16), "1,234,567,890.12");
        assert_eq!(amount_xcr_compact(treasury_bits, 15), "1.23B XCR");

        // Sub-cent dust never rounds silently to "0.00" when compacting:
        assert_eq!(amount_compact(1, 14), "0.000000000001");
        assert_eq!(amount_compact(1, 10), "<0.01");

        // Extreme u128::MAX range (~3.40e26 XCR) has zero overflow and zero scientific notation:
        let max_full = amount(u128::MAX);
        assert!(!max_full.contains('e') && !max_full.contains('E'));
        let max_compact = amount_compact(u128::MAX, 15);
        assert_eq!(max_compact, "340.28Y");
        assert!(!max_compact.contains('e') && !max_compact.contains('E'));
        assert_eq!(whole_credits_compact(u128::MAX, 15), "340.28Y");
        assert_eq!(amount_xcr_compact(u128::MAX, 15), "340.28Y XCR");
    }

    #[test]
    fn utc_timestamps_and_countdowns_handle_2027_3027_9999_and_u64_max_without_overflow() {
        assert_eq!(format_utc_timestamp(0), "1970-01-01 00:00 UTC");
        // Canonical Mainnet Genesis: 2027-01-01T00:00:00Z = 1_798_761_600
        assert_eq!(format_utc_timestamp(1_798_761_600), "2027-01-01 00:00 UTC");
        // Year 3027-01-01 00:00 UTC (1,000 years post-Genesis = 1_798_761_600 + 365_242 * 86_400)
        assert_eq!(format_utc_timestamp(33_355_670_400), "3027-01-01 00:00 UTC");
        // Year 9999-12-31 23:59 UTC (253_402_300_740)
        assert_eq!(
            format_utc_timestamp(253_402_300_740),
            "9999-12-31 23:59 UTC"
        );
        // Year 10000-01-01 00:00 UTC (253_402_300_800) expands cleanly without panic
        assert_eq!(
            format_utc_timestamp(253_402_300_800),
            "10000-01-01 00:00 UTC"
        );
        // Extreme u64::MAX never wraps signed i64 or panics:
        let extreme = format_utc_timestamp(u64::MAX);
        assert!(extreme.ends_with(" UTC"), "extreme={extreme}");

        assert_eq!(format_countdown(0), "0s");
        assert_eq!(format_countdown(45), "45s");
        assert_eq!(format_countdown(125), "2m 05s");
        assert_eq!(format_countdown(3 * 3600 + 5 * 60), "3h 05m");
        assert_eq!(
            format_countdown(11 * 86_400 + 21 * 3600 + 15 * 60),
            "11d 21h 15m"
        );
        // 1,000-year countdown never overflows:
        let millennium = format_countdown(365_242 * 86_400);
        assert_eq!(millennium, "365242d 00h 00m");
    }
}
