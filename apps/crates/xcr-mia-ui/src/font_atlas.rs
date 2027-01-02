//! Embedded Credits typography system (`CreditsInter` Regular/Medium/SemiBold + `JetBrainsMono`),
//! cached anti-aliased glyph rasterization, text measurement, word wrapping, ellipsizing, and
//! crisp SDF vector fallback glyphs for Credits domain symbols so zero tofu boxes ever appear.

use std::collections::HashMap;

use xcr_mia_gpu::{Color, RectI, SoftwareFramebuffer};

use crate::ttf::{RasterizedGlyph, TtfFont};

static INTER_REGULAR_TTF: &[u8] =
    include_bytes!("../../xcr-ui/crates/xcr-ui/assets/fonts/CreditsInter-Regular.ttf");
static INTER_MEDIUM_TTF: &[u8] =
    include_bytes!("../../xcr-ui/crates/xcr-ui/assets/fonts/CreditsInter-Medium.ttf");
static INTER_SEMIBOLD_TTF: &[u8] =
    include_bytes!("../../xcr-ui/crates/xcr-ui/assets/fonts/CreditsInter-SemiBold.ttf");
static JETBRAINS_MONO_TTF: &[u8] =
    include_bytes!("../../xcr-ui/crates/xcr-ui/assets/fonts/JetBrainsMono-Regular.ttf");

/// Self-hosted typography family embedded in `xcr-mia-ui`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub enum FontFamily {
    /// `CreditsInter-Regular.ttf` — primary body copy and UI labels.
    #[default]
    UiRegular,
    /// `CreditsInter-Medium.ttf` — secondary headings, navigation, interactive pills.
    UiMedium,
    /// `CreditsInter-SemiBold.ttf` — display headings, balance numerals, primary buttons.
    UiSemiBold,
    /// `JetBrainsMono-Regular.ttf` — addresses, hashes, node IDs, telemetry figures.
    Mono,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct GlyphKey {
    family: FontFamily,
    ch: char,
    px_size_tenths: u16,
}

/// Embedded font manager and per-`(FontFamily, char, px_size_tenths)` glyph coverage cache.
pub struct FontSystem {
    regular: Option<TtfFont>,
    medium: Option<TtfFont>,
    semibold: Option<TtfFont>,
    mono: Option<TtfFont>,
    cache: HashMap<GlyphKey, RasterizedGlyph>,
    empty_fallback: RasterizedGlyph,
}

impl Default for FontSystem {
    fn default() -> Self {
        Self::new()
    }
}

impl FontSystem {
    /// Parses all 4 embedded Credits TTF faces and initializes an empty glyph cache.
    #[must_use]
    pub fn new() -> Self {
        Self {
            regular: TtfFont::from_bytes(INTER_REGULAR_TTF),
            medium: TtfFont::from_bytes(INTER_MEDIUM_TTF),
            semibold: TtfFont::from_bytes(INTER_SEMIBOLD_TTF),
            mono: TtfFont::from_bytes(JETBRAINS_MONO_TTF),
            cache: HashMap::with_capacity(512),
            empty_fallback: RasterizedGlyph::empty(0.0),
        }
    }

    /// Returns `true` if the embedded TTF binary for `family` parsed successfully.
    #[must_use]
    pub const fn is_loaded(&self, family: FontFamily) -> bool {
        self.font_for(family).is_some()
    }

    /// Returns the parsed [`TtfFont`] for `family`, if available.
    #[must_use]
    pub const fn font_for(&self, family: FontFamily) -> Option<&TtfFont> {
        match family {
            FontFamily::UiRegular => self.regular.as_ref(),
            FontFamily::UiMedium => self.medium.as_ref(),
            FontFamily::UiSemiBold => self.semibold.as_ref(),
            FontFamily::Mono => self.mono.as_ref(),
        }
    }

    /// Returns `(ascent, descent, line_gap)` in pixels for `family` at `px_size`.
    #[must_use]
    pub fn line_metrics(&self, family: FontFamily, px_size: f32) -> (f32, f32, f32) {
        let clamped = px_size.clamp(4.0, 256.0);
        if let Some(font) = self.font_for(family).or(self.regular.as_ref()) {
            font.line_metrics(clamped)
        } else {
            (clamped * 0.8, -clamped * 0.2, clamped * 0.2)
        }
    }

    /// Returns the typographic ascent (baseline offset from line top) in pixels.
    #[must_use]
    pub fn ascent(&self, family: FontFamily, px_size: f32) -> f32 {
        let (asc, _, _) = self.line_metrics(family, px_size);
        asc.max(px_size * 0.72)
    }

    /// Returns the recommended line height in pixels for `family` at `px_size`.
    #[must_use]
    pub fn line_height(&self, family: FontFamily, px_size: f32) -> f32 {
        let (asc, desc, gap) = self.line_metrics(family, px_size);
        let natural = asc - desc + gap;
        natural.max(px_size * 1.25).ceil()
    }

    /// Fetches or rasterizes a glyph for `(family, ch, px_size)`.
    pub fn get_glyph(&mut self, family: FontFamily, px_size: f32, ch: char) -> &RasterizedGlyph {
        let clamped = px_size.clamp(4.0, 256.0);
        let key = GlyphKey {
            family,
            ch,
            px_size_tenths: (clamped * 10.0).round() as u16,
        };
        if !self.cache.contains_key(&key) {
            let glyph = self.rasterize_uncached(family, clamped, ch);
            self.cache.insert(key, glyph);
        }
        self.cache.get(&key).unwrap_or(&self.empty_fallback)
    }

    /// Measures `(width, height)` in pixels of single- or multi-line `text`.
    pub fn measure_text(&mut self, family: FontFamily, px_size: f32, text: &str) -> (f32, f32) {
        let lh = self.line_height(family, px_size);
        if text.is_empty() {
            return (0.0, lh);
        }
        let mut max_w = 0.0f32;
        let mut cur_w = 0.0f32;
        let mut lines = 1u32;
        for ch in text.chars() {
            if ch == '\n' {
                max_w = max_w.max(cur_w);
                cur_w = 0.0;
                lines = lines.saturating_add(1);
            } else if ch != '\r' {
                cur_w += self.char_advance(family, px_size, ch);
            }
        }
        max_w = max_w.max(cur_w);
        (max_w, (lines as f32) * lh)
    }

    /// Wraps `text` into lines fitting within `max_width` pixels, preserving explicit newlines and
    /// breaking long unbroken tokens (such as hex hashes or wallet addresses) cleanly at character bounds.
    pub fn wrap_text(
        &mut self,
        family: FontFamily,
        px_size: f32,
        text: &str,
        max_width: f32,
    ) -> Vec<String> {
        let limit = max_width.max(px_size.max(8.0));
        let mut out = Vec::new();
        let space_w = self.char_advance(family, px_size, ' ');

        for raw_line in text.split('\n') {
            let line = raw_line.trim_end_matches('\r');
            if line.is_empty() {
                out.push(String::new());
                continue;
            }
            let mut current = String::new();
            let mut cur_w = 0.0f32;

            for word in line.split(' ') {
                let word_w = self.measure_single_line_width(family, px_size, word);
                if current.is_empty() {
                    if word_w <= limit {
                        current.push_str(word);
                        cur_w = word_w;
                    } else {
                        self.push_broken_token(family, px_size, word, limit, &mut out, &mut current, &mut cur_w);
                    }
                } else if cur_w + space_w + word_w <= limit {
                    current.push(' ');
                    current.push_str(word);
                    cur_w += space_w + word_w;
                } else {
                    out.push(std::mem::take(&mut current));
                    cur_w = 0.0;
                    if word_w <= limit {
                        current.push_str(word);
                        cur_w = word_w;
                    } else {
                        self.push_broken_token(family, px_size, word, limit, &mut out, &mut current, &mut cur_w);
                    }
                }
            }
            if !current.is_empty() || out.is_empty() {
                out.push(current);
            }
        }
        if out.is_empty() {
            out.push(String::new());
        }
        out
    }

    /// Truncates a single line of text with a trailing `…` if it exceeds `max_width` pixels.
    pub fn ellipsize_text(
        &mut self,
        family: FontFamily,
        px_size: f32,
        text: &str,
        max_width: f32,
    ) -> String {
        if max_width <= 0.0 || text.is_empty() {
            return String::new();
        }
        let full_w = self.measure_single_line_width(family, px_size, text);
        if full_w <= max_width {
            return text.to_owned();
        }
        let ell_w = self.char_advance(family, px_size, '…');
        let budget = (max_width - ell_w).max(0.0);
        let mut out = String::new();
        let mut acc = 0.0f32;
        for ch in text.chars() {
            if ch == '\n' || ch == '\r' {
                break;
            }
            let adv = self.char_advance(family, px_size, ch);
            if acc + adv > budget {
                break;
            }
            out.push(ch);
            acc += adv;
        }
        out.push('…');
        out
    }

    /// Draws `text` starting at top-left `(x, y)` onto `fb`, clipped to `clip`.
    #[allow(clippy::too_many_arguments)]
    pub fn draw_text(
        &mut self,
        fb: &mut SoftwareFramebuffer,
        clip: RectI,
        x: f32,
        y: f32,
        family: FontFamily,
        px_size: f32,
        color: Color,
        text: &str,
    ) {
        if color.a == 0 || text.is_empty() || clip.is_empty() {
            return;
        }
        let clamped_px = px_size.clamp(4.0, 256.0);
        let lh = self.line_height(family, clamped_px);
        let ascent = self.ascent(family, clamped_px);

        let mut pen_x = x;
        let mut line_y = y;

        for ch in text.chars() {
            if ch == '\n' {
                pen_x = x;
                line_y += lh;
                continue;
            }
            if ch == '\r' {
                continue;
            }
            if ch == '\t' {
                pen_x += 4.0 * self.char_advance(family, clamped_px, ' ');
                continue;
            }

            let key = GlyphKey {
                family,
                ch,
                px_size_tenths: (clamped_px * 10.0).round() as u16,
            };
            if !self.cache.contains_key(&key) {
                let glyph = self.rasterize_uncached(family, clamped_px, ch);
                self.cache.insert(key, glyph);
            }
            let Some(glyph) = self.cache.get(&key) else {
                continue;
            };

            let baseline_y = (line_y + ascent).round() as i32;
            let gx0 = pen_x.round() as i32 + glyph.bearing_x;
            let gy0 = baseline_y - glyph.bearing_y;

            if glyph.width > 0 && glyph.height > 0 {
                let gw = glyph.width as i32;
                let gh = glyph.height as i32;
                let x_start = (clip.x - gx0).max(0);
                let y_start = (clip.y - gy0).max(0);
                let x_end = (clip.x + clip.w - gx0).min(gw);
                let y_end = (clip.y + clip.h - gy0).min(gh);

                if x_start < x_end && y_start < y_end {
                    let stride = glyph.width as usize;
                    for row in y_start..y_end {
                        let dst_y = gy0 + row;
                        let row_base = (row as usize).saturating_mul(stride);
                        for col in x_start..x_end {
                            if let Some(&cov) = glyph.bitmap.get(row_base + col as usize)
                                && cov > 0
                            {
                                fb.blend_pixel_cov(gx0 + col, dst_y, color, cov);
                            }
                        }
                    }
                }
            }

            pen_x += glyph.advance_x;
        }
    }

    fn char_advance(&mut self, family: FontFamily, px_size: f32, ch: char) -> f32 {
        if ch == '\t' {
            return 4.0 * self.char_advance(family, px_size, ' ');
        }
        if ch < ' ' {
            return 0.0;
        }
        self.get_glyph(family, px_size, ch).advance_x
    }

    fn measure_single_line_width(&mut self, family: FontFamily, px_size: f32, text: &str) -> f32 {
        let mut w = 0.0f32;
        for ch in text.chars() {
            w += self.char_advance(family, px_size, ch);
        }
        w
    }

    #[allow(clippy::too_many_arguments)]
    fn push_broken_token(
        &mut self,
        family: FontFamily,
        px_size: f32,
        token: &str,
        limit: f32,
        out: &mut Vec<String>,
        current: &mut String,
        cur_w: &mut f32,
    ) {
        for ch in token.chars() {
            let adv = self.char_advance(family, px_size, ch);
            if !current.is_empty() && *cur_w + adv > limit {
                out.push(std::mem::take(current));
                *cur_w = 0.0;
            }
            current.push(ch);
            *cur_w += adv;
        }
    }

    fn rasterize_uncached(&self, family: FontFamily, px_size: f32, ch: char) -> RasterizedGlyph {
        if ch == ' ' {
            let adv = self
                .font_for(family)
                .or(self.regular.as_ref())
                .map_or(px_size * 0.32, |f| {
                    let gid = f.glyph_index(' ');
                    f.advance_width(gid, px_size).max(px_size * 0.25)
                });
            return RasterizedGlyph::empty(adv);
        }

        // Prefer crisp geometric SDF glyphs for domain UI symbols where exact visual symmetry
        // and cross-face consistency matter, or whenever the active TTF lacks the glyph.
        if is_geometric_ui_symbol(ch)
            && let Some(sym) = synthesize_sdf_symbol(ch, px_size)
        {
            return sym;
        }

        // Primary font lookup.
        if let Some(font) = self.font_for(family) {
            let gid = font.glyph_index(ch);
            if gid != 0 {
                return font.rasterize_glyph(gid, px_size);
            }
        }

        // Cross-family TTF fallback (`UiRegular`, then `Mono`).
        for fallback_family in [FontFamily::UiRegular, FontFamily::Mono] {
            if fallback_family == family {
                continue;
            }
            if let Some(font) = self.font_for(fallback_family) {
                let gid = font.glyph_index(ch);
                if gid != 0 {
                    return font.rasterize_glyph(gid, px_size);
                }
            }
        }

        // Geometric SDF fallback for Credits symbols (`∀`, arrows, bullets, checkmarks, etc.).
        if let Some(sym) = synthesize_sdf_symbol(ch, px_size) {
            return sym;
        }

        // Clean minimal hollow diamond fallback (never a jagged tofu box).
        synthesize_sdf_symbol('◈', px_size).unwrap_or_else(|| RasterizedGlyph::empty(px_size * 0.6))
    }
}

/// Symbols that should render with crisp, uniform SDF geometry across all 4 font families.
#[must_use]
const fn is_geometric_ui_symbol(ch: char) -> bool {
    matches!(
        ch,
        '●' | '○' | '✓' | '✕' | '▲' | '▼' | '◈' | '•'
    )
}

/// Synthesizes an anti-aliased SDF [`RasterizedGlyph`] for Credits domain & UI symbols:
/// `∀`, `●`, `○`, `✓`, `✕`, `→`, `←`, `↑`, `↓`, `↔`, `·`, `—`, `▲`, `▼`, `◈`, `•`, `…`.
#[must_use]
fn synthesize_sdf_symbol(ch: char, px_size: f32) -> Option<RasterizedGlyph> {
    let supported = matches!(
        ch,
        '∀' | '●' | '○' | '✓' | '✕' | '→' | '←' | '↑' | '↓' | '↔' | '·' | '—' | '▲' | '▼' | '◈' | '•' | '…'
    );
    if !supported {
        return None;
    }

    let size = px_size.clamp(6.0, 256.0);
    let box_w = match ch {
        '·' => (size * 0.42).ceil() as u32,
        '—' | '↔' | '…' => (size * 0.96).ceil() as u32,
        _ => (size * 0.82).ceil() as u32,
    }
    .max(5);
    let box_h = (size * 0.90).ceil().max(5.0) as u32;
    let w = box_w as usize;
    let h = box_h as usize;
    let wf = box_w as f32;
    let hf = box_h as f32;
    let stroke = (size * 0.082).clamp(1.0, 4.0) * 0.5;

    let mut bitmap = vec![0u8; w.saturating_mul(h)];

    for py in 0..h {
        let ny = ((py as f32) + 0.5) / hf; // 0 = top, 1 = bottom
        for px in 0..w {
            let nx = ((px as f32) + 0.5) / wf; // 0 = left, 1 = right
            let x = nx * wf;
            let y = ny * hf;

            let d = match ch {
                '●' => sd_circle(x, y, wf * 0.5, hf * 0.54, wf.min(hf) * 0.30),
                '•' => sd_circle(x, y, wf * 0.5, hf * 0.54, wf.min(hf) * 0.21),
                '·' => sd_circle(x, y, wf * 0.5, hf * 0.54, wf.min(hf) * 0.16),
                '○' => (sd_circle(x, y, wf * 0.5, hf * 0.54, wf.min(hf) * 0.30)).abs() - stroke,
                '—' => sd_segment(x, y, wf * 0.08, hf * 0.54, wf * 0.92, hf * 0.54) - stroke * 0.95,
                '…' => {
                    let r = wf.min(hf) * 0.085;
                    let cy = hf * 0.78;
                    sd_circle(x, y, wf * 0.20, cy, r)
                        .min(sd_circle(x, y, wf * 0.50, cy, r))
                        .min(sd_circle(x, y, wf * 0.80, cy, r))
                }
                '✓' => {
                    let d1 = sd_segment(x, y, wf * 0.16, hf * 0.56, wf * 0.40, hf * 0.80);
                    let d2 = sd_segment(x, y, wf * 0.40, hf * 0.80, wf * 0.86, hf * 0.24);
                    d1.min(d2) - stroke * 1.1
                }
                '✕' => {
                    let d1 = sd_segment(x, y, wf * 0.22, hf * 0.26, wf * 0.78, hf * 0.82);
                    let d2 = sd_segment(x, y, wf * 0.78, hf * 0.26, wf * 0.22, hf * 0.82);
                    d1.min(d2) - stroke * 1.05
                }
                '→' => {
                    let cy = hf * 0.54;
                    let d_shaft = sd_segment(x, y, wf * 0.12, cy, wf * 0.84, cy);
                    let d_top = sd_segment(x, y, wf * 0.58, hf * 0.28, wf * 0.84, cy);
                    let d_bot = sd_segment(x, y, wf * 0.58, hf * 0.80, wf * 0.84, cy);
                    d_shaft.min(d_top).min(d_bot) - stroke
                }
                '←' => {
                    let cy = hf * 0.54;
                    let d_shaft = sd_segment(x, y, wf * 0.16, cy, wf * 0.88, cy);
                    let d_top = sd_segment(x, y, wf * 0.42, hf * 0.28, wf * 0.16, cy);
                    let d_bot = sd_segment(x, y, wf * 0.42, hf * 0.80, wf * 0.16, cy);
                    d_shaft.min(d_top).min(d_bot) - stroke
                }
                '↑' => {
                    let cx = wf * 0.50;
                    let d_shaft = sd_segment(x, y, cx, hf * 0.16, cx, hf * 0.86);
                    let d_l = sd_segment(x, y, wf * 0.24, hf * 0.42, cx, hf * 0.16);
                    let d_r = sd_segment(x, y, wf * 0.76, hf * 0.42, cx, hf * 0.16);
                    d_shaft.min(d_l).min(d_r) - stroke
                }
                '↓' => {
                    let cx = wf * 0.50;
                    let d_shaft = sd_segment(x, y, cx, hf * 0.16, cx, hf * 0.86);
                    let d_l = sd_segment(x, y, wf * 0.24, hf * 0.60, cx, hf * 0.86);
                    let d_r = sd_segment(x, y, wf * 0.76, hf * 0.60, cx, hf * 0.86);
                    d_shaft.min(d_l).min(d_r) - stroke
                }
                '↔' => {
                    let cy = hf * 0.54;
                    let d_shaft = sd_segment(x, y, wf * 0.12, cy, wf * 0.88, cy);
                    let d_lt = sd_segment(x, y, wf * 0.30, hf * 0.32, wf * 0.12, cy);
                    let d_lb = sd_segment(x, y, wf * 0.30, hf * 0.76, wf * 0.12, cy);
                    let d_rt = sd_segment(x, y, wf * 0.70, hf * 0.32, wf * 0.88, cy);
                    let d_rb = sd_segment(x, y, wf * 0.70, hf * 0.76, wf * 0.88, cy);
                    d_shaft.min(d_lt).min(d_lb).min(d_rt).min(d_rb) - stroke * 0.95
                }
                '▲' => sd_triangle(
                    x,
                    y,
                    [wf * 0.50, hf * 0.24],
                    [wf * 0.84, hf * 0.78],
                    [wf * 0.16, hf * 0.78],
                ),
                '▼' => sd_triangle(
                    x,
                    y,
                    [wf * 0.16, hf * 0.28],
                    [wf * 0.84, hf * 0.28],
                    [wf * 0.50, hf * 0.82],
                ),
                '◈' => {
                    let cx = wf * 0.50;
                    let cy = hf * 0.54;
                    let r = wf.min(hf) * 0.38;
                    let outer = ((x - cx).abs() + (y - cy).abs()) * std::f32::consts::FRAC_1_SQRT_2 - r * std::f32::consts::FRAC_1_SQRT_2;
                    let ring = outer.abs() - stroke * 0.95;
                    let inner_dot = sd_circle(x, y, cx, cy, wf.min(hf) * 0.11);
                    ring.min(inner_dot)
                }
                '∀' => {
                    let d_left = sd_segment(x, y, wf * 0.14, hf * 0.14, wf * 0.50, hf * 0.88);
                    let d_right = sd_segment(x, y, wf * 0.86, hf * 0.14, wf * 0.50, hf * 0.88);
                    let d_bar = sd_segment(x, y, wf * 0.28, hf * 0.44, wf * 0.72, hf * 0.44);
                    d_left.min(d_right).min(d_bar) - stroke * 1.05
                }
                _ => 10.0,
            };

            let cov = (0.5 - d).clamp(0.0, 1.0);
            if let Some(dst) = bitmap.get_mut(py * w + px) {
                *dst = (cov * 255.0).round() as u8;
            }
        }
    }

    let bearing_y = (size * 0.76).round() as i32;
    Some(RasterizedGlyph {
        width: box_w,
        height: box_h,
        bearing_x: 0,
        bearing_y,
        advance_x: wf + (size * 0.08),
        bitmap,
    })
}

#[must_use]
fn sd_circle(px: f32, py: f32, cx: f32, cy: f32, r: f32) -> f32 {
    let dx = px - cx;
    let dy = py - cy;
    (dx * dx + dy * dy).sqrt() - r
}

#[must_use]
fn sd_segment(px: f32, py: f32, ax: f32, ay: f32, bx: f32, by: f32) -> f32 {
    let pax = px - ax;
    let pay = py - ay;
    let bax = bx - ax;
    let bay = by - ay;
    let denom = bax * bax + bay * bay;
    let h = if denom > 1e-8 {
        ((pax * bax + pay * bay) / denom).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let dx = pax - bax * h;
    let dy = pay - bay * h;
    (dx * dx + dy * dy).sqrt()
}

#[must_use]
fn sd_triangle(px: f32, py: f32, a: [f32; 2], b: [f32; 2], c: [f32; 2]) -> f32 {
    let e0 = [b[0] - a[0], b[1] - a[1]];
    let e1 = [c[0] - b[0], c[1] - b[1]];
    let e2 = [a[0] - c[0], a[1] - c[1]];

    let d0 = sd_segment(px, py, a[0], a[1], b[0], b[1]);
    let d1 = sd_segment(px, py, b[0], b[1], c[0], c[1]);
    let d2 = sd_segment(px, py, c[0], c[1], a[0], a[1]);
    let dist = d0.min(d1).min(d2);

    let s = (e0[0] * e2[1] - e0[1] * e2[0]).signum();
    let c0 = s * ((px - a[0]) * e0[1] - (py - a[1]) * e0[0]);
    let c1 = s * ((px - b[0]) * e1[1] - (py - b[1]) * e1[0]);
    let c2 = s * ((px - c[0]) * e2[1] - (py - c[1]) * e2[0]);
    if c0 <= 0.0 && c1 <= 0.0 && c2 <= 0.0 {
        -dist
    } else {
        dist
    }
}
