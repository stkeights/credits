// SPDX-License-Identifier: AGPL-3.0-only
//! Credits website dark-theme colour tokens (`credits.css`), terminal capability detection,
//! and ANSI SGR colour writers.

use std::fmt::Write as _;
use std::io::{self, IsTerminal};
use std::sync::OnceLock;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Mode {
    Plain,
    /// Interactive monochrome SGR TUI (`NO_COLOR=1` on a live TTY): uses bold, dim, and reverse
    /// video attributes with zero ANSI color escape codes (`no-color.org` / `clig.dev`).
    Monochrome,
    /// Basic 16-color SGR palette (`30..37`, `90..97`, `40..47`, `100..107`) for Linux TTYs.
    Ansi16,
    Ansi256,
    True,
}

/// Colour capability detected for the current process.
pub fn mode() -> Mode {
    static DETECTED: OnceLock<Mode> = OnceLock::new();
    *DETECTED.get_or_init(detect)
}

fn env(key: &str) -> Option<String> {
    std::env::var(key).ok().filter(|v| !v.is_empty())
}

fn detect() -> Mode {
    let credits_color = env("CREDITS_COLOR");
    let no_color = env("NO_COLOR");
    let is_tty = io::stdout().is_terminal();
    let term = env("TERM");
    let colorterm = env("COLORTERM");
    // On Windows, only treat known modern VT hosts (Windows Terminal, VS Code, ConEmu, etc.) as
    // 24-bit TrueColor; legacy `conhost.exe` drops cleanly to Ansi256 (or Ansi16 if VT output
    // cannot be enabled) so borders and glyphs stay crisp without broken 24-bit escapes.
    let modern_term = [
        "TERM_PROGRAM",
        "VTE_VERSION",
        "KITTY_WINDOW_ID",
        "KONSOLE_VERSION",
        "WT_SESSION",
        "ConEmuANSI",
        "ANSICON",
    ]
    .iter()
    .any(|k| env(k).is_some());

    let mut detected = detect_mode_from_env(
        credits_color.as_deref(),
        no_color.as_deref(),
        is_tty,
        term.as_deref(),
        colorterm.as_deref(),
        modern_term,
    );
    if detected != Mode::Plain {
        xcr_console_sys::init_console();
        if credits_color.is_none()
            && !xcr_console_sys::vt_output_enabled()
            && matches!(detected, Mode::True | Mode::Ansi256)
        {
            detected = Mode::Ansi16;
        }
    }
    detected
}

pub(crate) fn detect_mode_from_env(
    credits_color: Option<&str>,
    no_color: Option<&str>,
    is_tty: bool,
    term: Option<&str>,
    colorterm: Option<&str>,
    modern_term: bool,
) -> Mode {
    match credits_color {
        Some("never") => return Mode::Plain,
        Some("mono" | "monochrome") => return Mode::Monochrome,
        Some("16" | "ansi16") => return Mode::Ansi16,
        Some("256") => return Mode::Ansi256,
        Some("truecolor" | "24bit") => return Mode::True,
        Some("always") => return level_from_env(term, colorterm, modern_term),
        _ => {}
    }
    if !is_tty || term == Some("dumb") {
        return Mode::Plain;
    }
    if no_color.is_some() {
        return Mode::Monochrome;
    }
    level_from_env(term, colorterm, modern_term)
}

fn level_from_env(term: Option<&str>, colorterm: Option<&str>, modern_term: bool) -> Mode {
    if matches!(colorterm, Some("truecolor" | "24bit")) {
        return Mode::True;
    }
    if let Some(t) = term {
        let lower = t.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "linux" | "vt100" | "vt102" | "vt220" | "ansi" | "xterm-16color"
        ) || lower.starts_with("cons")
        {
            return Mode::Ansi16;
        }
    }
    if modern_term {
        Mode::True
    } else {
        Mode::Ansi256
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rgb(pub u8, pub u8, pub u8);

impl Rgb {
    /// True xterm 6×6×6 color cube + 24-step greyscale ramp (`232..=255`) quantization.
    /// Compares Euclidean RGB distance against both the non-uniform xterm cube levels
    /// `[0, 95, 135, 175, 215, 255]` and the 24-step greyscale ramp (`8 + 10*i`), picking the
    /// closer index so dark Smoked Gunmetal surfaces map to dark greys (`232..=236`) rather than
    /// navy (`17`) or mid-grey (`59`).
    ///
    /// # Examples
    ///
    /// ```
    /// use xcr_console_render::{Rgb, SKY_TOP};
    ///
    /// assert_eq!(Rgb(0, 0, 0).to_ansi256(), 16);
    /// assert_eq!(Rgb(255, 255, 255).to_ansi256(), 231);
    /// assert!((232..=236).contains(&SKY_TOP.to_ansi256()));
    /// ```
    pub const fn to_ansi256(self) -> u8 {
        index256(self)
    }

    /// Maps this RGB colour to the nearest basic 16-color ANSI palette index (`0..=15`, where
    /// `0..=7` are normal SGR colors and `8..=15` are bright SGR colors).
    pub const fn to_ansi16(self) -> u8 {
        index16(self)
    }
}

/// Backdrop vertical sky stops (`theme.js` Smoked Gunmetal dark gradient).
pub const SKY_TOP: Rgb = Rgb(0x10, 0x13, 0x18);
pub const SKY_MID: Rgb = Rgb(0x0c, 0x0e, 0x11);
pub const SKY_BOT: Rgb = Rgb(0x08, 0x0a, 0x0d);

/// Brand gradient stops (`credits.css` `--brand-teal`, `--brand-blue`, darkened for white text).
pub const TEAL: Rgb = Rgb(0x18, 0x88, 0xb8);
pub const HERO_TEAL: Rgb = Rgb(0x13, 0x72, 0xa2);
pub const BLUE: Rgb = Rgb(0x09, 0x4d, 0x8e);

/// Elevated card and control surfaces (`credits.css` `[data-theme="dark"]` Smoked Gunmetal).
pub const SURFACE: Rgb = Rgb(0x13, 0x16, 0x1b);
pub const SURFACE_RAISED: Rgb = Rgb(0x1b, 0x1f, 0x26);
pub const SURFACE_SUNKEN: Rgb = Rgb(0x09, 0x0b, 0x0e);

/// Borders and text hierarchy.
pub const BORDER: Rgb = Rgb(0x26, 0x2b, 0x33);
pub const BORDER_STRONG: Rgb = Rgb(0x36, 0x3d, 0x49);
pub const TEXT: Rgb = Rgb(0xed, 0xf0, 0xf5);
pub const HERO_MUTED: Rgb = Rgb(0xd4, 0xe6, 0xf7);
pub const WHITE: Rgb = Rgb(0xff, 0xff, 0xff);
pub const MUTED: Rgb = Rgb(0x9d, 0xa5, 0xb4);

/// Semantic accents and soft pill fills (`credits.css`).
pub const PRIMARY: Rgb = Rgb(0x4a, 0xa8, 0xde);
pub const PRIMARY_SOFT: Rgb = Rgb(0x13, 0x27, 0x38);
pub const SUCCESS: Rgb = Rgb(0x34, 0xd3, 0x99);
pub const SUCCESS_SOFT: Rgb = Rgb(0x0e, 0x2a, 0x21);
pub const WARNING: Rgb = Rgb(0xfb, 0xbf, 0x24);
pub const WARNING_SOFT: Rgb = Rgb(0x2e, 0x24, 0x0c);
pub const DANGER: Rgb = Rgb(0xf8, 0x71, 0x71);
pub const DANGER_SOFT: Rgb = Rgb(0x36, 0x17, 0x17);

/// Semantic tone for figures and status chips.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Tone {
    Neutral,
    Primary,
    Success,
    Warning,
    Danger,
}

impl Tone {
    pub fn fg(self) -> Rgb {
        match self {
            Self::Neutral => TEXT,
            Self::Primary => PRIMARY,
            Self::Success => SUCCESS,
            Self::Warning => WARNING,
            Self::Danger => DANGER,
        }
    }

    pub fn pill_bg(self) -> Rgb {
        match self {
            Self::Neutral => SURFACE_SUNKEN,
            Self::Primary => PRIMARY_SOFT,
            Self::Success => SUCCESS_SOFT,
            Self::Warning => WARNING_SOFT,
            Self::Danger => DANGER_SOFT,
        }
    }

    pub fn dot(self) -> &'static str {
        if self == Self::Neutral { "○" } else { "●" }
    }
}

#[inline]
pub fn lerp(a: Rgb, b: Rgb, t: f32) -> Rgb {
    let t = t.clamp(0.0, 1.0);
    let m = |x: u8, y: u8| (f32::from(x) + (f32::from(y) - f32::from(x)) * t).round() as u8;
    Rgb(m(a.0, b.0), m(a.1, b.1), m(a.2, b.2))
}

/// Computes the website's Smoked Gunmetal sky + subtle top-centre radial teal glow at `(x, y)`.
pub fn backdrop_bg(x: usize, y: usize, cols: usize, rows: usize) -> Rgb {
    let v = if rows <= 1 {
        0.0
    } else {
        (y as f32) / ((rows - 1) as f32)
    };
    let sky = if v <= 0.55 {
        lerp(SKY_TOP, SKY_MID, v / 0.55)
    } else {
        lerp(SKY_MID, SKY_BOT, (v - 0.55) / 0.45)
    };

    let mid_x = (cols as f32) * 0.5;
    let dx = (x as f32) - mid_x;
    let dy = (y as f32) * 2.05;
    let radius = ((cols as f32).max((rows as f32) * 2.0) * 0.65).max(1.0);
    let dist = (dx * dx + dy * dy).sqrt();
    if dist >= radius {
        sky
    } else {
        let falloff = 1.0 - (dist / radius);
        lerp(sky, TEAL, 0.07 * falloff * falloff)
    }
}

const XTERM_CUBE_LEVELS: [u8; 6] = [0, 95, 135, 175, 215, 255];

const ANSI16_PALETTE: [Rgb; 16] = [
    Rgb(0, 0, 0),       // 0: Black
    Rgb(128, 0, 0),     // 1: Red
    Rgb(0, 128, 0),     // 2: Green
    Rgb(128, 128, 0),   // 3: Yellow
    Rgb(0, 0, 128),     // 4: Blue
    Rgb(128, 0, 128),   // 5: Magenta
    Rgb(0, 128, 128),   // 6: Cyan
    Rgb(192, 192, 192), // 7: White (silver)
    Rgb(128, 128, 128), // 8: Bright Black (dark grey)
    Rgb(255, 0, 0),     // 9: Bright Red
    Rgb(0, 255, 0),     // 10: Bright Green
    Rgb(255, 255, 0),   // 11: Bright Yellow
    Rgb(0, 0, 255),     // 12: Bright Blue
    Rgb(255, 0, 255),   // 13: Bright Magenta
    Rgb(0, 255, 255),   // 14: Bright Cyan
    Rgb(255, 255, 255), // 15: Bright White
];

#[inline]
const fn nearest_cube_idx(v: u8) -> usize {
    let mut best = 0usize;
    let mut best_dist = v.abs_diff(XTERM_CUBE_LEVELS[0]);
    let mut i = 1usize;
    while i < 6 {
        let d = v.abs_diff(XTERM_CUBE_LEVELS[i]);
        if d < best_dist {
            best_dist = d;
            best = i;
        }
        i += 1;
    }
    best
}

#[inline]
const fn rgb_dist_sq(a: Rgb, b: Rgb) -> u32 {
    let dr = a.0.abs_diff(b.0) as u32;
    let dg = a.1.abs_diff(b.1) as u32;
    let db = a.2.abs_diff(b.2) as u32;
    dr * dr + dg * dg + db * db
}

pub(crate) const fn index256(c: Rgb) -> u8 {
    let ri = nearest_cube_idx(c.0);
    let gi = nearest_cube_idx(c.1);
    let bi = nearest_cube_idx(c.2);
    let cube_idx = (16 + 36 * ri + 6 * gi + bi) as u8;
    let cube_rgb = Rgb(
        XTERM_CUBE_LEVELS[ri],
        XTERM_CUBE_LEVELS[gi],
        XTERM_CUBE_LEVELS[bi],
    );
    let cube_dist = rgb_dist_sq(c, cube_rgb);

    let mut best_grey_idx = 232u8;
    let mut best_grey_dist = u32::MAX;
    let mut i = 0u8;
    while i < 24 {
        let g = 8 + 10 * i;
        let d = rgb_dist_sq(c, Rgb(g, g, g));
        if d < best_grey_dist {
            best_grey_dist = d;
            best_grey_idx = 232 + i;
        }
        i += 1;
    }

    if best_grey_dist < cube_dist {
        best_grey_idx
    } else {
        cube_idx
    }
}

pub(crate) const fn index16(c: Rgb) -> u8 {
    let mut best_idx = 0u8;
    let mut best_dist = u32::MAX;
    let mut i = 0usize;
    while i < 16 {
        let d = rgb_dist_sq(c, ANSI16_PALETTE[i]);
        if d < best_dist {
            best_dist = d;
            best_idx = i as u8;
        }
        i += 1;
    }
    best_idx
}

/// Computes monochrome SGR styling `(bold, dim, reverse)` for `Mode::Monochrome` (`NO_COLOR=1`)
/// using ZERO color escape codes: highlighted surfaces/pills use reverse video (`\x1b[7m`),
/// muted/recessed text uses dim (`\x1b[2m`), and headings use bold (`\x1b[1m`).
#[inline]
pub(crate) const fn mono_sgr_attrs(fg: Rgb, bg: Rgb, bold: bool) -> (bool, bool, bool) {
    let bg_luma = (299u32 * (bg.0 as u32) + 587u32 * (bg.1 as u32) + 114u32 * (bg.2 as u32)) / 1000;
    let fg_luma = (299u32 * (fg.0 as u32) + 587u32 * (fg.1 as u32) + 114u32 * (fg.2 as u32)) / 1000;
    let is_accent_bg = bg_luma >= 55
        || (bg.0 == PRIMARY_SOFT.0 && bg.1 == PRIMARY_SOFT.1 && bg.2 == PRIMARY_SOFT.2 && bold);
    let reverse = is_accent_bg;
    let dim = !reverse && !bold && fg_luma < 175;
    (bold, dim, reverse)
}

pub(crate) fn write_fg(out: &mut String, c: Rgb, mode: Mode) {
    match mode {
        Mode::True => {
            let _ = write!(out, "\x1b[38;2;{};{};{}m", c.0, c.1, c.2);
        }
        Mode::Ansi256 => {
            let _ = write!(out, "\x1b[38;5;{}m", index256(c));
        }
        Mode::Ansi16 => {
            let idx = index16(c);
            let code = if idx < 8 { 30 + idx } else { 90 + (idx - 8) };
            let _ = write!(out, "\x1b[{code}m");
        }
        Mode::Monochrome | Mode::Plain => {}
    }
}

pub(crate) fn write_bg(out: &mut String, c: Rgb, mode: Mode) {
    match mode {
        Mode::True => {
            let _ = write!(out, "\x1b[48;2;{};{};{}m", c.0, c.1, c.2);
        }
        Mode::Ansi256 => {
            let _ = write!(out, "\x1b[48;5;{}m", index256(c));
        }
        Mode::Ansi16 => {
            let idx = index16(c);
            let code = if idx < 8 { 40 + idx } else { 100 + (idx - 8) };
            let _ = write!(out, "\x1b[{code}m");
        }
        Mode::Monochrome | Mode::Plain => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn smoked_gunmetal_quantizes_to_xterm_dark_greyscale_ramp_never_navy_or_midgrey() {
        // Explicit audit checks: #0c0e11 (SKY_MID), SURFACE (#13161b), SURFACE_RAISED (#1b1f26),
        // and BORDER (#262b33) MUST map to xterm greyscale 232..=236, NEVER navy (17) or mid-grey (59).
        for (name, color) in [
            ("SKY_MID (#0c0e11)", SKY_MID),
            ("SURFACE (#13161b)", SURFACE),
            ("SURFACE_RAISED (#1b1f26)", SURFACE_RAISED),
            ("BORDER (#262b33)", BORDER),
        ] {
            let idx = color.to_ansi256();
            assert!(
                (232..=236).contains(&idx),
                "{name} mapped to {idx}, expected dark greyscale 232..=236"
            );
            assert_ne!(idx, 17, "{name} must never map to bright navy (17)");
            assert_ne!(idx, 59, "{name} must never map to mid-grey (59)");
        }

        // Exact cube anchors and accents stay vivid in the 6x6x6 cube:
        assert_eq!(Rgb(0, 0, 0).to_ansi256(), 16);
        assert_eq!(Rgb(255, 255, 255).to_ansi256(), 231);
        assert!((16..232).contains(&TEAL.to_ansi256()));
        assert!((16..232).contains(&PRIMARY.to_ansi256()));
        assert!((16..232).contains(&SUCCESS.to_ansi256()));
        assert!((16..232).contains(&WARNING.to_ansi256()));
        assert!((16..232).contains(&DANGER.to_ansi256()));
    }

    #[test]
    fn ansi16_and_no_color_mode_detection_follow_terminal_standards() {
        // NO_COLOR=1 on a live TTY enters interactive Monochrome SGR mode (NOT Plain static dump):
        assert_eq!(
            detect_mode_from_env(None, Some("1"), true, Some("xterm-256color"), None, true),
            Mode::Monochrome
        );
        // Piped stdout or TERM=dumb stays Plain:
        assert_eq!(
            detect_mode_from_env(None, Some("1"), false, Some("xterm-256color"), None, true),
            Mode::Plain
        );
        assert_eq!(
            detect_mode_from_env(None, None, true, Some("dumb"), None, true),
            Mode::Plain
        );
        // Linux TTYs map to Ansi16:
        assert_eq!(
            detect_mode_from_env(None, None, true, Some("linux"), None, false),
            Mode::Ansi16
        );
        assert_eq!(
            detect_mode_from_env(Some("16"), None, false, None, None, false),
            Mode::Ansi16
        );
        // Basic 16-color SGR codes emit valid 30..37 / 90..97 and 40..47 / 100..107:
        let mut fg = String::new();
        write_fg(&mut fg, WHITE, Mode::Ansi16);
        assert_eq!(fg, "\x1b[97m");
        let mut bg = String::new();
        write_bg(&mut bg, SURFACE, Mode::Ansi16);
        assert_eq!(bg, "\x1b[40m");
    }
}
