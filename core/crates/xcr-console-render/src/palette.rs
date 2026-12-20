// SPDX-License-Identifier: Apache-2.0
//! Credits website dark-theme colour tokens (`credits.css`), terminal capability detection,
//! and ANSI SGR colour writers.

use std::fmt::Write as _;
use std::io::{self, IsTerminal};
use std::sync::OnceLock;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Plain,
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
    match env("CREDITS_COLOR").as_deref() {
        Some("never") => return Mode::Plain,
        Some("256") => {
            xcr_console_sys::init_console();
            return Mode::Ansi256;
        }
        Some("truecolor" | "24bit") => {
            xcr_console_sys::init_console();
            return Mode::True;
        }
        Some("always") => {
            xcr_console_sys::init_console();
            return level();
        }
        _ => {}
    }
    if env("NO_COLOR").is_some()
        || !io::stdout().is_terminal()
        || env("TERM").as_deref() == Some("dumb")
    {
        return Mode::Plain;
    }
    xcr_console_sys::init_console();
    level()
}

fn level() -> Mode {
    if matches!(env("COLORTERM").as_deref(), Some("truecolor" | "24bit")) {
        return Mode::True;
    }
    #[cfg(windows)]
    {
        Mode::True
    }
    #[cfg(not(windows))]
    {
        let modern = [
            "TERM_PROGRAM",
            "VTE_VERSION",
            "KITTY_WINDOW_ID",
            "KONSOLE_VERSION",
            "WT_SESSION",
        ]
        .iter()
        .any(|k| env(k).is_some());
        if modern { Mode::True } else { Mode::Ansi256 }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rgb(pub u8, pub u8, pub u8);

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

pub(crate) fn index256(c: Rgb) -> u8 {
    let q = |v: u8| (u16::from(v) * 5 + 127) / 255;
    (16 + 36 * q(c.0) + 6 * q(c.1) + q(c.2)) as u8
}

pub(crate) fn write_fg(out: &mut String, c: Rgb, mode: Mode) {
    match mode {
        Mode::True => {
            let _ = write!(out, "\x1b[38;2;{};{};{}m", c.0, c.1, c.2);
        }
        Mode::Ansi256 => {
            let _ = write!(out, "\x1b[38;5;{}m", index256(c));
        }
        Mode::Plain => {}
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
        Mode::Plain => {}
    }
}
