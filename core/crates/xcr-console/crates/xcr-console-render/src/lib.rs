// SPDX-License-Identifier: AGPL-3.0-only
//! 60-FPS double-buffered differential terminal surface, website colour tokens
//! (`xcr-web/web/shared/credits.css`), cached radial sky backdrop, and sub-row smooth `∀` +
//! mathematical/cryptographic rain engine (`xcr-web/web/shared/theme.js`).
//!
//! 100% safe Rust (`#![forbid(unsafe_code)]`) with zero third-party crates.

#![forbid(unsafe_code)]

mod backdrop;
mod canvas;
mod format;
mod painter;
mod palette;
pub mod tui;

pub use xcr_console_sys::{
    is_unsafe_terminal_char, sanitize, sanitize_terminal_multiline,
    sanitize_terminal_preserve_spaces, sanitize_terminal_text,
};

pub use backdrop::{BackdropCache, RainField};
pub use canvas::{
    Canvas, Cell, Rect, Span, WIDE_CONTINUATION, char_display_width, str_display_width,
};
pub use format::{
    Tile, address_span_rows, amount, amount_compact, amount_xcr_compact, draw_tile_row, ellipsize,
    format_countdown, format_utc_timestamp, group, group_u128, sparkline, tile_inner_width,
    whole_credits, whole_credits_compact, wrap_words,
};
pub use painter::ScreenPainter;
pub use palette::{
    BLUE, BORDER, BORDER_STRONG, DANGER, DANGER_SOFT, HERO_MUTED, HERO_TEAL, MUTED, Mode, PRIMARY,
    PRIMARY_SOFT, Rgb, SKY_BOT, SKY_MID, SKY_TOP, SUCCESS, SUCCESS_SOFT, SURFACE, SURFACE_RAISED,
    SURFACE_SUNKEN, TEAL, TEXT, Tone, WARNING, WARNING_SOFT, WHITE, backdrop_bg, lerp, mode,
};
pub use tui::{
    Alignment, Block, BorderType, Borders, Clear, Constraint, Direction, Gauge, Layout, List,
    ListState, Margin, Modifier, Paragraph, Sparkline, StatefulWidget, Style, Table, TableState,
    Tabs, Widget,
};
