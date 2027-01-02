// SPDX-License-Identifier: AGPL-3.0-only
//! Credits Smoked Gunmetal (Dark) & Mist Pewter (Light) visual design tokens and
//! zero-cardception UI component helpers.

use xcr_mia_gpu::Color;
use xcr_mia_ui::{Align, Edges, FontFamily, Response, SizeSpec, Style, Ui};

use crate::domain::state::ThemeMode;

/// Complete semantic color palette for Credits Desktop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Palette {
    pub is_dark: bool,
    pub bg: Color,
    pub surface: Color,
    pub surface_raised: Color,
    pub surface_sunken: Color,
    pub border: Color,
    pub border_strong: Color,
    pub text: Color,
    pub text_muted: Color,
    pub text_dim: Color,
    pub primary: Color,
    pub primary_hover: Color,
    pub hero_top: Color,
    pub hero_bottom: Color,
    pub success: Color,
    pub warning: Color,
    pub danger: Color,
    pub input_bg: Color,
    pub input_border: Color,
    pub canvas_bg: Color,
    pub canvas_border: Color,
    pub canvas_grid: Color,
}

impl Palette {
    /// Smoked Gunmetal dark palette.
    pub const DARK: Self = Self {
        is_dark: true,
        bg: Color::hex(0x0c0e11),
        surface: Color::hex(0x13161b),
        surface_raised: Color::hex(0x1b1f26),
        surface_sunken: Color::hex(0x090b0e),
        border: Color::hex(0x262b33),
        border_strong: Color::hex(0x353c48),
        text: Color::hex(0xedf0f5),
        text_muted: Color::hex(0x9da5b4),
        text_dim: Color::hex(0x6f7888),
        primary: Color::hex(0x4aa8de),
        primary_hover: Color::hex(0x5eb8ec),
        hero_top: Color::hex(0x1888b8),
        hero_bottom: Color::hex(0x094d8e),
        success: Color::hex(0x34d399),
        warning: Color::hex(0xfbbf24),
        danger: Color::hex(0xf87171),
        input_bg: Color::hex(0x090b0e),
        input_border: Color::hex(0x2c3340),
        canvas_bg: Color::hex(0x090b0e),
        canvas_border: Color::hex(0x262b33),
        canvas_grid: Color::hex_alpha(0x4aa8de, 34),
    };

    /// Mist Pewter light palette.
    pub const LIGHT: Self = Self {
        is_dark: false,
        bg: Color::hex(0xe6e9ef),
        surface: Color::hex(0xf1f3f6),
        surface_raised: Color::hex(0xf7f8fa),
        surface_sunken: Color::hex(0xdce1ea),
        border: Color::hex(0xcfd5df),
        border_strong: Color::hex(0xb4bdcc),
        text: Color::hex(0x181d26),
        text_muted: Color::hex(0x4a5363),
        text_dim: Color::hex(0x6b7485),
        primary: Color::hex(0x0b5eaa),
        primary_hover: Color::hex(0x0d6ec7),
        hero_top: Color::hex(0x1888b8),
        hero_bottom: Color::hex(0x094d8e),
        success: Color::hex(0x0f8a5f),
        warning: Color::hex(0xb4690e),
        danger: Color::hex(0xc63636),
        // High-contrast deep slate input well so `xcr-mia-ui`'s `#F1F5F9` input glyphs remain crisp.
        input_bg: Color::hex(0x1c2330),
        input_border: Color::hex(0x3d485c),
        canvas_bg: Color::hex(0x0d1118),
        canvas_border: Color::hex(0xb4bdcc),
        canvas_grid: Color::hex_alpha(0x4aa8de, 44),
    };

    #[must_use]
    pub const fn for_mode(mode: ThemeMode) -> Self {
        match mode {
            ThemeMode::Dark => Self::DARK,
            ThemeMode::Light => Self::LIGHT,
        }
    }

    #[must_use]
    pub const fn nav_active_bg(self) -> Color {
        if self.is_dark {
            Color::hex_alpha(0x4aa8de, 32)
        } else {
            Color::hex_alpha(0x0b5eaa, 26)
        }
    }

    #[must_use]
    pub const fn nav_hover_bg(self) -> Color {
        if self.is_dark {
            Color::hex_alpha(0xedf0f5, 14)
        } else {
            Color::hex_alpha(0x181d26, 14)
        }
    }

    #[must_use]
    pub const fn secondary_btn_bg(self) -> Color {
        if self.is_dark {
            self.surface_raised
        } else {
            self.surface_sunken
        }
    }

    #[must_use]
    pub const fn secondary_btn_hover(self) -> Color {
        if self.is_dark {
            Color::hex(0x252b36)
        } else {
            self.border
        }
    }

    #[must_use]
    pub const fn pill_bg(self, accent: Color) -> Color {
        accent.with_alpha(if self.is_dark { 34 } else { 28 })
    }
}

/// Standard opaque card surface with 1px crisp border and 16px internal padding.
#[must_use]
pub fn card_style(p: Palette) -> Style {
    Style::col()
        .with_width(SizeSpec::Fill)
        .with_bg(p.surface)
        .with_border(p.border, 1.0)
        .with_radius(12.0)
        .with_padding(Edges::all(16.0))
        .with_gap(12.0)
        .with_align(Align::Stretch)
}

/// Standard input field style matching the active theme with guaranteed text contrast.
#[must_use]
pub fn input_style(p: Palette) -> Style {
    Style::row()
        .with_width(SizeSpec::Fill)
        .with_height(SizeSpec::Px(38.0))
        .with_bg(p.input_bg)
        .with_border(p.input_border, 1.0)
        .with_radius(8.0)
        .with_padding(Edges::xy(12.0, 6.0))
}

/// Primary cerulean action button.
pub fn primary_button(ui: &mut Ui<'_>, p: Palette, id: &str, label: &str) -> Response {
    ui.button(
        id,
        label,
        p.primary,
        p.primary_hover,
        Color::WHITE,
        Style::row()
            .with_radius(8.0)
            .with_padding(Edges::xy(16.0, 8.0))
            .with_min_size(0.0, 36.0),
    )
}

/// Secondary subtle button.
pub fn secondary_button(ui: &mut Ui<'_>, p: Palette, id: &str, label: &str) -> Response {
    ui.button(
        id,
        label,
        p.secondary_btn_bg(),
        p.secondary_btn_hover(),
        p.text,
        Style::row()
            .with_border(p.border, 1.0)
            .with_radius(8.0)
            .with_padding(Edges::xy(14.0, 8.0))
            .with_min_size(0.0, 34.0),
    )
}

/// Compact pill-shaped button for quick actions and contact chips.
pub fn chip_button(ui: &mut Ui<'_>, p: Palette, id: &str, label: &str, active: bool) -> Response {
    let (bg, hover, fg, border) = if active {
        (p.pill_bg(p.primary), p.primary.with_alpha(52), p.primary, p.primary)
    } else {
        (
            p.secondary_btn_bg(),
            p.secondary_btn_hover(),
            p.text_muted,
            p.border,
        )
    };
    ui.button(
        id,
        label,
        bg,
        hover,
        fg,
        Style::row()
            .with_border(border, 1.0)
            .with_radius(999.0)
            .with_padding(Edges::xy(12.0, 5.0))
            .with_min_size(0.0, 28.0),
    )
}

/// Danger / destructive action button.
pub fn danger_button(ui: &mut Ui<'_>, p: Palette, id: &str, label: &str) -> Response {
    ui.button(
        id,
        label,
        p.danger.with_alpha(34),
        p.danger.with_alpha(56),
        p.danger,
        Style::row()
            .with_border(p.danger.with_alpha(120), 1.0)
            .with_radius(8.0)
            .with_padding(Edges::xy(14.0, 8.0))
            .with_min_size(0.0, 34.0),
    )
}

/// Single flat metric tile (`surface` with 1px `border`, no nested cards).
pub fn metric_card(
    ui: &mut Ui<'_>,
    p: Palette,
    label: &str,
    value: &str,
    subtitle: &str,
    value_color: Color,
    mono: bool,
) {
    ui.card(
        Style::col()
            .with_width(SizeSpec::Fill)
            .with_bg(p.surface)
            .with_border(p.border, 1.0)
            .with_radius(12.0)
            .with_padding(Edges::all(14.0))
            .with_gap(4.0)
            .with_align(Align::Stretch),
        |ui| {
            ui.styled_label(label, FontFamily::UiMedium, 11.5, p.text_dim, true);
            let fam = if mono {
                FontFamily::Mono
            } else {
                FontFamily::UiSemiBold
            };
            ui.styled_label(value, fam, 17.0, value_color, true);
            if !subtitle.is_empty() {
                ui.styled_label(subtitle, FontFamily::UiRegular, 11.5, p.text_muted, true);
            }
        },
    );
}

/// Compact key-value row with left dim label and right value.
pub fn kv_row(ui: &mut Ui<'_>, p: Palette, label: &str, value: &str, mono: bool) {
    ui.row(
        Style::row()
            .with_width(SizeSpec::Fill)
            .with_gap(12.0)
            .with_align(Align::Center),
        |ui| {
            ui.styled_label(label, FontFamily::UiMedium, 12.5, p.text_muted, false);
            ui.spacer(1.0);
            let fam = if mono {
                FontFamily::Mono
            } else {
                FontFamily::UiMedium
            };
            ui.styled_label(value, fam, 12.5, p.text, false);
        },
    );
}

/// Middle-truncates a long hex/address string cleanly to `head…tail`.
#[must_use]
pub fn abbreviate_middle(s: &str, head_chars: usize, tail_chars: usize) -> String {
    let total = s.chars().count();
    if total <= head_chars + tail_chars + 1 {
        return s.to_owned();
    }
    let head: String = s.chars().take(head_chars).collect();
    let tail: String = s
        .chars()
        .rev()
        .take(tail_chars)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    format!("{head}…{tail}")
}

/// Formats a human-readable uptime duration (`4h 12m`, `38m`, `42s`).
#[must_use]
pub fn format_uptime(secs: u64) -> String {
    if secs >= 86_400 {
        let d = secs / 86_400;
        let h = (secs % 86_400) / 3_600;
        format!("{d}d {h}h")
    } else if secs >= 3_600 {
        let h = secs / 3_600;
        let m = (secs % 3_600) / 60;
        format!("{h}h {m}m")
    } else if secs >= 60 {
        let m = secs / 60;
        let s = secs % 60;
        format!("{m}m {s}s")
    } else {
        format!("{secs}s")
    }
}

/// Formats PoNC hashrate cleanly (`184.5 kH/s`, `1.24 MH/s`, `0 H/s`).
#[must_use]
pub fn format_hashrate(hps: u64) -> String {
    if hps >= 1_000_000 {
        format!("{:.2} MH/s", (hps as f64) / 1_000_000.0)
    } else if hps >= 1_000 {
        format!("{:.1} kH/s", (hps as f64) / 1_000.0)
    } else {
        format!("{hps} H/s")
    }
}
