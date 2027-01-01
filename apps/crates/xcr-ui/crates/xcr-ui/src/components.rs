// ============================================================================================== //
//                          ..::-----::..                                                         //
//                    ..::--=============--::..                     CREDITS (XCR)                 //
//              ..::--=========================--::..               ----------------------------- //
//        ..::--=====================================--::..         PEOPLE * PROGRESS * SECURITY  //
//  ..::--==================-------------==================--::..                                 //
// :==================-------------------------==================:  INTEGRITY                     //
// :==============---------------------------------==============:  INNOVATION                    //
// :==========-----------------------------------------==========:  OPPORTUNITY FOR ALL           //
// :=========--------###---------------------###--------=========:                                //
// :=========-------#####-------------------#####-------=========:  SPDX-License-Identifier:      //
// :=========--------#####-----------------#####--------=========:  Apache-2.0                    //
// :=================#####=================#####=================:  Copyright (c) 2026 Credits    //
// :---------======###############################======---------:                                //
// :---------======###############################======---------:  ----------------------------- //
// :---------=======+++++#####+++++++++#####+++++=======---------:  nllv jpap lqxn dwdn uhlr xbci //
// :---------=============#####=======#####=============---------:  rbcv sxal cupc inxn zczz wjjy //
//  :---------========#########################========---------:   zlpn jdzq tmkj ggpe rxjt bwoe //
//  :---------=========#######################=========---------:   lnlk qsyw sbyw jrpd verh sjhs //
//  :----------=============######+######=============----------:   xgdo xgfu                     //
//   :----------=============###########=============----------:    ----------------------------- //
//    :----------=============#########=============----------:                                   //
//     :-----------============#######============-----------:       VALORES * CONNEXIO * AUCTIO  //
//      :-----------============#####============-----------:                                     //
//        :-----------===========###===========-----------:                                       //
//         :------------==========#==========------------:                                        //
//           :-------------===============-------------:                                          //
//             ::---------------=====---------------::                                            //
//                ::-------------------------------::                                             //
//                   ::-------------------------::                                                //
//                       :::---------------:::                                                    //
//                            :::::::::::                                                         //
// ============================================================================================== //

//! Components from `docs/DESIGN.md` §6, built once here so screens don't hand-draw them.
//!
//! Every component takes a [`Theme`]: the [`Palette`], the [`Density`] (phone or desktop
//! metrics) and whether to reduce motion.

use std::sync::Arc;

use egui::text::{LayoutJob, TextWrapping};
use egui::{
    Color32, CornerRadius, FontFamily, FontId, Galley, Margin, Painter, Rect, Response, Stroke,
    StrokeKind, TextStyle, Ui, Vec2,
};

use crate::{Density, Palette, TextRole, Weight, motion, space};

mod actions;
mod balance;
mod button;
mod card;
mod controls;
mod feedback;
mod layout;
mod list;
mod overlay;
mod progress;
mod review;
mod status;
mod switch;

pub use actions::{CopyButton, CopyButtonResponse, HoldButton, HoldButtonResponse};
pub use balance::{BalanceCard, BalanceCardResponse, QuickAction};
#[cfg(test)]
pub(crate) use balance::{QUICK_ACTION_HOVER_FILL, QUICK_ACTION_PRESSED_FILL};
pub use button::{Button, ButtonKind};
pub use card::{Card, CardResponse, Change, StatTile, Trend};
pub use controls::{
    AmountInput, AmountInputResponse, SegmentedControl, TextField, icon_button, link_button,
};
#[cfg(test)]
pub(crate) use controls::{keep_number, segmented_track_colours};
pub use feedback::{EmptyState, Step, Stepper, Toast, skeleton_block, skeleton_row, skeleton_text};
#[cfg(test)]
pub(crate) use feedback::{skeleton_static_colour, toast_colours};
pub use layout::{Divider, KeyValueRow, divider, row_divider};
pub use list::{ActivityKind, ActivityRow, Avatar, ListRow, day_header, section_header};
pub use overlay::{
    BottomSheet, BottomSheetResponse, Modal, ModalResponse, ToastHost, ToastMessage,
};
pub use progress::{ProgressBar, Spinner};
pub use review::{Review, review_content, sheet_handle};
pub use status::{Banner, BannerResponse, StatusChip};
pub use switch::Switch;

/// What every component needs to draw itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Theme {
    pub pal: Palette,
    pub density: Density,
    /// The system asks for less motion: skeletons stop pulsing, nothing animates.
    pub reduce_motion: bool,
}

impl Theme {
    pub const fn new(pal: Palette, density: Density) -> Self {
        Self {
            pal,
            density,
            reduce_motion: false,
        }
    }

    /// Mist Pewter light theme at `density`.
    pub const fn light(density: Density) -> Self {
        Self::new(Palette::light(), density)
    }

    /// Smoked Gunmetal dark theme at `density`.
    pub const fn dark(density: Density) -> Self {
        Self::new(Palette::dark(), density)
    }

    /// High-contrast theme (WCAG AAA ≥ 7:1 text) for `dark` mode at `density`.
    pub const fn high_contrast(dark: bool, density: Density) -> Self {
        Self::new(Palette::high_contrast(dark), density)
    }

    /// The theme egui is showing in `ctx`, at `density`.
    pub fn of(ctx: &egui::Context, density: Density) -> Self {
        Self::new(Palette::of(ctx), density)
    }

    pub const fn with_reduce_motion(mut self, reduce: bool) -> Self {
        self.reduce_motion = reduce;
        self
    }

    pub const fn with_density(mut self, density: Density) -> Self {
        self.density = density;
        self
    }

    /// Switches to the high-contrast palette matching this theme's light/dark polarity when
    /// `high_contrast` is `true`, or back to the standard palette when `false`.
    pub const fn with_high_contrast(mut self, high_contrast: bool) -> Self {
        self.pal = if high_contrast {
            Palette::high_contrast(self.pal.is_dark)
        } else {
            Palette::for_mode(self.pal.is_dark)
        };
        self
    }

    pub(crate) fn phone(&self) -> bool {
        self.density.is_touch()
    }

    /// Complete `egui::Style` (visuals, spacing, text styles, selection, and motion timing)
    /// configured cleanly for `density` (`Density::Compact`, `Density::Comfortable`/`Desktop`,
    /// or `Density::Touch`/`Phone`). Both Credits Desktop and Mobile can apply this directly
    /// instead of duplicating egui style setup.
    pub fn style(&self, density: Density) -> egui::Style {
        let mut style = egui::Style {
            visuals: self.visuals(),
            animation_time: motion::duration(motion::BASE, self.reduce_motion),
            ..Default::default()
        };

        match density {
            Density::Phone | Density::Touch => {
                style.spacing.item_spacing = Vec2::new(space::XS, space::XS);
                style.spacing.button_padding = Vec2::new(space::MD, space::MD);
                style.spacing.interact_size = Vec2::splat(density.min_target());
                style.spacing.icon_width = 22.0;
                style.spacing.icon_width_inner = 12.0;
                style.spacing.scroll.floating = true;
                style.spacing.scroll.bar_width = 4.0;
                style.spacing.combo_height = 320.0;
                style
                    .text_styles
                    .insert(TextStyle::Heading, TextRole::Title2.font());
                style
                    .text_styles
                    .insert(TextStyle::Body, TextRole::Body.font());
                style.text_styles.insert(
                    TextStyle::Button,
                    TextRole::Body.font_weighted(Weight::Semibold),
                );
                style
                    .text_styles
                    .insert(TextStyle::Monospace, crate::mono(TextRole::Subhead.size()));
                style
                    .text_styles
                    .insert(TextStyle::Small, TextRole::Caption.font());
            }
            Density::Desktop | Density::Comfortable => {
                style.spacing.item_spacing = Vec2::new(space::XS, space::XS);
                style.spacing.button_padding = Vec2::new(space::SM, 6.0);
                style.spacing.interact_size = Vec2::new(40.0, density.min_target());
                style.spacing.window_margin = Margin::same(space::LG as i8);
                style.spacing.menu_margin = Margin::same(space::XS as i8);
                style.spacing.combo_height = 320.0;
                style.spacing.scroll = egui::style::ScrollStyle::thin();
                style
                    .text_styles
                    .insert(TextStyle::Heading, TextRole::Headline.font());
                style.text_styles.insert(
                    TextStyle::Body,
                    FontId::new(TextRole::Subhead.size(), FontFamily::Proportional),
                );
                style.text_styles.insert(
                    TextStyle::Button,
                    TextRole::Subhead.font_weighted(Weight::Medium),
                );
                style
                    .text_styles
                    .insert(TextStyle::Monospace, crate::mono(13.0));
                style
                    .text_styles
                    .insert(TextStyle::Small, TextRole::Caption.font());
            }
            Density::Compact => {
                style.spacing.item_spacing = Vec2::new(space::XXS, space::XXS);
                style.spacing.button_padding = Vec2::new(space::XS, 4.0);
                style.spacing.interact_size = Vec2::splat(density.min_target());
                style.spacing.window_margin = Margin::same(space::MD as i8);
                style.spacing.menu_margin = Margin::same(space::XXS as i8);
                style.spacing.combo_height = 280.0;
                style.spacing.scroll = egui::style::ScrollStyle::thin();
                style.text_styles.insert(
                    TextStyle::Heading,
                    TextRole::Body.font_weighted(Weight::Semibold),
                );
                style.text_styles.insert(
                    TextStyle::Body,
                    FontId::new(TextRole::Subhead.size(), FontFamily::Proportional),
                );
                style.text_styles.insert(
                    TextStyle::Button,
                    FontId::new(13.0, Weight::Medium.family()),
                );
                style
                    .text_styles
                    .insert(TextStyle::Monospace, crate::mono(12.5));
                style
                    .text_styles
                    .insert(TextStyle::Small, TextRole::Caption.font());
            }
        }
        style
    }

    /// Applies [`Self::style`] for `self.density` to the matching egui theme slot in `ctx` and
    /// activates that theme polarity.
    pub fn apply(&self, ctx: &egui::Context) {
        let egui_theme = if self.pal.is_dark {
            egui::Theme::Dark
        } else {
            egui::Theme::Light
        };
        ctx.set_style_of(egui_theme, self.style(self.density));
        ctx.set_theme(egui_theme);
    }

    /// egui's own widgets (text edits, scroll bars, tooltips, menus, selection) in the Credits
    /// tokens. Apps start their style from this (or [`Self::style`]) and add density on top.
    pub fn visuals(&self) -> egui::Visuals {
        let pal = &self.pal;
        let mut v = if pal.is_dark {
            egui::Visuals::dark()
        } else {
            egui::Visuals::light()
        };
        v.panel_fill = pal.bg;
        v.window_fill = pal.surface_raised;
        v.window_stroke = Stroke::new(1.0_f32, pal.border);
        v.window_shadow = pal.sheet_shadow();
        v.popup_shadow = pal.sheet_shadow();
        v.window_corner_radius = CornerRadius::same(crate::radius::SHEET);
        v.menu_corner_radius = CornerRadius::same(crate::radius::CARD);
        v.extreme_bg_color = pal.surface_sunken;
        v.faint_bg_color = pal.surface_sunken;
        v.code_bg_color = pal.surface_sunken;
        v.hyperlink_color = pal.primary;
        v.warn_fg_color = pal.warning;
        v.error_fg_color = pal.danger;
        v.selection.bg_fill = pal
            .primary
            .gamma_multiply(if pal.is_dark { 0.45 } else { 0.25 });
        v.selection.stroke = Stroke::new(1.0_f32, pal.text);
        v.text_cursor.stroke = Stroke::new(2.0_f32, pal.primary);
        v.override_text_color = None;
        v.interact_cursor = Some(egui::CursorIcon::PointingHand);
        v.striped = false;
        let w = &mut v.widgets;
        let control = CornerRadius::same(crate::radius::CONTROL);
        for (state, fill, stroke) in [
            (&mut w.noninteractive, pal.surface, pal.border),
            (&mut w.inactive, pal.surface_sunken, pal.border_strong),
            (&mut w.hovered, pal.primary_soft, pal.primary),
            (&mut w.active, pal.primary_soft, pal.primary_hover),
            (&mut w.open, pal.primary_soft, pal.primary),
        ] {
            state.bg_fill = fill;
            state.weak_bg_fill = fill;
            state.bg_stroke = Stroke::new(1.0_f32, stroke);
            state.fg_stroke = Stroke::new(1.0_f32, pal.text);
            state.corner_radius = control;
            state.expansion = 0.0;
        }
        v
    }
}

/// Applies the matching [`TextRole::line_height`] onto a `LayoutJob`'s sections so line spacing
/// matches `docs/DESIGN.md` §3 instead of falling back to egui's default font metrics.
fn apply_role_line_height(job: &mut LayoutJob, font_size: f32) {
    if let Some(lh) = TextRole::line_height_for_size(font_size) {
        for section in &mut job.sections {
            section.format.line_height = Some(lh);
        }
    }
}

/// Lays `text` out on one line, cut with "…" if it's wider than `max_width`, preserving
/// [`TextRole::line_height`] for design-system font sizes.
pub(crate) fn line(
    ui: &Ui,
    text: impl Into<String>,
    font: FontId,
    color: Color32,
    max_width: f32,
) -> Arc<Galley> {
    let font_size = font.size;
    let mut job = LayoutJob::simple_singleline(text.into(), font, color);
    apply_role_line_height(&mut job, font_size);
    job.wrap = TextWrapping {
        max_width,
        max_rows: 1,
        break_anywhere: true,
        overflow_character: Some('…'),
    };
    ui.fonts(|f| f.layout_job(job))
}

/// Lays `text` out across at most `max_rows` lines, ellipsizing on the last row if needed.
pub(crate) fn line_multiline(
    ui: &Ui,
    text: impl Into<String>,
    font: FontId,
    color: Color32,
    max_width: f32,
    max_rows: usize,
) -> Arc<Galley> {
    let font_size = font.size;
    let mut job = LayoutJob::simple(text.into(), font, color, max_width);
    apply_role_line_height(&mut job, font_size);
    job.wrap = TextWrapping {
        max_width,
        max_rows: max_rows.max(1),
        break_anywhere: false,
        overflow_character: Some('…'),
    };
    ui.fonts(|f| f.layout_job(job))
}

/// Lays `text` out wrapped to `width`, centred or left-aligned, preserving
/// [`TextRole::line_height`] for design-system font sizes.
pub(crate) fn wrapped(
    ui: &Ui,
    text: impl Into<String>,
    font: FontId,
    color: Color32,
    width: f32,
    centred: bool,
) -> Arc<Galley> {
    let font_size = font.size;
    let mut job = LayoutJob::simple(text.into(), font, color, width);
    apply_role_line_height(&mut job, font_size);
    if centred {
        job.halign = egui::Align::Center;
    }
    ui.fonts(|f| f.layout_job(job))
}

/// The y of a galley's first baseline, relative to its top.
pub(crate) fn baseline(g: &Galley) -> f32 {
    g.rows
        .first()
        .and_then(|r| r.glyphs.first())
        .map_or(g.size().y * 0.8, |gl| gl.pos.y)
}

/// The keyboard focus ring: 2 px of `primary` just outside the control.
pub(crate) fn focus_ring(painter: &Painter, pal: &Palette, rect: Rect, radius: u8) {
    painter.rect_stroke(
        rect.expand(2.0),
        CornerRadius::same(radius.saturating_add(2)),
        Stroke::new(2.0_f32, pal.primary),
        StrokeKind::Outside,
    );
}

/// High-contrast keyboard focus ring for controls placed on the brand gradient: a crisp 2 px
/// white (`#ffffff`) outline backed by a subtle 1 px dark halo (`#06162a`) so focus contrast
/// stays ≥ 4.5:1 everywhere on the teal-to-blue gradient.
pub(crate) fn focus_ring_on_gradient(painter: &Painter, rect: Rect, radius: u8) {
    let outer = rect.expand(2.0);
    let r = radius.saturating_add(2);
    // Dark outer halo framing the white ring for unmistakable focus visibility.
    painter.rect_stroke(
        outer.expand(1.5),
        CornerRadius::same(r.saturating_add(2)),
        Stroke::new(1.5_f32, Color32::from_rgba_unmultiplied(6, 22, 42, 200)),
        StrokeKind::Outside,
    );
    painter.rect_stroke(
        outer,
        CornerRadius::same(r),
        Stroke::new(2.0_f32, crate::ON_GRADIENT),
        StrokeKind::Outside,
    );
}

/// Pointer cursor and focus ring for a clickable response.
pub(crate) fn interact_feedback(ui: &Ui, resp: &Response, pal: &Palette, rect: Rect, radius: u8) {
    if resp.hovered() && resp.sense.senses_click() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    if resp.has_focus() {
        focus_ring(ui.painter(), pal, rect, radius);
    }
}
