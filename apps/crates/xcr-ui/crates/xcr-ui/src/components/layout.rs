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

//! Shared structural primitives: [`Divider`] and [`KeyValueRow`].

use egui::{Color32, Pos2, Response, Sense, Stroke, Ui, Vec2, WidgetInfo, WidgetType};

use super::{Theme, line};
use crate::{TextRole, Tone, Weight, sanitize_display, space};

// ---------------------------------------------------------------------------------------------
// Divider
// ---------------------------------------------------------------------------------------------

/// A crisp 1 px hairline separating groups inside cards, lists, and review sheets.
#[must_use]
#[derive(Clone, Copy, Debug)]
pub struct Divider {
    indent: f32,
    spacing: f32,
}

impl Default for Divider {
    fn default() -> Self {
        Self::new()
    }
}

impl Divider {
    pub const fn new() -> Self {
        Self {
            indent: 0.0,
            spacing: space::XS,
        }
    }

    /// Indents the start of the hairline (e.g. past a leading list avatar).
    pub const fn indent(mut self, indent: f32) -> Self {
        self.indent = indent;
        self
    }

    /// Vertical space placed above and below the hairline (default `space::XS` = 8 pt).
    pub const fn spacing(mut self, spacing: f32) -> Self {
        self.spacing = spacing;
        self
    }

    pub fn show(self, ui: &mut Ui, theme: &Theme) -> Response {
        if self.spacing > 0.0 {
            ui.add_space(self.spacing);
        }
        let w = ui.available_width().max(1.0);
        let (rect, resp) = ui.allocate_exact_size(Vec2::new(w, 1.0), Sense::hover());
        let left = (rect.left() + self.indent.max(0.0)).min(rect.right());
        ui.painter().line_segment(
            [Pos2::new(left, rect.center().y), rect.right_center()],
            Stroke::new(1.0_f32, theme.pal.border),
        );
        if self.spacing > 0.0 {
            ui.add_space(self.spacing);
        }
        resp
    }
}

/// Convenience helper drawing a standard full-width [`Divider`].
pub fn divider(ui: &mut Ui, theme: &Theme) -> Response {
    Divider::new().show(ui, theme)
}

/// Convenience helper drawing a flush list-row divider indented past a leading avatar.
pub fn row_divider(ui: &mut Ui, theme: &Theme, indent: f32) -> Response {
    Divider::new().indent(indent).spacing(0.0).show(ui, theme)
}

// ---------------------------------------------------------------------------------------------
// KeyValueRow
// ---------------------------------------------------------------------------------------------

/// A review or summary key/value row with tabular numerals (`CreditsInter`), BiDi sanitization,
/// truncation protection on narrow viewports, and an accessible `"{key}: {value}"` label.
#[must_use]
#[derive(Clone, Copy, Debug)]
pub struct KeyValueRow<'a> {
    key: &'a str,
    value: &'a str,
    value_color: Option<Color32>,
    tone: Option<Tone>,
    bold: bool,
    mono: bool,
}

impl<'a> KeyValueRow<'a> {
    pub fn new(key: &'a str, value: &'a str) -> Self {
        Self {
            key,
            value,
            value_color: None,
            tone: None,
            bold: false,
            mono: false,
        }
    }

    /// Overrides the value's text colour.
    pub fn value_color(mut self, color: Color32) -> Self {
        self.value_color = Some(color);
        self
    }

    /// Colours the value with a semantic [`Tone`].
    pub fn tone(mut self, tone: Tone) -> Self {
        self.tone = Some(tone);
        self
    }

    /// Emphasizes the row (e.g. a transaction `"Total"` line).
    pub fn bold(mut self) -> Self {
        self.bold = true;
        self
    }

    /// Renders the value in JetBrains Mono (hashes, addresses, transaction IDs).
    pub fn mono(mut self) -> Self {
        self.mono = true;
        self
    }

    pub fn show(self, ui: &mut Ui, theme: &Theme) -> Response {
        let pal = &theme.pal;
        let key_clean = sanitize_display(self.key);
        let val_clean = sanitize_display(self.value);
        let avail = ui.available_width().max(1.0);
        let gap = space::SM;

        let (key_font, key_color) = if self.bold {
            (TextRole::Headline.font_weighted(Weight::Semibold), pal.text)
        } else {
            (TextRole::Subhead.font(), pal.text_muted)
        };
        let val_color = self.value_color.unwrap_or_else(|| match self.tone {
            Some(Tone::Neutral) | None => pal.text,
            Some(t) => pal.tone(t).0,
        });
        let val_font = if self.mono {
            crate::mono(if self.bold { 14.0 } else { 13.0 })
        } else if self.bold {
            TextRole::Headline.font_weighted(Weight::Semibold)
        } else {
            TextRole::Subhead.font_weighted(Weight::Medium)
        };

        // Measure the key first (clamped to 48% of width so values never starve), then give
        // the value all remaining width minus gap.
        let max_key_w = (avail * 0.48).max(32.0);
        let key_g = line(ui, &key_clean, key_font, key_color, max_key_w);
        let max_val_w = (avail - key_g.size().x - gap).max(32.0);
        let val_g = line(ui, &val_clean, val_font, val_color, max_val_w);

        let h = key_g.size().y.max(val_g.size().y).max(24.0);
        let (rect, resp) = ui.allocate_exact_size(Vec2::new(avail, h), Sense::hover());
        if ui.is_rect_visible(rect) {
            let p = ui.painter_at(rect);
            let key_pos = Pos2::new(rect.left(), rect.center().y - key_g.size().y / 2.0);
            let val_pos = Pos2::new(
                (rect.right() - val_g.size().x).max(rect.left() + key_g.size().x + gap),
                rect.center().y - val_g.size().y / 2.0,
            );
            p.galley(key_pos, key_g, key_color);
            p.galley(val_pos, val_g, val_color);
        }

        let accessible = format!("{key_clean}: {val_clean}");
        resp.widget_info(|| WidgetInfo::labeled(WidgetType::Label, true, &accessible));
        resp
    }
}
