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
// :=========--------#####-----------------#####--------=========:  AGPL-3.0-only                 //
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

//! Progress indicators shared by Credits Desktop and Mobile: [`ProgressBar`] (determinate and
//! indeterminate) and [`Spinner`] (signing / zero-knowledge proving feedback).

use std::time::Duration;

use egui::{
    CornerRadius, Pos2, Rect, Response, Sense, Shape, Stroke, StrokeKind, Ui, Vec2, WidgetInfo,
    WidgetType,
};

use super::Theme;
use crate::{TextRole, Tone, space};

/// Repaint interval for indeterminate progress and spinners (~30 FPS).
const PROGRESS_REPAINT: Duration = Duration::from_millis(33);

// ---------------------------------------------------------------------------------------------
// ProgressBar
// ---------------------------------------------------------------------------------------------

/// A determinate or indeterminate progress bar in design-system tokens.
///
/// Always carries an accessible label (`WidgetType::ProgressIndicator`) and optionally renders
/// the words underneath so progress never relies on colour or length alone (WCAG 1.4.1).
#[must_use]
#[derive(Clone, Copy, Debug)]
pub struct ProgressBar<'a> {
    fraction: Option<f32>,
    label: &'a str,
    tone: Tone,
    height: f32,
    show_label: bool,
}

impl<'a> ProgressBar<'a> {
    /// A determinate bar at `fraction` (`0.0..=1.0`) described in words by `label`.
    pub fn new(fraction: f32, label: &'a str) -> Self {
        Self {
            fraction: Some(fraction),
            label,
            tone: Tone::Info,
            height: 8.0,
            show_label: false,
        }
    }

    /// An indeterminate activity bar described by `label`.
    pub fn indeterminate(label: &'a str) -> Self {
        Self {
            fraction: None,
            label,
            tone: Tone::Info,
            height: 8.0,
            show_label: false,
        }
    }

    pub fn tone(mut self, tone: Tone) -> Self {
        self.tone = tone;
        self
    }

    pub fn height(mut self, height: f32) -> Self {
        self.height = height.max(4.0);
        self
    }

    /// Renders `label` as a `Caption` directly below the track.
    pub fn show_label(mut self, show: bool) -> Self {
        self.show_label = show;
        self
    }

    pub fn show(self, ui: &mut Ui, theme: &Theme) -> Response {
        let pal = &theme.pal;
        let (fg, _) = pal.tone(self.tone);
        let fill_color = if self.tone == Tone::Neutral {
            pal.primary
        } else {
            fg
        };
        let radius = (self.height / 2.0).round().clamp(2.0, 255.0) as u8;
        let cr = CornerRadius::same(radius);

        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = space::XXS;
            let w = ui.available_width().max(16.0);
            let (rect, resp) = ui.allocate_exact_size(Vec2::new(w, self.height), Sense::hover());
            let p = ui.painter();
            p.rect_filled(rect, cr, pal.surface_sunken);
            p.rect_stroke(
                rect,
                cr,
                Stroke::new(1.0_f32, pal.border),
                StrokeKind::Inside,
            );

            match self.fraction {
                Some(raw) => {
                    let f = if raw.is_finite() {
                        raw.clamp(0.0, 1.0)
                    } else {
                        0.0
                    };
                    if f > 0.0 {
                        let fill_w = (rect.width() * f).max(self.height).min(rect.width());
                        let fill = Rect::from_min_size(rect.min, Vec2::new(fill_w, rect.height()));
                        p.rect_filled(fill, cr, fill_color);
                    }
                }
                None => {
                    let seg_w = (rect.width() * 0.32)
                        .max(self.height * 2.0)
                        .min(rect.width());
                    let x = if theme.reduce_motion {
                        // Static centred indicator with zero repaints.
                        rect.center().x - seg_w / 2.0
                    } else {
                        let t = ui.input(|i| i.time) as f32;
                        ui.ctx().request_repaint_after(PROGRESS_REPAINT);
                        let phase = ((t * 0.75) % 1.0 + 1.0) % 1.0;
                        let travel = (rect.width() - seg_w).max(0.0);
                        // Smooth ease-in-out ping-pong along the track.
                        let tri = if phase < 0.5 {
                            phase * 2.0
                        } else {
                            (1.0 - phase) * 2.0
                        };
                        let eased = tri * tri * (3.0 - 2.0 * tri);
                        rect.left() + travel * eased
                    };
                    let fill = Rect::from_min_size(
                        Pos2::new(x, rect.top()),
                        Vec2::new(seg_w, rect.height()),
                    );
                    p.rect_filled(fill, cr, fill_color);
                }
            }

            let label = self.label.to_owned();
            resp.widget_info(|| WidgetInfo::labeled(WidgetType::ProgressIndicator, true, &label));

            if self.show_label && !self.label.is_empty() {
                ui.label(TextRole::Caption.text(self.label).color(pal.text_muted));
            }
            resp
        })
        .inner
    }
}

// ---------------------------------------------------------------------------------------------
// Spinner
// ---------------------------------------------------------------------------------------------

/// A lightweight vector activity spinner for signing, proving, and network sync states.
///
/// Repaints are throttled to ~30 FPS (`33 ms`). When `theme.reduce_motion` is active, it renders
/// a crisp static partial-arc indicator with **zero** repaints.
#[must_use]
#[derive(Clone, Copy, Debug)]
pub struct Spinner<'a> {
    label: &'a str,
    size: f32,
    tone: Tone,
    show_label: bool,
}

impl<'a> Spinner<'a> {
    /// Creates a spinner with accessible status text `label` (shown inline beside the arc).
    pub fn new(label: &'a str) -> Self {
        Self {
            label,
            size: 20.0,
            tone: Tone::Info,
            show_label: true,
        }
    }

    pub fn size(mut self, size: f32) -> Self {
        self.size = size.clamp(12.0, 64.0);
        self
    }

    pub fn tone(mut self, tone: Tone) -> Self {
        self.tone = tone;
        self
    }

    /// Draws only the circular indicator (still keeping `label` as its AccessKit name).
    pub fn icon_only(mut self) -> Self {
        self.show_label = false;
        self
    }

    pub fn show(self, ui: &mut Ui, theme: &Theme) -> Response {
        let pal = &theme.pal;
        let (fg, _) = pal.tone(self.tone);
        let accent = if self.tone == Tone::Neutral {
            pal.primary
        } else {
            fg
        };

        let paint_arc = |ui: &mut Ui| -> Response {
            let (rect, resp) = ui.allocate_exact_size(Vec2::splat(self.size), Sense::hover());
            let c = rect.center();
            let stroke_w = (self.size * 0.13).clamp(2.0, 4.0);
            let r = (self.size - stroke_w) / 2.0;
            let p = ui.painter();

            // Subtle background ring so the spinner reads clearly in both light and dark modes.
            p.circle_stroke(c, r, Stroke::new(stroke_w, pal.border));

            let start_angle = if theme.reduce_motion {
                -std::f32::consts::FRAC_PI_2
            } else {
                let t = ui.input(|i| i.time) as f32;
                ui.ctx().request_repaint_after(PROGRESS_REPAINT);
                t * std::f32::consts::TAU * 0.9 - std::f32::consts::FRAC_PI_2
            };
            let sweep = if theme.reduce_motion {
                std::f32::consts::PI * 1.25
            } else {
                std::f32::consts::PI * 1.4
            };
            const SEGMENTS: usize = 24;
            let pts: Vec<Pos2> = (0..=SEGMENTS)
                .map(|i| {
                    let a = start_angle + sweep * (i as f32 / SEGMENTS as f32);
                    Pos2::new(c.x + a.cos() * r, c.y + a.sin() * r)
                })
                .collect();
            p.add(Shape::line(pts, Stroke::new(stroke_w, accent)));

            let label = self.label.to_owned();
            resp.widget_info(|| WidgetInfo::labeled(WidgetType::ProgressIndicator, true, &label));
            resp
        };

        if self.show_label && !self.label.is_empty() {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = space::XS;
                let r = paint_arc(ui);
                ui.label(TextRole::Subhead.text(self.label).color(pal.text_muted));
                r
            })
            .inner
        } else {
            paint_arc(ui)
        }
    }
}
