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

//! Accessible toggle [`Switch`] primitive shared by Credits Desktop and Credits Mobile.

use egui::{
    Align, Color32, CornerRadius, Key, Layout, Modifiers, Pos2, Rect, Response, Sense, Stroke,
    StrokeKind, Ui, Vec2, WidgetInfo, WidgetType,
};

use super::{Theme, focus_ring, wrapped};
use crate::{TextRole, Weight, lerp, motion, radius, space};

/// Minimum hit target for [`Switch`] so pointer and touch toggles always meet ≥ 44 pt WCAG
/// 2.5.8 / mobile touch guidelines.
const SWITCH_MIN_HIT: f32 = 44.0;

/// An accessible on/off toggle switch with a 44 pt+ hit target, keyboard `Space`/`Enter`
/// activation, focus ring, smooth [`motion::FAST`] animation (honouring `reduce_motion`),
/// and AccessKit switch/checked semantics.
#[must_use]
pub struct Switch<'a> {
    on: &'a mut bool,
    label: &'a str,
    detail: Option<&'a str>,
    enabled: bool,
    id_salt: Option<egui::Id>,
}

impl<'a> Switch<'a> {
    /// Creates a switch controlling `on` with accessible name `label`.
    pub fn new(on: &'a mut bool, label: &'a str) -> Self {
        Self {
            on,
            label,
            detail: None,
            enabled: true,
            id_salt: None,
        }
    }

    /// Secondary description rendered under the title when drawn via [`Self::show_row`].
    pub fn detail(mut self, detail: &'a str) -> Self {
        self.detail = Some(detail);
        self
    }

    /// Disables interaction when `false`.
    pub fn enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    /// Disambiguates two switches with the same label in the same container.
    pub fn id_salt(mut self, salt: impl std::hash::Hash) -> Self {
        self.id_salt = Some(egui::Id::new(salt));
        self
    }

    /// Draws the switch control alone (useful when the caller arranges its own row).
    /// `response.changed()` is `true` on the frame the value flips.
    pub fn show(self, ui: &mut Ui, theme: &Theme) -> Response {
        let pal = &theme.pal;
        let track_size = if theme.phone() {
            Vec2::new(52.0, 32.0)
        } else {
            Vec2::new(44.0, 24.0)
        };
        let hit_size = Vec2::new(
            track_size.x.max(SWITCH_MIN_HIT),
            theme.density.min_target().max(SWITCH_MIN_HIT),
        );
        let sense = if self.enabled {
            Sense::click()
        } else {
            Sense::hover()
        };
        let id = match self.id_salt {
            Some(salt) => ui.make_persistent_id(("xcr-switch", self.label, salt)),
            None => ui.make_persistent_id(("xcr-switch", self.label)),
        };
        let (rect, _) = ui.allocate_exact_size(hit_size, Sense::hover());
        let mut resp = ui.interact(rect, id, sense);

        let key_toggled = self.enabled
            && resp.has_focus()
            && ui.input_mut(|inp| {
                inp.consume_key(Modifiers::NONE, Key::Space)
                    || inp.consume_key(Modifiers::NONE, Key::Enter)
            });
        if self.enabled && (resp.clicked() || key_toggled) {
            *self.on = !*self.on;
            resp.mark_changed();
        }

        let state = *self.on;
        let name = self.label.to_owned();
        resp.widget_info(|| WidgetInfo::selected(WidgetType::Checkbox, self.enabled, state, &name));
        let enabled = self.enabled;
        ui.ctx().accesskit_node_builder(resp.id, |node| {
            node.set_role(egui::accesskit::Role::Switch);
            node.set_label(name.clone());
            node.set_toggled(if state {
                egui::accesskit::Toggled::True
            } else {
                egui::accesskit::Toggled::False
            });
            if !enabled {
                node.set_disabled();
            }
        });

        if ui.is_rect_visible(rect) {
            let track = Rect::from_center_size(rect.center(), track_size);
            let dur = motion::duration(motion::FAST, theme.reduce_motion);
            let t = ui
                .ctx()
                .animate_bool_with_time(resp.id.with("state"), state, dur);
            let off_fill = if self.enabled {
                pal.border_strong
            } else {
                pal.surface_sunken
            };
            let on_fill = if self.enabled {
                pal.primary
            } else {
                pal.border_strong
            };
            let fill = lerp(off_fill, on_fill, t);
            let p = ui.painter();
            p.rect_filled(track, CornerRadius::same(radius::PILL), fill);
            if !self.enabled {
                p.rect_stroke(
                    track,
                    CornerRadius::same(radius::PILL),
                    Stroke::new(1.0_f32, pal.border),
                    StrokeKind::Inside,
                );
            }
            let knob_r = (track_size.y - 6.0) / 2.0;
            let inset = knob_r + 3.0;
            let knob_x = egui::lerp(track.left() + inset..=track.right() - inset, t);
            let knob_color = if pal.is_dark && t > 0.5 {
                pal.on_primary
            } else {
                Color32::WHITE
            };
            p.circle_filled(Pos2::new(knob_x, track.center().y), knob_r, knob_color);
            if self.enabled && resp.hovered() {
                ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
            }
            if resp.has_focus() {
                focus_ring(p, pal, track, radius::PILL);
            }
        }
        resp
    }

    /// Draws a full settings row: title + optional detail on the left, and the switch on the
    /// right. The title is painted visually while the switch carries it as its AccessKit name,
    /// avoiding duplicate screen-reader announcements.
    pub fn show_row(self, ui: &mut Ui, theme: &Theme) -> Response {
        let pal = &theme.pal;
        let title = self.label;
        let detail = self.detail;
        let mut resp = None;
        let switch_reserve = if theme.phone() { 64.0 } else { 56.0 };
        ui.horizontal(|ui| {
            let text_w = (ui.available_width() - switch_reserve).max(80.0);
            ui.allocate_ui_with_layout(
                Vec2::new(text_w, 0.0),
                Layout::top_down(Align::Min),
                |ui| {
                    ui.set_max_width(text_w);
                    ui.spacing_mut().item_spacing.y = 2.0;
                    let g = wrapped(
                        ui,
                        title,
                        TextRole::Body.font_weighted(Weight::Medium),
                        pal.text,
                        text_w,
                        false,
                    );
                    let (r, _) = ui.allocate_exact_size(g.size(), Sense::hover());
                    ui.painter().galley(r.min, g, pal.text);
                    if let Some(d) = detail
                        && !d.is_empty()
                    {
                        let dg = wrapped(
                            ui,
                            d,
                            TextRole::Subhead.font(),
                            pal.text_muted,
                            text_w,
                            false,
                        );
                        let (dr, _) = ui.allocate_exact_size(dg.size(), Sense::hover());
                        ui.painter().galley(dr.min, dg, pal.text_muted);
                    }
                },
            );
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.spacing_mut().item_spacing.x = space::XS;
                resp = Some(self.show(ui, theme));
            });
        });
        resp.expect("switch rendered")
    }
}
