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

//! Overlay shells and notification stack shared by Credits Desktop and Mobile:
//! - [`Modal`]: centred dialog over a backdrop scrim with `Esc` dismiss and close button.
//! - [`BottomSheet`]: phone/responsive bottom sheet over a scrim with drag handle and safe `f32`
//!   bottom inset handling (never truncating keyboard/IME insets via `as i8`).
//! - [`ToastHost`]: accessible toast stack with hover/focus pause, dismiss control, and polite
//!   live-region announcements.

use std::time::Duration;

use egui::{
    Align, Align2, Area, CornerRadius, Id, Key, Layout, Margin, Modifiers, Order, Sense, Ui, Vec2,
    WidgetInfo, WidgetType,
};

use super::Theme;
use super::controls::{icon_button, icon_button_coloured, link_button};
use super::feedback::toast_colours;
use super::review::sheet_handle;
use crate::{Icon, TextRole, Toast, Tone, motion, radius, space};

// ---------------------------------------------------------------------------------------------
// Modal
// ---------------------------------------------------------------------------------------------

/// Result of drawing a [`Modal`].
pub struct ModalResponse<R> {
    pub inner: R,
    /// `true` when the user dismissed the modal via `Esc`, scrim click, or the close button.
    pub dismissed: bool,
}

/// Centred modal dialog shell with backdrop scrim, `Esc` dismiss, optional title + close button,
/// and smooth scrim fade (honouring `theme.reduce_motion`).
#[must_use]
pub struct Modal<'a> {
    id: Id,
    title: Option<&'a str>,
    max_width: f32,
    dismiss_on_scrim: bool,
    dismiss_on_esc: bool,
    show_close: bool,
}

impl<'a> Modal<'a> {
    pub fn new(id: impl std::hash::Hash) -> Self {
        Self {
            id: Id::new(("xcr-modal", id)),
            title: None,
            max_width: 520.0,
            dismiss_on_scrim: true,
            dismiss_on_esc: true,
            show_close: true,
        }
    }

    pub fn title(mut self, title: &'a str) -> Self {
        self.title = Some(title);
        self
    }

    pub fn max_width(mut self, width: f32) -> Self {
        self.max_width = width.max(240.0);
        self
    }

    pub fn dismiss_on_scrim(mut self, dismiss: bool) -> Self {
        self.dismiss_on_scrim = dismiss;
        self
    }

    pub fn dismiss_on_esc(mut self, dismiss: bool) -> Self {
        self.dismiss_on_esc = dismiss;
        self
    }

    pub fn show_close(mut self, show: bool) -> Self {
        self.show_close = show;
        self
    }

    pub fn show<R>(
        self,
        ctx: &egui::Context,
        theme: &Theme,
        add: impl FnOnce(&mut Ui) -> R,
    ) -> ModalResponse<R> {
        let pal = &theme.pal;
        let screen = ctx.screen_rect();
        let mut dismissed =
            self.dismiss_on_esc && ctx.input_mut(|i| i.consume_key(Modifiers::NONE, Key::Escape));

        let dur = motion::duration(motion::FAST, theme.reduce_motion);
        let alpha = ctx.animate_bool_with_time(self.id.with("scrim"), true, dur);

        // Backdrop scrim blocks pointer events to content underneath.
        Area::new(self.id.with("backdrop"))
            .order(Order::Foreground)
            .fixed_pos(screen.min)
            .show(ctx, |ui| {
                let (rect, resp) = ui.allocate_exact_size(screen.size(), Sense::click());
                ui.painter()
                    .rect_filled(rect, CornerRadius::ZERO, pal.scrim.gamma_multiply(alpha));
                if self.dismiss_on_scrim && resp.clicked() {
                    dismissed = true;
                }
            });

        let width = (screen.width() - 2.0 * space::MD)
            .min(self.max_width)
            .max(220.0);
        let inner_w = (width - 2.0 * space::LG).max(180.0);

        let area_resp = Area::new(self.id)
            .order(Order::Tooltip)
            .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
            .show(ctx, |ui| {
                pal.sheet()
                    .show(ui, |ui| {
                        ui.set_width(inner_w);
                        if self.title.is_some() || self.show_close {
                            ui.horizontal(|ui| {
                                if let Some(t) = self.title {
                                    ui.label(TextRole::Title2.text(t).color(pal.text));
                                }
                                if self.show_close {
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        if icon_button(ui, theme, Icon::Close).clicked() {
                                            dismissed = true;
                                        }
                                    });
                                }
                            });
                            ui.add_space(space::SM);
                        }
                        add(ui)
                    })
                    .inner
            });

        if let Some(t) = self.title {
            let title = t.to_owned();
            area_resp
                .response
                .widget_info(|| WidgetInfo::labeled(WidgetType::Window, true, &title));
            ctx.accesskit_node_builder(area_resp.response.id, |node| {
                node.set_role(egui::accesskit::Role::Dialog);
                node.set_label(title.clone());
            });
        }

        ModalResponse {
            inner: area_resp.inner,
            dismissed,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// BottomSheet
// ---------------------------------------------------------------------------------------------

/// Result of drawing a [`BottomSheet`].
pub struct BottomSheetResponse<R> {
    pub inner: R,
    /// `true` when the user dismissed the sheet via `Esc`, scrim tap, or the close button.
    pub dismissed: bool,
}

/// Bottom-anchored sheet over a backdrop scrim, with drag handle, `Esc`/scrim dismiss, and
/// full `f32` bottom-inset support (safe for ~320 pt mobile keyboards without `i8` overflow).
#[must_use]
pub struct BottomSheet<'a> {
    id: Id,
    title: Option<&'a str>,
    max_width: f32,
    bottom_inset: f32,
    dismiss_on_scrim: bool,
    dismiss_on_esc: bool,
    show_close: bool,
}

impl<'a> BottomSheet<'a> {
    pub fn new(id: impl std::hash::Hash) -> Self {
        Self {
            id: Id::new(("xcr-sheet", id)),
            title: None,
            max_width: 560.0,
            bottom_inset: 0.0,
            dismiss_on_scrim: true,
            dismiss_on_esc: true,
            show_close: false,
        }
    }

    pub fn title(mut self, title: &'a str) -> Self {
        self.title = Some(title);
        self
    }

    pub fn max_width(mut self, width: f32) -> Self {
        self.max_width = width.max(240.0);
        self
    }

    /// Safe-area or software-keyboard bottom inset in logical points (`f32`, never truncated).
    pub fn bottom_inset(mut self, inset: f32) -> Self {
        self.bottom_inset = inset.max(0.0);
        self
    }

    pub fn dismiss_on_scrim(mut self, dismiss: bool) -> Self {
        self.dismiss_on_scrim = dismiss;
        self
    }

    pub fn dismiss_on_esc(mut self, dismiss: bool) -> Self {
        self.dismiss_on_esc = dismiss;
        self
    }

    pub fn show_close(mut self, show: bool) -> Self {
        self.show_close = show;
        self
    }

    pub fn show<R>(
        self,
        ctx: &egui::Context,
        theme: &Theme,
        add: impl FnOnce(&mut Ui) -> R,
    ) -> BottomSheetResponse<R> {
        let pal = &theme.pal;
        let screen = ctx.screen_rect();
        let mut dismissed =
            self.dismiss_on_esc && ctx.input_mut(|i| i.consume_key(Modifiers::NONE, Key::Escape));

        let dur = motion::duration(motion::SLOW, theme.reduce_motion);
        let t = ctx.animate_bool_with_time(self.id.with("open"), true, dur);

        Area::new(self.id.with("backdrop"))
            .order(Order::Foreground)
            .fixed_pos(screen.min)
            .show(ctx, |ui| {
                let (rect, resp) = ui.allocate_exact_size(screen.size(), Sense::click());
                ui.painter()
                    .rect_filled(rect, CornerRadius::ZERO, pal.scrim.gamma_multiply(t));
                if self.dismiss_on_scrim && resp.clicked() {
                    dismissed = true;
                }
            });

        let width = screen.width().min(self.max_width).max(220.0);
        let inner_w = (width - 2.0 * space::LG).max(180.0);
        let slide_y = if theme.reduce_motion {
            0.0
        } else {
            (1.0 - t) * 280.0
        };

        // Keep frame bottom margin a small constant i8, and apply the full f32 `bottom_inset`
        // via `ui.add_space` so large keyboard insets (e.g. 320 pt) never overflow i8!
        let frame = pal
            .sheet()
            .corner_radius(CornerRadius {
                nw: radius::SHEET,
                ne: radius::SHEET,
                sw: 0,
                se: 0,
            })
            .inner_margin(Margin {
                left: space::LG as i8,
                right: space::LG as i8,
                top: space::XS as i8,
                bottom: space::MD as i8,
            });

        let area_resp = Area::new(self.id)
            .order(Order::Tooltip)
            .anchor(Align2::CENTER_BOTTOM, Vec2::new(0.0, slide_y))
            .show(ctx, |ui| {
                frame
                    .show(ui, |ui| {
                        ui.set_width(inner_w);
                        sheet_handle(ui, theme);
                        if self.title.is_some() || self.show_close {
                            ui.horizontal(|ui| {
                                if let Some(title) = self.title {
                                    ui.label(TextRole::Title2.text(title).color(pal.text));
                                }
                                if self.show_close {
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        if icon_button(ui, theme, Icon::Close).clicked() {
                                            dismissed = true;
                                        }
                                    });
                                }
                            });
                            ui.add_space(space::XS);
                        }
                        let out = add(ui);
                        if self.bottom_inset > 0.0 {
                            ui.add_space(self.bottom_inset);
                        }
                        out
                    })
                    .inner
            });

        if let Some(title) = self.title {
            let label = title.to_owned();
            area_resp
                .response
                .widget_info(|| WidgetInfo::labeled(WidgetType::Window, true, &label));
            ctx.accesskit_node_builder(area_resp.response.id, |node| {
                node.set_role(egui::accesskit::Role::Dialog);
                node.set_label(label.clone());
            });
        }

        BottomSheetResponse {
            inner: area_resp.inner,
            dismissed,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// ToastHost
// ---------------------------------------------------------------------------------------------

/// One queued notification in [`ToastHost`].
#[derive(Clone, Debug)]
pub struct ToastMessage {
    pub id: u64,
    pub tone: Tone,
    pub text: String,
    pub action: Option<String>,
    pub remaining_secs: f32,
}

/// Accessible toast stack with hover/focus timer pause (WCAG 2.2.1), explicit dismiss control,
/// polite AccessKit live-region status announcements, and bounded stack size.
#[derive(Clone, Debug)]
pub struct ToastHost {
    next_id: u64,
    max_visible: usize,
    items: Vec<ToastMessage>,
}

impl Default for ToastHost {
    fn default() -> Self {
        Self::new()
    }
}

impl ToastHost {
    pub fn new() -> Self {
        Self {
            next_id: 1,
            max_visible: 3,
            items: Vec::new(),
        }
    }

    /// Maximum simultaneous toasts shown at once (default `3`).
    pub fn max_visible(mut self, max: usize) -> Self {
        self.max_visible = max.max(1);
        self
    }

    /// Enqueues a neutral toast for [`Toast::DURATION`] seconds. Returns its ID.
    pub fn push(&mut self, text: impl Into<String>) -> u64 {
        self.push_full(Tone::Neutral, text, None, Toast::DURATION)
    }

    /// Enqueues a toast with an action button (e.g. `"Undo"`). Returns its ID.
    pub fn push_with_action(&mut self, text: impl Into<String>, action: impl Into<String>) -> u64 {
        self.push_full(Tone::Neutral, text, Some(action.into()), Toast::DURATION)
    }

    /// Enqueues a toast with a specific [`Tone`], optional action, and custom duration.
    pub fn push_full(
        &mut self,
        tone: Tone,
        text: impl Into<String>,
        action: Option<String>,
        duration_secs: f32,
    ) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        self.items.push(ToastMessage {
            id,
            tone,
            text: text.into(),
            action,
            remaining_secs: duration_secs.max(0.5),
        });
        while self.items.len() > self.max_visible {
            self.items.remove(0);
        }
        id
    }

    pub fn dismiss(&mut self, id: u64) {
        self.items.retain(|t| t.id != id);
    }

    pub fn clear(&mut self) {
        self.items.clear();
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// Current active toasts (oldest first).
    pub fn items(&self) -> &[ToastMessage] {
        &self.items
    }

    /// Renders the toast stack anchored above the bottom edge (`bottom_offset` clears tab bars
    /// or safe-area insets). Returns the ID of a toast whose action button was clicked this frame.
    pub fn show(&mut self, ctx: &egui::Context, theme: &Theme, bottom_offset: f32) -> Option<u64> {
        if self.items.is_empty() {
            return None;
        }
        let max_w = (ctx.screen_rect().width() - 2.0 * space::MD).clamp(220.0, 440.0);
        Area::new(Id::new("xcr-toast-host"))
            .order(Order::Tooltip)
            .anchor(
                Align2::CENTER_BOTTOM,
                Vec2::new(0.0, -(bottom_offset + space::MD)),
            )
            .show(ctx, |ui| {
                ui.set_width(max_w);
                self.show_in(ui, theme)
            })
            .inner
    }

    /// Renders the toast stack inline inside `ui` (useful for tests or custom anchoring).
    /// Returns the ID of a toast whose action button was clicked this frame.
    pub fn show_in(&mut self, ui: &mut Ui, theme: &Theme) -> Option<u64> {
        if self.items.is_empty() {
            return None;
        }
        let pal = &theme.pal;
        let (fill, fg, action_color) = toast_colours(pal);
        let dt = ui.input(|i| i.stable_dt).clamp(0.0, 0.25);
        let mut clicked_action = None;
        let mut dismissed_ids = Vec::new();
        let mut any_ticking = false;

        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = space::XS;
            for item in &mut self.items {
                let mut paused = false;
                let mut action_clicked = false;
                let mut dismiss_clicked = false;

                let frame_resp = egui::Frame::NONE
                    .fill(fill)
                    .corner_radius(CornerRadius::same(radius::CONTROL))
                    .shadow(pal.sheet_shadow())
                    .inner_margin(Margin::symmetric(space::SM as i8, space::XXS as i8))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.push_id(item.id, |ui| {
                            ui.horizontal(|ui| {
                                ui.set_min_height(theme.density.min_target());
                                let dismiss_reserve = theme.density.min_target() + space::XXS;
                                let action_reserve = if item.action.is_some() { 84.0 } else { 0.0 };
                                let icon_reserve = if item.tone != Tone::Neutral {
                                    20.0 + space::XS
                                } else {
                                    0.0
                                };
                                if item.tone != Tone::Neutral {
                                    let icon = match item.tone {
                                        Tone::Success => Icon::Confirmed,
                                        Tone::Warning => Icon::Warning,
                                        Tone::Danger => Icon::Alert,
                                        Tone::Info | Tone::Neutral => Icon::Info,
                                    };
                                    icon.show(ui, 18.0, fg, crate::IconStyle::Fill);
                                }
                                let text_w = (ui.available_width()
                                    - dismiss_reserve
                                    - action_reserve
                                    - icon_reserve)
                                    .max(48.0);
                                ui.allocate_ui_with_layout(
                                    Vec2::new(text_w, 0.0),
                                    Layout::top_down(Align::Min),
                                    |ui| {
                                        ui.set_max_width(text_w);
                                        ui.add(
                                            egui::Label::new(
                                                TextRole::Body.text(&item.text).color(fg),
                                            )
                                            .wrap(),
                                        );
                                    },
                                );
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    ui.spacing_mut().item_spacing.x = space::XXS;
                                    let hover_bg = if pal.is_dark {
                                        egui::Color32::from_black_alpha(30)
                                    } else {
                                        egui::Color32::from_white_alpha(30)
                                    };
                                    let close_r =
                                        icon_button_coloured(ui, theme, Icon::Close, fg, hover_bg)
                                            .on_hover_text("Dismiss");
                                    if close_r.has_focus() || close_r.hovered() {
                                        paused = true;
                                    }
                                    if close_r.clicked() {
                                        dismiss_clicked = true;
                                    }
                                    if let Some(a) = &item.action {
                                        let ar = link_button(ui, theme, a, action_color);
                                        if ar.has_focus() || ar.hovered() {
                                            paused = true;
                                        }
                                        if ar.clicked() {
                                            action_clicked = true;
                                        }
                                    }
                                });
                            });
                        });
                    })
                    .response;

                if frame_resp.hovered() || frame_resp.contains_pointer() {
                    paused = true;
                }

                // Polite AccessKit live region so screen readers announce the status message
                // without interrupting active speech.
                let announcement = item.text.clone();
                frame_resp
                    .widget_info(|| WidgetInfo::labeled(WidgetType::Label, true, &announcement));
                ui.ctx().accesskit_node_builder(frame_resp.id, |node| {
                    node.set_role(egui::accesskit::Role::Status);
                    node.set_live(egui::accesskit::Live::Polite);
                    node.set_label(announcement.clone());
                });

                if action_clicked {
                    clicked_action = Some(item.id);
                    dismissed_ids.push(item.id);
                } else if dismiss_clicked {
                    dismissed_ids.push(item.id);
                } else if !paused {
                    item.remaining_secs -= dt;
                    if item.remaining_secs <= 0.0 {
                        dismissed_ids.push(item.id);
                    } else {
                        any_ticking = true;
                    }
                }
            }
        });

        for id in dismissed_ids {
            self.dismiss(id);
        }
        if any_ticking {
            ui.ctx().request_repaint_after(Duration::from_millis(100));
        }
        clicked_action
    }
}
