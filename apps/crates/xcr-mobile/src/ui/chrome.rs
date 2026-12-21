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

//! What surrounds a screen: the header, the bottom tab bar, the snackbar and the review sheet.

use std::time::Duration;

use egui::{Align2, CornerRadius, Id, Margin, Pos2, Rect, Sense, Stroke, Vec2};
use xcr_ui::{Icon, IconStyle, StatusChip, TextRole, Toast, Tone, Weight, space};

use super::nav::{Go, Route, Tab};
use super::theme::Palette;
use super::{MobileApp, sheet, theme};
use crate::core::controller::cancellable::CancellableCommand;
use crate::core::controller::metered::MeteredCommand;
use crate::core::{Command, Snapshot, Undo};
use crate::runner::{Haptic, Insets};

/// Height of the bottom bar, above the home indicator.
pub(super) const TAB_BAR_HEIGHT: f32 = 64.0;

impl MobileApp {
    /// The top bar: on a tab its title (the Credits mark on Home), the network status and, on
    /// Home, Scan; on a pushed screen Back and the screen's title.
    pub(super) fn header(
        &mut self,
        ctx: &egui::Context,
        snap: &Snapshot,
        pal: &Palette,
        insets: Insets,
        route: Option<Route>,
    ) -> Option<Go> {
        let theme = theme::kit(ctx);
        let mut go = None;
        let mut pop = false;
        let h_left = (insets.left + space::SCREEN_MARGIN - 4.0).clamp(0.0, 127.0) as i8;
        let h_right = (insets.right + space::SCREEN_MARGIN - 4.0).clamp(0.0, 127.0) as i8;
        egui::TopBottomPanel::top("header")
            .frame(egui::Frame::NONE.fill(pal.bg).inner_margin(Margin {
                left: h_left,
                right: h_right,
                top: space::XS as i8,
                bottom: space::XS as i8,
            }))
            .show_separator_line(false)
            .show(ctx, |ui| {
                if insets.top > 0.0 {
                    ui.add_space(insets.top);
                }
                ui.horizontal(|ui| {
                    ui.set_min_height(theme.density.min_target());
                    match route {
                        Some(r) => {
                            if xcr_ui::icon_button(ui, &theme, Icon::Back).clicked() {
                                pop = true;
                            }
                            ui.add(
                                egui::Label::new(
                                    TextRole::Title2.text(self.route_title(r)).color(pal.text),
                                )
                                .truncate(),
                            );
                        }
                        None if self.tab == Tab::Home => {
                            ui.add_space(4.0);
                            xcr_ui::mark(ui, 28.0);
                            ui.label(TextRole::Title2.text("Credits").color(pal.text));
                        }
                        None => {
                            ui.add_space(4.0);
                            ui.label(TextRole::Title2.text(self.tab.label()).color(pal.text));
                        }
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if route.is_none()
                            && self.tab == Tab::Home
                            && self.camera.is_some()
                            && xcr_ui::icon_button(ui, &theme, Icon::Scan).clicked()
                        {
                            go = Some(Go::Scan);
                        }
                        // On tabs only: pushed screens need the width for their title.
                        if route.is_none() {
                            let chip = network_chip(snap).show(ui, &theme);
                            let tap = ui.interact(
                                chip.rect.expand(8.0),
                                chip.id.with("tap"),
                                Sense::click(),
                            );
                            if tap.clicked() {
                                go = Some(Go::Push(Route::Connectivity));
                            }
                        }
                    });
                });
            });
        if pop {
            self.go_back(snap);
        }
        go
    }

    /// The bottom bar: five labelled destinations, the selected one with a filled icon, the
    /// accent colour and an indicator pill. Returns the tab tapped.
    pub(super) fn tab_bar(
        &mut self,
        ctx: &egui::Context,
        pal: &Palette,
        insets: Insets,
    ) -> Option<Tab> {
        let mut picked = None;
        let left = insets.left.clamp(0.0, 127.0) as i8;
        let right = insets.right.clamp(0.0, 127.0) as i8;
        egui::TopBottomPanel::bottom("tabs")
            .frame(egui::Frame::NONE.fill(pal.surface).inner_margin(Margin {
                left,
                right,
                top: 0,
                bottom: 0,
            }))
            .show_separator_line(false)
            .show(ctx, |ui| {
                let full = ui.max_rect();
                ui.painter()
                    .hline(full.x_range(), full.top(), Stroke::new(1.0_f32, pal.border));
                let w = ui.available_width() / Tab::ALL.len() as f32;
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 0.0;
                    for tab in Tab::ALL {
                        let on = self.tab == tab;
                        let (rect, resp) =
                            ui.allocate_exact_size(Vec2::new(w, TAB_BAR_HEIGHT), Sense::click());
                        resp.widget_info(|| {
                            egui::WidgetInfo::selected(
                                egui::WidgetType::SelectableLabel,
                                true,
                                on,
                                tab.label(),
                            )
                        });
                        let p = ui.painter();
                        let icon_c = Pos2::new(rect.center().x, rect.top() + 22.0);
                        if on {
                            p.rect_filled(
                                Rect::from_center_size(icon_c, Vec2::new(56.0, 30.0)),
                                CornerRadius::same(xcr_ui::radius::PILL),
                                pal.primary_soft,
                            );
                        }
                        let (style, col) = if on {
                            (IconStyle::Fill, pal.primary)
                        } else {
                            (IconStyle::Regular, pal.text_muted)
                        };
                        tab.icon().paint(p, icon_c, 24.0, col, style);
                        let (weight, label_col) = if on {
                            (Weight::Semibold, pal.text)
                        } else {
                            (Weight::Medium, pal.text_muted)
                        };
                        p.text(
                            Pos2::new(rect.center().x, rect.bottom() - 13.0),
                            Align2::CENTER_CENTER,
                            tab.label(),
                            TextRole::Caption.font_weighted(weight),
                            label_col,
                        );
                        if resp.has_focus() {
                            p.rect_stroke(
                                rect.shrink(4.0),
                                CornerRadius::same(xcr_ui::radius::CONTROL),
                                Stroke::new(2.0_f32, pal.primary),
                                egui::StrokeKind::Inside,
                            );
                        }
                        if resp.clicked() {
                            picked = Some(tab);
                        }
                    }
                });
                // Full `f32` bottom safe-area / keyboard inset (never truncated to `i8`).
                if insets.bottom > 0.0 {
                    ui.add_space(insets.bottom);
                }
            });
        picked
    }

    /// The result of an action (4 s, above the tab bar) or, while signing, a spinner with words.
    pub(super) fn snackbar(
        &mut self,
        ctx: &egui::Context,
        snap: &Snapshot,
        pal: &Palette,
        insets: Insets,
    ) {
        let busy = snap.busy.as_deref();
        let undo_for =
            |at: &std::time::Instant| snap.undo.filter(|(when, _)| when == at).map(|(_, u)| u);
        let toast = snap
            .toast
            .as_ref()
            .filter(|(t, _, at)| at.elapsed() < toast_duration(t, undo_for(at).is_some()));
        if busy.is_none() && toast.is_none() {
            return;
        }
        if let Some((t, _, at)) = toast {
            let left = toast_duration(t, undo_for(at).is_some()).saturating_sub(at.elapsed());
            ctx.request_repaint_after(left);
        }
        let above = if snap.ready() && self.route().is_none() {
            TAB_BAR_HEIGHT + space::SM
        } else {
            space::MD
        };
        let theme = theme::kit(ctx);
        egui::Area::new(Id::new("snackbar"))
            .order(egui::Order::Foreground)
            .anchor(
                Align2::CENTER_BOTTOM,
                Vec2::new(0.0, -(insets.bottom + above)),
            )
            .show(ctx, |ui| {
                let width = (ctx.screen_rect().width()
                    - 2.0 * space::SCREEN_MARGIN
                    - insets.left
                    - insets.right)
                    .max(200.0);
                ui.set_width(width);
                match (busy, toast) {
                    (Some(b), _) => {
                        // A spinner with words, only while something is being signed or sent.
                        egui::Frame::NONE
                            .fill(pal.text)
                            .corner_radius(CornerRadius::same(xcr_ui::radius::CARD))
                            .inner_margin(Margin::symmetric(16, 14))
                            .show(ui, |ui| {
                                ui.set_width(width - 32.0);
                                ui.horizontal(|ui| {
                                    ui.add(egui::Spinner::new().size(18.0).color(pal.surface));
                                    ui.add(
                                        egui::Label::new(
                                            TextRole::Subhead.text(b).color(pal.surface),
                                        )
                                        .wrap(),
                                    );
                                });
                            });
                    }
                    (None, Some((t, _, at))) => match undo_for(at) {
                        // Undo right where the result is read (DESIGN.md §6 snackbar).
                        Some(u) => {
                            if Toast::new(t).action("Undo").show(ui, &theme) {
                                self.ctrl.send(undo_command(u));
                                self.ctrl.send(Command::DismissToast);
                            }
                        }
                        None => {
                            let _ = Toast::new(t).show(ui, &theme);
                            let tapped = ui
                                .interact(ui.min_rect(), Id::new("toast-tap"), Sense::click())
                                .clicked();
                            if tapped {
                                self.ctrl.send(Command::DismissToast);
                            }
                        }
                    },
                    (None, None) => {}
                }
            });
    }

    /// The review step before signing: a bottom sheet over a dimmed scrim.
    pub(super) fn review_sheet(&mut self, ctx: &egui::Context, snap: &Snapshot, insets: Insets) {
        let open = self.review.is_some();
        let dur = xcr_ui::motion::duration(xcr_ui::motion::SLOW, theme::reduce_motion(ctx));
        let t = if dur <= 0.0 {
            f32::from(u8::from(open))
        } else {
            ctx.animate_bool_with_time(Id::new("sheet_anim"), open, dur)
        };
        if t <= 0.0 {
            // Closed: the next sheet measures itself afresh.
            ctx.data_mut(|d| d.remove_temp::<f32>(Id::new("sheet-height")));
            return;
        }
        let Some(review) = self.review.as_mut() else {
            return;
        };
        let out = sheet::show(ctx, review, snap, &self.ctrl, insets, t);
        if out.confirmed {
            self.haptic = Some(Haptic::Selection);
        }
        if out.close {
            self.review = None;
        }
    }
}

/// How long a toast stays: long enough to read at an unhurried pace (about 180 words a minute,
/// plus a second to notice it), never less than the kit's 4 s, and at least 8 s when it offers
/// Undo, which also needs time to decide and reach (WCAG 2.2.1, enough time; Material's
/// snackbar guidance gives actions longer). Capped, so a toast never outstays the screen.
pub(super) fn toast_duration(text: &str, undo: bool) -> Duration {
    let words = text.split_whitespace().count() as f32;
    let reading = words / 3.0 + 1.0;
    let floor = if undo { 8.0 } else { Toast::DURATION };
    Duration::from_secs_f32(reading.clamp(floor, 12.0))
}

/// The command a toast's Undo sends.
fn undo_command(u: Undo) -> Command {
    match u {
        Undo::CancelSend(id) => Command::Cancellable(CancellableCommand::Cancel(id)),
        Undo::CancelCheque(id) => Command::Metered(MeteredCommand::Cancel(id)),
    }
}

/// The network and sync state, with an icon and a word (`docs/DESIGN.md` §1.3).
pub(super) fn network_chip(snap: &Snapshot) -> StatusChip {
    match (snap.online, snap.last_sync) {
        (true, Some(_)) => StatusChip::new(Tone::Success, Icon::Online, snap.network.label()),
        (true, None) => StatusChip::new(Tone::Info, Icon::Syncing, "Syncing"),
        (false, _) => StatusChip::new(Tone::Warning, Icon::Offline, "Offline"),
    }
}

pub(super) fn horizontal_margins(insets: Insets, h: f32, v: f32) -> Margin {
    Margin {
        left: (insets.left + h).clamp(0.0, 127.0) as i8,
        right: (insets.right + h).clamp(0.0, 127.0) as i8,
        top: (insets.top + v).clamp(0.0, 127.0) as i8,
        bottom: v.clamp(0.0, 127.0) as i8,
    }
}
