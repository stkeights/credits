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

//! The frame: onboarding or the main shell, Back handling, navigation between screens, and
//! which screen draws.

use std::sync::Arc;

use egui::Margin;
use xcr_ui::space;

use super::chrome::horizontal_margins;
use super::nav::{Go, Route, Tab, TradeScreen};
use super::sheet::Review;
use super::theme::Palette;
use super::{
    MobileApp, backup, cancellable, cold_sign, external, family, grow, home, key_upgrade, merchant,
    multisig, needs_you, offline, onboarding, ownership, pay, payments, plate, private_pool,
    receive, safety, settings, theme, together, trade, you,
};
use crate::core::Snapshot;
use crate::runner::{Haptic, Insets};

/// What the screen shows while it is being recorded or mirrored.
pub(super) const CAPTURE_COVER_TEXT: &str =
    "Credits is hidden while your screen is being recorded or shared.";

fn capture_cover(ctx: &egui::Context, pal: &Palette) {
    egui::CentralPanel::default()
        .frame(egui::Frame::NONE.fill(pal.bg))
        .show(ctx, |ui| {
            ui.centered_and_justified(|ui| {
                ui.label(
                    egui::RichText::new(CAPTURE_COVER_TEXT)
                        .size(theme::BODY)
                        .color(pal.text_muted),
                );
            });
        });
}

impl MobileApp {
    /// Draws one frame. `back` is true when the system back gesture or button was used.
    pub fn ui(&mut self, ctx: &egui::Context, insets: Insets, back: bool) {
        // Fonts set on a context take effect from its next frame, so a context the app hasn't
        // drawn on yet gets them now and this one frame stays blank.
        if !theme::installed(ctx) {
            theme::install(ctx);
            self.applied = None;
            ctx.request_repaint();
            return;
        }
        let snap = self.ctrl.snapshot();
        if self.applied != Some(snap.appearance) {
            theme::set_appearance(ctx, snap.appearance);
            self.applied = Some(snap.appearance);
        }
        let pal = theme::palette(ctx);

        // Leaving the unlocked area drops any half-finished review, pushed screens, and cached words.
        if !snap.ready() {
            self.review = None;
            self.scan.close();
            self.stack.clear();
            self.tab = Tab::Home;
            self.last_route = None;
            self.settings.scrub_secrets();
            self.backup.scrub_secrets();
            self.plate.scrub_secrets();
            self.external.scrub_secrets();
            self.payments.scrub_secrets();
            self.safety.scrub_secrets();
            self.lightning.scrub_secrets();
            self.private_pool.scrub_secrets();
            self.key_upgrade.scrub_secrets();
        }
        // Scrub secret screens immediately upon navigating away from them.
        let cur_route = self.route();
        if self.last_route != cur_route {
            match self.last_route {
                Some(Route::Backup) => self.backup.scrub_secrets(),
                Some(Route::Plate) => self.plate.scrub_secrets(),
                Some(Route::Security) => self.settings.scrub_secrets(),
                Some(Route::Safeguards) => self.safety.scrub_secrets(),
                Some(Route::OtherAssets) => self.external.scrub_secrets(),
                Some(Route::Payments) => self.payments.scrub_secrets(),
                Some(Route::Lightning) => self.lightning.scrub_secrets(),
                Some(Route::PrivatePool) => self.private_pool.scrub_secrets(),
                Some(Route::KeyUpgrade) => self.key_upgrade.scrub_secrets(),
                _ => {}
            }
            self.last_route = cur_route;
        }
        // The plate is shown only while its screen is open.
        if cur_route != Some(Route::Plate) && self.plate.holds_secrets() {
            self.plate.scrub_secrets();
        }
        self.external.forward_notice(&self.ctrl);
        // A payment link from a tag, the camera app or another app, once the wallet is unlocked.
        self.show_held_link(&snap);
        // Estate cards are kept only while their screen shows them.
        let estate_shown =
            cur_route == Some(Route::Safeguards) && self.safety.section == safety::Section::Estate;
        safety::forget_estate_unless_shown(&snap, estate_shown, &self.ctrl, &mut self.safety);

        // The screen is being recorded, mirrored or shown on another display (iOS): draw a
        // plain cover and nothing of the wallet, so recovery words, keys and balances never
        // reach the recording. Android keeps the window out of recordings with FLAG_SECURE.
        if self.screen_captured {
            self.backup.scrub_secrets();
            self.plate.scrub_secrets();
            self.settings.scrub_secrets();
            self.safety.scrub_secrets();
            self.payments.scrub_secrets();
            self.external.scrub_secrets();
            self.lightning.scrub_secrets();
            self.private_pool.scrub_secrets();
            self.key_upgrade.scrub_secrets();
            capture_cover(ctx, &pal);
            return;
        }

        let escape = ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Escape));
        if back || escape {
            self.go_back(&snap);
        }

        self.send.can_scan = self.camera.is_some();
        self.external.can_scan = self.camera.is_some();
        self.payments.can_scan = self.camera.is_some();
        self.home_node.can_scan = self.camera.is_some();
        self.lightning.can_scan = self.camera.is_some();
        if snap.ready() {
            self.main_shell(ctx, &snap, &pal, insets);
        } else {
            self.onboarding_shell(ctx, &snap, &pal, insets);
        }
        if std::mem::take(&mut self.send.scan_requested)
            || std::mem::take(&mut self.external.scan_requested)
            || std::mem::take(&mut self.together.scan_requested)
            || std::mem::take(&mut self.payments.scan_requested)
            || std::mem::take(&mut self.home_node.scan_requested)
            || std::mem::take(&mut self.lightning.scan_requested)
        {
            self.open_scanner(ctx);
        }
        if let Some(f) = self.offline.scan_requested.take()
            && let Some(cam) = &self.camera
        {
            self.scan.open(ctx, cam);
            self.offline.scanning_for(f);
        }
        let scanned = self.scan.show(ctx, insets);
        if scanned.is_none() && !self.scan.is_open() {
            self.offline.scan_cancelled();
        }
        if let Some(text) = scanned {
            // Offline payments and codes to pass on open Offline, Family codes (a join code, a
            // child's request) open Family, codes for "More ways to pay" and merchant codes
            // open there, and anything else goes to Send's recipient box.
            if self.offline.accept_code(&text) {
                self.open(Route::Offline);
            } else if self.family.accept_code(&text) {
                self.open(Route::Family);
            } else if self.merchant.accept_code(&text) {
                self.open(Route::Merchant);
            } else if self.together.accept_code(&text) {
                // A group's invitation or what its members send: Together, Split.
                self.open(Route::Together);
            } else if self.home_node.accept_code(&text) {
                // Your computer's code from Credits Desktop: Settings, Your computer.
                self.open_home_node();
            } else if self.safety.accept_code(&text) {
                // An estate card, for an heir bringing the cards together.
                self.open_safeguards(self.safety.section);
            } else if self.external.accept_code(&text, &snap) {
                // An address or payment request on another chain (Bitcoin, Ethereum, Solana...).
                self.open(Route::OtherAssets);
            } else if self.lightning.accept_code(&text) {
                // A code from someone paying a Lightning invoice through you: Pay, Lightning.
                self.open(Route::Lightning);
            } else if self.warranties.accept_code(&text) {
                // A warranty card: You, Warranties, to keep it or check it.
                self.open(Route::Warranties);
            } else if crate::core::pay_link::is_web_link(&text) {
                // The website's payment link (a tag's QR code), read as if the camera app had
                // opened it.
                self.open_link(&text);
                self.show_held_link(&snap);
            } else {
                if !self.payments.accept_code(&text) {
                    self.send.to = text.trim().to_owned();
                }
                self.open_send();
            }
        }
        // The same for a code pasted or typed into the Send screen's recipient box.
        let to = self.send.to.trim();
        if (to.starts_with(xcr_sdk::offline_allowance::OFFLINE_PAYMENT_PREFIX)
            || to.starts_with(xcr_wallet::offline::RELAY_PREFIX))
            && self.offline.accept_code(&self.send.to.clone())
        {
            self.send.to.clear();
            self.open(Route::Offline);
        }
        if self.payments.accept_code(&self.send.to) {
            self.send.to.clear();
        }
        if self.merchant.accept_code(&self.send.to) {
            self.send.to.clear();
            self.open(Route::Merchant);
        }
        if self.family.accept_code(&self.send.to) {
            self.send.to.clear();
            self.open(Route::Family);
        }
        if self.together.accept_code(&self.send.to) {
            self.send.to.clear();
            self.open(Route::Together);
        }
        if self.home_node.accept_code(&self.send.to) {
            self.send.to.clear();
            self.open_home_node();
        }
        if self.lightning.accept_code(&self.send.to) {
            self.send.to.clear();
            self.open(Route::Lightning);
        }
        if self.warranties.accept_code(&self.send.to) {
            self.send.to.clear();
            self.open(Route::Warranties);
        }
        // A Lightning invoice scanned or pasted in Other assets opens Pay, Lightning invoices.
        if let Some(invoice) = self.external.take_lightning() {
            self.lightning.open_invoice(&invoice);
            self.open(Route::Lightning);
        }
        if self.payments.section != payments::Section::Closed
            && self.route() != Some(Route::Payments)
            && self.tab == Tab::Pay
        {
            self.open(Route::Payments);
        }
        self.feedback(&snap);
        self.snackbar(ctx, &snap, &pal, insets);
        self.review_sheet(ctx, &snap, insets);
    }

    /// Back: the scanner, then the sheet, then a pushed screen, then Home.
    pub(super) fn go_back(&mut self, snap: &Snapshot) {
        if self.scan.is_open() {
            self.scan.close();
        } else if self.review.is_some() {
            self.review = None;
        } else if !snap.ready() {
            self.onboarding.back();
        } else if self.route() == Some(Route::OtherAssets) && self.external.back() {
            // From one asset or its settings back to the list of assets.
        } else if let Some(r) = self.stack.pop() {
            if r == Route::Payments {
                self.payments.section = payments::Section::Closed;
            }
        } else if self.tab != Tab::Home {
            self.tab = Tab::Home;
        }
    }

    fn navigate(&mut self, ctx: &egui::Context, go: Go) {
        match go {
            Go::Tab(t) => {
                if t != self.tab {
                    self.haptic = Some(Haptic::Selection);
                }
                self.set_tab(t);
            }
            Go::Push(r) => {
                if r.tab() != self.tab && !r.over_any_tab() {
                    self.tab = r.tab();
                    self.stack.clear();
                }
                if self.route() != Some(r) {
                    self.stack.push(r);
                }
                if r == Route::TaxReport {
                    self.tax.reopen();
                }
            }
            Go::Send => self.open_send(),
            Go::Receive => self.open_receive(),
            Go::Swap => self.open_trade(TradeScreen::Swap),
            Go::Scan => self.open_scanner(ctx),
            Go::Payments(s) => self.open_payments(s),
            Go::Trade(s) => self.open_trade(s),
            Go::Vault => {
                self.set_tab(Tab::Grow);
                self.grow.open_vault();
            }
            Go::Together(s) => self.open_together(s),
            Go::Family(s) => self.open_family(s),
            Go::Safeguards(s) => self.open_safeguards(s),
            Go::CashLinks(part) => self.open_cash_links(part),
            Go::Metered(part) => self.open_metered(part),
        }
    }

    /// One haptic per toast: success after something went through, a warning when refused.
    fn feedback(&mut self, snap: &Snapshot) {
        if let Some((_, ok, at)) = &snap.toast
            && self.toast_seen != Some(*at)
        {
            self.toast_seen = Some(*at);
            self.haptic = Some(if *ok {
                Haptic::Success
            } else {
                Haptic::Warning
            });
        }
    }

    fn onboarding_shell(
        &mut self,
        ctx: &egui::Context,
        snap: &Snapshot,
        pal: &Palette,
        insets: Insets,
    ) {
        // Reserve full `f32` bottom keyboard/home-indicator height outside the scroll area so
        // focused restore/passcode inputs scroll cleanly above a ~320pt mobile keyboard.
        let bottom = insets.bottom.max(0.0);
        if bottom > 0.0 {
            egui::TopBottomPanel::bottom("onboarding-bottom-inset")
                .frame(egui::Frame::NONE.fill(pal.bg))
                .show_separator_line(false)
                .exact_height(bottom)
                .show(ctx, |_| {});
        }
        egui::CentralPanel::default()
            .frame(
                egui::Frame::NONE
                    .fill(pal.bg)
                    .inner_margin(horizontal_margins(insets, space::LG, space::MD)),
            )
            .show(ctx, |ui| {
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        onboarding::show(ui, pal, snap, &self.ctrl, &mut self.onboarding);
                        ui.add_space(space::XL);
                    });
            });
    }

    fn main_shell(
        &mut self,
        ctx: &egui::Context,
        snap: &Arc<Snapshot>,
        pal: &Palette,
        insets: Insets,
    ) {
        let route = self.route();
        let mut go = self.header(ctx, snap, pal, insets, route);
        if route.is_none()
            && let Some(t) = self.tab_bar(ctx, pal, insets)
        {
            go = Some(Go::Tab(t));
        }

        // On pushed screens, reserve the full `f32` bottom safe-area / keyboard inset outside
        // `CentralPanel` (never cast to `i8`, which saturates at 127 pt on ~320 pt keyboards!).
        let bottom = if route.is_none() {
            0.0
        } else {
            insets.bottom.max(0.0)
        };
        if bottom > 0.0 {
            egui::TopBottomPanel::bottom("screen-bottom-inset")
                .frame(egui::Frame::NONE.fill(pal.bg))
                .show_separator_line(false)
                .exact_height(bottom)
                .show(ctx, |_| {});
        }
        egui::CentralPanel::default()
            .frame(egui::Frame::NONE.fill(pal.bg).inner_margin(Margin {
                left: (insets.left + space::SCREEN_MARGIN).clamp(0.0, 127.0) as i8,
                right: (insets.right + space::SCREEN_MARGIN).clamp(0.0, 127.0) as i8,
                top: 0,
                bottom: 0,
            }))
            .show(ctx, |ui| {
                let salt = (self.tab as u8, route.map(|r| r as u8));
                egui::ScrollArea::vertical()
                    .id_salt(salt)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.spacing_mut().item_spacing.y = space::CARD_GAP;
                        ui.add_space(space::XS);
                        let mut nav = None;
                        let review = self.screen(ui, snap, pal, route, &mut nav);
                        if let Some(r) = review {
                            self.review = Some(r);
                        }
                        if nav.is_some() {
                            go = nav;
                        }
                        ui.add_space(space::XXXL);
                    });
            });
        if let Some(g) = go {
            self.navigate(ctx, g);
        }
    }

    /// The screen under the header: a pushed route or the tab's own screen.
    pub(super) fn screen(
        &mut self,
        ui: &mut egui::Ui,
        snap: &Arc<Snapshot>,
        pal: &Palette,
        route: Option<Route>,
        nav: &mut Option<Go>,
    ) -> Option<Review> {
        let ctrl = &self.ctrl;
        match route {
            None => match self.tab {
                Tab::Home => {
                    let can_scan = self.camera.is_some();
                    home::show(ui, pal, snap, ctrl, &mut self.wallet_move, can_scan, nav)
                }
                Tab::Pay => pay::show(
                    ui,
                    pal,
                    snap,
                    ctrl,
                    &mut self.pay,
                    &mut self.send,
                    &mut self.receive,
                    nav,
                ),
                Tab::Trade => trade::show(ui, pal, snap, ctrl, &mut self.trade),
                Tab::Grow => grow::show(ui, pal, snap, &mut self.grow, nav),
                Tab::You => {
                    you::show(ui, pal, snap, nav);
                    None
                }
            },
            Some(Route::Activity) => {
                home::activity(ui, pal, snap, usize::MAX, nav);
                settings::tax_report_row(ui, pal, nav);
                None
            }
            Some(Route::Backup) => {
                if backup::show(ui, pal, ctrl, &mut self.backup) {
                    *nav = Some(Go::Tab(Tab::Home));
                }
                if std::mem::take(&mut self.backup.want_plate) {
                    *nav = Some(Go::Push(Route::Plate));
                }
                None
            }
            Some(Route::Plate) => {
                if plate::show(ui, pal, ctrl, &mut self.plate) {
                    *nav = Some(Go::Tab(Tab::Home));
                }
                None
            }
            Some(Route::Payments) => payments::show(ui, pal, snap, ctrl, &mut self.payments),
            Some(Route::Handle) => receive::handle(ui, pal, snap, &mut self.receive),
            Some(Route::Together) => together::show(ui, pal, snap, ctrl, &mut self.together),
            Some(Route::Ownership) => {
                let r = ownership::show(ui, pal, snap, ctrl, &mut self.ownership);
                let f = ownership::deposit_filter(ui, pal, snap, ctrl, &mut self.ownership);
                r.or(f)
            }
            Some(Route::Family) => {
                let f = family::show(ui, pal, snap, ctrl, &mut self.family);
                let w = (self.family.section == family::Section::LookAfter)
                    .then(|| safety::looked_after(ui, pal, snap, ctrl, &mut self.safety))
                    .flatten();
                let g = family::guardian(ui, pal, snap, ctrl, &mut self.family);
                f.or(w).or(g)
            }
            Some(Route::Security) => {
                let r = safety::live_veto_banner(ui, pal, snap);
                settings::security(ui, pal, snap, ctrl, &mut self.settings, nav);
                r
            }
            Some(Route::Safeguards) => safety::show(ui, pal, snap, ctrl, &mut self.safety),
            Some(Route::NeedsYou) => {
                needs_you::all(ui, pal, snap, ctrl, nav);
                None
            }
            Some(Route::Offline) => {
                // The outbox first: one tap to everything still waiting to send.
                super::outbox::entry(ui, pal, snap, nav);
                offline::show(ui, pal, snap, ctrl, &mut self.offline)
            }
            Some(Route::Outbox) => super::outbox::show(ui, pal, snap, ctrl),
            Some(Route::HomeNode) => {
                super::home_node::show(ui, pal, snap, ctrl, &mut self.home_node);
                None
            }
            Some(Route::Merchant) => merchant::show(ui, pal, snap, ctrl, &mut self.merchant),
            Some(Route::Lightning) => {
                super::lightning::show(ui, pal, snap, ctrl, &mut self.lightning)
            }
            Some(Route::OtherAssets) => {
                external::show(ui, pal, snap, ctrl, &mut self.external);
                None
            }
            Some(Route::Connectivity) => {
                you::connectivity(ui, pal, snap, ctrl);
                None
            }
            Some(Route::Settings) => {
                settings::show(ui, pal, snap, ctrl, &mut self.settings, nav);
                cancellable::threshold_setting(ui, pal, snap, ctrl, &mut self.cancellable);
                None
            }
            Some(Route::Licences) => {
                settings::licences(ui, pal, &mut self.settings);
                None
            }
            Some(Route::Advanced) => {
                settings::advanced(ui, pal, snap, ctrl, &mut self.settings, nav);
                None
            }
            Some(Route::TaxReport) => {
                super::tax::show(ui, pal, snap, ctrl, &mut self.tax);
                None
            }
            Some(Route::Warranties) => {
                super::warranty::show_held(ui, pal, snap, ctrl, &mut self.warranties)
            }
            Some(Route::PrivatePool) => {
                private_pool::show(ui, pal, snap, ctrl, &mut self.private_pool)
            }
            Some(Route::KeyUpgrade) => {
                key_upgrade::show(ui, pal, snap, ctrl, &mut self.key_upgrade)
            }
            Some(Route::Multisig) => multisig::show(ui, pal, snap, ctrl, &mut self.multisig),
            Some(Route::ColdSign) => cold_sign::show(ui, pal, snap, ctrl, &mut self.cold_sign),
        }
    }

    pub(super) fn route_title(&self, route: Route) -> &'static str {
        match route {
            Route::Activity => "Activity",
            Route::Backup => "Back up your phrase",
            Route::Plate => "Metal plate backup",
            Route::Payments => self.payments.section.title(),
            Route::Handle => "Your handle",
            Route::Together => "Together",
            Route::Ownership => "Ownership",
            Route::Family => "Family and recovery",
            Route::Security => "Security",
            Route::Safeguards => self.safety.section.title(),
            Route::NeedsYou => "Things that need you",
            Route::Connectivity => "Offline and connectivity",
            Route::Settings => "Settings",
            Route::Licences => "Open-source licences",
            Route::Advanced => "Advanced",
            Route::Offline => "Offline",
            Route::Outbox => "Outbox",
            Route::HomeNode => "Your computer",
            Route::Merchant => "Merchant tools",
            Route::Lightning => "Lightning invoices",
            Route::OtherAssets => "Other assets",
            Route::TaxReport => "Tax report",
            Route::Warranties => "Warranties",
            Route::PrivatePool => "Private balance",
            Route::KeyUpgrade => "Account keys",
            Route::Multisig => "Shared accounts",
            Route::ColdSign => "Watch-only & offline signing",
        }
    }
}
