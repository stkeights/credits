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

//! Opening a tab, screen or section from outside: deep links, the platform shells and
//! screenshots.

use super::family::Section as FamilySection;
use super::merchant::Section as MerchantScreen;
use super::nav::{Route, Tab, TradeScreen};
use super::offline::Section as OfflineSection;
use super::safety::Section as SafeguardsSection;
use super::together::Section as TogetherSection;
use super::{MobileApp, pay, payments, send};

impl MobileApp {
    /// The tab showing (under any pushed screens).
    pub fn tab(&self) -> Tab {
        self.tab
    }

    /// The pushed screen showing, if any.
    pub fn route(&self) -> Option<Route> {
        self.stack.last().copied()
    }

    /// Switches tab and clears pushed screens, e.g. for screenshots or deep links.
    pub fn set_tab(&mut self, tab: Tab) {
        self.tab = tab;
        self.stack.clear();
    }

    /// Opens a screen over its tab, e.g. for screenshots or deep links.
    pub fn open(&mut self, route: Route) {
        self.tab = route.tab();
        self.stack.clear();
        self.stack.push(route);
    }

    /// Opens Other assets: the list, or one asset on Receive or Send.
    pub fn open_other_assets(&mut self, asset: Option<xcr_multichain::ExternalAsset>, send: bool) {
        self.open(Route::OtherAssets);
        self.external.open_at(asset, send);
    }

    /// Opens the settings of Other assets.
    pub fn open_other_assets_settings(&mut self) {
        self.open(Route::OtherAssets);
        self.external.open_settings();
    }

    /// Opens Restore on typing in a metal plate (first run only).
    pub fn open_restore_from_plate(&mut self) {
        self.onboarding.open_plate();
    }

    /// Opens Restore on fixing a damaged phrase, with `typed` as what can be read of it
    /// (first run only).
    pub fn open_phrase_fix(&mut self, typed: &str) {
        self.onboarding.open_phrase_fix(typed);
    }

    /// Opens Grow on the Safety Vault.
    pub fn open_vault(&mut self) {
        self.set_tab(Tab::Grow);
        self.grow.open_vault();
    }

    /// Opens Pay on Send.
    pub fn open_send(&mut self) {
        self.set_tab(Tab::Pay);
        self.pay.mode = pay::Mode::Send;
    }

    /// Opens Pay on Receive.
    pub fn open_receive(&mut self) {
        self.set_tab(Tab::Pay);
        self.pay.mode = pay::Mode::Receive;
    }

    /// Opens one of "More ways to pay" under Pay, e.g. for screenshots.
    pub fn open_payments(&mut self, section: payments::Section) {
        self.payments.section = section;
        if section == payments::Section::Closed {
            self.open_send();
        } else {
            self.open(Route::Payments);
        }
    }

    /// Opens a till's refund form for the newest payment in, e.g. for screenshots.
    pub fn open_till_refund(&mut self) {
        self.open_merchant(MerchantScreen::Tills);
        let newest = self.ctrl.snapshot().tills.paid_in.first().cloned();
        self.merchant.tills.open_refund(newest);
    }

    /// Opens Cash links on one of its parts, e.g. for screenshots.
    pub fn open_cash_links(&mut self, part: payments::CashMode) {
        self.open_payments(payments::Section::CashLinks);
        self.payments.cash.mode = part;
    }

    /// Opens Limited keys on trading keys, e.g. for screenshots.
    pub fn open_trading_keys(&mut self) {
        self.open_payments(payments::Section::LimitedKeys);
        self.payments.show_trading_keys();
    }

    /// Opens Metered cheques on the payer's or the payee's side, e.g. for screenshots.
    pub fn open_metered(&mut self, part: payments::MeterMode) {
        self.open_payments(payments::Section::Metered);
        self.payments.meter.mode = part;
    }

    /// Opens a section of Family and recovery, e.g. for screenshots or deep links.
    pub fn open_family(&mut self, section: FamilySection) {
        self.open(Route::Family);
        self.family.section = section;
    }

    /// Opens a part of the merchant tools under Pay, e.g. for screenshots.
    pub fn open_merchant(&mut self, section: MerchantScreen) {
        self.open(Route::Merchant);
        self.merchant.section = section;
    }

    /// Opens a section of Offline under Pay, e.g. for screenshots or deep links.
    pub fn open_offline(&mut self, section: OfflineSection) {
        self.open(Route::Offline);
        self.offline.open(section);
    }

    /// Opens the outbox over Offline, so Back returns to Offline (as after tapping it there).
    pub fn open_outbox(&mut self) {
        self.open(Route::Offline);
        self.stack.push(Route::Outbox);
    }

    /// Opens Pay, Lightning invoices, on paying `invoice` (empty for the screen as it is).
    pub fn open_lightning_invoice(&mut self, invoice: &str) {
        self.open(Route::Lightning);
        if !invoice.is_empty() {
            self.lightning.open_invoice(invoice);
        }
    }

    /// Opens Pay, Lightning invoices, on paying someone's invoice from their `code`.
    pub fn open_lightning_code(&mut self, code: &str) {
        self.open(Route::Lightning);
        self.lightning.open_code(code);
    }

    /// Opens Your computer over Settings, so Back returns to Settings (as after tapping it
    /// there).
    pub fn open_home_node(&mut self) {
        self.open(Route::Settings);
        self.stack.push(Route::HomeNode);
    }

    /// Opens one safeguard over Security, so Back returns to the list of them.
    pub fn open_safeguards(&mut self, section: SafeguardsSection) {
        self.open(Route::Security);
        self.stack.push(Route::Safeguards);
        self.safety.section = section;
    }

    /// Opens a section of Together, e.g. for screenshots or deep links.
    pub fn open_together(&mut self, section: TogetherSection) {
        self.open(Route::Together);
        self.together.open(section);
    }

    /// Opens one group under Together, Split, with its details showing.
    pub fn open_split_group(&mut self, group: xcr_primitives::Hash32) {
        self.open_together(TogetherSection::Split);
        self.together.open_group(group);
    }

    /// Opens the QR scanner, as Scan does. What it reads goes to Send.
    pub fn open_scanner(&mut self, ctx: &egui::Context) {
        if let Some(cam) = &self.camera {
            self.scan.open(ctx, cam);
        }
    }

    /// Opens a screen in the Trade tab.
    pub fn open_trade(&mut self, screen: TradeScreen) {
        self.set_tab(Tab::Trade);
        self.trade.open(screen);
    }

    /// Opens Advanced with "Prove you own this wallet" expanded and `challenge` filled in, e.g.
    /// for screenshots or an exchange's deep link.
    pub fn open_ownership_proof(&mut self, challenge: &str) {
        self.open(Route::Advanced);
        self.settings.open_proof(challenge);
    }

    /// Opens the tax report for this year, e.g. for screenshots.
    pub fn open_tax_report(&mut self) {
        self.open(Route::TaxReport);
        self.tax.reopen();
    }

    /// Opens "Open-source licences", e.g. for screenshots.
    pub fn open_licences(&mut self) {
        self.open(Route::Licences);
        self.settings.open_licences();
    }

    /// Opens a sample send review, for screenshots of the confirmation sheet.
    pub fn show_sample_review(&mut self) {
        let snap = self.ctrl.snapshot();
        self.review = Some(send::sample_review(&snap));
    }

    /// A review of a first, large payment to a new @handle, with its cancel window on.
    pub fn show_sample_cancellable_review(&mut self) {
        let snap = self.ctrl.snapshot();
        self.review = Some(send::sample_cancellable_review(&snap));
    }
}
