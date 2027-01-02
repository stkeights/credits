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

//! What the runner exchanges with the app around each frame: clipboard text, haptics,
//! foreground state, the background colour and reduce-motion.

use std::sync::Arc;

use super::nav::PasteTo;
use super::{MobileApp, theme};
use crate::runner::Haptic;

impl MobileApp {
    /// The platform camera, for Scan. Without one the Scan buttons are hidden.
    pub fn set_camera(&mut self, camera: Option<Arc<dyn crate::core::Camera>>) {
        self.camera = camera;
    }

    /// True once after a Paste button was tapped; the runner then reads the clipboard and
    /// calls [`Self::deliver_paste`].
    pub fn take_paste_request(&mut self) -> bool {
        if std::mem::take(&mut self.send.paste_requested) {
            self.paste_into = PasteTo::Send;
            return true;
        }
        if let Some(f) = self.trade.p2p.paste.take() {
            self.paste_into = PasteTo::P2p(f);
            return true;
        }
        if std::mem::take(&mut self.settings.paste_requested) {
            self.paste_into = PasteTo::Challenge;
            return true;
        }
        if let Some(f) = self.payments.paste.take() {
            self.paste_into = PasteTo::Payments(f);
            return true;
        }
        if std::mem::take(&mut self.ownership.paste_requested) {
            self.paste_into = PasteTo::EndorsementProof;
            return true;
        }
        if let Some(f) = self.together.paste.take() {
            self.paste_into = PasteTo::Together(f);
            return true;
        }
        if let Some(f) = self.merchant.paste.take() {
            self.paste_into = PasteTo::Merchant(f);
            return true;
        }
        if let Some(f) = self.offline.paste.take() {
            self.paste_into = PasteTo::Offline(f);
            return true;
        }
        if let Some(f) = self.family.paste.take() {
            self.paste_into = PasteTo::Family(f);
            return true;
        }
        if let Some(f) = self.safety.paste.take() {
            self.paste_into = PasteTo::Safety(f);
            return true;
        }
        if std::mem::take(&mut self.external.paste_requested) {
            self.paste_into = PasteTo::External;
            return true;
        }
        if std::mem::take(&mut self.home_node.paste_requested) {
            self.paste_into = PasteTo::HomeNode;
            return true;
        }
        if let Some(f) = self.lightning.paste.take() {
            self.paste_into = PasteTo::Lightning(f);
            return true;
        }
        if self.warranties.paste.take().is_some() {
            self.paste_into = PasteTo::Warranty;
            return true;
        }
        if let Some(f) = self.onboarding.take_paste() {
            self.paste_into = PasteTo::Onboarding(f);
            return true;
        }
        if let Some(f) = self.private_pool.paste.take() {
            self.paste_into = PasteTo::PrivatePool(f);
            return true;
        }
        if std::mem::take(&mut self.key_upgrade.paste_requested) {
            self.paste_into = PasteTo::KeyUpgrade;
            return true;
        }
        if let Some(f) = self.multisig.paste.take() {
            self.paste_into = PasteTo::Multisig(f);
            return true;
        }
        if let Some(f) = self.cold_sign.paste.take() {
            self.paste_into = PasteTo::ColdSign(f);
            return true;
        }
        false
    }

    /// Delivers clipboard text to whichever Paste button asked for it.
    pub fn deliver_paste(&mut self, text: &str) {
        match std::mem::replace(&mut self.paste_into, PasteTo::Send) {
            PasteTo::P2p(f) => self.trade.p2p.deliver_paste(f, text),
            PasteTo::Payments(f) => self.payments.deliver_paste(f, text),
            PasteTo::Challenge => self.settings.deliver_challenge(text),
            PasteTo::EndorsementProof => self.ownership.proof_input = text.trim().to_owned(),
            PasteTo::Together(f) => self.together.deliver_paste(f, text),
            PasteTo::Merchant(f) => self.merchant.deliver_paste(f, text),
            PasteTo::Offline(f) => self.offline.deliver_paste(f, text),
            PasteTo::Family(f) => self.family.deliver_paste(f, text),
            PasteTo::Safety(f) => self.safety.deliver_paste(f, text),
            PasteTo::HomeNode => self.home_node.deliver_paste(text),
            PasteTo::Lightning(f) => self.lightning.deliver_paste(f, text),
            PasteTo::Warranty => self.warranties.deliver_paste(text),
            PasteTo::Onboarding(f) => self.onboarding.deliver_paste(f, text),
            PasteTo::PrivatePool(f) => self.private_pool.deliver_paste(f, text),
            PasteTo::KeyUpgrade => self.key_upgrade.deliver_paste(text),
            PasteTo::Multisig(f) => self.multisig.deliver_paste(f, text),
            PasteTo::ColdSign(f) => self.cold_sign.deliver_paste(f, text),
            PasteTo::External => {
                let snap = self.ctrl.snapshot();
                self.external.deliver_paste(text, &snap);
            }
            // An address or payment request on another chain pasted into Send opens there.
            PasteTo::Send => {
                let snap = self.ctrl.snapshot();
                if self.external.accept_code(text, &snap) {
                    self.open(super::nav::Route::OtherAssets);
                } else {
                    self.send.to = text.trim().to_owned();
                }
            }
        }
    }

    /// The haptic the app asks for this frame, if any; the runner plays it.
    pub fn take_haptic(&mut self) -> Option<Haptic> {
        self.haptic.take()
    }

    pub fn set_foreground(&self, fg: bool) {
        self.ctrl.set_foreground(fg);
    }

    /// The colour behind everything, used to clear the surface.
    pub fn background(&self, ctx: &egui::Context) -> egui::Color32 {
        theme::palette(ctx).bg
    }

    /// Whether the screen is being recorded or mirrored right now (the runner asks the
    /// platform before every frame). While it is, [`MobileApp::ui`] draws only a cover.
    pub fn set_screen_captured(&mut self, captured: bool) {
        self.screen_captured = captured;
    }

    /// Passes the system's reduce-motion setting on (the runner asks the platform).
    pub fn set_reduce_motion(&self, ctx: &egui::Context, reduce: bool) {
        theme::set_reduce_motion(ctx, reduce);
    }

    /// Passes the OS dark-mode preference when the platform queries it directly (e.g. Android).
    pub fn set_system_dark_mode(&self, ctx: &egui::Context, dark: Option<bool>) {
        theme::set_system_dark_mode(ctx, dark);
    }

    /// Passes the device's local UTC offset in seconds so timestamps show in local time.
    pub fn set_utc_offset_secs(&self, ctx: &egui::Context, offset: Option<i32>) {
        theme::set_utc_offset_secs(ctx, offset);
    }

    /// Whether the active UI theme is currently dark (used to sync native status-bar polarity).
    pub fn is_dark(&self, ctx: &egui::Context) -> bool {
        theme::palette(ctx).is_dark
    }
}
