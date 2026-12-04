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

//! A payment link opened from outside the app (the website's "Open in Credits", a link in an
//! email or a chat, or the website's link pasted into To) lands on Pay, Send.
//!
//! A payment request fills in the recipient, and through it the amount and note, exactly as a
//! pasted request would; the person still checks it, presses Review payment and confirms on
//! the review, so a link someone else wrote can't move money on a click (Nielsen 5, error
//! prevention). Anything else shows there why it wasn't opened, in a fixed sentence that never
//! repeats the link.
//!
//! While the wallet is locked or not yet set up, the link waits and opens after unlock. It is
//! handled the same whichever password unlocked the wallet (the duress PIN's decoy included),
//! so nothing on screen differs between wallets.

use eframe::egui;
use xcr_sdk::PaymentRequestUri;
use xcr_ui::{Banner, Theme, space};

use super::PayUi;
use crate::links::Incoming;
use crate::nav::{Screen, Target};
use crate::pay_link::{self, LinkError};
use crate::review;
use crate::shell::DesktopUi;

/// What the Send card says about the link that opened it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Notice {
    refused: Option<LinkError>,
    /// The To box as the link left it: the notice goes once the person changes it.
    to: String,
}

/// The notice's title when a link filled in the form.
pub const FILLED: &str = "Filled in from a link";

impl DesktopUi {
    /// Opens a payment link in the app, as a start from the system does (also for tests).
    #[cfg(test)]
    pub fn open_link(&mut self, url: &str) {
        self.accept_link(pay_link::parse_link(url));
    }

    /// Keeps a link that has been read until the wallet is ready to show it. A newer one
    /// replaces it: the person clicked again.
    pub fn accept_link(&mut self, link: Incoming) {
        self.held_link = Some(link);
    }

    /// Shows the held link; the shell calls it only while the wallet is unlocked.
    pub(crate) fn show_held_link(&mut self, ctx: &egui::Context) {
        let Some(link) = self.held_link.take() else {
            return;
        };
        // Whatever was half done gives way to what the person just clicked, so the form they
        // see is the one the link filled in, not a review of something else.
        review::dismiss(ctx);
        match link {
            Ok(request) => self.pay.fill_from_link(&request),
            Err(e) => self.pay.link_refused(e),
        }
        self.go(Target::segment(Screen::Pay, 0));
    }
}

impl PayUi {
    /// Fills in Send from a payment request: its recipient, amount and note, replacing anything
    /// typed before, so an old amount never carries over to a new recipient.
    fn fill_from_link(&mut self, request: &PaymentRequestUri) {
        self.send_to = request.to_uri();
        self.send_amount = request
            .amount
            .map(|a| a.to_decimal_string())
            .unwrap_or_default();
        // The note as the send itself reads it from the request ("invoice: note").
        self.send_memo = xcr_sdk::parse_recipient(&self.send_to)
            .ok()
            .and_then(|p| p.memo)
            .unwrap_or_default();
        self.link = Some(Notice {
            refused: None,
            to: self.send_to.clone(),
        });
    }

    /// Says why a link wasn't opened, leaving the form as it was.
    fn link_refused(&mut self, e: LinkError) {
        self.link = Some(Notice {
            refused: Some(e),
            to: self.send_to.clone(),
        });
    }

    /// The website's link pasted into To opens as if it had been clicked: its request, or why
    /// it was refused.
    pub(super) fn take_web_link_from_send_box(&mut self) {
        if pay_link::is_web_link(&self.send_to) {
            match pay_link::parse_link(&self.send_to) {
                Ok(request) => self.fill_from_link(&request),
                Err(e) => {
                    self.send_to.clear();
                    self.link_refused(e);
                }
            }
        }
    }
}

/// The notice above the Send card, until the recipient changes or the person closes it.
pub(super) fn notice(ui: &mut egui::Ui, th: &Theme, st: &mut PayUi) {
    if st.link.as_ref().is_some_and(|n| n.to != st.send_to) {
        st.link = None;
    }
    let Some(n) = &st.link else {
        return;
    };
    match n.refused {
        // A warning, not an error: the person did nothing wrong, and nothing happened.
        Some(e) => {
            let (what, next) = split_sentence(e.message());
            if Banner::warning(what)
                .message(next)
                .action("Close")
                .show(ui, th)
                .action_clicked
            {
                st.link = None;
            }
        }
        // Said before the amount, so the check comes before the decision (recognition over
        // recall: the person compares with the shop's page or email, not with memory).
        None => {
            let _ = Banner::info(FILLED)
                .message("Check who you're paying and the amount before you review. Nothing is sent until you confirm.")
                .show(ui, th);
        }
    }
    ui.add_space(space::SM);
}

/// "What happened." and the rest ("What to do."), for a banner's title and message.
fn split_sentence(m: &str) -> (&str, &str) {
    m.split_once(". ")
        .map_or((m, ""), |(first, rest)| (&m[..first.len() + 1], rest))
}

#[cfg(test)]
pub(crate) mod tests;
