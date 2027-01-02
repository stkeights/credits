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

//! A payment link opened from outside the app (a tapped tag, the camera app, another app, or
//! the website's link scanned in the app) lands on Pay, Send.
//!
//! A payment request fills in the recipient, and through it the amount and note, exactly as a
//! pasted request would; the person still checks it and confirms on the review sheet, so a
//! tag swapped by a stranger can't move money on a tap (Nielsen 5, error prevention). Anything
//! else shows there why it wasn't opened, in a fixed sentence that never repeats the link.
//!
//! While the wallet is locked or not yet set up, the link waits and opens after unlock. It is
//! handled the same whichever passcode unlocked the wallet, so nothing on screen differs
//! between wallets.

use egui::Ui;

use super::send::State as Send;
use super::theme::Palette;
use super::widgets::{self, Tone};
use super::{MobileApp, payments};
use crate::core::Snapshot;
use crate::core::pay_link::{self, LinkError};
use crate::links::Incoming;

/// What the Send screen says about the link that opened it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Notice {
    refused: Option<LinkError>,
    /// The recipient box as the link left it: the notice goes once the person changes it.
    to: String,
}

impl MobileApp {
    /// Opens a payment link, as the platform shells do through [`crate::open_link`] (also for
    /// tests and screenshots).
    pub fn open_link(&mut self, url: &str) {
        self.accept_link(pay_link::parse_link(url));
    }

    /// Keeps a link that has been read until the wallet is ready to show it.
    pub(crate) fn accept_link(&mut self, link: Incoming) {
        self.held_link = Some(link);
    }

    /// Shows the held link once the wallet is unlocked.
    pub(super) fn show_held_link(&mut self, snap: &Snapshot) {
        if !snap.ready() {
            return;
        }
        let Some(link) = self.held_link.take() else {
            return;
        };
        // Whatever was half done gives way to what the person just tapped, so the form they
        // see is the one the link filled in, not a sheet for something else.
        self.review = None;
        self.scan.close();
        self.open_payments(payments::Section::Closed);
        match link {
            Ok(request) => self.send.fill_from_link(request.to_uri()),
            Err(e) => self.send.link_refused(e),
        }
    }
}

impl Send {
    /// Fills in a payment request from a link: XCR, the request's recipient, and its amount
    /// and note once the form reads them, replacing anything typed before.
    pub(super) fn fill_from_link(&mut self, request: String) {
        self.clear_for_link();
        self.to = request;
        self.link = Some(Notice {
            refused: None,
            to: self.to.clone(),
        });
    }

    /// Says why a link wasn't opened, leaving the form as it was.
    pub(super) fn link_refused(&mut self, e: LinkError) {
        self.link = Some(Notice {
            refused: Some(e),
            to: self.to.clone(),
        });
    }
}

/// The notice above the Send form, until the recipient changes or the person closes it.
pub(super) fn notice(ui: &mut Ui, pal: &Palette, st: &mut Send) {
    if st.link.as_ref().is_some_and(|n| n.to != st.to) {
        st.link = None;
    }
    let Some(n) = &st.link else {
        return;
    };
    match n.refused {
        // A warning, not an error: the person did nothing wrong, and nothing happened.
        Some(e) => {
            widgets::callout(ui, pal, Tone::Warning, e.message());
            if widgets::pill(ui, pal, "Close").clicked() {
                st.link = None;
            }
        }
        // Said before the amount so the check comes before the decision (recognition over
        // recall: the person compares with the shop's sign, not with memory).
        None => widgets::callout(
            ui,
            pal,
            Tone::Info,
            "Filled in from a tag or link. Check who you're paying and the amount before you review. Nothing is sent until you confirm.",
        ),
    }
}
