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

//! The duress PIN and its decoy wallet.

use egui::{RichText, Ui};
use xcr_sdk::MIN_DURESS_PIN_LEN;
use xcr_wallet::wallet_safety::SafetyAction;

use super::{State, act};
use crate::core::controller::safety::SafetyCommand;
use crate::core::{Command, Controller, Snapshot};
use crate::ui::theme::Palette;
use crate::ui::widgets::{self, Tone};

pub(super) fn duress(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
) {
    let v = &snap.safety;
    widgets::callout(
        ui,
        pal,
        Tone::Info,
        "A duress PIN opens a decoy: a separate, real wallet with a small balance. If someone \
         forces you to unlock, enter the duress PIN instead of your passcode and they see only \
         the decoy. Nothing on screen or in the wallet file shows there's a second wallet.",
    );
    if let Some((addr, words)) = &v.new_decoy {
        pal.card().show(ui, |ui| {
            ui.set_width(ui.available_width());
            widgets::card_title(ui, pal, "Your decoy wallet");
            widgets::callout(
                ui,
                pal,
                Tone::Warning,
                "Write its 24 words down separately from your real ones. Send it a small amount \
                 and use it now and then, so it looks lived-in.",
            );
            widgets::kv(ui, pal, "Decoy address", RichText::new(addr).monospace());
            ui.add(egui::Label::new(RichText::new(words).monospace().color(pal.text)).wrap());
            if widgets::primary(ui, pal, "I've written these down", true).clicked() {
                act(ctrl, SafetyAction::DismissNewDecoy);
            }
        });
    }
    pal.card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        widgets::card_title(ui, pal, "Duress PIN");
        if snap.biometric_unlock {
            widgets::callout(
                ui,
                pal,
                Tone::Warning,
                "Biometric unlock opens your real wallet. If you might be forced to unlock, turn \
                 it off in Settings.",
            );
        }
        if v.duress_on {
            widgets::ok_line(ui, pal, "Duress PIN is on.");
            widgets::password(ui, pal, "Passcode", &mut st.off_passcode);
            let can = !st.off_passcode.is_empty();
            let label = if can {
                "Turn off"
            } else {
                "Enter your passcode"
            };
            if widgets::secondary(ui, pal, label).clicked() && can {
                ctrl.send(Command::Safety(SafetyCommand::RemoveDuressPin {
                    passcode: std::mem::take(&mut st.off_passcode),
                }));
            }
            return;
        }
        widgets::password(ui, pal, "Your passcode", &mut st.passcode);
        widgets::password(ui, pal, "Duress PIN", &mut st.pin);
        widgets::password(ui, pal, "Duress PIN again", &mut st.pin_again);
        widgets::field(
            ui,
            pal,
            "Decoy's recovery words (optional)",
            &mut st.decoy_words,
            "Leave empty for a new decoy",
        );
        let (label, can) = if st.passcode.is_empty() {
            ("Enter your passcode".to_owned(), false)
        } else if st.pin.chars().count() < MIN_DURESS_PIN_LEN {
            (
                format!("Use a PIN of {MIN_DURESS_PIN_LEN}+ characters"),
                false,
            )
        } else if !crate::core::controller::safety::ct_eq_secret_text(&st.pin, &st.pin_again) {
            ("The PINs don't match".to_owned(), false)
        } else if crate::core::controller::safety::ct_eq_secret_text(&st.pin, &st.passcode) {
            ("Use a PIN that isn't your passcode".to_owned(), false)
        } else if snap.busy.is_some() {
            ("Please wait…".to_owned(), false)
        } else {
            ("Turn on duress PIN".to_owned(), true)
        };
        if widgets::primary(ui, pal, &label, can).clicked() {
            ctrl.send(Command::Safety(SafetyCommand::SetDuressPin {
                passcode: std::mem::take(&mut st.passcode),
                pin: std::mem::take(&mut st.pin),
                decoy_words: std::mem::take(&mut st.decoy_words),
            }));
            st.pin_again.clear();
        }
        widgets::note(
            ui,
            pal,
            "Limits: someone with a copy of this phone's storage can try PINs offline, so a \
             longer PIN is safer. The decoy keeps no history on this phone between unlocks. See \
             \"Duress PIN\" in the Getting Started guide.",
        );
    });
}
