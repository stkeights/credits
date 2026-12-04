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

//! The duress PIN card.

use std::sync::mpsc::Sender;

use eframe::egui;
use eframe::egui::RichText;
use xcr_cli::wallet_safety::SafetyAction;
use xcr_sdk::MIN_DURESS_PIN_LEN;

use crate::backend::{UiSnapshot, UserCommand};
use crate::kit;
use crate::theme_qr::{ThemePalette, primary_button};

use super::command::SafetyCommand;
use super::send_review::send;
use super::view::SafetyUi;

pub(super) fn duress_card(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut SafetyUi,
    cmd_tx: &Sender<UserCommand>,
) {
    let v = &snap.safety;
    kit::card(ui, &kit::theme(pal), "Duress PIN", |ui| {
        kit::para(
            ui,
            &kit::theme(pal),
            "A second PIN that opens a decoy: a separate, real wallet with a small balance. If \
             someone forces you to unlock, type the duress PIN instead of your password and \
             they see only the decoy. Nothing on screen or in the wallet file shows there's a \
             second wallet.",
        );
        ui.add_space(xcr_ui::space::XS);
        if let Some((addr, words)) = &v.new_decoy {
            pal.well_frame(10, 8).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.label(
                    RichText::new(
                        "Your decoy wallet. Write its 24 words down somewhere separate from your \
                         real ones, then send it a small amount, and use it now and then, so it \
                         looks lived-in.",
                    )
                    .small()
                    .strong()
                    .color(pal.warning),
                );
                ui.label(RichText::new(format!("Decoy address: {addr}")).monospace());
                ui.label(RichText::new(words).monospace());
                if ui.button("I've written these down").clicked() {
                    send(cmd_tx, SafetyAction::DismissNewDecoy);
                }
            });
        }
        if !snap.encrypted_on_disk {
            ui.label(
                RichText::new("Protect your wallet with a password first: a duress PIN needs one.")
                    .color(pal.text_muted),
            );
            return;
        }
        if v.duress_on {
            ui.label(RichText::new("Duress PIN is on.").color(pal.success));
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut st.duress_off_password)
                        .password(true)
                        .hint_text("Wallet password")
                        .desired_width(200.0),
                );
                if ui
                    .add_enabled(
                        !st.duress_off_password.is_empty(),
                        egui::Button::new("Turn off"),
                    )
                    .clicked()
                {
                    let _ = cmd_tx.send(UserCommand::Safety(SafetyCommand::RemoveDuressPin {
                        password: std::mem::take(&mut st.duress_off_password),
                    }));
                }
            });
            return;
        }
        egui::Grid::new("duress_form")
            .num_columns(2)
            .show(ui, |ui| {
                ui.label("Wallet password");
                ui.add(egui::TextEdit::singleline(&mut st.duress_password).password(true));
                ui.end_row();
                ui.label("Duress PIN");
                ui.add(egui::TextEdit::singleline(&mut st.duress_pin).password(true));
                ui.end_row();
                ui.label("Duress PIN again");
                ui.add(egui::TextEdit::singleline(&mut st.duress_pin_again).password(true));
                ui.end_row();
            });
        ui.collapsing("Use a decoy wallet you already have", |ui| {
            ui.add(
                egui::TextEdit::multiline(&mut st.duress_words)
                    .hint_text("The decoy's 24 recovery words (leave empty to make a new decoy)")
                    .desired_rows(2)
                    .desired_width(ui.available_width() - 16.0),
            );
        });
        let pin_len = st.duress_pin.chars().count();
        let (label, can) = if st.duress_password.is_empty() {
            ("Enter your wallet password".to_owned(), false)
        } else if pin_len < MIN_DURESS_PIN_LEN {
            (
                format!("Use a PIN of at least {MIN_DURESS_PIN_LEN} characters"),
                false,
            )
        } else if st.duress_pin != st.duress_pin_again {
            ("The PINs don't match".to_owned(), false)
        } else if st.duress_pin == st.duress_password {
            ("Use a PIN that isn't your password".to_owned(), false)
        } else {
            ("Turn on duress PIN".to_owned(), true)
        };
        if primary_button(ui, pal, &label, can).clicked() {
            let _ = cmd_tx.send(UserCommand::Safety(SafetyCommand::SetDuressPin {
                password: std::mem::take(&mut st.duress_password),
                pin: std::mem::take(&mut st.duress_pin),
                decoy_words: std::mem::take(&mut st.duress_words),
            }));
            st.duress_pin_again.clear();
        }
        ui.label(
            RichText::new(
                "Limits: someone with a copy of this computer's disk and time to guess can try \
                 PINs offline, so a longer PIN is safer. The decoy keeps no history on this \
                 computer between unlocks. Read \"Duress PIN\" in the Getting Started guide.",
            )
            .small()
            .color(pal.text_muted),
        );
    });
}
