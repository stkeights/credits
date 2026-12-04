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

//! The backup shares card: the recovery phrase split into share cards, any chosen number of
//! which bring the wallet back (`xcr_sdk::shamir`), in plain words and sentence case.

use std::sync::mpsc::Sender;

use eframe::egui;
use eframe::egui::RichText;
use xcr_ui::{Button, Icon, Tone, space};

use crate::backend::{UiSnapshot, UserCommand};
use crate::kit;
use crate::theme_qr::ThemePalette;

use super::command::SafetyCommand;
use super::view::SafetyUi;

pub(super) fn shamir_backup_card(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut SafetyUi,
    cmd_tx: &Sender<UserCommand>,
) {
    let th = kit::theme(pal);
    kit::card(ui, &th, "Backup shares", |ui| {
        kit::para(
            ui,
            &th,
            "Split your recovery phrase into share cards and give each one to a different person \
             or place. A number of them you choose brings the wallet back; fewer than that \
             reveal nothing about it.",
        );
        ui.add_space(space::XS);
        st.shamir_total = st.shamir_total.clamp(2, 16);
        st.shamir_threshold = st.shamir_threshold.clamp(2, st.shamir_total);
        ui.horizontal_wrapped(|ui| {
            ui.label("Any");
            egui::ComboBox::from_id_salt("shamir_k")
                .selected_text(format!("{}", st.shamir_threshold))
                .show_ui(ui, |ui| {
                    for k in 2..=st.shamir_total {
                        ui.selectable_value(&mut st.shamir_threshold, k, format!("{k}"));
                    }
                });
            ui.label("of");
            egui::ComboBox::from_id_salt("shamir_n")
                .selected_text(format!("{}", st.shamir_total))
                .show_ui(ui, |ui| {
                    for n in 2..=16 {
                        ui.selectable_value(&mut st.shamir_total, n, format!("{n}"));
                    }
                });
            ui.label("shares bring the wallet back");
        });
        ui.add_space(space::XS);
        if Button::primary("Make backup shares")
            .icon(Icon::Phrase)
            .show(ui, &th)
            .clicked()
        {
            let _ = cmd_tx.send(UserCommand::Safety(SafetyCommand::SplitShamirShares {
                threshold: st.shamir_threshold,
                total_shares: st.shamir_total,
            }));
        }

        if !snap.shamir.generated_shares.is_empty() {
            ui.add_space(space::SM);
            pal.well_frame(10, 8).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                kit::status_line(
                    ui,
                    &th,
                    Tone::Warning,
                    Icon::Alert,
                    &format!(
                        "Any {} of these {} cards bring the wallet back. Give each one to a different person you trust, or keep it in a different place.",
                        snap.shamir.threshold, snap.shamir.total_shares
                    ),
                );
                for (idx, uri, card_text) in &snap.shamir.generated_shares {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new(format!("Share {idx}")).strong());
                        ui.label(RichText::new(uri).monospace().small().color(pal.text_muted));
                        if ui.small_button("Copy code").clicked() {
                            ui.ctx().copy_text(uri.clone());
                        }
                        if ui.small_button("Copy card").clicked() {
                            ui.ctx().copy_text(card_text.clone());
                        }
                    });
                }
                ui.horizontal_wrapped(|ui| {
                    if ui.button("Copy all codes").clicked() {
                        let all = snap
                            .shamir
                            .generated_shares
                            .iter()
                            .map(|(_, uri, _)| uri.as_str())
                            .collect::<Vec<_>>()
                            .join("\n");
                        ui.ctx().copy_text(all);
                    }
                    if ui.button("Hide shares").clicked() {
                        let _ =
                            cmd_tx.send(UserCommand::Safety(SafetyCommand::ClearShamirShares));
                    }
                });
            });
        }

        ui.add_space(space::XS);
        ui.collapsing("Restore from shares", |ui| {
            ui.add(
                egui::TextEdit::multiline(&mut st.shamir_combine_input)
                    .hint_text("Paste the share codes, one per line (each starts with xcrshare1_)")
                    .desired_rows(3)
                    .desired_width(ui.available_width() - 16.0),
            );
            let has_input = !st.shamir_combine_input.trim().is_empty();
            // The button says what is missing instead of greying out (DESIGN.md §1.2).
            if Button::secondary("Bring the phrase back together")
                .blocked((!has_input).then_some("Paste the share codes first"))
                .show(ui, &th)
                .clicked()
                && has_input
            {
                let _ = cmd_tx.send(UserCommand::Safety(SafetyCommand::CombineShamirShares {
                    raw_shares: st.shamir_combine_input.clone(),
                }));
            }
            if let Some((short_addr, words)) = &snap.shamir.reconstructed {
                ui.add_space(space::XS);
                pal.well_frame(10, 8).show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.label(
                        RichText::new(format!("The 24 words for wallet {short_addr}:"))
                            .strong()
                            .color(pal.success),
                    );
                    ui.label(RichText::new(words).monospace());
                    ui.horizontal(|ui| {
                        if ui.button("Copy the words").clicked() {
                            ui.ctx().copy_text(words.clone());
                        }
                        if ui.button("Clear").clicked() {
                            let _ =
                                cmd_tx.send(UserCommand::Safety(SafetyCommand::ClearShamirShares));
                            st.shamir_combine_input.clear();
                        }
                    });
                });
            }
        });
    });
}
