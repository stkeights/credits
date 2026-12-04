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

//! The Shamir Guardian Share backup card.

use std::sync::mpsc::Sender;

use eframe::egui;
use eframe::egui::RichText;
use xcr_ui::space;

use crate::backend::{UiSnapshot, UserCommand};
use crate::kit;
use crate::theme_qr::{ThemePalette, primary_button};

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
            "Split your master recovery seed into N Guardian Share cards (xcrshare1_…) so any K \
             shares reconstruct your wallet while K − 1 or fewer shares reveal strictly zero bits \
             of information.",
        );
        ui.add_space(space::XS);
        st.shamir_total = st.shamir_total.clamp(2, 16);
        st.shamir_threshold = st.shamir_threshold.clamp(2, st.shamir_total);
        ui.horizontal_wrapped(|ui| {
            ui.label("Threshold (K)");
            egui::ComboBox::from_id_salt("shamir_k")
                .selected_text(format!("{}", st.shamir_threshold))
                .show_ui(ui, |ui| {
                    for k in 2..=st.shamir_total {
                        ui.selectable_value(&mut st.shamir_threshold, k, format!("{k}"));
                    }
                });
            ui.label("of Total Shares (N)");
            egui::ComboBox::from_id_salt("shamir_n")
                .selected_text(format!("{}", st.shamir_total))
                .show_ui(ui, |ui| {
                    for n in 2..=16 {
                        ui.selectable_value(&mut st.shamir_total, n, format!("{n}"));
                    }
                });
            if primary_button(ui, pal, "Make backup shares", true).clicked() {
                let _ = cmd_tx.send(UserCommand::Safety(SafetyCommand::SplitShamirShares {
                    threshold: st.shamir_threshold,
                    total_shares: st.shamir_total,
                }));
            }
        });

        if !snap.shamir.generated_shares.is_empty() {
            ui.add_space(6.0);
            pal.well_frame(10, 8).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.label(
                    RichText::new(format!(
                        "Generated {}-of-{} Guardian Share cards — store each share with a separate trusted person or vault:",
                        snap.shamir.threshold, snap.shamir.total_shares
                    ))
                    .small()
                    .strong()
                    .color(pal.warning),
                );
                for (idx, uri, card_text) in &snap.shamir.generated_shares {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new(format!("Share #{idx}")).strong());
                        ui.label(RichText::new(uri).monospace().small().color(pal.text_muted));
                        if ui.small_button("Copy URI").clicked() {
                            ui.ctx().copy_text(uri.clone());
                        }
                        if ui.small_button("Copy Card").clicked() {
                            ui.ctx().copy_text(card_text.clone());
                        }
                    });
                }
                ui.horizontal_wrapped(|ui| {
                    if ui.button("Copy All Share URIs").clicked() {
                        let all = snap
                            .shamir
                            .generated_shares
                            .iter()
                            .map(|(_, uri, _)| uri.as_str())
                            .collect::<Vec<_>>()
                            .join("\n");
                        ui.ctx().copy_text(all);
                    }
                    if ui.button("Hide Shares").clicked() {
                        let _ =
                            cmd_tx.send(UserCommand::Safety(SafetyCommand::ClearShamirShares));
                    }
                });
            });
        }

        ui.add_space(4.0);
        ui.collapsing("Reconstruct from Guardian Shares", |ui| {
            ui.add(
                egui::TextEdit::multiline(&mut st.shamir_combine_input)
                    .hint_text("Paste K or more xcrshare1_… lines (one per line)")
                    .desired_rows(3)
                    .desired_width(ui.available_width() - 16.0),
            );
            let has_input = !st.shamir_combine_input.trim().is_empty();
            if ui
                .add_enabled(
                    has_input,
                    egui::Button::new("Bring the phrase back together"),
                )
                .clicked()
            {
                let _ = cmd_tx.send(UserCommand::Safety(SafetyCommand::CombineShamirShares {
                    raw_shares: st.shamir_combine_input.clone(),
                }));
            }
            if let Some((short_addr, words)) = &snap.shamir.reconstructed {
                ui.add_space(4.0);
                pal.well_frame(10, 8).show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.label(
                        RichText::new(format!("Recovered 24-word phrase for wallet {short_addr}:"))
                            .strong()
                            .color(pal.success),
                    );
                    ui.label(RichText::new(words).monospace());
                    ui.horizontal(|ui| {
                        if ui.button("Copy 24 Words").clicked() {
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
