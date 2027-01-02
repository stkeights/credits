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

//! Shamir k-of-n Guardian Share Backup (`split_secret_shamir` / `combine_secret_shamir`).

use egui::{RichText, Ui};
use xcr_sdk::{encode_mnemonic_24, hex_encode};
use xcr_ui::{Banner, Button, Card, Icon};

use super::{PasteField, State};
use crate::core::controller::safety::SafetyCommand;
use crate::core::{Command, Controller, Snapshot};
use crate::ui::backup::word_grid;
use crate::ui::theme::{CAPTION, Palette, SUBHEAD};
use crate::ui::widgets::{self, Tone};

pub(super) fn shamir_backup(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
) {
    let theme = widgets::th(ui, pal);
    widgets::callout(
        ui,
        pal,
        Tone::Info,
        "Split your wallet's master secret into N Guardian Shares so any K shares reconstruct 100% of your wallet, while K - 1 or fewer shares reveal strictly zero bits of information.",
    );

    let _ = Card::new()
        .title("Create k-of-n Guardian Shares")
        .show(ui, &theme, |ui| {
            ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
            widgets::label(ui, pal, "Presets");
            ui.horizontal_wrapped(|ui| {
                for (k, n, lbl) in [(2u8, 3u8, "2 of 3"), (3, 5, "3 of 5"), (4, 7, "4 of 7")] {
                    let active = st.shamir_threshold == k && st.shamir_total == n;
                    if widgets::chip(ui, pal, lbl, active).clicked() {
                        st.shamir_threshold = k;
                        st.shamir_total = n;
                    }
                }
            });

            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!("Threshold (K): {}", st.shamir_threshold))
                        .size(SUBHEAD)
                        .color(pal.text),
                );
                if widgets::pill(ui, pal, "-").clicked() && st.shamir_threshold > 2 {
                    st.shamir_threshold -= 1;
                }
                if widgets::pill(ui, pal, "+").clicked() && st.shamir_threshold < 16 {
                    st.shamir_threshold += 1;
                    if st.shamir_total < st.shamir_threshold {
                        st.shamir_total = st.shamir_threshold;
                    }
                }
            });
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!("Total shares (N): {}", st.shamir_total))
                        .size(SUBHEAD)
                        .color(pal.text),
                );
                if widgets::pill(ui, pal, "-").clicked() && st.shamir_total > st.shamir_threshold {
                    st.shamir_total -= 1;
                }
                if widgets::pill(ui, pal, "+").clicked() && st.shamir_total < 16 {
                    st.shamir_total += 1;
                }
            });

            if widgets::primary(
                ui,
                pal,
                &format!(
                    "Split into {}-of-{} Guardian Shares",
                    st.shamir_threshold, st.shamir_total
                ),
                snap.busy.is_none(),
            )
            .clicked()
            {
                st.shamir_qr_index = None;
                st.shamir_words_index = None;
                ctrl.send(Command::Safety(SafetyCommand::SplitShamirShares {
                    threshold: st.shamir_threshold,
                    total_shares: st.shamir_total,
                }));
            }

            if !snap.shamir.shares.is_empty() {
                let _ = Banner::warning("Store each share with a separate person or vault.")
                    .message("Anyone holding K shares can reconstruct your wallet.")
                    .show(ui, &theme);
                for sh in &snap.shamir.shares {
                    widgets::row_divider(ui, pal, 0.0);
                    let uri = sh.to_uri();
                    widgets::kv(
                        ui,
                        pal,
                        &format!(
                            "Share #{} of {} (any {})",
                            sh.index, sh.total_shares, sh.threshold
                        ),
                        RichText::new(format!("Set {}", hex_encode(&sh.set_id)))
                            .monospace()
                            .color(pal.text),
                    );
                    let head: String = uri.chars().take(42).collect();
                    ui.label(
                        RichText::new(format!("{head}…"))
                            .size(CAPTION)
                            .monospace()
                            .color(pal.text),
                    );
                    ui.push_id(("shamir_share", sh.index), |ui| {
                        ui.horizontal_wrapped(|ui| {
                            if widgets::pill_icon(ui, pal, Icon::Copy, "Copy share URI").clicked() {
                                ui.ctx().copy_text(uri.clone());
                            }
                            let words_open = st.shamir_words_index == Some(sh.index);
                            if widgets::pill(
                                ui,
                                pal,
                                if words_open {
                                    "Hide 24 words"
                                } else {
                                    "24 words"
                                },
                            )
                            .clicked()
                            {
                                st.shamir_words_index =
                                    if words_open { None } else { Some(sh.index) };
                            }
                            let qr_open = st.shamir_qr_index == Some(sh.index);
                            if widgets::pill(ui, pal, if qr_open { "Hide QR" } else { "QR" })
                                .clicked()
                            {
                                st.shamir_qr_index = if qr_open { None } else { Some(sh.index) };
                            }
                        });
                        if st.shamir_words_index == Some(sh.index) {
                            let share_words = encode_mnemonic_24(&sh.y);
                            word_grid(ui, pal, &share_words);
                        }
                        if st.shamir_qr_index == Some(sh.index) {
                            let qr = sh.to_qr_code().ok();
                            widgets::qr(ui, qr.as_ref(), 200.0, pal.border);
                        }
                    });
                }
                if widgets::secondary(ui, pal, "Hide Guardian Shares").clicked() {
                    st.shamir_qr_index = None;
                    st.shamir_words_index = None;
                    ctrl.send(Command::Safety(SafetyCommand::ClearShamir));
                }
            }
        });

    let _ = Card::new()
        .title("Verify or combine Guardian Shares")
        .show(ui, &theme, |ui| {
            ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
            widgets::note(
                ui,
                pal,
                "Paste at least K xcrshare1_… Guardian Share URIs (one per line) to verify your backup or reconstruct its 24-word recovery phrase.",
            );
            pal.well().show(ui, |ui| {
                ui.add(
                    egui::TextEdit::multiline(&mut st.shamir_combine_input)
                        .frame(false)
                        .font(xcr_ui::mono(13.0))
                        .desired_rows(3)
                        .desired_width(f32::INFINITY)
                        .hint_text("xcrshare1_2of3_1_…\nxcrshare1_2of3_2_…"),
                );
            });
            ui.horizontal(|ui| {
                if widgets::pill_icon(ui, pal, Icon::Copy, "Paste").clicked() {
                    st.paste = Some(PasteField::ShamirShares);
                }
                if !st.shamir_combine_input.is_empty()
                    && widgets::pill(ui, pal, "Clear").clicked()
                {
                    st.shamir_combine_input.clear();
                    st.shamir_show_recovered_words = false;
                }
            });

            let has_input = !st.shamir_combine_input.trim().is_empty();
            let b = Button::secondary(if has_input {
                "Combine & Verify Shares"
            } else {
                "Paste Guardian Shares above"
            })
            .icon(Icon::Check)
            .blocked((!has_input || snap.busy.is_some()).then_some("Paste Guardian Shares above"))
            .full_width()
            .show(ui, &theme);
            if b.clicked() {
                st.shamir_show_recovered_words = false;
                ctrl.send(Command::Safety(SafetyCommand::CombineShamirShares {
                    raw_shares: st.shamir_combine_input.clone(),
                }));
            }

            if let Some(out) = &snap.shamir.combined {
                if out.matches_current_wallet {
                    widgets::ok_line(
                        ui,
                        pal,
                        &format!(
                            "Verified: reconstructs this wallet ({})",
                            out.recovered_short_address
                        ),
                    );
                } else {
                    widgets::callout(
                        ui,
                        pal,
                        Tone::Warning,
                        &format!(
                            "Valid Guardian Shares, for a different wallet ({}).",
                            out.recovered_short_address
                        ),
                    );
                }
                ui.horizontal_wrapped(|ui| {
                    let toggle_lbl = if st.shamir_show_recovered_words {
                        "Hide reconstructed 24 words"
                    } else {
                        "Show reconstructed 24 words"
                    };
                    if widgets::pill(ui, pal, toggle_lbl).clicked() {
                        st.shamir_show_recovered_words = !st.shamir_show_recovered_words;
                    }
                });
                if st.shamir_show_recovered_words {
                    word_grid(ui, pal, &out.recovery_words);
                }
            }
        });
}
