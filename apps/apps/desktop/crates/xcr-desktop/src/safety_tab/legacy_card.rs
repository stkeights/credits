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

//! The Heartbeat Legacy Split card.

use std::sync::mpsc::Sender;

use eframe::egui;
use eframe::egui::RichText;
use xcr_primitives::{LEGACY_BPS_TOTAL, MAX_LEGACY_RECIPIENTS};
use xcr_sdk::MAX_LEGACY_NOTE_TEXT_BYTES;
use xcr_ui::{Button, space};
use xcr_wallet::inheritance::parse_legacy_recipient_specs;

use crate::backend::{UiSnapshot, UserCommand};
use crate::kit;
use crate::state::{
    LegacyDraftRow, compile_legacy_recipient_specs, epochs_ago, format_epochs_window,
    sum_draft_rows_bps,
};
use crate::theme_qr::ThemePalette;

use super::command::SafetyCommand;
use super::view::SafetyUi;

pub(super) fn legacy_split_card(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut SafetyUi,
    cmd_tx: &Sender<UserCommand>,
) {
    let th = kit::theme(pal);
    kit::card(ui, &th, "Legacy plan", |ui| {
        kit::para(
            ui,
            &th,
            "Pass your XCR, your private balance and your deeds on to family, friends or \
             charities if this wallet goes quiet for the time you choose, and a waiting time then \
             passes without you stopping it. The people in your plan aren't told and can't see it \
             while you're alive.",
        );
        ui.add_space(space::XS);

        // Status + 1-Tap Check-In
        ui.horizontal_wrapped(|ui| {
            match &snap.legacy.owner_status {
                Some(os) if os.has_policy => {
                    let people = if os.recipient_count == 1 {
                        String::from("1 person")
                    } else {
                        format!("{} people", os.recipient_count)
                    };
                    let state_txt = if os.finalized_epoch.is_some() {
                        String::from("Carried out: the plan has passed your money on")
                    } else if os.claim_started_epoch.is_some() {
                        String::from(
                            "Someone started a claim. Check in or cancel it if you're here.",
                        )
                    } else {
                        format!(
                            "Set for {people} · after {} quiet, then {} for you to stop it",
                            format_epochs_window(os.inactivity_epochs),
                            format_epochs_window(os.grace_epochs),
                        )
                    };
                    let col = if os.claim_started_epoch.is_some() && os.finalized_epoch.is_none() {
                        pal.danger
                    } else {
                        pal.success
                    };
                    // When the wallet last showed it's in use, for anyone who looks for it, as
                    // time rather than the network's epoch count (DESIGN.md §1.5).
                    ui.label(RichText::new(state_txt).color(col).strong())
                        .on_hover_text(format!(
                            "This wallet was last active {}.",
                            epochs_ago(os.last_active_epoch, snap.epoch)
                        ));
                }
                Some(_) => {
                    ui.label(
                        RichText::new("No Legacy plan saved on this network yet.")
                            .color(pal.text_muted),
                    );
                }
                None => {
                    ui.label(
                        RichText::new("Connect to the network to see your plan.")
                            .color(pal.text_muted),
                    );
                }
            }
        });
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            if Button::secondary("Check in")
                .compact()
                .show(ui, &th)
                .on_hover_text(
                    "Tells the network this wallet is in use, so the quiet time starts again.",
                )
                .clicked()
            {
                let _ = cmd_tx.send(UserCommand::Safety(SafetyCommand::ProofOfLife));
            }
            if snap.legacy.pending_claim_epoch().is_some()
                && Button::destructive("Cancel claim")
                    .compact()
                    .show(ui, &th)
                    .clicked()
            {
                let _ = cmd_tx.send(UserCommand::Safety(SafetyCommand::CancelLegacyClaim));
            }
            if ui.button("Export executor card").clicked() {
                let _ = cmd_tx.send(UserCommand::Safety(SafetyCommand::ExportExecutorCard));
            }
            if ui.button("Check for gifts left to you").clicked() {
                let _ = cmd_tx.send(UserCommand::Safety(SafetyCommand::ScanFinalizedLegacies));
            }
        });

        // Executor Card (`xcrlegacy1_...`) panel:
        if let Some((owner_addr, card_uri)) = &snap.legacy.executor_card {
            ui.add_space(6.0);
            pal.well_frame(10, 8).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.label(
                    RichText::new(format!(
                        "Executor card for {}. It can't spend anything: it only moves this wallet's private balance into the plan once the plan has been carried out.",
                        owner_addr.short_hex()
                    ))
                    .small()
                    .strong()
                    .color(pal.text),
                );
                ui.label(RichText::new(card_uri).monospace().small());
                ui.horizontal(|ui| {
                    if ui.button("Copy executor card").clicked() {
                        ui.ctx().copy_text(card_uri.clone());
                    }
                    if ui.button("Hide").clicked() {
                        let _ =
                            cmd_tx.send(UserCommand::Safety(SafetyCommand::DismissExecutorCard));
                    }
                });
            });
        }

        // Finalized Legacy Gifts discovered strictly post-finalization:
        if let Some(scan_count) = snap.legacy.last_gift_scan_count {
            ui.add_space(6.0);
            pal.well_frame(10, 8).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                if snap.legacy.finalized_gifts.is_empty() || scan_count == 0 {
                    ui.label(
                        RichText::new("No gifts have been left to this wallet.")
                            .small()
                            .color(pal.text_muted),
                    );
                } else {
                    ui.label(
                        RichText::new(format!("Gifts left to you ({scan_count})"))
                            .strong()
                            .color(pal.success),
                    );
                    for g in &snap.legacy.finalized_gifts {
                        ui.label(
                            RichText::new(format!(
                                "From {} · your share {}.{:02}% · {}",
                                g.deceased_owner.short_hex(),
                                g.share_bps / 100,
                                g.share_bps % 100,
                                if g.claimed && !g.claimed_amount.is_zero() {
                                    format!("Claimed {}", snap.display_amount(g.claimed_amount))
                                } else {
                                    String::from("Nothing left to claim")
                                }
                            ))
                            .small(),
                        );
                        if !g.personal_note.is_empty() {
                            ui.label(
                                // Someone else's words: shown cleaned (`untrusted`).
                                RichText::new(format!(
                                    "Their message: “{}”",
                                    crate::untrusted::shown(&g.personal_note, 512)
                                ))
                                .italics()
                                .color(pal.text),
                            );
                        }
                    }
                }
            });
        }

        ui.add_space(8.0);
        ui.label(
            RichText::new("Who receives it, and their share (the shares add up to 100%)").strong(),
        );
        let mut remove_idx = None;
        let row_count = st.legacy_rows.len();
        for (idx, row) in st.legacy_rows.iter_mut().enumerate() {
            ui.add_space(4.0);
            ui.push_id(("legacy_row", idx), |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(format!("Person {}", idx + 1)).strong());
                    ui.add(
                        kit::input(&mut row.recipient)
                            .hint_text("@handle, private address or charity's address: string")
                            // Room for the share, "%" and Remove after it, so the hint isn't
                            // cut off at 1024 px.
                            .desired_width((ui.available_width() - 200.0).clamp(160.0, 420.0)),
                    );
                    ui.add(
                        kit::input(&mut row.percent)
                            .hint_text("Share, like 50")
                            .desired_width(95.0),
                    );
                    ui.label("%");
                    if row_count > 1 && ui.small_button("Remove").clicked() {
                        remove_idx = Some(idx);
                    }
                });
                let note_bytes = row.personal_note.trim().len();
                ui.horizontal_wrapped(|ui| {
                    ui.add(
                        kit::input(&mut row.personal_note)
                            .hint_text("A private message for them (optional, for an @handle or private address)")
                            .desired_width(ui.available_width().min(480.0)),
                    );
                    let byte_col = if note_bytes > MAX_LEGACY_NOTE_TEXT_BYTES {
                        pal.danger
                    } else {
                        pal.text_muted
                    };
                    ui.label(
                        RichText::new(if note_bytes > MAX_LEGACY_NOTE_TEXT_BYTES {
                            format!(
                                "{} too long: shorten it",
                                note_bytes - MAX_LEGACY_NOTE_TEXT_BYTES
                            )
                        } else {
                            format!("{} left", MAX_LEGACY_NOTE_TEXT_BYTES - note_bytes)
                        })
                            .small()
                            .color(byte_col),
                    );
                });
                if !row.personal_note.trim().is_empty()
                    && is_public_non_stealth_recipient(&row.recipient)
                {
                    ui.label(
                        RichText::new(
                            "A message can't go to a public address. Use their @handle or private address (address/private:…), or clear the message.",
                        )
                        .small()
                        .color(pal.danger),
                    );
                }
            });
        }
        if let Some(i) = remove_idx {
            st.legacy_rows.remove(i);
            if usize::from(st.legacy_deeds_index) >= st.legacy_rows.len() {
                st.legacy_deeds_index = 0;
            }
        }

        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            if st.legacy_rows.len() < MAX_LEGACY_RECIPIENTS && ui.button("Add recipient").clicked()
            {
                st.legacy_rows.push(LegacyDraftRow::default());
            }
            match sum_draft_rows_bps(&st.legacy_rows) {
                Some(bps) if bps == u32::from(LEGACY_BPS_TOTAL) => {
                    ui.label(RichText::new("Total: 100.00%").strong().color(pal.success));
                }
                Some(bps) => {
                    ui.label(
                        RichText::new(format!(
                            "Total: {}.{:02}%. The shares need to add up to 100%.",
                            bps / 100,
                            bps % 100
                        ))
                        .color(pal.text_muted),
                    );
                }
                None => {
                    ui.label(
                        RichText::new("Enter each share as a number, like 50 or 33.33.")
                            .small()
                            .color(pal.text_muted),
                    );
                }
            }
        });

        ui.collapsing("Paste a list of people and shares", |ui| {
            ui.add(
                kit::input_multiline(&mut st.legacy_batch_spec)
                    .hint_text("address/private:…:60:All my love; @charity.xcr:40")
                    .desired_rows(2)
                    .desired_width(ui.available_width() - 16.0),
            );
            if ui.small_button("Load into rows").clicked()
                && let Ok(specs) = parse_legacy_recipient_specs(&st.legacy_batch_spec)
            {
                st.legacy_rows = specs
                    .into_iter()
                    .map(|s| LegacyDraftRow {
                        recipient: s.recipient,
                        percent: if s.share_bps.is_multiple_of(100) {
                            (s.share_bps / 100).to_string()
                        } else {
                            format!("{}.{:02}", s.share_bps / 100, s.share_bps % 100)
                        },
                        personal_note: s.personal_note,
                    })
                    .collect();
                st.legacy_batch_spec.clear();
            }
        });

        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.label("Days of quiet before it starts")
                .on_hover_text("From 30 days to 5 years (1,825 days).");
            ui.add(
                kit::input(&mut st.legacy_inactivity_days)
                    .hint_text("365")
                    .desired_width(70.0),
            );
        });
        // One setting per line: side by side they wrapped mid-row on a narrow card.
        ui.horizontal_wrapped(|ui| {
            ui.label("Days for you to stop it").on_hover_text(
                "From 30 to 90 days. A claim waits this long, and you can cancel it at any point.",
            );
            ui.add(
                kit::input(&mut st.legacy_grace_days)
                    .hint_text("30")
                    .desired_width(70.0),
            );
            if st.legacy_rows.len() > 1 {
                ui.label("Who receives your deeds");
                let max_idx = (st.legacy_rows.len() - 1) as u8;
                st.legacy_deeds_index = st.legacy_deeds_index.min(max_idx);
                egui::ComboBox::from_id_salt("legacy_deeds_recipient")
                    .selected_text(format!("Person {}", st.legacy_deeds_index + 1))
                    .show_ui(ui, |ui| {
                        for idx in 0..=max_idx {
                            ui.selectable_value(
                                &mut st.legacy_deeds_index,
                                idx,
                                format!("Person {}", idx + 1),
                            );
                        }
                    });
            }
        });

        let inact_days = st.legacy_inactivity_days.trim().parse::<u64>().ok();
        let grace_days = st.legacy_grace_days.trim().parse::<u64>().ok();
        let specs_valid =
            compile_legacy_recipient_specs(&st.legacy_rows, &st.legacy_batch_spec).is_ok();
        let windows_valid = inact_days.is_some_and(|d| (30..=1_825).contains(&d))
            && grace_days.is_some_and(|d| (30..=90).contains(&d));
        if !windows_valid {
            ui.label(
                RichText::new(
                    "Choose 30 to 1,825 days of quiet, and 30 to 90 days for you to stop it.",
                )
                .small()
                .color(pal.text_muted),
            );
        }

        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            let blocked = if !specs_valid {
                Some("Check the people and shares")
            } else if !windows_valid {
                Some("Check the number of days")
            } else {
                None
            };
            if Button::primary("Save plan")
                .compact()
                .blocked(blocked)
                .show(ui, &th)
                .clicked()
                && let (Some(inact), Some(grace)) = (inact_days, grace_days)
            {
                let people = compile_legacy_recipient_specs(&st.legacy_rows, &st.legacy_batch_spec)
                    .map(|specs| specs.len())
                    .unwrap_or(st.legacy_rows.len());
                crate::review::request(
                    ui.ctx(),
                    crate::review::Review::new(
                        "You're saving your Legacy plan",
                        "Save plan",
                        UserCommand::Safety(SafetyCommand::SaveLegacyPlan {
                            rows: st.legacy_rows.clone(),
                            raw_batch_spec: st.legacy_batch_spec.trim().to_owned(),
                            inactivity_days: inact,
                            grace_days: grace,
                            deeds_recipient_index: st.legacy_deeds_index,
                        }),
                    )
                    .summary(format!(
                        "If this wallet is quiet for {inact} days, your heirs can start claiming after a {grace}-day stop window."
                    ))
                    .line("Recipients", people.to_string())
                    .line("Quiet period", format!("{inact} days"))
                    .line("Stop window", format!("{grace} days"))
                    .warn("Check each recipient address and share carefully before saving. You can change or clear the plan while your wallet is active."),
                );
            }
            if ui.button("Clear plan").clicked() {
                crate::review::request(
                    ui.ctx(),
                    crate::review::Review::new(
                        "You're clearing your Legacy plan",
                        "Clear plan",
                        UserCommand::Safety(SafetyCommand::ClearLegacyPlan),
                    )
                    .summary("Removes your saved Legacy plan from the network.")
                    .warn("Heirs will not be able to claim under the old plan unless you save a new one."),
                );
            }
        });
    });
}

/// Whether `raw` is a plain public address, not a stealth address, a name or an email-like
/// handle.
fn is_public_non_stealth_recipient(raw: &str) -> bool {
    let t = raw.trim();
    if t.is_empty() {
        return false;
    }
    !(t.starts_with("address/private:")
        || t.starts_with('@')
        || t.starts_with("xcrsid1_")
        || t.contains('@'))
}
