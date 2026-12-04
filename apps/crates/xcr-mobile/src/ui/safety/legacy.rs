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

//! Heartbeat Legacy Split + 1-Tap Check-In + Executor Card + Finalized Gift Scanner, and the
//! Live Veto banner.

use egui::{RichText, Ui};
use xcr_cli::vault_and_legacy_cli::parse_legacy_recipient_specs;
use xcr_sdk::QrCode;
use xcr_types::{Amount, MIN_BASE_FEE_BITS};
use xcr_ui::{Banner, Button, Card, Icon};

use super::{PasteField, State};
use crate::core::controller::safety::{EPOCHS_PER_DAY, SafetyCommand};
use crate::core::{Command, Controller, Snapshot};
use crate::ui::theme::{BODY, CAPTION, Palette};
use crate::ui::widgets::{self, Tone};

const INACTIVITY_DAY_CHOICES: [u64; 5] = [30, 90, 180, 365, 730];

const GRACE_DAY_CHOICES: [u64; 3] = [30, 60, 90];

/// Prominent 1-Tap Live Veto Banner shown whenever `claim_started_epoch.is_some()` and the
/// policy has not finalized yet.
pub fn live_veto_banner(ui: &mut Ui, pal: &Palette, snap: &Snapshot, ctrl: &Controller) {
    let st = &snap.legacy.status;
    let (Some(started), None) = (st.claim_started_epoch, st.finalized_epoch) else {
        return;
    };
    let theme = widgets::th(ui, pal);
    let end_epoch = started.saturating_add(st.grace_epochs);
    let epochs_left = end_epoch.saturating_sub(st.active_epoch);
    let days_left = epochs_left / EPOCHS_PER_DAY;
    let detail = if days_left > 0 {
        format!(
            "A Legacy claim started at epoch {started} ({days_left}d / {epochs_left} epochs left in your grace window). Tap below to veto with zero fee."
        )
    } else {
        format!(
            "A Legacy claim started at epoch {started} ({epochs_left} epochs left in your grace window). Tap below to veto with zero fee."
        )
    };
    let b = Banner::danger("Legacy claim in progress — tap to veto")
        .icon(Icon::Security)
        .message(&detail)
        .action("Cancel Legacy Claim")
        .show(ui, &theme);
    if b.action_clicked && snap.busy.is_none() {
        ctrl.send(Command::Safety(SafetyCommand::CancelLegacyClaim));
    }
}

pub(super) fn legacy_split(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
) {
    let theme = widgets::th(ui, pal);
    let busy = snap.busy.is_some();
    let ls = &snap.legacy.status;

    widgets::callout(
        ui,
        pal,
        Tone::Info,
        "Never Inform While Alive. Beneficiaries cannot detect or view your Legacy Split plan while you are alive. Stealth recipients receive quantum-encrypted 512-byte personal notes unlocked strictly after finalization.",
    );

    let _ = Card::new()
        .title("Heartbeat & Legacy status")
        .show(ui, &theme, |ui| {
            ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
            if ls.has_policy {
                let inact_d = ls.inactivity_epochs / EPOCHS_PER_DAY;
                let grace_d = ls.grace_epochs / EPOCHS_PER_DAY;
                widgets::ok_line(
                    ui,
                    pal,
                    &format!(
                        "Active plan · {} blinded recipient(s)",
                        ls.recipient_count
                    ),
                );
                widgets::kv(
                    ui,
                    pal,
                    "Inactivity window",
                    format!("{inact_d} days ({} epochs)", ls.inactivity_epochs),
                );
                widgets::kv(
                    ui,
                    pal,
                    "Live-veto grace",
                    format!("{grace_d} days ({} epochs)", ls.grace_epochs),
                );
                widgets::kv(
                    ui,
                    pal,
                    "Last active epoch",
                    ls.last_active_epoch.to_string(),
                );
                if let Some(fin) = ls.finalized_epoch {
                    widgets::kv(ui, pal, "Finalized epoch", fin.to_string());
                }
            } else if snap.legacy.synced {
                widgets::note(ui, pal, "No Heartbeat Legacy Split plan is set on this network.");
            } else {
                widgets::note(ui, pal, "Connect to a node to check your on-chain Legacy status.");
            }

            if ls.claim_started_epoch.is_some() && ls.finalized_epoch.is_none() {
                let veto = Button::destructive_confirm("Cancel Legacy Claim")
                    .icon(Icon::Security)
                    .blocked(busy.then_some("Please wait…"))
                    .full_width()
                    .show(ui, &theme);
                if veto.clicked() {
                    ctrl.send(Command::Safety(SafetyCommand::CancelLegacyClaim));
                }
            }

            let ping = Button::secondary("Heartbeat Check-In")
                .icon(Icon::Confirmed)
                .blocked(busy.then_some("Please wait…"))
                .full_width()
                .show(ui, &theme);
            if ping.clicked() {
                ctrl.send(Command::Safety(SafetyCommand::HeartbeatPing));
            }
            widgets::note(
                ui,
                pal,
                "Any normal send or Vault deposit refreshes your liveness automatically. Tap Heartbeat Check-In any time for a zero-fee signed check-in.",
            );

            if ls.has_policy && ls.finalized_epoch.is_none() {
                let clr = Button::destructive("Clear Plan")
                    .blocked(busy.then_some("Please wait…"))
                    .full_width()
                    .show(ui, &theme);
                if clr.clicked() {
                    ctrl.send(Command::Safety(SafetyCommand::ClearLegacyPolicy));
                }
            }
        });

    let _ = Card::new()
        .title("Set up Heartbeat Legacy Split")
        .show(ui, &theme, |ui| {
            ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
            widgets::note(
                ui,
                pal,
                "One beneficiary per line (or separated by ;): <recipient>:<percent>[:<personal note>]. Percentages must add up to 100%. Use a stealth address (xcrstealth2_… or @handle) to attach a private 512-byte note.",
            );
            pal.well().show(ui, |ui| {
                ui.add(
                    egui::TextEdit::multiline(&mut st.legacy_specs)
                        .frame(false)
                        .font(xcr_ui::mono(13.5))
                        .desired_rows(4)
                        .desired_width(f32::INFINITY)
                        .hint_text(
                            "xcrstealth2_…:60:All my love forever\nxcrstealth2_…:40:Build the workshop",
                        ),
                );
            });
            ui.horizontal(|ui| {
                if widgets::pill_icon(ui, pal, Icon::Copy, "Paste").clicked() {
                    st.paste = Some(PasteField::LegacySpecs);
                }
                if !st.legacy_specs.is_empty() && widgets::pill(ui, pal, "Clear").clicked() {
                    st.legacy_specs.clear();
                }
            });

            let parsed_specs = if st.legacy_specs.trim().is_empty() {
                None
            } else {
                Some(parse_legacy_recipient_specs(&st.legacy_specs))
            };
            if let Some(res) = &parsed_specs {
                match res {
                    Ok(specs) => widgets::ok_line(
                        ui,
                        pal,
                        &format!("{} recipient(s) · 100.00% allocated", specs.len()),
                    ),
                    Err(err) => widgets::error(ui, pal, err),
                }
            }

            widgets::label(ui, pal, "Inactivity window before grace starts");
            ui.horizontal_wrapped(|ui| {
                for d in INACTIVITY_DAY_CHOICES {
                    let lbl = match d {
                        365 => String::from("1 year (365d)"),
                        730 => String::from("2 years (730d)"),
                        _ => format!("{d} days"),
                    };
                    if widgets::chip(ui, pal, &lbl, st.legacy_inactivity_days == d).clicked() {
                        st.legacy_inactivity_days = d;
                    }
                }
            });

            widgets::label(ui, pal, "Live-veto grace period");
            ui.horizontal_wrapped(|ui| {
                for d in GRACE_DAY_CHOICES {
                    if widgets::chip(ui, pal, &format!("{d} days"), st.legacy_grace_days == d)
                        .clicked()
                    {
                        st.legacy_grace_days = d;
                    }
                }
            });

            let fee_amt = Amount::from_bits(MIN_BASE_FEE_BITS);
            let specs_ok = matches!(parsed_specs, Some(Ok(_)));
            let has_fee = snap.available() >= fee_amt;
            let (label, can) = if !specs_ok {
                ("Enter recipients adding up to 100%", false)
            } else if !has_fee {
                ("Need a small XCR balance for network fee", false)
            } else if busy {
                ("Please wait…", false)
            } else {
                ("Save Legacy Split Plan", true)
            };
            if widgets::primary(ui, pal, label, can).clicked() {
                ctrl.send(Command::Safety(SafetyCommand::SaveLegacyPolicy {
                    recipients_spec: st.legacy_specs.clone(),
                    inactivity_days: st.legacy_inactivity_days,
                    grace_days: st.legacy_grace_days,
                }));
            }
        });

    let _ = Card::new()
        .title("Shielded-pool Executor Card")
        .show(ui, &theme, |ui| {
            ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
            widgets::note(
                ui,
                pal,
                "Exports an xcrlegacy1_… sweep key with zero spend power. After a Legacy Split finalizes, an executor can sweep private shielded-pool notes strictly into your on-chain beneficiary percentages.",
            );
            match &snap.legacy.executor_card {
                None => {
                    if Button::secondary("Export Executor Card")
                        .icon(Icon::Phrase)
                        .full_width()
                        .show(ui, &theme)
                        .clicked()
                    {
                        ctrl.send(Command::Safety(SafetyCommand::ExportExecutorCard));
                    }
                }
                Some((owner, uri)) => {
                    widgets::kv(
                        ui,
                        pal,
                        "Owner Pocket",
                        RichText::new(owner.short_hex()).monospace().color(pal.text),
                    );
                    let preview: String = uri.chars().take(44).collect();
                    ui.label(
                        RichText::new(format!("{preview}…"))
                            .size(CAPTION)
                            .monospace()
                            .color(pal.text),
                    );
                    ui.horizontal_wrapped(|ui| {
                        if widgets::pill_icon(ui, pal, Icon::Copy, "Copy Executor Card").clicked() {
                            ui.ctx().copy_text(uri.clone());
                        }
                        let qr_label = if st.show_executor_qr {
                            "Hide QR"
                        } else {
                            "Show QR"
                        };
                        if widgets::pill(ui, pal, qr_label).clicked() {
                            st.show_executor_qr = !st.show_executor_qr;
                        }
                        if widgets::pill(ui, pal, "Hide").clicked() {
                            st.show_executor_qr = false;
                            ctrl.send(Command::Safety(SafetyCommand::DismissExecutorCard));
                        }
                    });
                    if st.show_executor_qr {
                        let code = QrCode::encode_str(uri).ok();
                        widgets::qr(ui, code.as_ref(), 200.0, pal.border);
                    }
                }
            }
        });

    let _ = Card::new()
        .title("Finalized Legacy gifts")
        .show(ui, &theme, |ui| {
            ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
            widgets::note(
                ui,
                pal,
                "Checks strictly finalized estates on-chain, decrypts any 512-byte personal note addressed to your stealth key, and claims unclaimed stealth shares into your Pocket.",
            );
            let scan_btn = Button::secondary("Check Finalized Legacy Gifts")
                .icon(Icon::Refresh)
                .blocked(busy.then_some("Please wait…"))
                .full_width()
                .show(ui, &theme);
            if scan_btn.clicked() {
                ctrl.send(Command::Safety(SafetyCommand::CheckFinalizedLegacyGifts));
            }
            if snap.legacy.scanned && snap.legacy.finalized_gifts.is_empty() {
                widgets::note(ui, pal, "No finalized Legacy gifts found for this wallet.");
            }
            for gift in &snap.legacy.finalized_gifts {
                if gift.finalized_epoch == 0 {
                    continue;
                }
                widgets::row_divider(ui, pal, 0.0);
                let share_str = format!("{}.{:02}%", gift.share_bps / 100, gift.share_bps % 100);
                widgets::kv(
                    ui,
                    pal,
                    &format!("From {}", gift.deceased_owner.short_hex()),
                    format!("{share_str} · epoch {}", gift.finalized_epoch),
                );
                if gift.claimed && !gift.claimed_amount.is_zero() {
                    widgets::ok_line(
                        ui,
                        pal,
                        &format!("Claimed {}", snap.show(gift.claimed_amount)),
                    );
                }
                if !gift.personal_note.is_empty() {
                    pal.well().show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(
                            RichText::new("Personal message")
                                .size(CAPTION)
                                .color(pal.text_muted),
                        );
                        ui.add(
                            egui::Label::new(
                                RichText::new(&gift.personal_note)
                                    .size(BODY)
                                    .color(pal.text),
                            )
                            .wrap(),
                        );
                    });
                }
            }
        });
}
