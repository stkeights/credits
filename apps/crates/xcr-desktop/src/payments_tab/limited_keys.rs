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

//! Limited keys: issuing and revoking.

use std::sync::mpsc::Sender;

use eframe::egui;
use eframe::egui::RichText;
use xcr_cli::payments::{KeyStatus, PaymentsAction};
use xcr_sdk::{format_utc_minute, parse_decimal_xcr};
use xcr_types::{Amount, MIN_BASE_FEE_BITS};

use crate::backend::{UiSnapshot, UserCommand};
use crate::review::Review;
use crate::theme_qr::{ThemePalette, primary_button};
use crate::{kit, review};

use super::view::{PaymentsUi, network_label, now_unix, send, short};

/// How long a new limited key lasts.
const KEY_DURATIONS: [(&str, u64); 4] = [
    ("1 hour", 3_600),
    ("1 day", 86_400),
    ("7 days", 7 * 86_400),
    ("30 days", 30 * 86_400),
];

pub(super) fn limited_keys_card(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut PaymentsUi,
    cmd_tx: &Sender<UserCommand>,
) {
    kit::card(ui, &kit::theme(pal), "Limited keys", |ui| {
        // Two kinds of key, one choice at the top (Hick's law); each shows only its own form.
        super::view::choices(ui, &mut st.trade.kind, &["Spending key", "Trading key"]);
        ui.add_space(4.0);
        if st.trade.kind == super::trade_keys::TRADING {
            super::trade_keys::trade_keys(ui, snap, &kit::theme(pal), st);
            return;
        }
        ui.label(
            RichText::new(
                "Give an app or a script its own key with a spending limit, one place it can pay \
                 and an end date. Your wallet's own key never leaves this computer, and you can \
                 revoke a limited key at any time.",
            )
            .small()
            .color(pal.text_muted),
        );

        if let Some(new) = &snap.payments.new_limited_key {
            ui.add_space(6.0);
            pal.well_frame(10, 8).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.label(
                    RichText::new(format!(
                        "Copy the \"{}\" key into the app now. It holds the key's secret, so it \
                         isn't shown again or saved anywhere.",
                        new.label
                    ))
                    .small()
                    .strong()
                    .color(pal.warning),
                );
                let head: String = new.uri.chars().take(40).collect();
                ui.label(
                    RichText::new(format!("{head}… ({} characters)", new.uri.len()))
                        .small()
                        .monospace()
                        .color(pal.text_muted),
                );
                ui.horizontal(|ui| {
                    if ui.button("Copy key").clicked() {
                        ui.ctx().copy_text(new.uri.clone());
                    }
                    if ui.button("Done, it's copied").clicked() {
                        send(cmd_tx, PaymentsAction::DismissNewLimitedKey);
                    }
                });
            });
        }

        ui.add_space(6.0);
        egui::CollapsingHeader::new("Issue a new key")
            .id_salt("issue_limited_key")
            .show(ui, |ui| issue_key_form(ui, snap, pal, st));

        let now = now_unix();
        if !snap.payments.limited_keys.is_empty() {
            ui.add_space(4.0);
            ui.label(RichText::new("Keys you've issued").strong());
        }
        for k in &snap.payments.limited_keys {
            let status = k.status(now);
            pal.well_frame(10, 8).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&k.label).strong());
                    let col = match status {
                        KeyStatus::Active => pal.success,
                        KeyStatus::UsedUp => pal.warning,
                        KeyStatus::Expired | KeyStatus::Revoked => pal.text_muted,
                    };
                    ui.label(RichText::new(status.label()).small().strong().color(col));
                    if matches!(status, KeyStatus::Active | KeyStatus::UsedUp) {
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.button("Revoke").clicked() {
                                review::request(ui.ctx(), revoke_review(snap, k));
                            }
                        });
                    }
                });
                let spent = match k.spent {
                    Some(s) => format!(
                        "Spent {} of {}",
                        snap.display_amount(s),
                        snap.display_amount(k.max_spend)
                    ),
                    None => format!("Limit {}", snap.display_amount(k.max_spend)),
                };
                let pays = k
                    .allowed_recipient
                    .as_ref()
                    .map_or_else(|| String::from("anyone"), short);
                ui.label(
                    RichText::new(format!(
                        "{spent} · Pays {pays} · Ends {}",
                        format_utc_minute(k.expiry_unix)
                    ))
                    .small()
                    .color(pal.text_muted),
                );
            });
        }
        if !snap.payments.limited_keys.is_empty() && ui.small_button("Refresh").clicked() {
            send(cmd_tx, PaymentsAction::RefreshLimitedKeys);
        }
    });
}

fn issue_key_form(ui: &mut egui::Ui, snap: &UiSnapshot, pal: &ThemePalette, st: &mut PaymentsUi) {
    ui.columns(2, |c| {
        c[0].label("Name");
        c[0].add(
            egui::TextEdit::singleline(&mut st.key_label)
                .hint_text("Arcade app")
                .desired_width(f32::INFINITY),
        );
        c[1].label("Spending limit (XCR)");
        c[1].add(
            egui::TextEdit::singleline(&mut st.key_limit)
                .hint_text("10")
                .desired_width(f32::INFINITY),
        );
    });
    ui.label("Can pay (an @handle or xcr1_ address; leave empty for anyone)");
    ui.add(
        egui::TextEdit::singleline(&mut st.key_recipient)
            .hint_text("@arcade or xcr1_…")
            .desired_width(ui.available_width() - 16.0),
    );
    ui.horizontal(|ui| {
        ui.label("Lasts");
        for (i, (label, _)) in KEY_DURATIONS.iter().enumerate() {
            ui.selectable_value(&mut st.key_duration, i, *label);
        }
    });
    let limit = parse_decimal_xcr(st.key_limit.trim()).filter(|a| !a.is_zero());
    let recipient = st.key_recipient.trim();
    let recipient_ok = recipient.is_empty()
        || matches!(
            xcr_sdk::parse_recipient(recipient).map(|p| p.recipient),
            Ok(xcr_sdk::Recipient::Pocket(_) | xcr_sdk::Recipient::Handle(_))
        );
    let (label, can) = if limit.is_none() {
        ("Enter a spending limit", false)
    } else if !recipient_ok {
        ("Use an @handle or xcr1_ address", false)
    } else {
        ("Review key", true)
    };
    ui.add_space(4.0);
    if primary_button(ui, pal, label, can).clicked()
        && let Some(limit) = limit
    {
        let (dur_label, secs) = KEY_DURATIONS[st.key_duration.min(KEY_DURATIONS.len() - 1)];
        let name = if st.key_label.trim().is_empty() {
            String::from("Limited key")
        } else {
            st.key_label.trim().to_owned()
        };
        let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
        let mut r = Review::new(
            "You're issuing a limited key",
            "Issue key",
            UserCommand::Payments(PaymentsAction::IssueLimitedKey {
                label: name.clone(),
                max_spend: limit,
                recipient: recipient.to_owned(),
                valid_for_secs: secs,
            }),
        )
        .hero(format!("Up to {}", snap.display_amount(limit)))
        .line("Name", name)
        .line("Lasts", dur_label)
        .line("Ends", format_utc_minute(now_unix().saturating_add(secs)))
        .line(
            "Fee per payment",
            format!("{} from your balance", fee.format_display()),
        )
        .line("Network", network_label(snap.active_mode));
        r = if recipient.is_empty() {
            r.line("Can pay", "Anyone").warn(
                "With no fixed recipient, whoever holds the key can send up to the limit anywhere.",
            )
        } else {
            r.address("Can pay only", recipient)
        };
        review::request(
            ui.ctx(),
            r.warn(
                "Anyone holding this key can spend up to the limit from your wallet until it ends or you revoke it. Give it only to the app it's for.",
            ),
        );
    }
}

fn revoke_review(snap: &UiSnapshot, k: &xcr_cli::payments::IssuedKey) -> Review {
    Review::new(
        "You're revoking a limited key",
        "Revoke key",
        UserCommand::Payments(PaymentsAction::RevokeLimitedKey {
            session_id: k.session_id,
        }),
    )
    .hero(k.label.clone())
    .line("Still allowed", snap.display_amount(k.remaining()))
    .line("Network fee", "None")
    .warn("The app holding this key can't spend anything more. This can't be undone.")
}

// ---------------------------------------------------------------------------------------------
// Covered fees
// ---------------------------------------------------------------------------------------------
