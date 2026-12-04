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

//! Pre-signed transfers: prepare, sign and send. A transfer with a "can be sent from" date,
//! and cancelling by moving the lane, are in `presigned_later.rs`.

use std::sync::mpsc::Sender;

use eframe::egui;
use eframe::egui::RichText;
use xcr_cli::payments::PaymentsAction;
use xcr_sdk::parse_decimal_xcr;

use crate::backend::presigned_later::LaterCommand;
use crate::backend::{UiSnapshot, UserCommand};
use crate::review::Review;
use crate::theme_qr::{ThemePalette, primary_button};
use crate::{kit, review};

use super::presigned_later as later;
use super::view::{PaymentsUi, force_open, network_label, now_unix, send};

/// Saves `text` to the Downloads folder (or the app folder), returning where.
fn save_text(app_hint: &str, text: &str) -> Result<std::path::PathBuf, String> {
    let dir = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(|h| std::path::PathBuf::from(h).join("Downloads"))
        .filter(|d| d.is_dir())
        .ok_or_else(|| String::from("Couldn't find your Downloads folder."))?;
    let path = dir.join(app_hint);
    std::fs::write(&path, text).map_err(|e| format!("Couldn't save: {e}"))?;
    Ok(path)
}

pub(super) fn presigned_card(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut PaymentsUi,
    cmd_tx: &Sender<UserCommand>,
) {
    kit::card(ui, &kit::theme(pal), "Pre-signed transfers", |ui| {
        ui.label(
            RichText::new(
                "Prepare a transfer on an online device, sign it on the device that holds the \
                 key (it can stay offline), and send it whenever you like. Each one is numbered on \
                 its own payment lane, apart from your everyday payments, so it stays valid while \
                 you keep paying as usual.",
            )
            .small()
            .color(pal.text_muted),
        );
        ui.add_space(4.0);
        egui::CollapsingHeader::new("1. Prepare")
            .id_salt("presigned_prepare")
            .show(ui, |ui| presigned_prepare(ui, snap, pal, st, cmd_tx));
        egui::CollapsingHeader::new("2. Sign")
            .id_salt("presigned_sign")
            .open(force_open(st, "presigned_sign"))
            .show(ui, |ui| presigned_sign(ui, snap, pal, st, cmd_tx));
        egui::CollapsingHeader::new("3. Send")
            .id_salt("presigned_send")
            .open(force_open(st, "presigned_send"))
            .show(ui, |ui| presigned_send(ui, snap, pal, st));
    });
}

fn presigned_prepare(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut PaymentsUi,
    cmd_tx: &Sender<UserCommand>,
) {
    let unsigned = if snap.payments.presigned_unsigned.is_empty() {
        &snap.presigned_later.unsigned
    } else {
        &snap.payments.presigned_unsigned
    };
    if !unsigned.is_empty() {
        if st.qr_cache.as_ref().is_none_or(|(s, _)| s != unsigned) {
            st.qr_cache = xcr_sdk::QrCode::encode_str(unsigned)
                .ok()
                .map(|q| (unsigned.clone(), q));
        }
        ui.label(
            RichText::new("Scan or copy this into the signing device's step 2.")
                .small()
                .strong()
                .color(pal.warning),
        );
        ui.vertical_centered(|ui| {
            crate::theme_qr::draw_qr_code(
                ui,
                st.qr_cache.as_ref().map(|(_, q)| q),
                180.0,
                pal.border,
            );
        });
        ui.horizontal(|ui| {
            if ui.button("Copy").clicked() {
                ui.ctx().copy_text(unsigned.clone());
            }
            if ui.button("Use it here (step 2)").clicked() {
                st.pre_unsigned_in = unsigned.clone();
            }
            if ui.button("Done").clicked() {
                send(cmd_tx, PaymentsAction::DismissPresigned);
                let _ = cmd_tx.send(UserCommand::PresignedLater(LaterCommand::Dismiss));
            }
        });
        return;
    }
    ui.label("From (leave empty for this wallet, or a cold wallet's xcr1_ address)");
    ui.add(
        egui::TextEdit::singleline(&mut st.pre_from)
            .hint_text(snap.short_address.as_str())
            .desired_width(ui.available_width() - 16.0),
    );
    ui.columns(2, |c| {
        c[0].label("To (@handle or xcr1_ address)");
        c[0].add(
            egui::TextEdit::singleline(&mut st.pre_to)
                .hint_text("@landlord")
                .desired_width(f32::INFINITY),
        );
        c[1].label("Amount (XCR)");
        c[1].add(
            egui::TextEdit::singleline(&mut st.pre_amount)
                .hint_text("250")
                .desired_width(f32::INFINITY),
        );
    });
    let to_ok = matches!(
        xcr_sdk::parse_recipient(st.pre_to.trim()).map(|p| p.recipient),
        Ok(xcr_sdk::Recipient::Pocket(_) | xcr_sdk::Recipient::Handle(_))
    );
    let amount = parse_decimal_xcr(st.pre_amount.trim()).filter(|a| !a.is_zero());
    ui.add_space(4.0);
    let when = later::when_picker(ui, &kit::theme(pal), &mut st.pre_later);
    let (label, can) = if st.pre_to.trim().is_empty() {
        ("Enter a recipient", false)
    } else if !to_ok {
        ("Use an @handle or xcr1_ address", false)
    } else if amount.is_none() {
        ("Enter an amount", false)
    } else if let Err(missing) = when {
        (missing, false)
    } else {
        ("Prepare transfer", true)
    };
    // Preparing signs nothing and moves nothing, so there's no review here; signing has one.
    if primary_button(ui, pal, label, can).clicked()
        && let Some(amount) = amount
    {
        let from = if st.pre_from.trim().is_empty() {
            xcr_types::Hash32(snap.pocket_address.0).to_hex()
        } else {
            st.pre_from.trim().to_owned()
        };
        let to = st.pre_to.trim().to_owned();
        let _ = cmd_tx.send(match when {
            Ok(not_before_unix) if not_before_unix > 0 => {
                UserCommand::PresignedLater(LaterCommand::Prepare {
                    from,
                    to,
                    amount,
                    not_before_unix,
                })
            }
            _ => UserCommand::Payments(PaymentsAction::PreparePresigned { from, to, amount }),
        });
    }
}

fn presigned_sign(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut PaymentsUi,
    cmd_tx: &Sender<UserCommand>,
) {
    let signed = if snap.payments.presigned_signed.is_empty() {
        &snap.presigned_later.signed
    } else {
        &snap.payments.presigned_signed
    };
    if !signed.is_empty() {
        ui.label(
            RichText::new(format!(
                "Signed. Carry it to an online device's step 3 and send it when you're ready. It \
                 is {} characters (too long for one QR code), so copy it or save it to a file.",
                signed.len()
            ))
            .small()
            .strong()
            .color(pal.warning),
        );
        ui.horizontal(|ui| {
            if ui.button("Copy").clicked() {
                ui.ctx().copy_text(signed.clone());
            }
            if ui.button("Save to Downloads").clicked() {
                let name = format!("credits-presigned-{}.txt", now_unix());
                st.pre_saved =
                    Some(save_text(&name, signed).map(|p| format!("Saved to {}", p.display())));
            }
            if ui.button("Use it here (step 3)").clicked() {
                st.pre_signed_in = signed.clone();
            }
            if ui.button("Done").clicked() {
                st.pre_saved = None;
                send(cmd_tx, PaymentsAction::DismissPresigned);
                let _ = cmd_tx.send(UserCommand::PresignedLater(LaterCommand::Dismiss));
            }
        });
        match &st.pre_saved {
            Some(Ok(m)) => {
                ui.label(RichText::new(m.to_string()).small().color(pal.success));
            }
            Some(Err(e)) => {
                ui.label(RichText::new(e.to_string()).small().color(pal.danger));
            }
            None => {}
        }
        return;
    }
    ui.label("Prepared transfer (xcrpresigned1_… or xcrpresigned2_…)");
    ui.add(
        egui::TextEdit::singleline(&mut st.pre_unsigned_in)
            .hint_text("xcrpresigned1_…")
            .desired_width(ui.available_width() - 16.0),
    );
    let code = st.pre_unsigned_in.trim().to_owned();
    if code.starts_with(xcr_sdk::PresignedTransferV2::PREFIX) {
        return later::sign_step(ui, &kit::theme(pal), snap, code);
    }
    let t = (!code.is_empty()).then(|| xcr_cli::payments::read_presigned_unsigned(&code));
    let mine = matches!(&t, Some(Ok(t)) if t.sender == snap.pocket_address);
    match &t {
        Some(Err(e)) => {
            ui.label(RichText::new(e.to_string()).small().color(pal.danger));
        }
        Some(Ok(_)) if !mine => {
            ui.label(
                RichText::new("This transfer is from another wallet. Sign it on that wallet.")
                    .small()
                    .color(pal.danger),
            );
        }
        _ => {}
    }
    let (label, can) = match &t {
        None => ("Paste a prepared transfer", false),
        Some(Err(_)) => ("Check the transfer", false),
        Some(Ok(_)) if !mine => ("Not from this wallet", false),
        Some(Ok(_)) => ("Review", true),
    };
    if primary_button(ui, pal, label, can).clicked()
        && let Some(Ok(t)) = t
    {
        review::request(
            ui.ctx(),
            Review::new(
                "You're signing a transfer to send later",
                "Sign transfer",
                UserCommand::Payments(PaymentsAction::SignPresigned { unsigned: code }),
            )
            .hero(snap.display_amount(t.amount))
            .address("To", xcr_types::Hash32(t.recipient.0).to_hex())
            .line("From", "This wallet")
            .line("Network fee", snap.display_amount(t.fee))
            .line("Total", snap.display_amount(t.amount.saturating_add(t.fee)))
            .line("Payment lane", format!("{} (slot {})", t.lane_id, t.lane_seq))
            .warn("Anyone holding the signed transfer can send it, once, at any time. It doesn't expire: to stop it, use Cancel in step 3.")
            .warn("Check the address. Payments can't be undone."),
        );
    }
}

fn presigned_send(ui: &mut egui::Ui, snap: &UiSnapshot, pal: &ThemePalette, st: &mut PaymentsUi) {
    ui.label("Signed transfer");
    ui.add(
        egui::TextEdit::singleline(&mut st.pre_signed_in)
            .hint_text("xcrpresigned1_…:…:…")
            .desired_width(ui.available_width() - 16.0),
    );
    let code = st.pre_signed_in.trim().to_owned();
    if code.starts_with(xcr_sdk::PresignedTransferV2::PREFIX) {
        return later::send_step(ui, &kit::theme(pal), snap, code);
    }
    let s = (!code.is_empty()).then(|| xcr_cli::payments::read_presigned_signed(&code));
    if let Some(Err(e)) = &s {
        ui.label(RichText::new(e.to_string()).small().color(pal.danger));
    }
    let (label, can) = match &s {
        None => ("Paste a signed transfer", false),
        Some(Err(_)) => ("Check the transfer", false),
        Some(Ok(_)) => ("Review", true),
    };
    let mine = matches!(&s, Some(Ok(s)) if s.transfer.sender == snap.pocket_address);
    ui.horizontal(|ui| {
        let w = if mine {
            (ui.available_width() - 8.0) / 2.0
        } else {
            ui.available_width()
        };
        let go = ui.add_enabled(
            can,
            egui::Button::new(RichText::new(label).strong()).min_size(egui::vec2(w, 36.0)),
        );
        if go.clicked()
            && let Some(Ok(s)) = &s
        {
            let t = &s.transfer;
            review::request(
                ui.ctx(),
                Review::new(
                    "You're sending a pre-signed transfer",
                    format!("Send {}", t.amount.format_display()),
                    UserCommand::Payments(PaymentsAction::BroadcastPresigned {
                        signed: code.clone(),
                    }),
                )
                .hero(snap.display_amount(t.amount))
                .address("To", xcr_types::Hash32(t.recipient.0).to_hex())
                .line("From", t.sender.short_hex())
                .line("Network fee", snap.display_amount(t.fee))
                .line("Total", snap.display_amount(t.amount.saturating_add(t.fee)))
                .line("Network", network_label(snap.active_mode))
                .warn("Check the address. Payments can't be undone."),
            );
        }
        // Cancelling moves the lane past the transfer (one way for both kinds), which also stops
        // any earlier unsent transfer on that lane and sends nothing to anyone.
        if mine
            && ui
                .add(egui::Button::new("Cancel this transfer").min_size(egui::vec2(w, 36.0)))
                .clicked()
            && let Some(Ok(s)) = &s
        {
            let t = &s.transfer;
            review::request(
                ui.ctx(),
                later::cancel_review(
                    snap,
                    code.clone(),
                    t.amount,
                    t.recipient,
                    t.lane_id,
                    t.lane_seq,
                ),
            );
        }
    });
}

// ---------------------------------------------------------------------------------------------
// Pay buttons
// ---------------------------------------------------------------------------------------------
