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

//! Covered fees: asking for cover, paying a covered link and covering someone's fee.

use std::sync::mpsc::Sender;

use eframe::egui;
use eframe::egui::RichText;
use xcr_cli::payments::PaymentsAction;
use xcr_sdk::{format_utc_minute, parse_decimal_xcr};
use xcr_types::{Amount, MIN_BASE_FEE_BITS};

use crate::backend::{UiSnapshot, UserCommand};
use crate::review::Review;
use crate::theme_qr::{ThemePalette, primary_button};
use crate::{kit, review};

use super::view::{PaymentsUi, force_open, network_label, now_unix, send, short};

pub(super) fn covered_fees_card(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut PaymentsUi,
    cmd_tx: &Sender<UserCommand>,
) {
    kit::card(ui, &kit::theme(pal), "Fee covered by someone else", |ui| {
        ui.label(
            RichText::new(
                "A shop or a friend can pay your network fee. You pay exactly the amount; if \
                 nobody covers the fee, nothing is spent.",
            )
            .small()
            .color(pal.text_muted),
        );
        ui.add_space(4.0);
        egui::CollapsingHeader::new("Pay a shop's link that covers the fee")
            .id_salt("pay_covered_link")
            .open(force_open(st, "pay_covered_link"))
            .show(ui, |ui| pay_covered_link(ui, snap, pal, st));
        egui::CollapsingHeader::new("Ask someone to cover your fee")
            .id_salt("ask_cover")
            .show(ui, |ui| ask_for_cover(ui, snap, pal, st, cmd_tx));
        egui::CollapsingHeader::new("Cover someone's fee")
            .id_salt("cover_someone")
            .open(force_open(st, "cover_someone"))
            .show(ui, |ui| cover_someones_fee(ui, snap, pal, st));
    });
}

fn pay_covered_link(ui: &mut egui::Ui, snap: &UiSnapshot, pal: &ThemePalette, st: &mut PaymentsUi) {
    ui.label("Payment link (xcr:… with the shop's cover offer)");
    ui.add(
        egui::TextEdit::singleline(&mut st.cover_link)
            .hint_text("xcr:…?amount=4.95&cover=http://…")
            .desired_width(ui.available_width() - 16.0),
    );
    let link = st.cover_link.trim().to_owned();
    let info = (!link.is_empty()).then(|| xcr_cli::payments::read_covered_link(&link));
    if let Some(Err(e)) = &info {
        ui.label(RichText::new(e.to_string()).small().color(pal.danger));
    }
    let fixed = info
        .as_ref()
        .and_then(|i| i.as_ref().ok())
        .and_then(|i| i.amount);
    if fixed.is_none() {
        ui.label("Amount (XCR)");
        ui.add(
            egui::TextEdit::singleline(&mut st.cover_amount)
                .hint_text("4.95")
                .desired_width(ui.available_width() - 16.0),
        );
    }
    let amount = fixed
        .or_else(|| parse_decimal_xcr(st.cover_amount.trim()))
        .filter(|a| !a.is_zero());
    let (label, can) = match (&info, amount) {
        (None, _) => ("Paste a payment link", false),
        (Some(Err(_)), _) => ("Check the link", false),
        (_, None) => ("Enter an amount", false),
        (_, Some(a)) if a > snap.available_wallet_balance() => ("Not enough XCR available", false),
        _ => ("Review payment", true),
    };
    if primary_button(ui, pal, label, can).clicked()
        && let (Some(Ok(i)), Some(amount)) = (info, amount)
    {
        let mut r = Review::new(
            "You're paying",
            format!("Pay {}", amount.format_display()),
            UserCommand::Payments(PaymentsAction::PayWithCoveredFee {
                link: link.clone(),
                amount,
            }),
        )
        .hero(snap.display_amount(amount))
        .address("To", i.recipient.clone())
        .line("Network fee", format!("Covered by {}", i.cover_host))
        .line("Total", snap.display_amount(amount))
        .line("Network", network_label(snap.active_mode));
        if let Some(m) = i.memo {
            r = r.line("Note", m);
        }
        review::request(
            ui.ctx(),
            r.warn(format!(
                "Your wallet sends the signed payment to {}, which adds the fee and submits it. If it doesn't, nothing is spent.",
                i.cover_host
            ))
            .warn("Check the address. Payments can't be undone."),
        );
    }
}

fn ask_for_cover(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut PaymentsUi,
    cmd_tx: &Sender<UserCommand>,
) {
    let code = &snap.payments.fee_cover_request;
    if !code.is_empty() {
        pal.well_frame(10, 8).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(
                RichText::new(
                    "Send this request to whoever covers the fee. It works for an hour and \
                     pays only the recipient you chose.",
                )
                .small()
                .strong()
                .color(pal.warning),
            );
            let head: String = code.chars().take(40).collect();
            ui.label(
                RichText::new(format!("{head}… ({} characters)", code.len()))
                    .small()
                    .monospace()
                    .color(pal.text_muted),
            );
            ui.horizontal(|ui| {
                if ui.button("Copy request").clicked() {
                    ui.ctx().copy_text(code.clone());
                }
                if ui.button("Done").clicked() {
                    send(cmd_tx, PaymentsAction::DismissFeeCoverRequest);
                }
            });
        });
        return;
    }
    ui.columns(2, |c| {
        c[0].label("To (@handle or xcr1_ address)");
        c[0].add(
            egui::TextEdit::singleline(&mut st.ask_to)
                .hint_text("@shop")
                .desired_width(f32::INFINITY),
        );
        c[1].label("Amount (XCR)");
        c[1].add(
            egui::TextEdit::singleline(&mut st.ask_amount)
                .hint_text("5.00")
                .desired_width(f32::INFINITY),
        );
    });
    let to = st.ask_to.trim().to_owned();
    let to_ok = matches!(
        xcr_sdk::parse_recipient(&to).map(|p| p.recipient),
        Ok(xcr_sdk::Recipient::Pocket(_) | xcr_sdk::Recipient::Handle(_))
    );
    let amount = parse_decimal_xcr(st.ask_amount.trim()).filter(|a| !a.is_zero());
    let (label, can) = if to.is_empty() {
        ("Enter a recipient", false)
    } else if !to_ok {
        ("Use an @handle or xcr1_ address", false)
    } else if amount.is_none() {
        ("Enter an amount", false)
    } else if amount.is_some_and(|a| a > snap.available_wallet_balance()) {
        ("Not enough XCR available", false)
    } else {
        ("Review request", true)
    };
    if primary_button(ui, pal, label, can).clicked()
        && let Some(amount) = amount
    {
        review::request(
            ui.ctx(),
            Review::new(
                "You're signing a payment for someone else to send",
                "Sign request",
                UserCommand::Payments(PaymentsAction::MakeFeeCoverRequest {
                    to: to.clone(),
                    amount,
                }),
            )
            .hero(snap.display_amount(amount))
            .address("To", to)
            .line("Network fee", "Paid by whoever covers it")
            .line("Works for", "1 hour")
            .line("Network", network_label(snap.active_mode))
            .warn("Whoever covers the fee can send this payment until it expires. It can only pay this recipient this amount.")
            .warn("Check the address. Payments can't be undone."),
        );
    }
}

fn cover_someones_fee(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut PaymentsUi,
) {
    ui.label("Their request (xcrfeecover1_…)");
    ui.add(
        egui::TextEdit::singleline(&mut st.cover_code)
            .hint_text("xcrfeecover1_…")
            .desired_width(ui.available_width() - 16.0),
    );
    let code = st.cover_code.trim().to_owned();
    let req = (!code.is_empty()).then(|| xcr_cli::payments::read_fee_cover_code(&code, now_unix()));
    if let Some(Err(e)) = &req {
        ui.label(RichText::new(e.to_string()).small().color(pal.danger));
    }
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let (label, can) = match &req {
        None => ("Paste a request", false),
        Some(Err(_)) => ("Check the request", false),
        Some(Ok(_)) if fee > snap.available_wallet_balance() => {
            ("Not enough XCR for the fee", false)
        }
        Some(Ok(_)) => ("Review", true),
    };
    if primary_button(ui, pal, label, can).clicked()
        && let Some(Ok(r)) = req
    {
        review::request(
            ui.ctx(),
            Review::new(
                "You're covering a network fee",
                format!("Pay fee of {}", fee.format_display()),
                UserCommand::Payments(PaymentsAction::CoverFee { code: code.clone() }),
            )
            .hero(snap.display_amount(fee))
            .line("Their payment", snap.display_amount(r.amount))
            .line("From", short(&r.payer()))
            .address("To", xcr_types::Hash32(r.recipient.0).to_hex())
            .line("Expires", format_utc_minute(r.grant.expiry_unix))
            .warn("You pay only the network fee. Their payment comes from their own wallet."),
        );
    }
}

// ---------------------------------------------------------------------------------------------
// Pre-signed transfers
// ---------------------------------------------------------------------------------------------
