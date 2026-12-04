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

//! Pay buttons: opening one and making one.

use std::sync::mpsc::Sender;

use eframe::egui;
use eframe::egui::RichText;
use xcr_cli::payments::PaymentsAction;
use xcr_sdk::parse_decimal_xcr;
use xcr_types::{Amount, MIN_BASE_FEE_BITS};

use crate::backend::{UiSnapshot, UserCommand};
use crate::review::Review;
use crate::theme_qr::{ThemePalette, primary_button};
use crate::{kit, review};

use super::view::{PaymentsUi, force_open, network_label, send};

/// What a pay button pays to when this wallet creates one: its handle, or its full address.
fn my_pay_target(snap: &UiSnapshot) -> String {
    if snap.claimed_handle.trim().is_empty() {
        xcr_types::Hash32(snap.pocket_address.0).to_hex()
    } else {
        snap.claimed_handle.trim().to_owned()
    }
}

pub(super) fn pay_buttons_card(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut PaymentsUi,
    cmd_tx: &Sender<UserCommand>,
) {
    kit::card(ui, &kit::theme(pal), "Pay buttons", |ui| {
        ui.label(
            RichText::new(
                "A pay button is a payment a website offers. Open one to see exactly what it \
                 pays and to whom before you pay, or make one for your own site.",
            )
            .small()
            .color(pal.text_muted),
        );
        ui.add_space(4.0);
        egui::CollapsingHeader::new("Open a pay button")
            .id_salt("open_pay_button")
            .open(force_open(st, "open_pay_button"))
            .show(ui, |ui| open_pay_button_ui(ui, snap, pal, st, cmd_tx));
        egui::CollapsingHeader::new("Make a pay button")
            .id_salt("make_pay_button")
            .show(ui, |ui| make_pay_button_ui(ui, snap, pal, st));
    });
}

fn open_pay_button_ui(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut PaymentsUi,
    cmd_tx: &Sender<UserCommand>,
) {
    let Some(opened) = &snap.payments.pay_button else {
        ui.label("Pay button address (http://…/api/pay-button?…), its code, or an xcr: link");
        ui.add(
            egui::TextEdit::singleline(&mut st.pb_source)
                .hint_text("http://shop.example/api/pay-button?amount=5.00&label=Coffee")
                .desired_width(ui.available_width() - 16.0),
        );
        let can = !st.pb_source.trim().is_empty();
        if primary_button(
            ui,
            pal,
            if can { "Open" } else { "Paste a pay button" },
            can,
        )
        .clicked()
        {
            send(
                cmd_tx,
                PaymentsAction::OpenPayButton {
                    source: st.pb_source.trim().to_owned(),
                },
            );
        }
        return;
    };
    let b = &opened.button;
    pal.well_frame(10, 8).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.label(RichText::new(&b.title).strong());
        if !b.label.is_empty() {
            ui.label(&b.label);
        }
        if !b.description.is_empty() {
            ui.label(RichText::new(&b.description).small().color(pal.text_muted));
        }
        let from = if opened.from_host.is_empty() {
            String::from("pasted")
        } else {
            format!("from {}", opened.from_host)
        };
        ui.label(
            RichText::new(format!("Pay button {from}"))
                .small()
                .color(pal.text_muted),
        );
    });
    for action in &b.actions {
        let choice = xcr_cli::payments::read_pay_button_choice(action);
        ui.horizontal(|ui| match &choice {
            Ok(c) => {
                let amount = c.amount.or_else(|| {
                    parse_decimal_xcr(st.pb_pay_amount.trim()).filter(|a| !a.is_zero())
                });
                if c.amount.is_none() {
                    ui.add(
                        egui::TextEdit::singleline(&mut st.pb_pay_amount)
                            .hint_text("Amount")
                            .desired_width(90.0),
                    );
                }
                let enough = amount.is_some_and(|a| {
                    let fee = if c.covered_by.is_some() {
                        Amount::ZERO
                    } else {
                        Amount::from_bits(MIN_BASE_FEE_BITS)
                    };
                    a.saturating_add(fee) <= snap.available_wallet_balance()
                });
                let label = if amount.is_none() {
                    String::from("Enter an amount")
                } else if !enough {
                    String::from("Not enough XCR")
                } else {
                    c.label.clone()
                };
                if ui
                    .add_enabled(amount.is_some() && enough, egui::Button::new(label))
                    .clicked()
                    && let Some(amount) = amount
                {
                    review::request(ui.ctx(), pay_button_review(snap, opened, c, amount));
                }
            }
            Err(e) => {
                ui.label(
                    RichText::new(format!("{}: {e}", action.label))
                        .small()
                        .color(pal.danger),
                );
            }
        });
    }
    if ui.small_button("Close").clicked() {
        send(cmd_tx, PaymentsAction::DismissPayButton);
    }
}

fn pay_button_review(
    snap: &UiSnapshot,
    opened: &xcr_cli::payments::OpenedPayButton,
    c: &xcr_cli::payments::PayButtonChoice,
    amount: Amount,
) -> Review {
    let source = if opened.from_host.is_empty() {
        String::from("A pasted pay button")
    } else {
        opened.from_host.clone()
    };
    let (command, fee_line, total) = match &c.covered_by {
        Some(host) => (
            UserCommand::Payments(PaymentsAction::PayWithCoveredFee {
                link: c.href.clone(),
                amount,
            }),
            format!("Covered by {host}"),
            amount,
        ),
        None => {
            let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
            (
                UserCommand::SendSimplePayment {
                    to: c.recipient.as_str().to_owned(),
                    amount_str: amount.to_decimal_string(),
                    memo: c.memo.clone().unwrap_or_default(),
                },
                format!("{} (at most)", fee.format_display()),
                amount.saturating_add(fee),
            )
        }
    };
    let mut r = Review::new(
        "You're paying a pay button",
        format!("Pay {}", amount.format_display()),
        command,
    )
    .hero(snap.display_amount(amount))
    .address("To", c.recipient.as_str())
    .line("Pay button", source)
    .line("Choice", c.label.clone())
    .line("Network fee", fee_line)
    .line("Total (at most)", snap.display_amount(total))
    .line("Network", network_label(snap.active_mode));
    if let Some(m) = &c.memo {
        r = r.line("Note", m.clone());
    }
    r.warn("A website chose this recipient and amount. Check them before you pay; payments can't be undone.")
}

fn make_pay_button_ui(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut PaymentsUi,
) {
    ui.columns(2, |c| {
        c[0].label("What it's for");
        c[0].add(
            egui::TextEdit::singleline(&mut st.pb_make_label)
                .hint_text("Coffee")
                .desired_width(f32::INFINITY),
        );
        c[1].label("Amount (XCR)");
        c[1].add(
            egui::TextEdit::singleline(&mut st.pb_make_amount)
                .hint_text("4.95")
                .desired_width(f32::INFINITY),
        );
    });
    let Some(amount) = parse_decimal_xcr(st.pb_make_amount.trim()).filter(|a| !a.is_zero()) else {
        ui.label(
            RichText::new("Enter an amount to make the button.")
                .small()
                .color(pal.text_muted),
        );
        return;
    };
    let label = if st.pb_make_label.trim().is_empty() {
        "Payment"
    } else {
        st.pb_make_label.trim()
    };
    let target = my_pay_target(snap);
    let button =
        xcr_sdk::checkout::PayButton::standard(&target, &amount.to_decimal_string(), label);
    let link = button.actions[0].href.clone();
    if st.pb_qr.as_ref().is_none_or(|(s, _)| *s != link) {
        st.pb_qr = xcr_sdk::QrCode::encode_str(&link)
            .ok()
            .map(|q| (link.clone(), q));
    }
    ui.label(
        RichText::new(format!(
            "Pays {} to {}{}",
            amount.format_display(),
            if snap.claimed_handle.is_empty() {
                "your address "
            } else {
                ""
            },
            target
        ))
        .small()
        .color(pal.text_muted),
    );
    ui.vertical_centered(|ui| {
        crate::theme_qr::draw_qr_code(ui, st.pb_qr.as_ref().map(|(_, q)| q), 150.0, pal.border);
    });
    ui.horizontal_wrapped(|ui| {
        if ui.button("Copy payment link").clicked() {
            ui.ctx().copy_text(link.clone());
        }
        if ui.button("Copy pay button code").clicked() {
            ui.ctx().copy_text(button.to_json());
        }
    });
    ui.label(
        RichText::new(
            "Put the code on your website (or serve it from your Credits gateway's \
             /api/pay-button). If you run the gateway, this shows the button on any page:",
        )
        .small()
        .color(pal.text_muted),
    );
    ui.add(
        egui::TextEdit::singleline(&mut st.pb_gateway)
            .hint_text("Your gateway, e.g. http://shop.example:8080")
            .desired_width(ui.available_width() - 16.0),
    );
    if !st.pb_gateway.trim().is_empty() {
        let html = xcr_sdk::checkout::pay_button_embed_html(
            st.pb_gateway.trim(),
            &amount.to_decimal_string(),
            label,
        );
        ui.label(
            RichText::new(&html)
                .small()
                .monospace()
                .color(pal.text_muted),
        );
        if ui.button("Copy web page code").clicked() {
            ui.ctx().copy_text(html);
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Local-currency invoices
// ---------------------------------------------------------------------------------------------
