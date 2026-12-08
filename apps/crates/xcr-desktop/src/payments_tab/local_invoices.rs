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

//! Local-currency invoices: paying one and making one.

use std::sync::mpsc::Sender;

use eframe::egui;
use eframe::egui::RichText;
use xcr_primitives::{Amount, MIN_BASE_FEE_BITS};
use xcr_sdk::format_utc_minute;
use xcr_wallet::payments::PaymentsAction;

use crate::backend::{UiSnapshot, UserCommand};
use crate::review::Review;
use crate::theme_qr::{ThemePalette, primary_button};
use crate::{kit, review};

use super::view::{PaymentsUi, force_open, network_label, now_unix, send};

/// Currencies offered when making an invoice.
const INVOICE_CURRENCIES: [&str; 6] = ["USD", "EUR", "AUD", "GBP", "NZD", "CAD"];

pub(super) fn local_currency_card(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut PaymentsUi,
    cmd_tx: &Sender<UserCommand>,
) {
    kit::card(ui, &kit::theme(pal), "Invoices in dollars or euros", |ui| {
        ui.label(
            RichText::new(
                "Priced in a local currency and paid in XCR at the network's reference price, \
                 the middle of what independent reporters say XCR is worth.",
            )
            .small()
            .color(pal.text_muted),
        );
        ui.add_space(4.0);
        egui::CollapsingHeader::new("Pay an invoice")
            .id_salt("pay_local_invoice")
            .open(force_open(st, "pay_local_invoice"))
            .show(ui, |ui| pay_local_invoice(ui, snap, pal, st, cmd_tx));
        egui::CollapsingHeader::new("Make an invoice")
            .id_salt("make_local_invoice")
            .show(ui, |ui| make_local_invoice(ui, snap, pal, st));
    });
}

fn pay_local_invoice(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut PaymentsUi,
    cmd_tx: &Sender<UserCommand>,
) {
    ui.label("Invoice link (xcr:…?price=…&currency=…)");
    ui.add(
        kit::input(&mut st.local_link)
            .hint_text("xcr:@cafe?price=15.00&currency=USD")
            .desired_width(ui.available_width() - 16.0),
    );
    let link = st.local_link.trim().to_owned();
    let inv = (!link.is_empty()).then(|| xcr_wallet::payments::read_local_invoice(&link));
    if let Some(Err(e)) = &inv {
        ui.label(RichText::new(e.to_string()).small().color(pal.danger));
    }
    let Some(Ok(inv)) = inv else {
        let label = if link.is_empty() {
            "Paste an invoice"
        } else {
            "Check the invoice"
        };
        primary_button(ui, pal, label, false);
        return;
    };
    ui.label(
        RichText::new(format!(
            "{} to {}{}",
            inv.price_text(),
            inv.recipient,
            inv.memo
                .as_ref()
                .map(|m| format!(" · {m}"))
                .unwrap_or_default()
        ))
        .strong(),
    );
    let quote = snap
        .payments
        .local_quote
        .as_ref()
        .filter(|q| q.link == link);
    let Some(q) = quote else {
        if primary_button(ui, pal, "Check the price", true).clicked() {
            send(
                cmd_tx,
                PaymentsAction::QuoteLocalCurrency {
                    invoice: link.clone(),
                },
            );
        }
        return;
    };
    let now = now_unix();
    ui.label(
        RichText::new(format!(
            "About {} at {} ({} reporters, updated {})",
            snap.display_amount(q.xcr_due),
            q.price_text(),
            q.reporters,
            format_utc_minute(q.updated_unix)
        ))
        .small()
        .color(if q.is_stale(now) {
            pal.warning
        } else {
            pal.text_muted
        }),
    );
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let (label, can) = if q.max_xcr.saturating_add(fee) > snap.available_wallet_balance() {
        ("Not enough XCR available", false)
    } else {
        ("Review payment", true)
    };
    ui.horizontal(|ui| {
        if ui.small_button("Check again").clicked() {
            send(
                cmd_tx,
                PaymentsAction::QuoteLocalCurrency {
                    invoice: link.clone(),
                },
            );
        }
    });
    if primary_button(ui, pal, label, can).clicked() {
        review::request(ui.ctx(), local_invoice_review(snap, q, now));
    }
}

fn local_invoice_review(
    snap: &UiSnapshot,
    q: &xcr_wallet::payments::LocalQuote,
    now: u64,
) -> Review {
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let mut r = Review::new(
        "You're paying an invoice",
        format!("Pay {}", q.invoice.price_text()),
        UserCommand::Payments(PaymentsAction::PayLocalCurrency {
            invoice: q.link.clone(),
            max_xcr: q.max_xcr,
        }),
    )
    .hero(q.invoice.price_text())
    .address("To", q.invoice.recipient.clone())
    .line("In XCR, about", snap.display_amount(q.xcr_due))
    .line("At most", snap.display_amount(q.max_xcr))
    .line("Reference price", q.price_text())
    .line(
        "Price from",
        format!(
            "{} reporters, {}",
            q.reporters,
            format_utc_minute(q.updated_unix)
        ),
    )
    .line("Network fee", snap.display_amount(fee))
    .line("Network", network_label(snap.active_mode));
    if let Some(i) = &q.invoice.invoice {
        r = r.line("Invoice", i.clone());
    }
    if let Some(m) = &q.invoice.memo {
        r = r.line("Note", m.clone());
    }
    if q.is_stale(now) {
        r = r.warn("The reference price hasn't been updated for over an hour.");
    }
    r.warn(format!(
        "The network converts at its reference price when the payment settles. If that comes to more than {}, nothing is paid.",
        snap.display_amount(q.max_xcr)
    ))
    .warn("Check the address. Payments can't be undone.")
}

fn make_local_invoice(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut PaymentsUi,
) {
    ui.horizontal(|ui| {
        ui.label("Price");
        ui.add(
            kit::input(&mut st.local_make_price)
                .hint_text("15.00")
                .desired_width(90.0),
        );
        for (i, c) in INVOICE_CURRENCIES.iter().enumerate() {
            ui.selectable_value(&mut st.local_make_currency, i, *c);
        }
    });
    ui.label("Note (optional)");
    ui.add(
        kit::input(&mut st.local_make_memo)
            .hint_text("Lunch")
            .desired_width(ui.available_width() - 16.0),
    );
    let Some(cents) = xcr_sdk::merchant_checkout::parse_cents(&st.local_make_price) else {
        ui.label(
            RichText::new("Enter a price like 15 or 15.50.")
                .small()
                .color(pal.text_muted),
        );
        return;
    };
    let inv = xcr_sdk::merchant_checkout::LocalCurrencyInvoice {
        recipient: xcr_primitives::Hash32(snap.account_address.0).to_hex(),
        currency: INVOICE_CURRENCIES[st.local_make_currency.min(INVOICE_CURRENCIES.len() - 1)]
            .to_owned(),
        fiat_cents: cents,
        invoice: None,
        memo: Some(st.local_make_memo.trim().to_owned()).filter(|m| !m.is_empty()),
    };
    let link = inv.to_uri();
    if st.local_qr.as_ref().is_none_or(|(s, _)| *s != link) {
        st.local_qr = xcr_sdk::QrCode::encode_str(&link)
            .ok()
            .map(|q| (link.clone(), q));
    }
    ui.label(
        RichText::new(format!(
            "Asks for {} paid in XCR to your address at the reference price when they pay.",
            inv.price_text()
        ))
        .small()
        .color(pal.text_muted),
    );
    ui.vertical_centered(|ui| {
        crate::theme_qr::draw_qr_code(ui, st.local_qr.as_ref().map(|(_, q)| q), 150.0, pal.border);
    });
    if ui.button("Copy invoice link").clicked() {
        ui.ctx().copy_text(link);
    }
}
