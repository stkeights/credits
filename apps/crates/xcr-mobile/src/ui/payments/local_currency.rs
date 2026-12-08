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

//! Local-currency invoices: paying one within an XCR limit, and making one.

use egui::{RichText, Ui};
use xcr_primitives::{Amount, MIN_BASE_FEE_BITS};
use xcr_sdk::format_utc_minute;
use xcr_wallet::payments::PaymentsAction;

use super::{PasteField, State, act};
use crate::core::{Command, Controller, Snapshot, now_secs};
use crate::ui::Review;
use crate::ui::theme::{Palette, SPACE_S};
use crate::ui::widgets::{self, Tone};

/// Currencies offered when making an invoice.
const INVOICE_CURRENCIES: [&str; 6] = ["USD", "EUR", "AUD", "GBP", "NZD", "CAD"];

/// Pay someone's invoice, or make your own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum LocalMode {
    Pay,
    Make,
}

pub(super) fn local_currency(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
) -> Option<Review> {
    ui.add_space(SPACE_S);
    widgets::note(
        ui,
        pal,
        "Priced in dollars or euros and paid in XCR at the network's reference price, the middle \
         of what independent reporters say XCR is worth.",
    );
    ui.horizontal_wrapped(|ui| {
        for (m, label) in [
            (LocalMode::Pay, "Pay an invoice"),
            (LocalMode::Make, "Make one"),
        ] {
            if widgets::chip(ui, pal, label, st.local_mode == m).clicked() {
                st.local_mode = m;
            }
        }
    });
    match st.local_mode {
        LocalMode::Pay => pay_local_invoice(ui, pal, snap, ctrl, st),
        LocalMode::Make => {
            make_local_invoice(ui, pal, snap, st);
            None
        }
    }
}

fn pay_local_invoice(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
) -> Option<Review> {
    let (_, paste) = widgets::field_with_action(
        ui,
        pal,
        "Invoice",
        &mut st.local_link,
        "xcr:…?price=15.00&currency=USD",
        Some("Paste"),
    );
    if paste {
        st.paste = Some(PasteField::LocalLink);
    }
    let link = st.local_link.trim().to_owned();
    let inv = (!link.is_empty()).then(|| xcr_wallet::payments::read_local_invoice(&link));
    if let Some(Err(e)) = &inv {
        widgets::error(ui, pal, e);
    }
    let Some(Ok(inv)) = inv else {
        let label = if link.is_empty() {
            "Paste an invoice"
        } else {
            "Check the invoice"
        };
        ui.add_space(SPACE_S);
        widgets::primary(ui, pal, label, false);
        return None;
    };
    widgets::kv(ui, pal, "Price", RichText::new(inv.price_text()).strong());
    widgets::kv(ui, pal, "To", RichText::new(&inv.recipient));
    let quote = snap
        .payments
        .local_quote
        .as_ref()
        .filter(|q| q.link == link);
    let Some(q) = quote else {
        let can = snap.busy.is_none();
        ui.add_space(SPACE_S);
        if widgets::primary(
            ui,
            pal,
            if can {
                "Check the price"
            } else {
                "Please wait…"
            },
            can,
        )
        .clicked()
        {
            act(
                ctrl,
                PaymentsAction::QuoteLocalCurrency {
                    invoice: link.clone(),
                },
            );
        }
        return None;
    };
    let now = now_secs();
    widgets::kv(
        ui,
        pal,
        "In XCR, about",
        RichText::new(snap.show(q.xcr_due)).strong(),
    );
    widgets::note(
        ui,
        pal,
        &format!(
            "{} from {} reporters, updated {}",
            q.price_text(),
            q.reporters,
            format_utc_minute(q.updated_unix)
        ),
    );
    if q.is_stale(now) {
        widgets::callout(
            ui,
            pal,
            Tone::Warning,
            "The reference price hasn't been updated for over an hour.",
        );
    }
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let (label, can) = if q.max_xcr.saturating_add(fee) > snap.available() {
        ("Not enough XCR", false)
    } else if snap.busy.is_some() {
        ("Please wait…", false)
    } else {
        ("Review", true)
    };
    if widgets::pill(ui, pal, "Check again").clicked() {
        act(
            ctrl,
            PaymentsAction::QuoteLocalCurrency {
                invoice: link.clone(),
            },
        );
    }
    ui.add_space(SPACE_S);
    if !widgets::primary(ui, pal, label, can).clicked() {
        return None;
    }
    let mut r = Review::new(
        "You're paying an invoice",
        format!("Pay {}", q.invoice.price_text()),
        Command::Payments(PaymentsAction::PayLocalCurrency {
            invoice: q.link.clone(),
            max_xcr: q.max_xcr,
        }),
    )
    .hero(q.invoice.price_text())
    .address("To", q.invoice.recipient.clone())
    .line("In XCR, about", snap.show(q.xcr_due))
    .line("At most", snap.show(q.max_xcr))
    .line("Reference price", q.price_text())
    .line("Network fee", snap.show(fee))
    .line("Network", snap.network.label());
    if let Some(m) = &q.invoice.memo {
        r = r.line("Note", m.clone());
    }
    if q.is_stale(now) {
        r = r.warn("The reference price hasn't been updated for over an hour.");
    }
    Some(
        r.warn(format!(
            "The network converts at its reference price when the payment settles. If that comes to more than {}, nothing is paid.",
            snap.show(q.max_xcr)
        ))
        .warn("Check the address. Payments can't be undone."),
    )
}

fn make_local_invoice(ui: &mut Ui, pal: &Palette, snap: &Snapshot, st: &mut State) {
    let unit = INVOICE_CURRENCIES[st.local_make_currency.min(INVOICE_CURRENCIES.len() - 1)];
    widgets::amount(ui, pal, "Price", &mut st.local_make_price, unit, None);
    ui.horizontal_wrapped(|ui| {
        for (i, c) in INVOICE_CURRENCIES.iter().enumerate() {
            if widgets::chip(ui, pal, c, st.local_make_currency == i).clicked() {
                st.local_make_currency = i;
            }
        }
    });
    widgets::field(ui, pal, "Note (optional)", &mut st.local_make_memo, "Lunch");
    let Some(cents) = xcr_sdk::merchant_checkout::parse_cents(&st.local_make_price) else {
        widgets::note(ui, pal, "Enter a price like 15 or 15.50.");
        return;
    };
    let inv = xcr_sdk::merchant_checkout::LocalCurrencyInvoice {
        recipient: snap.full_address_hex.clone(),
        currency: unit.to_owned(),
        fiat_cents: cents,
        invoice: None,
        memo: Some(st.local_make_memo.trim().to_owned()).filter(|m| !m.is_empty()),
    };
    let link = inv.to_uri();
    if st.qr_cache.as_ref().is_none_or(|(s, _)| *s != link) {
        st.qr_cache = xcr_sdk::QrCode::encode_str(&link)
            .ok()
            .map(|q| (link.clone(), q));
    }
    widgets::note(
        ui,
        pal,
        &format!(
            "Asks for {} paid in XCR to your address, at the reference price when they pay.",
            inv.price_text()
        ),
    );
    ui.vertical_centered(|ui| {
        widgets::qr(ui, st.qr_cache.as_ref().map(|(_, q)| q), 200.0, pal.border);
    });
    if widgets::pill(ui, pal, "Copy invoice link").clicked() {
        ui.ctx().copy_text(link);
    }
}
