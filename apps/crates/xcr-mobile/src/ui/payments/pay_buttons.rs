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

//! Pay buttons: opening and paying a website's button, and making one.

use egui::{RichText, Ui};
use xcr_primitives::{Amount, MIN_BASE_FEE_BITS};
use xcr_sdk::parse_decimal_xcr;
use xcr_wallet::payments::PaymentsAction;

use super::{PasteField, State, act};
use crate::core::{Command, Controller, Snapshot};
use crate::ui::Review;
use crate::ui::theme::{BODY, Palette, SPACE_S, SUBHEAD};
use crate::ui::widgets;

/// Open someone's pay button, or make your own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ButtonMode {
    Open,
    Make,
}

pub(super) fn pay_buttons(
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
        "A pay button is a payment a website offers. Open one to see exactly what it pays and to \
         whom before you pay, or make one to share.",
    );
    ui.horizontal_wrapped(|ui| {
        for (m, label) in [(ButtonMode::Open, "Open"), (ButtonMode::Make, "Make")] {
            if widgets::chip(ui, pal, label, st.pb_mode == m).clicked() {
                st.pb_mode = m;
            }
        }
    });
    match st.pb_mode {
        ButtonMode::Open => open_pay_button(ui, pal, snap, ctrl, st),
        ButtonMode::Make => {
            make_pay_button(ui, pal, snap, st);
            None
        }
    }
}

fn open_pay_button(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
) -> Option<Review> {
    let Some(opened) = &snap.payments.pay_button else {
        let (_, paste) = widgets::field_with_action(
            ui,
            pal,
            "Pay button",
            &mut st.pb_source,
            "http://…/api/pay-button?… or xcr:…",
            Some("Paste"),
        );
        if paste {
            st.paste = Some(PasteField::PbSource);
        }
        let can = !st.pb_source.trim().is_empty() && snap.busy.is_none();
        ui.add_space(SPACE_S);
        if widgets::primary(
            ui,
            pal,
            if can { "Open" } else { "Paste a pay button" },
            can,
        )
        .clicked()
        {
            act(
                ctrl,
                PaymentsAction::OpenPayButton {
                    source: st.pb_source.trim().to_owned(),
                },
            );
        }
        return None;
    };
    let b = &opened.button;
    pal.well().show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.label(RichText::new(&b.title).size(BODY).strong().color(pal.text));
        if !b.label.is_empty() {
            ui.label(RichText::new(&b.label).size(SUBHEAD).color(pal.text));
        }
        if !b.description.is_empty() {
            widgets::note(ui, pal, &b.description);
        }
        let from = if opened.from_host.is_empty() {
            String::from("Pasted pay button")
        } else {
            format!("From {}", opened.from_host)
        };
        widgets::note(ui, pal, &from);
    });
    let mut review = None;
    for action in &b.actions {
        match xcr_wallet::payments::read_pay_button_choice(action) {
            Ok(c) => {
                if c.amount.is_none() {
                    widgets::amount(ui, pal, "Amount", &mut st.pb_pay_amount, "XCR", None);
                }
                let amount = c.amount.or_else(|| {
                    parse_decimal_xcr(st.pb_pay_amount.trim()).filter(|a| !a.is_zero())
                });
                let fee = if c.covered_by.is_some() {
                    Amount::ZERO
                } else {
                    Amount::from_bits(MIN_BASE_FEE_BITS)
                };
                let (label, can) = match amount {
                    None => (String::from("Enter an amount"), false),
                    Some(a) if a.saturating_add(fee) > snap.available() => {
                        (String::from("Not enough XCR"), false)
                    }
                    Some(_) if snap.busy.is_some() => (String::from("Please wait…"), false),
                    Some(_) => (c.label.clone(), true),
                };
                if widgets::primary(ui, pal, &label, can).clicked()
                    && let Some(amount) = amount
                {
                    review = Some(pay_button_review(snap, opened, &c, amount));
                }
            }
            Err(e) => widgets::error(ui, pal, &format!("{}: {e}", action.label)),
        }
    }
    if widgets::pill(ui, pal, "Close").clicked() {
        act(ctrl, PaymentsAction::DismissPayButton);
    }
    review
}

fn pay_button_review(
    snap: &Snapshot,
    opened: &xcr_wallet::payments::OpenedPayButton,
    c: &xcr_wallet::payments::PayButtonChoice,
    amount: Amount,
) -> Review {
    let source = if opened.from_host.is_empty() {
        String::from("Pasted")
    } else {
        opened.from_host.clone()
    };
    let (command, fee_line, total) = match &c.covered_by {
        Some(host) => (
            Command::Payments(PaymentsAction::PayWithCoveredFee {
                link: c.href.clone(),
                amount,
            }),
            format!("Covered by {host}"),
            amount,
        ),
        None => {
            let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
            (
                Command::Send {
                    to: c.recipient.clone(),
                    amount,
                    memo: if c.recipient.is_private() {
                        c.memo.clone().unwrap_or_default()
                    } else {
                        String::new()
                    },
                },
                format!("{} (at most)", snap.show(fee)),
                amount.saturating_add(fee),
            )
        }
    };
    let mut r = Review::new(
        "You're paying a pay button",
        format!("Pay {}", snap.show(amount)),
        command,
    )
    .hero(snap.show(amount))
    .address("To", c.recipient.as_str())
    .line("Pay button", source)
    .line("Choice", c.label.clone())
    .line("Network fee", fee_line)
    .line("Total (at most)", snap.show(total))
    .line("Network", snap.network.label());
    if let Some(m) = &c.memo {
        r = r.line("Note", m.clone());
    }
    r.warn("A website chose this recipient and amount. Check them before you pay; payments can't be undone.")
}

fn make_pay_button(ui: &mut Ui, pal: &Palette, snap: &Snapshot, st: &mut State) {
    widgets::field(ui, pal, "What it's for", &mut st.pb_make_label, "Coffee");
    widgets::amount(ui, pal, "Amount", &mut st.pb_make_amount, "XCR", None);
    let Some(amount) = parse_decimal_xcr(st.pb_make_amount.trim()).filter(|a| !a.is_zero()) else {
        widgets::note(ui, pal, "Enter an amount to make the button.");
        return;
    };
    let label = if st.pb_make_label.trim().is_empty() {
        "Payment"
    } else {
        st.pb_make_label.trim()
    };
    let target = if snap.handle.trim().is_empty() {
        snap.full_address_hex.clone()
    } else {
        snap.handle.trim().to_owned()
    };
    let button = xcr_sdk::merchant_checkout::PayButton::standard(
        &target,
        &amount.to_decimal_string(),
        label,
    );
    let link = button.actions[0].href.clone();
    if st.qr_cache.as_ref().is_none_or(|(s, _)| *s != link) {
        st.qr_cache = xcr_sdk::QrCode::encode_str(&link)
            .ok()
            .map(|q| (link.clone(), q));
    }
    widgets::note(ui, pal, &format!("Pays {} to {target}", snap.show(amount)));
    ui.vertical_centered(|ui| {
        widgets::qr(ui, st.qr_cache.as_ref().map(|(_, q)| q), 200.0, pal.border);
    });
    ui.horizontal_wrapped(|ui| {
        if widgets::pill(ui, pal, "Copy link").clicked() {
            ui.ctx().copy_text(link.clone());
        }
        if widgets::pill(ui, pal, "Copy button code").clicked() {
            ui.ctx().copy_text(button.to_json());
        }
    });
    widgets::note(
        ui,
        pal,
        "Put the button code on your website, or serve it from a Credits gateway's /api/pay-button.",
    );
}
