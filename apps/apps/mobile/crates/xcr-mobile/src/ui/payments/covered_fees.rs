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

//! Covered fees: paying a link whose fee someone else covers, asking for cover, and
//! covering someone's fee.

use egui::Ui;
use xcr_primitives::{Amount, ChainDomain, MIN_BASE_FEE_BITS};
use xcr_sdk::merchant_checkout::FeeCoverRequest;
use xcr_sdk::{Recipient, format_utc_minute, parse_decimal_xcr, parse_recipient};
use xcr_wallet::payments::PaymentsAction;

use super::{PasteField, State, act};
use crate::core::{Command, Controller, Snapshot, now_secs};
use crate::ui::Review;
use crate::ui::theme::{Palette, SPACE_S};
use crate::ui::widgets::{self, Tone};

/// Reads someone's covered-fee request and checks it for the network `chain` (the one this
/// screen shows), in the words of core's `read_fee_cover_code`.
fn read_request(chain: &ChainDomain, code: &str, now_unix: u64) -> Result<FeeCoverRequest, String> {
    let req = FeeCoverRequest::from_code(chain, code)
        .ok_or_else(|| String::from("That isn't a covered-fee request (xcrfeecover1_…)."))?;
    req.check(chain, now_unix)
        .map_err(|e| format!("Can't cover this request: {e}."))?;
    Ok(req)
}

/// Which covered-fee task is open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CoverMode {
    /// Pay a shop's link that covers the fee.
    PayLink,
    /// Ask someone to cover your fee.
    Ask,
    /// Cover someone else's fee.
    Cover,
}

pub(super) fn covered_fees(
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
        "A shop or a friend can pay your network fee. You pay exactly the amount; if nobody \
         covers the fee, nothing is spent.",
    );
    ui.horizontal_wrapped(|ui| {
        for (m, label) in [
            (CoverMode::PayLink, "Shop link"),
            (CoverMode::Ask, "Ask a friend"),
            (CoverMode::Cover, "Cover a fee"),
        ] {
            if widgets::chip(ui, pal, label, st.cover_mode == m).clicked() {
                st.cover_mode = m;
            }
        }
    });
    match st.cover_mode {
        CoverMode::PayLink => pay_covered_link(ui, pal, snap, st),
        CoverMode::Ask => ask_for_cover(ui, pal, snap, ctrl, st),
        CoverMode::Cover => cover_someones_fee(ui, pal, snap, st),
    }
}

fn pay_covered_link(ui: &mut Ui, pal: &Palette, snap: &Snapshot, st: &mut State) -> Option<Review> {
    let (_, paste) = widgets::field_with_action(
        ui,
        pal,
        "Shop's payment link",
        &mut st.cover_link,
        "xcr:…&cover=http://…",
        Some("Paste"),
    );
    if paste {
        st.paste = Some(PasteField::CoverLink);
    }
    let link = st.cover_link.trim().to_owned();
    let info = (!link.is_empty()).then(|| xcr_wallet::payments::read_covered_link(&link));
    if let Some(Err(e)) = &info {
        widgets::error(ui, pal, e);
    }
    let fixed = info
        .as_ref()
        .and_then(|i| i.as_ref().ok())
        .and_then(|i| i.amount);
    if fixed.is_none() {
        widgets::amount(ui, pal, "Amount", &mut st.cover_amount, "XCR", None);
    }
    let amount = fixed
        .or_else(|| parse_decimal_xcr(st.cover_amount.trim()))
        .filter(|a| !a.is_zero());
    let (label, can) = match (&info, amount) {
        (None, _) => ("Paste a payment link", false),
        (Some(Err(_)), _) => ("Check the link", false),
        (_, None) => ("Enter an amount", false),
        (_, Some(a)) if a > snap.available() => ("Not enough XCR", false),
        _ if snap.busy.is_some() => ("Please wait…", false),
        _ => ("Review", true),
    };
    ui.add_space(SPACE_S);
    if !widgets::primary(ui, pal, label, can).clicked() {
        return None;
    }
    let (Some(Ok(i)), Some(amount)) = (info, amount) else {
        return None;
    };
    let mut r = Review::new(
        "You're paying",
        format!("Pay {}", snap.show(amount)),
        Command::Payments(PaymentsAction::PayWithCoveredFee {
            link: link.clone(),
            amount,
        }),
    )
    .hero(snap.show(amount))
    .address("To", i.recipient.clone())
    .line("Network fee", format!("Covered by {}", i.cover_host))
    .line("Total", snap.show(amount))
    .line("Network", snap.network.label());
    if let Some(m) = i.memo {
        r = r.line("Note", m);
    }
    Some(
        r.warn(format!(
            "Your wallet sends the signed payment to {}, which adds the fee and submits it. If it doesn't, nothing is spent.",
            i.cover_host
        ))
        .warn("Check the address. Payments can't be undone."),
    )
}

fn ask_for_cover(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
) -> Option<Review> {
    let code = &snap.payments.fee_cover_request;
    if !code.is_empty() {
        widgets::callout(
            ui,
            pal,
            Tone::Info,
            "Send this request to whoever covers the fee. It works for an hour and pays only the recipient you chose.",
        );
        ui.horizontal(|ui| {
            if widgets::pill(ui, pal, "Copy request").clicked() {
                ui.ctx().copy_text(code.clone());
            }
            if widgets::pill(ui, pal, "Done").clicked() {
                act(ctrl, PaymentsAction::DismissFeeCoverRequest);
            }
        });
        return None;
    }
    let (_, paste) = widgets::field_with_action(
        ui,
        pal,
        "To",
        &mut st.ask_to,
        "@shop or address:…",
        Some("Paste"),
    );
    if paste {
        st.paste = Some(PasteField::CoverTo);
    }
    widgets::amount(ui, pal, "Amount", &mut st.ask_amount, "XCR", None);
    let to = st.ask_to.trim().to_owned();
    let to_ok = matches!(
        parse_recipient(&to).map(|p| p.recipient),
        Ok(Recipient::Account(_) | Recipient::Handle(_))
    );
    let amount = parse_decimal_xcr(st.ask_amount.trim()).filter(|a| !a.is_zero());
    let (label, can) = if to.is_empty() {
        ("Enter a recipient", false)
    } else if !to_ok {
        ("Use an @handle or address: string", false)
    } else if amount.is_none() {
        ("Enter an amount", false)
    } else if amount.is_some_and(|a| a > snap.available()) {
        ("Not enough XCR", false)
    } else if snap.busy.is_some() {
        ("Please wait…", false)
    } else {
        ("Review request", true)
    };
    ui.add_space(SPACE_S);
    if !widgets::primary(ui, pal, label, can).clicked() {
        return None;
    }
    let amount = amount?;
    Some(
        Review::new(
            "You're signing a payment for someone else to send",
            "Sign request",
            Command::Payments(PaymentsAction::MakeFeeCoverRequest {
                to: to.clone(),
                amount,
            }),
        )
        .hero(snap.show(amount))
        .address("To", to)
        .line("Network fee", "Paid by whoever covers it")
        .line("Works for", "1 hour")
        .line("Network", snap.network.label())
        .warn("Whoever covers the fee can send this payment until it expires. It can only pay this recipient this amount.")
        .warn("Check the address. Payments can't be undone."),
    )
}

fn cover_someones_fee(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    st: &mut State,
) -> Option<Review> {
    let (_, paste) = widgets::field_with_action(
        ui,
        pal,
        "Their request",
        &mut st.cover_code,
        "xcrfeecover1_…",
        Some("Paste"),
    );
    if paste {
        st.paste = Some(PasteField::CoverCode);
    }
    let code = st.cover_code.trim().to_owned();
    let chain = snap.network.profile().chain_domain();
    let req = (!code.is_empty()).then(|| read_request(&chain, &code, now_secs()));
    if let Some(Err(e)) = &req {
        widgets::error(ui, pal, e);
    }
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let (label, can) = match &req {
        None => ("Paste a request", false),
        Some(Err(_)) => ("Check the request", false),
        Some(Ok(_)) if fee > snap.available() => ("Not enough XCR for the fee", false),
        Some(Ok(_)) if snap.busy.is_some() => ("Please wait…", false),
        Some(Ok(_)) => ("Review", true),
    };
    ui.add_space(SPACE_S);
    if !widgets::primary(ui, pal, label, can).clicked() {
        return None;
    }
    let Some(Ok(r)) = req else {
        return None;
    };
    Some(
        Review::new(
            "You're covering a network fee",
            format!("Pay fee of {}", snap.show(fee)),
            Command::Payments(PaymentsAction::CoverFee { code }),
        )
        .hero(snap.show(fee))
        .line("Their payment", snap.show(r.amount))
        .line("From", r.payer().short_hex())
        .address("To", xcr_primitives::Hash32(r.recipient.0).to_hex())
        .line("Expires", format_utc_minute(r.grant.expiry_unix))
        .warn("You pay only the network fee. Their payment comes from their own wallet."),
    )
}
