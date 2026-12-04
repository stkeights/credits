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

//! The Tills card's refund form, and the review dialog a refund opens before anything is
//! signed.

use eframe::egui;
use xcr_sdk::format_utc_minute;
use xcr_ui::{AmountInput, Banner, Button, TextField, TextRole, space};

use super::{TillsUi, fee};
use crate::backend::tills::TillsCommand;
use crate::backend::{UiSnapshot, UserCommand};
use crate::kit;
use crate::review::{self, Review};
use crate::shell::Cx;
use crate::tills::{PaidIn, RefundPlan, RefundRoute, TillsView, plan_refund, route_words};

pub(super) fn refund_form(ui: &mut egui::Ui, cx: &Cx, view: &TillsView, st: &mut TillsUi) {
    let (th, snap) = (cx.th, cx.snap);
    let lane = view.setup.lane();
    let Some(form) = st.refund.as_mut() else {
        return;
    };
    ui.label(TextRole::Headline.text("Refund").color(th.pal.text));
    match &form.paid {
        Some(p) => kit::note(
            ui,
            &th,
            &format!(
                "Paying back {}{}, received {} UTC.",
                snap.display_amount(p.amount),
                if p.label.is_empty() {
                    String::new()
                } else {
                    format!(" for {}", p.label)
                },
                format_utc_minute(p.at_unix)
            ),
        ),
        None => kit::note(ui, &th, "A refund that isn't for a payment listed here."),
    };
    // Error prevention (Nielsen 5): a private payment doesn't say who sent it, so the form
    // asks instead of guessing, and points to the private way when there is a receipt.
    kit::note(
        ui,
        &th,
        "Private payments don't say who sent them. Ask the customer for their address or \
         @handle. If they gave you a receipt, refund it under Customers' receipts instead: it \
         goes to a one-time address and stays private.",
    );
    ui.add_space(space::XS);
    let _ = TextField::new("Refund to", &mut form.to)
        .hint("@handle or xcr1_ address")
        .mono()
        .show(ui, &th);
    let _ = AmountInput::new("Amount", &mut form.amount, "XCR").show(ui, &th);
    let plan = plan_refund(
        &form.to,
        &form.amount,
        form.paid.as_ref(),
        lane,
        snap.available_wallet_balance(),
        fee(),
    );
    if let Ok(p) = &plan {
        let words = route_note(p.route, lane);
        let _ = match (p.route, lane) {
            (RefundRoute::Ordinary, Some(_)) => Banner::warning(&words).show(ui, &th),
            _ => Banner::info(&words).show(ui, &th),
        };
    }
    ui.add_space(space::SM);
    let blocked = plan.as_ref().err().copied();
    let paid = form.paid.clone();
    let mut close = false;
    kit::button_row(ui, |ui| {
        if Button::primary("Review refund")
            .blocked(blocked)
            .show(ui, &th)
            .clicked()
            && let Ok(plan) = plan.clone()
        {
            review::request(ui.ctx(), refund_review(snap, paid.as_ref(), plan));
            close = true;
        }
        if kit::tertiary(ui, &th, "Cancel").clicked() {
            close = true;
        }
    });
    if close {
        st.refund = None;
    }
}

/// What the form says about how the refund will go, before the review.
pub(crate) fn route_note(route: RefundRoute, lane: Option<u32>) -> String {
    match (route, lane) {
        (RefundRoute::Lane(n), _) => format!(
            "Goes on till {n}'s own payment lane, so it can't clash with refunds from your other \
             devices. Anyone can see a payment to a public address."
        ),
        // A lane is set up but the address is private (`refund_route`).
        (RefundRoute::Ordinary, Some(_)) => String::from(
            "A private address can't use this till's lane, so this refund goes the ordinary way. \
             If another device sends from this wallet at the same moment, one of the two is \
             refused and can be sent again. Nothing is lost.",
        ),
        _ => String::from("Goes the ordinary way, like any payment from this wallet."),
    }
}

/// The review dialog for a refund.
pub(crate) fn refund_review(snap: &UiSnapshot, paid: Option<&PaidIn>, plan: RefundPlan) -> Review {
    let amount = plan.amount;
    let shown = snap.display_amount(amount);
    let mut r = Review::new(
        "You're refunding",
        format!("Refund {shown}"),
        UserCommand::Tills(TillsCommand::Refund(plan.clone())),
    )
    .hero(shown.clone())
    .summary(format!("You pay back {shown}."));
    r = match &plan.to {
        xcr_sdk::Recipient::Handle(h) => r.recipient(h.clone()).line("To", h.clone()),
        to => r.address("To", to.as_str()),
    };
    if let Some(p) = paid {
        r = r.line("They paid", snap.display_amount(p.amount));
        if !p.label.is_empty() {
            r = r.line("For", p.label.clone());
        }
    }
    r = r
        .line("Goes", route_words(plan.route, &plan.to))
        .line("Network fee", snap.display_amount(fee()));
    if let RefundRoute::Lane(n) = plan.route {
        r = r.line("Payment lane", format!("Till {n}"));
    }
    r.line("Total", snap.display_amount(amount.saturating_add(fee())))
        .warn("Check the address. Refunds can't be undone.")
}
