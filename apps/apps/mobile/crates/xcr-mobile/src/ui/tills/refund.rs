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

//! The refund form in Tills, and the review sheet it opens. Nothing is signed before the
//! review: the form only builds a `RefundPlan` (`core::tills::plan_refund`).

use egui::Ui;
use xcr_sdk::format_utc_minute;

use super::State;
use crate::core::controller::tills::TillsCommand;
use crate::core::tills::{PaidIn, RefundPlan, RefundRoute, TillsView, plan_refund, route_words};
use crate::core::{Command, Recipient, Snapshot, fee};
use crate::ui::Review;
use crate::ui::theme::{Palette, SPACE_S};
use crate::ui::widgets::{self, Tone};

pub(super) fn refund_form(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    view: &TillsView,
    st: &mut State,
) -> Option<Review> {
    let lane = view.setup.lane();
    let form = st.refund.as_mut()?;
    ui.add_space(SPACE_S);
    widgets::group_header(ui, pal, "Refund");
    match &form.paid {
        Some(p) => widgets::note(
            ui,
            pal,
            &format!(
                "Paying back {}{}, received {} UTC.",
                snap.show(p.amount),
                if p.label.is_empty() {
                    String::new()
                } else {
                    format!(" for {}", p.label)
                },
                format_utc_minute(p.at_unix)
            ),
        ),
        None => widgets::note(ui, pal, "A refund that isn't for a payment listed here."),
    }
    // Error prevention (Nielsen 5): a private payment doesn't say who sent it, so the form
    // asks instead of guessing, and points to the private way when there is a receipt.
    widgets::note(
        ui,
        pal,
        "Private payments don't say who sent them. Ask the customer for their address or \
         @handle. If they gave you a receipt, refund it under Receipts instead: it goes to \
         a one-time address and stays private.",
    );
    let (_, paste) = widgets::field_with_action(
        ui,
        pal,
        "Refund to",
        &mut form.to,
        "@handle or address: string",
        Some("Paste"),
    );
    if paste {
        st.paste = true;
    }
    let form = st.refund.as_mut()?;
    widgets::amount(ui, pal, "Amount", &mut form.amount, "XCR", None);
    let plan = plan_refund(
        &form.to,
        &form.amount,
        form.paid.as_ref(),
        lane,
        snap.available(),
        fee(),
    );
    if let Ok(p) = &plan {
        let (tone, words) = route_note(p.route, lane);
        widgets::callout(ui, pal, tone, &words);
    }
    let (label, can) = match &plan {
        Err(why) => (*why, false),
        Ok(_) if snap.busy.is_some() => ("Please wait…", false),
        Ok(_) => ("Review refund", true),
    };
    ui.add_space(SPACE_S);
    let mut review = None;
    if widgets::primary(ui, pal, label, can).clicked()
        && let Ok(plan) = plan
    {
        review = Some(refund_review(snap, form.paid.as_ref(), plan));
        st.refund = None;
    }
    if widgets::secondary(ui, pal, "Cancel").clicked() {
        st.refund = None;
    }
    review
}

/// What the form says about how the refund will go, before the review.
fn route_note(route: RefundRoute, lane: Option<u32>) -> (Tone, String) {
    match (route, lane) {
        (RefundRoute::Lane(n), _) => (
            Tone::Info,
            format!(
                "Goes on till {n}'s own payment lane, so it can't clash with refunds from your \
                 other devices. Anyone can see a payment to a public address."
            ),
        ),
        // A lane is set up but the address is private (`refund_route`).
        (RefundRoute::Ordinary, Some(_)) => (
            Tone::Warning,
            String::from(
                "A private address can't use this till's lane, so this refund goes the \
                 ordinary way. If another device sends from this wallet at the same moment, \
                 one of the two is refused and can be sent again. Nothing is lost.",
            ),
        ),
        _ => (
            Tone::Info,
            String::from("Goes the ordinary way, like any payment from this wallet."),
        ),
    }
}

/// The review sheet for a refund.
pub(super) fn refund_review(snap: &Snapshot, paid: Option<&PaidIn>, plan: RefundPlan) -> Review {
    let amount = plan.amount;
    let to = plan.to.as_str().to_owned();
    let mut r = Review::new(
        "You're refunding",
        "Refund",
        Command::Tills(TillsCommand::Refund(plan.clone())),
    )
    .hero(snap.show(amount))
    .summary(format!("You pay back {}.", snap.show(amount)));
    r = match &plan.to {
        Recipient::Handle(h) => r.recipient(h.clone()).line("To", h.clone()),
        _ => r.address("To", to),
    };
    if let Some(p) = paid {
        r = r.line("They paid", snap.show(p.amount));
        if !p.label.is_empty() {
            r = r.line("For", p.label.clone());
        }
    }
    r = r
        .line("Goes", route_words(plan.route, &plan.to))
        .line("Network fee", snap.show(fee()))
        .total("Total", snap.show(amount.saturating_add(fee())))
        .line("Network", snap.network.label());
    if let RefundRoute::Lane(n) = plan.route {
        r = r.line("Payment lane", format!("Till {n}"));
    }
    r.warn("Check the address. Refunds can't be undone.")
}
