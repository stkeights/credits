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

//! Tests: a refund's review dialog says which lane it uses and sends the refund only when
//! confirmed.

use std::sync::mpsc;

use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;
use xcr_primitives::Amount;

use super::refund::{refund_review, route_note};
use super::*;
use crate::backend::{UiSnapshot, UserCommand};
use crate::review::{self, Review};
use crate::theme_qr::ThemePalette;
use crate::tills::{RefundRoute, plan_refund};

fn sample() -> UiSnapshot {
    crate::screenshots::sample(false)
}

fn confirm(review: Review) -> Option<UserCommand> {
    let (tx, rx) = mpsc::channel();
    let pal = ThemePalette::light();
    let label = review.confirm_text().to_owned();
    let mut h = Harness::builder()
        .with_size(egui::vec2(800.0, 900.0))
        .build(move |ctx| review::show(ctx, &pal, &tx));
    crate::theme_qr::install_fonts(&h.ctx);
    crate::theme_qr::apply_credits_theme(&h.ctx, false);
    review::request(&h.ctx, review);
    h.run();
    // Nothing is sent until the person confirms.
    assert!(rx.try_recv().is_err());
    h.get_by_label(&label).click();
    h.run();
    rx.try_recv().ok()
}

#[test]
fn a_refund_on_a_lane_says_so_and_is_sent_only_when_confirmed() {
    let snap = sample();
    let paid = snap.tills.paid_in[0].clone();
    let lane = snap.tills.setup.lane();
    assert_eq!(lane, Some(2));
    let plan = plan_refund(
        "@maya.xcr",
        "4.95",
        Some(&paid),
        lane,
        snap.available_wallet_balance(),
        fee(),
    )
    .unwrap();
    let review = refund_review(&snap, Some(&paid), plan);
    assert!(
        review
            .warning_texts()
            .iter()
            .any(|w| w.contains("can't be undone"))
    );
    match confirm(review) {
        Some(UserCommand::Tills(TillsCommand::Refund(plan))) => {
            assert_eq!(plan.route, RefundRoute::Lane(2));
            assert_eq!(plan.amount, Amount::from_chips(495).unwrap());
            assert_eq!(plan.paid_in, Some(paid.key()));
        }
        _ => panic!("expected the refund after confirming"),
    }
}

#[test]
fn a_refund_to_a_private_address_goes_the_ordinary_way_and_says_why() {
    let snap = sample();
    let private = xcr_sdk::stealth_keypair(&[0x44; 32])
        .meta_address()
        .to_uri();
    let plan = plan_refund(
        &private,
        "1",
        None,
        snap.tills.setup.lane(),
        snap.available_wallet_balance(),
        fee(),
    )
    .unwrap();
    assert_eq!(plan.route, RefundRoute::Ordinary);
    assert!(route_note(plan.route, Some(2)).contains("can't use this till's lane"));
    assert!(route_note(RefundRoute::Lane(2), Some(2)).contains("till 2's own payment lane"));
    assert!(route_note(RefundRoute::Ordinary, None).contains("the ordinary way"));
    match confirm(refund_review(&snap, None, plan)) {
        Some(UserCommand::Tills(TillsCommand::Refund(plan))) => {
            assert_eq!(plan.route, RefundRoute::Ordinary);
            assert_eq!(plan.note, "Refund");
        }
        _ => panic!("expected the refund after confirming"),
    }
}
