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

//! Tests: the Tills screen draws, is three taps from Pay, and a refund opens the review sheet
//! with the lane it will use before anything is signed.

use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;
use xcr_primitives::Amount;

use crate::core::controller::tills::TillsCommand;
use crate::core::demo::demo_snapshot;
use crate::core::tills::RefundRoute;
use crate::core::{Appearance, Command, Controller, Snapshot};
use crate::runner::Insets;
use crate::ui::nav::{Route, Tab};
use crate::ui::{MerchantScreen, MobileApp};

fn harness(snap: Snapshot, setup: impl FnOnce(&mut MobileApp)) -> Harness<'static, MobileApp> {
    let ctx = egui::Context::default();
    let mut app = MobileApp::new(&ctx, Controller::offline(snap));
    setup(&mut app);
    let mut h = Harness::builder()
        .with_size(egui::vec2(393.0, 3200.0))
        .build_state(
            |ctx, app: &mut MobileApp| app.ui(ctx, Insets::default(), false),
            app,
        );
    h.run_steps(2);
    h
}

fn tap(h: &mut Harness<'static, MobileApp>, label: &str) {
    let row = format!("{label}, ");
    h.get_by(move |n| n.label().is_some_and(|l| l == label || l.starts_with(&row)))
        .click();
    h.run_steps(2);
}

/// Some text on screen contains `text`.
fn has(h: &Harness<'static, MobileApp>, text: &str) -> bool {
    h.query_all_by_label_contains(text).next().is_some()
}

fn pending<'a>(h: &'a Harness<'static, MobileApp>) -> Option<&'a Command> {
    h.state().review.as_ref().and_then(|r| r.command.as_ref())
}

#[test]
fn tills_are_three_taps_from_pay() {
    // Tap 1: Pay. Tap 2: Merchant tools. Tap 3: Tills.
    let mut h = harness(demo_snapshot(Appearance::Light), |a| a.set_tab(Tab::Pay));
    tap(&mut h, "Merchant tools");
    assert_eq!(h.state().route(), Some(Route::Merchant));
    tap(&mut h, "Tills");
    assert_eq!(h.state().merchant.section, MerchantScreen::Tills);
    // Asking for a payment, the payments in and the refund are all on it.
    for text in [
        "Ask for a payment",
        "Payments in",
        "Front counter",
        "Order 17",
    ] {
        assert!(has(&h, text), "{text}");
    }
    // Every payment with something left to refund has its own Refund.
    assert_eq!(h.query_all_by_label("Refund").count(), 3);
}

#[test]
fn a_refund_on_a_till_with_a_lane_reviews_the_lane_first() {
    let mut h = harness(demo_snapshot(Appearance::Light), |a| a.open_till_refund());
    // The newest payment (4.95 XCR, Front counter) is prefilled.
    assert!(h.query_by_label("Review refund").is_none());
    {
        let form = h.state_mut().merchant.tills.refund.as_mut().unwrap();
        assert_eq!(form.amount, "4.95");
        form.to = String::from("@maya.xcr");
    }
    h.run_steps(2);
    assert!(has(&h, "Goes on till 2's own payment lane"));
    tap(&mut h, "Review refund");
    let review = h.state().review.as_ref().expect("a review before signing");
    assert!(
        review
            .lines
            .iter()
            .any(|(k, v)| k == "Payment lane" && v == "Till 2")
    );
    assert!(
        review
            .lines
            .iter()
            .any(|(k, v)| k == "For" && v == "Front counter")
    );
    assert!(
        review
            .warnings
            .iter()
            .any(|w| w.contains("can't be undone"))
    );
    match pending(&h) {
        Some(Command::Tills(TillsCommand::Refund(plan))) => {
            assert_eq!(plan.route, RefundRoute::Lane(2));
            assert_eq!(plan.amount, Amount::from_chips(495).unwrap());
            assert!(plan.paid_in.is_some());
        }
        other => panic!("expected a refund review, got {other:?}"),
    }
}

#[test]
fn a_refund_to_a_private_address_says_it_goes_the_ordinary_way() {
    let mut h = harness(demo_snapshot(Appearance::Light), |a| a.open_till_refund());
    let private = xcr_sdk::stealth_keypair(&[0x44; 32])
        .meta_address()
        .to_uri();
    h.state_mut().merchant.tills.refund.as_mut().unwrap().to = private;
    h.run_steps(2);
    assert!(has(&h, "can't use this till's lane"));
    tap(&mut h, "Review refund");
    match pending(&h) {
        Some(Command::Tills(TillsCommand::Refund(plan))) => {
            assert_eq!(plan.route, RefundRoute::Ordinary);
            assert_eq!(plan.note, "Refund: Front counter");
        }
        other => panic!("expected a refund review, got {other:?}"),
    }
}

#[test]
fn a_refund_never_asks_for_more_than_is_left() {
    let mut snap = demo_snapshot(Appearance::Light);
    // The partly refunded order first.
    snap.tills.paid_in.remove(0);
    let mut h = harness(snap, |a| a.open_till_refund());
    {
        let form = h.state_mut().merchant.tills.refund.as_mut().unwrap();
        // 18 paid, 6 refunded already: 12 is prefilled.
        assert_eq!(form.amount, "12");
        form.to = String::from("@maya.xcr");
        form.amount = String::from("13");
    }
    h.run_steps(2);
    assert!(
        h.query_by_label("That's more than is left to refund")
            .is_some()
    );
    tap(&mut h, "Cancel");
    assert!(h.state().merchant.tills.refund.is_none());
    assert!(pending(&h).is_none());
}

#[test]
fn a_hostile_label_on_a_payment_in_is_shown_as_plain_text() {
    let mut snap = demo_snapshot(Appearance::Light);
    // Labels are made safe when read from the history (`core::tills::paid_in`); one that
    // slipped through as stored still can't reorder what the screen says.
    snap.tills.paid_in[0].label =
        crate::core::tills::label_of(Some("Till 2\u{202e}gnihton diap")).unwrap();
    let h = harness(snap, |a| a.open_merchant(MerchantScreen::Tills));
    assert!(has(&h, "Till 2gnihton diap"));
    assert!(!has(&h, "\u{202e}"));
}

#[test]
fn a_till_read_for_another_wallet_never_shows() {
    let mut snap = demo_snapshot(Appearance::Light);
    // Read for the real wallet, while the duress PIN's decoy is the one open.
    snap.tills.loaded_for = Some((xcr_primitives::Address::from_bytes([9; 32]), snap.network));
    let h = harness(snap, |a| a.open_merchant(MerchantScreen::Tills));
    assert!(has(&h, "Payments in"));
    for text in ["Order 17", "Front counter", "refunded"] {
        assert!(!has(&h, text), "{text}");
    }
}
