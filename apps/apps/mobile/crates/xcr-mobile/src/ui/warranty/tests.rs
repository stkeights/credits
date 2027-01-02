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

//! Tests: warranty cards are three taps from Pay for the shop and two from You for the
//! customer, issuing opens the review sheet with what can't be undone, and a card brought in
//! is read as plain text.

use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;
use xcr_primitives::Hash32;

use crate::core::controller::warranty::WarrantyCommand;
use crate::core::demo::demo_snapshot;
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

#[test]
fn a_shop_issues_cards_three_taps_from_pay() {
    // Tap 1: Pay. Tap 2: Merchant tools. Tap 3: Warranties.
    let mut h = harness(demo_snapshot(Appearance::Light), |a| a.set_tab(Tab::Pay));
    tap(&mut h, "Merchant tools");
    assert_eq!(h.state().route(), Some(Route::Merchant));
    tap(&mut h, "Warranties");
    assert_eq!(h.state().merchant.section, MerchantScreen::Warranties);
    for text in [
        "Issue a card",
        "Cards you issued",
        "Desk lamp",
        "Marked void here",
        "A customer is claiming",
    ] {
        assert!(has(&h, text), "{text}");
    }
    // Nothing is filled in yet, so the button says what's missing.
    assert!(has(&h, "Pick how long it's covered"));
    assert!(h.query_by_label("Review card").is_none());
}

#[test]
fn a_customer_finds_their_cards_two_taps_from_you() {
    // Tap 1: You. Tap 2: Warranties.
    let mut h = harness(demo_snapshot(Appearance::Light), |a| a.set_tab(Tab::You));
    tap(&mut h, "Warranties");
    assert_eq!(h.state().route(), Some(Route::Warranties));
    for text in ["Espresso machine EM-300", "Bike lights", "Kettle KX-2"] {
        assert!(has(&h, text), "{text}");
    }
    // One more tap opens a card, with the way to show it at the shop right under it.
    tap(&mut h, "Espresso machine EM-300");
    assert_eq!(h.state().warranties.open, Some(Hash32([0xa1; 32])));
    assert!(has(&h, "Show it at the shop"));
    assert!(has(&h, "Copy card"));
}

#[test]
fn issuing_a_card_opens_the_review_first() {
    let mut h = harness(demo_snapshot(Appearance::Light), |a| {
        a.open_warranty_form("@maya.xcr", "Coffee grinder CG-1", "Parts and labour")
    });
    // The card's exact text is shown before anything is signed.
    assert!(has(&h, "Item: Coffee grinder CG-1"));
    tap(&mut h, "Review card");
    let review = h.state().review.as_ref().expect("a review before signing");
    assert!(review.lines.iter().any(|(k, _)| k == "Covered"));
    assert!(
        review
            .warnings
            .iter()
            .any(|w| w.contains("can't be taken back"))
    );
    match review.command.as_ref() {
        Some(Command::Warranty(WarrantyCommand::Issue(plan))) => {
            assert_eq!(plan.customer, "@maya.xcr");
            assert_eq!(plan.card.item, "Coffee grinder CG-1");
            assert_eq!(plan.card.terms, "Parts and labour");
        }
        other => panic!("expected an issue review, got {other:?}"),
    }
}

#[test]
fn a_hostile_card_brought_in_is_never_kept_or_shown_as_sent() {
    let hostile = "Credits warranty card 1\nItem: Lamp\u{202e}gnp.exe\nBought: 2026-01-01\n\
                   Warranty until: 2027-01-01\nTerms: Parts\nCard number: 0123456789ab";
    let mut h = harness(demo_snapshot(Appearance::Light), |a| {
        a.open_warranties(None);
        assert!(a.warranties.accept_code(hostile));
    });
    h.run_steps(2);
    // A card whose text isn't plain is refused whole, so there is nothing to keep.
    assert!(h.query_by_label("Keep card").is_none());
    assert!(!has(&h, "\u{202e}"));
}
