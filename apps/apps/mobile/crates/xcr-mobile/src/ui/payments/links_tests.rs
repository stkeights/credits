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

//! Tests for cash links: every action that signs opens a review first, scanned and pasted
//! codes land on the right screen, and the screens draw in light and dark.

use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;
use xcr_primitives::{Address, Amount, Hash32};
use xcr_sdk::CashLink;

use super::Section;
use super::cash_links::CashMode;
use crate::core::controller::cash_links::{CashLinkCommand, PinChoice};
use crate::core::demo::{demo_new_cash_link, demo_snapshot};
use crate::core::{Appearance, Command, Controller, Snapshot, fee, now_secs};
use crate::runner::Insets;
use crate::ui::MobileApp;

fn app_with(snap: Snapshot, setup: impl FnOnce(&mut MobileApp)) -> Harness<'static, MobileApp> {
    let ctx = egui::Context::default();
    let mut app = MobileApp::new(&ctx, Controller::offline(snap));
    setup(&mut app);
    let mut h = Harness::builder()
        .with_size(egui::vec2(393.0, 3000.0))
        .build_state(
            |ctx, app: &mut MobileApp| app.ui(ctx, Insets::default(), false),
            app,
        );
    h.run_steps(3);
    h
}

fn pending<'a>(h: &'a Harness<'static, MobileApp>) -> Option<&'a Command> {
    h.state().review.as_ref().and_then(|r| r.command.as_ref())
}

fn xcr(n: u64) -> Amount {
    Amount::from_credits(u128::from(n)).unwrap()
}

/// A cash link as its text, without deriving anything.
fn link_text(pin_required: bool) -> (CashLink, String) {
    let link = CashLink {
        secret: [0x11; 32],
        claim_id: Hash32([0x12; 32]),
        sender: Address::from_bytes([0x13; 32]),
        amount: xcr(8).saturating_add(fee()),
        expiry_unix: now_secs() + 86_400,
        pin_required,
        kdf_rounds: 1,
    };
    let text = link.to_text();
    (link, text)
}

#[test]
fn making_a_cash_link_reviews_the_whole_cost_first() {
    let mut h = app_with(demo_snapshot(Appearance::Light), |a| {
        a.open_cash_links(CashMode::Make);
    });
    assert!(h.query_by_label("Enter an amount").is_some());
    h.state_mut().payments.cash.amount = String::from("20");
    h.run_steps(2);
    h.get_by_label("Review link").click();
    h.run_steps(2);
    match pending(&h) {
        Some(Command::CashLinks(CashLinkCommand::Create { amount, pin, days })) => {
            assert_eq!(*amount, xcr(20));
            assert_eq!(*pin, PinChoice::Made);
            assert_eq!(*days, 7);
        }
        other => panic!("expected a create review, got {other:?}"),
    }
    let r = h.state().review.as_ref().unwrap();
    let total = xcr(20).saturating_add(fee()).saturating_add(fee());
    let snap = demo_snapshot(Appearance::Light);
    assert_eq!(
        r.total.as_ref().map(|(_, v)| v.clone()),
        Some(snap.show(total))
    );
    assert!(r.warnings.iter().any(|w| w.contains("tries every PIN")));
}

#[test]
fn a_cash_link_without_a_pin_is_warned_about_before_and_in_the_review() {
    let mut h = app_with(demo_snapshot(Appearance::Light), |a| {
        a.open_cash_links(CashMode::Make);
    });
    h.state_mut().payments.cash.amount = String::from("2");
    h.get_by_label("No PIN").click();
    h.run_steps(2);
    h.get_by_label("Review link").click();
    h.run_steps(2);
    assert!(matches!(
        pending(&h),
        Some(Command::CashLinks(CashLinkCommand::Create {
            pin: PinChoice::NoPin,
            ..
        }))
    ));
    let r = h.state().review.as_ref().unwrap();
    assert!(
        r.warnings
            .iter()
            .any(|w| w.contains("anyone who sees the link"))
    );
}

#[test]
fn a_new_link_shows_the_link_and_the_pin_apart_in_light_and_dark() {
    for appearance in [Appearance::Light, Appearance::Dark] {
        let mut snap = demo_snapshot(appearance);
        snap.cash_links.latest = Some(demo_new_cash_link(snap.address));
        let h = app_with(snap, |a| a.open_cash_links(CashMode::Make));
        for label in ["Copy link", "Copy as code", "482913", "Copy PIN"] {
            assert!(h.query_by_label(label).is_some(), "no {label}");
        }
        for text in [
            "Say the PIN aloud",
            "the network returns the money to you by itself",
        ] {
            assert!(
                h.query_all_by_label_contains(text).next().is_some(),
                "no {text}"
            );
        }
        // The form is put away until the link has been passed on.
        assert!(h.query_by_label("Review link").is_none());
    }
}

#[test]
fn a_cash_link_put_into_send_opens_claim_and_asks_for_its_pin() {
    let (link, text) = link_text(true);
    let mut h = app_with(demo_snapshot(Appearance::Light), |a| a.open_send());
    h.state_mut().send.to = text.clone();
    h.run_steps(3);
    assert!(h.state().send.to.is_empty(), "left in the recipient box");
    assert_eq!(h.state().payments.section, Section::CashLinks);
    assert_eq!(h.state().payments.cash.mode, CashMode::Claim);
    assert!(h.query_by_label("Enter the PIN").is_some());

    h.state_mut().payments.cash.pin_in = String::from(" 4821 ");
    h.run_steps(2);
    h.get_by_label("Review").click();
    h.run_steps(2);
    match pending(&h) {
        Some(Command::CashLinks(CashLinkCommand::Claim { link: l, pin })) => {
            assert_eq!(*l, text);
            assert_eq!(pin, "4821");
        }
        other => panic!("expected a claim review, got {other:?}"),
    }
    let r = h.state().review.as_ref().unwrap();
    let snap = demo_snapshot(Appearance::Light);
    assert_eq!(
        r.hero.as_deref(),
        Some(format!("+{}", snap.show(link.net_amount(fee()).unwrap())).as_str())
    );
}

#[test]
fn the_web_form_of_a_cash_link_is_recognised_and_a_damaged_one_is_explained() {
    let (link, _) = link_text(false);
    let url = link.to_url(xcr_sdk::CASH_LINK_DEFAULT_HOST).unwrap();
    let mut h = app_with(demo_snapshot(Appearance::Light), |a| a.open_send());
    h.state_mut().send.to = url.clone();
    h.run_steps(3);
    assert_eq!(h.state().payments.section, Section::CashLinks);
    assert_eq!(h.state().payments.cash.link_in, url);
    // No PIN on this one: it goes straight to the review.
    assert!(h.query_by_label("Review").is_some());

    let mut cut = link.to_text();
    cut.truncate(cut.len() - 6);
    h.state_mut().payments.cash.link_in = cut;
    h.run_steps(2);
    assert!(h.query_by_label("Check the link").is_some());
    assert!(
        h.query_by_label_contains("Copy the whole link again")
            .is_some()
    );
}

#[test]
fn only_an_expired_unclaimed_link_offers_take_back() {
    let snap = demo_snapshot(Appearance::Light);
    let expired = snap
        .cash_links
        .mine
        .iter()
        .find(|v| xcr_wallet::cash_links::cash_link_needs_take_back(v, now_secs()))
        .map(|v| v.record.claim_id)
        .expect("the demo has one expired link");
    let mut h = app_with(snap, |a| a.open_cash_links(CashMode::Mine));
    // A link still waiting does nothing when tapped.
    h.get_by_label_contains("Link for 20.00 XCR").click();
    h.run_steps(2);
    assert!(pending(&h).is_none());
    h.get_by_label_contains("Link for 3.00 XCR").click();
    h.run_steps(2);
    assert!(matches!(
        pending(&h),
        Some(Command::CashLinks(CashLinkCommand::TakeBack(id))) if *id == expired
    ));
}

#[test]
fn a_received_link_and_its_pin_are_forgotten_when_the_wallet_locks() {
    let (_, text) = link_text(true);
    let mut snap = demo_snapshot(Appearance::Light);
    snap.locked = true;
    let h = app_with(snap, |a| {
        a.open_cash_links(CashMode::Claim);
        a.payments.cash.open_claim(&text);
        a.payments.cash.pin_in = String::from("4821");
    });
    let cash = &h.state().payments.cash;
    assert!(cash.link_in.is_empty() && cash.pin_in.is_empty());
}
