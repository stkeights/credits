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

//! Tests for trading keys: a band is checked on the screen before the review, and every
//! bind and revoke opens a review first.

use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;

use crate::core::controller::trade_keys::TradeKeyCommand;
use crate::core::demo::demo_snapshot;
use crate::core::{Appearance, Command, Controller, Snapshot};
use crate::runner::Insets;
use crate::ui::MobileApp;

fn app_with(snap: Snapshot, setup: impl FnOnce(&mut MobileApp)) -> Harness<'static, MobileApp> {
    let ctx = egui::Context::default();
    let mut app = MobileApp::new(&ctx, Controller::offline(snap));
    setup(&mut app);
    let mut h = Harness::builder()
        .with_size(egui::vec2(393.0, 3200.0))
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

/// Another app's key code, as it would paste it.
fn key_code(b: u8) -> String {
    let pk = xcr_sdk::account_keypair(&[b; 32]).public_key();
    let mut raw = [0u8; 33];
    raw[0] = pk.scheme as u8;
    raw[1..].copy_from_slice(pk.merkle_root.as_bytes());
    xcr_sdk::hex::hex_encode(&raw)
}

#[test]
fn a_trading_key_band_is_checked_before_its_review() {
    let snap = demo_snapshot(Appearance::Light);
    let sun = snap.market.assets[0].asset_id;
    let mut h = app_with(snap, |a| a.open_trading_keys());
    assert!(h.query_by_label("Enter the app's key code").is_some());

    h.state_mut().payments.trade.delegate = String::from("not a key");
    h.run_steps(2);
    assert!(h.query_by_label("Check the key code").is_some());

    h.state_mut().payments.trade.delegate = key_code(0x92);
    h.run_steps(2);
    // The token picker and the button both ask for it.
    assert_eq!(h.query_all_by_label("Pick the token").count(), 2);

    // A buy price above the sell price would let the key drain the wallet buying high and
    // selling low: refused on the screen.
    h.state_mut()
        .payments
        .trade
        .fill(sun, "0.05", "0.06", "100");
    h.run_steps(2);
    assert!(
        h.query_by_label("Buy price can't be above sell price")
            .is_some()
    );

    h.state_mut()
        .payments
        .trade
        .fill(sun, "0.05", "0.04", "100");
    h.run_steps(2);
    h.get_by_label("Review key").click();
    h.run_steps(2);
    match pending(&h) {
        Some(Command::TradeKeys(TradeKeyCommand::Bind { delegate, band, .. })) => {
            assert_eq!(*delegate, key_code(0x92));
            assert_eq!(band.asset_id, sun);
            assert_eq!(band.min_sell_price_bits, 5 * xcr_primitives::BITS_PER_CHIP);
            assert_eq!(band.max_buy_price_bits, 4 * xcr_primitives::BITS_PER_CHIP);
            assert_eq!(band.max_units_per_day, 100);
            assert_eq!(band.max_units_per_order, None);
            assert!(band.validate().is_ok());
        }
        other => panic!("expected a bind review, got {other:?}"),
    }
    let r = h.state().review.as_ref().unwrap();
    assert!(
        r.warnings
            .iter()
            .any(|w| w.contains("can still sell up to 100 a day"))
    );
}

#[test]
fn revoking_a_trading_key_opens_a_review_and_a_revoked_one_offers_nothing() {
    let snap = demo_snapshot(Appearance::Dark);
    let active = snap.trade_keys.keys[0].delegate.clone();
    let mut h = app_with(snap, |a| a.open_trading_keys());
    assert!(h.query_by_label("Market maker").is_some());
    assert!(h.query_by_label("Old bot").is_some());
    // Only the active key has a Revoke button.
    assert_eq!(h.query_all_by_label("Revoke").count(), 1);
    h.get_by_label("Revoke").click();
    h.run_steps(2);
    assert!(matches!(
        pending(&h),
        Some(Command::TradeKeys(TradeKeyCommand::Revoke { delegate })) if *delegate == active
    ));
}
