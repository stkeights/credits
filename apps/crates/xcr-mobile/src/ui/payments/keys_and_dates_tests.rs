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

//! Tests for trading keys and dated pre-signed sends: a band is checked on the screen before
//! the review, every bind, revoke, sign, send and cancel opens a review first, and dated codes
//! land on the right step.

use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;
use xcr_sdk::{PresignedTransferV2, format_utc_minute};
use xcr_types::{Address, Amount};

use super::Section;
use super::presigned::PreMode;
use crate::core::controller::presigned_later::LaterCommand;
use crate::core::controller::trade_keys::TradeKeyCommand;
use crate::core::demo::{demo_chain, demo_snapshot};
use crate::core::{Appearance, Command, Controller, Snapshot, fee, now_secs};
use crate::runner::Insets;
use crate::ui::MobileApp;

/// The seed of the demo wallet (`demo_snapshot`).
const DEMO_SEED: [u8; 32] = [0x5a; 32];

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
    let pk = xcr_sdk::pocket_keypair(&[b; 32]).public_key();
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
            assert_eq!(band.min_sell_price_bits, 50_000);
            assert_eq!(band.max_buy_price_bits, 40_000);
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

/// A dated transfer from the demo wallet, unsigned and signed.
fn dated(not_before_unix: u64) -> (PresignedTransferV2, String, String) {
    let t = PresignedTransferV2 {
        sender: xcr_sdk::pocket_keypair(&DEMO_SEED).address(),
        recipient: Address::from_bytes([0x93; 32]),
        lane_id: 77,
        lane_seq: 4,
        amount: Amount::from_credits(12).unwrap(),
        fee: fee(),
        not_before_unix,
    };
    let (pk, sig) = t.sign_offline(&demo_chain(), &DEMO_SEED).unwrap();
    let (unsigned, signed) = (t.to_uri(), t.signed_code(&pk, &sig));
    (t, unsigned, signed)
}

#[test]
fn a_date_is_offered_when_preparing_and_other_asks_for_days() {
    let mut h = app_with(demo_snapshot(Appearance::Light), |a| {
        a.open_payments(Section::Presigned)
    });
    h.state_mut().payments.pre_to = String::from("@landlord");
    h.state_mut().payments.pre_amount = String::from("12");
    h.run_steps(2);
    assert!(h.query_by_label("Prepare transfer").is_some());
    assert!(
        h.query_by_label_contains("Nobody can send it before")
            .is_none()
    );

    h.get_by_label("In a week").click();
    h.run_steps(2);
    let week = format_utc_minute(now_secs() + 7 * 86_400);
    assert!(
        h.query_by_label_contains(&week).is_some()
            || h.query_by_label_contains("Nobody can send it before")
                .is_some()
    );
    assert!(h.query_by_label("Prepare transfer").is_some());

    h.get_by_label("Other").click();
    h.run_steps(2);
    assert!(h.query_by_label("Enter a number of days").is_some());
}

#[test]
fn a_dated_transfer_is_signed_and_cancelled_through_reviews_and_waits_for_its_date() {
    let later = now_secs() + 3 * 86_400;
    let (t, unsigned, signed) = dated(later);

    // A scanned prepared transfer opens the signing step.
    let mut h = app_with(demo_snapshot(Appearance::Light), |a| a.open_send());
    h.state_mut().send.to = unsigned.clone();
    h.run_steps(3);
    assert_eq!(h.state().payments.section, Section::Presigned);
    assert_eq!(h.state().payments.pre_mode, PreMode::Sign);
    h.get_by_label("Review").click();
    h.run_steps(2);
    assert!(matches!(
        pending(&h),
        Some(Command::PresignedLater(LaterCommand::Sign { unsigned: u })) if *u == unsigned
    ));
    let r = h.state().review.as_ref().unwrap();
    assert!(
        r.lines
            .iter()
            .any(|(k, v)| k == "Can be sent from" && v.contains(&format_utc_minute(later)))
    );
    h.state_mut().review = None;

    // The signed one opens the send step, which waits for the date and offers Cancel.
    h.state_mut().send.to = signed.clone();
    h.run_steps(3);
    assert_eq!(h.state().payments.pre_mode, PreMode::Send);
    let waiting = format!("Can be sent from {}", format_utc_minute(later));
    assert!(h.query_by_label(&waiting).is_some());
    h.get_by_label("Cancel this transfer").click();
    h.run_steps(2);
    assert!(matches!(
        pending(&h),
        Some(Command::PresignedLater(LaterCommand::CancelUpTo { code })) if *code == signed
    ));
    let r = h.state().review.as_ref().unwrap();
    assert!(
        r.warnings
            .iter()
            .any(|w| w.contains("signed before it on the same lane"))
    );
    assert!(
        r.lines
            .iter()
            .any(|(k, v)| k == "Payment lane" && v.contains(&format!("slot {}", t.lane_seq)))
    );
}

#[test]
fn a_dated_transfer_whose_time_has_come_is_sent_through_a_review() {
    let (_, _, signed) = dated(now_secs() - 60);
    let mut h = app_with(demo_snapshot(Appearance::Dark), |a| {
        a.open_payments(Section::Presigned)
    });
    h.state_mut().payments.pre_mode = PreMode::Send;
    h.state_mut().payments.pre_signed_in = signed.clone();
    h.run_steps(2);
    h.get_by_label("Review").click();
    h.run_steps(2);
    assert!(matches!(
        pending(&h),
        Some(Command::PresignedLater(LaterCommand::Send { signed: s })) if *s == signed
    ));

    // A signature that doesn't match is refused before any review.
    let mut bad = signed.clone();
    bad.pop();
    bad.push(if signed.ends_with('0') { '1' } else { '0' });
    h.state_mut().review = None;
    h.state_mut().payments.pre_signed_in = bad;
    h.run_steps(2);
    assert!(h.query_by_label("Check the transfer").is_some());
}

#[test]
fn an_undated_transfer_is_now_cancelled_by_moving_its_lane() {
    let t = xcr_sdk::PresignedTransfer {
        sender: xcr_sdk::pocket_keypair(&DEMO_SEED).address(),
        recipient: Address::from_bytes([0x94; 32]),
        lane_id: 12,
        lane_seq: 0,
        amount: Amount::from_credits(2).unwrap(),
        fee: fee(),
    };
    let (pk, sig) = t.sign_offline(&demo_chain(), &DEMO_SEED).unwrap();
    let signed = format!(
        "{}:{:02x}{}:{}",
        t.to_uri(),
        pk.scheme as u8,
        pk.merkle_root,
        xcr_sdk::hex::hex_encode(&sig)
    );
    let mut h = app_with(demo_snapshot(Appearance::Light), |a| {
        a.open_payments(Section::Presigned)
    });
    h.state_mut().payments.pre_mode = PreMode::Send;
    h.state_mut().payments.pre_signed_in = signed.clone();
    h.run_steps(2);
    h.get_by_label("Cancel this transfer").click();
    h.run_steps(2);
    assert!(matches!(
        pending(&h),
        Some(Command::PresignedLater(LaterCommand::CancelUpTo { code })) if *code == signed
    ));
}
