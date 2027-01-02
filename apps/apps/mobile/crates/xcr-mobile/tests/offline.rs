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

//! The Offline screen: what a receiver is told before accepting a payment offline, the codes a
//! payer shows, and the lists of payments waiting to settle.

use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;
use xcr_mobile::Insets;
use xcr_mobile::core::demo::demo_snapshot;
use xcr_mobile::core::{Appearance, Controller, Snapshot};
use xcr_mobile::ui::{MobileApp, OfflineSection};
use xcr_primitives::{Address, Amount, Hash32};
use xcr_sdk::multipart_qr::{QR_PART_CHARS, split_into_parts};
use xcr_wallet::offline::{IncomingReview, ShowCode};

fn harness(snap: Snapshot, section: OfflineSection) -> Harness<'static, MobileApp> {
    let ctx = egui::Context::default();
    let mut app = MobileApp::new(&ctx, Controller::offline(snap));
    app.open_offline(section);
    let mut h = Harness::builder()
        .with_size(egui::vec2(393.0, 2600.0))
        .build_state(
            |ctx, app: &mut MobileApp| app.ui(ctx, Insets::default(), false),
            app,
        );
    // The payer's codes keep changing, so the screen never settles: run a few frames.
    h.run_steps(3);
    h
}

fn review(verdict: Result<(), String>) -> IncomingReview {
    IncomingReview {
        text: "xcroffline1_x".into(),
        from: Address::from_bytes([0x7c; 32]),
        amount: Amount::from_credits(3).unwrap(),
        allowance_amount: Amount::from_credits(20).unwrap(),
        pay_until_unix: 1_900_000_000,
        claims_until_unix: 1_900_604_800,
        verdict,
    }
}

#[test]
fn a_receiver_is_told_what_offline_checks_cannot_cover() {
    let mut snap = demo_snapshot(Appearance::Light);
    snap.offline.incoming = Some(review(Ok(())));
    let h = harness(snap.clone(), OfflineSection::GetPaid);
    assert!(h.query_by_label("Accept payment").is_some());
    assert!(
        h.query_all_by_label_contains("Not checked offline")
            .next()
            .is_some(),
        "the warning about what can't be checked is missing"
    );
    assert!(h.query_by_label("Turn it down").is_some());

    // A payment that fails a check can only be turned down.
    snap.offline.incoming = Some(review(Err("This payment is to a different wallet.".into())));
    let h = harness(snap, OfflineSection::GetPaid);
    assert!(h.query_by_label("Accept payment").is_none());
    assert!(h.query_by_label_contains("different wallet").is_some());
}

#[test]
fn a_payer_shows_a_sequence_of_codes_and_what_is_left() {
    let mut snap = demo_snapshot(Appearance::Light);
    let text = format!("xcroffline1_{}", "A".repeat(7_000));
    snap.offline.outgoing = Some(ShowCode {
        id: Hash32([1; 32]),
        to: Address::from_bytes([0x5a; 32]),
        amount: Amount::from_credits(2).unwrap(),
        qr_parts: split_into_parts(&text, QR_PART_CHARS).unwrap(),
        sms_parts: Vec::new(),
        text,
    });
    let h = harness(snap, OfflineSection::Pay);
    assert!(
        h.query_by_label_contains("of 9").is_some(),
        "no part counter"
    );
    assert!(
        h.query_all_by_label_contains("12.50").next().is_some(),
        "allowance left not shown"
    );
    assert!(h.query_by_label("Done").is_some());
}

#[test]
fn waiting_payments_are_listed_with_their_status() {
    let snap = demo_snapshot(Appearance::Light);
    let h = harness(snap.clone(), OfflineSection::GetPaid);
    assert!(h.query_by_label_contains("Not handed in yet").is_some());
    let h = harness(snap, OfflineSection::SendLater);
    assert!(
        h.query_by_label_contains("Handed over by text message")
            .is_some()
    );
    assert!(h.query_by_label("Send it now").is_some());
}

#[test]
fn copying_a_payments_text_messages_asks_before_calling_it_sent() {
    let mut snap = demo_snapshot(Appearance::Light);
    snap.offline.relay_code = Some(ShowCode {
        id: Hash32([5; 32]),
        to: Address::from_bytes([0x7c; 32]),
        amount: Amount::from_credits(3).unwrap(),
        text: "xcrrelay1_abc".into(),
        qr_parts: vec!["xcrrelay1_abc".into()],
        sms_parts: vec!["1/2 a".into(), "2/2 b".into()],
    });
    let mut h = harness(snap, OfflineSection::SendLater);
    h.get_by_label("Copy 2 text messages").click();
    h.run_steps(3);
    assert!(
        h.query_by_label_contains("Until then it keeps waiting here")
            .is_some()
    );
    h.get_by_label("Not yet").click();
    h.run_steps(3);
    assert!(h.query_by_label("I've sent all 2").is_none());
}
