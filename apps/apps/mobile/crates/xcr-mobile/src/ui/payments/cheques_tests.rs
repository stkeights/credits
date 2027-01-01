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

//! Tests for metered cheques: every action that signs opens a review first, scanned and
//! pasted codes land on the right screen, and the screens draw in light and dark.

use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;
use xcr_primitives::{Address, Amount};
use xcr_sdk::{MeterReading, MeteredCheque, meter_keypair};

use super::Section;
use super::metered::MeterMode;
use crate::core::controller::metered::{MeteredCommand, ShownCode};
use crate::core::demo::{demo_chain, demo_snapshot};
use crate::core::{Appearance, Command, Controller, Snapshot, now_secs};
use crate::runner::Insets;
use crate::ui::MobileApp;

/// The seed of the demo wallet (`demo_snapshot`).
const DEMO_SEED: [u8; 32] = [0x5a; 32];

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

#[test]
fn writing_a_cheque_signing_a_reading_and_cancelling_each_review_first() {
    let snap = demo_snapshot(Appearance::Light);
    let open = snap.metered.written[0].clone();
    let mut h = app_with(snap, |a| a.open_metered(MeterMode::Pay));
    assert!(h.query_by_label("Enter the payee").is_some());
    h.state_mut().payments.meter.payee = String::from("@station");
    h.state_mut().payments.meter.ceiling = String::from("60");
    h.run_steps(2);
    h.get_by_label("Review cheque").click();
    h.run_steps(2);
    match pending(&h) {
        Some(Command::Metered(MeteredCommand::Write {
            payee,
            ceiling,
            valid_secs,
        })) => {
            assert_eq!(payee, "@station");
            assert_eq!(*ceiling, xcr(60));
            assert_eq!(*valid_secs, 6 * 3_600);
        }
        other => panic!("expected a write review, got {other:?}"),
    }
    assert!(
        h.state()
            .review
            .as_ref()
            .unwrap()
            .warnings
            .iter()
            .any(|w| w.contains("Nothing is locked"))
    );
    h.state_mut().review = None;
    h.run_steps(2);

    // Only the open cheque has actions.
    h.get_by_label("Sign a reading").click();
    h.run_steps(2);
    assert!(h.query_by_label("Enter the total so far").is_some());
    h.state_mut().payments.meter.total = String::from("10");
    h.run_steps(2);
    assert!(
        h.query_by_label_contains("Can't be below").is_some(),
        "a total under the last one signed must be refused on the screen"
    );
    h.state_mut().payments.meter.total = String::from("61");
    h.run_steps(2);
    assert!(h.query_by_label("Above the cheque's limit").is_some());
    h.state_mut().payments.meter.total = String::from("25.5");
    h.run_steps(2);
    h.get_by_label("Review reading").click();
    h.run_steps(2);
    assert!(matches!(
        pending(&h),
        Some(Command::Metered(MeteredCommand::SignReading { check_id, total }))
            if *check_id == open.check_id && *total == Amount::from_chips(2_550).unwrap()
    ));
    h.state_mut().review = None;
    h.run_steps(2);

    h.get_by_label("Cancel cheque").click();
    h.run_steps(2);
    assert!(matches!(
        pending(&h),
        Some(Command::Metered(MeteredCommand::Cancel(id))) if *id == open.check_id
    ));
}

/// How many QR codes `text` is cut into.
fn snap_parts(text: &str) -> usize {
    xcr_sdk::multipart_qr::split_into_parts(text, xcr_sdk::multipart_qr::QR_PART_CHARS)
        .unwrap()
        .len()
}

/// A cheque from a payer to `payee`, and a reading for `total` on it.
fn cheque_with_reading(payee: Address, total: Amount) -> (MeteredCheque, String, String) {
    let secret = [0x71; 32];
    let check = MeteredCheque::issue(
        &demo_chain(),
        &[0x72; 32],
        payee,
        xcr(30),
        now_secs() + 3_600,
        meter_keypair(&secret).public_key(),
        [0x73; 16],
    )
    .unwrap();
    let reading = MeterReading::sign(&demo_chain(), &secret, &check, total, None).unwrap();
    let (c, r) = (check.to_uri(), reading.to_uri());
    (check, c, r)
}

#[test]
fn a_scanned_cheque_and_reading_open_get_paid_and_cashing_reviews_the_reading() {
    let snap = demo_snapshot(Appearance::Light);
    let me = xcr_sdk::account_keypair(&DEMO_SEED).address();
    assert_eq!(me, snap.address);
    let total = Amount::from_bits(12_400_000);
    let (check, cheque, reading) = cheque_with_reading(me, total);
    let mut h = app_with(snap, |a| a.open_send());
    h.state_mut().send.to = cheque.clone();
    h.run_steps(3);
    assert_eq!(h.state().payments.section, Section::Metered);
    assert_eq!(h.state().payments.meter.mode, MeterMode::GetPaid);
    assert!(h.query_by_label("Add the latest reading").is_some());

    // The reading arrives the same way and lands in its own box.
    h.state_mut().send.to = reading.clone();
    h.run_steps(3);
    assert_eq!(h.state().payments.meter.reading_in, reading);
    assert_eq!(h.state().payments.meter.cheque_in, cheque);
    h.get_by_label("Review").click();
    h.run_steps(2);
    match pending(&h) {
        Some(Command::Metered(MeteredCommand::Cash {
            cheque: c,
            reading: r,
            amount,
        })) => {
            assert_eq!((c, r), (&cheque, &reading));
            assert_eq!(*amount, total);
        }
        other => panic!("expected a cash review, got {other:?}"),
    }
    let r = h.state().review.as_ref().unwrap();
    assert!(
        r.lines
            .iter()
            .any(|(k, v)| k == "From" && *v == check.drawer.short_hex())
    );
}

#[test]
fn a_cheque_for_someone_else_a_stray_reading_and_a_closed_cheque_cannot_be_cashed() {
    let mut snap = demo_snapshot(Appearance::Light);
    let me = snap.address;
    let total = xcr(4);
    let (_, other_cheque, _) = cheque_with_reading(Address::from_bytes([0x74; 32]), total);
    let (mine, my_cheque, my_reading) = cheque_with_reading(me, total);
    // A reading signed by another meter key.
    let stray = MeterReading::sign(
        &demo_chain(),
        &[0x75; 32],
        &MeteredCheque::issue(
            &demo_chain(),
            &[0x72; 32],
            me,
            xcr(30),
            now_secs() + 3_600,
            meter_keypair(&[0x75; 32]).public_key(),
            [0x76; 16],
        )
        .unwrap(),
        total,
        None,
    )
    .unwrap()
    .to_uri();
    snap.metered.looked = Some((mine.check_id, false));
    let mut h = app_with(snap.clone(), |a| a.open_metered(MeterMode::GetPaid));
    h.state_mut().payments.meter.cheque_in = other_cheque;
    h.run_steps(2);
    assert!(h.query_by_label("Not made out to this wallet").is_some());

    h.state_mut().payments.meter.cheque_in = my_cheque.clone();
    h.state_mut().payments.meter.reading_in = stray;
    h.run_steps(2);
    assert!(h.query_by_label("Check the reading").is_some());
    assert!(
        h.query_by_label_contains("belongs to another cheque")
            .is_some()
    );

    h.state_mut().payments.meter.reading_in = my_reading.clone();
    h.run_steps(2);
    assert!(h.query_by_label("Review").is_some());

    // The network says it was already cashed or cancelled.
    snap.metered.looked = Some((mine.check_id, true));
    let mut h = app_with(snap, |a| a.open_metered(MeterMode::GetPaid));
    h.state_mut().payments.meter.cheque_in = my_cheque;
    h.state_mut().payments.meter.reading_in = my_reading;
    h.run_steps(2);
    assert!(h.query_by_label("Already cashed or cancelled").is_some());
    assert!(h.query_by_label("Review").is_none());
}

#[test]
fn a_cheque_or_reading_to_pass_on_draws_as_changing_qr_codes_in_light_and_dark() {
    let (check, cheque, reading) = cheque_with_reading(Address::from_bytes([0x77; 32]), xcr(4));
    for appearance in [Appearance::Light, Appearance::Dark] {
        for (total, text, copy) in [
            (None, &cheque, "Copy cheque"),
            (Some(xcr(4)), &reading, "Copy reading"),
        ] {
            let mut snap = demo_snapshot(appearance);
            let parts =
                xcr_sdk::multipart_qr::split_into_parts(text, xcr_sdk::multipart_qr::QR_PART_CHARS)
                    .unwrap();
            assert!(parts.len() > 1);
            snap.metered.shown = Some(ShownCode {
                check_id: check.check_id,
                reading: total,
                text: text.clone(),
                qr_parts: parts,
            });
            let h = app_with(snap, |a| a.open_metered(MeterMode::Pay));
            assert!(h.query_by_label(copy).is_some(), "no {copy}");
            // The codes change every half second, so any of them may be up.
            let parts = snap_parts(text);
            assert!(
                (1..=parts).any(|i| h.query_by_label(&format!("Code {i} of {parts}")).is_some()),
                "no part counter"
            );
        }
    }
}
