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

//! The Lightning screens through the real shell: a scanned invoice opens the payer's form with
//! its text made safe, the button says what's missing, the review says what can't be undone and
//! what is public, the code and the states show, and the person with Lightning is told not to
//! pay when the network says so, and can't claim with a wrong proof.

use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;
use xcr_types::Hash32;

use super::super::MobileApp;
use super::Side;
use crate::core::demo::demo_snapshot;
use crate::core::demo::lightning::invoice;
use crate::core::lightning::encode_code;
use crate::core::{Appearance, Controller, Snapshot};
use crate::runner::Insets;
use crate::ui::Route;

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
    h.run_steps(3);
    h
}

fn has(h: &Harness<'static, MobileApp>, text: &str) -> bool {
    h.query_all_by_label_contains(text).next().is_some()
}

fn demo() -> Snapshot {
    demo_snapshot(Appearance::Light)
}

#[test]
fn a_scanned_invoice_opens_the_form_with_its_text_made_safe() {
    let (text, _, _) = invoice(0x51, 42_000, "Cake\u{202e}EVIL\n\nshop", 60, 3_600);
    // As the scanner hands it over: through Other assets' reader, then here.
    let h = harness(demo(), |a| {
        a.open(Route::OtherAssets);
        let snap = a.ctrl.snapshot();
        assert!(a.external.accept_code(&format!("lightning:{text}"), &snap));
    });
    assert_eq!(h.state().route(), Some(Route::Lightning));
    assert!(has(&h, "Pay with XCR through someone with Lightning"));
    assert!(has(&h, "42,000 sats"));
    assert!(has(&h, "CakeEVIL shop"));
    assert!(!has(&h, "\u{202e}"));
    assert!(has(&h, "Enter their address"));
    assert!(has(&h, "The lock is public"));
}

#[test]
fn the_button_says_whats_missing_then_the_review_says_what_happens() {
    let (text, _, _) = invoice(0x52, 42_000, "Coffee", 60, 3_600);
    let maker = format!("{}", "4c".repeat(32));
    let mut h = harness(demo(), |a| {
        a.open_lightning_invoice(&text);
        a.lightning.maker = String::from("address:short");
    });
    assert!(has(&h, "isn't a full Credits address"));
    assert!(has(&h, "Check their address"));
    h.state_mut().lightning.maker = maker;
    h.run_steps(2);
    assert!(has(&h, "Enter the XCR you agreed"));
    h.state_mut().lightning.xcr = String::from("999999999");
    h.run_steps(2);
    assert!(has(&h, "Not enough XCR"));
    h.state_mut().lightning.xcr = String::from("30");
    h.run_steps(2);
    // 42,000 sats for 30 XCR.
    assert!(has(&h, "1 XCR = 1,400 sats"));
    assert!(has(&h, "no reference price for Bitcoin"));
    h.get_by_label("Review").click();
    h.run_steps(2);
    assert!(h.state().review.is_some(), "no review sheet");
    assert!(has(&h, "You're locking XCR for an invoice"));
    assert!(has(&h, "comes back to you automatically"));
    assert!(has(&h, "links this Lightning payment to your wallet"));
}

#[test]
fn a_rate_far_from_the_reference_price_is_warned_about() {
    let mut snap = demo();
    // 800 sats per XCR, fresh.
    snap.market.feeds = vec![("BTC/XCR".into(), 8, 5, crate::core::now_secs())];
    let (text, _, _) = invoice(0x53, 42_000, "Coffee", 60, 3_600);
    let h = harness(snap, |a| {
        a.open_lightning_invoice(&text);
        a.lightning.maker = format!("{}", "4c".repeat(32));
        // 1,000 XCR for 42,000 sats: 42 sats per XCR.
        a.lightning.xcr = String::from("1000");
    });
    assert!(has(&h, "1 XCR = 800 sats"));
    assert!(has(&h, "This rate looks far off"));
}

#[test]
fn an_invoice_that_runs_out_too_soon_or_for_another_network_is_refused() {
    let (soon, _, _) = invoice(0x54, 1_000, "Soon", 3_000, 3_600);
    let h = harness(demo(), |a| a.open_lightning_invoice(&soon));
    assert!(has(&h, "less than 16 minutes"));
    assert!(!has(&h, "Their Credits address"));
    let (_, _, real) =
        xcr_wallet::cli_generate_bolt11_swap_invoice("lnbc", 1_000, "x", 3_600, 1, [1; 32])
            .unwrap();
    let h = harness(demo(), |a| a.open_lightning_invoice(&real));
    assert!(has(&h, "another network"));
}

#[test]
fn the_payers_list_shows_each_state_and_the_code_to_send() {
    let snap = demo();
    let waiting = snap.lightning.items[0].clone();
    let h = harness(snap, |a| {
        a.open_lightning_invoice("");
        a.lightning.open = Some(waiting.escrow_id);
    });
    assert!(has(&h, "Invoices you're paying"));
    assert!(has(&h, "Waiting for them"));
    assert!(has(&h, "Paid"));
    assert!(has(&h, "Copy code"));
    assert!(has(&h, "comes back to you automatically"));
    assert!(has(&h, &waiting.code()));
}

#[test]
fn the_person_with_lightning_is_told_not_to_pay_when_the_lock_is_wrong() {
    let snap = demo();
    // The demo's own waiting lock pays someone else, not this wallet.
    let code = snap.lightning.items[0].code();
    let h = harness(snap, |a| a.open_lightning_code(&code));
    assert_eq!(h.state().lightning.side, Side::Help);
    assert!(has(&h, "pays a different wallet"));
    // A lock that isn't on the network.
    let (text, _, _) = invoice(0x55, 1_000, "x", 60, 3_600);
    let code = encode_code(&crate::core::lightning::LockCode {
        escrow_id: Hash32([0x77; 32]),
        xcr: xcr_types::Amount::from_bits(1_000_000),
        invoice: text,
    });
    let h = harness(demo(), |a| a.open_lightning_code(&code));
    assert!(has(&h, "isn't on the Credits network"));
}

#[test]
fn a_kept_lock_asks_for_the_proof_and_refuses_a_wrong_one() {
    let snap = demo();
    let theirs = snap.lightning.items[1].clone();
    let code = theirs.code();
    let mut h = harness(snap, |a| {
        a.open_lightning_code(&code);
        a.lightning.open = Some(theirs.escrow_id);
    });
    assert!(has(&h, "The lock is on the network, for this wallet"));
    assert!(has(&h, "Your turn"));
    assert!(has(&h, "1. Pay the invoice"));
    assert!(has(&h, "Paste the payment proof"));
    h.state_mut().lightning.proof = "ab".repeat(32);
    h.run_steps(2);
    assert!(has(&h, "isn't the proof for this invoice"));
    assert!(h.query_by_label("Claim").is_none());
    // The right proof (the demo invoice's own).
    let (_, pre, _) = invoice(0x83, 120_000, "Train ticket", 600, 7_200);
    h.state_mut().lightning.proof = xcr_sdk::hex_encode(&pre);
    h.run_steps(2);
    assert!(has(&h, "This proof fits the invoice"));
    h.get_by_label("Claim").click();
    h.run_steps(2);
    assert!(has(&h, "You're claiming XCR"));
    assert!(has(&h, "becomes public"));
}

#[test]
fn a_code_pasted_into_send_opens_here() {
    let code = demo().lightning.items[1].code();
    let h = harness(demo(), |a| {
        a.open_send();
        a.send.to = code.clone();
    });
    assert_eq!(h.state().route(), Some(Route::Lightning));
    assert_eq!(h.state().lightning.side, Side::Help);
    assert!(h.state().send.to.is_empty());
}
