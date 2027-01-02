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

//! Tests of the copy step of a payment code: copying its text messages isn't sending them.

use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;
use xcr_primitives::{Address, Amount, Hash32};
use xcr_wallet::offline::{OfflineAction, ShowCode};

use super::offline::text_messages;
use super::theme::{self, Palette};

struct Step {
    code: ShowCode,
    copied: Option<Hash32>,
    sent: Vec<OfflineAction>,
}

fn code(parts: usize) -> ShowCode {
    ShowCode {
        id: Hash32([5; 32]),
        to: Address::from_bytes([0x7c; 32]),
        amount: Amount::from_credits(3).unwrap(),
        text: String::from("xcrrelay1_abc"),
        qr_parts: vec![String::from("xcrrelay1_abc")],
        sms_parts: (1..=parts).map(|i| format!("{i}/{parts} x")).collect(),
    }
}

fn harness(parts: usize) -> Harness<'static, Step> {
    let pal = Palette::light();
    let mut h = Harness::builder()
        .with_size(egui::vec2(393.0, 400.0))
        .build_ui_state(
            move |ui, st: &mut Step| {
                // The Credits fonts are usable from the frame after they're installed.
                if !theme::installed(ui.ctx()) {
                    theme::install(ui.ctx());
                    return;
                }
                if let Some(a) = text_messages(ui, &pal, &mut st.copied, &st.code) {
                    st.sent.push(a);
                }
            },
            Step {
                code: code(parts),
                copied: None,
                sent: Vec::new(),
            },
        );
    h.run();
    h
}

fn handed_over(st: &Step) -> bool {
    st.sent
        .iter()
        .any(|a| matches!(a, OfflineAction::MarkHandedOver { via, .. } if via == "text message"))
}

#[test]
fn copying_text_messages_is_not_sending_them() {
    let mut h = harness(3);
    h.get_by_label("Copy 3 text messages").click();
    h.run();
    assert!(!handed_over(h.state()), "copying marked it as sent");
    assert!(
        h.query_by_label_contains("Send all 3 messages to the gateway's number")
            .is_some()
    );
    h.get_by_label("I've sent all 3").click();
    h.run();
    assert!(handed_over(h.state()), "saying so didn't mark it");
    assert!(h.query_by_label("I've sent all 3").is_none());
}

#[test]
fn not_yet_leaves_the_payment_waiting() {
    let mut h = harness(1);
    h.get_by_label("Copy the text message").click();
    h.run();
    assert!(h.query_by_label_contains("Send the message").is_some());
    h.get_by_label("Not yet").click();
    h.run();
    assert!(h.state().sent.is_empty(), "Not yet sent something");
    assert!(h.query_by_label("I've sent it").is_none());
    assert!(h.query_by_label("Copy the text message").is_some());
}

#[test]
fn a_code_too_long_for_text_messages_offers_none() {
    let h = harness(0);
    assert!(h.query_by_label("Copy code").is_some());
    assert!(h.query_by_label_contains("text message").is_none());
}
