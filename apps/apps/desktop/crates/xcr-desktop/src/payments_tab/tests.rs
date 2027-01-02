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

//! Tests for the payments cards.

use std::sync::mpsc;
use std::sync::mpsc::Sender;

use eframe::egui;
use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;
use xcr_primitives::Hash32;
use xcr_primitives::{Address, Amount, MIN_BASE_FEE_BITS};
use xcr_wallet::payments::IssuedKey;
use xcr_wallet::payments::PaymentsAction;

use crate::backend::{UiSnapshot, UserCommand};
use crate::review;
use crate::theme_qr::ThemePalette;

use super::view::{
    PaymentsUi, force_open, now_unix, render_more, render_requests, take_code_from_send_box,
};

fn harness(snap: UiSnapshot, tx: Sender<UserCommand>) -> Harness<'static> {
    harness_with(snap, tx, PaymentsUi::default())
}

fn harness_with(snap: UiSnapshot, tx: Sender<UserCommand>, mut st: PaymentsUi) -> Harness<'static> {
    let pal = ThemePalette::light();
    let h = Harness::builder()
        .with_size(egui::vec2(900.0, 1100.0))
        .build(move |ctx| {
            if !crate::kit::fonts_ready(ctx) {
                return;
            }
            egui::CentralPanel::default().show(ctx, |ui| {
                egui::ScrollArea::vertical().show(ui, |ui| {
                    crate::shell::with_cx(&snap, &tx, |cx| {
                        render_requests(ui, cx, &mut st);
                        render_more(ui, cx, &mut st);
                    })
                });
            });
            review::show(ctx, &pal, &tx);
        });
    crate::theme_qr::install_fonts(&h.ctx);
    crate::theme_qr::apply_credits_theme(&h.ctx, false);
    h
}

fn unlocked() -> UiSnapshot {
    UiSnapshot {
        initialized: true,
        ..UiSnapshot::default()
    }
}

fn drain(rx: &mpsc::Receiver<UserCommand>) -> Vec<PaymentsAction> {
    rx.try_iter()
        .filter_map(|c| match c {
            UserCommand::Payments(a) => Some(a),
            _ => None,
        })
        .collect()
}

#[test]
fn revoking_a_key_goes_through_the_review_dialog() {
    let (tx, rx) = mpsc::channel();
    let mut snap = unlocked();
    let id = Hash32([0x42; 32]);
    snap.payments.limited_keys.push(IssuedKey {
        session_id: id,
        label: String::from("Arcade"),
        max_spend: Amount::from_credits(5).unwrap(),
        allowed_recipient: None,
        expiry_unix: u64::MAX,
        spent: Some(Amount::from_credits(1).unwrap()),
        revoked: false,
    });
    let mut h = harness(snap, tx);
    h.run();
    // Opening the tab loads the key list.
    assert_eq!(drain(&rx), vec![PaymentsAction::RefreshLimitedKeys]);
    h.get_by_label("Revoke").click();
    h.run();
    assert!(drain(&rx).is_empty(), "revoked without a review");
    h.get_by_label("Revoke key").click();
    h.run();
    assert_eq!(
        drain(&rx),
        vec![PaymentsAction::RevokeLimitedKey { session_id: id }]
    );
}

#[test]
fn a_locked_wallet_shows_nothing() {
    let (tx, rx) = mpsc::channel();
    let snap = UiSnapshot {
        locked: true,
        ..unlocked()
    };
    let mut h = harness(snap, tx);
    h.run();
    assert!(h.query_by_label("Limited keys").is_none());
    assert!(drain(&rx).is_empty());
}

#[test]
fn covering_a_friends_fee_shows_what_you_pay_before_sending() {
    let _guards = crate::backend::guards_test_lock();
    xcr_wallet::set_cli_network(unlocked().active_mode.network());
    let chain = unlocked().active_mode.chain_domain();
    let (tx, rx) = mpsc::channel();
    let shop = Address::from_bytes([0x77; 32]);
    let req = xcr_sdk::merchant_checkout::FeeCoverRequest::build(
        &chain,
        &[0x61; 32],
        shop,
        Amount::from_credits(3).unwrap(),
        "",
        now_unix(),
        [5; 32],
    )
    .unwrap();
    let code = req.to_code();
    let snap = UiSnapshot {
        balance: Amount::from_credits(1).unwrap(),
        ..unlocked()
    };
    let st = PaymentsUi {
        cover_code: code.clone(),
        ..PaymentsUi::default()
    };
    let mut h = harness_with(snap, tx, st);
    h.run();
    drain(&rx);
    h.get_by_label("Cover someone's fee").click();
    h.run();
    h.get_by_label("Review").click();
    h.run();
    assert!(drain(&rx).is_empty(), "covered without a review");
    // The review names the recipient in full and the fee as the only cost.
    assert_eq!(
        h.query_all_by_label("7777").count(),
        16,
        "full address in groups of four"
    );
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    h.get_by_label(&format!("Pay fee of {}", fee.format_display()))
        .click();
    h.run();
    assert_eq!(drain(&rx), vec![PaymentsAction::CoverFee { code }]);
}

#[test]
fn sending_a_presigned_transfer_reviews_it_and_offers_cancel_to_its_owner() {
    let _guards = crate::backend::guards_test_lock();
    xcr_wallet::set_cli_network(unlocked().active_mode.network());
    let chain = unlocked().active_mode.chain_domain();
    let (tx, rx) = mpsc::channel();
    let seed = [0x19; 32];
    let me = xcr_sdk::account_keypair(&seed).address();
    let t = xcr_sdk::PresignedTransfer {
        sender: me,
        recipient: Address::from_bytes([0x88; 32]),
        lane_id: 77,
        lane_seq: 0,
        amount: Amount::from_credits(7).unwrap(),
        fee: Amount::from_bits(MIN_BASE_FEE_BITS),
    };
    let (pk, sig) = t.sign_offline(&chain, &seed).unwrap();
    let code = t.signed_code(&pk, &sig);
    let snap = UiSnapshot {
        account_address: me,
        ..unlocked()
    };
    let st = PaymentsUi {
        pre_signed_in: code.clone(),
        ..PaymentsUi::default()
    };
    let mut h = harness_with(snap, tx, st);
    h.run();
    drain(&rx);
    h.get_by_label("3. Send").click();
    h.run();
    assert!(
        h.query_by_label("Cancel this transfer").is_some(),
        "owner can cancel"
    );
    h.get_by_label("Review").click();
    h.run();
    assert!(drain(&rx).is_empty());
    h.get_by_label(&format!("Send {}", t.amount.format_display()))
        .click();
    h.run();
    assert_eq!(
        drain(&rx),
        vec![PaymentsAction::BroadcastPresigned { signed: code }]
    );
}

#[test]
fn codes_pasted_into_the_send_box_move_to_their_card() {
    let mut st = PaymentsUi::default();
    let mut to = String::from("@maya");
    take_code_from_send_box(&mut st, &mut to);
    assert_eq!(to, "@maya", "an ordinary recipient stays put");

    let t = xcr_sdk::PresignedTransfer {
        sender: Address::from_bytes([1; 32]),
        recipient: Address::from_bytes([2; 32]),
        lane_id: 1,
        lane_seq: 0,
        amount: Amount::from_credits(1).unwrap(),
        fee: Amount::from_bits(MIN_BASE_FEE_BITS),
    };
    let mut to = format!(" {} ", t.to_uri());
    take_code_from_send_box(&mut st, &mut to);
    assert!(to.is_empty());
    assert_eq!(st.pre_unsigned_in, t.to_uri());
    assert_eq!(force_open(&mut st, "presigned_sign"), Some(true));
    assert_eq!(force_open(&mut st, "presigned_sign"), None, "opens once");

    let mut to =
        String::from("xcr:@shop?amount=2&cover=http%3A%2F%2Fshop%3A8080%2Fapi%2Fcover-fee");
    take_code_from_send_box(&mut st, &mut to);
    assert!(to.is_empty());
    assert_eq!(st.open_next, Some("pay_covered_link"));
}

#[test]
fn paying_a_pay_button_reviews_the_websites_choice() {
    let (tx, rx) = mpsc::channel();
    let button =
        xcr_sdk::merchant_checkout::PayButton::standard("@cafe.xcr", "2.50", "Sticker pack");
    let mut snap = unlocked();
    snap.balance = Amount::from_credits(10).unwrap();
    snap.payments.pay_button = Some(xcr_wallet::payments::OpenedPayButton {
        button,
        from_host: String::from("shop.example:8080"),
    });
    let st = PaymentsUi {
        open_next: Some("open_pay_button"),
        ..PaymentsUi::default()
    };
    let mut h = harness_with(snap, tx, st);
    h.run();
    drain(&rx);
    h.get_by_label("Pay 2.50 XCR").click();
    h.run();
    assert!(drain(&rx).is_empty(), "paid without a review");
    assert!(h.query_by_label("shop.example:8080").is_some());
    h.get_all_by_label("Pay 2.50 XCR").last().unwrap().click();
    h.run();
    let sent: Vec<UserCommand> = rx.try_iter().collect();
    assert!(
        matches!(
            sent.as_slice(),
            [UserCommand::SendSimplePayment { to, amount_str, memo }]
                if to == "@cafe" && amount_str.starts_with("2.5") && memo == "Sticker pack"
        ),
        "expected one send of 2.50 XCR to @cafe"
    );
}

#[test]
fn a_dollar_invoice_is_reviewed_with_its_xcr_price_and_limit() {
    let (tx, rx) = mpsc::channel();
    let invoice = xcr_sdk::merchant_checkout::LocalCurrencyInvoice {
        recipient: String::from("@cafe.xcr"),
        currency: String::from("USD"),
        fiat_cents: 1_500,
        invoice: None,
        memo: None,
    };
    let link = invoice.to_uri();
    let max = Amount::from_bits(6_120_000);
    let mut snap = unlocked();
    snap.balance = Amount::from_credits(20).unwrap();
    snap.payments.local_quote = Some(xcr_wallet::payments::LocalQuote {
        invoice,
        link: link.clone(),
        price_micros: 2_500_000,
        reporters: 3,
        updated_unix: now_unix(),
        xcr_due: Amount::from_credits(6).unwrap(),
        max_xcr: max,
    });
    let mut st = PaymentsUi::default();
    let mut send_box = link.clone();
    take_code_from_send_box(&mut st, &mut send_box);
    assert!(send_box.is_empty());
    let mut h = harness_with(snap, tx, st);
    h.run();
    drain(&rx);
    h.get_by_label("Review payment").click();
    h.run();
    assert!(drain(&rx).is_empty());
    assert!(h.query_by_label("2.50 USD per XCR").is_some());
    h.get_by_label("Pay 15.00 USD").click();
    h.run();
    assert_eq!(
        drain(&rx),
        vec![PaymentsAction::PayLocalCurrency {
            invoice: link,
            max_xcr: max
        }]
    );
}
