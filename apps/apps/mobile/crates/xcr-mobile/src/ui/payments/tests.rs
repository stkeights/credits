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

//! Tests: every payment here opens a review before anything is signed.

use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;
use xcr_primitives::{Address, Amount, Hash32, MIN_BASE_FEE_BITS};
use xcr_sdk::Recipient;
use xcr_wallet::payments::{IssuedKey, PaymentsAction};

use super::Section;
use super::covered_fees::CoverMode;
use super::presigned::PreMode;
use crate::core::demo::{demo_chain, demo_snapshot};
use crate::core::{Appearance, Command, Controller, Snapshot, now_secs};
use crate::runner::Insets;
use crate::ui::{MobileApp, Tab};

fn app_with(snap: Snapshot, section: Section) -> Harness<'static, MobileApp> {
    let ctx = egui::Context::default();
    let mut app = MobileApp::new(&ctx, Controller::offline(snap));
    app.open_payments(section);
    let mut h = Harness::builder()
        .with_size(egui::vec2(393.0, 3000.0))
        .build_state(
            |ctx, app: &mut MobileApp| app.ui(ctx, Insets::default(), false),
            app,
        );
    h.run_steps(2);
    h
}

fn pending<'a>(h: &'a Harness<'static, MobileApp>) -> Option<&'a Command> {
    h.state().review.as_ref().and_then(|r| r.command.as_ref())
}

#[test]
fn issuing_and_revoking_keys_open_a_review_first() {
    let mut snap = demo_snapshot(Appearance::Light);
    let id = Hash32([0x24; 32]);
    snap.payments.limited_keys.push(IssuedKey {
        session_id: id,
        label: "Arcade".into(),
        max_spend: Amount::from_credits(5).unwrap(),
        allowed_recipient: None,
        expiry_unix: u64::MAX,
        spent: Some(Amount::ZERO),
        revoked: false,
    });
    let mut h = app_with(snap, Section::LimitedKeys);
    assert_eq!(h.state().tab, Tab::Pay);

    h.get_by_label("Review key").click();
    h.run_steps(2);
    match pending(&h) {
        Some(Command::Payments(PaymentsAction::IssueLimitedKey {
            max_spend,
            recipient,
            valid_for_secs,
            ..
        })) => {
            assert_eq!(*max_spend, Amount::from_credits(10).unwrap());
            assert!(recipient.is_empty());
            assert_eq!(*valid_for_secs, 86_400);
        }
        other => panic!("expected an issue review, got {other:?}"),
    }
    h.state_mut().review = None;
    h.run_steps(2);

    h.get_by_label("Revoke").click();
    h.run_steps(2);
    assert!(matches!(
        pending(&h),
        Some(Command::Payments(PaymentsAction::RevokeLimitedKey { session_id })) if *session_id == id
    ));
}

#[test]
fn covering_a_fee_reviews_the_payment_first() {
    let shop = Address::from_bytes([0x77; 32]);
    let req = xcr_sdk::merchant_checkout::FeeCoverRequest::build(
        &demo_chain(),
        &[0x61; 32],
        shop,
        Amount::from_credits(3).unwrap(),
        "",
        now_secs(),
        [5; 32],
    )
    .unwrap();
    let code = req.to_code();
    let mut h = app_with(demo_snapshot(Appearance::Light), Section::CoveredFees);
    h.state_mut().payments.cover_mode = CoverMode::Cover;
    h.state_mut().payments.cover_code = code.clone();
    h.run_steps(2);
    h.get_by_label("Review").click();
    h.run_steps(2);
    assert!(matches!(
        pending(&h),
        Some(Command::Payments(PaymentsAction::CoverFee { code: c })) if *c == code
    ));
    let r = h.state().review.as_ref().unwrap();
    assert_eq!(
        r.address.as_ref().map(|(_, a)| a.as_str()),
        Some(xcr_primitives::Hash32(shop.0).to_hex().as_str())
    );
}

#[test]
fn a_prepared_transfer_pasted_into_send_opens_signing_with_a_review() {
    let snap = demo_snapshot(Appearance::Light);
    let t = xcr_sdk::PresignedTransfer {
        sender: snap.address,
        recipient: Address::from_bytes([0x88; 32]),
        lane_id: 12,
        lane_seq: 0,
        amount: Amount::from_credits(250).unwrap(),
        fee: Amount::from_bits(MIN_BASE_FEE_BITS),
    };
    let uri = t.to_uri();
    let mut h = app_with(snap, Section::Closed);
    h.state_mut().send.to = uri.clone();
    h.run_steps(2);
    assert!(h.state().send.to.is_empty(), "left in the recipient box");
    assert_eq!(h.state().payments.section, Section::Presigned);
    assert_eq!(h.state().payments.pre_mode, PreMode::Sign);
    h.get_by_label("Review").click();
    h.run_steps(2);
    assert!(matches!(
        pending(&h),
        Some(Command::Payments(PaymentsAction::SignPresigned { unsigned })) if *unsigned == uri
    ));
}

#[test]
fn paying_a_pay_button_reviews_the_websites_choice() {
    let mut snap = demo_snapshot(Appearance::Light);
    snap.payments.pay_button = Some(xcr_wallet::payments::OpenedPayButton {
        button: xcr_sdk::merchant_checkout::PayButton::standard(
            "@cafe.xcr",
            "2.50",
            "Sticker pack",
        ),
        from_host: String::from("shop.example:8080"),
    });
    let mut h = app_with(snap, Section::PayButtons);
    h.get_by_label("Pay 2.50 XCR").click();
    h.run_steps(2);
    match pending(&h) {
        Some(Command::Send { to, amount, .. }) => {
            assert_eq!(*to, Recipient::Handle(String::from("@cafe")));
            assert_eq!(*amount, Amount::from_chips(250).unwrap());
        }
        other => panic!("expected a send review, got {other:?}"),
    }
    let r = h.state().review.as_ref().unwrap();
    assert!(
        r.lines
            .iter()
            .any(|(k, v)| k == "Pay button" && v == "shop.example:8080")
    );
}

#[test]
fn scanning_a_dollar_invoice_opens_it_and_reviews_the_xcr_limit() {
    let mut snap = demo_snapshot(Appearance::Light);
    let invoice = xcr_sdk::merchant_checkout::LocalCurrencyInvoice {
        recipient: String::from("@cafe.xcr"),
        currency: String::from("EUR"),
        fiat_cents: 1_500,
        invoice: None,
        memo: Some(String::from("Lunch")),
    };
    let link = invoice.to_uri();
    let max = Amount::from_bits(6_120_000);
    snap.payments.local_quote = Some(xcr_wallet::payments::LocalQuote {
        invoice,
        link: link.clone(),
        price_micros: 2_500_000,
        reporters: 5,
        updated_unix: now_secs(),
        xcr_due: Amount::from_credits(6).unwrap(),
        max_xcr: max,
    });
    let mut h = app_with(snap, Section::Closed);
    h.state_mut().send.to = link.clone();
    h.run_steps(2);
    assert_eq!(h.state().payments.section, Section::LocalCurrency);
    h.get_by_label("Review").click();
    h.run_steps(2);
    assert!(matches!(
        pending(&h),
        Some(Command::Payments(PaymentsAction::PayLocalCurrency { invoice, max_xcr }))
            if *invoice == link && *max_xcr == max
    ));
    let r = h.state().review.as_ref().unwrap();
    assert_eq!(r.hero.as_deref(), Some("15.00 EUR"));
}
