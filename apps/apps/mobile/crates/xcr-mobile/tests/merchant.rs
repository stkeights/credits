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

//! Receipts, refunds and reserves under the Send tab: a shop sees a customer's travel-rule
//! details and refunds only through the review sheet, and a reserves check shows its verdict.
//! A customer checking their own entry is asked for their customer id and the balance they
//! expect before anything is checked.

use egui::accesskit::Role;
use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;
use xcr_mobile::Insets;
use xcr_mobile::core::demo::demo_snapshot;
use xcr_mobile::core::{Appearance, Controller, Snapshot};
use xcr_mobile::ui::{MerchantScreen, MobileApp};
use xcr_primitives::{Amount, Hash32};
use xcr_sdk::reserves::ReservesError;
use xcr_wallet::merchant::{ReceiptRow, ReservesCheck};

fn harness(snap: Snapshot, section: MerchantScreen) -> Harness<'static, MobileApp> {
    let ctx = egui::Context::default();
    let mut app = MobileApp::new(&ctx, Controller::offline(snap));
    app.open_merchant(section);
    let mut h = Harness::builder()
        .with_size(egui::vec2(393.0, 3000.0))
        .build_state(
            |ctx, app: &mut MobileApp| app.ui(ctx, Insets::default(), false),
            app,
        );
    h.run();
    h
}

fn with_receipt() -> Snapshot {
    let mut snap = demo_snapshot(Appearance::Light);
    snap.merchant.receipts = vec![ReceiptRow {
        id: Hash32([7; 32]),
        invoice: "POS-21".into(),
        amount: Amount::from_credits(5).unwrap(),
        received_unix: 1_800_000_000,
        payer: "address:0a0b0c0d0e0f".into(),
        confirmed: true,
        can_refund: true,
        refunded: Amount::ZERO,
        travel_rule: "Alice Citizen to Example Exchange".into(),
        ivms101_json: "{}".into(),
    }];
    snap
}

#[test]
fn a_shop_sees_travel_rule_details_and_refunds_through_the_review() {
    let mut h = harness(with_receipt(), MerchantScreen::Receipts);
    assert!(
        h.query_by_label("Sender: Alice Citizen to Example Exchange")
            .is_some()
    );
    h.get_by_label("Refund").click();
    h.run();
    h.get_by_label("Review refund").click();
    h.run();
    assert!(
        h.query_by_label("You're refunding").is_some(),
        "no review sheet"
    );
    assert!(
        h.query_all_by_label("A return address takes one refund. Refunds can't be undone.")
            .next()
            .is_some()
    );
}

#[test]
fn a_reserves_check_shows_its_verdict() {
    let mut snap = demo_snapshot(Appearance::Light);
    snap.merchant.reserves = Some(ReservesCheck {
        ok: true,
        label: "Example Exchange".into(),
        as_of_unix: 1_800_000_000,
        entries: 8,
        asset_total: Amount::from_credits(20).unwrap(),
        asset_total_now: Amount::from_credits(20).unwrap(),
        addresses: vec!["address:0a0b0c0d0e0f".into()],
        your_balance: Some(Amount::from_credits(12).unwrap()),
        message: "Example Exchange holds at least what it owes its customers.".into(),
    });
    let h = harness(snap, MerchantScreen::Reserves);
    assert!(
        h.query_all_by_label("Example Exchange holds at least what it owes its customers.")
            .next()
            .is_some()
    );
}

/// Taps the `nth` Paste button on the screen and hands it `text`, as the phone's clipboard
/// would.
fn paste(h: &mut Harness<'static, MobileApp>, nth: usize, text: &str) {
    h.query_all_by_label("Paste")
        .nth(nth)
        .expect("a Paste button")
        .click();
    h.run();
    assert!(
        h.state_mut().take_paste_request(),
        "Paste asked for nothing"
    );
    h.state_mut().deliver_paste(text);
    h.run();
}

/// Types into the `nth` input on the screen.
fn type_into(h: &mut Harness<'static, MobileApp>, nth: usize, text: &str) {
    let input = h
        .query_all_by_role(Role::TextInput)
        .nth(nth)
        .expect("an input");
    input.focus();
    h.run();
    h.query_all_by_role(Role::TextInput)
        .nth(nth)
        .expect("an input")
        .type_text(text);
    h.run();
}

#[test]
fn checking_your_own_entry_asks_for_your_id_and_the_balance_you_expect() {
    let mut h = harness(demo_snapshot(Appearance::Light), MerchantScreen::Reserves);
    assert!(h.query_by_label("Add the exchange's report").is_some());
    paste(&mut h, 0, "http://exchange.example/api/reserves");
    // The report alone can be checked, and nothing about the customer is asked for.
    assert!(h.query_by_label("Check reserves").is_some());
    assert!(h.query_by_label("Your customer id").is_none());
    assert!(h.query_by_label("Balance you expect").is_none());

    // With an entry, the check waits for the customer's own id and balance. Neither is
    // filled in for them.
    paste(&mut h, 1, "xcrreserve1_01");
    assert!(h.query_by_label("Check your own balance").is_some());
    assert!(h.query_by_label("Your customer id").is_some());
    assert!(h.query_by_label("Balance you expect").is_some());
    assert!(h.query_by_label("Check reserves").is_none());
    assert!(h.query_by_label("Enter your customer id").is_some());

    type_into(&mut h, 2, "alice@example");
    assert!(h.query_by_label("Enter the balance you expect").is_some());

    // Zero would agree with any entry, so it doesn't count as a balance.
    type_into(&mut h, 3, "0");
    assert!(h.query_by_label("Enter a balance above zero").is_some());
    assert!(h.query_by_label("Enter the balance you expect").is_some());

    type_into(&mut h, 3, ".5");
    assert!(h.query_by_label("Enter a balance above zero").is_none());
    assert!(h.query_by_label("Check reserves").is_some());
}

fn failed_check(why: &ReservesError) -> Snapshot {
    let mut snap = demo_snapshot(Appearance::Light);
    snap.merchant.reserves = Some(ReservesCheck {
        ok: false,
        label: "Example Exchange".into(),
        as_of_unix: 1_800_000_000,
        entries: 8,
        asset_total: Amount::ZERO,
        asset_total_now: Amount::ZERO,
        addresses: Vec::new(),
        your_balance: None,
        message: why.to_string(),
    });
    snap
}

#[test]
fn an_entry_made_for_someone_else_is_said_plainly() {
    let h = harness(
        failed_check(&ReservesError::EntryForAnotherCustomer),
        MerchantScreen::Reserves,
    );
    assert!(
        h.query_all_by_label(
            "That entry was made for a different customer id, not yours. Contact the shop, \
             and don't rely on this report."
        )
        .next()
        .is_some()
    );
}

#[test]
fn a_report_that_counts_less_than_you_are_owed_is_said_plainly() {
    let h = harness(
        failed_check(&ReservesError::EntryBalanceTooLow {
            counted: Amount::from_credits(12).unwrap(),
            expected: Amount::from_credits(40).unwrap(),
        }),
        MerchantScreen::Reserves,
    );
    // A long verdict reads as a heading and its detail.
    assert!(
        h.query_all_by_label(
            "The report counts 12.00 XCR for you but you expected at least 40.00 XCR."
        )
        .next()
        .is_some()
    );
    assert!(
        h.query_all_by_label("Contact the shop, and don't rely on this report.")
            .next()
            .is_some()
    );
}

#[test]
fn paying_an_exchange_link_asks_for_travel_rule_details() {
    let snap = demo_snapshot(Appearance::Light);
    let ctx = egui::Context::default();
    let mut app = MobileApp::new(&ctx, Controller::offline(snap));
    app.open_merchant(MerchantScreen::Pay);
    let mut h = Harness::builder()
        .with_size(egui::vec2(393.0, 3000.0))
        .build_state(
            |ctx, app: &mut MobileApp| app.ui(ctx, Insets::default(), false),
            app,
        );
    h.run();
    assert!(h.query_by_label("Paste a link or address").is_some());
    assert!(h.query_by_label("Your details").is_none());
}
