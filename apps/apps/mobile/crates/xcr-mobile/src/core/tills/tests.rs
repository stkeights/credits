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

//! Tests: a till's label survives the payer's wallet and comes back safe to show, and a
//! refund goes on the device's lane only when it can.

use xcr_primitives::{Address, Amount};
use xcr_sdk::{ActivityEntry, MOVE_TO_NEW_WALLET_MEMO, Recipient, parse_recipient};

use super::*;
use crate::core::storage::Paths;

const FEE: Amount = Amount::from_bits(xcr_primitives::MIN_BASE_FEE_BITS);

fn xcr(text: &str) -> Amount {
    parse_decimal_xcr(text).unwrap()
}

fn private_address() -> String {
    xcr_sdk::stealth_keypair(&[0x44; 32])
        .meta_address()
        .to_uri()
}

/// What the payer's wallet puts in the payment's note for a link (`xcr_sdk::parse_recipient`,
/// the same rule `resolve_stealth_target` uses).
fn note_the_payer_sends(link: &str) -> Option<String> {
    parse_recipient(link).unwrap().memo
}

#[test]
fn a_label_goes_out_in_the_link_and_comes_back_in_the_payment() {
    for label in [
        "Front counter",
        "Order 17",
        "Till 2",
        "Café #3 / à emporter",
    ] {
        let link = request_link(&private_address(), label, Some(xcr("4.95")));
        let parsed = PaymentRequestUri::parse(&link).unwrap();
        assert_eq!(parsed.invoice.as_deref(), Some(label));
        assert_eq!(parsed.amount, Some(xcr("4.95")));
        let note = note_the_payer_sends(&link);
        assert_eq!(label_of(note.as_deref()).as_deref(), Some(label), "{link}");
    }
    // A short code works the same, and so does a link with no amount.
    let code = "xcrsid1_0123456789abcdef0123";
    let link = request_link(code, "Till 2", None);
    assert_eq!(PaymentRequestUri::parse(&link).unwrap().amount, None);
    // A note the payer adds rides after the label.
    let with_note = format!("{link}&memo=2+flat+whites");
    let note = PaymentRequestUri::parse(&with_note)
        .map(|r| format!("{}: {}", r.invoice.unwrap(), r.memo.unwrap()));
    assert_eq!(
        label_of(note.as_deref()).as_deref(),
        Some("Till 2: 2 flat whites")
    );
    // No label: the link carries none.
    let bare = request_link(&private_address(), "   ", None);
    assert!(PaymentRequestUri::parse(&bare).unwrap().invoice.is_none());
}

#[test]
fn a_typed_label_is_one_plain_line_and_never_cut_short() {
    assert_eq!(
        clean_label("  Front \n counter\t").as_deref(),
        Some("Front counter")
    );
    // Text that reorders or hides what follows is dropped before it goes in a link.
    assert_eq!(
        clean_label("Till\u{202e}2\u{200b}").as_deref(),
        Some("Till2")
    );
    assert_eq!(clean_label(""), None);
    assert_eq!(clean_label("\u{2066}\u{2069} "), None);
    let long = "x".repeat(LABEL_CHARS + 1);
    assert_eq!(clean_label(&long), None);
    assert!(clean_label(&"x".repeat(LABEL_CHARS)).is_some());
}

#[test]
fn a_label_from_a_payer_is_made_safe_to_show() {
    // The payer can change the note: control characters, direction overrides and a wall of
    // text never reach the screen as they were.
    let hostile = "Till 2\u{202e}0001 diap\n\r\u{0}\u{7}";
    let shown = label_of(Some(hostile)).unwrap();
    assert!(
        !shown.chars().any(|c| c.is_control() || c == '\u{202e}'),
        "{shown:?}"
    );
    assert_eq!(shown, "Till 20001 diap");
    let wall = "A".repeat(500);
    let shown = label_of(Some(&wall)).unwrap();
    // Cut at the limit, with "…" to say so.
    assert_eq!(shown.chars().count(), LABEL_CHARS + 1);
    assert!(shown.ends_with('…'));
    assert_eq!(label_of(Some(" \u{200b} ")), None);
    assert_eq!(label_of(None), None);
}

#[test]
fn labelled_payments_get_their_own_line_and_the_rest_are_added_up() {
    let (labelled, rest) = split_incoming([
        (xcr("4.95"), Some("Till 2")),
        (xcr("1"), None),
        (xcr("2"), Some("")),
        (xcr("30"), Some(MOVE_TO_NEW_WALLET_MEMO)),
        (xcr("3"), Some("Order\u{202e} 17")),
    ]);
    assert_eq!(
        labelled,
        vec![
            (xcr("4.95"), String::from("Till 2")),
            (xcr("3"), String::from("Order 17")),
        ]
    );
    // The unlabelled ones, and money from the same person's old wallet, are added up.
    assert_eq!(rest, xcr("33"));
}

fn paid(amount: &str, label: &str, refunded: &str) -> PaidIn {
    PaidIn {
        at_unix: 1_796_256_000,
        amount: xcr(amount),
        label: label.into(),
        refunded: parse_decimal_xcr(refunded).unwrap_or(Amount::ZERO),
    }
}

#[test]
fn a_refund_uses_the_devices_lane_only_for_a_public_address() {
    let public = xcr_crypto::format_payable_address(&Address::from_bytes([0xab; 32]));
    let p = paid("4.95", "Front counter", "");
    let plan = plan_refund(&public, "4.95", Some(&p), Some(2), xcr("100"), FEE).unwrap();
    assert_eq!(plan.route, RefundRoute::Lane(2));
    assert_eq!(plan.amount, xcr("4.95"));
    assert_eq!(plan.paid_in.as_deref(), Some(p.key().as_str()));
    assert_eq!(plan.note, "Refund: Front counter");
    let plan = plan_refund("@maya.xcr", "1", None, Some(7), xcr("100"), FEE).unwrap();
    assert_eq!(plan.route, RefundRoute::Lane(7));
    assert_eq!(plan.note, "Refund");
    // A private address can't take a lane payment: the ordinary way, even with a lane.
    let plan = plan_refund(&private_address(), "1", None, Some(2), xcr("100"), FEE).unwrap();
    assert!(matches!(plan.to, Recipient::Stealth(_)));
    assert_eq!(plan.route, RefundRoute::Ordinary);
    // Without a lane, the ordinary way.
    let plan = plan_refund(&public, "1", None, None, xcr("100"), FEE).unwrap();
    assert_eq!(plan.route, RefundRoute::Ordinary);
    // A till number out of range is no lane.
    let setup = TillSetup {
        name: "Back".into(),
        number: Some(MAX_TILL + 1),
    };
    assert_eq!(setup.lane(), None);
}

#[test]
fn a_refund_is_checked_before_the_review() {
    let p = paid("18", "Order 17", "6");
    let to = "@maya.xcr";
    let plan = |to: &str, amount: &str, p: Option<&PaidIn>, available: &str| {
        plan_refund(to, amount, p, None, xcr(available), FEE)
    };
    assert_eq!(plan("", "1", None, "5"), Err("Enter who gets the refund"));
    assert_eq!(plan("maya", "1", None, "5"), Err("Check the address"));
    assert_eq!(plan(to, " ", None, "5"), Err("Enter an amount"));
    assert_eq!(
        plan(to, "0", None, "5"),
        Err("Enter an amount like 5 or 2.50")
    );
    assert_eq!(
        plan(to, "1.2345678901234", None, "5"),
        Err("Enter an amount like 5 or 2.50")
    );
    // Never more than is left of the payment.
    assert_eq!(
        plan(to, "12.01", Some(&p), "50"),
        Err("That's more than is left to refund")
    );
    assert!(plan(to, "12", Some(&p), "50").is_ok());
    let fresh = paid("4.95", "", "");
    assert_eq!(
        plan(to, "5", Some(&fresh), "50"),
        Err("That's more than they paid")
    );
    // The fee counts too.
    assert_eq!(plan(to, "5", None, "5"), Err("Not enough XCR"));
    assert!(plan(to, "4.99", None, "5").is_ok());
}

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("xcr-mobile-tills-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    xcr_secrets::ensure_owner_only_dir(&d).unwrap();
    d
}

fn entry(at: u64, kind: &str, amount: &str, memo: &str) -> ActivityEntry {
    ActivityEntry {
        timestamp_unix: at,
        kind: kind.into(),
        amount: xcr(amount),
        reference: "Private payment".into(),
        memo: memo.into(),
    }
}

#[test]
fn the_book_keeps_the_setup_and_what_was_refunded_against_each_payment() {
    let dir = temp_dir("book");
    let seed = [0x51; 32];
    let wallet = Address::from_bytes([5; 32]);
    let book = till_book_file(&dir, &wallet, "testnet");
    assert_eq!(load_setup(&book, &seed), TillSetup::default());
    let setup = TillSetup {
        name: "Front counter".into(),
        number: Some(2),
    };
    assert!(save_setup(&book, &seed, &setup));
    assert_eq!(load_setup(&book, &seed), setup);
    // The latest wins; "only device" has no number.
    let alone = TillSetup {
        name: "Market stall".into(),
        number: None,
    };
    assert!(save_setup(&book, &seed, &alone));
    assert_eq!(load_setup(&book, &seed), alone);
    // Another seed can't read it.
    assert_eq!(load_setup(&book, &[0x52; 32]), TillSetup::default());

    let history = vec![
        entry(100, xcr_sdk::KIND_RECEIVED, "4.95", "Till 2"),
        entry(200, xcr_sdk::KIND_SENT, "1", "Lunch"),
        entry(300, xcr_sdk::KIND_RECEIVED, "18", "Order\u{202e} 17"),
    ];
    let listed = paid_in(&history, &book, &seed);
    assert_eq!(listed.len(), 2);
    assert_eq!(listed[0].label, "Order 17");
    assert_eq!(listed[1].label, "Till 2");
    assert!(save_refund(&book, &seed, &listed[0].key(), xcr("6")));
    assert!(save_refund(&book, &seed, &listed[0].key(), xcr("2")));
    let listed = paid_in(&history, &book, &seed);
    assert_eq!(listed[0].refunded, xcr("8"));
    assert_eq!(listed[0].left(), xcr("10"));
    assert_eq!(listed[1].refunded, Amount::ZERO);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_decoy_sessions_till_book_stays_in_its_own_folder() {
    let dir = temp_dir("decoy");
    let paths = Paths::new(dir.clone());
    let wallet = Address::from_bytes([3; 32]);
    let real = till_book_file(&paths.data(), &wallet, "mainnet");
    assert!(real.starts_with(&dir));
    paths.begin_decoy();
    let decoy = till_book_file(&paths.data(), &wallet, "mainnet");
    assert!(!decoy.starts_with(&dir), "{}", decoy.display());
    let setup = TillSetup {
        name: "Front counter".into(),
        number: Some(3),
    };
    assert!(save_setup(&decoy, &[0x41; 32], &setup));
    assert!(xcr_secrets::EncryptedSegmentedLog::has_segments(&decoy));
    assert!(paths.end_decoy());
    assert!(!xcr_secrets::EncryptedSegmentedLog::has_segments(&decoy));
    assert!(!xcr_secrets::EncryptedSegmentedLog::has_segments(&real));
    let _ = std::fs::remove_dir_all(&dir);
}
