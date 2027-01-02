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

//! Cash links: every action that signs waits for the review, codes pasted into the Send box
//! land on the right card, and what can't work is refused on the card.

use std::sync::mpsc::{self, Receiver, Sender};

use eframe::egui;
use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;
use xcr_primitives::{Address, Amount, Hash32};
use xcr_sdk::CashLink;
use xcr_wallet::community::{HeldPaymentRecord, HeldPaymentView, HeldStatus};

use crate::backend::cash_links::{CashLinkCommand, NewCashLink, PinChoice};
use crate::backend::metered::MeteredCommand;
use crate::backend::{UiSnapshot, UserCommand};
use crate::review;
use crate::theme_qr::ThemePalette;

use super::cash_links::{CLAIM, MINE};
use super::view::{PaymentsUi, fee, now_unix, render_more, take_code_from_send_box};

const SEED: [u8; 32] = [0x5a; 32];

fn me() -> Address {
    xcr_sdk::account_keypair(&SEED).address()
}

fn xcr(n: u64) -> Amount {
    Amount::from_credits(u128::from(n)).unwrap()
}

fn wallet() -> UiSnapshot {
    UiSnapshot {
        initialized: true,
        account_address: me(),
        balance: xcr(100),
        ..UiSnapshot::default()
    }
}

fn harness(snap: UiSnapshot, tx: Sender<UserCommand>, mut st: PaymentsUi) -> Harness<'static> {
    let pal = ThemePalette::light();
    let mut h = Harness::builder()
        .with_size(egui::vec2(1200.0, 3600.0))
        .build(move |ctx| {
            if !crate::kit::fonts_ready(ctx) {
                return;
            }
            egui::CentralPanel::default().show(ctx, |ui| {
                egui::ScrollArea::vertical().show(ui, |ui| {
                    crate::shell::with_cx(&snap, &tx, |cx| render_more(ui, cx, &mut st))
                });
            });
            review::show(ctx, &pal, &tx);
        });
    crate::theme_qr::install_fonts(&h.ctx);
    // A run of QR codes keeps asking for frames, so a fixed number of them is drawn.
    h.run_steps(4);
    h
}

/// The commands sent, without the refreshes and look-ups that opening the cards sends.
fn signed(rx: &Receiver<UserCommand>) -> Vec<UserCommand> {
    rx.try_iter()
        .filter(|c| {
            !matches!(
                c,
                UserCommand::Payments(_)
                    | UserCommand::CashLinks(CashLinkCommand::Refresh | CashLinkCommand::Look(_))
                    | UserCommand::Metered(MeteredCommand::Refresh | MeteredCommand::Look(_))
                    | UserCommand::TradeKeys(_)
            )
        })
        .collect()
}

fn has(h: &Harness<'_>, text: &str) -> bool {
    h.query_all_by_label_contains(text).next().is_some()
}

/// Clicks the review's confirm button, which shares its label with the card's button.
fn confirm(h: &mut Harness<'_>, label: &str) {
    h.get_all_by_label(label).last().unwrap().click();
    h.run();
}

/// A cash link as its text, without deriving anything.
fn link(pin_required: bool) -> (CashLink, String) {
    let link = CashLink {
        secret: [0x11; 32],
        claim_id: Hash32([0x12; 32]),
        sender: Address::from_bytes([0x13; 32]),
        amount: xcr(8).saturating_add(fee()),
        expiry_unix: now_unix() + 86_400,
        pin_required,
        kdf_rounds: 1,
    };
    let text = link.to_text();
    (link, text)
}

#[test]
fn making_a_cash_link_reviews_the_whole_cost_first() {
    let (tx, rx) = mpsc::channel();
    let h = harness(wallet(), tx.clone(), PaymentsUi::default());
    assert!(has(&h, "Enter an amount"));
    drop(h);
    let mut st = PaymentsUi::default();
    st.cash.amount = String::from("20");
    let mut h = harness(wallet(), tx, st);
    h.get_by_label("Review link").click();
    h.run();
    assert!(signed(&rx).is_empty(), "made before the review");
    let total = xcr(20).saturating_add(fee()).saturating_add(fee());
    assert!(has(&h, &wallet().display_amount(total)));
    assert!(has(&h, "tries every PIN"));
    confirm(&mut h, "Make link");
    match signed(&rx).as_slice() {
        [UserCommand::CashLinks(CashLinkCommand::Create { amount, pin, days })] => {
            assert_eq!(*amount, xcr(20));
            assert_eq!(*pin, PinChoice::Made);
            assert_eq!(*days, 7);
        }
        other => panic!("expected one create, got {} commands", other.len()),
    }
}

#[test]
fn a_cash_link_without_a_pin_is_warned_about_before_and_in_the_review() {
    let (tx, rx) = mpsc::channel();
    let mut st = PaymentsUi::default();
    st.cash.amount = String::from("2");
    let mut h = harness(wallet(), tx, st);
    h.get_by_label("No PIN").click();
    h.run();
    assert!(has(&h, "Without a PIN, anyone who sees the link"));
    h.get_by_label("Review link").click();
    h.run();
    assert!(has(&h, "and so can a chat app that opens links"));
    confirm(&mut h, "Make link");
    assert!(matches!(
        signed(&rx).as_slice(),
        [UserCommand::CashLinks(CashLinkCommand::Create {
            pin: PinChoice::NoPin,
            ..
        })]
    ));
}

#[test]
fn a_new_link_shows_the_link_and_the_pin_apart_and_hides_the_form() {
    let (tx, _rx) = mpsc::channel();
    let (made, _) = link(true);
    let mut snap = wallet();
    snap.cash_links.latest = Some(NewCashLink {
        claim_id: made.claim_id,
        url: made.to_url(xcr_sdk::CASH_LINK_DEFAULT_HOST).unwrap(),
        text: made.to_text(),
        pin: Some(String::from("482913")),
        gift: xcr(8),
        total_cost: xcr(8).saturating_add(fee()).saturating_add(fee()),
        expiry_unix: made.expiry_unix,
    });
    let h = harness(snap, tx, PaymentsUi::default());
    for text in [
        "Copy link",
        "Copy as code",
        "482913",
        "Copy PIN",
        "Say the PIN aloud",
        "the network returns the money to you by itself",
        "isn't saved on this computer",
    ] {
        assert!(has(&h, text), "no {text:?}");
    }
    // The form is put away until the link has been passed on.
    assert!(h.query_by_label("Review link").is_none());
}

#[test]
fn a_cash_link_put_into_send_opens_claim_and_asks_for_its_pin() {
    let (link, text) = link(true);
    let mut st = PaymentsUi::default();
    let mut send_box = format!(" {text} ");
    assert_eq!(
        take_code_from_send_box(&mut st, &mut send_box),
        Some(crate::nav::pay::MORE)
    );
    assert!(send_box.is_empty(), "left in the recipient box");
    assert_eq!(st.cash.mode, CLAIM);
    assert_eq!(st.cash.link_in, text);

    let (tx, rx) = mpsc::channel();
    let h = harness(wallet(), tx, st);
    assert!(h.query_by_label("Enter the PIN").is_some());
    // The network is asked whether the money is still there before anyone types a PIN.
    assert!(
        rx.try_iter()
            .any(|c| matches!(c, UserCommand::CashLinks(CashLinkCommand::Look(t)) if t == text))
    );
    drop(h);

    let mut st = PaymentsUi::default();
    st.cash.mode = CLAIM;
    st.cash.link_in = text.clone();
    st.cash.pin_in = String::from(" 4821 ");
    let (tx, rx) = mpsc::channel();
    let mut h = harness(wallet(), tx, st);
    h.get_by_label("Review").click();
    h.run();
    assert!(signed(&rx).is_empty(), "claimed before the review");
    let net = link.net_amount(fee()).unwrap();
    assert!(has(&h, &format!("+{}", wallet().display_amount(net))));
    confirm(&mut h, "Claim");
    match signed(&rx).as_slice() {
        [UserCommand::CashLinks(CashLinkCommand::Claim { link: l, pin })] => {
            assert_eq!(*l, text);
            assert_eq!(pin, "4821");
        }
        other => panic!("expected one claim, got {} commands", other.len()),
    }
}

#[test]
fn the_web_form_of_a_cash_link_is_recognised_and_a_damaged_one_is_explained() {
    let (link, _) = link(false);
    let url = link.to_url(xcr_sdk::CASH_LINK_DEFAULT_HOST).unwrap();
    let mut st = PaymentsUi::default();
    let mut send_box = url.clone();
    assert_eq!(
        take_code_from_send_box(&mut st, &mut send_box),
        Some(crate::nav::pay::MORE)
    );
    assert_eq!(st.cash.link_in, url);
    let (tx, _rx) = mpsc::channel();
    // No PIN on this one: it goes straight to the review.
    let h = harness(wallet(), tx.clone(), st);
    assert!(h.query_by_label("Review").is_some());
    drop(h);

    let mut cut = link.to_text();
    cut.truncate(cut.len() - 6);
    let mut st = PaymentsUi::default();
    st.cash.mode = CLAIM;
    st.cash.link_in = cut;
    let h = harness(wallet(), tx, st);
    assert!(h.query_by_label("Check the link").is_some());
    assert!(has(&h, "Copy the whole link again"));
}

#[test]
fn only_an_expired_unclaimed_link_offers_take_back() {
    let now = now_unix();
    let row = |b: u8, amt: u64, expiry: u64, status| HeldPaymentView {
        record: HeldPaymentRecord {
            claim_id: Hash32([b; 32]),
            recipient: Address::from_bytes([b; 32]),
            amount: xcr(amt).saturating_add(fee()),
            expiry_unix: expiry,
        },
        status,
    };
    let mut snap = wallet();
    snap.cash_links.loaded = true;
    snap.cash_links.mine = vec![
        row(70, 20, now + 6 * 86_400, HeldStatus::Waiting),
        row(71, 5, now + 86_400, HeldStatus::Claimed),
        row(73, 3, now - 20, HeldStatus::Waiting),
    ];
    let mut st = PaymentsUi::default();
    st.cash.mode = MINE;
    let (tx, rx) = mpsc::channel();
    let mut h = harness(snap, tx, st);
    assert!(has(&h, "Link for 5.00 XCR"));
    // A link still waiting does nothing when clicked.
    h.get_by_label_contains("Link for 20.00 XCR").click();
    h.run();
    assert!(!has(&h, "You're taking back a cash link"));
    h.get_by_label_contains("Link for 3.00 XCR").click();
    h.run();
    assert!(signed(&rx).is_empty(), "taken back before the review");
    confirm(&mut h, "Take back");
    assert!(matches!(
        signed(&rx).as_slice(),
        [UserCommand::CashLinks(CashLinkCommand::TakeBack(id))] if *id == Hash32([73; 32])
    ));
}

#[test]
fn a_received_link_and_its_pin_are_forgotten_when_the_wallet_locks() {
    let (_, text) = link(true);
    let mut st = PaymentsUi::default();
    let mut send_box = text;
    take_code_from_send_box(&mut st, &mut send_box);
    st.cash.pin_in = String::from("4821");
    st.cash.own_pin = String::from("my own words");
    st.scrub_secrets();
    assert!(st.cash.link_in.is_empty() && st.cash.pin_in.is_empty());
    assert!(st.cash.own_pin.is_empty());
}
