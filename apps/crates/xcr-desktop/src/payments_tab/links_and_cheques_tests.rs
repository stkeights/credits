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

//! Cash links and metered cheques: every action that signs waits for the review, codes pasted
//! into the Send box land on the right card, and what can't work is refused on the card.

use std::sync::mpsc::{self, Receiver, Sender};

use eframe::egui;
use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;
use xcr_cli::community::{HeldPaymentRecord, HeldPaymentView, HeldStatus};
use xcr_sdk::{CashLink, MeterReading, MeteredCheck, meter_keypair};
use xcr_types::{Address, Amount, Hash32};

use crate::backend::cash_links::{CashLinkCommand, NewCashLink, PinChoice};
use crate::backend::metered::{ChequeState, MeteredCommand, ShownCode, WrittenCheque};
use crate::backend::{UiSnapshot, UserCommand};
use crate::review;
use crate::theme_qr::ThemePalette;

use super::cash_links::{CLAIM, MINE};
use super::metered::{GET_PAID, PAY};
use super::view::{PaymentsUi, fee, now_unix, render_more, take_code_from_send_box};

const SEED: [u8; 32] = [0x5a; 32];

fn me() -> Address {
    xcr_sdk::pocket_keypair(&SEED).address()
}

fn xcr(n: u64) -> Amount {
    Amount::from_credits(n).unwrap()
}

fn wallet() -> UiSnapshot {
    UiSnapshot {
        initialized: true,
        pocket_address: me(),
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
    assert_eq!(take_code_from_send_box(&mut st, &mut send_box), Some(3));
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
    assert_eq!(take_code_from_send_box(&mut st, &mut send_box), Some(3));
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

fn open_cheque() -> WrittenCheque {
    WrittenCheque {
        check_id: Hash32([80; 32]),
        payee: Address::from_bytes([80; 32]),
        max_amount: xcr(60),
        expiry_unix: now_unix() + 5 * 3_600,
        last_reading: Some(Amount::from_bits(18_400_000)),
        state: ChequeState::Open,
    }
}

fn with_cheques() -> UiSnapshot {
    let mut snap = wallet();
    snap.metered.loaded = true;
    snap.metered.written = vec![
        open_cheque(),
        WrittenCheque {
            check_id: Hash32([81; 32]),
            state: ChequeState::Cashed,
            ..open_cheque()
        },
    ];
    snap
}

#[test]
fn writing_a_cheque_reviews_it_first() {
    let mut st = PaymentsUi::default();
    let (tx, _rx) = mpsc::channel();
    let h = harness(wallet(), tx, PaymentsUi::default());
    assert!(h.query_by_label("Enter the payee").is_some());
    drop(h);
    st.meter.payee = String::from("@station");
    st.meter.ceiling = String::from("60");
    let (tx, rx) = mpsc::channel();
    let mut h = harness(wallet(), tx, st);
    h.get_by_label("Review cheque").click();
    h.run();
    assert!(signed(&rx).is_empty(), "written before the review");
    assert!(has(&h, "Nothing is locked or sent now"));
    confirm(&mut h, "Write cheque");
    match signed(&rx).as_slice() {
        [
            UserCommand::Metered(MeteredCommand::Write {
                payee,
                ceiling,
                valid_secs,
            }),
        ] => {
            assert_eq!(payee, "@station");
            assert_eq!(*ceiling, xcr(60));
            assert_eq!(*valid_secs, 6 * 3_600);
        }
        other => panic!("expected one write, got {} commands", other.len()),
    }
}

#[test]
fn a_reading_below_the_last_or_above_the_limit_is_refused_and_a_good_one_reviewed() {
    let open = open_cheque();
    let mut h = harness(with_cheques(), mpsc::channel().0, PaymentsUi::default());
    // Only the open cheque has actions.
    assert_eq!(h.query_all_by_label("Sign a reading").count(), 1);
    h.get_by_label("Sign a reading").click();
    h.run();
    assert!(h.query_by_label("Enter the total so far").is_some());

    let typing = |total: &str| {
        let mut st = PaymentsUi::default();
        st.meter.reading_for = Some(open.check_id);
        st.meter.total = total.into();
        st
    };
    for (typed, refusal) in [
        ("10", "Can't be below 18.40 XCR"),
        ("61", "Above the cheque's limit"),
    ] {
        let h = harness(with_cheques(), mpsc::channel().0, typing(typed));
        assert!(has(&h, refusal), "{typed}: no {refusal:?}");
    }

    let (tx, rx) = mpsc::channel();
    let mut h = harness(with_cheques(), tx, typing("25.5"));
    h.get_by_label("Review reading").click();
    h.run();
    assert!(signed(&rx).is_empty(), "signed before the review");
    assert!(has(&h, "not the step since the last reading"));
    confirm(&mut h, "Sign reading");
    assert!(matches!(
        signed(&rx).as_slice(),
        [UserCommand::Metered(MeteredCommand::SignReading { check_id, total })]
            if *check_id == open.check_id && *total == Amount::from_bits(25_500_000)
    ));
}

#[test]
fn cancelling_a_cheque_reviews_it_first() {
    let open = open_cheque();
    let (tx, rx) = mpsc::channel();
    let mut h = harness(with_cheques(), tx, PaymentsUi::default());
    h.get_by_label("Cancel cheque").click();
    h.run();
    assert!(signed(&rx).is_empty(), "cancelled before the review");
    assert!(has(&h, "not even for totals you already signed"));
    confirm(&mut h, "Cancel cheque");
    assert!(matches!(
        signed(&rx).as_slice(),
        [UserCommand::Metered(MeteredCommand::Cancel(id))] if *id == open.check_id
    ));
}

/// A cheque from a payer to `payee`, and a reading for `total` on it.
fn cheque_and_reading(payee: Address, total: Amount) -> (MeteredCheck, String, String) {
    let secret = [0x71; 32];
    let check = MeteredCheck::issue(
        &[0x72; 32],
        payee,
        xcr(30),
        now_unix() + 3_600,
        meter_keypair(&secret).public_key(),
        [0x73; 16],
    )
    .unwrap();
    let reading = MeterReading::sign(&secret, &check, total, None).unwrap();
    let (c, r) = (check.to_uri(), reading.to_uri());
    (check, c, r)
}

#[test]
fn a_pasted_cheque_and_reading_open_get_paid_and_cashing_reviews_the_reading() {
    let total = Amount::from_bits(12_400_000);
    let (check, cheque, reading) = cheque_and_reading(me(), total);
    let mut st = PaymentsUi::default();
    let mut send_box = cheque.clone();
    assert_eq!(take_code_from_send_box(&mut st, &mut send_box), Some(3));
    assert_eq!(st.meter.mode, GET_PAID);
    let (tx, _rx) = mpsc::channel();
    let h = harness(wallet(), tx, st);
    assert!(h.query_by_label("Add the latest reading").is_some());
    drop(h);

    let mut st = PaymentsUi::default();
    let mut send_box = cheque.clone();
    take_code_from_send_box(&mut st, &mut send_box);
    // The reading arrives the same way and lands in its own box.
    let mut send_box = reading.clone();
    take_code_from_send_box(&mut st, &mut send_box);
    assert_eq!(st.meter.reading_in, reading);
    assert_eq!(st.meter.cheque_in, cheque);
    let (tx, rx) = mpsc::channel();
    let mut h = harness(wallet(), tx, st);
    h.get_by_label("Review").click();
    h.run();
    assert!(signed(&rx).is_empty(), "cashed before the review");
    assert!(has(&h, &check.drawer.short_hex()));
    let label = format!("Cash {}", wallet().display_amount(total));
    confirm(&mut h, &label);
    match signed(&rx).as_slice() {
        [
            UserCommand::Metered(MeteredCommand::Cash {
                cheque: c,
                reading: r,
                amount,
            }),
        ] => {
            assert_eq!((c, r), (&cheque, &reading));
            assert_eq!(*amount, total);
        }
        other => panic!("expected one cash, got {} commands", other.len()),
    }
}

#[test]
fn a_cheque_for_someone_else_a_stray_reading_and_a_closed_cheque_cannot_be_cashed() {
    let total = xcr(4);
    let (_, other_cheque, _) = cheque_and_reading(Address::from_bytes([0x74; 32]), total);
    let (mine, my_cheque, my_reading) = cheque_and_reading(me(), total);
    // A reading signed by another meter key.
    let stray = MeterReading::sign(
        &[0x75; 32],
        &MeteredCheck::issue(
            &[0x72; 32],
            me(),
            xcr(30),
            now_unix() + 3_600,
            meter_keypair(&[0x75; 32]).public_key(),
            [0x76; 16],
        )
        .unwrap(),
        total,
        None,
    )
    .unwrap()
    .to_uri();
    let open = |cheque: &str, reading: &str, closed: bool| {
        let mut snap = wallet();
        snap.metered.looked = Some((mine.check_id, closed));
        let mut st = PaymentsUi::default();
        st.meter.mode = GET_PAID;
        st.meter.cheque_in = cheque.into();
        st.meter.reading_in = reading.into();
        harness(snap, mpsc::channel().0, st)
    };
    let h = open(&other_cheque, "", false);
    assert!(h.query_by_label("Not made out to this wallet").is_some());

    let h = open(&my_cheque, &stray, false);
    assert!(h.query_by_label("Check the reading").is_some());
    assert!(has(&h, "belongs to another cheque"));

    let h = open(&my_cheque, &my_reading, false);
    assert!(h.query_by_label("Review").is_some());

    // The network says it was already cashed or cancelled.
    let h = open(&my_cheque, &my_reading, true);
    assert!(h.query_by_label("Already cashed or cancelled").is_some());
    assert!(h.query_by_label("Review").is_none());
}

#[test]
fn a_cheque_or_reading_to_pass_on_draws_as_changing_qr_codes() {
    let (check, cheque, reading) = cheque_and_reading(Address::from_bytes([0x77; 32]), xcr(4));
    for (total, text, copy) in [
        (None, &cheque, "Copy cheque"),
        (Some(xcr(4)), &reading, "Copy reading"),
    ] {
        let parts = xcr_sdk::text_parts::split_into_parts(text, xcr_sdk::text_parts::QR_PART_CHARS)
            .unwrap();
        assert!(parts.len() > 1);
        let n = parts.len();
        let mut snap = wallet();
        snap.metered.shown = Some(ShownCode {
            check_id: check.check_id,
            reading: total,
            text: text.clone(),
            qr_parts: parts,
        });
        let mut st = PaymentsUi::default();
        st.meter.mode = PAY;
        let h = harness(snap, mpsc::channel().0, st);
        assert!(has(&h, copy), "no {copy}");
        // The codes change every half second, so any of them may be up.
        assert!(
            (1..=n).any(|i| has(&h, &format!("Code {i} of {n}"))),
            "no part counter"
        );
    }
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
