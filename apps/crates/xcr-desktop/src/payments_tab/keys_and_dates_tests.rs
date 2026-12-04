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

//! Trading keys and dated pre-signed sends: a band is checked on the card before the review,
//! every bind, revoke, sign, send and cancel waits for the review, and dated codes land on the
//! right step.

use std::sync::mpsc::{self, Receiver, Sender};

use eframe::egui;
use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;
use xcr_sdk::{PresignedTransferV2, TradeKeyBand, format_utc_minute};
use xcr_types::{Address, Amount, Hash32, MIN_BASE_FEE_BITS};

use crate::backend::presigned_later::LaterCommand;
use crate::backend::trade_keys::{BoundTradeKey, TradeKeyCommand};
use crate::backend::{UiSnapshot, UserCommand};
use crate::exchange::{ExchangeSnapshot, MarketAssetInfo};
use crate::review;
use crate::theme_qr::ThemePalette;

use super::trade_keys::TRADING;
use super::view::{PaymentsUi, fee, now_unix, render_more, take_code_from_send_box};

const SEED: [u8; 32] = [0x5a; 32];
const SUN: Hash32 = Hash32([0x31; 32]);

fn me() -> Address {
    xcr_sdk::pocket_keypair(&SEED).address()
}

fn wallet() -> UiSnapshot {
    UiSnapshot {
        initialized: true,
        pocket_address: me(),
        balance: Amount::from_credits(100).unwrap(),
        exchange: ExchangeSnapshot {
            assets: vec![MarketAssetInfo {
                asset_id: SUN,
                asset_id_hex: SUN.to_hex(),
                ticker: String::from("SUN"),
                total_supply: 1_000_000,
                decimals: 0,
                owner_balance: 0,
            }],
            ..ExchangeSnapshot::default()
        },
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
    h.run();
    h
}

/// The commands sent, without the refreshes that opening the cards sends.
fn signed(rx: &Receiver<UserCommand>) -> Vec<UserCommand> {
    rx.try_iter()
        .filter(|c| {
            !matches!(
                c,
                UserCommand::Payments(xcr_cli::payments::PaymentsAction::RefreshLimitedKeys)
                    | UserCommand::CashLinks(_)
                    | UserCommand::Metered(_)
                    | UserCommand::TradeKeys(TradeKeyCommand::Refresh)
            )
        })
        .collect()
}

fn has(h: &Harness<'_>, text: &str) -> bool {
    h.query_all_by_label_contains(text).next().is_some()
}

/// Clicks the review's confirm button, which may share its label with the card's button.
fn confirm(h: &mut Harness<'_>, label: &str) {
    h.get_all_by_label(label).last().unwrap().click();
    h.run();
}

/// Another app's key code, as it would paste it.
fn key_code(b: u8) -> String {
    let pk = xcr_sdk::pocket_keypair(&[b; 32]).public_key();
    let mut raw = [0u8; 33];
    raw[0] = pk.scheme as u8;
    raw[1..].copy_from_slice(pk.merkle_root.as_bytes());
    xcr_sdk::hex::hex_encode(&raw)
}

fn trading(delegate: &str) -> PaymentsUi {
    let mut st = PaymentsUi::default();
    st.trade.kind = TRADING;
    st.trade.delegate = delegate.into();
    st
}

#[test]
fn a_trading_key_band_is_checked_before_its_review() {
    let h = harness(wallet(), mpsc::channel().0, trading(""));
    assert!(h.query_by_label("Enter the app's key code").is_some());
    let h = harness(wallet(), mpsc::channel().0, trading("not a key"));
    assert!(h.query_by_label("Check the key code").is_some());
    let h = harness(wallet(), mpsc::channel().0, trading(&key_code(0x92)));
    assert!(h.query_by_label("Pick the token").is_some());

    // A buy price above the sell price would let the key drain the wallet buying high and
    // selling low: refused on the card.
    let mut st = trading(&key_code(0x92));
    st.trade.fill(SUN, "0.05", "0.06", "100");
    let h = harness(wallet(), mpsc::channel().0, st);
    assert!(
        h.query_by_label("Buy price can't be above sell price")
            .is_some()
    );

    let mut st = trading(&key_code(0x92));
    st.trade.fill(SUN, "0.05", "0.04", "100");
    let (tx, rx) = mpsc::channel();
    let mut h = harness(wallet(), tx, st);
    h.get_by_label("Review key").click();
    h.run();
    assert!(signed(&rx).is_empty(), "bound before the review");
    assert!(has(&h, "can still sell up to 100 a day"));
    confirm(&mut h, "Set up key");
    match signed(&rx).as_slice() {
        [UserCommand::TradeKeys(TradeKeyCommand::Bind { delegate, band, .. })] => {
            assert_eq!(*delegate, key_code(0x92));
            assert_eq!(band.asset_id, SUN);
            assert_eq!(band.min_sell_price_bits, 50_000);
            assert_eq!(band.max_buy_price_bits, 40_000);
            assert_eq!(band.max_units_per_day, 100);
            assert_eq!(band.max_units_per_order, None);
            assert!(band.validate().is_ok());
        }
        other => panic!("expected one bind, got {} commands", other.len()),
    }
}

fn bound(b: u8, name: &str, revoked: bool) -> BoundTradeKey {
    let pk = xcr_sdk::pocket_keypair(&[b; 32]).public_key();
    BoundTradeKey {
        name: name.into(),
        delegate: key_code(b),
        delegate_address: pk.to_address(),
        band: TradeKeyBand {
            asset_id: SUN,
            min_sell_price_bits: 5_000_000,
            max_buy_price_bits: 0,
            max_units_per_order: Some(20),
            max_units_per_day: 100,
            max_fee_bits_per_order: 4 * MIN_BASE_FEE_BITS,
            max_fee_bits_per_day: 100 * MIN_BASE_FEE_BITS,
        },
        bound_unix: now_unix() - 3 * 86_400,
        revoked,
    }
}

#[test]
fn revoking_a_trading_key_reviews_it_and_a_revoked_one_offers_nothing() {
    let mut snap = wallet();
    snap.trade_keys.loaded = true;
    snap.trade_keys.keys = vec![
        bound(0x90, "Market maker", false),
        bound(0x91, "Old bot", true),
    ];
    let (tx, rx) = mpsc::channel();
    let mut h = harness(snap, tx, trading(""));
    assert!(has(&h, "Market maker"));
    assert!(has(&h, "Old bot"));
    // Only the active key has a Revoke button.
    assert_eq!(h.query_all_by_label("Revoke").count(), 1);
    h.get_by_label("Revoke").click();
    h.run();
    assert!(signed(&rx).is_empty(), "revoked before the review");
    assert!(has(&h, "This can't be undone"));
    confirm(&mut h, "Revoke key");
    assert!(matches!(
        signed(&rx).as_slice(),
        [UserCommand::TradeKeys(TradeKeyCommand::Revoke { delegate })] if *delegate == key_code(0x90)
    ));
}

#[test]
fn the_spending_key_form_is_the_default_and_trading_is_one_click_away() {
    let mut h = harness(wallet(), mpsc::channel().0, PaymentsUi::default());
    assert!(has(&h, "Issue a new key"));
    assert!(!has(&h, "The trading app's key code"));
    h.get_by_label("Trading key").click();
    h.run();
    assert!(has(&h, "The trading app's key code"));
}

/// A dated transfer from this wallet, unsigned and signed.
fn dated(not_before_unix: u64) -> (PresignedTransferV2, String, String) {
    let t = PresignedTransferV2 {
        sender: me(),
        recipient: Address::from_bytes([0x93; 32]),
        lane_id: 77,
        lane_seq: 4,
        amount: Amount::from_credits(12).unwrap(),
        fee: fee(),
        not_before_unix,
    };
    let (pk, sig) = t.sign_offline(&SEED).unwrap();
    let (unsigned, signed) = (t.to_uri(), t.signed_code(&pk, &sig));
    (t, unsigned, signed)
}

/// Opens one of the pre-signed steps, as a pasted code would.
fn at_step(code: &str) -> PaymentsUi {
    let mut st = PaymentsUi::default();
    let mut send_box = code.to_owned();
    assert_eq!(take_code_from_send_box(&mut st, &mut send_box), Some(3));
    assert!(send_box.is_empty());
    st
}

#[test]
fn a_date_is_offered_when_preparing_and_other_asks_for_days() {
    let st = PaymentsUi {
        pre_to: String::from("@landlord"),
        pre_amount: String::from("12"),
        ..PaymentsUi::default()
    };
    let (tx, rx) = mpsc::channel();
    let mut h = harness(wallet(), tx, st);
    h.get_by_label("1. Prepare").click();
    h.run();
    assert!(h.query_by_label("Prepare transfer").is_some());
    assert!(!has(&h, "Nobody can send it before"));

    h.get_by_label("In a week").click();
    h.run();
    assert!(has(&h, "Nobody can send it before"));
    h.get_by_label("Prepare transfer").click();
    h.run();
    // Preparing signs nothing, so it needs no review.
    match signed(&rx).as_slice() {
        [
            UserCommand::PresignedLater(LaterCommand::Prepare {
                to,
                amount,
                not_before_unix,
                ..
            }),
        ] => {
            assert_eq!(to, "@landlord");
            assert_eq!(*amount, Amount::from_credits(12).unwrap());
            let week = now_unix() + 7 * 86_400;
            assert!(not_before_unix.abs_diff(week) < 60);
        }
        other => panic!("expected one dated prepare, got {} commands", other.len()),
    }

    h.get_by_label("Other").click();
    h.run();
    assert!(h.query_by_label("Enter a number of days").is_some());
}

#[test]
fn a_dated_transfer_is_signed_through_a_review_that_names_its_date() {
    let later = now_unix() + 3 * 86_400;
    let (_, unsigned, _) = dated(later);
    let st = at_step(&unsigned);
    assert_eq!(st.pre_unsigned_in, unsigned);
    assert_eq!(st.open_next, Some("presigned_sign"));
    let (tx, rx) = mpsc::channel();
    let mut h = harness(wallet(), tx, st);
    h.get_by_label("Review").click();
    h.run();
    assert!(signed(&rx).is_empty(), "signed before the review");
    assert!(has(&h, &format_utc_minute(later)));
    confirm(&mut h, "Sign transfer");
    assert!(matches!(
        signed(&rx).as_slice(),
        [UserCommand::PresignedLater(LaterCommand::Sign { unsigned: u })] if *u == unsigned
    ));
}

#[test]
fn a_signed_dated_transfer_waits_for_its_date_and_can_be_cancelled_through_a_review() {
    let later = now_unix() + 3 * 86_400;
    let (t, _, signed_code) = dated(later);
    let st = at_step(&signed_code);
    assert_eq!(st.pre_signed_in, signed_code);
    let (tx, rx) = mpsc::channel();
    let mut h = harness(wallet(), tx, st);
    let waiting = format!("Can be sent from {}", format_utc_minute(later));
    assert!(h.query_by_label(&waiting).is_some());
    h.get_by_label("Cancel this transfer").click();
    h.run();
    assert!(signed(&rx).is_empty(), "cancelled before the review");
    assert!(has(&h, "signed before it on the same lane"));
    assert!(has(&h, &format!("up to slot {}", t.lane_seq)));
    confirm(&mut h, "Cancel transfer");
    assert!(matches!(
        signed(&rx).as_slice(),
        [UserCommand::PresignedLater(LaterCommand::CancelUpTo { code })] if *code == signed_code
    ));
}

#[test]
fn a_dated_transfer_whose_time_has_come_is_sent_through_a_review() {
    let (t, _, signed_code) = dated(now_unix() - 60);
    let (tx, rx) = mpsc::channel();
    let mut h = harness(wallet(), tx, at_step(&signed_code));
    h.get_by_label("Review").click();
    h.run();
    assert!(signed(&rx).is_empty(), "sent before the review");
    confirm(&mut h, &format!("Send {}", t.amount.format_display()));
    assert!(matches!(
        signed(&rx).as_slice(),
        [UserCommand::PresignedLater(LaterCommand::Send { signed: s })] if *s == signed_code
    ));

    // A signature that doesn't match is refused before any review.
    let mut bad = signed_code.clone();
    bad.pop();
    bad.push(if signed_code.ends_with('0') { '1' } else { '0' });
    let h = harness(wallet(), mpsc::channel().0, at_step(&bad));
    assert!(h.query_by_label("Check the transfer").is_some());
}

#[test]
fn an_undated_transfer_is_cancelled_by_moving_its_lane() {
    let t = xcr_sdk::PresignedTransfer {
        sender: me(),
        recipient: Address::from_bytes([0x94; 32]),
        lane_id: 12,
        lane_seq: 0,
        amount: Amount::from_credits(2).unwrap(),
        fee: fee(),
    };
    let (pk, sig) = t.sign_offline(&SEED).unwrap();
    let code = t.signed_code(&pk, &sig);
    let (tx, rx) = mpsc::channel();
    let mut h = harness(wallet(), tx, at_step(&code));
    h.get_by_label("Cancel this transfer").click();
    h.run();
    assert!(signed(&rx).is_empty(), "cancelled before the review");
    confirm(&mut h, "Cancel transfer");
    assert!(matches!(
        signed(&rx).as_slice(),
        [UserCommand::PresignedLater(LaterCommand::CancelUpTo { code: c })] if *c == code
    ));
}
