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

//! Trading keys: a band is checked on the card before the review, and every bind and revoke
//! waits for the review.

use std::sync::mpsc::{self, Receiver, Sender};

use eframe::egui;
use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;
use xcr_primitives::{Address, Amount, Hash32, MIN_BASE_FEE_BITS};
use xcr_sdk::TradeKeyBand;

use crate::backend::trade_keys::{BoundTradeKey, TradeKeyCommand};
use crate::backend::{UiSnapshot, UserCommand};
use crate::exchange::{ExchangeSnapshot, MarketAssetInfo};
use crate::review;
use crate::theme_qr::ThemePalette;

use super::trade_keys::TRADING;
use super::view::{PaymentsUi, now_unix, render_more};

const SEED: [u8; 32] = [0x5a; 32];
const SUN: Hash32 = Hash32([0x31; 32]);

fn me() -> Address {
    xcr_sdk::account_keypair(&SEED).address()
}

fn wallet() -> UiSnapshot {
    UiSnapshot {
        initialized: true,
        account_address: me(),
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
                UserCommand::Payments(xcr_wallet::payments::PaymentsAction::RefreshLimitedKeys)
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
    let pk = xcr_sdk::account_keypair(&[b; 32]).public_key();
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
            assert_eq!(band.min_sell_price_bits, 5 * xcr_primitives::BITS_PER_CHIP);
            assert_eq!(band.max_buy_price_bits, 4 * xcr_primitives::BITS_PER_CHIP);
            assert_eq!(band.max_units_per_day, 100);
            assert_eq!(band.max_units_per_order, None);
            assert!(band.validate().is_ok());
        }
        other => panic!("expected one bind, got {} commands", other.len()),
    }
}

fn bound(b: u8, name: &str, revoked: bool) -> BoundTradeKey {
    let pk = xcr_sdk::account_keypair(&[b; 32]).public_key();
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
