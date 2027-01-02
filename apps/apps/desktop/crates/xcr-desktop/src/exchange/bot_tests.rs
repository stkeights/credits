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

//! The spread bot's card: its key's limits start from the market price and the bot's order
//! size, a mistake is said on the button, and starting, changing and stopping the bot each wait
//! for the review, which shows the limits that will be signed.

use std::sync::mpsc::{self, Receiver, Sender};

use eframe::egui;
use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;
use xcr_primitives::{Address, Amount, Hash32};

use crate::backend::{UiSnapshot, UserCommand};
use crate::review;
use crate::theme_qr::ThemePalette;

use super::bot_limits::suggested_band;
use super::model::{ExchangeSnapshot, MarketAssetInfo, OrderbookRow};
use super::spread_bot_card::render_spread_bot;
use super::view::ExchangeUiState;

const SUN: Hash32 = Hash32([0x31; 32]);

fn order(id: u8, sell: bool, price: u128) -> OrderbookRow {
    OrderbookRow {
        order_id: Hash32([id; 32]),
        maker: Address([0x99; 32]),
        asset_id: SUN,
        is_sell_asset: sell,
        remaining_units: 50,
        price_bits_per_unit: price,
        escrowed_xcr: Amount::ZERO,
    }
}

/// A wallet with 100 XCR and 40 SUN, on a SUN market bid at 0.74 and offered at 0.76.
fn wallet() -> UiSnapshot {
    let mut exchange = ExchangeSnapshot {
        assets: vec![MarketAssetInfo {
            asset_id: SUN,
            asset_id_hex: SUN.to_hex(),
            ticker: String::from("SUN"),
            total_supply: 1_000_000,
            decimals: 0,
            owner_balance: 40,
        }],
        orders: vec![order(1, false, 740_000), order(2, true, 760_000)],
        selected_asset: Some(SUN),
        ..ExchangeSnapshot::default()
    };
    exchange.rebuild_derived_caches();
    UiSnapshot {
        initialized: true,
        account_address: Address([0x42; 32]),
        balance: Amount::from_credits(100).unwrap(),
        exchange,
        ..UiSnapshot::default()
    }
}

fn harness(
    snap: UiSnapshot,
    tx: Sender<UserCommand>,
    mut ex_ui: ExchangeUiState,
) -> Harness<'static> {
    let pal = ThemePalette::light();
    let mut h = Harness::builder()
        .with_size(egui::vec2(1200.0, 1800.0))
        .build(move |ctx| {
            if !crate::kit::fonts_ready(ctx) {
                return;
            }
            egui::CentralPanel::default().show(ctx, |ui| {
                render_spread_bot(ui, &snap, &mut ex_ui, &pal);
            });
            review::show(ctx, &pal, &tx);
        });
    crate::theme_qr::install_fonts(&h.ctx);
    h.run();
    h
}

fn has(h: &Harness<'_>, text: &str) -> bool {
    h.query_all_by_label_contains(text).next().is_some()
}

/// Clicks the review's confirm button, which may share its label with the card's button.
fn confirm(h: &mut Harness<'_>, label: &str) {
    h.get_all_by_label(label).last().unwrap().click();
    h.run();
}

fn sent(rx: &Receiver<UserCommand>) -> Vec<UserCommand> {
    rx.try_iter().collect()
}

#[test]
fn starting_the_bot_reviews_the_limits_it_will_bind_its_key_with() {
    let snap = wallet();
    let mid = snap
        .exchange
        .mid_price_bits(&SUN)
        .expect("the book has a price");
    let (tx, rx) = mpsc::channel();
    let mut h = harness(snap, tx, ExchangeUiState::default());
    assert!(has(&h, "Market price now"));
    assert!(has(
        &h,
        "its orders fit these limits while the price is between"
    ));
    h.get_by_label("Start the bot for SUN").click();
    h.run();
    assert!(sent(&rx).is_empty(), "the key was bound before the review");
    assert!(has(&h, "You're starting the spread bot"));
    assert!(has(&h, "Works while the price is"));
    assert!(has(&h, "Most in one order"));
    assert!(has(&h, "the bot stops placing orders and tells you"));
    confirm(&mut h, "Start bot");
    match sent(&rx).as_slice() {
        [
            UserCommand::StartSpreadBot {
                band,
                units_per_side,
                half_spread_bps,
                ..
            },
        ] => {
            assert_eq!(*band, suggested_band(SUN, mid, 5));
            assert_eq!((*units_per_side, *half_spread_bps), (5, 75));
            assert!(band.validate().is_ok());
        }
        other => panic!("expected one start, got {} commands", other.len()),
    }
}

#[test]
fn limits_core_would_refuse_are_said_on_the_button() {
    let mut ex_ui = ExchangeUiState::default();
    ex_ui.bot_limits.edited = true;
    ex_ui.bot_limits.sell = String::from("0.70");
    ex_ui.bot_limits.buy = String::from("0.80");
    ex_ui.bot_limits.units_day = String::from("100");
    let (tx, rx) = mpsc::channel();
    let mut h = harness(wallet(), tx, ex_ui);
    assert!(has(&h, "Buy price can't be above sell price"));
    assert!(!has(&h, "Start the bot for SUN"));
    // The suggestion is one click away again.
    h.get_by_label("Use suggested limits").click();
    h.run();
    assert!(has(&h, "Start the bot for SUN"));
    assert!(sent(&rx).is_empty());
}

#[test]
fn a_bot_the_market_left_says_so_and_offers_new_limits_or_stopping() {
    let mut snap = wallet();
    let mid = snap.exchange.mid_price_bits(&SUN).unwrap();
    let band = suggested_band(SUN, 700_000, 5);
    let bot = &mut snap.exchange.spread_bot;
    bot.enabled = true;
    bot.asset_id = Some(SUN);
    bot.band = Some(band);
    bot.stopped_at_price = Some(750_000);
    bot.last_status = String::from("Stopped placing orders: SUN is now 0.75 XCR.");
    let (tx, rx) = mpsc::channel();
    let mut h = harness(snap, tx, ExchangeUiState::default());
    assert!(has(&h, "Stopped placing orders: SUN is now 0.75 XCR."));
    assert!(has(&h, "Change limits"));
    h.get_by_label("Change limits").click();
    h.run();
    assert!(has(&h, "You're changing the spread bot's limits"));
    confirm(&mut h, "Set limits");
    assert!(matches!(
        sent(&rx).as_slice(),
        [UserCommand::StartSpreadBot { band, .. }] if *band == suggested_band(SUN, mid, 5)
    ));

    h.get_by_label("Stop the bot").click();
    h.run();
    assert!(has(&h, "Orders it already placed stay on the book"));
    confirm(&mut h, "Stop bot");
    assert!(matches!(sent(&rx).as_slice(), [UserCommand::StopSpreadBot]));
}
