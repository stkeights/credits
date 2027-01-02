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

//! Tests for the best-price preview.

use xcr_primitives::{Address, Amount, Hash32};

use super::BestPriceVenue;
use super::model::{
    ExchangeSnapshot, LiquidityPoolView, MarketAssetInfo, OrderbookRow, SpreadBotConfig,
};

#[test]
fn smart_router_preview_picks_best_venue_between_amm_and_orderbook() {
    let asset_id = Hash32([0x42; 32]);
    let mut snap = ExchangeSnapshot {
        assets: vec![MarketAssetInfo {
            asset_id,
            asset_id_hex: asset_id.to_hex(),
            ticker: String::from("USDX"),
            total_supply: 1_000_000,
            decimals: 0,
            owner_balance: 500,
        }],
        pools: vec![LiquidityPoolView {
            asset_id,
            ticker: String::from("USDX"),
            reserve_xcr: Amount::from_credits(100).unwrap(), // 100 XCR
            reserve_asset: 100,                              // 100 USDX -> ~1.00 XCR spot
            total_lp_shares: 100_000,
        }],
        orders: vec![OrderbookRow {
            order_id: Hash32([0x11; 32]),
            maker: Address([0x99; 32]),
            asset_id,
            is_sell_asset: true,
            remaining_units: 20,
            price_bits_per_unit: xcr_primitives::BITS_PER_CHIP * 80, // 0.80 XCR cheap Ask on book!
            escrowed_xcr: Amount::ZERO,
        }],
        price_feeds: Vec::new(),
        selected_asset: Some(asset_id),
        spread_bot: SpreadBotConfig::default(),
        ..ExchangeSnapshot::default()
    };
    snap.rebuild_derived_caches();

    // Buying with 8.00 XCR:
    // - Orderbook @ 0.80 XCR/unit gives 10 USDX!
    // - The pool (100 XCR / 100 USDX) gives (100 * 8_000_000 * 997) / (100_000_000*1000 + 8_000_000*997) = 7 USDX!
    let eight_xcr = 8 * xcr_primitives::BITS_PER_CREDIT;
    let buy_q = snap.quote_best_price_swap(&asset_id, true, eight_xcr, 100);
    assert_eq!(buy_q.orderbook_out, 10);
    assert_eq!(buy_q.amm_out, 7);
    assert_eq!(buy_q.best_out, 10);
    assert_eq!(buy_q.venue, BestPriceVenue::LimitOrderbook);

    // Remove the cheap order book ask, and the pool wins.
    snap.orders.clear();
    snap.rebuild_derived_caches();
    let buy_amm = snap.quote_best_price_swap(&asset_id, true, eight_xcr, 100);
    assert_eq!(buy_amm.best_out, 7);
    assert_eq!(buy_amm.venue, BestPriceVenue::LiquidityPool);
}
