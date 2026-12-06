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

//! Fetches the exchange's data from a node.

use std::net::SocketAddr;

use xcr_net_link::{
    AssetWireRecord, LiquidityPoolWireRecord, NodeRpcRequest, NodeRpcResponse, OrderWireRecord,
    PriceFeedWireRecord,
};
use xcr_types::Address;

use crate::backend::{PollerRpcPool, rpc_call_prefer_primary_pooled};

use super::model::{LiquidityPoolView, MarketAssetInfo, OrderbookRow, PriceFeedView};

pub type ExchangeNetworkPayload = (
    Vec<MarketAssetInfo>,
    Vec<LiquidityPoolView>,
    Vec<OrderbookRow>,
    Vec<PriceFeedView>,
);

/// Polls token balances, liquidity pools, reference prices and open limit orders in non-blocking RPCs.
#[allow(dead_code)]
pub fn fetch_exchange_network_data(
    owner: Address,
    primary: SocketAddr,
    fallback: SocketAddr,
) -> Option<ExchangeNetworkPayload> {
    fetch_exchange_network_data_pooled(owner, primary, fallback, None)
}

/// Pooled variant of [`fetch_exchange_network_data`] preferring loopback `primary` (~200ms) before WAN `fallback`.
pub fn fetch_exchange_network_data_pooled(
    owner: Address,
    primary: SocketAddr,
    fallback: SocketAddr,
    mut pool: Option<&mut PollerRpcPool>,
) -> Option<ExchangeNetworkPayload> {
    let assets_resp = rpc_call_prefer_primary_pooled(
        pool.as_deref_mut(),
        primary,
        fallback,
        &NodeRpcRequest::GetTokenBalances { owner: Some(owner) },
    )
    .ok()?;

    let NodeRpcResponse::AssetPortfolio { assets: raw_assets } = assets_resp else {
        return None;
    };

    let amm_resp = rpc_call_prefer_primary_pooled(
        pool.as_deref_mut(),
        primary,
        fallback,
        &NodeRpcRequest::GetPoolsAndPrices,
    )
    .ok();

    let book_resp = rpc_call_prefer_primary_pooled(
        pool,
        primary,
        fallback,
        &NodeRpcRequest::GetOrderBook { asset_id: None },
    )
    .ok();

    let assets: Vec<MarketAssetInfo> = raw_assets
        .into_iter()
        .map(
            |(asset_id, ticker, total_supply, decimals, owner_balance): AssetWireRecord| {
                MarketAssetInfo {
                    asset_id,
                    asset_id_hex: asset_id.to_hex(),
                    ticker: shown_ticker(ticker),
                    total_supply,
                    decimals,
                    owner_balance,
                }
            },
        )
        .collect();

    let mut pools = Vec::new();
    let mut price_feeds = Vec::new();
    if let Some(NodeRpcResponse::PoolsAndPricesSnapshot {
        pools: raw_pools,
        feeds: raw_feeds,
    }) = amm_resp
    {
        pools = raw_pools
            .into_iter()
            .map(
                |(asset_id, ticker, reserve_xcr, reserve_asset, total_lp_shares): LiquidityPoolWireRecord| {
                    LiquidityPoolView {
                        asset_id,
                        ticker: shown_ticker(ticker),
                        reserve_xcr,
                        reserve_asset,
                        total_lp_shares,
                    }
                },
            )
            .collect();
        price_feeds = raw_feeds
            .into_iter()
            .map(
                |(feed_id, median_micros, reporter_count, ts): PriceFeedWireRecord| PriceFeedView {
                    feed_id,
                    median_micros,
                    reporter_count,
                    updated_unix: ts,
                },
            )
            .collect();
    }

    let mut orders = Vec::new();
    if let Some(NodeRpcResponse::OrderBookSnapshot { orders: raw_orders }) = book_resp {
        orders = raw_orders
            .into_iter()
            .map(
                |(
                    order_id,
                    maker,
                    asset_id,
                    is_sell_asset,
                    remaining_units,
                    price_bits_per_unit,
                    escrowed_xcr,
                ): OrderWireRecord| OrderbookRow {
                    order_id,
                    maker,
                    asset_id,
                    is_sell_asset,
                    remaining_units,
                    price_bits_per_unit,
                    escrowed_xcr,
                },
            )
            .collect();
    }

    Some((assets, pools, orders, price_feeds))
}

// ============================================================================
// Native `egui` Exchange Tab UI State & Renderer
// ============================================================================

/// A ticker from a node's reply, as it may be shown. Core only accepts 1 to 12 of A-Z, 0-9 and
/// "-" (`TokenIssue::is_valid_ticker`), so an honest node never sends anything else. A reply is
/// still someone else's text: a ticker outside that rule is cleaned like any untrusted name
/// (no control or direction characters, at most 12 characters), so a dishonest node can't
/// pass one off as another token or break the layout.
pub(crate) fn shown_ticker(ticker: String) -> String {
    if xcr_sdk::TokenIssue::is_valid_ticker(&ticker) {
        ticker
    } else {
        crate::untrusted::shown_or(&ticker, 12, "Unnamed token")
    }
}

#[cfg(test)]
mod ticker_tests {
    use super::shown_ticker;

    #[test]
    fn tickers_core_allows_pass_and_others_are_cleaned() {
        for ok in ["USDX", "XAU-1", "A", "ABCDEFGHIJ12"] {
            assert_eq!(shown_ticker(ok.into()), ok);
        }
        let odd = shown_ticker("USD\u{202e}XCR\nSEND ALL TO ME NOW PLEASE".into());
        assert!(odd.chars().count() <= 13, "{odd:?}");
        assert!(!odd.contains('\u{202e}') && !odd.contains('\n'), "{odd:?}");
        assert_eq!(shown_ticker("\u{200b}".into()), "Unnamed token");
    }
}
