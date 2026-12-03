// SPDX-License-Identifier: Apache-2.0

//! Fetches the exchange's data from a node.

use std::net::SocketAddr;

use xcr_net::{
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
                    ticker,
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
                        ticker,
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
                |(feed_id, median_micros, reporter_count, _ts): PriceFeedWireRecord| {
                    PriceFeedView {
                        feed_id,
                        median_micros,
                        reporter_count,
                    }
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
