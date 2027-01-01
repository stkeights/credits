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

//! The exchange snapshot: assets, pools, the order book and the best-price quote.

use xcr_primitives::{Address, Amount, Hash32};
use xcr_sdk::{BookLevel, TradeKeyBand, TradeKeyUsage, reference_mid_price};

use super::BestPricePreview;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MarketAssetInfo {
    pub asset_id: Hash32,
    pub asset_id_hex: String,
    pub ticker: String,
    pub total_supply: u64,
    pub decimals: u8,
    pub owner_balance: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiquidityPoolView {
    pub asset_id: Hash32,
    pub ticker: String,
    pub reserve_xcr: Amount,
    pub reserve_asset: u64,
    pub total_lp_shares: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrderbookRow {
    pub order_id: Hash32,
    pub maker: Address,
    pub asset_id: Hash32,
    pub is_sell_asset: bool,
    pub remaining_units: u64,
    pub price_bits_per_unit: u128,
    pub escrowed_xcr: Amount,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PriceFeedView {
    pub feed_id: String,
    pub median_micros: u64,
    pub reporter_count: u32,
    /// When the newest report arrived, for the tax report's prices.
    pub updated_unix: u64,
}

#[derive(Clone, Debug)]
pub struct SpreadBotConfig {
    pub enabled: bool,
    pub asset_id: Option<Hash32>,
    pub half_spread_bps: u64,
    pub units_per_side: u64,
    pub max_xcr_budget: Amount,
    pub proxy_address_short: String,
    pub quotes_placed: u64,
    pub last_status: String,
    /// The limits its key is bound with, once it has started.
    pub band: Option<TradeKeyBand>,
    /// What its key has used of today's caps, counted as the network counts it.
    pub usage: TradeKeyUsage,
    /// The market price at which the bot stopped because its orders no longer fit its limits.
    /// It places no order until the person changes the limits or stops it: no price feed moves
    /// them (GETTING_STARTED, "Trade-only keys have limits you set").
    pub stopped_at_price: Option<u128>,
}

impl Default for SpreadBotConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            asset_id: None,
            half_spread_bps: 75, // 0.75% each side = 1.50% round-trip spread
            units_per_side: 5,
            max_xcr_budget: Amount::from_credits(25).unwrap(),
            proxy_address_short: String::new(),
            quotes_placed: 0,
            last_status: String::from(
                "Off. Start it to keep a buy and a sell order around the price for you.",
            ),
            band: None,
            usage: TradeKeyUsage::NONE,
            stopped_at_price: None,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct ExchangeSnapshot {
    pub assets: Vec<MarketAssetInfo>,
    pub pools: Vec<LiquidityPoolView>,
    pub orders: Vec<OrderbookRow>,
    pub price_feeds: Vec<PriceFeedView>,
    pub selected_asset: Option<Hash32>,
    pub spread_bot: SpreadBotConfig,
    pub asks_by_asset: std::collections::HashMap<Hash32, Vec<OrderbookRow>>,
    pub bids_by_asset: std::collections::HashMap<Hash32, Vec<OrderbookRow>>,
    pub mid_prices: std::collections::HashMap<Hash32, u128>,
}

impl ExchangeSnapshot {
    /// Pre-sorts orderbooks (`asks_by_asset`, `bids_by_asset`) and pre-computes `mid_prices`
    /// once per background poll so 60 FPS UI rendering does `0` allocations or sorting per frame.
    pub fn rebuild_derived_caches(&mut self) {
        self.asks_by_asset.clear();
        self.bids_by_asset.clear();
        self.mid_prices.clear();

        for o in &self.orders {
            if o.remaining_units == 0 {
                continue;
            }
            if o.is_sell_asset {
                self.asks_by_asset
                    .entry(o.asset_id)
                    .or_default()
                    .push(o.clone());
            } else {
                self.bids_by_asset
                    .entry(o.asset_id)
                    .or_default()
                    .push(o.clone());
            }
        }
        for asks in self.asks_by_asset.values_mut() {
            asks.sort_by_key(|o| o.price_bits_per_unit);
        }
        for bids in self.bids_by_asset.values_mut() {
            bids.sort_by_key(|b| std::cmp::Reverse(b.price_bits_per_unit));
        }

        let mut asset_ids = std::collections::HashSet::with_capacity(
            self.assets.len()
                + self.pools.len()
                + self.asks_by_asset.len()
                + self.bids_by_asset.len(),
        );
        for a in &self.assets {
            asset_ids.insert(a.asset_id);
        }
        for p in &self.pools {
            asset_ids.insert(p.asset_id);
        }
        for &id in self.asks_by_asset.keys() {
            asset_ids.insert(id);
        }
        for &id in self.bids_by_asset.keys() {
            asset_ids.insert(id);
        }

        for aid in asset_ids {
            let best_ask = self
                .asks_by_asset
                .get(&aid)
                .and_then(|v| v.first())
                .map(|o| o.price_bits_per_unit);
            let best_bid = self
                .bids_by_asset
                .get(&aid)
                .and_then(|v| v.first())
                .map(|o| o.price_bits_per_unit);
            let pool = self
                .pool_for(&aid)
                .map(|p| (p.reserve_xcr.bits(), u128::from(p.reserve_asset)));
            let mid = reference_mid_price(best_ask, best_bid, pool);
            if let Some(m) = mid {
                self.mid_prices.insert(aid, m);
            }
        }
    }

    pub fn active_asset(&self) -> Option<&MarketAssetInfo> {
        if let Some(sel) = self.selected_asset
            && let Some(found) = self.assets.iter().find(|a| a.asset_id == sel)
        {
            return Some(found);
        }
        self.assets.first()
    }

    pub fn pool_for(&self, asset_id: &Hash32) -> Option<&LiquidityPoolView> {
        self.pools.iter().find(|p| &p.asset_id == asset_id)
    }

    /// Returns pre-sorted open `Ask` (sell) orders for `asset_id` (`0` allocations/sorting per frame).
    pub fn sorted_asks(&self, asset_id: &Hash32) -> &[OrderbookRow] {
        self.asks_by_asset
            .get(asset_id)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    /// Returns pre-sorted open `Bid` (buy) orders for `asset_id` (`0` allocations/sorting per frame).
    pub fn sorted_bids(&self, asset_id: &Hash32) -> &[OrderbookRow] {
        self.bids_by_asset
            .get(asset_id)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    /// Returns cached reference mid-price (`bits per 1 asset unit`) in `O(1)` (`0` allocations per frame).
    pub fn mid_price_bits(&self, asset_id: &Hash32) -> Option<u128> {
        self.mid_prices.get(asset_id).copied()
    }

    /// Client-side mirror of `BestPriceSwap` (`pools_and_onboarding.rs`) so the UI previews exact
    /// output across both the liquidity pool (`x * y = k`) and the order book before signing.
    pub fn quote_best_price_swap(
        &self,
        asset_id: &Hash32,
        is_buy_asset: bool,
        amount_in_bits_or_units: u128,
        slippage_bps: u64,
    ) -> BestPricePreview {
        let pool = self
            .pool_for(asset_id)
            .map(|p| (p.reserve_xcr.bits(), u128::from(p.reserve_asset)));
        let level = |o: &OrderbookRow| BookLevel {
            price_bits_per_unit: o.price_bits_per_unit,
            remaining_units: o.remaining_units,
            escrowed_xcr_bits: o.escrowed_xcr.bits(),
        };
        xcr_sdk::quote_best_price_swap(
            pool,
            self.sorted_asks(asset_id).iter().map(level),
            self.sorted_bids(asset_id).iter().map(level),
            is_buy_asset,
            amount_in_bits_or_units,
            slippage_bps,
        )
    }
}

// ============================================================================
// Deterministic Scoped `TradeOnly` RestrictedKey Helpers (`0` Withdrawal Power)
// ============================================================================
