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

//! **Credits Desktop exchange**: order book, liquidity pools and the Spread Bot.
//!
//! Combines four zero-custody Layer-1 trading engines under a single `⇄ Exchange` tab:
//! 1. **Best-price swap (`BestPriceSwap`):** Quotes both the constant-product liquidity pool
//!    (`x * y = k`, `0.30%` LP fee) and the Layer-1 Central Limit Orderbook (`CLOB`) in real time
//!    and atomically executes against whichever venue delivers more output (`0` MEV sandwiching).
//! 2. **Pro Central Limit Orderbook (`PlaceOrder` / `CancelOrder`):** Live visual green/red
//!    bid-ask depth ladder, click-to-fill price levels, `Immediate-Or-Cancel` (`IOC`), and 1-click
//!    order cancellations.
//! 3. **Liquidity pools (`PoolLiquidity`):** Anyone can add `XCR <-> token` liquidity for an LP share
//!    minting and burning with exact integer `isqrt_u128` conservation.
//! 4. **1-Click Spread Earner Bot (`KEY_ROLE_TRADE_ONLY`):** Automates two-sided market-making
//!    using an on-chain `TradeOnly` restricted key (`0` withdrawal power) while strictly
//!    respecting the user's 24-Hour Safety Vault boundary.

// The snapshot, the trade key and the node fetch (used by the backend).
mod bot_limits;
mod model;
mod network;
mod trade_key;

// The tab and its cards.
mod launch_card;
mod orderbook_cards;
mod pool_cards;
mod spread_bot_card;
mod swap_cards;
mod view;

#[cfg(test)]
mod bot_tests;
#[cfg(test)]
mod tests;

pub use xcr_sdk::random_salt16;

/// How far a price may move before a trade is refused, in basis points, with the words each
/// choice shows. One set for Swap, a converting payment and a bundle's buys and sells, the
/// set `docs/GETTING_STARTED.md` names for a converting payment and Credits Mobile's Swap uses,
/// so the same choice reads the same everywhere (one word per action, DESIGN.md §1.4).
pub const PRICE_ROOM: [(u64, &str); 3] = [(50, "0.5%"), (100, "1%"), (300, "3%")];
/// The swap quote lives in `xcr_sdk::smart_order_router` so desktop and mobile quote identically.
pub use xcr_sdk::{BestPriceQuote as BestPricePreview, SwapVenue as BestPriceVenue};

// Named only by tests elsewhere in the crate.
pub use bot_limits::{BotLimitsForm, check_order, fits_band, working_range};
#[cfg(test)]
pub use model::LiquidityPoolView;
/// Reference prices as the tests build them (`lightning_tab`'s rate warning).
#[cfg(test)]
pub use model::PriceFeedView;
pub use model::{ExchangeSnapshot, MarketAssetInfo, OrderbookRow};
pub use network::fetch_exchange_network_data_pooled;
pub use trade_key::{derive_trade_key_seed, submit_proxy_dex_quote, trade_key_pubkey};
pub use view::{ExchangeUiState, market_bar, orders_segment, pools_segment, swap_segment};
