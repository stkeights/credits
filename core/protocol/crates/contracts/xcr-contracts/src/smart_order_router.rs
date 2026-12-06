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

//! Hybrid AMM + CLOB smart order routing (`BestPriceQuote`, `quote_best_price_swap`,
//! `best_price_swap_digest`).

use xcr_crypto::{PublicKey, chain_domain_hash};
use xcr_primitives::{Address, Amount, ChainDomain, Hash32};

use crate::amm_pools::pool_swap_out;

#[allow(clippy::too_many_arguments)]
pub fn best_price_swap_digest(
    chain: &ChainDomain,
    trader: &Address,
    asset_id: &Hash32,
    is_buy_asset: bool,
    amount_in_bits_or_units: u64,
    min_out_units_or_bits: u64,
    fee: Amount,
    salt: &[u8; 16],
) -> Hash32 {
    chain_domain_hash(
        "XCR.POOL.BEST_PRICE_SWAP.V2",
        chain,
        &[
            trader.as_bytes(),
            asset_id.as_bytes(),
            &[is_buy_asset as u8],
            &amount_in_bits_or_units.to_le_bytes(),
            &min_out_units_or_bits.to_le_bytes(),
            &fee.bits().to_le_bytes(),
            salt,
        ],
    )
}

#[allow(clippy::too_many_arguments)]
pub fn sign_best_price_swap(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    asset_id: &Hash32,
    is_buy_asset: bool,
    amount_in_bits_or_units: u64,
    min_out_units_or_bits: u64,
    fee: Amount,
    salt: [u8; 16],
) -> Result<(Address, PublicKey, Hash32, Vec<u8>), &'static str> {
    if amount_in_bits_or_units == 0 {
        return Err("swap input must be > 0");
    }
    let mut kp = crate::keys::account_keypair(master_seed);
    let trader = kp.address();
    let tx_id = best_price_swap_digest(
        chain,
        &trader,
        asset_id,
        is_buy_asset,
        amount_in_bits_or_units,
        min_out_units_or_bits,
        fee,
        &salt,
    );
    let signature_bytes = crate::keys::sign_self_contained(&mut kp, tx_id.as_bytes());
    Ok((trader, kp.public_key(), tx_id, signature_bytes))
}

/// Checks an account's own signature `signature_bytes` over `digest`: `pubkey` may act for `actor` and
/// signed it.
///
/// Stateless: valid if the account has not rotated its key. A node checks through the
/// ledger with [`verify_pool_sig_in`] (`docs/KEY_ROTATION_PLAN.md` §4, problem 1).

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BookLevel {
    pub price_bits_per_unit: u64,
    pub remaining_units: u64,
    /// XCR the maker escrowed (bids only; asks may pass `u64::MAX`).
    pub escrowed_xcr_bits: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SwapVenue {
    LiquidityPool,
    LimitOrderbook,
    NoLiquidity,
}

/// What a best-price swap would return, as quoted before signing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BestPriceQuote {
    pub amm_out: u64,
    pub orderbook_out: u64,
    pub best_out: u64,
    pub min_out_after_slippage: u64,
    pub venue: SwapVenue,
    pub price_impact_bps: u64,
}

/// Mirrors the on-chain `BestPriceSwap` contract: quotes the liquidity pool (`x * y = k`, 0.30%
/// fee) and the limit orderbook and picks whichever pays out more.
///
/// - `pool` is `(reserve_xcr_bits, reserve_asset_units)`.
/// - `asks` must be cheapest first, `bids` highest first.
/// - `amount_in` is XCR bits when buying the asset, whole asset units when selling it; the
///   outputs are in the other unit.
/// - The book only fills a sell when the whole amount fits, as the contract does.
pub fn quote_best_price_swap(
    pool: Option<(u64, u64)>,
    asks: impl IntoIterator<Item = BookLevel>,
    bids: impl IntoIterator<Item = BookLevel>,
    buy_asset: bool,
    amount_in: u64,
    slippage_bps: u64,
) -> BestPriceQuote {
    if amount_in == 0 {
        return BestPriceQuote {
            amm_out: 0,
            orderbook_out: 0,
            best_out: 0,
            min_out_after_slippage: 0,
            venue: SwapVenue::NoLiquidity,
            price_impact_bps: 0,
        };
    }
    let (amm_out, orderbook_out, impact) = if buy_asset {
        let amm = pool
            .and_then(|(x, a)| pool_swap_out(x, a, amount_in))
            .unwrap_or(0);
        let mut left = amount_in;
        let mut units = 0u64;
        for ask in asks {
            if ask.price_bits_per_unit == 0 || left < ask.price_bits_per_unit {
                break;
            }
            let take = (left / ask.price_bits_per_unit).min(ask.remaining_units);
            if take == 0 {
                break;
            }
            units = units.saturating_add(take);
            left = left.saturating_sub(take.saturating_mul(ask.price_bits_per_unit));
        }
        let impact = pool.filter(|(x, _)| *x > 0).map_or(0, |(x, _)| {
            ((amount_in as u128 * 10_000) / (x as u128 + amount_in as u128)) as u64
        });
        (amm, units, impact)
    } else {
        let amm = pool
            .and_then(|(x, a)| pool_swap_out(a, x, amount_in))
            .unwrap_or(0);
        let mut left = amount_in;
        let mut bits = 0u64;
        for bid in bids {
            if left == 0 {
                break;
            }
            let take = left.min(bid.remaining_units);
            let payout = take.saturating_mul(bid.price_bits_per_unit);
            if payout > bid.escrowed_xcr_bits {
                continue;
            }
            bits = bits.saturating_add(payout);
            left -= take;
        }
        let book = if left == 0 { bits } else { 0 };
        let impact = pool.filter(|(_, a)| *a > 0).map_or(0, |(_, a)| {
            ((amount_in as u128 * 10_000) / (a as u128 + amount_in as u128)) as u64
        });
        (amm, book, impact)
    };

    let (best_out, venue) = if amm_out >= orderbook_out && amm_out > 0 {
        (amm_out, SwapVenue::LiquidityPool)
    } else if orderbook_out > 0 {
        (orderbook_out, SwapVenue::LimitOrderbook)
    } else {
        (0, SwapVenue::NoLiquidity)
    };
    let slip = slippage_bps.min(5_000);
    let min_out = ((best_out as u128 * (10_000 - slip) as u128) / 10_000) as u64;
    BestPriceQuote {
        amm_out,
        orderbook_out,
        best_out,
        min_out_after_slippage: min_out.max(u64::from(best_out > 0)),
        venue,
        price_impact_bps: if venue == SwapVenue::LiquidityPool {
            impact
        } else {
            0
        },
    }
}

/// Reference price in bits per asset unit: the book's mid when both sides exist, otherwise
/// the pool ratio, otherwise whichever side of the book exists.
pub fn reference_mid_price(
    best_ask: Option<u64>,
    best_bid: Option<u64>,
    pool: Option<(u64, u64)>,
) -> Option<u64> {
    match (best_ask, best_bid) {
        (Some(a), Some(b)) => Some(((a as u128 + b as u128) / 2) as u64),
        _ => pool
            .filter(|(x, a)| *x > 0 && *a > 0)
            .map(|(x, a)| (x / a).max(1))
            .or(best_ask)
            .or(best_bid),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::amm_pools::pool_matching_units;

    fn ask(units: u64, price: u64) -> BookLevel {
        BookLevel {
            price_bits_per_unit: price,
            remaining_units: units,
            escrowed_xcr_bits: u64::MAX,
        }
    }

    fn bid(units: u64, price: u64) -> BookLevel {
        BookLevel {
            price_bits_per_unit: price,
            remaining_units: units,
            escrowed_xcr_bits: units * price,
        }
    }

    #[test]
    fn smart_quote_picks_the_venue_that_pays_more() {
        // Deep pool beats a thin book.
        let q = quote_best_price_swap(
            Some((10_000_000, 1_000)),
            [ask(1, 10_000)],
            [],
            true,
            1_000_000,
            100,
        );
        assert_eq!(q.venue, SwapVenue::LiquidityPool);
        assert!(q.best_out > 1 && q.min_out_after_slippage < q.best_out);
        assert!(q.price_impact_bps > 0);

        // No pool: the book is the only venue and carries no price impact.
        let q = quote_best_price_swap(None, [ask(10, 1_000)], [], true, 5_000, 0);
        assert_eq!(
            (q.venue, q.best_out, q.price_impact_bps),
            (SwapVenue::LimitOrderbook, 5, 0)
        );
    }

    #[test]
    fn smart_quote_only_fills_a_sell_from_the_book_when_it_all_fits() {
        assert_eq!(
            quote_best_price_swap(None, [], [bid(3, 1_000)], false, 5, 0).venue,
            SwapVenue::NoLiquidity
        );
        assert_eq!(
            quote_best_price_swap(None, [], [bid(3, 1_000)], false, 3, 0).best_out,
            3_000
        );
    }

    #[test]
    fn smart_quote_of_nothing_is_no_liquidity() {
        let q = quote_best_price_swap(Some((1_000, 1_000)), [], [], true, 0, 50);
        assert_eq!(
            (q.venue, q.best_out, q.min_out_after_slippage),
            (SwapVenue::NoLiquidity, 0, 0)
        );
    }

    #[test]
    fn mid_price_prefers_the_book_then_the_pool() {
        assert_eq!(
            reference_mid_price(Some(200), Some(150), Some((1, 1))),
            Some(175)
        );
        assert_eq!(
            reference_mid_price(Some(200), None, Some((10_000_000, 1_000))),
            Some(10_000)
        );
        assert_eq!(reference_mid_price(Some(200), None, None), Some(200));
        assert_eq!(reference_mid_price(None, None, Some((0, 5))), None);
        assert_eq!(
            pool_matching_units((10_000_000, 1_000), 5_000_000),
            Some(500)
        );
        assert_eq!(pool_matching_units((0, 1_000), 5), None);
    }
}
