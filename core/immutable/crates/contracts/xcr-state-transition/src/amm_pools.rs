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

//! **Liquidity pools** (`x * y = k`): [`NodeRpcRequest::PoolLiquidity`] adds coins and token
//! units to a token's pool for newly minted LP shares, or burns LP shares for the pool's coins
//! and units in proportion. The provider pays the network's fee either way.

use xcr_contracts::amm_pools::{
    POOL_FEE_TIER_STANDARD_BPS, isqrt_u128, pool_liquidity_digest, resolve_base_asset_and_tier,
    verify_pool_sig_in,
};
use xcr_primitives::{Address, Amount, ChainDomain};
use xcr_state::{LedgerState, StoredLiquidityPool, WalRecord};
use xcr_wire_protocol::rpc::NodeRpcRequest;

use crate::{Change, Ctx, Outcome, charge_split, reject, unchanged};

/// Dead shares permanently locked at `Address([0u8; 32])` on first pool deposit (`STATE-06`).
pub const MINIMUM_LIQUIDITY: u64 = 1_000;

/// Runs a [`NodeRpcRequest::PoolLiquidity`]: adds liquidity, or removes it when `is_remove`.
pub fn pool_liquidity(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    let mut records: Vec<WalRecord> = Vec::new();
    let min_fee = ctx.min_fee;
    let NodeRpcRequest::PoolLiquidity {
        is_remove,
        tx_id,
        provider,
        provider_pubkey,
        asset_id,
        xcr_amount,
        asset_units_or_lp_shares,
        fee,
        salt,
        signature_bytes,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    {
        if state.spent_nullifiers.contains(tx_id) {
            return unchanged(state, *tx_id, *xcr_amount, "pool liquidity recorded");
        }
        let expected = pool_liquidity_digest(
            chain,
            *is_remove,
            provider,
            asset_id,
            *xcr_amount,
            *asset_units_or_lp_shares,
            *fee,
            salt,
        );
        let resolved_tier = if state.tokens.contains_key(asset_id) {
            Some((*asset_id, POOL_FEE_TIER_STANDARD_BPS))
        } else {
            resolve_base_asset_and_tier(asset_id, state.tokens.keys())
        };
        let Some((base_asset_id, tier_bps)) = resolved_tier else {
            return reject(state, *tx_id, "invalid pool liquidity signature or token");
        };
        if expected != *tx_id
            || !verify_pool_sig_in(state, provider_pubkey, provider, tx_id, signature_bytes)
            || *fee < min_fee
            || *asset_units_or_lp_shares == 0
        {
            return reject(state, *tx_id, "invalid pool liquidity signature or token");
        }
        let base_ticker = &state.tokens[&base_asset_id].ticker;
        let ticker_label = if tier_bps == POOL_FEE_TIER_STANDARD_BPS {
            base_ticker.clone()
        } else {
            format!("{base_ticker}@{tier_bps}bps")
        };
        let Some(cur_xcr) = state.accounts.get(provider).map(|p| p.state.balance) else {
            return reject(state, *tx_id, "provider Account not found");
        };
        let cur_units = state
            .asset_balances
            .get(&(*provider, base_asset_id))
            .copied()
            .unwrap_or(0);
        let cur_lp = state
            .amm_lp_shares
            .get(&(*provider, *asset_id))
            .copied()
            .unwrap_or(0);
        let mut pool =
            state
                .liquidity_pools
                .get(asset_id)
                .cloned()
                .unwrap_or(StoredLiquidityPool {
                    asset_id: *asset_id,
                    reserve_xcr: Amount::ZERO,
                    reserve_asset: 0,
                    total_lp_shares: 0,
                });

        if !*is_remove {
            let add_units = *asset_units_or_lp_shares;
            if xcr_amount.is_zero() || cur_units < add_units {
                return reject(state, *tx_id, "insufficient token balance for pool deposit");
            }
            let min_lock = ctx
                .state_hygiene
                .minimum_lp_liquidity
                .max(MINIMUM_LIQUIDITY);
            let was_empty = pool.total_lp_shares == 0;
            let (gross_lp, minted_lp, actual_xcr_in, actual_token_in) = if was_empty {
                let gross = isqrt_u128((xcr_amount.bits() as u128) * (add_units as u128));
                if gross <= min_lock {
                    return reject(
                        state,
                        *tx_id,
                        "initial liquidity deposit must exceed MINIMUM_LIQUIDITY (1,000 LP shares)",
                    );
                }
                (gross, gross - min_lock, *xcr_amount, add_units)
            } else {
                if pool.reserve_xcr.is_zero() || pool.reserve_asset == 0 {
                    return reject(state, *tx_id, "corrupt empty pool reserve");
                }
                let by_xcr = ((xcr_amount.bits() as u128) * (pool.total_lp_shares as u128))
                    / (pool.reserve_xcr.bits() as u128);
                let by_ast = ((add_units as u128) * (pool.total_lp_shares as u128))
                    / (pool.reserve_asset as u128);
                let minted = u64::try_from(by_xcr.min(by_ast)).unwrap_or(0);
                if minted == 0 {
                    return reject(state, *tx_id, "liquidity deposit too small for LP share");
                }
                let req_xcr_bits = ((minted as u128) * (pool.reserve_xcr.bits() as u128))
                    .div_ceil(pool.total_lp_shares as u128);
                let req_units = ((minted as u128) * (pool.reserve_asset as u128))
                    .div_ceil(pool.total_lp_shares as u128);
                let Ok(req_xcr_u64) = u64::try_from(req_xcr_bits) else {
                    return reject(state, *tx_id, "XCR overflow");
                };
                let Ok(req_units_u64) = u64::try_from(req_units) else {
                    return reject(state, *tx_id, "token units overflow");
                };
                if req_xcr_u64 == 0
                    || req_units_u64 == 0
                    || req_xcr_u64 > xcr_amount.bits()
                    || req_units_u64 > add_units
                {
                    return reject(state, *tx_id, "proportional pool deposit out of bounds");
                }
                (
                    minted,
                    minted,
                    Amount::from_bits(req_xcr_u64),
                    req_units_u64,
                )
            };
            if minted_lp == 0 {
                return reject(state, *tx_id, "liquidity deposit too small for LP share");
            }
            let Some(tot_debit) = actual_xcr_in.checked_add(*fee) else {
                return reject(state, *tx_id, "XCR overflow");
            };
            let Some(new_xcr) = cur_xcr.checked_sub(tot_debit) else {
                return reject(state, *tx_id, "insufficient XCR balance");
            };
            let Some(new_rxcr) = pool.reserve_xcr.checked_add(actual_xcr_in) else {
                return reject(state, *tx_id, "pool XCR reserve overflow");
            };
            let Some(new_rast) = pool.reserve_asset.checked_add(actual_token_in) else {
                return reject(state, *tx_id, "pool asset reserve overflow");
            };
            let Some(new_tot_lp) = pool.total_lp_shares.checked_add(gross_lp) else {
                return reject(state, *tx_id, "LP supply overflow");
            };
            pool.reserve_xcr = new_rxcr;
            pool.reserve_asset = new_rast;
            pool.total_lp_shares = new_tot_lp;

            let fs = charge_split(ctx.legacy_supply_floor_bps, *fee);
            let zero_addr = Address::from_bytes([0u8; 32]);
            let mut lp_updates = Vec::with_capacity(2);
            if was_empty && min_lock > 0 && *provider != zero_addr {
                let zero_cur = state
                    .amm_lp_shares
                    .get(&(zero_addr, *asset_id))
                    .copied()
                    .unwrap_or(0);
                lp_updates.push((zero_addr, *asset_id, zero_cur.saturating_add(min_lock)));
            }
            let provider_locked = if was_empty && min_lock > 0 && *provider == zero_addr {
                gross_lp
            } else {
                minted_lp
            };
            lp_updates.push((*provider, *asset_id, cur_lp + provider_locked));
            records.push(WalRecord::UpsertLiquidityPool {
                tx_id: *tx_id,
                pool: Some(pool),
                lp_updates,
                order_updates: Vec::new(),
                asset_updates: vec![(*provider, base_asset_id, cur_units - actual_token_in)],
                account_updates: vec![(*provider, new_xcr)],
                fee_burned: fs.burned,
            });
            Change::receipt(
                records,
                Some(fs),
                *tx_id,
                actual_xcr_in,
                format!(
                    "added {} + {actual_token_in} `{ticker_label}` -> minted {minted_lp} LP shares",
                    actual_xcr_in.format_symbolic()
                ),
            )
        } else {
            let burn_lp = *asset_units_or_lp_shares;
            if cur_lp < burn_lp || pool.total_lp_shares < burn_lp || pool.total_lp_shares == 0 {
                return reject(state, *tx_id, "insufficient LP shares");
            }
            let out_xcr_bits = (((pool.reserve_xcr.bits() as u128) * (burn_lp as u128))
                / (pool.total_lp_shares as u128)) as u64;
            let out_units = (((pool.reserve_asset as u128) * (burn_lp as u128))
                / (pool.total_lp_shares as u128)) as u64;
            let out_xcr = Amount::from_bits(out_xcr_bits);
            if out_xcr.is_zero() || out_xcr < *xcr_amount || out_units == 0 {
                return reject(
                    state,
                    *tx_id,
                    "pool withdrawal yields zero or below min_xcr",
                );
            }
            let Some(after_credit) = cur_xcr.checked_add(out_xcr) else {
                return reject(state, *tx_id, "provider XCR overflow");
            };
            let Some(new_xcr) = after_credit.checked_sub(*fee) else {
                return reject(state, *tx_id, "insufficient XCR for fee");
            };
            let Some(reserve_left) = pool.reserve_xcr.checked_sub(out_xcr) else {
                return reject(state, *tx_id, "pool XCR reserve too low");
            };
            pool.reserve_xcr = reserve_left;
            pool.reserve_asset -= out_units;
            pool.total_lp_shares -= burn_lp;

            let fs = charge_split(ctx.legacy_supply_floor_bps, *fee);
            records.push(WalRecord::UpsertLiquidityPool {
                tx_id: *tx_id,
                pool: Some(pool),
                lp_updates: vec![(*provider, *asset_id, cur_lp - burn_lp)],
                order_updates: Vec::new(),
                asset_updates: vec![(
                    *provider,
                    base_asset_id,
                    cur_units.saturating_add(out_units),
                )],
                account_updates: vec![(*provider, new_xcr)],
                fee_burned: fs.burned,
            });
            Change::receipt(
                records,
                Some(fs),
                *tx_id,
                out_xcr,
                format!(
                    "burned {burn_lp} LP -> withdrew {} + {out_units} `{ticker_label}`",
                    out_xcr.format_symbolic()
                ),
            )
        }
    }
}
