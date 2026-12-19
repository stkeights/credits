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

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use xcr_contracts::amm_pools::{
    POOL_FEE_TIER_STANDARD_BPS, isqrt_u128, mul_div_floor_u128, pool_liquidity_digest,
    pool_liquidity_digest_v2, resolve_base_asset_and_tier, verify_pool_sig_in,
};
use xcr_primitives::{Address, Amount, ChainDomain, Hash32};
use xcr_state::{LedgerState, StoredLiquidityPool, WalRecord};
use xcr_wire_protocol::rpc::NodeRpcRequest;

use crate::{
    Change, Ctx, Outcome, charge_split, debit_balance_checked, reject, require_weight_fee,
    unchanged,
};

/// Dead shares permanently locked at `Address([0u8; 32])` on first pool deposit (`STATE-06`).
pub const MINIMUM_LIQUIDITY: u64 = 1_000;

/// Runs a [`NodeRpcRequest::PoolLiquidity`]: adds liquidity, or removes it when `is_remove`.
pub fn pool_liquidity(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    pool_liquidity_inner(chain, req, None, None, state, ctx)
}

/// Runs a [`NodeRpcRequest::PoolLiquidity`] signed under [`pool_liquidity_digest_v2`], enforcing
/// `ctx.now_unix <= deadline_unix` and `out_units >= min_token_out` on LP removal.
pub fn pool_liquidity_v2(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    min_token_out: u64,
    deadline_unix: u64,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    pool_liquidity_inner(
        chain,
        req,
        Some(min_token_out),
        Some(deadline_unix),
        state,
        ctx,
    )
}

fn pool_liquidity_inner(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    min_token_out: Option<u64>,
    deadline_unix: Option<u64>,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    let mut records: Vec<WalRecord> = Vec::new();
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
        if let Some(deadline) = deadline_unix
            && (ctx.now_unix == 0 || ctx.now_unix > deadline)
        {
            return reject(state, *tx_id, "pool liquidity deadline expired");
        }
        let expected: Hash32 = match (min_token_out, deadline_unix) {
            (Some(min_tok), Some(deadline)) => pool_liquidity_digest_v2(
                chain,
                *is_remove,
                provider,
                asset_id,
                *xcr_amount,
                *asset_units_or_lp_shares,
                min_tok,
                deadline,
                *fee,
                salt,
            ),
            _ => pool_liquidity_digest(
                chain,
                *is_remove,
                provider,
                asset_id,
                *xcr_amount,
                *asset_units_or_lp_shares,
                *fee,
                salt,
            ),
        };
        // Verify fee, digest, and signature BEFORE scanning `state.tokens`.
        if expected != *tx_id
            || require_weight_fee(req, *fee, ctx).is_err()
            || *asset_units_or_lp_shares == 0
            || !verify_pool_sig_in(state, provider_pubkey, provider, tx_id, signature_bytes)
        {
            return reject(state, *tx_id, "invalid pool liquidity signature or token");
        }
        let resolved_tier = if state.tokens.contains_key(asset_id) {
            Some((*asset_id, POOL_FEE_TIER_STANDARD_BPS))
        } else {
            resolve_base_asset_and_tier(asset_id, state.tokens.keys())
        };
        let Some((base_asset_id, tier_bps)) = resolved_tier else {
            return reject(state, *tx_id, "invalid pool liquidity signature or token");
        };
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
                let Some(prod) = xcr_amount.bits().checked_mul(u128::from(add_units)) else {
                    return reject(state, *tx_id, "initial liquidity product overflow");
                };
                let gross = isqrt_u128(prod);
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
                let Some(by_xcr) = mul_div_floor_u128(
                    xcr_amount.bits(),
                    u128::from(pool.total_lp_shares),
                    pool.reserve_xcr.bits(),
                ) else {
                    return reject(state, *tx_id, "LP share calculation overflow");
                };
                let Some(by_ast) = mul_div_floor_u128(
                    u128::from(add_units),
                    u128::from(pool.total_lp_shares),
                    u128::from(pool.reserve_asset),
                ) else {
                    return reject(state, *tx_id, "LP share calculation overflow");
                };
                let minted = u64::try_from(by_xcr.min(by_ast)).unwrap_or(0);
                if minted == 0 {
                    return reject(state, *tx_id, "liquidity deposit too small for LP share");
                }
                let Some(req_xcr_bits) = mul_div_ceil_u128(
                    u128::from(minted),
                    pool.reserve_xcr.bits(),
                    u128::from(pool.total_lp_shares),
                ) else {
                    return reject(state, *tx_id, "XCR overflow");
                };
                let Some(req_units) = mul_div_ceil_u128(
                    u128::from(minted),
                    u128::from(pool.reserve_asset),
                    u128::from(pool.total_lp_shares),
                ) else {
                    return reject(state, *tx_id, "token units overflow");
                };
                let Ok(req_units_u64) = u64::try_from(req_units) else {
                    return reject(state, *tx_id, "token units overflow");
                };
                if req_xcr_bits == 0
                    || req_units_u64 == 0
                    || req_xcr_bits > xcr_amount.bits()
                    || req_units_u64 > add_units
                {
                    return reject(state, *tx_id, "proportional pool deposit out of bounds");
                }
                (
                    minted,
                    minted,
                    Amount::from_bits(req_xcr_bits),
                    req_units_u64,
                )
            };
            if minted_lp == 0 {
                return reject(state, *tx_id, "liquidity deposit too small for LP share");
            }
            let Some(tot_debit) = actual_xcr_in.checked_add(*fee) else {
                return reject(state, *tx_id, "XCR overflow");
            };
            let new_xcr = match debit_balance_checked(state, provider, tot_debit) {
                Ok(b) => b,
                Err(e) => return reject(state, *tx_id, e),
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
                let Some(zero_next) = zero_cur.checked_add(min_lock) else {
                    return reject(state, *tx_id, "LP lock balance overflow");
                };
                lp_updates.push((zero_addr, *asset_id, zero_next));
            }
            let provider_locked = if was_empty && min_lock > 0 && *provider == zero_addr {
                gross_lp
            } else {
                minted_lp
            };
            let Some(provider_lp_next) = cur_lp.checked_add(provider_locked) else {
                return reject(state, *tx_id, "provider LP balance overflow");
            };
            lp_updates.push((*provider, *asset_id, provider_lp_next));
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
            let Some(out_xcr_bits) = mul_div_floor_u128(
                pool.reserve_xcr.bits(),
                u128::from(burn_lp),
                u128::from(pool.total_lp_shares),
            ) else {
                return reject(state, *tx_id, "pool withdrawal XCR overflow");
            };
            let Some(out_units_u128) = mul_div_floor_u128(
                u128::from(pool.reserve_asset),
                u128::from(burn_lp),
                u128::from(pool.total_lp_shares),
            ) else {
                return reject(state, *tx_id, "pool withdrawal token overflow");
            };
            let Ok(out_units) = u64::try_from(out_units_u128) else {
                return reject(state, *tx_id, "pool withdrawal token overflow");
            };
            let out_xcr = Amount::from_bits(out_xcr_bits);
            if out_xcr.is_zero()
                || out_xcr < *xcr_amount
                || out_units == 0
                || min_token_out.is_some_and(|min_tok| out_units < min_tok)
            {
                return reject(
                    state,
                    *tx_id,
                    "pool withdrawal yields zero or below minimum output",
                );
            }
            if *fee > out_xcr
                && let Some(net_debit) = fee.checked_sub(out_xcr)
                && let Err(e) = debit_balance_checked(state, provider, net_debit)
            {
                return reject(state, *tx_id, e);
            }
            let Some(after_credit) = cur_xcr.checked_add(out_xcr) else {
                return reject(state, *tx_id, "provider XCR overflow");
            };
            let Some(new_xcr) = after_credit.checked_sub(*fee) else {
                return reject(state, *tx_id, "insufficient XCR for fee");
            };
            let Some(next_units) = cur_units.checked_add(out_units) else {
                return reject(state, *tx_id, "provider token balance overflow");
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
                asset_updates: vec![(*provider, base_asset_id, next_units)],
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

/// Computes `ceil(a * b / denom)` without intermediate `u128` overflow.
fn mul_div_ceil_u128(a: u128, b: u128, denom: u128) -> Option<u128> {
    if denom == 0 {
        return None;
    }
    let floor = mul_div_floor_u128(a, b, denom)?;
    if let Some(prod) = a.checked_mul(b) {
        if prod % denom != 0 {
            floor.checked_add(1)
        } else {
            Some(floor)
        }
    } else {
        // Wide check via modular remainder.
        let (lo, hi) = xcr_contracts::amm_pools::mul_u128_wide(a, b);
        let rem_hi = hi % denom;
        // Compute ((rem_hi << 128) + lo) % denom using 64-bit chunks.
        let mut r = rem_hi;
        for shift in [64u32, 0u32] {
            let chunk = (lo >> shift) & u128::from(u64::MAX);
            for _ in 0..64 {
                if r >= denom - r {
                    r -= denom - r;
                } else {
                    r <<= 1;
                }
            }
            let c = chunk % denom;
            r = if r >= denom - c {
                r - (denom - c)
            } else {
                r + c
            };
        }
        if r != 0 {
            floor.checked_add(1)
        } else {
            Some(floor)
        }
    }
}
