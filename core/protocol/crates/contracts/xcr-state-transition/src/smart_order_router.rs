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

//! **Best-price swaps**: [`NodeRpcRequest::BestPriceSwap`] buys token units with coins, or sells
//! them for coins, through whichever of the token's liquidity pool and the order book's resting
//! orders gives more, and only if that is at least the trader's minimum. An order book fill
//! pays each maker in the same record.

use std::collections::BTreeMap;

use xcr_contracts::amm_pools::{
    CANONICAL_POOL_FEE_TIERS_BPS, POOL_FEE_TIER_STANDARD_BPS, pool_key_for_tier,
    pool_swap_out_with_fee_bps, verify_pool_sig_in,
};
use xcr_contracts::order_book::LimitOrder;
use xcr_contracts::smart_order_router::best_price_swap_digest;
use xcr_primitives::{Address, Amount, ChainDomain, Hash32};
use xcr_state::{LedgerState, StoredLiquidityPool, StoredOrder, WalRecord};
use xcr_wire_protocol::rpc::NodeRpcRequest;

use crate::{Change, Ctx, Outcome, charge_split, reject, unchanged};

#[derive(Clone, Debug)]
struct PoolSplitLeg {
    fee_bps: u16,
    dx: u64,
    dy: u64,
    updated_pool: StoredLiquidityPool,
}

fn split_leg_tx_id(tx_id: &Hash32, leg_index: usize) -> Hash32 {
    xcr_crypto::domain_hash(
        "XCR.POOL.SPLIT_LEG.V1",
        &[tx_id.as_bytes(), &[leg_index as u8]],
    )
}

fn eval_pool_leg(
    pool: &StoredLiquidityPool,
    fee_bps: u16,
    is_buy_asset: bool,
    dx: u64,
) -> Option<(u64, StoredLiquidityPool)> {
    if dx == 0 {
        return None;
    }
    let k_before = (pool.reserve_xcr.bits() as u128) * (pool.reserve_asset as u128);
    if is_buy_asset {
        let dy =
            pool_swap_out_with_fee_bps(pool.reserve_xcr.bits(), pool.reserve_asset, dx, fee_bps)?;
        let reserve_xcr = pool.reserve_xcr.checked_add(Amount::from_bits(dx))?;
        let reserve_asset = pool.reserve_asset.checked_sub(dy)?;
        let k_after = (reserve_xcr.bits() as u128) * (reserve_asset as u128);
        if dy == 0 || reserve_asset == 0 || k_after < k_before {
            return None;
        }
        Some((
            dy,
            StoredLiquidityPool {
                asset_id: pool.asset_id,
                reserve_xcr,
                reserve_asset,
                total_lp_shares: pool.total_lp_shares,
            },
        ))
    } else {
        let dy =
            pool_swap_out_with_fee_bps(pool.reserve_asset, pool.reserve_xcr.bits(), dx, fee_bps)?;
        let reserve_asset = pool.reserve_asset.checked_add(dx)?;
        let reserve_xcr = pool.reserve_xcr.checked_sub(Amount::from_bits(dy))?;
        let k_after = (reserve_xcr.bits() as u128) * (reserve_asset as u128);
        if dy == 0 || reserve_xcr.is_zero() || k_after < k_before {
            return None;
        }
        Some((
            dy,
            StoredLiquidityPool {
                asset_id: pool.asset_id,
                reserve_xcr,
                reserve_asset,
                total_lp_shares: pool.total_lp_shares,
            },
        ))
    }
}

fn consider_split(
    active: &[(u16, StoredLiquidityPool)],
    is_buy_asset: bool,
    dx_total: u64,
    alloc: &[u64; 3],
    best: &mut (u64, [u64; 3], Vec<PoolSplitLeg>),
) {
    let n = active.len();
    let mut sum_dx = 0u64;
    for &x in &alloc[..n] {
        let Some(next_sum) = sum_dx.checked_add(x) else {
            return;
        };
        sum_dx = next_sum;
    }
    if sum_dx != dx_total {
        return;
    }
    let mut dy_total = 0u64;
    let mut legs = Vec::with_capacity(n);
    for idx in 0..n {
        let dx = alloc[idx];
        if dx == 0 {
            continue;
        }
        let Some((dy, updated_pool)) =
            eval_pool_leg(&active[idx].1, active[idx].0, is_buy_asset, dx)
        else {
            return;
        };
        let Some(next_dy) = dy_total.checked_add(dy) else {
            return;
        };
        dy_total = next_dy;
        legs.push(PoolSplitLeg {
            fee_bps: active[idx].0,
            dx,
            dy,
            updated_pool,
        });
    }
    if dy_total == 0 || legs.is_empty() {
        return;
    }
    let strictly_better = dy_total > best.0
        || (dy_total == best.0 && !best.2.is_empty() && legs.len() < best.2.len());
    if strictly_better {
        *best = (dy_total, *alloc, legs);
    }
}

/// Deterministically finds the optimal single-tier or multi-tier split across active canonical
/// fee-tier pools (`5 / 30 / 100 bps`) of `asset_id` for total input `dx_total`.
fn quote_multi_tier_pools(
    state: &LedgerState,
    asset_id: &Hash32,
    is_buy_asset: bool,
    dx_total: u64,
) -> (u64, Vec<PoolSplitLeg>) {
    if dx_total == 0 {
        return (0, Vec::new());
    }
    let mut active: Vec<(u16, StoredLiquidityPool)> = Vec::with_capacity(3);
    for fee_bps in CANONICAL_POOL_FEE_TIERS_BPS {
        if let Some(pool_key) = pool_key_for_tier(asset_id, fee_bps)
            && let Some(pool) = state.liquidity_pools.get(&pool_key)
            && !pool.reserve_xcr.is_zero()
            && pool.reserve_asset > 0
        {
            active.push((fee_bps, pool.clone()));
        }
    }
    if active.is_empty() {
        return (0, Vec::new());
    }

    let n = active.len();
    let mut best: (u64, [u64; 3], Vec<PoolSplitLeg>) = (0, [0; 3], Vec::new());

    // 1. Evaluate all single-tier 100% allocations first.
    for idx in 0..n {
        let mut alloc = [0u64; 3];
        alloc[idx] = dx_total;
        consider_split(&active, is_buy_asset, dx_total, &alloc, &mut best);
    }

    if n >= 2 && dx_total >= 2 {
        // 2. Deterministic 1/16th grid splits across all active tier pools.
        for w0 in 0..=16u64 {
            for w1 in 0..=(16 - w0) {
                let w2 = if n == 3 { 16 - w0 - w1 } else { 0 };
                if n == 2 && w0 + w1 != 16 {
                    continue;
                }
                let weights = [w0, w1, w2];
                let mut alloc = [0u64; 3];
                let mut assigned = 0u64;
                let mut max_w_idx = 0usize;
                for idx in 0..n {
                    if weights[idx] > weights[max_w_idx] {
                        max_w_idx = idx;
                    }
                    let share = ((dx_total as u128) * (weights[idx] as u128) / 16) as u64;
                    alloc[idx] = share;
                    assigned += share;
                }
                alloc[max_w_idx] += dx_total - assigned;
                consider_split(&active, is_buy_asset, dx_total, &alloc, &mut best);
            }
        }

        // 3. Greedy 1%-chunk marginal allocation across active tier pools.
        let chunks = 100u64.min(dx_total);
        let base_chunk = dx_total / chunks;
        let rem_chunk = dx_total % chunks;
        let mut greedy = [0u64; 3];
        let mut cur_out = [0u64; 3];
        for step in 0..chunks {
            let delta = base_chunk + if step == 0 { rem_chunk } else { 0 };
            let mut best_pool: Option<(usize, u64, u64)> = None;
            for idx in 0..n {
                let cand_dx = greedy[idx].saturating_add(delta);
                let cand_dy = eval_pool_leg(&active[idx].1, active[idx].0, is_buy_asset, cand_dx)
                    .map_or(0, |(dy, _)| dy);
                if cand_dy > cur_out[idx] {
                    let gain = cand_dy - cur_out[idx];
                    if best_pool.is_none_or(|(_, best_gain, _)| gain > best_gain) {
                        best_pool = Some((idx, gain, cand_dy));
                    }
                }
            }
            if let Some((idx, _, new_dy)) = best_pool {
                greedy[idx] += delta;
                cur_out[idx] = new_dy;
            } else {
                let fallback = (0..n).max_by_key(|&idx| greedy[idx]).unwrap_or(0);
                greedy[fallback] += delta;
                cur_out[fallback] = eval_pool_leg(
                    &active[fallback].1,
                    active[fallback].0,
                    is_buy_asset,
                    greedy[fallback],
                )
                .map_or(0, |(dy, _)| dy);
            }
        }
        consider_split(&active, is_buy_asset, dx_total, &greedy, &mut best);

        // 4. Deterministic coordinate refinement around the best allocation.
        if best.0 > 0 {
            for &step_size in &[dx_total / 64, dx_total / 256, 1] {
                if step_size == 0 {
                    continue;
                }
                for _ in 0..16 {
                    let prev_best_dy = best.0;
                    let base = best.1;
                    for from in 0..n {
                        if base[from] < step_size {
                            continue;
                        }
                        for to in 0..n {
                            if from == to {
                                continue;
                            }
                            let mut cand = base;
                            cand[from] -= step_size;
                            cand[to] += step_size;
                            consider_split(&active, is_buy_asset, dx_total, &cand, &mut best);
                        }
                    }
                    if best.0 == prev_best_dy {
                        break;
                    }
                }
            }
        }
    }

    (best.0, best.2)
}

fn format_pool_route_label(legs: &[PoolSplitLeg]) -> String {
    if legs.len() == 1 {
        if legs[0].fee_bps == POOL_FEE_TIER_STANDARD_BPS {
            "pool".to_owned()
        } else {
            format!("pool ({}bps tier)", legs[0].fee_bps)
        }
    } else {
        let tiers: Vec<String> = legs.iter().map(|l| format!("{}bps", l.fee_bps)).collect();
        format!("multi-tier pools ({})", tiers.join("+"))
    }
}

/// Runs a [`NodeRpcRequest::BestPriceSwap`].
pub fn swap(chain: &ChainDomain, req: &NodeRpcRequest, state: &LedgerState, ctx: &Ctx) -> Outcome {
    let mut records: Vec<WalRecord> = Vec::new();
    let min_fee = ctx.min_fee;
    let NodeRpcRequest::BestPriceSwap {
        tx_id,
        trader,
        trader_pubkey,
        asset_id,
        is_buy_asset,
        amount_in_bits_or_units,
        min_out_units_or_bits,
        fee,
        salt,
        signature_bytes,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    {
        if state.spent_nullifiers.contains(tx_id) {
            return unchanged(state, *tx_id, Amount::ZERO, "best-price swap recorded");
        }
        let expected = best_price_swap_digest(
            chain,
            trader,
            asset_id,
            *is_buy_asset,
            *amount_in_bits_or_units,
            *min_out_units_or_bits,
            *fee,
            salt,
        );
        if expected != *tx_id
            || !verify_pool_sig_in(state, trader_pubkey, trader, tx_id, signature_bytes)
            || *fee < min_fee
            || *amount_in_bits_or_units == 0
            || !state.tokens.contains_key(asset_id)
        {
            return reject(state, *tx_id, "invalid BestPriceSwap signature");
        }
        let ticker = state.tokens[asset_id].ticker.clone();
        let Some(trader_xcr) = state.accounts.get(trader).map(|p| p.state.balance) else {
            return reject(state, *tx_id, "trader Pocket not found");
        };
        let trader_units = state
            .asset_balances
            .get(&(*trader, *asset_id))
            .copied()
            .unwrap_or(0);

        if *is_buy_asset {
            let dx_bits = *amount_in_bits_or_units;
            let Some(tot_xcr_needed) = Amount::from_bits(dx_bits).checked_add(*fee) else {
                return reject(state, *tx_id, "XCR input + fee overflow");
            };
            if trader_xcr < tot_xcr_needed {
                return reject(state, *tx_id, "insufficient trader XCR");
            }

            // 1) Quote & split across all active canonical tier liquidity pools (`5 / 30 / 100 bps`):
            let (amm_out, amm_legs) = quote_multi_tier_pools(state, asset_id, true, dx_bits);

            // 2) Quote Limit Orderbook (`Ask`s sorted lowest price first):
            let (ob_units, ob_spent_bits, ob_orders, ob_maker_credits) =
                quote_orderbook_buy(state, asset_id, dx_bits);

            let prefer_amm = amm_out > ob_units
                || (amm_out == ob_units && (ob_units == 0 || dx_bits <= ob_spent_bits));
            if prefer_amm
                && amm_out > 0
                && amm_out >= *min_out_units_or_bits
                && !amm_legs.is_empty()
            {
                if let Err(err) = state.contract_debit_preview(trader, tot_xcr_needed) {
                    return reject(state, *tx_id, &err.to_string());
                }
                for leg_idx in 1..amm_legs.len() {
                    if state
                        .spent_nullifiers
                        .contains(&split_leg_tx_id(tx_id, leg_idx))
                    {
                        return reject(state, *tx_id, "split swap leg already recorded");
                    }
                }
                let fs = charge_split(ctx.legacy_supply_floor_bps, *fee);
                let mut running_xcr = trader_xcr;
                let mut running_units = trader_units;
                for (leg_idx, leg) in amm_legs.iter().enumerate() {
                    let rec_tx_id = if leg_idx == 0 {
                        *tx_id
                    } else {
                        split_leg_tx_id(tx_id, leg_idx)
                    };
                    let leg_debit = if leg_idx == 0 {
                        Amount::from_bits(leg.dx).checked_add(*fee)
                    } else {
                        Some(Amount::from_bits(leg.dx))
                    };
                    let Some(next_xcr) = leg_debit.and_then(|d| running_xcr.checked_sub(d)) else {
                        return reject(state, *tx_id, "insufficient XCR");
                    };
                    running_xcr = next_xcr;
                    running_units = running_units.saturating_add(leg.dy);
                    records.push(WalRecord::UpsertLiquidityPool {
                        tx_id: rec_tx_id,
                        pool: Some(leg.updated_pool.clone()),
                        lp_updates: Vec::new(),
                        order_updates: Vec::new(),
                        asset_updates: vec![(*trader, *asset_id, running_units)],
                        account_updates: vec![(*trader, running_xcr)],
                        fee_burned: if leg_idx == 0 {
                            fs.burned
                        } else {
                            Amount::ZERO
                        },
                    });
                }
                let route_label = format_pool_route_label(&amm_legs);
                Change::receipt(
                    records,
                    Some(fs),
                    *tx_id,
                    Amount::from_bits(dx_bits),
                    format!(
                        "best-price swap via {route_label}: {} -> {amm_out} `{ticker}` (order book offered {ob_units})",
                        Amount::from_bits(dx_bits).format_symbolic()
                    ),
                )
            } else if ob_units > 0 && ob_units >= *min_out_units_or_bits {
                let mut p_map: BTreeMap<Address, Amount> = BTreeMap::new();
                let mut stub_map = BTreeMap::new();
                let Some(trader_after) = Amount::from_bits(ob_spent_bits)
                    .checked_add(*fee)
                    .and_then(|debit| trader_xcr.checked_sub(debit))
                else {
                    return reject(state, *tx_id, "insufficient XCR");
                };
                p_map.insert(*trader, trader_after);
                for (maker, credit_bits) in ob_maker_credits {
                    if let Err(e) = crate::staged_ledger::credit_account_or_archived(
                        state,
                        &mut p_map,
                        &mut stub_map,
                        &maker,
                        Amount::from_bits(credit_bits),
                    ) {
                        return reject(state, *tx_id, e);
                    }
                }
                let fs = charge_split(ctx.legacy_supply_floor_bps, *fee);
                records.push(WalRecord::UpsertLiquidityPool {
                    tx_id: *tx_id,
                    pool: None,
                    lp_updates: Vec::new(),
                    order_updates: ob_orders,
                    asset_updates: vec![(
                        *trader,
                        *asset_id,
                        trader_units.saturating_add(ob_units),
                    )],
                    account_updates: p_map.into_iter().collect(),
                    fee_burned: fs.burned,
                });
                records.extend(crate::staged_ledger::archive_stub_record(stub_map));
                Change::receipt(
                    records,
                    Some(fs),
                    *tx_id,
                    Amount::from_bits(ob_spent_bits),
                    format!(
                        "best-price swap via order book: {} -> {ob_units} `{ticker}` (pool offered {amm_out})",
                        Amount::from_bits(ob_spent_bits).format_symbolic()
                    ),
                )
            } else {
                reject(
                    state,
                    *tx_id,
                    "best-price swap: output below min_out on both the pool and the order book",
                )
            }
        } else {
            let dx_units = *amount_in_bits_or_units;
            if trader_units < dx_units || trader_xcr < *fee {
                return reject(state, *tx_id, "insufficient asset units or XCR fee");
            }
            let (amm_out_bits, amm_legs) = quote_multi_tier_pools(state, asset_id, false, dx_units);
            let (ob_sold, ob_out_bits, ob_orders, ob_maker_assets, ob_maker_refunds) =
                quote_orderbook_sell(state, asset_id, dx_units);
            let ob_effective = if ob_sold == dx_units { ob_out_bits } else { 0 };

            if amm_out_bits >= ob_effective
                && amm_out_bits > 0
                && amm_out_bits >= *min_out_units_or_bits
                && !amm_legs.is_empty()
            {
                if let Some(leg0_net_debit) = fee
                    .checked_sub(Amount::from_bits(amm_legs[0].dy))
                    .filter(|d| !d.is_zero())
                    && let Err(err) = state.contract_debit_preview(trader, leg0_net_debit)
                {
                    return reject(state, *tx_id, &err.to_string());
                }
                for leg_idx in 1..amm_legs.len() {
                    if state
                        .spent_nullifiers
                        .contains(&split_leg_tx_id(tx_id, leg_idx))
                    {
                        return reject(state, *tx_id, "split swap leg already recorded");
                    }
                }
                let fs = charge_split(ctx.legacy_supply_floor_bps, *fee);
                let mut running_xcr = trader_xcr;
                let mut running_units = trader_units;
                for (leg_idx, leg) in amm_legs.iter().enumerate() {
                    let rec_tx_id = if leg_idx == 0 {
                        *tx_id
                    } else {
                        split_leg_tx_id(tx_id, leg_idx)
                    };
                    let next_xcr = if leg_idx == 0 {
                        running_xcr
                            .checked_sub(*fee)
                            .and_then(|v| v.checked_add(Amount::from_bits(leg.dy)))
                    } else {
                        running_xcr.checked_add(Amount::from_bits(leg.dy))
                    };
                    let Some(next_xcr) = next_xcr else {
                        return reject(state, *tx_id, "XCR overflow");
                    };
                    running_xcr = next_xcr;
                    running_units -= leg.dx;
                    records.push(WalRecord::UpsertLiquidityPool {
                        tx_id: rec_tx_id,
                        pool: Some(leg.updated_pool.clone()),
                        lp_updates: Vec::new(),
                        order_updates: Vec::new(),
                        asset_updates: vec![(*trader, *asset_id, running_units)],
                        account_updates: vec![(*trader, running_xcr)],
                        fee_burned: if leg_idx == 0 {
                            fs.burned
                        } else {
                            Amount::ZERO
                        },
                    });
                }
                let route_label = format_pool_route_label(&amm_legs);
                Change::receipt(
                    records,
                    Some(fs),
                    *tx_id,
                    Amount::from_bits(amm_out_bits),
                    format!(
                        "best-price swap via {route_label}: sold {dx_units} `{ticker}` -> {}",
                        Amount::from_bits(amm_out_bits).format_symbolic()
                    ),
                )
            } else if ob_effective > 0 && ob_effective >= *min_out_units_or_bits {
                let mut a_map: BTreeMap<(Address, Hash32), u64> = BTreeMap::new();
                a_map.insert((*trader, *asset_id), trader_units - dx_units);
                for (maker, gain_u) in ob_maker_assets {
                    let base = a_map
                        .get(&(maker, *asset_id))
                        .copied()
                        .or_else(|| state.asset_balances.get(&(maker, *asset_id)).copied())
                        .unwrap_or(0);
                    a_map.insert((maker, *asset_id), base.saturating_add(gain_u));
                }
                let Some(new_xcr) = trader_xcr
                    .checked_add(Amount::from_bits(ob_effective))
                    .and_then(|v| v.checked_sub(*fee))
                else {
                    return reject(state, *tx_id, "insufficient XCR for fee");
                };
                let mut p_map: BTreeMap<Address, Amount> = BTreeMap::new();
                let mut stub_map = BTreeMap::new();
                p_map.insert(*trader, new_xcr);
                for (maker, refund_bits) in ob_maker_refunds {
                    if refund_bits == 0 {
                        continue;
                    }
                    if let Err(e) = crate::staged_ledger::credit_account_or_archived(
                        state,
                        &mut p_map,
                        &mut stub_map,
                        &maker,
                        Amount::from_bits(refund_bits),
                    ) {
                        return reject(state, *tx_id, e);
                    }
                }
                let fs = charge_split(ctx.legacy_supply_floor_bps, *fee);
                records.push(WalRecord::UpsertLiquidityPool {
                    tx_id: *tx_id,
                    pool: None,
                    lp_updates: Vec::new(),
                    order_updates: ob_orders,
                    asset_updates: a_map.into_iter().map(|((o, a), u)| (o, a, u)).collect(),
                    account_updates: p_map.into_iter().collect(),
                    fee_burned: fs.burned,
                });
                records.extend(crate::staged_ledger::archive_stub_record(stub_map));
                Change::receipt(
                    records,
                    Some(fs),
                    *tx_id,
                    Amount::from_bits(ob_effective),
                    format!(
                        "best-price swap via order book: sold {dx_units} `{ticker}` -> {}",
                        Amount::from_bits(ob_effective).format_symbolic()
                    ),
                )
            } else {
                reject(state, *tx_id, "best-price swap: sell output below min_out")
            }
        }
    }
}

/// What resting asks sell for a budget: units bought, coins spent, the asks as the fill
/// leaves them, and each maker's credit in bits.
type OrderbookBuyQuote = (u64, u64, Vec<StoredOrder>, Vec<(Address, u64)>);
/// What resting bids pay for units: units sold, coins paid, the bids as the fill leaves them,
/// each maker's units, and any storage-bond XCR refunded on closed bids.
type OrderbookSellQuote = (
    u64,
    u64,
    Vec<StoredOrder>,
    Vec<(Address, u64)>,
    Vec<(Address, u64)>,
);

fn quote_orderbook_buy(
    state: &LedgerState,
    asset_id: &Hash32,
    mut rem_budget_bits: u64,
) -> OrderbookBuyQuote {
    let mut ask_keys: Vec<(u64, u64, Hash32)> = state
        .book_orders
        .values()
        .filter(|o| {
            !o.closed
                && o.is_sell_asset
                && o.asset_id == *asset_id
                && o.remaining_units > 0
                && o.price_bits_per_unit > 0
        })
        .map(|o| (o.price_bits_per_unit, o.seq_priority, o.order_id))
        .collect();
    ask_keys.sort_unstable_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.cmp(&b.2))
    });
    let mut bought = 0u64;
    let mut spent = 0u64;
    let mut touched = Vec::new();
    let mut maker_credits = Vec::new();
    for (price, _, oid) in ask_keys {
        let affordable = rem_budget_bits / price;
        if affordable == 0 {
            break;
        }
        let base_ask = &state.book_orders[&oid];
        let fill = base_ask.remaining_units.min(affordable);
        let Some(cost) = LimitOrder::checked_quote_bits(fill, price) else {
            break;
        };
        let Some(next_bought) = bought.checked_add(fill) else {
            break;
        };
        let mut ask = base_ask.clone();
        ask.remaining_units -= fill;
        let mut credit_bits = cost;
        if ask.remaining_units == 0 {
            let Some(total_credit) = credit_bits.checked_add(ask.escrowed_xcr.bits()) else {
                break;
            };
            ask.closed = true;
            credit_bits = total_credit;
            ask.escrowed_xcr = Amount::ZERO;
        }
        maker_credits.push((ask.maker, credit_bits));
        touched.push(ask);
        bought = next_bought;
        spent += cost;
        rem_budget_bits -= cost;
    }
    (bought, spent, touched, maker_credits)
}

fn quote_orderbook_sell(
    state: &LedgerState,
    asset_id: &Hash32,
    mut rem_units: u64,
) -> OrderbookSellQuote {
    let mut bid_keys: Vec<(u64, u64, Hash32)> = state
        .book_orders
        .values()
        .filter(|o| {
            !o.closed && !o.is_sell_asset && o.asset_id == *asset_id && o.remaining_units > 0
        })
        .map(|o| (o.price_bits_per_unit, o.seq_priority, o.order_id))
        .collect();
    bid_keys.sort_unstable_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.cmp(&b.2))
    });
    let mut sold = 0u64;
    let mut out_bits = 0u64;
    let mut touched = Vec::new();
    let mut maker_assets = Vec::new();
    let mut maker_refunds = Vec::new();
    for (price, _, oid) in bid_keys {
        if rem_units == 0 {
            break;
        }
        let base_bid = &state.book_orders[&oid];
        let fill = rem_units.min(base_bid.remaining_units);
        let Some(proceeds) = LimitOrder::checked_quote_bits(fill, price) else {
            break;
        };
        let Some(next_out_bits) = out_bits.checked_add(proceeds) else {
            break;
        };
        let Some(new_esc) = base_bid
            .escrowed_xcr
            .checked_sub(Amount::from_bits(proceeds))
        else {
            break;
        };
        let mut bid = base_bid.clone();
        bid.remaining_units -= fill;
        bid.escrowed_xcr = new_esc;
        if bid.remaining_units == 0 {
            bid.closed = true;
            if !bid.escrowed_xcr.is_zero() {
                maker_refunds.push((bid.maker, bid.escrowed_xcr.bits()));
                bid.escrowed_xcr = Amount::ZERO;
            }
        }
        maker_assets.push((bid.maker, fill));
        touched.push(bid);
        rem_units -= fill;
        sold += fill;
        out_bits = next_out_bits;
    }
    (sold, out_bits, touched, maker_assets, maker_refunds)
}
