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

//! The order book: place and cancel a limit order, and read the open orders.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use xcr_consensus::{
    COMMIT_REVEAL_EXPIRY_WAVES, CommitRevealOrderPool, StateHygieneRules,
    compute_commit_ciphertext_hash,
};
use xcr_contracts::key_rotation::may_act;
use xcr_contracts::lanes::verify_lane_sig_in;
use xcr_contracts::order_book::{
    BatchAuctionOrder, LimitOrder, MAX_BATCH_AUCTION_ORDERS_PER_POOL_EPOCH,
    clear_uniform_price_batch_auction, order_cancel_digest,
};
use xcr_crypto::{PublicKey, chain_domain_hash, verify_agile_signature_bytes};
use xcr_primitives::{Address, Amount, ChainDomain, Hash32};
use xcr_state::{LedgerState, StoredOrder, WalRecord};
use xcr_wire_protocol::rpc::{NodeRpcRequest, NodeRpcResponse};

use crate::staged_ledger::{StagedLedger, checked_quote_bits_u128};
use crate::{
    Change, Ctx, Outcome, charge_split, debit_balance_checked, reject, require_weight_fee,
    unchanged,
};

/// `PlaceOrder`: matches a signed limit order against the book and rests what is left (unless
/// it is immediate-or-cancel). One `UpsertOrderBook` record carries every order, token and
/// Account update and the fee.
pub fn place(chain: &ChainDomain, req: &NodeRpcRequest, state: &LedgerState, ctx: &Ctx) -> Outcome {
    let NodeRpcRequest::PlaceOrder {
        order_id,
        maker,
        maker_pubkey,
        asset_id,
        is_sell_asset,
        asset_units,
        price_bits_per_unit,
        immediate_or_cancel,
        fee,
        salt,
        signature_bytes,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    if state.spent_nullifiers.contains(order_id) || state.book_orders.contains_key(order_id) {
        return unchanged(state, *order_id, Amount::ZERO, "order already recorded");
    }
    let ord = LimitOrder {
        order_id: *order_id,
        maker: *maker,
        maker_pubkey: *maker_pubkey,
        asset_id: *asset_id,
        is_sell_asset: *is_sell_asset,
        asset_units: *asset_units,
        price_bits_per_unit: *price_bits_per_unit,
        immediate_or_cancel: *immediate_or_cancel,
        fee: *fee,
        salt: *salt,
        signature_bytes: signature_bytes.clone(),
    };
    if require_weight_fee(req, *fee, ctx).is_err()
        || !ord.verify_in(state, chain)
        || !state.tokens.contains_key(asset_id)
    {
        return reject(state, *order_id, "invalid LimitOrder or unknown asset");
    }
    let Some(initial_maker_bal) = state.accounts.get(maker).map(|p| p.state.balance) else {
        return reject(state, *order_id, "Pocket not found");
    };
    let price_u128 = *price_bits_per_unit;
    let mut stage = StagedLedger::new(state);
    if let Err(e) = stage.debit_xcr(maker, *fee) {
        return reject(state, *order_id, e);
    }

    let summary_msg = if *is_sell_asset {
        if let Err(e) = stage.debit_asset(maker, asset_id, *asset_units) {
            return reject(state, *order_id, e);
        }
        let (sold, xcr_bits) = match stage.sell_into_bids(asset_id, *asset_units, price_u128) {
            Ok(v) => v,
            Err(e) => return reject(state, *order_id, e),
        };
        if let Err(e) = stage.credit_xcr(maker, Amount::from_bits(xcr_bits)) {
            return reject(state, *order_id, e);
        }
        let rem = asset_units - sold;
        if rem > 0 {
            if *immediate_or_cancel {
                if let Err(e) = stage.credit_asset(maker, asset_id, rem) {
                    return reject(state, *order_id, e);
                }
            } else {
                let bond = Amount::from_bits(ctx.state_hygiene.order_storage_bond_bits);
                if !bond.is_zero()
                    && let Err(e) = stage.debit_xcr(maker, bond)
                {
                    return reject(state, *order_id, e);
                }
                let seq = stage.next_seq;
                stage.next_seq += 1;
                stage.orders.insert(
                    *order_id,
                    StoredOrder {
                        order_id: *order_id,
                        seq_priority: seq,
                        maker: *maker,
                        asset_id: *asset_id,
                        is_sell_asset: true,
                        remaining_units: rem,
                        price_bits_per_unit: price_u128,
                        escrowed_xcr: bond,
                        closed: false,
                    },
                );
            }
        }
        format!(
            "ask accepted (matched {sold}/{asset_units} units -> {})",
            Amount::from_bits(xcr_bits).format_symbolic()
        )
    } else {
        let Some(max_quote_bits) = checked_quote_bits_u128(*asset_units, price_u128) else {
            return reject(state, *order_id, "order quote overflow");
        };
        if let Err(e) = stage.debit_xcr(maker, Amount::from_bits(max_quote_bits)) {
            return reject(state, *order_id, e);
        }
        let (bought, spent_bits) =
            match stage.buy_from_asks(asset_id, *asset_units, price_u128, max_quote_bits) {
                Ok(v) => v,
                Err(e) => return reject(state, *order_id, e),
            };
        if let Err(e) = stage.credit_asset(maker, asset_id, bought) {
            return reject(state, *order_id, e);
        }
        let rem_units = asset_units - bought;
        let rem_escrow_bits = if *immediate_or_cancel {
            0
        } else {
            match checked_quote_bits_u128(rem_units, price_u128) {
                Some(v) => v,
                None => return reject(state, *order_id, "order escrow overflow"),
            }
        };
        let refund_bits = max_quote_bits - spent_bits - rem_escrow_bits;
        if let Err(e) = stage.credit_xcr(maker, Amount::from_bits(refund_bits)) {
            return reject(state, *order_id, e);
        }
        if rem_units > 0 && !*immediate_or_cancel {
            let bond_bits = ctx.state_hygiene.order_storage_bond_bits;
            let Some(total_escrow_bits) = rem_escrow_bits.checked_add(bond_bits) else {
                return reject(state, *order_id, "order escrow + bond overflow");
            };
            if bond_bits > 0
                && let Err(e) = stage.debit_xcr(maker, Amount::from_bits(bond_bits))
            {
                return reject(state, *order_id, e);
            }
            let seq = stage.next_seq;
            stage.next_seq += 1;
            stage.orders.insert(
                *order_id,
                StoredOrder {
                    order_id: *order_id,
                    seq_priority: seq,
                    maker: *maker,
                    asset_id: *asset_id,
                    is_sell_asset: false,
                    remaining_units: rem_units,
                    price_bits_per_unit: price_u128,
                    escrowed_xcr: Amount::from_bits(total_escrow_bits),
                    closed: false,
                },
            );
        }
        format!(
            "bid accepted (matched {bought}/{asset_units} units, escrowed {})",
            Amount::from_bits(rem_escrow_bits).format_symbolic()
        )
    };

    let final_maker_bal = stage.account_bal(maker).unwrap_or(Amount::ZERO);
    if let Some(net_debit) = initial_maker_bal.checked_sub(final_maker_bal)
        && !net_debit.is_zero()
        && let Err(e) = debit_balance_checked(state, maker, net_debit)
    {
        return reject(state, *order_id, e);
    }

    let fs = charge_split(ctx.legacy_supply_floor_bps, *fee);
    let ((order_updates, asset_updates, account_updates), archive_rec) =
        stage.into_deltas_with_archive();
    let mut records = vec![WalRecord::UpsertOrderBook {
        tx_id: *order_id,
        order_updates,
        asset_updates,
        account_updates,
        fee_burned: fs.burned,
    }];
    records.extend(archive_rec);
    Change::receipt(records, Some(fs), *order_id, Amount::ZERO, summary_msg)
}

/// `CancelOrder`: closes the maker's resting order and refunds what it still holds in escrow,
/// without state-hygiene retention (kept for direct callers without a [`Ctx`]).
pub fn cancel(chain: &ChainDomain, req: &NodeRpcRequest, state: &LedgerState) -> Outcome {
    cancel_inner(chain, req, state, StateHygieneRules::OFF, 0)
}

/// `CancelOrder` under `ctx`: closes the maker's resting order, retains
/// `early_cancel_retention_bps` of any locked order storage bond (`SR-19`) split via
/// [`charge_split`], and refunds the remaining escrow to the maker's Account.
pub fn cancel_with_ctx(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    cancel_inner(
        chain,
        req,
        state,
        ctx.state_hygiene,
        ctx.legacy_supply_floor_bps,
    )
}

fn cancel_inner(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    state_hygiene: StateHygieneRules,
    legacy_supply_floor_bps: u16,
) -> Outcome {
    let NodeRpcRequest::CancelOrder {
        order_id,
        maker,
        maker_pubkey,
        signature_bytes,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    let Some(existing) = state.book_orders.get(order_id).cloned() else {
        return reject(state, *order_id, "order not found");
    };
    if existing.closed {
        return unchanged(state, *order_id, Amount::ZERO, "order already closed");
    }
    let digest = order_cancel_digest(chain, maker, order_id);
    if existing.maker != *maker
        || !verify_lane_sig_in(state, maker_pubkey, maker, &digest, signature_bytes)
    {
        return reject(state, *order_id, "invalid cancel signature");
    }
    let locked_bond_bits = if existing.is_sell_asset {
        existing.escrowed_xcr.bits()
    } else {
        let quote_bits =
            checked_quote_bits_u128(existing.remaining_units, existing.price_bits_per_unit)
                .unwrap_or(0);
        existing.escrowed_xcr.bits().saturating_sub(quote_bits)
    };
    // Compute retention strictly against the bond actually locked with this order, not the current
    // `state_hygiene.order_storage_bond_bits` (which may have changed after the order was placed).
    let retention_bits = if state_hygiene.is_enabled()
        && locked_bond_bits > 0
        && state_hygiene.early_cancel_retention_bps > 0
    {
        locked_bond_bits.saturating_mul(u128::from(state_hygiene.early_cancel_retention_bps))
            / 10_000
    } else {
        0
    }
    .min(locked_bond_bits)
    .min(existing.escrowed_xcr.bits());
    let retention = Amount::from_bits(retention_bits);
    let refund = existing
        .escrowed_xcr
        .checked_sub(retention)
        .unwrap_or(Amount::ZERO);

    let mut stage = StagedLedger::new(state);
    if existing.is_sell_asset
        && let Err(e) = stage.credit_asset(maker, &existing.asset_id, existing.remaining_units)
    {
        return reject(state, *order_id, e);
    }
    if let Err(e) = stage.credit_xcr(maker, refund) {
        return reject(state, *order_id, e);
    }
    if let Some((bond_owner, state_bond_bits)) = state.locked_state_bond_with_owner(order_id) {
        if let Err(e) = stage.credit_xcr(&bond_owner, Amount::from_bits(state_bond_bits)) {
            return reject(state, *order_id, e);
        }
        stage.released_state_bonds.push((*order_id, bond_owner));
    }
    let mut closed_ord = existing;
    closed_ord.closed = true;
    closed_ord.remaining_units = 0;
    closed_ord.escrowed_xcr = Amount::ZERO;
    stage.orders.insert(*order_id, closed_ord);
    let retention_split =
        (!retention.is_zero()).then(|| charge_split(legacy_supply_floor_bps, retention));
    let fee_burned = retention_split.map_or(Amount::ZERO, |fs| fs.burned);
    let cancel_tx = xcr_crypto::domain_hash("XCR.ORDER_BOOK.CANCEL_TX.V1", &[order_id.as_bytes()]);
    let ((order_updates, asset_updates, account_updates), archive_rec) =
        stage.into_deltas_with_archive();
    let mut records = vec![WalRecord::UpsertOrderBook {
        tx_id: cancel_tx,
        order_updates,
        asset_updates,
        account_updates,
        fee_burned,
    }];
    records.extend(archive_rec);
    Change::receipt(
        records,
        retention_split,
        *order_id,
        Amount::ZERO,
        "resting order cancelled and escrow refunded in 1-RTT",
    )
}

/// `GetOrderBook`: up to 32 open orders, of one asset or of all.
pub fn book(req: &NodeRpcRequest, state: &LedgerState) -> Outcome {
    let NodeRpcRequest::GetOrderBook { asset_id } = req else {
        unreachable!("dispatched by request type")
    };
    let orders = state
        .book_orders
        .values()
        .filter(|o| !o.closed && o.remaining_units > 0 && asset_id.is_none_or(|a| o.asset_id == a))
        .take(32)
        .map(|o| {
            (
                o.order_id,
                o.maker,
                o.asset_id,
                o.is_sell_asset,
                o.remaining_units,
                o.price_bits_per_unit,
                o.escrowed_xcr,
            )
        })
        .collect();
    Outcome::Answer(NodeRpcResponse::OrderBookSnapshot { orders })
}

/// Encodes a [`BatchAuctionOrder`] canonically for [`CommitRevealOrderPool`] commit-reveal
/// hashing (`order_id(32) || owner(32) || is_bid(1) || limit_price(16) || units(16) || fee(16)`).
pub fn encode_batch_auction_order(order: &BatchAuctionOrder) -> [u8; 113] {
    let mut out = [0u8; 113];
    out[0..32].copy_from_slice(order.order_id.as_bytes());
    out[32..64].copy_from_slice(order.owner.as_bytes());
    out[64] = u8::from(order.is_bid);
    out[65..81].copy_from_slice(&order.limit_price_bits.to_le_bytes());
    out[81..97].copy_from_slice(&order.units.to_le_bytes());
    out[97..113].copy_from_slice(&order.fee_bits.to_le_bytes());
    out
}

/// A cryptographically authenticated [`BatchAuctionOrder`] paired with the owner's public key
/// and signature over [`batch_auction_order_digest`] (`A3-HIGH-11`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedBatchAuctionOrder {
    pub order: BatchAuctionOrder,
    pub owner_pubkey: PublicKey,
    pub signature_bytes: Vec<u8>,
}

/// Canonical chain-bound signing digest for a [`SignedBatchAuctionOrder`] (`A3-HIGH-11`).
pub fn batch_auction_order_digest(
    chain: &ChainDomain,
    asset_id: &Hash32,
    auction_id: &Hash32,
    order: &BatchAuctionOrder,
) -> Hash32 {
    let encoded = encode_batch_auction_order(order);
    chain_domain_hash(
        "XCR.DEX.EPOCH_ORDER.V1",
        chain,
        &[
            b"BATCH_AUCTION_ORDER",
            asset_id.as_bytes(),
            auction_id.as_bytes(),
            &encoded,
        ],
    )
}

/// Verifies a [`SignedBatchAuctionOrder`]'s owner authorization, agile signature, and minimum
/// fee floor (`order.fee_bits >= ctx.min_fee.bits()`, `A3-HIGH-11`).
pub fn verify_signed_batch_auction_order(
    chain: &ChainDomain,
    asset_id: &Hash32,
    auction_id: &Hash32,
    signed: &SignedBatchAuctionOrder,
    state: &LedgerState,
    ctx: &Ctx,
) -> bool {
    if signed.order.fee_bits < ctx.min_fee.bits() {
        return false;
    }
    if !may_act(state, &signed.order.owner, &signed.owner_pubkey) {
        return false;
    }
    let digest = batch_auction_order_digest(chain, asset_id, auction_id, &signed.order);
    verify_agile_signature_bytes(
        &signed.owner_pubkey,
        digest.as_bytes(),
        &signed.signature_bytes,
        None,
        None,
    )
    .is_ok()
}

/// Deterministically clears and settles a uniform-price epoch batch auction over `orders` for
/// `asset_id` using [`clear_uniform_price_batch_auction`] with overflow-safe `u128` notional
/// settlement (`[H-07]`, `[E-07]`, `A3-HIGH-11`).
///
/// **Griefing resistance (`A3-HIGH-11`):** Malformed, overflowing, duplicate, or insolvent
/// individual orders are iteratively excluded so a single griefing order can NEVER abort honest
/// traders' epoch batch auction.
pub fn execute_batch_auction_clear(
    asset_id: &Hash32,
    auction_id: Hash32,
    orders: &[BatchAuctionOrder],
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    if state.spent_nullifiers.contains(&auction_id) {
        return unchanged(
            state,
            auction_id,
            Amount::ZERO,
            "batch auction already cleared",
        );
    }
    if !state.tokens.contains_key(asset_id) {
        return reject(state, auction_id, "unknown asset for batch auction");
    }

    // 1. Pre-filter structurally invalid, overflowing, duplicate, or insolvent individual orders
    //    BEFORE `clear_uniform_price_batch_auction` (`A3-HIGH-11`, `RA3-HIGH-07`).
    //    - Bids MUST satisfy `account.balance >= ord.fee_bits + ord.units * ord.limit_price_bits`
    //      (plus `daily_limit` via `debit_balance_checked`).
    //    - Asks MUST satisfy `asset_balance >= ord.units` (and cover `ord.fee_bits`).
    let mut seen_ids: BTreeSet<Hash32> = BTreeSet::new();
    let mut eligible: Vec<BatchAuctionOrder> = Vec::with_capacity(orders.len());
    let mut skipped_any = false;
    for &ord in orders {
        let Ok(units_u64) = u64::try_from(ord.units) else {
            skipped_any = true;
            continue;
        };
        let Some(max_notional) = ord.units.checked_mul(ord.limit_price_bits) else {
            skipped_any = true;
            continue;
        };
        if ord.units == 0 || ord.limit_price_bits == 0 || !seen_ids.insert(ord.order_id) {
            skipped_any = true;
            continue;
        }
        let solvent = if ord.is_bid {
            let Some(total_bid_debit) = max_notional.checked_add(ord.fee_bits) else {
                skipped_any = true;
                continue;
            };
            debit_balance_checked(state, &ord.owner, Amount::from_bits(total_bid_debit)).is_ok()
        } else {
            let fee_ok = if ord.fee_bits > 0 {
                debit_balance_checked(state, &ord.owner, Amount::from_bits(ord.fee_bits)).is_ok()
            } else {
                true
            };
            let has_account =
                state.accounts.contains_key(&ord.owner) || state.is_archived(&ord.owner);
            let tok_bal = state
                .asset_balances
                .get(&(ord.owner, *asset_id))
                .copied()
                .unwrap_or(0);
            fee_ok && has_account && tok_bal >= units_u64
        };
        if !solvent {
            skipped_any = true;
            continue;
        }
        eligible.push(ord);
    }

    // `RA3-HIGH-07`: Cap `eligible` strictly to `MAX_BATCH_AUCTION_ORDERS_PER_POOL_EPOCH` sorted
    // deterministically by descending `fee_bits` (tie-breaking on `order_id`) so excess spam
    // orders can never abort honest clearing.
    if eligible.len() > MAX_BATCH_AUCTION_ORDERS_PER_POOL_EPOCH {
        eligible.sort_by(|a, b| {
            b.fee_bits
                .cmp(&a.fee_bits)
                .then_with(|| a.order_id.as_bytes().cmp(b.order_id.as_bytes()))
        });
        eligible.truncate(MAX_BATCH_AUCTION_ORDERS_PER_POOL_EPOCH);
        skipped_any = true;
    }

    // 2. Iteratively clear and simulate settlement; eject any insolvent/daily-limit-exceeding
    //    individual orders and re-clear the remaining honest book!
    let max_rounds = eligible.len().saturating_add(1);
    for _ in 0..max_rounds {
        let cleared = match clear_uniform_price_batch_auction(&eligible) {
            Ok(res) => res,
            Err(err) => return reject(state, auction_id, err),
        };
        if cleared.total_matched_units == 0 || cleared.fills.is_empty() {
            if skipped_any {
                return reject(
                    state,
                    auction_id,
                    "batch auction had no valid crossing orders after skipping invalid/insolvent orders",
                );
            }
            return unchanged(
                state,
                auction_id,
                Amount::ZERO,
                "batch auction cleared with zero crossing volume",
            );
        }

        let order_fees: BTreeMap<Hash32, u128> =
            eligible.iter().map(|o| (o.order_id, o.fee_bits)).collect();
        let mut stage = StagedLedger::new(state);
        let mut touched_owners: BTreeMap<Address, Amount> = BTreeMap::new();
        let mut owner_order_ids: BTreeMap<Address, Vec<Hash32>> = BTreeMap::new();
        let mut offenders: BTreeSet<Hash32> = BTreeSet::new();
        let mut total_fee_bits: u128 = 0;

        for fill in &cleared.fills {
            owner_order_ids
                .entry(fill.owner)
                .or_default()
                .push(fill.order_id);
            let Ok(filled_u64) = u64::try_from(fill.filled_units) else {
                offenders.insert(fill.order_id);
                continue;
            };
            let Some(notional_bits) = fill.checked_notional_bits() else {
                offenders.insert(fill.order_id);
                continue;
            };
            let fee_bits = order_fees.get(&fill.order_id).copied().unwrap_or(0);
            let Some(next_total_fee) = total_fee_bits.checked_add(fee_bits) else {
                offenders.insert(fill.order_id);
                continue;
            };
            total_fee_bits = next_total_fee;

            if let Some(init_bal) = state.accounts.get(&fill.owner).map(|a| a.state.balance) {
                touched_owners.entry(fill.owner).or_insert(init_bal);
            }
            if fee_bits > 0
                && stage
                    .debit_xcr(&fill.owner, Amount::from_bits(fee_bits))
                    .is_err()
            {
                offenders.insert(fill.order_id);
                continue;
            }
            if fill.is_bid {
                if !stage.account_exists(&fill.owner)
                    || stage
                        .debit_xcr(&fill.owner, Amount::from_bits(notional_bits))
                        .is_err()
                    || stage
                        .credit_asset(&fill.owner, asset_id, filled_u64)
                        .is_err()
                {
                    offenders.insert(fill.order_id);
                    continue;
                }
            } else if stage
                .debit_asset(&fill.owner, asset_id, filled_u64)
                .is_err()
                || stage
                    .credit_xcr(&fill.owner, Amount::from_bits(notional_bits))
                    .is_err()
            {
                offenders.insert(fill.order_id);
                continue;
            }
        }

        // Enforce account daily_limit on every net-XCR-debited participant.
        for (owner, init_bal) in touched_owners {
            let final_bal = stage.account_bal(&owner).unwrap_or(Amount::ZERO);
            if let Some(net_debit) = init_bal.checked_sub(final_bal)
                && !net_debit.is_zero()
                && debit_balance_checked(state, &owner, net_debit).is_err()
                && let Some(oids) = owner_order_ids.get(&owner)
            {
                offenders.extend(oids.iter().copied());
            }
        }

        if offenders.is_empty() {
            let total_notional_bits = match cleared.total_notional_bits() {
                Some(v) => v,
                None => return reject(state, auction_id, "batch auction total notional overflow"),
            };
            let fee_split = (total_fee_bits > 0).then(|| {
                charge_split(
                    ctx.legacy_supply_floor_bps,
                    Amount::from_bits(total_fee_bits),
                )
            });
            let ((order_updates, asset_updates, account_updates), archive_rec) =
                stage.into_deltas_with_archive();
            let mut records = vec![WalRecord::UpsertOrderBook {
                tx_id: auction_id,
                order_updates,
                asset_updates,
                account_updates,
                fee_burned: fee_split.map_or(Amount::ZERO, |fs| fs.burned),
            }];
            records.extend(archive_rec);
            return Change::receipt(
                records,
                fee_split,
                auction_id,
                Amount::from_bits(total_notional_bits),
                format!(
                    "batch auction cleared {} units @ {} bits/unit ({} fills)",
                    cleared.total_matched_units,
                    cleared.clearing_price_bits,
                    cleared.fills.len()
                ),
            );
        }

        eligible.retain(|o| !offenders.contains(&o.order_id));
        skipped_any = true;
    }

    reject(
        state,
        auction_id,
        "batch auction could not converge after skipping insolvent orders",
    )
}

/// Clears a batch auction over cryptographically signed orders, enforcing owner authorization,
/// agile signatures, and `order.fee_bits >= ctx.min_fee.bits()` on every participating order
/// (`A3-HIGH-11`). Invalidly signed or underpaid orders are skipped without aborting honest
/// signed orders.
pub fn execute_signed_batch_auction_clear(
    chain: &ChainDomain,
    asset_id: &Hash32,
    auction_id: Hash32,
    signed_orders: &[SignedBatchAuctionOrder],
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    let mut verified: Vec<BatchAuctionOrder> = Vec::with_capacity(signed_orders.len());
    let mut skipped_auth = false;
    for s in signed_orders {
        if verify_signed_batch_auction_order(chain, asset_id, &auction_id, s, state, ctx) {
            verified.push(s.order);
        } else {
            skipped_auth = true;
        }
    }
    if verified.is_empty() && skipped_auth {
        return reject(
            state,
            auction_id,
            "all batch auction orders failed signature or minimum fee validation",
        );
    }
    execute_batch_auction_clear(asset_id, auction_id, &verified, state, ctx)
}

/// Pure non-mutating check verifying a single Phase-2 commit-reveal entry against `pool`
/// without removing or mutating any pending commit (`A3-HIGH-11`, `RA3-HIGH-07`), enforcing
/// `commit.sender == *expected_owner` so one account cannot reveal an order attributed to another.
fn verify_commit_reveal_non_mutating(
    pool: &CommitRevealOrderPool,
    commit_id: &Hash32,
    expected_owner: &Address,
    encoded: &[u8],
    salt: &[u8; 32],
    reveal_wave: u64,
) -> bool {
    let Some(commit) = pool.get(commit_id) else {
        return false;
    };
    if commit.sender != *expected_owner {
        return false;
    }
    let min_wave = commit.commit_wave.saturating_add(1);
    let max_wave = commit
        .commit_wave
        .saturating_add(COMMIT_REVEAL_EXPIRY_WAVES);
    if reveal_wave < min_wave || reveal_wave > max_wave {
        return false;
    }
    compute_commit_ciphertext_hash(salt, encoded) == commit.ciphertext_hash
}

/// Verifies revealed orders against a [`CommitRevealOrderPool`] at `reveal_wave` non-mutatingly
/// first, skipping individual malformed/griefing reveals without mutating `pool`, clears the
/// surviving honest batch via [`execute_batch_auction_clear`], and consumes ONLY accepted commits
/// from `pool` once settlement succeeds (`[E-07]`, `A3-HIGH-11`).
pub fn execute_commit_reveal_batch_auction(
    pool: &mut CommitRevealOrderPool,
    reveal_wave: u64,
    asset_id: &Hash32,
    auction_id: Hash32,
    reveals: &[(Hash32, BatchAuctionOrder, [u8; 32])],
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    let mut seen_commits: BTreeSet<Hash32> = BTreeSet::new();
    let mut accepted_indices: Vec<usize> = Vec::with_capacity(reveals.len());
    let mut verified_orders: Vec<BatchAuctionOrder> = Vec::with_capacity(reveals.len());

    // Non-mutating validation pass: never mutates `pool` during validation!
    for (idx, (commit_id, order, salt)) in reveals.iter().enumerate() {
        if !seen_commits.insert(*commit_id) {
            continue;
        }
        let encoded = encode_batch_auction_order(order);
        if verify_commit_reveal_non_mutating(
            pool,
            commit_id,
            &order.owner,
            &encoded,
            salt,
            reveal_wave,
        ) {
            accepted_indices.push(idx);
            verified_orders.push(*order);
        }
    }
    if verified_orders.is_empty() {
        return reject(
            state,
            auction_id,
            "commit-reveal batch auction reveal verification failed",
        );
    }

    let outcome = execute_batch_auction_clear(asset_id, auction_id, &verified_orders, state, ctx);
    if matches!(outcome, Outcome::Write(_)) {
        for idx in accepted_indices {
            let (commit_id, order, salt) = &reveals[idx];
            let encoded = encode_batch_auction_order(order);
            let _ = pool.reveal_and_verify(commit_id, &encoded, salt, reveal_wave);
        }
    }
    outcome
}

/// Signed commit-reveal batch auction combining non-mutating reveal checks, order signature +
/// minimum-fee enforcement, and griefing-resistant batch clearing (`A3-HIGH-11`).
#[allow(clippy::too_many_arguments)]
pub fn execute_signed_commit_reveal_batch_auction(
    chain: &ChainDomain,
    pool: &mut CommitRevealOrderPool,
    reveal_wave: u64,
    asset_id: &Hash32,
    auction_id: Hash32,
    reveals: &[(Hash32, SignedBatchAuctionOrder, [u8; 32])],
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    let mut seen_commits: BTreeSet<Hash32> = BTreeSet::new();
    let mut accepted_indices: Vec<usize> = Vec::with_capacity(reveals.len());
    let mut verified_orders: Vec<BatchAuctionOrder> = Vec::with_capacity(reveals.len());

    for (idx, (commit_id, signed, salt)) in reveals.iter().enumerate() {
        if !seen_commits.insert(*commit_id) {
            continue;
        }
        if !verify_signed_batch_auction_order(chain, asset_id, &auction_id, signed, state, ctx) {
            continue;
        }
        let encoded = encode_batch_auction_order(&signed.order);
        if verify_commit_reveal_non_mutating(
            pool,
            commit_id,
            &signed.order.owner,
            &encoded,
            salt,
            reveal_wave,
        ) {
            accepted_indices.push(idx);
            verified_orders.push(signed.order);
        }
    }
    if verified_orders.is_empty() {
        return reject(
            state,
            auction_id,
            "signed commit-reveal batch auction had no valid reveals",
        );
    }

    let outcome = execute_batch_auction_clear(asset_id, auction_id, &verified_orders, state, ctx);
    if matches!(outcome, Outcome::Write(_)) {
        for idx in accepted_indices {
            let (commit_id, signed, salt) = &reveals[idx];
            let encoded = encode_batch_auction_order(&signed.order);
            let _ = pool.reveal_and_verify(commit_id, &encoded, salt, reveal_wave);
        }
    }
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_consensus::{NetworkProfile, RuleSchedule};
    use xcr_contracts::keys::account_keypair;
    use xcr_contracts::order_book::sign_order_cancel;
    use xcr_primitives::{AccountState, EpochId, Hash32};
    use xcr_state::StoredToken;

    #[test]
    fn early_cancel_bond_retention_conserves_every_bit_for_asks_and_bids() {
        let seed = [0x37; 32];
        let asset = Hash32::from_bytes([0xCC; 32]);
        let initial_xcr = Amount::from_credits(10).unwrap();

        for legacy_supply_floor_bps in [0u16, 5_000u16] {
            for is_sell_asset in [true, false] {
                let chain = NetworkProfile::Mainnet.chain_domain();
                let schedule = RuleSchedule::for_network(NetworkProfile::Mainnet);
                let ctx = Ctx {
                    legacy_supply_floor_bps,
                    ..Ctx::new(schedule.rules_at(EpochId(0)), 1_900_000_000)
                };
                let kp = account_keypair(&seed);
                let maker = kp.address();

                let mut state = LedgerState::new();
                state.circulating_supply = initial_xcr;
                state.apply_in_memory(
                    WalRecord::UpsertAccount {
                        address: maker,
                        public_key: kp.public_key(),
                        state: AccountState::new(initial_xcr, initial_xcr),
                    },
                    true,
                );
                state.apply_in_memory(
                    WalRecord::UpsertToken {
                        tx_id: Hash32::from_bytes([0xCD; 32]),
                        asset: Some(StoredToken {
                            asset_id: asset,
                            issuer: maker,
                            ticker: "UNIT".to_owned(),
                            total_supply: 500,
                            decimals: 0,
                        }),
                        balance_updates: vec![(maker, asset, 500)],
                        account_updates: Vec::new(),
                        fee_burned: Amount::ZERO,
                    },
                    true,
                );

                let fee = crate::test_fee(&ctx);
                let ord = LimitOrder::sign_new(
                    &chain,
                    &seed,
                    asset,
                    is_sell_asset,
                    25,
                    2_000,
                    false,
                    fee,
                    [0x19; 16],
                )
                .unwrap();
                let place_req = NodeRpcRequest::PlaceOrder {
                    order_id: ord.order_id,
                    maker: ord.maker,
                    maker_pubkey: ord.maker_pubkey,
                    asset_id: ord.asset_id,
                    is_sell_asset: ord.is_sell_asset,
                    asset_units: ord.asset_units,
                    price_bits_per_unit: ord.price_bits_per_unit,
                    immediate_or_cancel: ord.immediate_or_cancel,
                    fee: ord.fee,
                    salt: ord.salt,
                    signature_bytes: ord.signature_bytes,
                };
                let Some(Outcome::Write(place_change)) =
                    crate::execute(&chain, &place_req, &state, &ctx)
                else {
                    panic!("expected resting order write");
                };
                let mut unsettled_bits: u128 =
                    place_change.fees.iter().map(|f| f.unburned().bits()).sum();
                for rec in place_change.records {
                    state.apply_in_memory(rec, true);
                }

                let expected_escrow = if is_sell_asset {
                    ctx.state_hygiene.order_storage_bond_bits
                } else {
                    25 * 2_000 + ctx.state_hygiene.order_storage_bond_bits
                };
                assert_eq!(
                    state.book_orders[&ord.order_id].escrowed_xcr.bits(),
                    expected_escrow
                );

                let (cancel_maker, cancel_pk, cancel_sig) =
                    sign_order_cancel(&chain, &seed, &ord.order_id);
                let cancel_req = NodeRpcRequest::CancelOrder {
                    order_id: ord.order_id,
                    maker: cancel_maker,
                    maker_pubkey: cancel_pk,
                    signature_bytes: cancel_sig,
                };
                let Some(Outcome::Write(cancel_change)) =
                    crate::execute(&chain, &cancel_req, &state, &ctx)
                else {
                    panic!("expected cancel write");
                };

                // 1% of the locked storage bond retained via charge_split.
                let expected_retention =
                    Amount::from_bits(ctx.state_hygiene.order_storage_bond_bits / 100);
                let expected_split = charge_split(legacy_supply_floor_bps, expected_retention);
                assert_eq!(cancel_change.fees, vec![expected_split]);
                let [WalRecord::UpsertOrderBook { fee_burned, .. }] =
                    cancel_change.records.as_slice()
                else {
                    panic!("expected single UpsertOrderBook record");
                };
                assert_eq!(*fee_burned, expected_split.burned);

                unsettled_bits += cancel_change
                    .fees
                    .iter()
                    .map(|f| f.unburned().bits())
                    .sum::<u128>();
                for rec in cancel_change.records {
                    state.apply_in_memory(rec, true);
                }

                assert!(!state.book_orders.contains_key(&ord.order_id));
                assert_eq!(state.locked_contracts_total_bits, 0);
                assert_eq!(state.asset_balances[&(maker, asset)], 500);

                let final_account_bits = state.accounts[&maker].state.balance.bits();
                let burned_bits = state.total_burned.bits();
                assert_eq!(
                    final_account_bits,
                    initial_xcr.bits() - fee.bits() - expected_retention.bits()
                );
                assert_eq!(
                    final_account_bits + burned_bits + unsettled_bits,
                    initial_xcr.bits(),
                    "every bit of Pocket balance + burned fees + unsettled fees must equal initial XCR"
                );
            }
        }
    }

    #[test]
    fn a3_high_11_batch_auction_skips_griefer_keeps_pool_unmutated_and_enforces_signed_fees() {
        use xcr_consensus::{EncryptedOrderCommit, MIN_COMMIT_REVEAL_BOND_BITS};
        use xcr_crypto::sign_agile_envelope;

        let chain = NetworkProfile::LocalDevnet.chain_domain();
        let schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let ctx = Ctx::new(schedule.rules_at(EpochId(0)), 1_900_000_000);
        let mut state = LedgerState::new();

        let mut buyer = account_keypair(&[0xB1; 32]);
        let mut seller = account_keypair(&[0xB2; 32]);
        let mut griefer = account_keypair(&[0xB3; 32]);
        let bal = Amount::from_credits(100).unwrap();
        for (kp, b) in [
            (&buyer, bal),
            (&seller, bal),
            (&griefer, Amount::from_bits(10)), // insolvent griefer!
        ] {
            state.apply_in_memory(
                WalRecord::UpsertAccount {
                    address: kp.address(),
                    public_key: kp.public_key(),
                    state: AccountState::new(b, b),
                },
                true,
            );
        }

        let asset = Hash32([0xD1; 32]);
        state.apply_in_memory(
            WalRecord::UpsertToken {
                tx_id: Hash32([0xD2; 32]),
                asset: Some(StoredToken {
                    asset_id: asset,
                    issuer: seller.address(),
                    ticker: "BCH".to_owned(),
                    total_supply: 1_000,
                    decimals: 0,
                }),
                balance_updates: vec![(seller.address(), asset, 1_000)],
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );

        let min_fee = ctx.min_fee.bits();
        let auction_id = Hash32([0xD3; 32]);
        let honest_bid = BatchAuctionOrder {
            order_id: Hash32([0x01; 32]),
            owner: buyer.address(),
            is_bid: true,
            limit_price_bits: 2_000,
            units: 50,
            fee_bits: min_fee,
        };
        let honest_ask = BatchAuctionOrder {
            order_id: Hash32([0x02; 32]),
            owner: seller.address(),
            is_bid: false,
            limit_price_bits: 1_000,
            units: 50,
            fee_bits: min_fee,
        };
        let grief_bid = BatchAuctionOrder {
            order_id: Hash32([0x03; 32]),
            owner: griefer.address(),
            is_bid: true,
            limit_price_bits: 5_000,
            units: 50, // wants 250_000 bits but only holds 10 bits!
            fee_bits: min_fee,
        };
        let underpaid_bid = BatchAuctionOrder {
            order_id: Hash32([0x04; 32]),
            owner: buyer.address(),
            is_bid: true,
            limit_price_bits: 3_000,
            units: 10,
            fee_bits: 0, // below ctx.min_fee!
        };

        let sign_ord = |kp: &mut xcr_crypto::Keypair, ord: BatchAuctionOrder| {
            let d = batch_auction_order_digest(&chain, &asset, &auction_id, &ord);
            SignedBatchAuctionOrder {
                order: ord,
                owner_pubkey: kp.public_key(),
                signature_bytes: sign_agile_envelope(kp, d.as_bytes()).unwrap(),
            }
        };
        let s_bid = sign_ord(&mut buyer, honest_bid);
        let s_ask = sign_ord(&mut seller, honest_ask);
        let s_grief = sign_ord(&mut griefer, grief_bid);
        let s_underpaid = sign_ord(&mut buyer, underpaid_bid);
        let mut s_forged = sign_ord(&mut griefer, honest_bid);
        s_forged.owner_pubkey = buyer.public_key(); // wrong signature!

        // Commit-reveal pool: submit commits for honest bid + ask at wave 10.
        let mut pool = CommitRevealOrderPool::new();
        let salt_b = [0x11; 32];
        let salt_a = [0x22; 32];
        let salt_g = [0x33; 32];
        let cid_b = Hash32([0xC1; 32]);
        let cid_a = Hash32([0xC2; 32]);
        let cid_g = Hash32([0xC3; 32]);
        for (cid, ord, salt) in [
            (cid_b, honest_bid, salt_b),
            (cid_a, honest_ask, salt_a),
            (cid_g, grief_bid, salt_g),
        ] {
            let enc = encode_batch_auction_order(&ord);
            pool.submit_commit(EncryptedOrderCommit {
                commit_id: cid,
                sender: ord.owner,
                commit_wave: 10,
                ciphertext_hash: compute_commit_ciphertext_hash(&salt, &enc),
                bond_bits: MIN_COMMIT_REVEAL_BOND_BITS,
            })
            .unwrap();
        }

        // 1. Failed reveal (too early at wave 10) MUST NOT mutate `pool`!
        let early = execute_signed_commit_reveal_batch_auction(
            &chain,
            &mut pool,
            10,
            &asset,
            auction_id,
            &[
                (cid_b, s_bid.clone(), salt_b),
                (cid_a, s_ask.clone(), salt_a),
            ],
            &state,
            &ctx,
        );
        assert!(matches!(
            early,
            Outcome::Answer(NodeRpcResponse::ContractReceipt {
                accepted: false,
                ..
            })
        ));
        assert_eq!(
            pool.pending_count(),
            3,
            "pool must remain unmutated on failure"
        );

        // 2. At wave 11, mix honest orders with insolvent griefer, bad reveal salt, underpaid order,
        //    and forged signature -> honest traders STILL clear cleanly at midpoint 1_500 bits/unit!
        let Outcome::Write(ch) = execute_signed_commit_reveal_batch_auction(
            &chain,
            &mut pool,
            11,
            &asset,
            auction_id,
            &[
                (cid_g, s_grief, salt_g),
                (Hash32([0xC9; 32]), s_underpaid, [0x99; 32]),
                (Hash32([0xCA; 32]), s_forged, [0x98; 32]),
                (cid_b, s_bid, salt_b),
                (cid_a, s_ask, salt_a),
            ],
            &state,
            &ctx,
        ) else {
            panic!("griefing orders must be skipped so honest traders clear cleanly");
        };
        for r in ch.records {
            state.apply_in_memory(r, true);
        }
        assert_eq!(state.asset_balances[&(buyer.address(), asset)], 50);
        assert_eq!(state.asset_balances[&(seller.address(), asset)], 950);
        // Honest commits consumed cleanly; griefer did not abort the epoch auction.
        assert!(pool.get(&cid_b).is_none());
        assert!(pool.get(&cid_a).is_none());
    }

    #[test]
    fn ra3_high07_insolvent_u64_max_orders_and_mismatched_commit_sender_cannot_halt_clearing() {
        use alloc::string::ToString;
        use xcr_consensus::{
            EncryptedOrderCommit, MIN_COMMIT_REVEAL_BOND_BITS, NetworkProfile, RuleSchedule,
        };
        use xcr_contracts::keys::account_keypair;
        use xcr_primitives::{AccountState, EpochId};
        use xcr_state::StoredToken;

        let schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let ctx = Ctx::new(schedule.rules_at(EpochId(0)), 1_900_000_000);

        let buyer = account_keypair(&[0xB1; 32]);
        let seller = account_keypair(&[0xB2; 32]);
        let attacker = account_keypair(&[0xB3; 32]);
        let asset = Hash32([0xB4; 32]);

        let mut state = LedgerState::new();
        let bal = Amount::from_credits(100).unwrap();
        for kp in [&buyer, &seller, &attacker] {
            state.apply_in_memory(
                WalRecord::UpsertAccount {
                    address: kp.address(),
                    public_key: kp.public_key(),
                    state: AccountState::new(bal, bal),
                },
                true,
            );
        }
        state.apply_in_memory(
            WalRecord::UpsertToken {
                tx_id: Hash32([0xB5; 32]),
                asset: Some(StoredToken {
                    asset_id: asset,
                    issuer: seller.address(),
                    ticker: "RA3".to_string(),
                    total_supply: 1_001,
                    decimals: 0,
                }),
                // Attacker holds ONLY 1 token, yet tries to submit 4 insolvent `u64::MAX` asks!
                balance_updates: vec![
                    (seller.address(), asset, 1_000),
                    (attacker.address(), asset, 1),
                ],
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );

        let mut orders: Vec<BatchAuctionOrder> = (0u8..4)
            .map(|i| BatchAuctionOrder {
                order_id: Hash32([0xE0 + i; 32]),
                owner: attacker.address(),
                is_bid: false,
                limit_price_bits: 1,
                units: u128::from(u64::MAX),
                fee_bits: ctx.min_fee.bits(),
            })
            .collect();
        // Also add an insolvent huge bid from attacker (`units * limit_price > balance`).
        orders.push(BatchAuctionOrder {
            order_id: Hash32([0xE9; 32]),
            owner: attacker.address(),
            is_bid: true,
            limit_price_bits: 1_000_000,
            units: u128::from(u64::MAX),
            fee_bits: ctx.min_fee.bits(),
        });
        // Add honest crossing bid + ask.
        let honest_bid = BatchAuctionOrder {
            order_id: Hash32([0x01; 32]),
            owner: buyer.address(),
            is_bid: true,
            limit_price_bits: 2_000,
            units: 25,
            fee_bits: ctx.min_fee.bits(),
        };
        let honest_ask = BatchAuctionOrder {
            order_id: Hash32([0x02; 32]),
            owner: seller.address(),
            is_bid: false,
            limit_price_bits: 1_000,
            units: 25,
            fee_bits: ctx.min_fee.bits(),
        };
        orders.push(honest_bid);
        orders.push(honest_ask);

        // 1. Honest traders clear cleanly without u128 overflow or DoS!
        let Outcome::Write(ch) =
            execute_batch_auction_clear(&asset, Hash32([0xFA; 32]), &orders, &state, &ctx)
        else {
            panic!(
                "insolvent u64::MAX orders must be pre-filtered without halting honest clearing"
            );
        };
        for r in ch.records {
            state.apply_in_memory(r, true);
        }
        assert_eq!(state.asset_balances[&(buyer.address(), asset)], 25);
        assert_eq!(state.asset_balances[&(seller.address(), asset)], 975);
        assert_eq!(state.asset_balances[&(attacker.address(), asset)], 1);

        // 2. Spoofed commit (`commit.sender == attacker` but `order.owner == buyer`) MUST be
        //    rejected by `verify_commit_reveal_non_mutating`!
        let mut pool = CommitRevealOrderPool::new();
        let spoof_cid = Hash32([0xF1; 32]);
        let spoof_salt = [0x44; 32];
        let enc_buyer_ord = encode_batch_auction_order(&honest_bid);
        pool.submit_commit(EncryptedOrderCommit {
            commit_id: spoof_cid,
            sender: attacker.address(), // mismatched sender!
            commit_wave: 10,
            ciphertext_hash: compute_commit_ciphertext_hash(&spoof_salt, &enc_buyer_ord),
            bond_bits: MIN_COMMIT_REVEAL_BOND_BITS,
        })
        .unwrap();
        assert!(!verify_commit_reveal_non_mutating(
            &pool,
            &spoof_cid,
            &honest_bid.owner,
            &enc_buyer_ord,
            &spoof_salt,
            11,
        ));
    }
}
