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

use alloc::format;
use alloc::vec;
use xcr_consensus::StateHygieneRules;
use xcr_contracts::lanes::verify_lane_sig_in;
use xcr_contracts::order_book::{LimitOrder, order_cancel_digest};
use xcr_primitives::{Amount, ChainDomain};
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
}
