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

//! Multidimensional fee & exact locked state-bond accounting (`[C-01]`).
//!
//! Wires [`MultidimensionalFeeMarket`] and [`TxResourceUsage::with_locked_bond_bits`] to
//! [`LedgerState::state_bond_locks`] (`WalRecord::SetStateBondLock`,
//! [`LedgerState::lock_state_bond_mem`], [`LedgerState::release_state_bond_mem`]) so deleting a
//! state object refunds **strictly** the exact bits originally locked on creation — never the
//! floating current `state_bond_bits_per_entry` — eliminating floating-bond arbitrage minting.

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

use xcr_consensus::{MultidimensionalFeeMarket, TxResourceUsage, VerifyComputeClass};
use xcr_crypto::chain_domain_hash;
use xcr_primitives::{Address, Amount, ChainDomain, Hash32};
use xcr_state::{LedgerState, WalRecord};
use xcr_wire_protocol::rpc::NodeRpcRequest;

use crate::{Ctx, Outcome, debit_balance_checked, execute, reject};

/// Deterministic quote combining multidimensional compute/bandwidth fee and exact locked
/// state-bond delta for one contract operation (`[C-01]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StateBondQuote {
    /// Non-refundable wire + compute fee in bits.
    pub fee_bits: u128,
    /// Signed refundable state bond in bits (`> 0` locks on creation; `< 0` refunds strictly the
    /// exact originally locked bits recorded in `state.state_bond_locks`).
    pub bond_delta_bits: i128,
    /// State objects created by this request.
    pub created_objects: Vec<Hash32>,
    /// State objects deleted/closed by this request paired with their exact originally locked
    /// bond bits read from `state.locked_state_bond(&id)`.
    pub deleted_objects: Vec<(Hash32, u128)>,
}

/// Identifies the state objects created vs. deleted/closed by a [`NodeRpcRequest`].
pub fn classify_request_state_objects(req: &NodeRpcRequest) -> (Vec<Hash32>, Vec<Hash32>) {
    match req {
        NodeRpcRequest::WithCookie { inner, .. } | NodeRpcRequest::WithAdminToken { inner, .. } => {
            classify_request_state_objects(inner)
        }
        NodeRpcRequest::LockHtlc { escrow_id, .. } => (vec![*escrow_id], Vec::new()),
        NodeRpcRequest::ClaimHtlc { escrow_id, .. } | NodeRpcRequest::RefundHtlc { escrow_id } => {
            (Vec::new(), vec![*escrow_id])
        }
        NodeRpcRequest::LockScriptVault { vault_id, .. } => (vec![*vault_id], Vec::new()),
        NodeRpcRequest::SpendScriptVault { vault_id, .. } => (Vec::new(), vec![*vault_id]),
        NodeRpcRequest::CreateDrop { drop_id, .. } => (vec![*drop_id], Vec::new()),
        NodeRpcRequest::ReclaimDrop { drop_id, .. } => (Vec::new(), vec![*drop_id]),
        NodeRpcRequest::CreateHeldPayment { claim_id, .. } => (vec![*claim_id], Vec::new()),
        NodeRpcRequest::ClaimOrReclaimHeldPayment { claim_id, .. } => (Vec::new(), vec![*claim_id]),
        NodeRpcRequest::CreateCancellableSend { send_id, .. } => (vec![*send_id], Vec::new()),
        NodeRpcRequest::CancelCancellableSend { send_id, .. }
        | NodeRpcRequest::CopilotCancelSend { send_id, .. } => (Vec::new(), vec![*send_id]),
        NodeRpcRequest::OpenPayChannel { channel_id, .. } => (vec![*channel_id], Vec::new()),
        NodeRpcRequest::ClosePayChannel { channel_id, .. }
        | NodeRpcRequest::ClosePayChannelSubBit { channel_id, .. }
        | NodeRpcRequest::ReclaimPayChannel { channel_id, .. } => (Vec::new(), vec![*channel_id]),
        NodeRpcRequest::OpenOfflineAllowance { allowance_id, .. } => {
            (vec![*allowance_id], Vec::new())
        }
        NodeRpcRequest::CloseOfflineAllowance { allowance_id } => (Vec::new(), vec![*allowance_id]),
        NodeRpcRequest::CreateGroupPledge {
            group_pledge_id, ..
        }
        | NodeRpcRequest::CreateMilestonePledge {
            group_pledge_id, ..
        } => (vec![*group_pledge_id], Vec::new()),
        NodeRpcRequest::FinalizeGroupPledge { group_pledge_id } => {
            (Vec::new(), vec![*group_pledge_id])
        }
        NodeRpcRequest::PlaceOrder {
            order_id,
            immediate_or_cancel: false,
            ..
        } => (vec![*order_id], Vec::new()),
        NodeRpcRequest::CancelOrder { order_id, .. } => (Vec::new(), vec![*order_id]),
        NodeRpcRequest::CreateRecurringMandate { mandate_id, .. } => {
            (vec![*mandate_id], Vec::new())
        }
        NodeRpcRequest::UndoOrCancelRecurringMandate {
            mandate_id,
            is_cancel: true,
            ..
        } => (Vec::new(), vec![*mandate_id]),
        NodeRpcRequest::IssueToken { asset_id, .. } => (vec![*asset_id], Vec::new()),
        _ => (Vec::new(), Vec::new()),
    }
}

/// Quotes the multidimensional compute/wire fee and exact locked state-bond delta for `req`
/// against `state` (`[C-01]`).
///
/// For state-deleting requests, reads the exact originally locked bits via
/// [`LedgerState::locked_state_bond`] and threads them through
/// [`TxResourceUsage::with_locked_bond_bits`] +
/// [`MultidimensionalFeeMarket::quote_fee_and_locked_bond`] so deletions can NEVER mint XCR by
/// refunding a higher current `state_bond_bits_per_entry`.
pub fn quote_request_with_fee_market(
    market: &MultidimensionalFeeMarket,
    state: &LedgerState,
    req: &NodeRpcRequest,
    verify_class: VerifyComputeClass,
    extra_cu: u64,
) -> StateBondQuote {
    let (created_objects, deleted_ids) = classify_request_state_objects(req);
    let mut deleted_objects = Vec::with_capacity(deleted_ids.len());
    let mut exact_locked_sum = 0u128;
    for id in deleted_ids {
        let locked = state.locked_state_bond(&id);
        exact_locked_sum = exact_locked_sum.saturating_add(locked);
        deleted_objects.push((id, locked));
    }
    let wire_bytes = req.encoded_size_hint() as u64;
    let net_state_delta = (created_objects.len() as i64) - (deleted_objects.len() as i64);
    let usage =
        TxResourceUsage::for_verify_class(wire_bytes, verify_class, extra_cu, net_state_delta)
            .with_locked_bond_bits(exact_locked_sum);
    let (fee_bits, bond_delta_bits) = market.quote_fee_and_locked_bond(usage, exact_locked_sum);
    StateBondQuote {
        fee_bits,
        bond_delta_bits,
        created_objects,
        deleted_objects,
    }
}

/// Deterministic `tx_id` for a state-bond lock/release balance adjustment record.
pub fn state_bond_adjustment_tx_id(
    chain: &ChainDomain,
    object_id: &Hash32,
    is_lock: bool,
) -> Hash32 {
    chain_domain_hash(
        "XCR.FEE_MARKET.STATE_BOND.V1",
        chain,
        &[object_id.as_bytes(), &[u8::from(is_lock)]],
    )
}

/// Executes `req` under `market`, atomically emitting [`WalRecord::SetStateBondLock`] records on
/// state creation and releasing strictly the exact originally locked bond on state deletion
/// (`[C-01]`).
#[allow(clippy::too_many_arguments)]
pub fn execute_with_fee_market(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    payer: &Address,
    market: &MultidimensionalFeeMarket,
    verify_class: VerifyComputeClass,
    extra_cu: u64,
    state: &LedgerState,
    ctx: &Ctx,
) -> Option<Outcome> {
    let quote = quote_request_with_fee_market(market, state, req, verify_class, extra_cu);
    let mut outcome = execute(chain, req, state, ctx)?;
    let Outcome::Write(ref mut change) = outcome else {
        return Some(outcome);
    };

    // Collect post-execution account balances produced by the inner handler without cloning state.
    let mut post_balances: BTreeMap<Address, Amount> = BTreeMap::new();
    for rec in &change.records {
        for &(addr, bal) in rec.account_updates() {
            post_balances.insert(addr, bal);
        }
        if let WalRecord::UpsertAccount {
            address, state: st, ..
        } = rec
        {
            post_balances.insert(*address, st.balance);
        }
    }
    let post_payer_bal = post_balances
        .get(payer)
        .copied()
        .or_else(|| state.accounts.get(payer).map(|a| a.state.balance));

    if quote.bond_delta_bits > 0 && !quote.created_objects.is_empty() {
        let total_lock = quote.bond_delta_bits as u128;
        let lock_amt = Amount::from_bits(total_lock);
        let Some(cur_bal) = post_payer_bal else {
            return Some(reject(
                state,
                quote.created_objects[0],
                "bond payer Pocket not found",
            ));
        };
        let Some(next_bal) = cur_bal.checked_sub(lock_amt) else {
            return Some(reject(
                state,
                quote.created_objects[0],
                "insufficient balance for state rent bond",
            ));
        };
        // Enforce payer daily_limit against net pre-exec debit.
        if let Some(pre_bal) = state.accounts.get(payer).map(|a| a.state.balance)
            && let Some(net_debit) = pre_bal.checked_sub(next_bal)
            && !net_debit.is_zero()
            && let Err(err) = debit_balance_checked(state, payer, net_debit)
        {
            return Some(reject(state, quote.created_objects[0], err));
        }
        let n = quote.created_objects.len() as u128;
        let per_obj = total_lock / n;
        let rem = total_lock % n;
        let adj_tx_id = state_bond_adjustment_tx_id(chain, &quote.created_objects[0], true);
        if state.spent_nullifiers.contains(&adj_tx_id) {
            return Some(reject(
                state,
                quote.created_objects[0],
                "state bond lock already recorded",
            ));
        }
        for (i, &obj_id) in quote.created_objects.iter().enumerate() {
            let obj_bond = per_obj.saturating_add(if i == 0 { rem } else { 0 });
            if obj_bond > 0 {
                change.records.push(WalRecord::SetStateBondLock {
                    object_id: obj_id,
                    locked_bond_bits: obj_bond,
                });
            }
        }
        change.records.push(WalRecord::UpsertLaneOrBundle {
            tx_id: adj_tx_id,
            lane_update: None,
            order_updates: Vec::new(),
            asset_updates: Vec::new(),
            account_updates: vec![(*payer, next_bal)],
            fee_burned: Amount::ZERO,
        });
    } else if quote.bond_delta_bits < 0 && !quote.deleted_objects.is_empty() {
        let mut exact_refund = 0u128;
        let mut released_ids = Vec::new();
        for &(obj_id, locked) in &quote.deleted_objects {
            if locked > 0 {
                exact_refund = exact_refund.saturating_add(locked);
                released_ids.push(obj_id);
            }
        }
        let capped_refund = exact_refund.min(quote.bond_delta_bits.unsigned_abs());
        if capped_refund > 0 && !released_ids.is_empty() {
            let Some(cur_bal) = post_payer_bal else {
                return Some(reject(
                    state,
                    released_ids[0],
                    "bond refund recipient Pocket not found",
                ));
            };
            let Some(next_bal) = cur_bal.checked_add(Amount::from_bits(capped_refund)) else {
                return Some(reject(
                    state,
                    released_ids[0],
                    "bond refund balance overflow",
                ));
            };
            let adj_tx_id = state_bond_adjustment_tx_id(chain, &released_ids[0], false);
            if state.spent_nullifiers.contains(&adj_tx_id) {
                return Some(reject(
                    state,
                    released_ids[0],
                    "state bond release already recorded",
                ));
            }
            for obj_id in released_ids {
                change.records.push(WalRecord::SetStateBondLock {
                    object_id: obj_id,
                    locked_bond_bits: 0,
                });
            }
            change.records.push(WalRecord::UpsertLaneOrBundle {
                tx_id: adj_tx_id,
                lane_update: None,
                order_updates: Vec::new(),
                asset_updates: Vec::new(),
                account_updates: vec![(*payer, next_bal)],
                fee_burned: Amount::ZERO,
            });
        }
    }

    Some(outcome)
}

/// Directly records a state-bond lock in `state` via [`LedgerState::lock_state_bond_mem`] (`[C-01]`).
#[inline]
pub fn lock_state_bond_direct(
    state: &mut LedgerState,
    object_id: Hash32,
    locked_bond_bits: u128,
    update_acc: bool,
) -> u128 {
    state.lock_state_bond_mem(object_id, locked_bond_bits, update_acc)
}

/// Directly releases a state-bond lock in `state` via [`LedgerState::release_state_bond_mem`],
/// returning strictly the exact originally locked amount in bits (`[C-01]`).
#[inline]
pub fn release_state_bond_direct(
    state: &mut LedgerState,
    object_id: &Hash32,
    update_acc: bool,
) -> u128 {
    state.release_state_bond_mem(object_id, update_acc)
}
