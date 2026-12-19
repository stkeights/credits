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

//! Bundles of operations that apply together or not at all.

use alloc::format;
use alloc::vec;
use xcr_contracts::bundles::{BundleOp, bundle_digest, decode_bundle_ops, verify_bundle_sig_in};
use xcr_primitives::{Amount, ChainDomain};
use xcr_state::{LedgerState, WalRecord};
use xcr_wire_protocol::rpc::NodeRpcRequest;

use crate::staged_ledger::{StagedLedger, checked_quote_bits_u128};
use crate::{
    Change, Ctx, Outcome, already_done, charge_split, debit_balance_checked, reject,
    require_weight_fee,
};

/// `ExecuteBundle`: runs a signed list of transfers and trades on a scratch view of the ledger
/// and writes their combined effect as one `UpsertLaneOrBundle` record, or nothing if any op
/// fails or the sender's net XCR debit exceeds `max_xcr_debit`.
pub fn bundle(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    let NodeRpcRequest::ExecuteBundle {
        batch_id,
        sender,
        sender_pubkey,
        ops_bytes,
        max_xcr_debit,
        fee,
        salt,
        signature_bytes,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    if state.spent_nullifiers.contains(batch_id) {
        return already_done(state, *batch_id, Amount::ZERO, "Bundle already finalized");
    }
    let Some(ops) = decode_bundle_ops(ops_bytes) else {
        return reject(state, *batch_id, "malformed Bundle ops");
    };
    let expected = bundle_digest(chain, sender, ops_bytes, *max_xcr_debit, *fee, salt);
    if expected != *batch_id
        || require_weight_fee(req, *fee, ctx).is_err()
        || !verify_bundle_sig_in(state, sender_pubkey, sender, batch_id, signature_bytes)
    {
        return reject(state, *batch_id, "invalid Bundle signature");
    }

    let mut stage = StagedLedger::new(state);
    let Some(initial_bal) = stage.account_bal(sender) else {
        return reject(state, *batch_id, "sender Pocket not found");
    };
    if let Err(e) = stage.debit_xcr(sender, *fee) {
        return reject(state, *batch_id, e);
    }

    for op in &ops {
        match op {
            BundleOp::TransferXcr { to, amount } => {
                if amount.is_zero() || (!stage.account_exists(to) && !state.is_archived(to)) {
                    return reject(state, *batch_id, "reverted: invalid TransferXcr op");
                }
                if let Err(e) = state.check_deposit_filter_allowed(sender, to, *amount) {
                    return reject(state, *batch_id, e);
                }
                if let Err(e) = stage.debit_xcr(sender, *amount) {
                    return reject(state, *batch_id, e);
                }
                if let Err(e) = stage.credit_xcr(to, *amount) {
                    return reject(state, *batch_id, e);
                }
            }
            BundleOp::TransferAsset {
                asset_id,
                to,
                units,
            } => {
                if *units == 0 || !stage.account_exists(to) {
                    return reject(state, *batch_id, "reverted: invalid TransferAsset op");
                }
                if let Err(e) = stage.debit_asset(sender, asset_id, *units) {
                    return reject(state, *batch_id, e);
                }
                if let Err(e) = stage.credit_asset(to, asset_id, *units) {
                    return reject(state, *batch_id, e);
                }
            }
            BundleOp::BuyToken {
                asset_id,
                units,
                max_price_bits,
            } => {
                let max_price = u128::from(*max_price_bits);
                let Some(budget) = checked_quote_bits_u128(*units, max_price) else {
                    return reject(state, *batch_id, "reverted: quote overflow");
                };
                if let Err(e) = stage.debit_xcr(sender, Amount::from_bits(budget)) {
                    return reject(state, *batch_id, e);
                }
                let (bought, spent) = match stage.buy_from_asks(asset_id, *units, max_price, budget)
                {
                    Ok(v) => v,
                    Err(e) => return reject(state, *batch_id, e),
                };
                if bought < *units {
                    return reject(
                        state,
                        *batch_id,
                        "reverted: insufficient ask liquidity for exact bundle buy",
                    );
                }
                if let Err(e) = stage.credit_asset(sender, asset_id, bought) {
                    return reject(state, *batch_id, e);
                }
                if let Err(e) = stage.credit_xcr(sender, Amount::from_bits(budget - spent)) {
                    return reject(state, *batch_id, e);
                }
            }
            BundleOp::SellToken {
                asset_id,
                units,
                min_price_bits,
            } => {
                if let Err(e) = stage.debit_asset(sender, asset_id, *units) {
                    return reject(state, *batch_id, e);
                }
                let (sold, proceeds) =
                    match stage.sell_into_bids(asset_id, *units, u128::from(*min_price_bits)) {
                        Ok(v) => v,
                        Err(e) => return reject(state, *batch_id, e),
                    };
                if sold < *units {
                    return reject(
                        state,
                        *batch_id,
                        "reverted: insufficient bid liquidity for exact bundle sell",
                    );
                }
                if let Err(e) = stage.credit_xcr(sender, Amount::from_bits(proceeds)) {
                    return reject(state, *batch_id, e);
                }
            }
        }
    }

    let final_bal = stage.account_bal(sender).unwrap_or(Amount::ZERO);
    let net_debit = initial_bal.checked_sub(final_bal).unwrap_or(Amount::ZERO);
    if net_debit > *max_xcr_debit {
        return reject(
            state,
            *batch_id,
            "reverted by Post-Condition Guard: net XCR debit exceeded max_xcr_debit",
        );
    }

    if !net_debit.is_zero()
        && let Err(e) = debit_balance_checked(state, sender, net_debit)
    {
        return reject(state, *batch_id, e);
    }

    let fs = charge_split(ctx.legacy_supply_floor_bps, *fee);
    let op_len = ops.len();
    let ((order_updates, asset_updates, account_updates), archive_rec) =
        stage.into_deltas_with_archive();
    let mut records = vec![WalRecord::UpsertLaneOrBundle {
        tx_id: *batch_id,
        lane_update: None,
        order_updates,
        asset_updates,
        account_updates,
        fee_burned: fs.burned,
    }];
    records.extend(archive_rec);
    Change::receipt(
        records,
        Some(fs),
        *batch_id,
        net_debit,
        format!(
            "composable Bundle settled all {op_len} ops atomically (net debit {})",
            net_debit.format_symbolic()
        ),
    )
}
