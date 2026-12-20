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

//! Canonical [`ConsensusTx`] envelope execution, delegating pure validation and opcode dispatch
//! to `xcr_state_transition::consensus_dispatch`.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: Canonical envelope decoding, fee checking, and opcode dispatch delegate
//!   to `xcr_state_transition::consensus_dispatch` + `xcr_state_transition::tx_driver`, and
//!   indivisible WAL batch commits delegate to `xcr_state::wal_engine::WalEngine` (via
//!   `crate::contracts::write_outcome` / `PersistentLedger::append_batch`).

use std::io;

use xcr_consensus::ProtocolRules;
use xcr_contracts::consensus_tx::{ConsensusTx, opcodes};
use xcr_contracts::cross_shard::{CrossShardReceipt, CrossShardReceiptProof};
use xcr_p2p::NodeRpcResponse;
use xcr_primitives::{ChainDomain, Hash32, ShardId};
use xcr_wal_store::PersistentLedger;

pub use xcr_state_transition::consensus_dispatch::{
    ACCESS_LIST_DISCOUNT_BPS, required_consensus_fee,
};

/// Executes a canonical [`ConsensusTx`] on default shard `0` via
/// `xcr_state_transition::consensus_dispatch::execute_consensus_tx_on_shard`.
pub fn execute_consensus_tx(
    chain: &ChainDomain,
    tx: &ConsensusTx,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i128,
    rules: &ProtocolRules,
    now_unix: u64,
) -> io::Result<(NodeRpcResponse, bool)> {
    execute_consensus_tx_on_shard(chain, 0, tx, ledger, unsettled_fee_bits, rules, now_unix)
}

/// Executes a canonical [`ConsensusTx`] for `expected_shard_id` via
/// `xcr_state_transition::consensus_dispatch::execute_consensus_tx_on_shard`, enforcing
/// bit-for-bit monetary conservation in both debug and release builds for all non-faucet opcodes.
pub fn execute_consensus_tx_on_shard(
    chain: &ChainDomain,
    expected_shard_id: ShardId,
    tx: &ConsensusTx,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i128,
    rules: &ProtocolRules,
    now_unix: u64,
) -> io::Result<(NodeRpcResponse, bool)> {
    if tx.opcode == opcodes::OP_ACCOUNT_REGISTRATION {
        let ctx = xcr_state_transition::Ctx::new(rules, now_unix);
        let outcome = xcr_state_transition::consensus_dispatch::execute_consensus_tx_on_shard(
            chain,
            expected_shard_id,
            tx,
            ledger,
            &ctx,
        );
        return crate::contracts::write_outcome(ledger, unsettled_fee_bits, outcome);
    }
    let (mut resp, mutated) =
        crate::conserving(ledger, unsettled_fee_bits, |ledger, unsettled_fee_bits| {
            let ctx = xcr_state_transition::Ctx::new(rules, now_unix);
            let outcome = xcr_state_transition::consensus_dispatch::execute_consensus_tx_on_shard(
                chain,
                expected_shard_id,
                tx,
                ledger,
                &ctx,
            );
            crate::contracts::write_outcome(ledger, unsettled_fee_bits, outcome)
        })?;
    crate::refresh_receipt_state_root(&mut resp, mutated, ledger);
    Ok((resp, mutated))
}

/// Verifies and settles an inbound [`CrossShardReceipt`] on `expected_dest_shard` against the
/// source shard's finalized outbound receipt Merkle root (`[E-07]`), atomically enforcing exact
/// inbound conservation (`after == before + receipt.amount` for native XCR receipts, or
/// `after == before` for token receipts).
pub fn execute_cross_shard_receipt_claim(
    expected_dest_shard: ShardId,
    receipt: &CrossShardReceipt,
    proof: &CrossShardReceiptProof,
    expected_source_outbound_root: &Hash32,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i128,
) -> io::Result<(NodeRpcResponse, bool)> {
    let fees_before = *unsettled_fee_bits;
    let records_before = ledger.record_count();
    let before = crate::conserved_bits(ledger, fees_before).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "conserved supply overflow/underflow before cross-shard receipt claim",
        )
    })?;
    let mut staged_fees = fees_before;
    let res = ledger.execute_atomic_operation(|staged| {
        let outcome = xcr_state_transition::consensus_dispatch::execute_cross_shard_receipt_claim(
            expected_dest_shard,
            receipt,
            proof,
            expected_source_outbound_root,
            staged,
        );
        let (resp, mutated) = crate::contracts::write_outcome(staged, &mut staged_fees, outcome)?;
        let expected_delta = if mutated && receipt.asset_id == Hash32::ZERO {
            receipt.amount.bits()
        } else {
            0
        };
        let expected_after = before.checked_add(expected_delta).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "cross-shard receipt inbound supply overflow",
            )
        })?;
        let after = crate::conserved_bits(staged, staged_fees);
        if after != Some(expected_after) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "cross-shard receipt conservation violated: before={before}, \
                     expected_after={expected_after}, after={after:?}"
                ),
            ));
        }
        Ok((resp, mutated))
    });
    match res {
        Ok((mut resp, mutated)) => {
            *unsettled_fee_bits = staged_fees;
            if ledger.record_count() > records_before {
                ledger.flush_wal()?;
            }
            crate::refresh_receipt_state_root(&mut resp, mutated, ledger);
            Ok((resp, mutated))
        }
        Err(e) => {
            *unsettled_fee_bits = fees_before;
            Err(e)
        }
    }
}
