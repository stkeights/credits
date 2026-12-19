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
use xcr_p2p::NodeRpcResponse;
use xcr_primitives::{ChainDomain, ShardId};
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
