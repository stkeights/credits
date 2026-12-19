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

//! Held payments (`CreateHeldPayment`, `ClaimOrReclaimHeldPayment`) and expired-payment refunds.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: Held-payment execution, expiry refunds, and indivisible WAL batch
//!   commits delegate to `xcr_state_transition::tx_driver` semantics (via
//!   `crate::contracts::execute_from_state_transition`) + `xcr_state::wal_engine::WalEngine`
//!   (`PersistentLedger::append_batch`).
//!
//! The sealed rules live in `xcr_state_transition::held_payments`.

use std::io;
use xcr_consensus::ProtocolRules;
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::ChainDomain;
use xcr_wal_store::PersistentLedger;

/// Whether `req` is a held-payment request.
pub fn is_held_payment_request(req: &NodeRpcRequest) -> bool {
    matches!(
        req,
        NodeRpcRequest::CreateHeldPayment { .. } | NodeRpcRequest::ClaimOrReclaimHeldPayment { .. }
    )
}

/// Runs a held-payment request at `now_unix`, returning `None` if `req` is another kind.
pub fn execute_held_payments_rpc_at(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i128,
    rules: &ProtocolRules,
    now_unix: u64,
) -> io::Result<Option<(NodeRpcResponse, bool)>> {
    if !is_held_payment_request(req) {
        return Ok(None);
    }
    crate::contracts::execute_from_state_transition(
        chain,
        req,
        ledger,
        unsettled_fee_bits,
        rules,
        now_unix,
    )
}

/// Returns every held payment that has expired unclaimed by `time_unix` to its sender
/// (`xcr_state_transition::held_payments::refund_expired`), and returns how many it refunded.
pub fn refund_expired_held_payments(
    chain: &ChainDomain,
    ledger: &mut PersistentLedger,
    time_unix: u64,
) -> io::Result<usize> {
    let records = xcr_state_transition::held_payments::refund_expired(chain, ledger, time_unix);
    let refunded = records.len();
    ledger.append_batch(records)?;
    Ok(refunded)
}
