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
    let Some(outcome) = xcr_state_transition::execute(
        chain,
        req,
        ledger,
        &xcr_state_transition::Ctx::new(rules, now_unix),
    ) else {
        return Ok(None);
    };
    crate::contracts::write_outcome(ledger, unsettled_fee_bits, outcome).map(Some)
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
    for record in records {
        ledger.append_nosync(record)?;
    }
    if refunded > 0 {
        ledger.flush_wal()?;
    }
    Ok(refunded)
}
