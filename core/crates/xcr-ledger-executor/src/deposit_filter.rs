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

//! Recipient deposit filters (`SetDepositFilter`, `GetDepositFilter`).
//!
//! The sealed rules live in `xcr_state_transition::deposit_filter`.

use std::io;
use xcr_consensus::ProtocolRules;
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::ChainDomain;
use xcr_wal_store::PersistentLedger;

/// Whether `req` is a deposit-filter request.
pub fn is_deposit_filter_request(req: &NodeRpcRequest) -> bool {
    matches!(
        req,
        NodeRpcRequest::SetDepositFilter { .. } | NodeRpcRequest::GetDepositFilter { .. }
    )
}

/// Runs a deposit-filter request at `now_unix`, returning `None` if `req` is another kind.
pub fn execute_deposit_filter_rpc_at(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i128,
    rules: &ProtocolRules,
    now_unix: u64,
) -> io::Result<Option<(NodeRpcResponse, bool)>> {
    if !is_deposit_filter_request(req) {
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
