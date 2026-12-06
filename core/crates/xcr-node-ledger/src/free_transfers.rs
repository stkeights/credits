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

//! Free daily transfers (`FreeDailyTransfer`).
//!
//! The sealed rules live in `xcr_request_handlers::free_transfers`.

use std::io;
use xcr_consensus::ProtocolRules;
use xcr_net_link::{NodeRpcRequest, NodeRpcResponse};
use xcr_storage::PersistentLedger;
use xcr_types::ChainDomain;

/// Whether `req` is a free daily transfer request.
pub fn is_free_transfer_request(req: &NodeRpcRequest) -> bool {
    matches!(req, NodeRpcRequest::FreeDailyTransfer { .. })
}

/// Runs a free daily transfer request at `now_unix`, returning `None` if `req` is another kind.
pub fn execute_free_transfers_rpc_at(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    rules: &ProtocolRules,
    now_unix: u64,
) -> io::Result<Option<(NodeRpcResponse, bool)>> {
    if !is_free_transfer_request(req) {
        return Ok(None);
    }
    let Some(outcome) = xcr_request_handlers::execute(
        chain,
        req,
        ledger,
        &xcr_request_handlers::Ctx::new(rules, now_unix),
    ) else {
        return Ok(None);
    };
    crate::contracts::write_outcome(ledger, unsettled_fee_bits, outcome).map(Some)
}
