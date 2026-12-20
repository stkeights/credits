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

//! Multidimensional fee market & exact locked state-bond execution (`[C-01]`), delegating pure
//! quoting and `WalRecord::SetStateBondLock` emission to `xcr_state_transition::fee_market`
//! under release-enforced bit-for-bit monetary conservation.

use std::io;

use xcr_consensus::{MultidimensionalFeeMarket, ProtocolRules, VerifyComputeClass};
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::{Address, ChainDomain};
use xcr_wal_store::PersistentLedger;

pub use xcr_state_transition::fee_market::{
    StateBondQuote, classify_request_state_objects, quote_request_with_fee_market,
    state_bond_adjustment_tx_id,
};

/// Executes `req` under `market`, atomically locking exact state-rent bonds on state creation and
/// refunding **strictly** the originally locked bond bits recorded in `state.state_bond_locks` on
/// deletion (`[C-01]`), enforced under release-mode bit-for-bit monetary conservation.
///
/// Returns `Ok(None)` when `req` is not handled by `xcr_state_transition::execute`.
#[allow(clippy::too_many_arguments)]
pub fn execute_with_fee_market(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    payer: &Address,
    market: &MultidimensionalFeeMarket,
    verify_class: VerifyComputeClass,
    extra_cu: u64,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i128,
    rules: &ProtocolRules,
    now_unix: u64,
) -> io::Result<Option<(NodeRpcResponse, bool)>> {
    let mut out = crate::conserving(ledger, unsettled_fee_bits, |ledger, unsettled_fee_bits| {
        let ctx = xcr_state_transition::Ctx::new(rules, now_unix);
        let Some(outcome) = xcr_state_transition::fee_market::execute_with_fee_market(
            chain,
            req,
            payer,
            market,
            verify_class,
            extra_cu,
            ledger,
            &ctx,
        ) else {
            return Ok(None);
        };
        crate::contracts::write_outcome(ledger, unsettled_fee_bits, outcome).map(Some)
    })?;
    if let Some((ref mut resp, mutated)) = out {
        crate::refresh_receipt_state_root(resp, mutated, ledger);
    }
    Ok(out)
}
