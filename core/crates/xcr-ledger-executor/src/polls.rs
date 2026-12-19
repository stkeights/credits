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

//! Advisory polls (practice network only). Deposit filters live in [`crate::deposit_filter`].
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: Poll execution and indivisible WAL batch commits delegate to
//!   `xcr_state_transition::tx_driver` semantics (via `crate::contracts::execute_from_state_transition`)
//!   + `xcr_state::wal_engine::WalEngine` (`PersistentLedger::append_batch`).
//!
//! The sealed rules are `xcr_state_transition::polls`.

use std::io;
use xcr_primitives::ChainDomain;

use xcr_consensus::ProtocolRules;
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_wal_store::PersistentLedger;

pub use xcr_state_transition::polls::POLLS_NOT_ON_THIS_NETWORK;

/// [`execute_polls_rpc_with_rules`] under the local devnet's genesis rules, for tests.
#[cfg(test)]
pub fn execute_polls_rpc(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i128,
) -> io::Result<(NodeRpcResponse, bool)> {
    execute_polls_rpc_with_rules(
        &crate::test_chain(),
        req,
        ledger,
        unsettled_fee_bits,
        &crate::test_genesis_rules(),
    )
}

pub fn execute_polls_rpc_with_rules(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i128,
    rules: &ProtocolRules,
) -> io::Result<(NodeRpcResponse, bool)> {
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    execute_polls_rpc_at(chain, req, ledger, unsettled_fee_bits, rules, now_unix)
}

/// Runs a poll or deposit-filter request at `now_unix`, or hands it to the pools.
pub fn execute_polls_rpc_at(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i128,
    rules: &ProtocolRules,
    now_unix: u64,
) -> io::Result<(NodeRpcResponse, bool)> {
    if is_poll_only_request(req)
        && let Some(res) = crate::contracts::execute_from_state_transition(
            chain,
            req,
            ledger,
            unsettled_fee_bits,
            rules,
            now_unix,
        )?
    {
        return Ok(res);
    }
    if let Some(res) = crate::deposit_filter::execute_deposit_filter_rpc_at(
        chain,
        req,
        ledger,
        unsettled_fee_bits,
        rules,
        now_unix,
    )? {
        return Ok(res);
    }
    crate::execute_pools_rpc_at(chain, req, ledger, unsettled_fee_bits, rules, now_unix)
}

/// Whether `req` is an advisory poll request (`PollAction`, `GetPollSummary`).
pub fn is_poll_only_request(req: &NodeRpcRequest) -> bool {
    matches!(
        req,
        NodeRpcRequest::PollAction { .. } | NodeRpcRequest::GetPollSummary
    )
}

/// Whether `req` is an advisory poll or a deposit filter.
pub(crate) fn is_polls_request(req: &NodeRpcRequest) -> bool {
    is_poll_only_request(req) || crate::deposit_filter::is_deposit_filter_request(req)
}
