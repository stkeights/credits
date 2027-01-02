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
// :=========--------#####-----------------#####--------=========:  AGPL-3.0-only                 //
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

//! Restricted poll-only and bounded trade-only delegated keys (`BindOrUseRestrictedKey`,
//! `BindTradeKey`, `GetRestrictedKey`).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: Restricted-key execution and indivisible WAL batch commits delegate to
//!   `xcr_state_transition::tx_driver` semantics (via `crate::contracts::execute_from_state_transition`)
//!   + `xcr_state::wal_engine::WalEngine` (`PersistentLedger::append_batch`).
//!
//! The sealed rules live in `xcr_state_transition::restricted_keys`.

use std::io;
use xcr_consensus::ProtocolRules;
use xcr_contracts::restricted_keys::AgentQuotaPolicy;
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::{Address, Amount, ChainDomain};
use xcr_wal_store::PersistentLedger;

pub use xcr_state_transition::restricted_keys::agent_quota_spend_digest;

/// Whether `req` is a restricted-key request.
pub fn is_restricted_key_request(req: &NodeRpcRequest) -> bool {
    matches!(
        req,
        NodeRpcRequest::BindOrUseRestrictedKey { .. }
            | NodeRpcRequest::BindTradeKey { .. }
            | NodeRpcRequest::GetRestrictedKey { .. }
    )
}

/// Runs a restricted-key request at `now_unix`, returning `None` if `req` is another kind.
pub fn execute_restricted_keys_rpc_at(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i128,
    rules: &ProtocolRules,
    now_unix: u64,
) -> io::Result<Option<(NodeRpcResponse, bool)>> {
    if !is_restricted_key_request(req) {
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

/// Executes an autonomous AI-agent spend guarded by [`AgentQuotaPolicy`] (`[E-07]`) under
/// release-enforced bit-for-bit monetary conservation, returning
/// `(response, mutated, updated_epoch_spent_bits)`.
#[allow(clippy::too_many_arguments)]
pub fn execute_agent_quota_spend_tracked(
    chain: &ChainDomain,
    owner: &Address,
    policy: &AgentQuotaPolicy,
    epoch_spent_bits: u128,
    recipient: &Address,
    amount: Amount,
    fee: Amount,
    epoch: u64,
    salt: &[u8; 16],
    agent_signature_bytes: &[u8],
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i128,
    rules: &ProtocolRules,
    now_unix: u64,
) -> io::Result<(NodeRpcResponse, bool, Option<u128>)> {
    let (mut resp, mutated, next_spent) =
        crate::conserving(ledger, unsettled_fee_bits, |ledger, unsettled_fee_bits| {
            let ctx = xcr_state_transition::Ctx::new(rules, now_unix);
            let (outcome, next_spent) =
                xcr_state_transition::restricted_keys::execute_agent_quota_spend_tracked(
                    chain,
                    owner,
                    policy,
                    epoch_spent_bits,
                    recipient,
                    amount,
                    fee,
                    epoch,
                    salt,
                    agent_signature_bytes,
                    ledger,
                    &ctx,
                );
            let (resp, mutated) =
                crate::contracts::commit_outcome_into_wal(ledger, unsettled_fee_bits, outcome)?;
            Ok((resp, mutated, next_spent))
        })?;
    crate::refresh_receipt_state_root(&mut resp, mutated, ledger);
    Ok((resp, mutated, next_spent))
}

/// Convenience wrapper over [`execute_agent_quota_spend_tracked`] returning `(response, mutated)`.
#[allow(clippy::too_many_arguments)]
pub fn execute_agent_quota_spend(
    chain: &ChainDomain,
    owner: &Address,
    policy: &AgentQuotaPolicy,
    epoch_spent_bits: u128,
    recipient: &Address,
    amount: Amount,
    fee: Amount,
    epoch: u64,
    salt: &[u8; 16],
    agent_signature_bytes: &[u8],
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i128,
    rules: &ProtocolRules,
    now_unix: u64,
) -> io::Result<(NodeRpcResponse, bool)> {
    let (resp, mutated, _) = execute_agent_quota_spend_tracked(
        chain,
        owner,
        policy,
        epoch_spent_bits,
        recipient,
        amount,
        fee,
        epoch,
        salt,
        agent_signature_bytes,
        ledger,
        unsettled_fee_bits,
        rules,
        now_unix,
    )?;
    Ok((resp, mutated))
}
