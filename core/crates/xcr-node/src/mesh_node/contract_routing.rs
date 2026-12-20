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

//! Which RPC requests are contract operations or queries, and running one against the ledger.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: Pure contract-request classification delegates to
//!   `xcr_state_transition::epoch_ordering` (extended here for Stage-2 protocol RPCs `102..=119`
//!   and shielded-pool exits/revivals `228`/`254`), while live execution routes 100% through
//!   `xcr_ledger_executor::LedgerExecutor::execute_rpc_at_with_env`.

use super::*;

/// Returns `true` iff `req` is one of the 18 Stage-2 additive protocol RPCs (`tags 102..=119`)
/// routed through [`xcr_ledger_executor::LedgerExecutor`] (`Item 13`).
pub(super) const fn is_stage2_rpc(req: &NodeRpcRequest) -> bool {
    matches!(
        req,
        NodeRpcRequest::SubmitConsensusTx { .. }
            | NodeRpcRequest::PoolLiquidityWithCurve { .. }
            | NodeRpcRequest::SwapStableSwap { .. }
            | NodeRpcRequest::SubmitBatchAuctionCommit { .. }
            | NodeRpcRequest::RevealBatchAuctionOrder { .. }
            | NodeRpcRequest::ClearBatchAuction { .. }
            | NodeRpcRequest::SubmitAtomicOpBundle { .. }
            | NodeRpcRequest::UpsertAgentQuotaPolicy { .. }
            | NodeRpcRequest::ExecuteAgentQuotaSpend { .. }
            | NodeRpcRequest::ClaimDtnOfflineVoucher { .. }
            | NodeRpcRequest::ClaimHtlcBtcSpv { .. }
            | NodeRpcRequest::RegisterMultisigEscapePolicy { .. }
            | NodeRpcRequest::RotateMultisigWithEscape { .. }
            | NodeRpcRequest::ClaimCrossShardReceipt { .. }
            | NodeRpcRequest::RegisterExtensionRollup { .. }
            | NodeRpcRequest::SubmitExtensionBatchWithDa { .. }
            | NodeRpcRequest::GetFeeMarket4D { .. }
            | NodeRpcRequest::ReviveArchivedAccount { .. }
    )
}

/// Returns `true` iff `req` is a read-only contract or Stage-2 query (never queued into a seal).
pub(super) fn is_contract_query(req: &NodeRpcRequest) -> bool {
    matches!(req, NodeRpcRequest::GetFeeMarket4D { .. })
        || xcr_state_transition::epoch_ordering::is_contract_query(req)
}

/// Returns `true` iff `req` is a Layer-1 contract, shielded-pool exit/revival (`228`, `254`),
/// holder-consent (`219`, `220`), or Stage-2 protocol (`102..=119`) request (`C-C06`, `Item 13`).
pub(super) fn is_contract_request(req: &NodeRpcRequest) -> bool {
    is_stage2_rpc(req)
        || matches!(
            req,
            NodeRpcRequest::SubmitEraMigrationRevival { .. }
                | NodeRpcRequest::SubmitEmergencyPoolExit { .. }
        )
        || xcr_state_transition::epoch_ordering::is_contract_request(req)
}

/// Returns `true` iff `req` is a mutating contract or Stage-2 operation that MUST flow through
/// sealed consensus ordering (`C-C06`, `Item 13`).
pub(super) fn is_contract_operation(req: &NodeRpcRequest) -> bool {
    is_contract_request(req) && !is_contract_query(req)
}

/// Decodes `encoded` as a mutating contract or Stage-2 (`102..=117`, `119`) operation, returning
/// `None` for read-only queries or non-contract RPCs (`Item 13`).
pub(super) fn decode_contract_op_with_stage2(encoded: &[u8]) -> Option<NodeRpcRequest> {
    NodeRpcRequest::decode(encoded).filter(is_contract_operation)
}

/// Runs a contract, shielded-pool (`228`, `254`), holder-consent (`219`, `220`), or Stage-2
/// (`102..=119`) request strictly through the unified Deep-Module
/// [`xcr_ledger_executor::LedgerExecutor::execute_rpc_at_with_env`] (`Item 13`, `C-C06`).
#[allow(clippy::too_many_arguments)]
pub(super) fn run_contract_request(
    executor: &xcr_ledger_executor::LedgerExecutor,
    commit_reveal_pool: Option<&mut xcr_consensus::CommitRevealOrderPool>,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    stealth_announcements: &mut BTreeMap<Address, StealthAnnouncement>,
    data_dir: Option<&Path>,
    unsettled_fee_bits: &mut i128,
    active_epoch: EpochId,
    rules_now: &ProtocolRules,
    reserved_stealth: Option<&mut BTreeMap<Address, Amount>>,
    now_unix: u64,
) -> io::Result<crate::pq_pool::PoolRpcOutcome> {
    // Where pool spends are confirmed by committee vote, a pool transaction that spends notes
    // runs only where a seal lists it as one (`docs/CONSENSUS_PONC.md` §4.3.1), never as a
    // contract operation, which could spend a nullifier the committee certified for another.
    if rules_now.fast_pool_spends
        && let NodeRpcRequest::PqPoolTransact { tx_bytes } = req
        && xcr_stark_circuits::pool_tx::PoolTx::from_bytes(tx_bytes)
            .is_some_and(|tx| crate::mesh_node::is_fast_spend(&tx))
    {
        return Ok((
            NodeRpcResponse::ContractReceipt {
                accepted: false,
                contract_id: Hash32::ZERO,
                amount: Amount::ZERO,
                new_state_root: ledger.state_merkle_root(),
                message: "rejected: a pool spend is confirmed by committee vote, not as a contract operation".to_owned(),
            },
            false,
            Vec::new(),
        ));
    }
    let mut env = xcr_ledger_executor::RpcExecutionEnv {
        unsettled_fee_bits,
        stealth_announcements: Some(stealth_announcements),
        data_dir,
        reserved_stealth,
        commit_reveal_pool,
        certified_source_shard_roots: None,
    };
    let outcome = executor.execute_rpc_at_with_env(
        ledger,
        req,
        active_epoch,
        now_unix,
        rules_now,
        &mut env,
    )?;
    Ok((
        outcome.response,
        outcome.mutated,
        outcome.new_stealth_announcements,
    ))
}
