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
//! - `[CONSENSUS-FROZEN]`: Pure contract-request classification (`is_contract_request`,
//!   `is_contract_query`, `is_contract_operation`) delegates to
//!   `xcr_state_transition::epoch_ordering`; this module retains local executor dispatch.

use super::*;
#[cfg(test)]
pub(super) use xcr_state_transition::epoch_ordering::is_contract_operation;
pub(super) use xcr_state_transition::epoch_ordering::{is_contract_query, is_contract_request};

/// Runs a contract request with whichever handler takes it: vaults and legacy plans, the
/// quantum-safe pool, or the general contracts. Returns the answer, whether anything changed,
/// and the stealth outputs it announced.
#[allow(clippy::too_many_arguments)]
pub(super) fn run_contract_request(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    stealth_announcements: &mut BTreeMap<Address, StealthAnnouncement>,
    data_dir: Option<&Path>,
    unsettled_fee_bits: &mut i128,
    swap_offers: &mut BTreeMap<Hash32, (u64, Vec<u8>)>,
    active_epoch: EpochId,
    rules_now: &ProtocolRules,
    network: NetworkProfile,
    reserved_stealth: Option<&mut BTreeMap<Address, Amount>>,
    now_unix: u64,
) -> io::Result<crate::pq_pool::PoolRpcOutcome> {
    if let Some(outcome) = crate::account_ops::execute_account_rpc(
        chain,
        req,
        ledger,
        stealth_announcements,
        unsettled_fee_bits,
        rules_now,
        network,
        reserved_stealth,
        now_unix,
    )? {
        return Ok(outcome);
    }
    if let Some(outcome) = crate::vault::execute_vault_rpc(
        chain,
        req,
        ledger,
        unsettled_fee_bits,
        active_epoch,
        now_unix,
        rules_now,
    )? {
        return Ok(outcome);
    }
    if let Some(outcome) = crate::inheritance::execute_legacy_rpc(
        chain,
        req,
        ledger,
        unsettled_fee_bits,
        active_epoch,
        now_unix,
        rules_now,
    )? {
        return Ok(outcome);
    }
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
    if let Some(outcome) = crate::pq_pool::execute_pq_pool_rpc_full(
        chain,
        req,
        ledger,
        stealth_announcements,
        data_dir,
        unsettled_fee_bits,
        rules_now,
    )? {
        return Ok(outcome);
    }
    let (resp, mutated) = crate::contracts::execute_contract_rpc_at(
        chain,
        req,
        ledger,
        swap_offers,
        unsettled_fee_bits,
        rules_now,
        now_unix,
    )?;
    Ok((resp, mutated, Vec::new()))
}
