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

pub use xcr_state_transition::holder_consent::holder_proposal_id_for_version;
pub use xcr_state_transition::polls::POLLS_NOT_ON_THIS_NETWORK;

/// [`execute_polls_rpc_at`] under the local devnet's genesis rules, for tests.
#[cfg(test)]
#[allow(deprecated)]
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

#[deprecated(
    since = "0.5.8",
    note = "reads wall-clock SystemTime::now(); pass deterministic seal time via execute_polls_rpc_at(..., now_unix) instead (BI-M05)"
)]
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
    if (is_poll_only_request(req) || is_holder_consent_request(req))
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

/// Whether `req` is a constitutional Holder Consent request (`SubmitHolderSignal`, `GetHolderTally`,
/// `docs/UPGRADES.md` §12, RPC tags 219-220).
pub fn is_holder_consent_request(req: &NodeRpcRequest) -> bool {
    matches!(
        req,
        NodeRpcRequest::SubmitHolderSignal { .. } | NodeRpcRequest::GetHolderTally { .. }
    )
}

/// Executes [`NodeRpcRequest::SubmitHolderSignal`] or [`NodeRpcRequest::GetHolderTally`] under
/// release-enforced bit-for-bit monetary conservation, returning `Ok(None)` for other requests.
pub fn execute_holder_consent_rpc(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i128,
    rules: &ProtocolRules,
    now_unix: u64,
) -> io::Result<Option<(NodeRpcResponse, bool)>> {
    if !is_holder_consent_request(req) {
        return Ok(None);
    }
    let (mut resp, mutated) =
        crate::conserving(ledger, unsettled_fee_bits, |ledger, unsettled_fee_bits| {
            crate::contracts::execute_from_state_transition(
                chain,
                req,
                ledger,
                unsettled_fee_bits,
                rules,
                now_unix,
            )?
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "unhandled holder request"))
        })?;
    crate::refresh_receipt_state_root(&mut resp, mutated, ledger);
    Ok(Some((resp, mutated)))
}

/// Executes a sealed [`NodeRpcRequest::SubmitHolderSignal`] payload pinned to an explicit
/// historical snapshot `(expected_snapshot_root, expected_unspent_root, authoritative_pool_value)`
/// (`docs/UPGRADES.md` §12) under release-enforced bit-for-bit monetary conservation.
#[allow(clippy::too_many_arguments)]
pub fn execute_holder_signal_with_snapshot(
    signal_bytes: &[u8],
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i128,
    expected_snapshot_root: Option<[u8; 32]>,
    expected_unspent_root: Option<[u8; 32]>,
    authoritative_pool_value_override: Option<u128>,
) -> io::Result<(NodeRpcResponse, bool)> {
    let (mut resp, mutated) =
        crate::conserving(ledger, unsettled_fee_bits, |ledger, unsettled_fee_bits| {
            let outcome = xcr_state_transition::holder_consent::submit_holder_signal_with_snapshot(
                signal_bytes,
                ledger,
                expected_snapshot_root,
                expected_unspent_root,
                authoritative_pool_value_override,
            );
            crate::contracts::commit_outcome_into_wal(ledger, unsettled_fee_bits, outcome)
        })?;
    crate::refresh_receipt_state_root(&mut resp, mutated, ledger);
    Ok((resp, mutated))
}

/// Whether `req` is an advisory poll, constitutional holder consent, or deposit filter request.
pub(crate) fn is_polls_request(req: &NodeRpcRequest) -> bool {
    is_poll_only_request(req)
        || is_holder_consent_request(req)
        || deposit_filter::is_deposit_filter_request(req)
}

/// Recipient deposit filters (`SetDepositFilter`, `GetDepositFilter`).
pub mod deposit_filter {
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
        crate::contracts::execute_from_state_transition(
            chain,
            req,
            ledger,
            unsettled_fee_bits,
            rules,
            now_unix,
        )
    }
}
