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

//! Protocol-native multi-recipient heartbeat legacy splits.
//!
//! Paying an estate out, and the heirs' claim windows, live in [`estate_cascade`] and
//! [`legacy_distribution`]. A key change runs here too: it is a sign of life on the
//! owner's plan.

use std::collections::BTreeMap;
use std::io;
use std::path::Path;
use xcr_primitives::ChainDomain;

use xcr_consensus::ProtocolRules;
use xcr_contracts::key_rotation::{MultisigEscapePolicy, MultisigEscapeShare};
use xcr_crypto::{PublicKey, Signature};
use xcr_p2p::{
    FinalizedLegacyEntryWire, MAX_FINALIZED_LEGACY_PAGE, NodeRpcRequest, NodeRpcResponse,
};
use xcr_primitives::{Address, Amount, EpochId, Hash32, LegacyAllocation};
use xcr_wal_store::PersistentLedger;

use crate::StealthAnnouncement;

#[cfg(test)]
use xcr_contracts::inheritance::{
    legacy_cancel_claim_digest, legacy_set_policy_digest, legacy_status_query_digest,
};
#[cfg(test)]
use xcr_contracts::vault::{
    DEFAULT_SAFETY_VAULT_TIMELOCK_MS, vault_deposit_digest, vault_emergency_cancel_digest,
    vault_queue_withdrawal_digest,
};
#[cfg(test)]
use xcr_p2p::{
    LegacyCancelClaimWire, LegacySetPolicyWire, LegacyStatusQueryWire, VaultCancelWire,
    VaultDepositWire, VaultQueueWire,
};
#[cfg(test)]
use xcr_primitives::VaultState;
#[cfg(test)]
use xcr_state_transition::inheritance::{
    finalized_legacies as handle_get_finalized_legacies, finalized_legacy_page,
    own_status as handle_get_own_legacy_status,
};
#[cfg(test)]
use xcr_wal_store::{StoredLegacyState, WalRecord};

/// A read of finalized estates (global or by owner) or of the owner's own plan.
pub fn is_legacy_read_rpc(req: &NodeRpcRequest) -> bool {
    matches!(
        req,
        NodeRpcRequest::GetFinalizedLegacies { .. }
            | NodeRpcRequest::GetFinalizedLegacyByOwner { .. }
            | NodeRpcRequest::GetOwnLegacyStatus(_)
    )
}

/// Whether `req` is an account key-rotation or escape-key management request
/// (`RotateAccountKey`, `RegisterEscapeKey`, `ReplaceEscapeKey`, `GetKeyRecord`), all routed
/// through [`execute_legacy_rpc`].
pub fn is_key_rotation_request(req: &NodeRpcRequest) -> bool {
    matches!(
        req,
        NodeRpcRequest::RotateAccountKey(_)
            | NodeRpcRequest::RegisterEscapeKey(_)
            | NodeRpcRequest::ReplaceEscapeKey(_)
            | NodeRpcRequest::GetKeyRecord { .. }
    )
}

/// `O(log N)` query answering [`NodeRpcRequest::GetFinalizedLegacyByOwner`] (`[S5-E4]`),
/// eliminating the 4,096-estate global scan brick while preserving "Never Inform While Alive"
/// privacy (living or grace-period plans return zero entries).
pub fn query_finalized_legacy_by_owner(
    state: &xcr_state::LedgerState,
    owner: &Address,
    cursor: u64,
    limit: u32,
) -> NodeRpcResponse {
    let cap = (limit as usize).clamp(1, MAX_FINALIZED_LEGACY_PAGE);
    let Some(st) = state.finalized_legacy_by_owner(owner) else {
        return NodeRpcResponse::FinalizedLegacyByOwner {
            owner: *owner,
            total_matching: 0,
            next_cursor: cursor,
            has_more: false,
            entries: Vec::new(),
        };
    };
    let (Some(fin_ep), Some(pol)) = (st.finalized_epoch, &st.policy) else {
        return NodeRpcResponse::FinalizedLegacyByOwner {
            owner: *owner,
            total_matching: 0,
            next_cursor: cursor,
            has_more: false,
            entries: Vec::new(),
        };
    };
    let total_matching = 1u64;
    if cursor >= total_matching || cap == 0 {
        return NodeRpcResponse::FinalizedLegacyByOwner {
            owner: *owner,
            total_matching,
            next_cursor: total_matching,
            has_more: false,
            entries: Vec::new(),
        };
    }
    let entry = FinalizedLegacyEntryWire {
        deceased_owner: pol.owner,
        finalized_epoch: fin_ep,
        pool_owner_commitment: pol.pool_owner_commitment,
        allocations: pol.allocations.clone(),
    };
    NodeRpcResponse::FinalizedLegacyByOwner {
        owner: *owner,
        total_matching,
        next_cursor: 1,
        has_more: false,
        entries: vec![entry],
    }
}

/// Registers a [`MultisigEscapePolicy`] commitment for `account` under release-enforced monetary
/// conservation (`[C-05]`).
#[allow(clippy::too_many_arguments)]
pub fn execute_register_multisig_escape_policy(
    chain: &ChainDomain,
    account: &Address,
    presented_pubkey: &PublicKey,
    policy: &MultisigEscapePolicy,
    fee: Amount,
    multisig_sig_bytes: &[u8],
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i128,
    active_epoch: EpochId,
    now_unix: u64,
    rules: &ProtocolRules,
) -> io::Result<(NodeRpcResponse, bool)> {
    let (mut resp, mutated) =
        crate::conserving(ledger, unsettled_fee_bits, |ledger, unsettled_fee_bits| {
            let ctx = xcr_state_transition::Ctx::new(rules, now_unix);
            let outcome = xcr_state_transition::key_rotation::register_multisig_escape_policy(
                chain,
                account,
                presented_pubkey,
                policy,
                fee,
                multisig_sig_bytes,
                ledger,
                &ctx,
                active_epoch,
            );
            crate::contracts::commit_outcome_into_wal(ledger, unsettled_fee_bits, outcome)
        })?;
    crate::refresh_receipt_state_root(&mut resp, mutated, ledger);
    Ok((resp, mutated))
}

/// Rotates a multisig account using threshold [`MultisigEscapeShare`] FORS signatures, persisting
/// every spent FORS share nullifier into `credit.wal` under release-enforced conservation (`[C-05]`).
#[allow(clippy::too_many_arguments)]
pub fn execute_rotate_multisig_with_escape(
    chain: &ChainDomain,
    account: &Address,
    previous_pubkey: &PublicKey,
    new_pubkey: &PublicKey,
    generation: u32,
    effective_epoch: EpochId,
    policy: &MultisigEscapePolicy,
    escape_shares: &[MultisigEscapeShare],
    new_key_pop_sig: &Signature,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i128,
    active_epoch: EpochId,
    now_unix: u64,
    rules: &ProtocolRules,
) -> io::Result<(NodeRpcResponse, bool)> {
    let (mut resp, mutated) =
        crate::conserving(ledger, unsettled_fee_bits, |ledger, unsettled_fee_bits| {
            let ctx = xcr_state_transition::Ctx::new(rules, now_unix);
            let outcome = xcr_state_transition::key_rotation::rotate_multisig_with_escape(
                chain,
                account,
                previous_pubkey,
                new_pubkey,
                generation,
                effective_epoch,
                policy,
                escape_shares,
                new_key_pop_sig,
                ledger,
                &ctx,
                active_epoch,
            );
            crate::contracts::commit_outcome_into_wal(ledger, unsettled_fee_bits, outcome)
        })?;
    crate::refresh_receipt_state_root(&mut resp, mutated, ledger);
    Ok((resp, mutated))
}

/// `(response, newly_mutated, new_stealth_announcements)`.
pub type VaultLegacyRpcOutcome = (NodeRpcResponse, bool, Vec<(Address, StealthAnnouncement)>);

/// Runs an inheritance-plan request, or a key change, at `(active_epoch, now_unix)`.
///
/// A Safety Vault request is also accepted here: the sealed rules for both live in
/// `xcr_state_transition::inheritance::execute_at_epoch`. Returns `None` for anything else.
#[allow(clippy::too_many_arguments)]
pub fn execute_legacy_rpc(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i128,
    active_epoch: EpochId,
    now_unix: u64,
    rules: &ProtocolRules,
) -> io::Result<Option<VaultLegacyRpcOutcome>> {
    if let NodeRpcRequest::GetFinalizedLegacyByOwner {
        owner,
        cursor,
        limit,
    } = req
    {
        return Ok(Some((
            query_finalized_legacy_by_owner(ledger, owner, *cursor, *limit),
            false,
            Vec::new(),
        )));
    }
    let mut out = crate::conserving(ledger, unsettled_fee_bits, |ledger, unsettled_fee_bits| {
        let ctx = xcr_state_transition::Ctx::new(rules, now_unix);
        let Some(outcome) = xcr_state_transition::inheritance::execute_at_epoch(
            chain,
            req,
            ledger,
            &ctx,
            active_epoch,
        )
        .or_else(|| {
            xcr_state_transition::key_rotation::execute_at_epoch(
                chain,
                req,
                ledger,
                &ctx,
                active_epoch,
            )
        }) else {
            return Ok(None);
        };
        let (resp, mutated) =
            crate::contracts::commit_outcome_into_wal(ledger, unsettled_fee_bits, outcome)?;
        Ok(Some((resp, mutated, Vec::new())))
    })?;
    if let Some((ref mut resp, mutated, _)) = out {
        crate::refresh_receipt_state_root(resp, mutated, ledger);
    }
    Ok(out)
}

mod estate_cascade;
mod legacy_distribution;

#[allow(unused_imports)]
pub(crate) use estate_cascade::apply_estate_cascade_output;
pub(crate) use estate_cascade::{StealthAnnouncementDelta, apply_estate_cascade_output_staged};
pub use estate_cascade::{close_due_estate_windows, heir_escrow_claim_id, pay_estate};
pub use legacy_distribution::*;

#[cfg(test)]
mod estate_cascade_tests;
#[cfg(test)]
mod stateless_guardian_tests;
#[cfg(test)]
mod tests;
