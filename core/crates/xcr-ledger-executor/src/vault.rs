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

//! On-chain Safety Vaults (`VaultState` + WOTS+ guardian cancel).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: Safety Vault execution, matured withdrawal settlement, and indivisible
//!   WAL batch commits delegate to `xcr_state_transition::vault` +
//!   `xcr_state_transition::tx_driver` semantics + `xcr_state::wal_engine::WalEngine`
//!   (`PersistentLedger::append_batch`).
//!
//! The Bitcoin header fetch this vault's genesis proof uses lives in
//! [`crate::btc_genesis_fetch`].

use std::io;
use xcr_primitives::ChainDomain;

use xcr_consensus::ProtocolRules;
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::{Address, EpochId};
use xcr_wal_store::PersistentLedger;

use crate::StealthAnnouncement;

#[cfg(test)]
use xcr_contracts::vault::{
    DEFAULT_SAFETY_VAULT_TIMELOCK_MS, vault_deposit_digest, vault_emergency_cancel_digest,
    vault_queue_withdrawal_digest,
};
#[cfg(test)]
use xcr_p2p::{VaultCancelWire, VaultDepositWire, VaultQueueWire};

pub use crate::btc_genesis_fetch::*;
pub use xcr_state_transition::vault::{
    MAX_VAULT_TIMELOCK_MS, MIN_LOCAL_VAULT_TIMELOCK_MS, MIN_PUBLIC_VAULT_TIMELOCK_MS,
    active_guardian_root_at,
};

/// `(response, newly_mutated, new_stealth_announcements)`.
pub type VaultLegacyRpcOutcome = (NodeRpcResponse, bool, Vec<(Address, StealthAnnouncement)>);

/// A read of an account's Safety Vault.
pub fn is_vault_read_rpc(req: &NodeRpcRequest) -> bool {
    matches!(req, NodeRpcRequest::GetVaultState { .. })
}

fn is_vault_request(req: &NodeRpcRequest) -> bool {
    matches!(
        req,
        NodeRpcRequest::VaultDeposit(_)
            | NodeRpcRequest::VaultQueueWithdrawal(_)
            | NodeRpcRequest::VaultEmergencyCancel(_)
            | NodeRpcRequest::GetVaultState { .. }
    )
}

/// Runs a Safety Vault request at `(active_epoch, now_unix)`.
///
/// Returns `(response, newly_mutated, new_stealth_announcements)`, or `None` when `req`
/// is not a vault request.
#[allow(clippy::too_many_arguments)]
pub fn execute_vault_rpc(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i128,
    active_epoch: EpochId,
    now_unix: u64,
    rules: &ProtocolRules,
) -> io::Result<Option<VaultLegacyRpcOutcome>> {
    if !is_vault_request(req) {
        return Ok(None);
    }
    if ledger.has_cold_evicted_accounts() {
        let mut cold = Vec::new();
        match req {
            NodeRpcRequest::VaultDeposit(w) if !ledger.accounts.contains_key(&w.owner) => {
                cold.push(w.owner);
            }
            NodeRpcRequest::VaultEmergencyCancel(w) if !ledger.accounts.contains_key(&w.owner) => {
                cold.push(w.owner);
            }
            NodeRpcRequest::VaultQueueWithdrawal(w) => {
                if !ledger.accounts.contains_key(&w.owner) {
                    cold.push(w.owner);
                }
                if !ledger.accounts.contains_key(&w.destination) {
                    cold.push(w.destination);
                }
            }
            NodeRpcRequest::GetVaultState { owner } if !ledger.accounts.contains_key(owner) => {
                cold.push(*owner);
            }
            _ => {}
        }
        if !cold.is_empty() {
            ledger.promote_cold_accounts(&cold)?;
        }
    }
    let mut out = crate::conserving(ledger, unsettled_fee_bits, |ledger, unsettled_fee_bits| {
        let ctx = xcr_state_transition::Ctx::new(rules, now_unix);
        let Some(outcome) = xcr_state_transition::inheritance::execute_at_epoch(
            chain,
            req,
            ledger,
            &ctx,
            active_epoch,
        ) else {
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

/// Releases any queued Safety Vault withdrawals whose cooling window has elapsed
/// (`xcr_state_transition::vault::settle_matured`), and returns how many it paid into an Account.
pub fn settle_matured_vault_withdrawals(
    ledger: &mut PersistentLedger,
    now_ms: u64,
) -> io::Result<usize> {
    // `CR-17` + `DA-C3 F-01E`: Promote every cold-evicted vault owner AND every matured
    // withdrawal `w.destination` BEFORE `settle_matured` checks `ledger.accounts`, so funds
    // credited to a cold-evicted destination are never bounced back to the vault or diverged.
    if ledger.has_cold_evicted_accounts() {
        let mut cold_addrs: Vec<Address> = Vec::new();
        for (&owner, v) in &ledger.vaults {
            let mut has_matured = false;
            for w in &v.pending {
                if w.unlock_at_ms <= now_ms {
                    has_matured = true;
                    if !ledger.accounts.contains_key(&w.destination) {
                        cold_addrs.push(w.destination);
                    }
                }
            }
            if has_matured && !ledger.accounts.contains_key(&owner) {
                cold_addrs.push(owner);
            }
        }
        if !cold_addrs.is_empty() {
            ledger.promote_cold_accounts(&cold_addrs)?;
        }
    }
    let (records, released) = xcr_state_transition::vault::settle_matured(ledger, now_ms);
    ledger.append_batch(records)?;
    Ok(released)
}

#[cfg(test)]
mod tests;
