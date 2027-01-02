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

//! Cohesive onboarding & payment-utility contract dispatch (`free_transfers`, `held_payments`,
//! `drops`, `burn_receipts`).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: All execution and indivisible WAL batch commits delegate to
//!   `xcr_state_transition::tx_driver` semantics (via `crate::contracts::execute_from_state_transition`)
//!   + `xcr_state::wal_engine::WalEngine` (`PersistentLedger::append_batch`).

use std::io;
use xcr_consensus::ProtocolRules;
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::ChainDomain;
use xcr_wal_store::PersistentLedger;

/// Free daily transfers (`FreeDailyTransfer`).
pub mod free_transfers {
    use super::*;

    /// Whether `req` is a free daily transfer request.
    pub fn is_free_transfer_request(req: &NodeRpcRequest) -> bool {
        matches!(req, NodeRpcRequest::FreeDailyTransfer { .. })
    }

    /// Runs a free daily transfer request at `now_unix`, returning `None` if `req` is another kind.
    pub fn execute_free_transfers_rpc_at(
        chain: &ChainDomain,
        req: &NodeRpcRequest,
        ledger: &mut PersistentLedger,
        unsettled_fee_bits: &mut i128,
        rules: &ProtocolRules,
        now_unix: u64,
    ) -> io::Result<Option<(NodeRpcResponse, bool)>> {
        if !is_free_transfer_request(req) {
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

/// Held payments (`CreateHeldPayment`, `ClaimOrReclaimHeldPayment`) and expired-payment refunds.
pub mod held_payments {
    use super::*;

    /// Whether `req` is a held-payment request.
    pub fn is_held_payment_request(req: &NodeRpcRequest) -> bool {
        matches!(
            req,
            NodeRpcRequest::CreateHeldPayment { .. }
                | NodeRpcRequest::ClaimOrReclaimHeldPayment { .. }
        )
    }

    /// Runs a held-payment request at `now_unix`, returning `None` if `req` is another kind.
    pub fn execute_held_payments_rpc_at(
        chain: &ChainDomain,
        req: &NodeRpcRequest,
        ledger: &mut PersistentLedger,
        unsettled_fee_bits: &mut i128,
        rules: &ProtocolRules,
        now_unix: u64,
    ) -> io::Result<Option<(NodeRpcResponse, bool)>> {
        if !is_held_payment_request(req) {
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

    /// Returns every held payment that has expired unclaimed by `time_unix` to its sender
    /// (`xcr_state_transition::held_payments::refund_expired`), and returns how many it refunded.
    pub fn refund_expired_held_payments(
        chain: &ChainDomain,
        ledger: &mut PersistentLedger,
        time_unix: u64,
    ) -> io::Result<usize> {
        // `CR-17`: Promote cold-evicted senders/recipients of expired open held payments BEFORE
        // `refund_expired` checks `ledger.accounts`.
        if ledger.has_cold_evicted_accounts() {
            let mut cold: Vec<xcr_primitives::Address> = Vec::new();
            for hp in ledger.held_payments.values() {
                if !hp.closed && hp.expiry_unix <= time_unix {
                    if !ledger.accounts.contains_key(&hp.sender) {
                        cold.push(hp.sender);
                    }
                    if !ledger.accounts.contains_key(&hp.recipient) {
                        cold.push(hp.recipient);
                    }
                }
            }
            ledger.promote_cold_accounts(&cold)?;
        }
        let records = xcr_state_transition::held_payments::refund_expired(chain, ledger, time_unix);
        let refunded = records.len();
        ledger.append_batch(records)?;
        Ok(refunded)
    }
}

/// Multi-claim drops (`CreateDrop`, `ClaimDrop`, `ReclaimDrop`).
pub mod drops {
    use super::*;

    /// Whether `req` is a drop request.
    pub fn is_drop_request(req: &NodeRpcRequest) -> bool {
        matches!(
            req,
            NodeRpcRequest::CreateDrop { .. }
                | NodeRpcRequest::ClaimDrop { .. }
                | NodeRpcRequest::ReclaimDrop { .. }
        )
    }

    /// Runs a drop request at `now_unix`, returning `None` if `req` is another kind.
    pub fn execute_drops_rpc_at(
        chain: &ChainDomain,
        req: &NodeRpcRequest,
        ledger: &mut PersistentLedger,
        unsettled_fee_bits: &mut i128,
        rules: &ProtocolRules,
        now_unix: u64,
    ) -> io::Result<Option<(NodeRpcResponse, bool)>> {
        if !is_drop_request(req) {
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

/// Verifiable burn receipts (`BurnWithReceipt`).
pub mod burn_receipts {
    use super::*;

    /// Whether `req` is a burn-receipt request.
    pub fn is_burn_receipt_request(req: &NodeRpcRequest) -> bool {
        matches!(req, NodeRpcRequest::BurnWithReceipt { .. })
    }

    /// Runs a burn-receipt request at `now_unix`, returning `None` if `req` is another kind.
    pub fn execute_burn_receipts_rpc_at(
        chain: &ChainDomain,
        req: &NodeRpcRequest,
        ledger: &mut PersistentLedger,
        unsettled_fee_bits: &mut i128,
        rules: &ProtocolRules,
        now_unix: u64,
    ) -> io::Result<Option<(NodeRpcResponse, bool)>> {
        if !is_burn_receipt_request(req) {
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
