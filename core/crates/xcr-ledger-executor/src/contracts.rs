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

//! Layer-1 **Zero-Custody Programmable Settlement Contracts** (`HTLC`, `PayChan`, `Check`, `SwapOffer`).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: Contract execution and indivisible WAL batch application mirror
//!   `xcr_state_transition::tx_driver::execute_contract_op_into_wal` and delegate pure transition
//!   rules to `xcr_state_transition` and atomic WAL validation/staging to
//!   `xcr_state::wal_engine::WalEngine` (via `PersistentLedger::append_batch`).
//!
//! Every node runs these handlers on the same operations, in the same order and at the same
//! time: the order and the time come from the epoch's seal (`contract_ops`,
//! `docs/CONSENSUS_PONC.md` §4.2.1). A handler must therefore decide everything from the
//! request, the ledger and the `now_unix` it is given, and never from the node's own clock.
//! Handlers do not change `AccountState::nonce`, so payment nonces never wait on a contract.

use std::collections::BTreeMap;
use std::io;
#[cfg(test)]
use std::time::{SystemTime, UNIX_EPOCH};
use xcr_primitives::ChainDomain;

use xcr_consensus::ProtocolRules;
#[cfg(test)]
use xcr_contracts::cheques::DigitalCheque;
use xcr_contracts::cheques::DtnOfflineVoucher;
#[cfg(test)]
use xcr_contracts::paychan::{PayChanVoucher, SubBitPayChanVoucher};
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::Hash32;
#[cfg(test)]
use xcr_primitives::{AccountState, Amount, MIN_BASE_FEE_BITS};
use xcr_wal_store::PersistentLedger;
#[cfg(test)]
use xcr_wal_store::WalRecord;

pub use xcr_state_transition::script_vaults::covenant_oracle_price_bits;

/// [`execute_contract_rpc_at`] under the local devnet's genesis rules, for tests.
#[cfg(test)]
pub fn execute_contract_rpc(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    swap_offers: &mut BTreeMap<Hash32, (u64, Vec<u8>)>,
    unsettled_fee_bits: &mut i128,
) -> io::Result<(NodeRpcResponse, bool)> {
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    execute_contract_rpc_at(
        &crate::test_chain(),
        req,
        ledger,
        swap_offers,
        unsettled_fee_bits,
        &crate::test_genesis_rules(),
        now_unix,
    )
}

/// Applies a contract RPC at `now_unix`: the time of the seal that lists the operation, so
/// every node judges expiries and deadlines at the same moment.
pub fn execute_contract_rpc_at(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    swap_offers: &mut BTreeMap<Hash32, (u64, Vec<u8>)>,
    unsettled_fee_bits: &mut i128,
    rules: &ProtocolRules,
    now_unix: u64,
) -> io::Result<(NodeRpcResponse, bool)> {
    let (mut resp, mutated) =
        crate::conserving(ledger, unsettled_fee_bits, |ledger, unsettled_fee_bits| {
            execute_contract_rpc_unchecked(
                chain,
                req,
                ledger,
                swap_offers,
                unsettled_fee_bits,
                rules,
                now_unix,
            )
        })?;
    crate::refresh_receipt_state_root(&mut resp, mutated, ledger);
    Ok((resp, mutated))
}

fn execute_contract_rpc_unchecked(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    _swap_offers: &mut BTreeMap<Hash32, (u64, Vec<u8>)>,
    unsettled_fee_bits: &mut i128,
    rules: &ProtocolRules,
    now_unix: u64,
) -> io::Result<(NodeRpcResponse, bool)> {
    if let Some(res) =
        execute_from_state_transition(chain, req, ledger, unsettled_fee_bits, rules, now_unix)?
    {
        return Ok(res);
    }
    crate::exchange::execute_exchange_rpc_at(
        chain,
        req,
        ledger,
        unsettled_fee_bits,
        rules,
        now_unix,
    )
}

/// Live §3.4 Sans-I/O contract dispatch delegating directly to
/// [`xcr_state_transition::tx_driver::execute_contract_op_into_wal`] (`BI-H07`): evaluates `req`
/// via `xcr_state_transition::execute` and commits any emitted `Vec<WalRecord>` atomically through
/// `PersistentLedger::with_engine_and_sink` (`xcr_state::wal_engine::WalEngine`).
pub(crate) fn execute_from_state_transition(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i128,
    rules: &ProtocolRules,
    now_unix: u64,
) -> io::Result<Option<(NodeRpcResponse, bool)>> {
    // `RB1-CRIT-04`: Promote any cold-evicted accounts referenced by `req` BEFORE calling
    // `execute_contract_op_into_wal`, which evaluates `xcr_state_transition::execute` directly
    // against `engine.state().accounts` bypassing `PersistentLedger::append_batch`.
    let promoted = crate::executor::promote_cold_accounts_for_rpc(chain, ledger, req)?;
    let ctx = xcr_state_transition::Ctx::new(rules, now_unix);
    let sync_now = !ledger.engine().has_open_stage() && !ledger.engine().has_open_group();
    let executed = match ledger.with_engine_and_sink(|engine, sink| {
        xcr_state_transition::tx_driver::execute_contract_op_into_wal(
            engine, sink, chain, req, &ctx, sync_now,
        )
    }) {
        Ok(executed) => executed,
        Err(xcr_state_transition::tx_driver::ContractOpExecError::UnhandledRequest) => {
            return Ok(None);
        }
        Err(xcr_state_transition::tx_driver::ContractOpExecError::Wal(err)) => {
            let off_seal_hint = match req {
                NodeRpcRequest::FreeDailyTransfer {
                    sender, utc_day, ..
                } => ledger.seal_clock.and_then(|c| {
                    (*utc_day != c.day).then_some(xcr_wal_store::FreeTransferOffSealDay {
                        sender: *sender,
                        day: *utc_day,
                        seal_day: c.day,
                    })
                }),
                _ => None,
            };
            return Err(ledger.map_wal_engine_error_with_hint(err, off_seal_hint));
        }
    };
    // If any promoted cold account was removed from hot RAM (e.g. archived) by this op while no
    // outer stage/group is open, tombstone it in `DiskStateStore` so it can never resurrect.
    if executed.mutated
        && !promoted.is_empty()
        && !ledger.engine().has_open_stage()
        && !ledger.engine().has_open_group()
    {
        let removed: Vec<xcr_primitives::Address> = promoted
            .into_iter()
            .filter(|addr| !ledger.accounts.contains_key(addr))
            .collect();
        if !removed.is_empty() {
            let _ = ledger.tombstone_cold_accounts(&removed)?;
        }
    }
    let mut next_fees = *unsettled_fee_bits;
    for split in &executed.fees {
        crate::try_add_unsettled_fee(&mut next_fees, split)?;
    }
    *unsettled_fee_bits = next_fees;
    Ok(Some((
        clamp_wire_response(executed.response),
        executed.mutated,
    )))
}

/// Live §3.4 Sans-I/O contract dispatch delegating directly to
/// [`xcr_state_transition::tx_driver::execute_contract_op_into_wal`] (`BI-H07`), wrapped in
/// release-enforced bit-for-bit monetary conservation and post-commit state-root refresh.
pub(crate) fn execute_contract_op_conserving(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i128,
    rules: &ProtocolRules,
    now_unix: u64,
) -> io::Result<(NodeRpcResponse, bool)> {
    let (mut resp, mutated) =
        crate::conserving(ledger, unsettled_fee_bits, |ledger, unsettled_fee_bits| {
            execute_from_state_transition(chain, req, ledger, unsettled_fee_bits, rules, now_unix)?
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "request not handled by execute_contract_op_into_wal",
                    )
                })
        })?;
    crate::refresh_receipt_state_root(&mut resp, mutated, ledger);
    Ok((resp, mutated))
}

pub mod swaps;

pub use xcr_state_transition::session_keys::limited_key_states;

/// Executes [`NodeRpcRequest::SpendScriptVault`] with full `CovenantEvalCtx` + `CredScriptTxContext`
/// evaluation (`[S2-CRIT-3]`) and an optional explicit attested `oracle_price_override` (falling
/// back to [`covenant_oracle_price_bits`] when `None`), under release-enforced conservation.
#[allow(clippy::too_many_arguments)]
pub fn execute_spend_script_vault_with_oracle_price(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    oracle_price_override: Option<u128>,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i128,
    rules: &ProtocolRules,
    now_unix: u64,
) -> io::Result<(NodeRpcResponse, bool)> {
    if oracle_price_override.is_none() && matches!(req, NodeRpcRequest::SpendScriptVault { .. }) {
        return execute_contract_op_conserving(
            chain,
            req,
            ledger,
            unsettled_fee_bits,
            rules,
            now_unix,
        );
    }
    let (mut resp, mutated) =
        crate::conserving(ledger, unsettled_fee_bits, |ledger, unsettled_fee_bits| {
            let ctx = xcr_state_transition::Ctx::new(rules, now_unix);
            let outcome = xcr_state_transition::script_vaults::spend_with_oracle_price(
                chain,
                req,
                ledger,
                &ctx,
                oracle_price_override,
            );
            commit_outcome_into_wal(ledger, unsettled_fee_bits, outcome)
        })?;
    crate::refresh_receipt_state_root(&mut resp, mutated, ledger);
    Ok((resp, mutated))
}

/// Verifies and settles a [`DtnOfflineVoucher`] at `(current_epoch, hop_count)` (`[E-07]`) under
/// release-enforced bit-for-bit monetary conservation.
#[allow(clippy::too_many_arguments)]
pub fn execute_dtn_offline_voucher(
    chain: &ChainDomain,
    voucher: &DtnOfflineVoucher,
    current_epoch: u64,
    hop_count: u8,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i128,
    rules: &ProtocolRules,
    now_unix: u64,
) -> io::Result<(NodeRpcResponse, bool)> {
    let (mut resp, mutated) =
        crate::conserving(ledger, unsettled_fee_bits, |ledger, unsettled_fee_bits| {
            let ctx = xcr_state_transition::Ctx::new(rules, now_unix);
            let outcome = xcr_state_transition::cheques::execute_dtn_offline_voucher(
                chain,
                voucher,
                current_epoch,
                hop_count,
                ledger,
                &ctx,
            );
            commit_outcome_into_wal(ledger, unsettled_fee_bits, outcome)
        })?;
    crate::refresh_receipt_state_root(&mut resp, mutated, ledger);
    Ok((resp, mutated))
}

/// Pays out of every milestone pledge what has fallen due by `time_unix`, a seal's time, after
/// the operations that seal lists (`xcr_state_transition::milestone_pledges::settle` decides), and returns
/// how many pledges changed.
pub fn settle_milestone_pledges(
    ledger: &mut PersistentLedger,
    time_unix: u64,
) -> io::Result<usize> {
    // `CR-17`: Promote cold-evicted creators, beneficiaries, and backers referenced by live
    // milestone pledges BEFORE `milestone_pledges::settle` inspects `ledger.accounts`.
    if ledger.has_cold_evicted_accounts() {
        let mut cold: Vec<xcr_primitives::Address> = Vec::new();
        for p in ledger.milestone_pledges.values() {
            if p.is_live() {
                if !ledger.accounts.contains_key(&p.creator) {
                    cold.push(p.creator);
                }
                if !ledger.accounts.contains_key(&p.beneficiary) {
                    cold.push(p.beneficiary);
                }
                for &(backer, _) in &p.pledges {
                    if !ledger.accounts.contains_key(&backer) {
                        cold.push(backer);
                    }
                }
                for &(backer, _) in &p.owed {
                    if !ledger.accounts.contains_key(&backer) {
                        cold.push(backer);
                    }
                }
            }
        }
        ledger.promote_cold_accounts(&cold)?;
    }
    let records = xcr_state_transition::milestone_pledges::settle(ledger, time_unix);
    let changed = records.len();
    ledger.append_batch(records)?;
    Ok(changed)
}

/// Truncates `s` at a UTF-8 char boundary so its encoded byte length fits within `max_bytes`.
fn clamp_utf8_bytes(mut s: String, max_bytes: usize) -> String {
    if s.len() > max_bytes {
        let mut end = max_bytes;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
    }
    s
}

/// Ensures wire-bounded string fields in `resp` fit within the RPC wire codec's `Str(256)` cap.
pub(crate) fn clamp_wire_response(resp: NodeRpcResponse) -> NodeRpcResponse {
    match resp {
        NodeRpcResponse::ContractReceipt {
            accepted,
            contract_id,
            amount,
            new_state_root,
            message,
        } => NodeRpcResponse::ContractReceipt {
            accepted,
            contract_id,
            amount,
            new_state_root,
            message: clamp_utf8_bytes(message, 256),
        },
        NodeRpcResponse::Error(msg) => NodeRpcResponse::Error(clamp_utf8_bytes(msg, 256)),
        other => other,
    }
}

/// Single canonical WAL commit helper for extra-parameterized [`xcr_state_transition::Outcome`]
/// transitions whose parameters extend beyond `xcr_state_transition::execute` (`epoch`, `network`,
/// `ConsensusTx`, `MultidimensionalFeeMarket`, `PoolCurve`, etc.).
///
/// Mirrors [`xcr_state_transition::tx_driver::execute_contract_op_into_wal`] identically:
/// validates `unsettled_fee_bits` bounds first, commits all `change.records` indivisibly through
/// `PersistentLedger::append_batch` (`xcr_state::wal_engine::WalEngine::validate_and_append_batch`),
/// updates `unsettled_fee_bits` only after the WAL batch succeeds, and replies with the
/// post-commit state root. Returns `(response, newly_mutated)`.
pub(crate) fn commit_outcome_into_wal(
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i128,
    outcome: xcr_state_transition::Outcome,
) -> io::Result<(NodeRpcResponse, bool)> {
    match outcome {
        xcr_state_transition::Outcome::Answer(response) => {
            Ok((clamp_wire_response(response), false))
        }
        xcr_state_transition::Outcome::Write(change) => {
            let mut next_fees = *unsettled_fee_bits;
            for split in &change.fees {
                crate::try_add_unsettled_fee(&mut next_fees, split)?;
            }
            let records_applied = change.records.len();
            ledger.append_batch(change.records)?;
            *unsettled_fee_bits = next_fees;
            Ok((
                clamp_wire_response(change.reply.into_response(ledger.state_merkle_root())),
                records_applied > 0,
            ))
        }
    }
}

#[cfg(test)]
mod metered_cheques_tests;
#[cfg(test)]
mod milestone_pledges_tests;
#[cfg(test)]
mod paychan_subbit_tests;
#[cfg(test)]
mod tests;
