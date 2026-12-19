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
//! Every node runs these handlers on the same operations, in the same order and at the same
//! time: the order and the time come from the epoch's seal (`contract_ops`,
//! `docs/CONSENSUS_PONC.md` §4.2.1). A handler must therefore decide everything from the
//! request, the ledger and the `now_unix` it is given, and never from the node's own clock.
//! Handlers do not change `AccountState::nonce`, so payment nonces never wait on a contract.

use std::collections::BTreeMap;
use std::io;
use std::time::{SystemTime, UNIX_EPOCH};
use xcr_primitives::ChainDomain;

use xcr_consensus::ProtocolRules;
#[cfg(test)]
use xcr_contracts::cheques::DigitalCheque;
#[cfg(test)]
use xcr_contracts::paychan::{PayChanVoucher, SubBitPayChanVoucher};
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::Hash32;
#[cfg(test)]
use xcr_primitives::{AccountState, Amount, MIN_BASE_FEE_BITS};
use xcr_wal_store::PersistentLedger;
#[cfg(test)]
use xcr_wal_store::WalRecord;

/// [`execute_contract_rpc_with_rules`] under the local devnet's genesis rules, for tests.
#[cfg(test)]
pub fn execute_contract_rpc(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    swap_offers: &mut BTreeMap<Hash32, (u64, Vec<u8>)>,
    unsettled_fee_bits: &mut i128,
) -> io::Result<(NodeRpcResponse, bool)> {
    execute_contract_rpc_with_rules(
        &crate::test_chain(),
        req,
        ledger,
        swap_offers,
        unsettled_fee_bits,
        &crate::test_genesis_rules(),
    )
}

/// Applies a contract RPC under `rules` (the rules in force at the node's current epoch).
/// Returns `(response, newly_mutated)`.
pub fn execute_contract_rpc_with_rules(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    swap_offers: &mut BTreeMap<Hash32, (u64, Vec<u8>)>,
    unsettled_fee_bits: &mut i128,
    rules: &ProtocolRules,
) -> io::Result<(NodeRpcResponse, bool)> {
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    execute_contract_rpc_at(
        chain,
        req,
        ledger,
        swap_offers,
        unsettled_fee_bits,
        rules,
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
    if let Some(outcome) = xcr_state_transition::execute(
        chain,
        req,
        ledger,
        &xcr_state_transition::Ctx::new(rules, now_unix),
    ) {
        return write_outcome(ledger, unsettled_fee_bits, outcome);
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

mod cheques;
pub mod swaps;

pub use xcr_state_transition::session_keys::limited_key_states;

/// Pays out of every milestone pledge what has fallen due by `time_unix`, a seal's time, after
/// the operations that seal lists (`xcr_state_transition::milestone_pledges::settle` decides), and returns
/// how many pledges changed.
pub fn settle_milestone_pledges(
    ledger: &mut PersistentLedger,
    time_unix: u64,
) -> io::Result<usize> {
    let records = xcr_state_transition::milestone_pledges::settle(ledger, time_unix);
    let changed = records.len();
    for record in records {
        ledger.append_nosync(record)?;
    }
    if changed > 0 {
        ledger.flush_wal()?;
    }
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
fn clamp_wire_response(resp: NodeRpcResponse) -> NodeRpcResponse {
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

/// Carries out what a sealed operation decided: writes its records to the log (which applies
/// them), holds its unburned fees until the seal, and replies with the state root after the
/// write. Returns `(response, newly_mutated)`.
pub(crate) fn write_outcome(
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i128,
    outcome: xcr_state_transition::Outcome,
) -> io::Result<(NodeRpcResponse, bool)> {
    match outcome {
        xcr_state_transition::Outcome::Answer(response) => {
            Ok((clamp_wire_response(response), false))
        }
        xcr_state_transition::Outcome::Write(change) => {
            let records_before = ledger.record_count();
            for split in &change.fees {
                crate::try_add_unsettled_fee(unsettled_fee_bits, split)?;
            }
            for record in change.records {
                ledger.append_nosync(record)?;
            }
            if ledger.record_count() > records_before {
                ledger.flush_wal()?;
            }
            Ok((
                clamp_wire_response(change.reply.into_response(ledger.state_merkle_root())),
                true,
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
