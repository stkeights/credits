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

//! **The quantum-safe shielded pool on the node** (`docs/QUANTUM_READINESS.md` item 14, stage 5),
//! including **Cheat-Proof Branch-B Legacy Estate Sweeps** (`PoolTx::legacy_sweep`).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: Shielded-pool execution, note-tree frontier updates, and
//!   `PoolTx::legacy_sweep` estate sweeps determine post-seal ledger state; unilateral edits fork
//!   Mainnet. Pure frozen consensus rules (including legacy-sweep inline-credit stripping and
//!   estate-cascade expansion) delegate to `xcr_state_transition::pq_pool` +
//!   `xcr_state_transition::tx_driver` and indivisible WAL batch commits delegate to
//!   `xcr_state::wal_engine::WalEngine` (via `PersistentLedger::append_batch`).

use std::collections::BTreeMap;
use std::io;
use std::path::Path;

use xcr_consensus::ProtocolRules;
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::{Address, ChainDomain, Hash32};
use xcr_stark::StarkParams;
use xcr_stark::field::Fp;
use xcr_stark::rpo;
use xcr_stark_circuits::pool::{
    NoteFrontier, TREE_DEPTH, digest_bytes, digest_from_bytes, global_position,
};
use xcr_state_transition::pq_pool::CorruptFrontier;
use xcr_wal_store::PersistentLedger;
use xcr_wire_protocol::rpc::{MAX_POOL_WITNESS_POSITIONS, PoolWitnessWire};

pub use xcr_state_transition::pq_pool::{
    decode_emergency_exit_payload, emergency_exit_binding, encode_emergency_exit_payload,
    era_migration_revival_binding,
};

use crate::StealthAnnouncement;
use crate::inheritance::{StealthAnnouncementDelta, apply_estate_cascade_output_staged};

// For the tests, which `use super::*`.
#[cfg(test)]
use xcr_primitives::Amount;
#[cfg(test)]
use xcr_stark_circuits::pool_tx::PoolTx;
#[cfg(test)]
use xcr_wal_store::WalRecord;

/// Returns `true` when `req` is handled by the quantum-safe shielded pool executor.
pub fn is_pq_pool_request(req: &NodeRpcRequest) -> bool {
    matches!(
        req,
        NodeRpcRequest::PqPoolTransact { .. }
            | NodeRpcRequest::GetPqPoolNotes { .. }
            | NodeRpcRequest::CheckPqNullifiers { .. }
            | NodeRpcRequest::GetPoolWitnesses { .. }
            | NodeRpcRequest::SubmitEraMigrationRevival { .. }
            | NodeRpcRequest::SubmitEmergencyPoolExit { .. }
    )
}

fn rpo_merge_bytes(left: &[u8; 32], right: &[u8; 32]) -> io::Result<[u8; 32]> {
    let l = digest_from_bytes(left).ok_or_else(|| corrupt(CorruptFrontier))?;
    let r = digest_from_bytes(right).ok_or_else(|| corrupt(CorruptFrontier))?;
    Ok(digest_bytes(&rpo::merge(&l, &r)))
}

fn pool_rpo_empty_roots() -> &'static [[u8; 32]; TREE_DEPTH + 1] {
    static EMPTY: std::sync::OnceLock<[[u8; 32]; TREE_DEPTH + 1]> = std::sync::OnceLock::new();
    EMPTY.get_or_init(|| {
        let mut e = [[Fp::ZERO; 4]; TREE_DEPTH + 1];
        for d in 0..TREE_DEPTH {
            e[d + 1] = rpo::merge(&e[d], &e[d]);
        }
        let mut out = [[0u8; 32]; TREE_DEPTH + 1];
        for (dst, src) in out.iter_mut().zip(e.iter()) {
            *dst = digest_bytes(src);
        }
        out
    })
}

/// Builds a [`NodeRpcResponse::PoolWitnesses`] reply (`[S5-E2]`, `CR-16`) containing `O(log N)`
/// 32-level RPO Merkle authentication paths for up to [`MAX_POOL_WITNESS_POSITIONS`] requested
/// note positions in `era` (defaulting to `ledger.pq_pool_active_era`).
///
/// Uses `PersistentLedger`'s persistent append-only note-commitment + MMR index
/// (`<wal_path>.pool_notes.e<era>` / `<wal_path>.pool_mmr.e<era>`) to compute exact 32-level
/// sibling paths in `O(32)` disk lookups and `O(1)` RAM for ANY `era_note_count <= 2^32` (well
/// beyond `MAX_HOT_POOL_NOTE_CIPHERTEXTS = 4,096`).
pub fn build_pool_witnesses_response(
    ledger: &PersistentLedger,
    positions: &[u64],
    era: Option<u32>,
) -> io::Result<NodeRpcResponse> {
    if positions.len() > MAX_POOL_WITNESS_POSITIONS {
        return Ok(NodeRpcResponse::Error(format!(
            "GetPoolWitnesses exceeds maximum {} positions per request",
            MAX_POOL_WITNESS_POSITIONS
        )));
    }
    if ledger.engine().has_open_stage() || ledger.engine().has_open_group() {
        return Ok(NodeRpcResponse::Error(
            "GetPoolWitnesses unavailable while a WAL stage or group is open".to_owned(),
        ));
    }
    let target_era = era.unwrap_or(ledger.pq_pool_active_era);
    let total_notes = ledger.pq_pool_total_notes;
    if target_era > ledger.pq_pool_active_era {
        return Ok(NodeRpcResponse::PoolWitnesses {
            era: target_era,
            root: [0u8; 32],
            total_notes,
            witnesses: Vec::new(),
        });
    }

    let era_cap = 1u64 << TREE_DEPTH;
    let era_base = global_position(target_era, 0);
    let (era_root, era_note_count) = if target_era == ledger.pq_pool_active_era {
        let frontier = if ledger.pq_pool_frontier.is_empty() {
            NoteFrontier::default()
        } else {
            NoteFrontier::from_bytes(&ledger.pq_pool_frontier)
                .ok_or_else(|| corrupt(CorruptFrontier))?
        };
        let frontier_len = frontier.len();
        let count = if frontier_len > 0 {
            frontier_len
        } else {
            era_cap.min(total_notes.saturating_sub(era_base))
        };
        let root = if frontier_len > 0 {
            digest_bytes(&frontier.root())
        } else {
            [0u8; 32]
        };
        (root, count)
    } else {
        let root = ledger
            .retired_era_note_roots
            .get(&target_era)
            .copied()
            .unwrap_or([0u8; 32]);
        (root, era_cap.min(total_notes.saturating_sub(era_base)))
    };

    if positions.is_empty() || era_note_count == 0 {
        return Ok(NodeRpcResponse::PoolWitnesses {
            era: target_era,
            root: era_root,
            total_notes,
            witnesses: Vec::new(),
        });
    }

    let mut local_positions = Vec::with_capacity(positions.len());
    for &pos in positions {
        // Accept either global position (`(era << 32) | local`) or era-local position when in range.
        if let Some(rel) = pos.checked_sub(era_base)
            && rel < era_note_count
        {
            local_positions.push(rel);
        } else if target_era == 0 && pos < era_note_count {
            local_positions.push(pos);
        }
    }
    if local_positions.is_empty() {
        return Ok(NodeRpcResponse::PoolWitnesses {
            era: target_era,
            root: era_root,
            total_notes,
            witnesses: Vec::new(),
        });
    }

    // `CR-16` / `RB2-H1`: Query the persistent `O(32)`-lookup / `O(1)`-RAM 32-level MMR witness
    // index (works for ANY `era_note_count <= 2^32`, never allocating `Vec::with_capacity(era_note_count)`!).
    let Some((mut computed_root, mut raw_witnesses)) = ledger.build_pq_pool_merkle_witnesses(
        target_era,
        era_note_count,
        &local_positions,
        pool_rpo_empty_roots(),
        rpo_merge_bytes,
    )?
    else {
        // Historical commitments before the retained window are not locally available on disk
        // (e.g., pruned snapshot-synced node): return verified root/total_notes fail-closed.
        return Ok(NodeRpcResponse::PoolWitnesses {
            era: target_era,
            root: era_root,
            total_notes,
            witnesses: Vec::new(),
        });
    };

    let witnesses_verify =
        |root_to_check: [u8; 32], ws: &[xcr_wal_store::EraPoolWitness]| -> bool {
            if era_root != [0u8; 32] && root_to_check != era_root {
                return false;
            }
            let target_root = if era_root == [0u8; 32] {
                root_to_check
            } else {
                era_root
            };
            for (local_pos, leaf_cm, sibs) in ws {
                if sibs.len() != TREE_DEPTH {
                    return false;
                }
                let Some(mut cur) = digest_from_bytes(leaf_cm) else {
                    return false;
                };
                let mut idx = *local_pos;
                for sib in sibs {
                    let Some(sd) = digest_from_bytes(sib) else {
                        return false;
                    };
                    cur = if (idx & 1) == 0 {
                        rpo::merge(&cur, &sd)
                    } else {
                        rpo::merge(&sd, &cur)
                    };
                    idx >>= 1;
                }
                if digest_bytes(&cur) != target_root {
                    return false;
                }
            }
            true
        };

    if !witnesses_verify(computed_root, &raw_witnesses) {
        // `RB2-H1`: If the derived `.pool_mmr.e<era>` cache suffered header, peak, or non-peak
        // body corruption, auto-rebuild it cleanly once from `.pool_notes.e<era>` before failing
        // closed with `CorruptFrontier`.
        ledger.reset_pool_merkle_mmr_for_era(target_era)?;
        let Some((rebuilt_root, rebuilt_witnesses)) = ledger.build_pq_pool_merkle_witnesses(
            target_era,
            era_note_count,
            &local_positions,
            pool_rpo_empty_roots(),
            rpo_merge_bytes,
        )?
        else {
            return Err(corrupt(CorruptFrontier));
        };
        if !witnesses_verify(rebuilt_root, &rebuilt_witnesses) {
            return Err(corrupt(CorruptFrontier));
        }
        computed_root = rebuilt_root;
        raw_witnesses = rebuilt_witnesses;
    }

    let witnesses: Vec<PoolWitnessWire> = raw_witnesses
        .into_iter()
        .map(|(local_pos, leaf_cm, sibs)| {
            let siblings: Vec<Hash32> = sibs.into_iter().map(Hash32::from_bytes).collect();
            (
                global_position(target_era, local_pos as u32),
                Hash32::from_bytes(leaf_cm),
                siblings,
            )
        })
        .collect();

    let root = if era_root == [0u8; 32] {
        computed_root
    } else {
        era_root
    };
    Ok(NodeRpcResponse::PoolWitnesses {
        era: target_era,
        root,
        total_notes,
        witnesses,
    })
}

/// Executes [`NodeRpcRequest::SubmitEraMigrationRevival`] (`[E-05]`) under release-enforced
/// bit-for-bit monetary conservation.
pub fn execute_era_migration_revival(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i128,
    rules: &ProtocolRules,
) -> io::Result<(NodeRpcResponse, bool)> {
    if !ledger.pq_pool_frontier.is_empty()
        && NoteFrontier::from_bytes(&ledger.pq_pool_frontier).is_none()
    {
        return Err(corrupt(CorruptFrontier));
    }
    crate::contracts::execute_contract_op_conserving(
        chain,
        req,
        ledger,
        unsettled_fee_bits,
        rules,
        0,
    )
}

/// Promotes every transparent account touched by a decoded [`xcr_stark_circuits::pool_tx::PoolTx`]
/// (deposit sender, withdrawal recipient, legacy-sweep owner account + every `LegacySplitPolicy`
/// allocation destination, plus any rotated-key canonical owners) from cold disk state BEFORE
/// `xcr_state_transition::pq_pool` evaluates the transaction (`DA-C1-1`).
fn promote_cold_accounts_for_pool_tx(
    ledger: &mut PersistentLedger,
    tx: &xcr_stark_circuits::pool_tx::PoolTx,
) -> io::Result<()> {
    if !ledger.has_cold_evicted_accounts() {
        return Ok(());
    }
    let mut addrs: Vec<Address> = Vec::new();
    if let Some(dep) = &tx.deposit {
        addrs.push(dep.from);
    }
    if let Some(wd) = &tx.withdrawal {
        addrs.push(wd.to);
    }
    if let Some(ls) = &tx.legacy_sweep {
        addrs.push(ls.account);
        if let Some(policy) = ledger
            .legacy_states
            .get(&ls.account)
            .and_then(|st| st.policy.as_ref())
        {
            addrs.push(policy.owner);
            for alloc in &policy.allocations {
                addrs.push(alloc.destination);
            }
        }
    }
    promote_cold_addrs_with_rotations(ledger, addrs)
}

/// Promotes every transparent account touched by a PQ-pool [`NodeRpcRequest`] (`PqPoolTransact`,
/// `SubmitEmergencyPoolExit`, `SubmitEraMigrationRevival`) from cold disk state BEFORE
/// `xcr_state_transition::pq_pool` runs (`DA-C1-1`).
fn promote_cold_accounts_for_pq_pool_rpc(
    ledger: &mut PersistentLedger,
    req: &NodeRpcRequest,
) -> io::Result<()> {
    if !ledger.has_cold_evicted_accounts() {
        return Ok(());
    }
    match req {
        NodeRpcRequest::PqPoolTransact { tx_bytes } => {
            if let Some(tx) = xcr_stark_circuits::pool_tx::PoolTx::from_bytes(tx_bytes) {
                promote_cold_accounts_for_pool_tx(ledger, &tx)?;
            }
        }
        NodeRpcRequest::SubmitEmergencyPoolExit { recipient, .. } => {
            promote_cold_addrs_with_rotations(ledger, vec![*recipient])?;
        }
        NodeRpcRequest::SubmitEraMigrationRevival {
            revival_proof_bytes,
            ..
        } => {
            if let Some((deceased, _, _, _)) =
                xcr_state_transition::pq_pool::decode_legacy_sweep_era_revival_payload(
                    revival_proof_bytes,
                )
            {
                let mut addrs = vec![deceased];
                if let Some(policy) = ledger
                    .legacy_states
                    .get(&deceased)
                    .and_then(|st| st.policy.as_ref())
                {
                    addrs.push(policy.owner);
                    for alloc in &policy.allocations {
                        addrs.push(alloc.destination);
                    }
                }
                promote_cold_addrs_with_rotations(ledger, addrs)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn promote_cold_addrs_with_rotations(
    ledger: &mut PersistentLedger,
    mut addrs: Vec<Address>,
) -> io::Result<()> {
    let base_len = addrs.len();
    for i in 0..base_len {
        let addr = addrs[i];
        if let Some(owners) = ledger.active_pubkey_to_account.get(&addr) {
            for &owner in owners {
                addrs.push(owner);
            }
        }
    }
    let cold: Vec<Address> = addrs
        .into_iter()
        .filter(|addr| !ledger.accounts.contains_key(addr))
        .collect();
    if !cold.is_empty() {
        ledger.promote_cold_accounts(&cold)?;
    }
    Ok(())
}

/// Executes [`NodeRpcRequest::SubmitEmergencyPoolExit`] (`[E-06]`) under release-enforced
/// bit-for-bit monetary conservation, optionally overriding the Suite-`0x03` `StarkParams` (pass
/// `None` for canonical production verification).
pub fn execute_emergency_pool_exit(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i128,
    rules: &ProtocolRules,
    params: Option<&StarkParams>,
) -> io::Result<(NodeRpcResponse, bool)> {
    if !ledger.pq_pool_frontier.is_empty()
        && NoteFrontier::from_bytes(&ledger.pq_pool_frontier).is_none()
    {
        return Err(corrupt(CorruptFrontier));
    }
    promote_cold_accounts_for_pq_pool_rpc(ledger, req)?;
    if params.is_none() {
        return crate::contracts::execute_contract_op_conserving(
            chain,
            req,
            ledger,
            unsettled_fee_bits,
            rules,
            0,
        );
    }
    let (mut resp, mutated) =
        crate::conserving(ledger, unsettled_fee_bits, |ledger, unsettled_fee_bits| {
            let ctx = xcr_state_transition::Ctx::new(rules, 0);
            let outcome = xcr_state_transition::pq_pool::submit_emergency_pool_exit_with_params(
                chain, req, ledger, &ctx, params,
            )
            .map_err(corrupt)?;
            crate::contracts::commit_outcome_into_wal(ledger, unsettled_fee_bits, outcome)
        })?;
    crate::refresh_receipt_state_root(&mut resp, mutated, ledger);
    Ok((resp, mutated))
}

fn corrupt(_: CorruptFrontier) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, CorruptFrontier::MESSAGE)
}

/// Handles the pool's RPCs, for callers that keep no stealth announcements. A deposit is
/// charged to its Account's daily limit by the ledger, on the day of the seal it runs in.
pub fn execute_pq_pool_rpc(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i128,
    rules: &ProtocolRules,
) -> io::Result<Option<(NodeRpcResponse, bool)>> {
    let mut dummy_anns = BTreeMap::new();
    Ok(execute_pq_pool_rpc_full(
        chain,
        req,
        ledger,
        &mut dummy_anns,
        None,
        unsettled_fee_bits,
        rules,
    )?
    .map(|(r, m, _)| (r, m)))
}

/// Outcome of an RPC that may mutate ledger state and emit new stealth announcements.
pub type PoolRpcOutcome = (NodeRpcResponse, bool, Vec<(Address, StealthAnnouncement)>);

/// Full quantum-safe pool RPC handler (the rules are `xcr_state_transition::pq_pool`), supporting Branch-B
/// `LegacyPoolSweep` stealth announcements: a legacy sweep's estate is paid out here, after
/// the pool record and before the reply.
///
/// Short-circuits non-pool and read-only pool RPCs BEFORE opening a WAL stage or touching
/// `stealth_announcements` (`13 H-01`), and applies only the small emitted announcement delta
/// after conservation + durable WAL commit succeed (zero full-map clones, zero dry-run side
/// effects `13 M-01`).
#[allow(clippy::too_many_arguments)]
pub fn execute_pq_pool_rpc_full(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    stealth_announcements: &mut BTreeMap<Address, StealthAnnouncement>,
    data_dir: Option<&Path>,
    unsettled_fee_bits: &mut i128,
    rules: &ProtocolRules,
) -> io::Result<Option<PoolRpcOutcome>> {
    // Fast reject before entering `conserving` or allocating (`13 H-01`).
    if !is_pq_pool_request(req) {
        return Ok(None);
    }

    // Read-only pool queries never mutate state, WAL, or stealth announcements (`13 H-01`).
    match req {
        NodeRpcRequest::GetPqPoolNotes { start_index } => {
            let outcome =
                xcr_state_transition::pq_pool::notes(*start_index, ledger).map_err(corrupt)?;
            let (resp, mutated) =
                crate::contracts::commit_outcome_into_wal(ledger, unsettled_fee_bits, outcome)?;
            return Ok(Some((resp, mutated, Vec::new())));
        }
        NodeRpcRequest::CheckPqNullifiers { nullifiers } => {
            let outcome = xcr_state_transition::pq_pool::nullifier_status(nullifiers, ledger);
            let (resp, mutated) =
                crate::contracts::commit_outcome_into_wal(ledger, unsettled_fee_bits, outcome)?;
            return Ok(Some((resp, mutated, Vec::new())));
        }
        NodeRpcRequest::GetPoolWitnesses { positions, era } => {
            let resp = build_pool_witnesses_response(ledger, positions, *era)?;
            return Ok(Some((resp, false, Vec::new())));
        }
        _ => {}
    }

    // `DA-C1-1`: Promote every cold-evicted account touched by this PQ-pool RPC BEFORE running
    // `xcr-state-transition` so direct callers (not only `LedgerExecutor`) match full-RAM bit-for-bit.
    promote_cold_accounts_for_pq_pool_rpc(ledger, req)?;

    let records_before = ledger.record_count();
    let mut out = crate::conserving(ledger, unsettled_fee_bits, |ledger, unsettled_fee_bits| {
        execute_pq_pool_rpc_full_unchecked(
            chain,
            req,
            ledger,
            unsettled_fee_bits,
            rules,
            // The pool's rules read no clock (a deposit's daily limit is the ledger's), so the
            // context's time is never used here.
            &xcr_state_transition::Ctx::new(rules, 0),
        )
    })?;
    if let Some((ref mut resp, mutated, ref delta)) = out {
        crate::refresh_receipt_state_root(resp, mutated, ledger);
        if mutated && !ledger.engine().has_open_stage() {
            delta.apply_to_map(stealth_announcements);
            if ledger.record_count() > records_before
                && !ledger.engine().has_open_group()
                && let Some(dir) = data_dir
                && !delta.added.is_empty()
            {
                crate::append_stealth_announcements_batch(dir, &delta.added)?;
            }
            if !ledger.engine().has_open_group() && ledger.pq_pool_total_notes > 0 {
                let active_era = ledger.pq_pool_active_era;
                let era_base = global_position(active_era, 0);
                let active_count =
                    (1u64 << TREE_DEPTH).min(ledger.pq_pool_total_notes.saturating_sub(era_base));
                // `DA-C1-6`: Propagate MMR witness index I/O errors instead of silently dropping them.
                let _ = ledger.sync_pool_merkle_mmr(active_era, active_count, rpo_merge_bytes)?;
            }
        }
    }
    Ok(out.map(|(resp, mutated, delta)| (resp, mutated, delta.added)))
}

fn execute_pq_pool_rpc_full_unchecked(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i128,
    rules: &ProtocolRules,
    ctx: &xcr_state_transition::Ctx,
) -> io::Result<Option<(NodeRpcResponse, bool, StealthAnnouncementDelta)>> {
    match req {
        NodeRpcRequest::PqPoolTransact { tx_bytes } => {
            let t = xcr_state_transition::pq_pool::transact(chain, tx_bytes, ledger, ctx)
                .map_err(corrupt)?;
            commit_pool_outcome_staged(t.outcome, t.estate, ledger, unsettled_fee_bits).map(Some)
        }
        NodeRpcRequest::SubmitEraMigrationRevival { .. }
        | NodeRpcRequest::SubmitEmergencyPoolExit { .. } => {
            if !ledger.pq_pool_frontier.is_empty()
                && NoteFrontier::from_bytes(&ledger.pq_pool_frontier).is_none()
            {
                return Err(corrupt(CorruptFrontier));
            }
            let Some((resp, mutated)) = crate::contracts::execute_from_state_transition(
                chain,
                req,
                ledger,
                unsettled_fee_bits,
                rules,
                0,
            )?
            else {
                return Ok(None);
            };
            Ok(Some((resp, mutated, StealthAnnouncementDelta::default())))
        }
        _ => Ok(None),
    }
}

pub use xcr_state_transition::pq_pool::RootCheck;

/// Applies a decoded pool transaction: every check of the pool's rules (`xcr_state_transition::pq_pool`),
/// the deposit gate included, with the roots `roots` allows. `proof_verified` skips verifying
/// the proof a second time when the caller has just verified it against the same transaction.
/// The caller wraps it in [`crate::conserving`].
#[allow(clippy::too_many_arguments)]
pub fn apply_decoded_pool_tx(
    chain: &ChainDomain,
    tx: &xcr_stark_circuits::pool_tx::PoolTx,
    ledger: &mut PersistentLedger,
    stealth_announcements: &mut BTreeMap<Address, StealthAnnouncement>,
    data_dir: Option<&Path>,
    unsettled_fee_bits: &mut i128,
    rules: &ProtocolRules,
    roots: RootCheck<'_>,
    proof_verified: bool,
) -> io::Result<PoolRpcOutcome> {
    // `DA-C1-1`: Promote every cold-evicted account touched by `tx` BEFORE `transact_decoded`.
    promote_cold_accounts_for_pool_tx(ledger, tx)?;

    let records_before = ledger.record_count();
    let ctx = xcr_state_transition::Ctx::new(rules, 0);
    let t = xcr_state_transition::pq_pool::transact_decoded(
        chain,
        tx,
        ledger,
        &ctx,
        roots,
        proof_verified,
    )
    .map_err(corrupt)?;
    let (resp, mutated, delta) =
        commit_pool_outcome_staged(t.outcome, t.estate, ledger, unsettled_fee_bits)?;
    if mutated && !ledger.engine().has_open_stage() {
        delta.apply_to_map(stealth_announcements);
        if ledger.record_count() > records_before
            && !ledger.engine().has_open_group()
            && let Some(dir) = data_dir
            && !delta.added.is_empty()
        {
            crate::append_stealth_announcements_batch(dir, &delta.added)?;
        }
        if !ledger.engine().has_open_group() && ledger.pq_pool_total_notes > 0 {
            let active_era = ledger.pq_pool_active_era;
            let era_base = global_position(active_era, 0);
            let active_count =
                (1u64 << TREE_DEPTH).min(ledger.pq_pool_total_notes.saturating_sub(era_base));
            // `DA-C1-6`: Propagate MMR witness index I/O errors instead of silently dropping them.
            let _ = ledger.sync_pool_merkle_mmr(active_era, active_count, rpo_merge_bytes)?;
        }
    }
    Ok((resp, mutated, delta.added))
}

/// Writes what the pool's rules decided, expands any legacy sweep's estate cascade into the WAL
/// batch, and returns the reply plus the small `StealthAnnouncementDelta` to commit after
/// conservation succeeds (zero full-map clones, `13 H-01`).
fn commit_pool_outcome_staged(
    outcome: xcr_state_transition::Outcome,
    estate: Option<xcr_state_transition::pq_pool::EstatePayout>,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i128,
) -> io::Result<(NodeRpcResponse, bool, StealthAnnouncementDelta)> {
    let Some(e) = estate else {
        let (resp, mutated) =
            crate::contracts::commit_outcome_into_wal(ledger, unsettled_fee_bits, outcome)?;
        return Ok((resp, mutated, StealthAnnouncementDelta::default()));
    };
    let change = match outcome {
        xcr_state_transition::Outcome::Answer(response) => {
            return Ok((
                crate::contracts::clamp_wire_response(response),
                false,
                StealthAnnouncementDelta::default(),
            ));
        }
        xcr_state_transition::Outcome::Write(change) => change,
    };
    let mut next_fees = *unsettled_fee_bits;
    for split in &change.fees {
        crate::try_add_unsettled_fee(&mut next_fees, split)?;
    }
    let expanded = xcr_state_transition::pq_pool::expand_legacy_sweep_with_estate_cascade(
        change.records,
        &e,
        ledger,
    );
    let mutated = !expanded.records.is_empty();
    let delta = apply_estate_cascade_output_staged(expanded, ledger)?;
    *unsettled_fee_bits = next_fees;
    Ok((
        crate::contracts::clamp_wire_response(
            change.reply.into_response(ledger.state_merkle_root()),
        ),
        mutated,
        delta,
    ))
}

/// The node's side of the pool against a cheating client: a forged note tree, a note spent
/// twice, and a transaction proven for another network or run of it.
#[cfg(test)]
mod tests {
    use super::*;
    use xcr_crypto::{Keypair, SignatureScheme};
    use xcr_primitives::AccountState;
    use xcr_stark_circuits::pool::{NoteFrontier, NoteTree, SpendingKey, anchor_key, create_note};
    use xcr_stark_circuits::pool_air::SpendInput;
    use xcr_stark_circuits::pool_tx::{Deposit, build_pool_tx, build_pool_tx_in_era};

    const FEE: u64 = 10;

    struct World {
        _dir: std::path::PathBuf,
        ledger: PersistentLedger,
        fees: i128,
        account: Keypair,
        alice: SpendingKey,
        /// The note tree as the node holds it.
        tree: NoteTree,
    }

    fn pool_rules() -> ProtocolRules {
        ProtocolRules {
            // Synthetic 1,000-bit unit tests pay `FEE = 10` bits per tx; disable base-fee scaling
            // here so proof-verification/replay/era logic runs with small note values.
            min_base_fee_bits: 0,
            ..crate::test_genesis_rules()
        }
    }

    fn world(name: &str) -> World {
        let dir = std::env::temp_dir().join(format!("xcr_pq_pool_{name}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut ledger = PersistentLedger::open(dir.join("credit.wal")).unwrap();
        ledger
            .append(WalRecord::RecordEpochSettlement {
                epoch: xcr_primitives::EpochId(1),
                minted_emission: Amount::from_credits(100).unwrap(),
                worker_fees: Amount::ZERO,
                burned_fees: Amount::ZERO,
                payouts: Vec::new(),
            })
            .unwrap();
        let account = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x91; 32]);
        ledger
            .append(WalRecord::UpsertAccount {
                address: account.address(),
                public_key: account.public_key(),
                state: AccountState::new(
                    Amount::from_credits(100).unwrap(),
                    Amount::from_credits(100).unwrap(),
                ),
            })
            .unwrap();
        World {
            _dir: dir,
            ledger,
            fees: 0,
            account,
            alice: SpendingKey::from_seed(&[0x92; 32]),
            tree: NoteTree::new(),
        }
    }

    fn submit(w: &mut World, chain: &ChainDomain, tx: &PoolTx) -> (bool, String) {
        let req = NodeRpcRequest::PqPoolTransact {
            tx_bytes: tx.to_bytes(),
        };
        match execute_pq_pool_rpc(chain, &req, &mut w.ledger, &mut w.fees, &pool_rules())
            .unwrap()
            .unwrap()
            .0
        {
            NodeRpcResponse::ContractReceipt {
                accepted, message, ..
            } => (accepted, message),
            other => panic!("unexpected response {other:?}"),
        }
    }

    /// A deposit of `amount` into a note for Alice, proven and signed for `chain`.
    fn deposit_tx(w: &mut World, chain: &ChainDomain, amount: u64, seed: u8) -> PoolTx {
        let out = create_note(&w.alice.address(), amount - FEE, b"", &[seed; 32]).unwrap();
        let deposit = Deposit {
            from: w.account.address(),
            amount,
            public_key: w.account.public_key(),
            signature: Vec::new(),
        };
        let mut tx = build_pool_tx(
            chain,
            w.tree.root(),
            &[],
            &[out],
            FEE,
            Some(deposit),
            None,
            [seed; 32],
        )
        .unwrap();
        let sig = w
            .account
            .sign_publishing_key_bundle(tx.tx_id(chain).as_bytes())
            .unwrap();
        tx.deposit.as_mut().unwrap().signature = sig.to_bytes();
        tx
    }

    /// Spends Alice's note at `pos` in `tree` to a fresh note of `value - FEE`.
    fn spend_tx(w: &World, tree: &NoteTree, pos: u32, value: u64, seed: u8) -> PoolTx {
        let note = w
            .alice
            .incoming_viewing_key()
            .decrypt(&note_from_ledger(w, pos))
            .unwrap();
        assert_eq!(note.value, value);
        let input = SpendInput {
            note,
            position: pos,
            path: tree.path(u64::from(pos)).unwrap(),
            ask: w.alice.ask,
            nk: w.alice.nk,
        };
        let out = create_note(&w.alice.address(), value - FEE, b"", &[seed; 32]).unwrap();
        build_pool_tx(
            &crate::test_chain(),
            tree.root(),
            &[input],
            &[out],
            FEE,
            None,
            None,
            [seed; 32],
        )
        .unwrap()
    }

    /// The encrypted note at `pos`, as the node serves it.
    fn note_from_ledger(w: &World, pos: u32) -> xcr_stark_circuits::pool::EncryptedNote {
        xcr_stark_circuits::pool_tx::note_from_bytes(&w.ledger.pq_pool_notes[pos as usize]).unwrap()
    }

    fn accept_deposit(w: &mut World, amount: u64, seed: u8) -> u32 {
        let chain = crate::test_chain();
        let tx = deposit_tx(w, &chain, amount, seed);
        assert!(submit(w, &chain, &tx).0);
        w.tree.append(tx.outputs[0].cm).unwrap() as u32
    }

    /// A deposit of `amount` into two notes for Alice, under `rules`.
    fn two_note_deposit(
        w: &mut World,
        amount: u64,
        seed: u8,
    ) -> (PoolTx, Vec<xcr_stark_circuits::pool::Note>) {
        let chain = crate::test_chain();
        let half = (amount - FEE) / 2;
        let a = create_note(&w.alice.address(), half, b"", &[seed; 32]).unwrap();
        let b = create_note(
            &w.alice.address(),
            amount - FEE - half,
            b"",
            &[seed ^ 0xff; 32],
        )
        .unwrap();
        let notes = vec![a.0.clone(), b.0.clone()];
        let deposit = Deposit {
            from: w.account.address(),
            amount,
            public_key: w.account.public_key(),
            signature: Vec::new(),
        };
        let mut tx = build_pool_tx(
            &chain,
            w.tree.root(),
            &[],
            &[a, b],
            FEE,
            Some(deposit),
            None,
            [seed; 32],
        )
        .unwrap();
        let sig = w
            .account
            .sign_publishing_key_bundle(tx.tx_id(&chain).as_bytes())
            .unwrap();
        tx.deposit.as_mut().unwrap().signature = sig.to_bytes();
        (tx, notes)
    }

    fn submit_under(w: &mut World, tx: &PoolTx, rules: &ProtocolRules) -> (bool, String) {
        let req = NodeRpcRequest::PqPoolTransact {
            tx_bytes: tx.to_bytes(),
        };
        match execute_pq_pool_rpc(
            &crate::test_chain(),
            &req,
            &mut w.ledger,
            &mut w.fees,
            rules,
        )
        .unwrap()
        .unwrap()
        .0
        {
            NodeRpcResponse::ContractReceipt {
                accepted, message, ..
            } => (accepted, message),
            other => panic!("unexpected response {other:?}"),
        }
    }

    /// Proves CLAIM-SAFE-17.
    #[test]
    fn a_full_note_tree_starts_a_new_era_whose_notes_are_spendable() {
        let mut w = world("note_eras");
        // A note tree one note short of full (`2^32 - 1` notes), as the ledger would hold it.
        let mut almost_full = ((1u64 << 32) - 1).to_le_bytes().to_vec();
        almost_full.extend(std::iter::repeat_n(
            0u8,
            32 * xcr_stark_circuits::pool::TREE_DEPTH,
        ));
        let start = NoteFrontier::from_bytes(&almost_full).unwrap();
        w.ledger
            .append(WalRecord::UpsertPqPool {
                tx_id: Hash32([0x5e; 32]),
                nullifiers: Vec::new(),
                notes: Vec::new(),
                roots: Vec::new(),
                frontier: almost_full,
                new_pool_balance: Amount::ZERO,
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            })
            .unwrap();

        // Refused: without eras, a deposit whose second note does not fit is refused whole.
        let (tx, notes) = two_note_deposit(&mut w, 2_000, 0x50);
        let no_eras = ProtocolRules {
            pool_note_eras: false,
            ..pool_rules()
        };
        let before = (w.ledger.pq_pool_balance, w.ledger.record_count());
        let (accepted, msg) = submit_under(&mut w, &tx, &no_eras);
        assert!(!accepted && msg.contains("note tree full"), "{msg}");
        assert_eq!((w.ledger.pq_pool_balance, w.ledger.record_count()), before);

        // With eras: the first note fills the tree, whose root becomes an anchor for good, and
        // the second starts era 1 at position 0.
        let eras = pool_rules();
        assert!(eras.pool_note_eras);
        let (accepted, msg) = submit_under(&mut w, &tx, &eras);
        assert!(accepted, "{msg}");
        let mut full = start.clone();
        full.append(notes[0].commitment()).unwrap();
        assert!(
            w.ledger
                .pq_pool_roots
                .contains(&anchor_key(0, &full.root()))
        );
        let mut era1 = NoteTree::new();
        let pos = era1.append(notes[1].commitment()).unwrap() as u32;
        assert_eq!(pos, 0);
        // The era-1 root is an anchor of era 1 only.
        assert!(
            w.ledger
                .pq_pool_roots
                .contains(&anchor_key(1, &era1.root()))
        );
        assert!(
            !w.ledger
                .pq_pool_roots
                .contains(&anchor_key(0, &era1.root()))
        );
        assert_eq!(
            NoteFrontier::from_bytes(&w.ledger.pq_pool_frontier)
                .unwrap()
                .len(),
            1
        );

        // The new era's note is spent against the new era's root, in era 1. Claimed as an era-0
        // spend (whose nullifier would be the one an era-0 note at index 0 with this commitment
        // has), the same root is refused.
        let input = SpendInput {
            note: notes[1].clone(),
            position: pos,
            path: era1.path(u64::from(pos)).unwrap(),
            ask: w.alice.ask,
            nk: w.alice.nk,
        };
        let out = create_note(&w.alice.address(), notes[1].value - FEE, b"", &[0x52; 32]).unwrap();
        let spend_in = |era: u32| {
            build_pool_tx_in_era(
                &crate::test_chain(),
                era,
                era1.root(),
                std::slice::from_ref(&input),
                std::slice::from_ref(&out),
                FEE,
                None,
                None,
                [0x53; 32],
            )
            .unwrap()
        };
        let as_era0 = spend_in(0);
        let (accepted, msg) = submit_under(&mut w, &as_era0, &eras);
        assert!(!accepted && msg.contains("unknown note-tree root"), "{msg}");
        let spend = spend_in(1);
        assert_ne!(spend.nullifiers, as_era0.nullifiers);
        let (accepted, msg) = submit_under(&mut w, &spend, &eras);
        assert!(accepted, "{msg}");
    }

    /// Proves CLAIM-SAFE-17.
    #[test]
    fn a_spend_claiming_a_later_era_for_an_era_0_root_is_refused() {
        let mut w = world("era_claim");
        let pos = accept_deposit(&mut w, 1_000, 0x61);
        let note = w
            .alice
            .incoming_viewing_key()
            .decrypt(&note_from_ledger(&w, pos))
            .unwrap();
        let input = SpendInput {
            note,
            position: pos,
            path: w.tree.path(u64::from(pos)).unwrap(),
            ask: w.alice.ask,
            nk: w.alice.nk,
        };
        let out = create_note(&w.alice.address(), 1_000 - 2 * FEE, b"", &[0x62; 32]).unwrap();
        let spend_in = |era: u32| {
            build_pool_tx_in_era(
                &crate::test_chain(),
                era,
                w.tree.root(),
                std::slice::from_ref(&input),
                std::slice::from_ref(&out),
                FEE,
                None,
                None,
                [0x63; 32],
            )
            .unwrap()
        };
        // A well-formed proof for era 1 over an era-0 root: its nullifier differs from the
        // note's real one, so accepting it would let the note be spent twice.
        let claimed = spend_in(1);
        assert_eq!(claimed.verify_proof(&crate::test_chain()), Ok(()));
        let honest = spend_in(0);
        assert_ne!(claimed.nullifiers, honest.nullifiers);
        let before = (w.ledger.pq_pool_balance, w.ledger.record_count());
        let (accepted, msg) = submit(&mut w, &crate::test_chain(), &claimed);
        assert!(!accepted && msg.contains("unknown note-tree root"), "{msg}");
        assert_eq!((w.ledger.pq_pool_balance, w.ledger.record_count()), before);
        // The same note spent in its own era goes through, and then never again.
        assert!(submit(&mut w, &crate::test_chain(), &honest).0);
        let (accepted, msg) = submit(&mut w, &crate::test_chain(), &claimed);
        assert!(!accepted, "{msg}");
    }

    /// Proves CLAIM-SAFE-17b.
    #[test]
    fn wallets_bypass_ml_kem_trial_decryption_via_lightweight_view_tag() {
        use xcr_stark_circuits::pool::{cheap_kex_view_tag, digest_bytes};
        use xcr_stark_circuits::pool_tx::{note_bytes, note_from_bytes};

        let mut w = world("view_tag_bypass");
        let chain = crate::test_chain();
        let rules = pool_rules();
        let bob = SpendingKey::from_seed(&[0xb1; 32]);
        let carol = SpendingKey::from_seed(&[0xc1; 32]);

        let sign_deposit = |w: &mut World,
                            outputs: &[(
            xcr_stark_circuits::pool::Note,
            xcr_stark_circuits::pool::EncryptedNote,
        )],
                            amount: u64,
                            seed: u8| {
            let deposit = Deposit {
                from: w.account.address(),
                amount,
                public_key: w.account.public_key(),
                signature: Vec::new(),
            };
            let mut tx = build_pool_tx(
                &chain,
                w.tree.root(),
                &[],
                outputs,
                FEE,
                Some(deposit),
                None,
                [seed; 32],
            )
            .unwrap();
            let sig = w
                .account
                .sign_publishing_key_bundle(tx.tx_id(&chain).as_bytes())
                .unwrap();
            tx.deposit.as_mut().unwrap().signature = sig.to_bytes();
            tx
        };

        // 1. Submit two V2 tagged notes for Alice through `PqPoolTransact`.
        let alice_v2_a =
            create_note(&w.alice.tagged_address(), 1_200, b"v2-a", &[0x11; 32]).unwrap();
        let alice_v2_b =
            create_note(&w.alice.tagged_address(), 1_800, b"v2-b", &[0x12; 32]).unwrap();
        assert!(alice_v2_a.1.ephemeral_x25519.is_some());
        assert!(alice_v2_b.1.ephemeral_x25519.is_some());
        let tagged_tx = sign_deposit(
            &mut w,
            &[alice_v2_a.clone(), alice_v2_b.clone()],
            3_000 + FEE,
            0x13,
        );
        let (accepted, msg) = submit(&mut w, &chain, &tagged_tx);
        assert!(accepted, "{msg}");
        let pos_v2_a = w.tree.append(tagged_tx.outputs[0].cm).unwrap() as u32;
        w.tree.append(tagged_tx.outputs[1].cm).unwrap();

        // 2. Submit one legacy V1 untagged note for Alice + one V2 tagged decoy note for Bob.
        let alice_v1 = create_note(&w.alice.address(), 900, b"v1-legacy", &[0x14; 32]).unwrap();
        let bob_v2 = create_note(&bob.tagged_address(), 1_100, b"bob-v2", &[0x15; 32]).unwrap();
        assert!(alice_v1.1.ephemeral_x25519.is_none());
        assert!(alice_v1.1.pq_view_tag);
        assert!(bob_v2.1.ephemeral_x25519.is_some());
        let mixed_tx = sign_deposit(&mut w, &[alice_v1.clone(), bob_v2], 2_000 + FEE, 0x16);
        let (accepted, msg) = submit(&mut w, &chain, &mixed_tx);
        assert!(accepted, "{msg}");
        w.tree.append(mixed_tx.outputs[0].cm).unwrap();
        w.tree.append(mixed_tx.outputs[1].cm).unwrap();

        // 3. Spend one of Alice's V2 tagged notes into a fresh V2 tagged change note + Carol decoy.
        let spend_in = SpendInput {
            note: alice_v2_a.0.clone(),
            position: pos_v2_a,
            path: w.tree.path(u64::from(pos_v2_a)).unwrap(),
            ask: w.alice.ask,
            nk: w.alice.nk,
        };
        let alice_v2_c =
            create_note(&w.alice.tagged_address(), 700, b"v2-change", &[0x17; 32]).unwrap();
        let carol_v2 =
            create_note(&carol.tagged_address(), 500 - FEE, b"carol-v2", &[0x18; 32]).unwrap();
        let spend = build_pool_tx(
            &chain,
            w.tree.root(),
            &[spend_in],
            &[alice_v2_c.clone(), carol_v2],
            FEE,
            None,
            None,
            [0x19; 32],
        )
        .unwrap();
        let (accepted, msg) = submit(&mut w, &chain, &spend);
        assert!(accepted, "{msg}");
        w.tree.append(spend.outputs[0].cm).unwrap();
        w.tree.append(spend.outputs[1].cm).unwrap();

        // 4. Append 256 unrelated V2 tagged decoy notes for Bob/Carol into the ledger frontier so
        //    `GetPqPoolNotes` serves a realistic multi-page stream (> 256 unrelated V2 notes).
        const DECOY_COUNT: usize = 256;
        let bob_tagged = bob.tagged_address();
        let carol_tagged = carol.tagged_address();
        let mut frontier = NoteFrontier::from_bytes(&w.ledger.pq_pool_frontier).unwrap();
        let mut decoy_raw = Vec::with_capacity(DECOY_COUNT);
        for i in 0..DECOY_COUNT {
            let mut seed = [0u8; 32];
            seed[..8].copy_from_slice(&(i as u64 + 1).to_le_bytes());
            seed[8] = 0xde;
            let recip = if i % 2 == 0 {
                &bob_tagged
            } else {
                &carol_tagged
            };
            let (_, enc) = create_note(recip, 100 + i as u64, b"decoy", &seed).unwrap();
            assert!(enc.ephemeral_x25519.is_some());
            frontier.append(enc.cm).unwrap();
            w.tree.append(enc.cm).unwrap();
            decoy_raw.push(note_bytes(&enc));
        }
        w.ledger
            .append(WalRecord::UpsertPqPool {
                tx_id: Hash32([0x7b; 32]),
                nullifiers: Vec::new(),
                notes: decoy_raw,
                roots: vec![anchor_key(0, &frontier.root())],
                frontier: frontier.to_bytes(),
                new_pool_balance: w.ledger.pq_pool_balance,
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            })
            .unwrap();

        // 5. Read the full note stream back through `execute_pq_pool_rpc(GetPqPoolNotes)`.
        let mut fetched = Vec::new();
        let mut scanned_tree = NoteTree::new();
        let expected_total = (6 + DECOY_COUNT) as u64;
        let node_root = loop {
            let req = NodeRpcRequest::GetPqPoolNotes {
                start_index: fetched.len() as u64,
            };
            let (resp, mutated) =
                execute_pq_pool_rpc(&chain, &req, &mut w.ledger, &mut w.fees, &rules)
                    .unwrap()
                    .unwrap();
            assert!(!mutated);
            let NodeRpcResponse::PqPoolNotes {
                total_notes,
                notes,
                root,
                ..
            } = resp
            else {
                panic!("unexpected response {resp:?}");
            };
            assert_eq!(total_notes, expected_total);
            if notes.is_empty() {
                break root;
            }
            for raw in notes {
                let enc = note_from_bytes(&raw).expect("valid encoded note");
                scanned_tree.append(enc.cm).unwrap();
                fetched.push(enc);
            }
        };
        assert_eq!(fetched.len(), expected_total as usize);
        assert_eq!(digest_bytes(&scanned_tree.root()), node_root);
        assert_eq!(scanned_tree.root(), w.tree.root());

        // 6. Scan with Alice's IVK via `decrypt_with_stats`: assert 100% recall (3 hybrid V3 +
        //    1 untagged V3) and 0 false positives on the V3 PQ-hardened stream (`B-02` runs
        //    ML-KEM-768 before `pq_view_tag_v3` so a quantum X25519 break cannot cluster notes).
        let ivk = w.alice.incoming_viewing_key();
        let mut own_found = Vec::new();
        let mut unrelated_v3_total = 0usize;
        let mut legacy_untagged_found = false;
        for enc in &fetched {
            let (maybe_note, ran_ml_kem) = ivk.decrypt_with_stats(enc);
            match maybe_note {
                Some(note) => {
                    assert!(ran_ml_kem, "decryption of own note must run ML-KEM-768");
                    if enc.ephemeral_x25519.is_none() {
                        legacy_untagged_found = true;
                    }
                    own_found.push((note.value, note.memo.clone()));
                }
                None => {
                    assert!(
                        enc.ephemeral_x25519.is_some() && enc.pq_view_tag,
                        "every unrelated note in this stream is V3 PQ-tagged"
                    );
                    assert!(
                        ran_ml_kem,
                        "V3 PQ-view-tag notes must run ML-KEM-768 before tag rejection"
                    );
                    unrelated_v3_total += 1;
                }
            }
        }
        assert!(
            legacy_untagged_found,
            "untagged note without X25519 key must remain readable"
        );
        assert_eq!(
            own_found,
            vec![
                (1_200, b"v2-a".to_vec()),
                (1_800, b"v2-b".to_vec()),
                (900, b"v1-legacy".to_vec()),
                (700, b"v2-change".to_vec()),
            ]
        );
        assert_eq!(unrelated_v3_total, 2 + DECOY_COUNT);

        // 6b. Legacy V2 notes (`pq_view_tag = false`) still bypass ML-KEM-768 via the 1-byte
        //     X25519 `cheap_kex_view_tag` on >= 95% of unrelated notes (`<= 12 / 258`).
        let mut legacy_v2_ml_kem = 0usize;
        for enc in &fetched {
            if enc.ephemeral_x25519.is_some() && ivk.decrypt(enc).is_none() {
                let mut v2_decoy = enc.clone();
                v2_decoy.pq_view_tag = false;
                let (maybe_note, ran_ml_kem) = ivk.decrypt_with_stats(&v2_decoy);
                assert!(maybe_note.is_none());
                if ran_ml_kem {
                    legacy_v2_ml_kem += 1;
                }
            }
        }
        assert!(
            legacy_v2_ml_kem <= 12,
            "expected <= 12 ML-KEM decapsulations out of {unrelated_v3_total} unrelated legacy V2 notes, got {legacy_v2_ml_kem}"
        );

        // 7. Tampering `view_tag` or `ephemeral_x25519` fails both `ivk.decrypt` and `verify_proof`.
        let mut bad_tag_tx = tagged_tx.clone();
        bad_tag_tx.outputs[0].view_tag ^= 0x01;
        // V3 PQ-hardened notes run ML-KEM-768 before verifying `pq_view_tag_v3`.
        assert_eq!(ivk.decrypt_with_stats(&bad_tag_tx.outputs[0]), (None, true));
        assert!(bad_tag_tx.verify_proof(&chain).is_err());

        // Legacy V2 notes reject a flipped `view_tag` before invoking ML-KEM-768.
        let v2_eph_sk = [0x41u8; 32];
        let v2_eph_pub = xcr_crypto::x25519_basepoint(&v2_eph_sk);
        let v2_x_ss = xcr_crypto::x25519(&v2_eph_sk, &w.alice.scan_pub());
        let mut bad_v2_tag = tagged_tx.outputs[0].clone();
        bad_v2_tag.pq_view_tag = false;
        bad_v2_tag.ephemeral_x25519 = Some(v2_eph_pub);
        bad_v2_tag.view_tag = cheap_kex_view_tag(&v2_x_ss, &v2_eph_pub, &bad_v2_tag.cm) ^ 0x01;
        assert_eq!(ivk.decrypt_with_stats(&bad_v2_tag), (None, false));

        let mut bad_eph_tx = tagged_tx.clone();
        let mut forged_eph = bad_eph_tx.outputs[0].ephemeral_x25519.unwrap();
        forged_eph[0] ^= 0x01;
        bad_eph_tx.outputs[0].ephemeral_x25519 = Some(forged_eph);
        assert_eq!(ivk.decrypt(&bad_eph_tx.outputs[0]), None);
        assert!(bad_eph_tx.verify_proof(&chain).is_err());

        // Even if an attacker swaps `ephemeral_x25519` to a fresh key whose derived `view_tag`
        // matches Alice, the MAC over `ephemeral_x25519` rejects decryption.
        let fake_eph_sk = [0x42u8; 32];
        let fake_eph_pub = xcr_crypto::x25519_basepoint(&fake_eph_sk);
        let fake_ss = xcr_crypto::x25519(&fake_eph_sk, &w.alice.scan_pub());
        let mut mac_tampered = tagged_tx.outputs[0].clone();
        mac_tampered.ephemeral_x25519 = Some(fake_eph_pub);
        mac_tampered.view_tag = cheap_kex_view_tag(&fake_ss, &fake_eph_pub, &mac_tampered.cm);
        assert_eq!(ivk.decrypt_with_stats(&mac_tampered), (None, true));
    }

    #[test]
    fn a_pool_transaction_for_another_network_or_run_is_refused() {
        let mut w = world("network");
        let here = crate::test_chain();
        let other_network = ChainDomain::new("xcr-other-network", here.genesis_hash);
        let other_run = ChainDomain::new(here.chain_id, Hash32([0xee; 32]));
        for other in [other_network, other_run] {
            let tx = deposit_tx(&mut w, &other, 1_000, 0x10);
            let before = (w.ledger.pq_pool_balance, w.ledger.record_count());
            let (accepted, msg) = submit(&mut w, &here, &tx);
            assert!(!accepted, "{msg}");
            assert_eq!((w.ledger.pq_pool_balance, w.ledger.record_count()), before);
            // The same transaction is accepted on the network it was made for.
            let mut there = world("network_there");
            assert!(submit(&mut there, &other, &tx).0);
        }
        let tx = deposit_tx(&mut w, &here, 1_000, 0x11);
        assert!(submit(&mut w, &here, &tx).0);
        assert_eq!(
            w.ledger.pq_pool_balance,
            Amount::from_bits(u128::from(1_000 - FEE))
        );
    }

    #[test]
    fn a_proof_against_a_forged_note_tree_is_refused() {
        let mut w = world("forged_root");
        accept_deposit(&mut w, 1_000, 0x20);
        // A tree only the cheater holds, with a note of a million credits in it. The proof is
        // valid for that tree; its root is one the node never had.
        let mut forged = NoteTree::new();
        let (fake, fake_enc) =
            create_note(&w.alice.address(), 1_000_000, b"", &[0x21; 32]).unwrap();
        let pos = forged.append(fake_enc.cm).unwrap() as u32;
        let input = SpendInput {
            note: fake,
            position: pos,
            path: forged.path(u64::from(pos)).unwrap(),
            ask: w.alice.ask,
            nk: w.alice.nk,
        };
        let out = create_note(&w.alice.address(), 999_000, b"", &[0x22; 32]).unwrap();
        let tx = build_pool_tx(
            &crate::test_chain(),
            forged.root(),
            &[input],
            &[out],
            1_000,
            None,
            None,
            [0x23; 32],
        )
        .unwrap();
        assert_eq!(tx.verify_proof(&crate::test_chain()), Ok(()));
        let before = (w.ledger.pq_pool_balance, w.ledger.record_count());
        let (accepted, msg) = submit(&mut w, &crate::test_chain(), &tx);
        assert!(!accepted);
        assert!(msg.contains("unknown note-tree root"), "{msg}");
        assert_eq!((w.ledger.pq_pool_balance, w.ledger.record_count()), before);
    }

    #[test]
    fn a_note_cannot_be_spent_by_two_transactions() {
        let mut w = world("double_spend");
        let pos = accept_deposit(&mut w, 1_000, 0x30);
        // S3-08: Seal the deposit's epoch so its note-tree root is promoted from the single-slot
        // intra-epoch `pq_pool_live_root` into the 4,096-epoch `pq_pool_recent_roots` anchor ring.
        // That way `second` references a valid known anchor root and must be stopped specifically
        // by the double-spend nullifier guard after `first` settles.
        w.ledger
            .append(WalRecord::RecordEpochSettlement {
                epoch: xcr_primitives::EpochId(2),
                minted_emission: Amount::ZERO,
                worker_fees: Amount::ZERO,
                burned_fees: Amount::ZERO,
                payouts: Vec::new(),
            })
            .unwrap();
        let tree = w.tree.clone();
        let first = spend_tx(&w, &tree, pos, 1_000 - FEE, 0x31);
        // A second, different transaction spending the same note (other output, other id).
        let second = spend_tx(&w, &tree, pos, 1_000 - FEE, 0x32);
        assert_ne!(
            first.tx_id(&crate::test_chain()),
            second.tx_id(&crate::test_chain())
        );
        assert_eq!(first.nullifiers, second.nullifiers);
        assert!(submit(&mut w, &crate::test_chain(), &first).0);
        let pool = w.ledger.pq_pool_balance;
        let (accepted, msg) = submit(&mut w, &crate::test_chain(), &second);
        assert!(!accepted);
        assert!(msg.contains("double spend"), "{msg}");
        assert_eq!(w.ledger.pq_pool_balance, pool);
    }

    #[test]
    fn get_pool_witnesses_caps_huge_retired_era_without_oom_rb1_high_01() {
        let mut w = world("witness_oom_cap");
        // Simulate an era rollover where Era 0 had 2^32 notes (`era_note_count == 4_294_967_296`)
        // and Era 1 is active: previously `Vec::with_capacity(era_note_count as usize)` attempted
        // a 128 GiB allocation and aborted the node immediately!
        let retired_root = [0x42u8; 32];
        w.ledger.pq_pool_active_era = 1;
        w.ledger.pq_pool_total_notes = 1u64 << TREE_DEPTH;
        w.ledger.retired_era_note_roots.insert(0, retired_root);
        w.ledger.pq_pool_notes.clear();
        w.ledger.pq_pool_notes_window_start = 1u64 << TREE_DEPTH;

        let resp = build_pool_witnesses_response(&w.ledger, &[0], Some(0)).unwrap();
        assert_eq!(
            resp,
            NodeRpcResponse::PoolWitnesses {
                era: 0,
                root: retired_root,
                total_notes: 1u64 << TREE_DEPTH,
                witnesses: Vec::new(),
            }
        );

        // Even if `era_base` note 0 is present in hot window, `era_note_count > MAX_HOT_POOL_NOTE_CIPHERTEXTS`
        // MUST still return empty witnesses cleanly without trying to allocate a 2^32 tree.
        w.ledger.pq_pool_notes_window_start = 0;
        w.ledger.pq_pool_notes.push(vec![0xAB; 64]);
        let resp2 = build_pool_witnesses_response(&w.ledger, &[0], Some(0)).unwrap();
        assert_eq!(
            resp2,
            NodeRpcResponse::PoolWitnesses {
                era: 0,
                root: retired_root,
                total_notes: 1u64 << TREE_DEPTH,
                witnesses: Vec::new(),
            }
        );
    }

    /// Regression (`CR-16`): appends `4,105` shielded-pool notes (`> MAX_HOT_POOL_NOTE_CIPHERTEXTS
    /// = 4,096`, sliding `pq_pool_notes_window_start > 0`) and proves `build_pool_witnesses_response`
    /// returns valid, mathematically verifying 32-level RPO Merkle witnesses for note `#0`, `#2,048`,
    /// and `#4,104` both before and after WAL compaction + reopen!
    #[test]
    fn cr16_get_pool_witnesses_works_past_4096_notes_and_after_compaction() {
        let mut w = world("cr16_past_4096");
        let wal_path = w._dir.join("credit.wal");

        let total_notes = 4_105u64;
        let mut frontier = NoteFrontier::default();
        let mut cm_0 = [0u8; 32];
        let mut cm_2048 = [0u8; 32];
        let mut cm_4104 = [0u8; 32];

        let batch_size = 64u64;
        let mut i = 0u64;
        while i < total_notes {
            let end = (i + batch_size).min(total_notes);
            let mut batch_notes = Vec::with_capacity((end - i) as usize);
            for pos in i..end {
                let cm = [
                    Fp::new(pos + 1),
                    Fp::new(pos * 13 + 7),
                    Fp::new(pos * 29 + 11),
                    Fp::new(0x16_0000 + pos),
                ];
                let cm_bytes = digest_bytes(&cm);
                if pos == 0 {
                    cm_0 = cm_bytes;
                } else if pos == 2_048 {
                    cm_2048 = cm_bytes;
                } else if pos == 4_104 {
                    cm_4104 = cm_bytes;
                }
                frontier.append(cm);
                let mut enc = Vec::with_capacity(48);
                enc.extend_from_slice(&cm_bytes);
                enc.extend_from_slice(&pos.to_le_bytes());
                enc.extend_from_slice(&[0x5A; 8]);
                batch_notes.push(enc);
            }
            let tx_id = Hash32::from_bytes({
                let mut b = [0u8; 32];
                b[0] = 0xC6;
                b[8..16].copy_from_slice(&i.to_le_bytes());
                b
            });
            w.ledger
                .append(WalRecord::UpsertPqPool {
                    tx_id,
                    nullifiers: Vec::new(),
                    notes: batch_notes,
                    roots: vec![Hash32::from_bytes(digest_bytes(&frontier.root()))],
                    frontier: frontier.to_bytes(),
                    new_pool_balance: w.ledger.pq_pool_balance,
                    account_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                })
                .unwrap();
            i = end;
        }

        let expected_root = digest_bytes(&frontier.root());
        assert_eq!(w.ledger.pq_pool_total_notes, total_notes);
        assert_eq!(
            w.ledger.pq_pool_notes.len(),
            xcr_state::MAX_HOT_POOL_NOTE_CIPHERTEXTS
        );
        assert_eq!(
            w.ledger.pq_pool_notes_window_start,
            total_notes - xcr_state::MAX_HOT_POOL_NOTE_CIPHERTEXTS as u64
        );
        assert!(w.ledger.pq_pool_notes_window_start > 0);

        let verify_witnesses = |ledger: &PersistentLedger| {
            let resp = build_pool_witnesses_response(ledger, &[0, 2_048, 4_104], Some(0)).unwrap();
            let NodeRpcResponse::PoolWitnesses {
                era,
                root,
                total_notes: resp_total,
                witnesses,
            } = resp
            else {
                panic!("expected PoolWitnesses response, got {resp:?}");
            };
            assert_eq!(era, 0);
            assert_eq!(root, expected_root);
            assert_eq!(resp_total, total_notes);
            assert_eq!(witnesses.len(), 3);

            let expected_items = [(0u64, cm_0), (2_048u64, cm_2048), (4_104u64, cm_4104)];
            for ((pos, cm, siblings), (exp_pos, exp_cm)) in
                witnesses.iter().zip(expected_items.iter())
            {
                assert_eq!(*pos, *exp_pos);
                assert_eq!(cm.as_bytes(), exp_cm);
                assert_eq!(siblings.len(), TREE_DEPTH);
                let mut cur = digest_from_bytes(cm.as_bytes()).unwrap();
                let mut idx = *pos;
                for sib in siblings {
                    let sib_d = digest_from_bytes(sib.as_bytes()).unwrap();
                    cur = if (idx & 1) == 0 {
                        rpo::merge(&cur, &sib_d)
                    } else {
                        rpo::merge(&sib_d, &cur)
                    };
                    idx >>= 1;
                }
                assert_eq!(
                    digest_bytes(&cur),
                    expected_root,
                    "32-level RPO witness for note #{exp_pos} must verify against era root"
                );
            }
        };

        // 1. Verify witnesses live after sliding past 4,096 notes.
        verify_witnesses(&w.ledger);

        // 2. Compact WAL & reopen from disk: note #0 (evicted from hot window AND WAL snapshot)
        //    must STILL serve a mathematically valid 32-level witness from `.pool_notes.e0`/`.pool_mmr.e0`!
        w.ledger.compact_checkpoint_streaming().unwrap();
        let dir_to_clean = w._dir.clone();
        drop(w);
        let reopened = PersistentLedger::open(&wal_path).unwrap();
        assert_eq!(reopened.pq_pool_total_notes, total_notes);
        assert!(reopened.pq_pool_notes_window_start > 0);
        verify_witnesses(&reopened);

        drop(reopened);
        let _ = std::fs::remove_dir_all(&dir_to_clean);
    }

    /// Regression (`RB2-H1`): verifies all 3 shielded-pool Merkle witness index durability fixes
    /// end-to-end through `build_pool_witnesses_response`:
    /// (a) open-group `GetPoolWitnesses` refuses cleanly without flushing uncommitted notes to
    ///     `.pool_notes`/`.pool_mmr`, so `rollback_group()` + real deposit at the same `local_pos`
    ///     succeeds with zero `CorruptFrontier`,
    /// (b) an extra unflushed note appended to `.pool_notes.e0`/`.pool_mmr.e0` (plus stray
    ///     `.pool_notes.e1`/`.pool_mmr.e1`) before reopen is reconciled & truncated cleanly by
    ///     `open_internal`, so a subsequent real deposit & witness succeed, and
    /// (c) corrupt `.pool_mmr.e0` header (both runtime & before reopen) and body bit-flip
    ///     auto-rebuild cleanly from `.pool_notes.e0`.
    #[test]
    fn rb2_h1_open_group_get_pool_witnesses_rollback_reconcile_and_corrupt_mmr_auto_rebuild() {
        use std::io::Write as _;

        let mut w = world("rb2_h1_pool_witnesses");
        let wal_path = w._dir.join("credit.wal");
        let notes_e0 = wal_path.with_file_name("credit.wal.pool_notes.e0");
        let mmr_e0 = wal_path.with_file_name("credit.wal.pool_mmr.e0");
        let notes_e1 = wal_path.with_file_name("credit.wal.pool_notes.e1");
        let mmr_e1 = wal_path.with_file_name("credit.wal.pool_mmr.e1");

        let make_cm_and_enc = |seed: u64| -> ([Fp; 4], [u8; 32], Vec<u8>) {
            let cm = [
                Fp::new(seed * 7 + 1),
                Fp::new(seed * 19 + 3),
                Fp::new(seed * 31 + 5),
                Fp::new(0xB2_0000 + seed),
            ];
            let cm_bytes = digest_bytes(&cm);
            let mut enc = Vec::with_capacity(48);
            enc.extend_from_slice(&cm_bytes);
            enc.extend_from_slice(&seed.to_le_bytes());
            enc.extend_from_slice(&[0x42; 8]);
            (cm, cm_bytes, enc)
        };
        let append_note = |ledger: &mut PersistentLedger,
                           frontier: &mut NoteFrontier,
                           seed: u64,
                           tag: u8|
         -> [u8; 32] {
            let (cm, cm_bytes, enc) = make_cm_and_enc(seed);
            frontier.append(cm);
            let mut tx_id = [0u8; 32];
            tx_id[0] = tag;
            tx_id[8..16].copy_from_slice(&seed.to_le_bytes());
            ledger
                .append(WalRecord::UpsertPqPool {
                    tx_id: Hash32(tx_id),
                    nullifiers: Vec::new(),
                    notes: vec![enc],
                    roots: vec![Hash32(digest_bytes(&frontier.root()))],
                    frontier: frontier.to_bytes(),
                    new_pool_balance: ledger.pq_pool_balance,
                    account_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                })
                .unwrap();
            cm_bytes
        };
        let assert_witnesses_valid =
            |ledger: &PersistentLedger, expected_root: [u8; 32], expected_cms: &[[u8; 32]]| {
                let positions: Vec<u64> = (0..expected_cms.len() as u64).collect();
                let resp = build_pool_witnesses_response(ledger, &positions, Some(0)).unwrap();
                let NodeRpcResponse::PoolWitnesses {
                    era,
                    root,
                    total_notes,
                    witnesses,
                } = resp
                else {
                    panic!("expected PoolWitnesses response, got {resp:?}");
                };
                assert_eq!(era, 0);
                assert_eq!(root, expected_root);
                assert_eq!(total_notes, expected_cms.len() as u64);
                assert_eq!(witnesses.len(), expected_cms.len());
                for (i, (pos, cm, sibs)) in witnesses.iter().enumerate() {
                    assert_eq!(*pos, i as u64);
                    assert_eq!(cm.as_bytes(), &expected_cms[i]);
                    assert_eq!(sibs.len(), TREE_DEPTH);
                    let mut cur = digest_from_bytes(cm.as_bytes()).unwrap();
                    let mut idx = *pos;
                    for sib in sibs {
                        let sd = digest_from_bytes(sib.as_bytes()).unwrap();
                        cur = if (idx & 1) == 0 {
                            rpo::merge(&cur, &sd)
                        } else {
                            rpo::merge(&sd, &cur)
                        };
                        idx >>= 1;
                    }
                    assert_eq!(digest_bytes(&cur), expected_root);
                }
            };

        let mut frontier = NoteFrontier::default();
        let cm0 = append_note(&mut w.ledger, &mut frontier, 100, 0xA0);
        assert_witnesses_valid(&w.ledger, digest_bytes(&frontier.root()), &[cm0]);
        let notes_len_1 = std::fs::metadata(&notes_e0).unwrap().len();
        let mmr_len_1 = std::fs::metadata(&mmr_e0).unwrap().len();

        // (a) Open WAL group with uncommitted fake note at local_pos = 1, invoke GetPoolWitnesses,
        //     rollback_group(), then commit a DIFFERENT real deposit at local_pos = 1.
        let mut fake_frontier = frontier.clone();
        w.ledger.begin_group();
        let _cm1_fake = append_note(&mut w.ledger, &mut fake_frontier, 999, 0xEE);
        let open_group_resp = build_pool_witnesses_response(&w.ledger, &[0, 1], Some(0)).unwrap();
        assert!(
            matches!(open_group_resp, NodeRpcResponse::Error(_)),
            "open-group GetPoolWitnesses must refuse rather than flushing uncommitted notes"
        );
        assert_eq!(std::fs::metadata(&notes_e0).unwrap().len(), notes_len_1);
        assert_eq!(std::fs::metadata(&mmr_e0).unwrap().len(), mmr_len_1);
        w.ledger.rollback_group();
        assert_eq!(std::fs::metadata(&notes_e0).unwrap().len(), notes_len_1);
        assert_eq!(std::fs::metadata(&mmr_e0).unwrap().len(), mmr_len_1);

        let cm1_real = append_note(&mut w.ledger, &mut frontier, 200, 0xA1);
        assert_witnesses_valid(&w.ledger, digest_bytes(&frontier.root()), &[cm0, cm1_real]);

        // (b) Inject an extra unflushed note into `.pool_notes.e0` and `.pool_mmr.e0` plus stray
        //     `.pool_notes.e1`/`.pool_mmr.e1` before reopen -> `open_internal` truncates cleanly!
        let dir_to_clean = w._dir.clone();
        drop(w);
        {
            let mut nf = std::fs::OpenOptions::new()
                .append(true)
                .open(&notes_e0)
                .unwrap();
            nf.write_all(&[0xFA; 32]).unwrap();
            let mut mf = std::fs::OpenOptions::new()
                .append(true)
                .open(&mmr_e0)
                .unwrap();
            mf.write_all(&[0xFA; 32]).unwrap();
            std::fs::write(&notes_e1, b"XCRPNCM1\x01\x00\x00\x00\x00\x00\x00\x00").unwrap();
            std::fs::write(&mmr_e1, b"XCRPMMR1\x01\x00\x00\x00\x00\x00\x00\x00").unwrap();
        }
        let mut reopened = PersistentLedger::open(&wal_path).unwrap();
        assert_eq!(reopened.pq_pool_total_notes, 2);
        assert_eq!(std::fs::metadata(&notes_e0).unwrap().len(), 16 + 2 * 32);
        assert_eq!(
            std::fs::metadata(&mmr_e0).unwrap().len(),
            16 + xcr_wal_store::pool_merkle_index::mmr_size(2) * 32
        );
        assert!(!notes_e1.exists());
        assert!(!mmr_e1.exists());

        // Subsequent real deposit at local_pos = 2 succeeds with zero CorruptFrontier!
        let cm2_real = append_note(&mut reopened, &mut frontier, 300, 0xA2);
        let root_3 = digest_bytes(&frontier.root());
        assert_witnesses_valid(&reopened, root_3, &[cm0, cm1_real, cm2_real]);

        // (c1) Corrupt `.pool_mmr.e0` header at runtime -> auto-rebuilds cleanly from `.pool_notes.e0`!
        std::fs::write(&mmr_e0, b"CORRUPT!\xDE\xAD\xBE\xEF\x00\x00\x00\x00junk").unwrap();
        assert_witnesses_valid(&reopened, root_3, &[cm0, cm1_real, cm2_real]);

        // (c2) Bit-flip inside `.pool_mmr.e0` body -> `build_pool_witnesses_response` detects root
        //      mismatch, resets `.pool_mmr.e0`, and auto-rebuilds cleanly from `.pool_notes.e0`!
        let mut mmr_bytes = std::fs::read(&mmr_e0).unwrap();
        mmr_bytes[16] ^= 0xFF;
        std::fs::write(&mmr_e0, &mmr_bytes).unwrap();
        assert_witnesses_valid(&reopened, root_3, &[cm0, cm1_real, cm2_real]);

        // (c3) Corrupt `.pool_mmr.e0` header BEFORE `PersistentLedger::open` -> auto-rebuilds on reopen!
        drop(reopened);
        std::fs::write(&mmr_e0, b"BADHDR00\x77\x00\x00\x00\x00\x00\x00\x00").unwrap();
        let reopened2 = PersistentLedger::open(&wal_path).unwrap();
        assert_witnesses_valid(&reopened2, root_3, &[cm0, cm1_real, cm2_real]);

        drop(reopened2);
        let _ = std::fs::remove_dir_all(&dir_to_clean);
    }

    /// Regression (`DA-C1-1`): compares full-RAM execution vs cold-evicted-to-disk execution across
    /// (1) PQ pool deposit from a cold-evicted sender (`execute_pq_pool_rpc_full`),
    /// (2) PQ pool withdrawal to a cold-evicted recipient (`apply_decoded_pool_tx`), and
    /// (3) Branch-B `PoolTx::legacy_sweep` with cold-evicted direct `LegacySplitPolicy` heirs
    ///     (`LedgerExecutor::execute_rpc_at`), asserting bit-identical `state_merkle_root()` and
    ///     exact account balances!
    #[test]
    fn da_c1_1_cold_evicted_vs_full_ram_pq_pool_deposit_withdrawal_and_legacy_sweep_parity() {
        use std::collections::BTreeSet;
        use xcr_consensus::NetworkProfile;
        use xcr_primitives::{EpochId, LegacyAllocation, LegacySplitPolicy};
        use xcr_stark_circuits::pool::{
            compute_legacy_pool_commitment, legacy_auth_key, nullifier_key_commitment, owner_of,
            spend_auth_key,
        };
        use xcr_stark_circuits::pool_air::LegacySweepInput;
        use xcr_stark_circuits::pool_tx::{Withdrawal, build_legacy_sweep_pool_tx};
        use xcr_wal_store::StoredLegacyState;
        use xcr_wal_store::disk_state_store::DiskStateStoreConfig;

        let chain = crate::test_chain();
        let rules = pool_rules();
        let dir_ram =
            std::env::temp_dir().join(format!("xcr_pq_pool_da_c1_1_ram_{}", std::process::id()));
        let dir_cold =
            std::env::temp_dir().join(format!("xcr_pq_pool_da_c1_1_cold_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir_ram);
        let _ = std::fs::remove_dir_all(&dir_cold);
        std::fs::create_dir_all(&dir_ram).unwrap();
        std::fs::create_dir_all(&dir_cold).unwrap();

        let mut ram_ledger = PersistentLedger::open(dir_ram.join("credit.wal")).unwrap();
        let mut cold_ledger = PersistentLedger::open_with_disk_state(
            dir_cold.join("credit.wal"),
            dir_cold.join("cold_kv"),
            DiskStateStoreConfig {
                memtable_flush_bytes: 1024,
                max_sstables: 4,
                sync_on_write: false,
            },
        )
        .unwrap();
        cold_ledger.set_cold_eviction_enabled(true);

        let mut alice_kp =
            Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x41; 32]);
        let bob_kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x42; 32]);
        let heir_a_kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x43; 32]);
        let heir_b_kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x44; 32]);
        let alice_sk = SpendingKey::from_seed(&[0x45; 32]);

        let seed_records = vec![
            WalRecord::RecordEpochSettlement {
                epoch: EpochId(1),
                minted_emission: Amount::from_credits(400).unwrap(),
                worker_fees: Amount::ZERO,
                burned_fees: Amount::ZERO,
                payouts: Vec::new(),
            },
            WalRecord::UpsertAccount {
                address: alice_kp.address(),
                public_key: alice_kp.public_key(),
                state: AccountState::new(
                    Amount::from_credits(100).unwrap(),
                    Amount::from_credits(100).unwrap(),
                ),
            },
            WalRecord::UpsertAccount {
                address: bob_kp.address(),
                public_key: bob_kp.public_key(),
                state: AccountState::new(
                    Amount::from_credits(100).unwrap(),
                    Amount::from_credits(100).unwrap(),
                ),
            },
            WalRecord::UpsertAccount {
                address: heir_a_kp.address(),
                public_key: heir_a_kp.public_key(),
                state: AccountState::new(
                    Amount::from_credits(100).unwrap(),
                    Amount::from_credits(100).unwrap(),
                ),
            },
            WalRecord::UpsertAccount {
                address: heir_b_kp.address(),
                public_key: heir_b_kp.public_key(),
                state: AccountState::new(
                    Amount::from_credits(100).unwrap(),
                    Amount::from_credits(100).unwrap(),
                ),
            },
        ];
        ram_ledger.append_batch(seed_records.clone()).unwrap();
        cold_ledger.append_batch(seed_records).unwrap();
        assert_eq!(
            ram_ledger.state_merkle_root(),
            cold_ledger.state_merkle_root()
        );

        // 1. Evict ALL 4 accounts to cold disk, then execute a PQ pool deposit from cold-evicted
        //    `alice` directly through `execute_pq_pool_rpc_full`!
        let evicted = cold_ledger
            .evict_cold_accounts_keeping_hot(0, &BTreeSet::new())
            .unwrap();
        assert_eq!(evicted, 4);
        assert!(!cold_ledger.accounts.contains_key(&alice_kp.address()));

        let mut tree = NoteTree::new();
        let dep_amount = 2_000u64;
        let out_note_1 = create_note(&alice_sk.address(), 1_000, b"", &[0x51; 32]).unwrap();
        let out_note_2 = create_note(
            &alice_sk.address(),
            dep_amount - 1_000 - FEE,
            b"",
            &[0x52; 32],
        )
        .unwrap();
        let mut dep_tx = build_pool_tx(
            &chain,
            tree.root(),
            &[],
            &[out_note_1.clone(), out_note_2.clone()],
            FEE,
            Some(Deposit {
                from: alice_kp.address(),
                amount: dep_amount,
                public_key: alice_kp.public_key(),
                signature: Vec::new(),
            }),
            None,
            [0x53; 32],
        )
        .unwrap();
        dep_tx.deposit.as_mut().unwrap().signature = alice_kp
            .sign_publishing_key_bundle(dep_tx.tx_id(&chain).as_bytes())
            .unwrap()
            .to_bytes();

        let dep_req = NodeRpcRequest::PqPoolTransact {
            tx_bytes: dep_tx.to_bytes(),
        };
        let mut ram_fees = 0i128;
        let mut cold_fees = 0i128;
        let mut ram_anns = BTreeMap::new();
        let mut cold_anns = BTreeMap::new();
        let (ram_resp, ram_mut, _) = execute_pq_pool_rpc_full(
            &chain,
            &dep_req,
            &mut ram_ledger,
            &mut ram_anns,
            None,
            &mut ram_fees,
            &rules,
        )
        .unwrap()
        .unwrap();
        let (cold_resp, cold_mut, _) = execute_pq_pool_rpc_full(
            &chain,
            &dep_req,
            &mut cold_ledger,
            &mut cold_anns,
            None,
            &mut cold_fees,
            &rules,
        )
        .unwrap()
        .unwrap();
        assert!(
            ram_mut && cold_mut,
            "deposit must succeed on both RAM and cold"
        );
        assert_eq!(ram_resp, cold_resp);
        assert_eq!(
            ram_ledger.state_merkle_root(),
            cold_ledger.state_merkle_root(),
            "DA-C1-1: PQ pool deposit from cold-evicted account must match full-RAM bit-for-bit"
        );
        let pos0 = tree.append(dep_tx.outputs[0].cm).unwrap() as u32;
        let pos1 = tree.append(dep_tx.outputs[1].cm).unwrap() as u32;

        // 2. Evict `bob` to cold disk, then execute a PQ pool withdrawal to cold-evicted `bob`
        //    directly through `apply_decoded_pool_tx`!
        let _ = cold_ledger
            .evict_cold_accounts_keeping_hot(0, &BTreeSet::new())
            .unwrap();
        assert!(!cold_ledger.accounts.contains_key(&bob_kp.address()));

        let decrypted_0 = alice_sk
            .incoming_viewing_key()
            .decrypt(&dep_tx.outputs[0])
            .unwrap();
        let withdraw_amt = 600u64;
        let change_note = create_note(
            &alice_sk.address(),
            decrypted_0.value - withdraw_amt - FEE,
            b"",
            &[0x54; 32],
        )
        .unwrap();
        let wd_tx = build_pool_tx(
            &chain,
            tree.root(),
            &[SpendInput {
                note: decrypted_0,
                position: pos0,
                path: tree.path(u64::from(pos0)).unwrap(),
                ask: alice_sk.ask,
                nk: alice_sk.nk,
            }],
            &[change_note],
            FEE,
            None,
            Some(Withdrawal {
                to: bob_kp.address(),
                amount: withdraw_amt,
            }),
            [0x55; 32],
        )
        .unwrap();

        let (ram_wd_resp, ram_wd_mut, _) =
            crate::conserving(&mut ram_ledger, &mut ram_fees, |l, fees| {
                apply_decoded_pool_tx(
                    &chain,
                    &wd_tx,
                    l,
                    &mut ram_anns,
                    None,
                    fees,
                    &rules,
                    RootCheck::AnyKnown,
                    false,
                )
            })
            .unwrap();
        let (cold_wd_resp, cold_wd_mut, _) =
            crate::conserving(&mut cold_ledger, &mut cold_fees, |l, fees| {
                apply_decoded_pool_tx(
                    &chain,
                    &wd_tx,
                    l,
                    &mut cold_anns,
                    None,
                    fees,
                    &rules,
                    RootCheck::AnyKnown,
                    false,
                )
            })
            .unwrap();
        assert!(ram_wd_mut && cold_wd_mut);
        assert_eq!(ram_wd_resp, cold_wd_resp);
        assert_eq!(
            cold_ledger.accounts[&bob_kp.address()].state.balance,
            ram_ledger.accounts[&bob_kp.address()].state.balance
        );
        assert_eq!(
            ram_ledger.state_merkle_root(),
            cold_ledger.state_merkle_root(),
            "DA-C1-1: PQ pool withdrawal to cold-evicted recipient must match full-RAM bit-for-bit"
        );
        let _ = tree.append(wd_tx.outputs[0].cm).unwrap();

        // 3. Configure a finalized `LegacySplitPolicy` for `alice` paying 60% -> `heir_a`,
        //    40% -> `heir_b`, evict `heir_a` & `heir_b` to cold disk, and execute a Branch-B
        //    `PoolTx::legacy_sweep` through `LedgerExecutor::execute_rpc_at`!
        let ak = spend_auth_key(&alice_sk.ask);
        let nkc = nullifier_key_commitment(&alice_sk.nk);
        let owner_digest = owner_of(&ak, &nkc);
        let lk = legacy_auth_key(&alice_sk.lsk);
        let pool_owner_commitment = compute_legacy_pool_commitment(&owner_digest, &lk);
        let policy = LegacySplitPolicy {
            version: 1,
            owner: alice_kp.address(),
            inactivity_epochs: 10,
            grace_epochs: 5,
            allocations: vec![
                LegacyAllocation {
                    destination: heir_a_kp.address(),
                    share_bps: 6_000,
                    ephemeral_pub: [0u8; 32],
                    view_tag: 0,
                    kem_alg: 0,
                    kem_ciphertext: Vec::new(),
                    sealed_note: [0u8; 540],
                },
                LegacyAllocation {
                    destination: heir_b_kp.address(),
                    share_bps: 4_000,
                    ephemeral_pub: [0u8; 32],
                    view_tag: 0,
                    kem_alg: 0,
                    kem_ciphertext: Vec::new(),
                    sealed_note: [0u8; 540],
                },
            ],
            pool_owner_commitment,
            deeds_recipient_index: 0,
        };
        let mut finalized_legacy = StoredLegacyState::new(Some(policy), 1);
        finalized_legacy.finalized_epoch = Some(20);
        let legacy_rec = WalRecord::UpsertLegacyState {
            owner: alice_kp.address(),
            state: finalized_legacy,
        };
        ram_ledger.append(legacy_rec.clone()).unwrap();
        cold_ledger.append(legacy_rec).unwrap();

        let _ = cold_ledger
            .evict_cold_accounts_keeping_hot(0, &BTreeSet::new())
            .unwrap();
        assert!(
            !cold_ledger.accounts.contains_key(&heir_a_kp.address())
                && !cold_ledger.accounts.contains_key(&heir_b_kp.address()),
            "both direct legacy heirs must be cold-evicted before running legacy sweep"
        );

        let decrypted_1 = alice_sk
            .incoming_viewing_key()
            .decrypt(&dep_tx.outputs[1])
            .unwrap();
        let sweep_net = decrypted_1.value - FEE;
        let dummy_out = create_note(&alice_sk.address(), 0, b"", &[0x56; 32]).unwrap();
        let sweep_tx = build_legacy_sweep_pool_tx(
            &chain,
            tree.root(),
            alice_kp.address(),
            &[LegacySweepInput {
                note: decrypted_1,
                position: pos1,
                path: tree.path(u64::from(pos1)).unwrap(),
                ak,
                nk: alice_sk.nk,
                lsk: alice_sk.lsk,
            }],
            dummy_out,
            FEE,
            [0x57; 32],
        )
        .unwrap();

        let exec = crate::LedgerExecutor::new(chain, NetworkProfile::LocalDevnet);
        let sweep_req = NodeRpcRequest::PqPoolTransact {
            tx_bytes: sweep_tx.to_bytes(),
        };
        let ram_out = exec
            .execute_rpc_at(&mut ram_ledger, &sweep_req, EpochId(25), 1_000, &rules)
            .unwrap();
        let cold_out = exec
            .execute_rpc_at(&mut cold_ledger, &sweep_req, EpochId(25), 1_000, &rules)
            .unwrap();
        assert!(ram_out.mutated && cold_out.mutated);
        assert_eq!(ram_out.response, cold_out.response);
        assert_eq!(
            ram_ledger.state_merkle_root(),
            cold_ledger.state_merkle_root(),
            "DA-C1-1: Branch-B legacy sweep into cold-evicted heirs must match full-RAM bit-for-bit"
        );
        let expected_heir_a = Amount::from_credits(100)
            .unwrap()
            .checked_add(Amount::from_bits(u128::from(sweep_net) * 6_000 / 10_000))
            .unwrap();
        let expected_heir_b = Amount::from_credits(100)
            .unwrap()
            .checked_add(Amount::from_bits(
                u128::from(sweep_net) - (u128::from(sweep_net) * 6_000 / 10_000),
            ))
            .unwrap();
        assert_eq!(
            cold_ledger.accounts[&heir_a_kp.address()].state.balance,
            expected_heir_a
        );
        assert_eq!(
            cold_ledger.accounts[&heir_b_kp.address()].state.balance,
            expected_heir_b
        );
        assert!(
            cold_ledger.stealth_utxos.is_empty(),
            "cold-evicted direct heirs must be credited directly, never diverged to stealth UTXOs"
        );

        drop(ram_ledger);
        drop(cold_ledger);
        let _ = std::fs::remove_dir_all(&dir_ram);
        let _ = std::fs::remove_dir_all(&dir_cold);
    }

    /// Regression (`DA-C1-6`): `execute_pq_pool_rpc_full` and `apply_decoded_pool_tx` MUST
    /// propagate `sync_pool_merkle_mmr` errors instead of silently swallowing them with `let _ =`.
    #[test]
    fn da_c1_6_pq_pool_propagates_mmr_sync_errors() {
        let mut w = world("da_c1_6_mmr_err");
        let chain = crate::test_chain();
        let mmr_e0 = w._dir.join("credit.wal.pool_mmr.e0");
        // Block `.pool_mmr.e0` with a directory so `sync_pool_merkle_mmr` fails cleanly.
        std::fs::create_dir(&mmr_e0).unwrap();

        let tx = deposit_tx(&mut w, &chain, 1_000, 0x61);
        let req = NodeRpcRequest::PqPoolTransact {
            tx_bytes: tx.to_bytes(),
        };
        let mut anns = BTreeMap::new();
        let err = execute_pq_pool_rpc_full(
            &chain,
            &req,
            &mut w.ledger,
            &mut anns,
            None,
            &mut w.fees,
            &pool_rules(),
        )
        .expect_err("DA-C1-6: sync_pool_merkle_mmr I/O failure must propagate, not be dropped");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

        // Also test `apply_decoded_pool_tx` directly (outside an open WAL stage so it executes
        // its own post-commit `sync_pool_merkle_mmr` call and propagates the I/O failure).
        let tx2 = deposit_tx(&mut w, &chain, 1_000, 0x62);
        let err2 = apply_decoded_pool_tx(
            &chain,
            &tx2,
            &mut w.ledger,
            &mut anns,
            None,
            &mut w.fees,
            &pool_rules(),
            RootCheck::AnyKnown,
            false,
        )
        .expect_err("DA-C1-6: apply_decoded_pool_tx must propagate sync_pool_merkle_mmr error");
        assert_eq!(err2.kind(), io::ErrorKind::InvalidInput);

        let dir_to_clean = w._dir.clone();
        drop(w);
        let _ = std::fs::remove_dir_all(&dir_to_clean);
    }
}

#[cfg(test)]
#[path = "pq_pool_innocence_attack_tests.rs"]
mod innocence_attack_tests;

#[cfg(test)]
#[path = "pq_pool_turnstile_attack_tests.rs"]
mod turnstile_tests;
