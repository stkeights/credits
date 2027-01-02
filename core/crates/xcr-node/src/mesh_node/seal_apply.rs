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

//! Checking the shares of an epoch seal and applying a verified seal to the ledger.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: Pure epoch settlement WAL planning, money-rule mint verification,
//!   reward upserts, signal/holder tallies, and daily cold-Account archival planning delegate to
//!   `xcr_epoch_kernel::seal_apply_plan`, `xcr_epoch_kernel::money`, and
//!   `xcr_epoch_kernel::consensus_driver` invariants; this module retains local `PersistentLedger`
//!   WAL persistence, share-DAG rollover, and checkpoint compaction orchestration.

use super::*;

#[cfg(test)]
use xcr_epoch_kernel::consensus_driver::{
    EpochSealCommitPlan, SealApplyStepError, VerifiedSealApplyInput,
};
#[cfg(test)]
use xcr_epoch_kernel::seal::RelaySealContext;
use xcr_epoch_kernel::seal::SupplyBeforeSeal;
pub(crate) use xcr_epoch_kernel::seal::VerifiedSeal;
use xcr_epoch_kernel::seal_apply_plan;
use xcr_ledger_executor::hygiene::ConsensusExcludedAccounts;

/// The money supply `ledger` holds, as the next seal finds it before its operations run
/// ([`SupplyBeforeSeal`]).
pub(crate) fn supply_before_seal(ledger: &PersistentLedger) -> SupplyBeforeSeal {
    seal_apply_plan::supply_before_seal(ledger)
}

/// Miners in `verified` with prior settled PoNC rewards in `ledger.miner_balances`, used for
/// 3-cohort Sybil warm-up gating (`SR-03`, `O(|verified|)`).
pub(crate) fn proven_miners_for_seal(
    ledger: &PersistentLedger,
    verified: &VerifiedSeal,
) -> BTreeSet<Address> {
    seal_apply_plan::proven_miners_for_seal(ledger, verified)
}

/// Miners among `candidates` with prior settled PoNC rewards in `ledger.miner_balances` (`SR-03`).
#[cfg(test)]
pub(crate) fn proven_miners_for_candidates<'a>(
    ledger: &PersistentLedger,
    candidates: impl IntoIterator<Item = &'a Address>,
) -> BTreeSet<Address> {
    seal_apply_plan::proven_miners_for_candidates(ledger, candidates)
}

/// Checks every share of a seal for `sealing_epoch` (`xcr_epoch_kernel::seal::verify_seal_shares`).
/// Changes nothing.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn verify_seal_shares(
    rules: &RuleSchedule,
    sealing_epoch: EpochId,
    epoch_seed: &Hash32,
    last_seal_shares: &[(ComputeShare, PublicKey, PublicKey)],
    sealed_shares: &[(ComputeShare, PublicKey, PublicKey)],
) -> io::Result<VerifiedSeal> {
    verify_seal_shares_with_decay(
        rules,
        sealing_epoch,
        epoch_seed,
        last_seal_shares,
        sealed_shares,
        0,
    )
}

/// [`verify_seal_shares`] with consensus-verifiable Dead-Man silence decay (`SR-02`).
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn verify_seal_shares_with_decay(
    rules: &RuleSchedule,
    sealing_epoch: EpochId,
    epoch_seed: &Hash32,
    last_seal_shares: &[(ComputeShare, PublicKey, PublicKey)],
    sealed_shares: &[(ComputeShare, PublicKey, PublicKey)],
    max_silent_intervals: u64,
) -> io::Result<VerifiedSeal> {
    verify_seal_shares_with_bounded_decay(
        rules,
        sealing_epoch,
        epoch_seed,
        None,
        last_seal_shares,
        sealed_shares,
        max_silent_intervals,
    )
}

/// [`verify_seal_shares_with_decay`] using canonical persisted `prev_difficulty_q8` (`C-02`,
/// `SR-16`) so miners, verifiers, restarted nodes, and synced nodes agree identically on bounded
/// epoch difficulty steps.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn verify_seal_shares_with_bounded_decay(
    rules: &RuleSchedule,
    sealing_epoch: EpochId,
    epoch_seed: &Hash32,
    prev_difficulty_q8: Option<u32>,
    last_seal_shares: &[(ComputeShare, PublicKey, PublicKey)],
    sealed_shares: &[(ComputeShare, PublicKey, PublicKey)],
    max_silent_intervals: u64,
) -> io::Result<VerifiedSeal> {
    verify_seal_shares_with_zk_proofs_bound(
        rules,
        sealing_epoch,
        epoch_seed,
        prev_difficulty_q8,
        None,
        last_seal_shares,
        sealed_shares,
        max_silent_intervals,
        &[],
    )
}

/// [`verify_seal_shares_with_bounded_decay`] bound to the canonical previous finalized
/// `expected_prev_state_root` (`C-01`) and epoch [`xcr_ponc::ZkFoldBatchProof`]s so forged ZK fold
/// proofs over dummy `prev_state_root` hashes are rejected at the node layer.
#[cfg_attr(not(test), allow(dead_code))]
#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_seal_shares_with_zk_proofs_bound(
    rules: &RuleSchedule,
    sealing_epoch: EpochId,
    epoch_seed: &Hash32,
    prev_difficulty_q8: Option<u32>,
    expected_prev_state_root: Option<Hash32>,
    last_seal_shares: &[(ComputeShare, PublicKey, PublicKey)],
    sealed_shares: &[(ComputeShare, PublicKey, PublicKey)],
    max_silent_intervals: u64,
    zk_batch_proofs: &[xcr_ponc::ZkFoldBatchProof],
) -> io::Result<VerifiedSeal> {
    verify_seal_shares_with_zk_proofs_bound_and_eligible_relays(
        rules,
        sealing_epoch,
        epoch_seed,
        prev_difficulty_q8,
        expected_prev_state_root,
        last_seal_shares,
        sealed_shares,
        max_silent_intervals,
        zk_batch_proofs,
        None,
    )
}

/// [`verify_seal_shares_with_zk_proofs_bound`] additionally passing consensus-eligible `EdgeRelay`
/// addresses (`current_committee` members and their settled reward keys, `DA-P3-1`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_seal_shares_with_zk_proofs_bound_and_eligible_relays(
    rules: &RuleSchedule,
    sealing_epoch: EpochId,
    epoch_seed: &Hash32,
    prev_difficulty_q8: Option<u32>,
    expected_prev_state_root: Option<Hash32>,
    last_seal_shares: &[(ComputeShare, PublicKey, PublicKey)],
    sealed_shares: &[(ComputeShare, PublicKey, PublicKey)],
    max_silent_intervals: u64,
    zk_batch_proofs: &[xcr_ponc::ZkFoldBatchProof],
    eligible_edge_relays: Option<&BTreeSet<Address>>,
) -> io::Result<VerifiedSeal> {
    xcr_epoch_kernel::seal::verify_seal_shares_with_zk_proofs_bound_and_eligible_relays(
        rules,
        sealing_epoch,
        epoch_seed,
        prev_difficulty_q8,
        expected_prev_state_root,
        last_seal_shares,
        sealed_shares,
        max_silent_intervals,
        zk_batch_proofs,
        eligible_edge_relays,
    )
    .map_err(|rejected| io::Error::new(io::ErrorKind::InvalidData, rejected.0))
}

/// Verifies a seal's shares and applies it. See [`verify_seal_shares`] and
/// [`apply_verified_seal`].
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(super) fn apply_epoch_seal(
    rules: &mut RuleSchedule,
    sealing_epoch: EpochId,
    settled_fees: Amount,
    seal_time_unix: u64,
    sealed_shares: &[(ComputeShare, PublicKey, PublicKey)],
    active_epoch: &mut EpochId,
    active_epoch_seed: &mut Hash32,
    share_dag: &mut EpochShareDag,
    share_meta: &mut BTreeMap<Address, (PublicKey, PublicKey)>,
    unsettled_fee_bits: &mut i128,
    endurance_pool: &mut SecurityEndurancePool,
    ledger: &mut PersistentLedger,
    stealth_announcements: &mut BTreeMap<Address, StealthAnnouncement>,
    data_dir: Option<&Path>,
    committee: &mut Option<QuorumCommittee>,
    last_seal_shares: &mut Vec<(ComputeShare, PublicKey, PublicKey)>,
    epoch_started_at: &mut Instant,
    has_mined_current_epoch: &mut bool,
) -> io::Result<()> {
    let verified = verify_seal_shares(
        rules,
        sealing_epoch,
        active_epoch_seed,
        last_seal_shares,
        sealed_shares,
    )?;
    let supply = supply_before_seal(ledger);
    apply_verified_seal(
        rules,
        sealing_epoch,
        settled_fees,
        supply,
        seal_time_unix,
        sealed_shares,
        &verified,
        &SealReserves::default(),
        active_epoch,
        active_epoch_seed,
        share_dag,
        share_meta,
        unsettled_fee_bits,
        endurance_pool,
        ledger,
        stealth_announcements,
        data_dir,
        committee,
        last_seal_shares,
        epoch_started_at,
        has_mined_current_epoch,
    )
}

/// Each share author's verified weight in a seal, summed per author, in address order.
#[allow(dead_code)]
pub(crate) fn seal_compute_by_author(
    sealed_shares: &[(ComputeShare, PublicKey, PublicKey)],
) -> Vec<(Address, u64)> {
    seal_apply_plan::seal_compute_by_author(sealed_shares)
}

/// Returns `true` iff `ledger` has at least one retired shielded-pool era whose post-retirement
/// grace window has elapsed by `sealed_epoch` (`RB3-HIGH-02` / `RB4-MED-01` / `RB5-LOW-01`),
/// delegating directly to `xcr_ledger_executor::hygiene::has_eligible_retired_pool_eras`.
pub(crate) fn has_eligible_retired_pool_era(
    ledger: &PersistentLedger,
    sealed_epoch: EpochId,
) -> bool {
    xcr_ledger_executor::hygiene::has_eligible_retired_pool_eras(ledger, sealed_epoch)
}

/// Executes the canonical consensus-only post-seal hygiene pass (`ArchiveMode::RootOnly` dormant
/// sweep via atomic `WalRecord::ArchiveRootOnly`, retired shielded-pool era nullifier compaction,
/// `epoch_mutated_keys` diff-root drain, zero-miner eviction, expired finalized-tx pruning,
/// closed-contract pruning) strictly through
/// [`xcr_ledger_executor::hygiene::tidy_ledger_after_seal_consensus_only`] (`C-C02`).
///
/// Accepts ONLY [`ConsensusExcludedAccounts`] (committee + consensus-pinned accounts — NEVER
/// node-local addresses) and FAILS CLOSED on any archival/WAL/compaction error (never swallowing
/// `Err` into a partial fallback).
pub(crate) fn tidy_ledger_after_seal_consensus(
    ledger: &mut PersistentLedger,
    sealed_epoch: EpochId,
    seal_time_unix: u64,
    consensus_excluded: &ConsensusExcludedAccounts,
    persist_wal_compaction: bool,
) -> io::Result<bool> {
    let report = xcr_ledger_executor::hygiene::tidy_ledger_after_seal_consensus_only(
        ledger,
        sealed_epoch,
        seal_time_unix,
        consensus_excluded,
        persist_wal_compaction,
    )?;
    let mut needs_compaction = sealed_epoch.0 > 0 && sealed_epoch.0.is_multiple_of(50);
    if report.dormant_accounts_evicted > 0 || !report.compacted_retired_eras.is_empty() {
        needs_compaction = true;
    }
    if persist_wal_compaction
        && report.compacted_wal_records.is_none()
        && sealed_epoch.0 > 0
        && sealed_epoch.0.is_multiple_of(50)
    {
        ledger.compact_checkpoint_streaming().map_err(|e| {
            crate::logging::log_event(
                crate::logging::LogLevel::Error,
                "hygiene",
                &format!(
                    "streaming WAL compaction failed at epoch {}: {e}",
                    sealed_epoch.0
                ),
            );
            e
        })?;
    }
    Ok(needs_compaction)
}

/// Drops contracts that closed long enough before the seal of `sealed_epoch`, runs consensus-only
/// post-seal hygiene, and rewrites the WAL as a streaming checkpoint when due.
#[allow(dead_code)]
pub(crate) fn tidy_ledger_after_seal(
    ledger: &mut PersistentLedger,
    sealed_epoch: EpochId,
    seal_time_unix: u64,
) -> io::Result<()> {
    let _ = tidy_ledger_after_seal_consensus(
        ledger,
        sealed_epoch,
        seal_time_unix,
        &ConsensusExcludedAccounts::empty(),
        true,
    )?;
    Ok(())
}

/// Applies a seal whose shares were verified by [`verify_seal_shares`] against this same epoch
/// and seed: pays the epoch's rewards and `settled_fees`, elects the next epoch's committee and
/// moves to the next epoch. `seal_time_unix` is the time the seal itself carries, so every node
/// that applies it does exactly the same thing whatever its own clock says.
///
/// `[MD-21]`: Strictly `#[cfg(test)]`; production seal application runs exclusively through
/// `ConsensusCoordinator::apply_verified_seal`.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn apply_verified_seal(
    rules: &mut RuleSchedule,
    sealing_epoch: EpochId,
    settled_fees: Amount,
    supply: SupplyBeforeSeal,
    seal_time_unix: u64,
    sealed_shares: &[(ComputeShare, PublicKey, PublicKey)],
    verified: &VerifiedSeal,
    reserves: &SealReserves,
    active_epoch: &mut EpochId,
    active_epoch_seed: &mut Hash32,
    share_dag: &mut EpochShareDag,
    share_meta: &mut BTreeMap<Address, (PublicKey, PublicKey)>,
    unsettled_fee_bits: &mut i128,
    endurance_pool: &mut SecurityEndurancePool,
    ledger: &mut PersistentLedger,
    stealth_announcements: &mut BTreeMap<Address, StealthAnnouncement>,
    data_dir: Option<&Path>,
    committee: &mut Option<QuorumCommittee>,
    last_seal_shares: &mut Vec<(ComputeShare, PublicKey, PublicKey)>,
    epoch_started_at: &mut Instant,
    has_mined_current_epoch: &mut bool,
) -> io::Result<()> {
    apply_verified_seal_with_relay(
        rules,
        sealing_epoch,
        settled_fees,
        supply,
        seal_time_unix,
        sealed_shares,
        verified,
        reserves,
        None,
        active_epoch,
        active_epoch_seed,
        share_dag,
        share_meta,
        unsettled_fee_bits,
        endurance_pool,
        ledger,
        stealth_announcements,
        data_dir,
        committee,
        last_seal_shares,
        epoch_started_at,
        has_mined_current_epoch,
    )
}

/// [`apply_verified_seal`] with optional [`RelaySealContext`] for networks where
/// `ProtocolRules::edge_relay_rewards` is active (`[MD-21]` test-only).
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn apply_verified_seal_with_relay(
    rules: &mut RuleSchedule,
    sealing_epoch: EpochId,
    settled_fees: Amount,
    supply: SupplyBeforeSeal,
    seal_time_unix: u64,
    sealed_shares: &[(ComputeShare, PublicKey, PublicKey)],
    verified: &VerifiedSeal,
    reserves: &SealReserves,
    relay_context: Option<&RelaySealContext>,
    active_epoch: &mut EpochId,
    active_epoch_seed: &mut Hash32,
    share_dag: &mut EpochShareDag,
    share_meta: &mut BTreeMap<Address, (PublicKey, PublicKey)>,
    unsettled_fee_bits: &mut i128,
    endurance_pool: &mut SecurityEndurancePool,
    ledger: &mut PersistentLedger,
    stealth_announcements: &mut BTreeMap<Address, StealthAnnouncement>,
    data_dir: Option<&Path>,
    committee: &mut Option<QuorumCommittee>,
    last_seal_shares: &mut Vec<(ComputeShare, PublicKey, PublicKey)>,
    epoch_started_at: &mut Instant,
    has_mined_current_epoch: &mut bool,
) -> io::Result<()> {
    apply_verified_seal_with_relay_on_shard(
        0,
        rules,
        sealing_epoch,
        settled_fees,
        supply,
        seal_time_unix,
        sealed_shares,
        verified,
        reserves,
        relay_context,
        active_epoch,
        active_epoch_seed,
        share_dag,
        share_meta,
        unsettled_fee_bits,
        endurance_pool,
        ledger,
        stealth_announcements,
        data_dir,
        committee,
        last_seal_shares,
        epoch_started_at,
        has_mined_current_epoch,
    )
}

/// [`apply_verified_seal_with_relay`] parameterized by active `shard_id` (`ShardSplitController`,
/// `[MD-21]` test-only).
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn apply_verified_seal_with_relay_on_shard(
    _shard_id: u16,
    rules: &mut RuleSchedule,
    sealing_epoch: EpochId,
    settled_fees: Amount,
    _supply: SupplyBeforeSeal,
    seal_time_unix: u64,
    sealed_shares: &[(ComputeShare, PublicKey, PublicKey)],
    verified: &VerifiedSeal,
    reserves: &SealReserves,
    relay_context: Option<&RelaySealContext>,
    active_epoch: &mut EpochId,
    active_epoch_seed: &mut Hash32,
    share_dag: &mut EpochShareDag,
    share_meta: &mut BTreeMap<Address, (PublicKey, PublicKey)>,
    unsettled_fee_bits: &mut i128,
    endurance_pool: &mut SecurityEndurancePool,
    ledger: &mut PersistentLedger,
    stealth_announcements: &mut BTreeMap<Address, StealthAnnouncement>,
    data_dir: Option<&Path>,
    committee: &mut Option<QuorumCommittee>,
    last_seal_shares: &mut Vec<(ComputeShare, PublicKey, PublicKey)>,
    epoch_started_at: &mut Instant,
    has_mined_current_epoch: &mut bool,
) -> io::Result<()> {
    let _ = apply_verified_seal_with_clock(
        rules,
        sealing_epoch,
        settled_fees,
        seal_time_unix,
        sealed_shares,
        verified,
        reserves,
        relay_context,
        &xcr_epoch_kernel::seal_chain::SealProof::Genesis(sealed_shares.to_vec()),
        xcr_consensus::bft_median_clock::ConsensusClock::new(seal_time_unix),
        0,
        active_epoch,
        active_epoch_seed,
        share_dag,
        share_meta,
        unsettled_fee_bits,
        endurance_pool,
        ledger,
        stealth_announcements,
        data_dir,
        committee,
        last_seal_shares,
        epoch_started_at,
        has_mined_current_epoch,
    )?;
    Ok(())
}

/// Result returned by [`apply_verified_seal_with_clock`] after the canonical §3.4 Sans-I/O driver
/// [`xcr_epoch_kernel::consensus_driver::apply_verified_seal_step`] succeeds (`BI-C03`).
pub(crate) struct AppliedSealRuntimeDelta {
    pub(crate) new_clock: xcr_consensus::bft_median_clock::ConsensusClock,
    pub(crate) prev_cert_mtp_unix: Option<u64>,
    pub(crate) added_stealth_announcements: Vec<(Address, StealthAnnouncement)>,
}

/// Applies a verified epoch seal indivisibly through `xcr-protocol`'s sole §3.4 consensus driver
/// [`xcr_epoch_kernel::consensus_driver::EpochSealCommitPlan`] (`BI-C03`, `06 HIGH-06`).
///
/// `[MD-21]`: Strictly `#[cfg(test)]`; `ConsensusCoordinator::apply_verified_seal` is the sole
/// production entrypoint.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn apply_verified_seal_with_clock(
    rules: &mut RuleSchedule,
    sealing_epoch: EpochId,
    settled_fees: Amount,
    seal_time_unix: u64,
    sealed_shares: &[(ComputeShare, PublicKey, PublicKey)],
    verified: &VerifiedSeal,
    reserves: &SealReserves,
    relay_context: Option<&RelaySealContext>,
    proof: &xcr_epoch_kernel::seal_chain::SealProof,
    clock_before: xcr_consensus::bft_median_clock::ConsensusClock,
    epoch_interval_ms: u64,
    active_epoch: &mut EpochId,
    active_epoch_seed: &mut Hash32,
    share_dag: &mut EpochShareDag,
    share_meta: &mut BTreeMap<Address, (PublicKey, PublicKey)>,
    unsettled_fee_bits: &mut i128,
    endurance_pool: &mut SecurityEndurancePool,
    ledger: &mut PersistentLedger,
    stealth_announcements: &mut BTreeMap<Address, StealthAnnouncement>,
    data_dir: Option<&Path>,
    committee: &mut Option<QuorumCommittee>,
    last_seal_shares: &mut Vec<(ComputeShare, PublicKey, PublicKey)>,
    epoch_started_at: &mut Instant,
    has_mined_current_epoch: &mut bool,
) -> io::Result<AppliedSealRuntimeDelta> {
    let next_epoch = EpochId(sealing_epoch.0.saturating_add(1));
    let r_sealing = *rules.rules_at(sealing_epoch);
    let reserved = seal_apply_plan::reserved_accounts_from_reserves(reserves);

    // Prepare pure post-settlement hygiene records (`POST_SEAL_HYGIENE_ORDER` steps 2-3: legacy
    // policy advancement and abandoned handle release) so `apply_verified_seal_step` commits them
    // atomically inside the same WAL stage BEFORE step 4 daily archival inspects post-extra state.
    let legacy_out = xcr_state_transition::legacy_distribution::advance_legacy_policies_records(
        &rules.network().chain_domain(),
        &r_sealing,
        ledger,
        next_epoch,
        &reserved,
    );
    let handle_sweep = xcr_state_transition::handle_sweep::build_abandoned_handle_release_records(
        &r_sealing,
        ledger,
        next_epoch.0,
        seal_time_unix,
    );
    let mut extra_wal_records = Vec::with_capacity(
        legacy_out
            .records
            .len()
            .saturating_add(handle_sweep.records.len()),
    );
    extra_wal_records.extend(legacy_out.records);
    extra_wal_records.extend(handle_sweep.records);

    // Derive post-seal era-scoped shielded-pool anchor root (`POST_SEAL_HYGIENE_ORDER` step 6),
    // failing closed if `pq_pool_frontier` is corrupt when `fast_pool_spends` is active.
    let seal_pool_anchor = match xcr_state_transition::pool_spends::current_note_root(ledger) {
        Some(anchor) => Some(anchor),
        None if rules.rules_at(next_epoch).fast_pool_spends => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "corrupted pq_pool_frontier in ledger",
            ));
        }
        None => None,
    };

    let input = VerifiedSealApplyInput {
        sealing_epoch,
        epoch_seed: active_epoch_seed,
        seal_time_unix,
        settled_fees,
        sealed_shares,
        verified,
        reserves,
        endurance_before: *endurance_pool,
        current_committee: committee.as_ref(),
        relay_context,
        proof,
        clock_before,
        epoch_interval_ms,
        seal_pool_anchor,
        extra_wal_records: &extra_wal_records,
        lane_counts: xcr_epoch_kernel::consensus_driver::ConsensusLaneCounts::zero(),
        excluded_validators: None,
    };

    let plan = EpochSealCommitPlan::from_apply_input(&input);
    let seal_res =
        ledger.with_engine_and_sink(|engine, sink| plan.commit_into(engine, sink, rules));
    let seal_out = match seal_res {
        Ok(out) => out,
        Err(SealApplyStepError::Plan(err)) => {
            return Err(io::Error::new(io::ErrorKind::InvalidData, err.to_string()));
        }
        Err(SealApplyStepError::Wal(err)) => {
            return Err(ledger.map_wal_engine_error_with_hint(err, None));
        }
    };

    // Only mutate caller runtime state AFTER `apply_verified_seal_step` succeeded (`BI-C03`).
    *endurance_pool = seal_out.outcome.endurance_after;
    let settled_i128 = i128::try_from(settled_fees.bits()).unwrap_or(i128::MAX);
    *unsettled_fee_bits = unsettled_fee_bits.saturating_sub(settled_i128);

    // Persist stealth announcement sidecars only when not inside an uncommitted outer WAL group
    // (the outer caller persists `added_stealth_announcements` right after `commit_group()`).
    if !ledger.engine().has_open_group()
        && let Some(dir) = data_dir
        && !legacy_out.new_announcements.is_empty()
    {
        xcr_ledger_executor::append_stealth_announcements_batch_nosync(
            dir,
            &legacy_out.new_announcements,
        )?;
        xcr_ledger_executor::sync_stealth_announcements_file(dir)?;
    }
    for addr in &legacy_out.removed_announcements {
        stealth_announcements.remove(addr);
    }
    for (addr, ann) in &legacy_out.new_announcements {
        stealth_announcements.insert(*addr, ann.clone());
    }

    *last_seal_shares = sealed_shares.to_vec();
    if let Some(dir) = data_dir {
        save_last_seal_shares(dir, sealing_epoch, seal_time_unix, sealed_shares);
    }

    *committee = Some(seal_out.outcome.next_committee);
    *active_epoch = next_epoch;
    *active_epoch_seed = seal_out.outcome.next_epoch_seed;
    *share_dag =
        new_share_dag_with_history(rules, *active_epoch, *active_epoch_seed, last_seal_shares);
    if let Some(prev_q8) = ledger.last_epoch_difficulty_q8_opt() {
        let next_bounded = xcr_epoch_kernel::derive_epoch_difficulty_bounded_q8(
            rules.rules_at(*active_epoch),
            Some(prev_q8),
            last_seal_shares,
        );
        share_dag.set_baseline_difficulty_q8(next_bounded);
    }
    share_meta.clear();
    PONC_LOCAL_EPOCH_WEIGHT.store(0, Ordering::Relaxed);
    *epoch_started_at = Instant::now();
    *has_mined_current_epoch = false;

    Ok(AppliedSealRuntimeDelta {
        new_clock: seal_out.new_clock,
        prev_cert_mtp_unix: seal_out.prev_cert_mtp_unix,
        added_stealth_announcements: legacy_out.new_announcements,
    })
}

/// One account upsert per reward address, with every payout to that address added.
///
/// Two authors may name the same reward key. The upserts are built before the batch is
/// applied, so each one has to carry the balance after every earlier payout to that
/// account. A credit that would overflow the balance rejects the seal.
#[allow(dead_code)]
pub(super) fn reward_upserts(
    ledger: &PersistentLedger,
    payouts: &[(Address, Amount, u64)],
    reward_pks: &BTreeMap<Address, PublicKey>,
) -> io::Result<Vec<WalRecord>> {
    seal_apply_plan::reward_upserts(ledger, payouts, reward_pks)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))
}

/// Copies the tally the ledger restored from its log into the rule schedule, so a restart or a
/// catch-up counts the same compute the seals already counted.
pub(super) fn install_persisted_signal_tally(rules: &mut RuleSchedule, ledger: &PersistentLedger) {
    seal_apply_plan::install_persisted_signal_tally(rules, ledger);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keypair(seed: &[u8; 32]) -> xcr_crypto::Keypair {
        xcr_contracts::keys::account_keypair(seed)
    }

    /// Two miners paid to one reward address both keep their coins. A second upsert used
    /// to be built from the balance before either credit, so applying it dropped the first.
    #[test]
    fn two_rewards_to_one_account_both_credit() {
        let dir = std::env::temp_dir().join(format!("xcr_reward_upsert_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let ledger = PersistentLedger::open(dir.join("credit.wal")).unwrap();
        let reward = keypair(&[7; 32]);
        let reward_pk = reward.public_key();
        let mut reward_pks = BTreeMap::new();
        reward_pks.insert(Address::from_bytes([1; 32]), reward_pk);
        reward_pks.insert(Address::from_bytes([2; 32]), reward_pk);
        let payouts = vec![
            (Address::from_bytes([1; 32]), Amount::from_bits(40), 1),
            (Address::from_bytes([2; 32]), Amount::from_bits(15), 1),
        ];
        let records = reward_upserts(&ledger, &payouts, &reward_pks).unwrap();
        assert_eq!(records.len(), 1, "one pocket was written twice");
        match &records[0] {
            WalRecord::UpsertAccount { address, state, .. } => {
                assert_eq!(*address, reward_pk.to_address());
                assert_eq!(state.balance, Amount::from_bits(55));
            }
            _ => panic!("expected a pocket upsert"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
