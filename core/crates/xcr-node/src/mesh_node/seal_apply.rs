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

//! Checking the shares of an epoch seal and applying a verified seal to the ledger.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: Pure epoch settlement WAL planning, money-rule mint verification,
//!   reward upserts, signal/holder tallies, and daily cold-Account archival planning delegate to
//!   `xcr_epoch_kernel::seal_apply_plan`, `xcr_epoch_kernel::money`, and
//!   `xcr_epoch_kernel::consensus_driver` invariants; this module retains local `PersistentLedger`
//!   WAL persistence, share-DAG rollover, and checkpoint compaction orchestration.

use super::*;

pub(crate) use xcr_epoch_kernel::seal::VerifiedSeal;
use xcr_epoch_kernel::seal::{
    RelaySealContext, SealHeaderContext, SupplyBeforeSeal, seal_header_v2_with_relay_context,
};
use xcr_epoch_kernel::seal_apply_plan;

/// The money supply `ledger` holds, as the next seal finds it before its operations run
/// ([`SupplyBeforeSeal`]).
pub(crate) fn supply_before_seal(ledger: &PersistentLedger) -> SupplyBeforeSeal {
    seal_apply_plan::supply_before_seal(ledger)
}

/// Miners with prior settled PoNC rewards in `ledger.miner_balances`, used for 3-cohort
/// Sybil warm-up gating (`SR-03`).
pub(crate) fn proven_miners_of(ledger: &PersistentLedger) -> BTreeSet<Address> {
    seal_apply_plan::proven_miners_of(ledger)
}

/// Checks every share of a seal for `sealing_epoch` (`xcr_epoch_kernel::seal::verify_seal_shares`).
/// Changes nothing.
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
pub(crate) fn verify_seal_shares_with_decay(
    rules: &RuleSchedule,
    sealing_epoch: EpochId,
    epoch_seed: &Hash32,
    last_seal_shares: &[(ComputeShare, PublicKey, PublicKey)],
    sealed_shares: &[(ComputeShare, PublicKey, PublicKey)],
    max_silent_intervals: u64,
) -> io::Result<VerifiedSeal> {
    xcr_epoch_kernel::seal::verify_seal_shares_with_decay(
        rules,
        sealing_epoch,
        epoch_seed,
        last_seal_shares,
        sealed_shares,
        max_silent_intervals,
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
pub(crate) fn seal_compute_by_author(
    sealed_shares: &[(ComputeShare, PublicKey, PublicKey)],
) -> Vec<(Address, u64)> {
    seal_apply_plan::seal_compute_by_author(sealed_shares)
}

/// Executes the canonical post-seal hygiene pass (`ArchiveMode::RootOnly` dormant sweep, retired
/// shielded-pool era nullifier compaction, `epoch_mutated_keys` diff-root drain, zero-miner
/// eviction, expired finalized-tx pruning, closed-contract pruning) via
/// [`xcr_ledger_executor::hygiene::run_post_seal_hygiene`].
///
/// When `persist_wal_compaction` is `false`, WAL streaming compaction is deferred so callers can
/// first pin the post-hygiene snapshot and persist `seal_chain_root.bin` + `epoch_state.bin`
/// (`[CRIT-4]`, `[HIGH-2]`), returning whether durable compaction is required.
pub(crate) fn tidy_ledger_after_seal_with_hygiene(
    ledger: &mut PersistentLedger,
    sealed_epoch: EpochId,
    seal_time_unix: u64,
    excluded_accounts: BTreeSet<Address>,
    persist_wal_compaction: bool,
) -> bool {
    let cfg = xcr_ledger_executor::hygiene::PostSealHygieneConfig {
        excluded_accounts,
        persist_wal_compaction,
        ..xcr_ledger_executor::hygiene::PostSealHygieneConfig::default()
    };
    let mut needs_compaction = sealed_epoch.0 > 0 && sealed_epoch.0.is_multiple_of(50);
    match xcr_ledger_executor::hygiene::run_post_seal_hygiene(
        ledger,
        sealed_epoch,
        seal_time_unix,
        &cfg,
    ) {
        Ok(report) => {
            if report.dormant_accounts_evicted > 0 || !report.compacted_retired_eras.is_empty() {
                needs_compaction = true;
            }
            if persist_wal_compaction
                && report.compacted_wal_records.is_none()
                && sealed_epoch.0 > 0
                && sealed_epoch.0.is_multiple_of(50)
            {
                let _ = ledger.compact_checkpoint_streaming();
            }
        }
        Err(e) => {
            eprintln!(
                "[hygiene] post-seal hygiene fallback at epoch {}: {e}",
                sealed_epoch.0
            );
            let _ = ledger.prune_closed_contracts(
                seal_time_unix,
                seal_apply_plan::CLOSED_CONTRACT_PRUNE_GRACE_SECS,
            );
            if persist_wal_compaction && needs_compaction {
                let _ = ledger.compact_checkpoint_streaming();
            }
        }
    }
    needs_compaction
}

/// Drops contracts that closed long enough before the seal of `sealed_epoch`, runs post-seal
/// hygiene, and rewrites the WAL as a streaming checkpoint when due.
#[allow(dead_code)]
pub(crate) fn tidy_ledger_after_seal(
    ledger: &mut PersistentLedger,
    sealed_epoch: EpochId,
    seal_time_unix: u64,
) {
    let _ = tidy_ledger_after_seal_with_hygiene(
        ledger,
        sealed_epoch,
        seal_time_unix,
        BTreeSet::new(),
        true,
    );
}

/// Applies a seal whose shares were verified by [`verify_seal_shares`] against this same epoch
/// and seed: pays the epoch's rewards and `settled_fees`, elects the next epoch's committee and
/// moves to the next epoch. `seal_time_unix` is the time the seal itself carries, so every node
/// that applies it does exactly the same thing whatever its own clock says.
#[cfg_attr(not(test), allow(dead_code))]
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
/// `ProtocolRules::edge_relay_rewards` is active.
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

/// [`apply_verified_seal_with_relay`] parameterized by active `shard_id` (`ShardSplitController`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn apply_verified_seal_with_relay_on_shard(
    shard_id: u16,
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
    // What the seal leads to, computed through the exact same `seal_header_v2_with_relay_context`
    // entrypoint used by `header_of` so header construction and seal application never diverge
    // (`Boundary Audit P0.3`).
    let proven_miners = proven_miners_of(ledger);
    let header_ctx = SealHeaderContext {
        chain: rules.network().chain_domain(),
        shard_id,
        rules,
        epoch: sealing_epoch,
        epoch_seed: *active_epoch_seed,
        prev_seal_id: Hash32::ZERO,
        state_root: Hash32::ZERO,
        prev_cumulative_ponc_work: 0,
        endurance_before: *endurance_pool,
        supply,
        current_committee: committee.as_ref(),
        proven_miners: Some(&proven_miners),
    };
    let (_applied_header, outcome) = seal_header_v2_with_relay_context(
        &header_ctx,
        seal_time_unix,
        &[],
        reserves,
        settled_fees,
        sealed_shares,
        verified,
        relay_context,
    );
    // Match `xcr_epoch_kernel::consensus_driver::apply_verified_seal_step`: enforce the money-rule
    // supply-conservation invariant and build the canonical WAL batch against a cloned candidate
    // `RuleSchedule` so any WAL or durability error leaves `rules` completely untouched.
    xcr_epoch_kernel::money::check_settlement_mint(
        rules.network(),
        seal_apply_plan::issued_before_seal(ledger),
        sealing_epoch,
        outcome.settlement.minted_emission,
    )
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    let mut candidate_rules = rules.clone();
    let batch_records = seal_apply_plan::build_seal_wal_records(
        &mut candidate_rules,
        ledger,
        sealing_epoch,
        settled_fees,
        sealed_shares,
        verified,
        &outcome,
    )
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    *endurance_pool = outcome.endurance_after;
    let settled_i128 = i128::try_from(settled_fees.bits()).unwrap_or(i128::MAX);
    *unsettled_fee_bits = unsettled_fee_bits.saturating_sub(settled_i128);

    let next_epoch = EpochId(sealing_epoch.0 + 1);
    let reserved = seal_apply_plan::reserved_accounts_from_reserves(reserves);
    let mut batch_records_opt = Some(batch_records);
    let mut archival_plan_opt = None;
    let hygiene_ctx = xcr_epoch_kernel::SealApplyContext {
        sealing_epoch,
        seal_time_unix,
    };
    // Canonical post-settlement hygiene order (`Boundary Audit P0.3` / `POST_SEAL_HYGIENE_ORDER`).
    xcr_epoch_kernel::run_post_seal_hygiene_order(hygiene_ctx, |step, _ctx| match step {
        xcr_epoch_kernel::PostSealHygieneStep::AppendSettlementBatch => {
            if let Some(records) = batch_records_opt.take() {
                ledger.append_batch(records)?;
            }
            *last_seal_shares = sealed_shares.to_vec();
            if let Some(dir) = data_dir {
                save_last_seal_shares(dir, sealing_epoch, seal_time_unix, sealed_shares);
            }
            Ok(())
        }
        xcr_epoch_kernel::PostSealHygieneStep::AdvanceLegacyPolicies => {
            crate::inheritance::advance_legacy_policies_at_epoch(
                &rules.network().chain_domain(),
                rules.rules_at(sealing_epoch),
                ledger,
                stealth_announcements,
                data_dir,
                next_epoch,
                &reserved,
            )
        }
        xcr_epoch_kernel::PostSealHygieneStep::ReleaseAbandonedHandles => {
            crate::exchange::release_abandoned_handles_at_epoch(
                rules.rules_at(sealing_epoch),
                ledger,
                next_epoch.0,
                seal_time_unix,
            )
            .map(|_| ())
        }
        xcr_epoch_kernel::PostSealHygieneStep::DailyArchivalSweep => {
            // Daily cold-Account archival (`DAILY_ARCHIVAL_INTERVAL_EPOCHS`,
            // `DAILY_ARCHIVAL_BATCH_SIZE`, `SR-09` / `SR-07` / `SR-14`).
            let plan = seal_apply_plan::build_daily_archival_plan(
                rules.rules_at(sealing_epoch),
                ledger,
                next_epoch,
                seal_time_unix,
                &reserved,
            );
            debug_assert!(
                !next_epoch
                    .0
                    .is_multiple_of(xcr_epoch_kernel::DAILY_ARCHIVAL_INTERVAL_EPOCHS)
                    || plan.wal_records.len() <= xcr_epoch_kernel::DAILY_ARCHIVAL_BATCH_SIZE * 2
            );
            for rec in &plan.wal_records {
                ledger.append_nosync(rec.clone())?;
            }
            archival_plan_opt = Some(plan);
            Ok(())
        }
        xcr_epoch_kernel::PostSealHygieneStep::PruneSupersededFastTxIds => {
            if let Some(keep) = archival_plan_opt
                .as_ref()
                .and_then(|p| p.prune_fast_tx_ids_keep)
            {
                ledger.prune_superseded_fast_tx_ids(keep);
            }
            Ok(())
        }
        xcr_epoch_kernel::PostSealHygieneStep::RecordSealPoolAnchor => {
            if rules.rules_at(next_epoch).fast_pool_spends {
                record_seal_anchor(ledger)?;
            }
            Ok(())
        }
        xcr_epoch_kernel::PostSealHygieneStep::PruneClosedContracts => {
            let _ = ledger.prune_closed_contracts(
                seal_time_unix,
                xcr_epoch_kernel::CLOSED_CONTRACT_PRUNE_GRACE_SECS,
            );
            Ok(())
        }
    })?;
    ledger.flush_wal()?;
    // Commit updated signal/holder tallies into `rules` ONLY after WAL durability succeeded
    // (mirroring `xcr_epoch_kernel::consensus_driver::apply_verified_seal_step`).
    *rules = candidate_rules;

    *committee = Some(outcome.next_committee);
    *active_epoch = next_epoch;
    *active_epoch_seed = outcome.next_epoch_seed;
    *share_dag =
        new_share_dag_with_history(rules, *active_epoch, *active_epoch_seed, last_seal_shares);
    share_meta.clear();
    PONC_LOCAL_EPOCH_WEIGHT.store(0, Ordering::Relaxed);
    *epoch_started_at = Instant::now();
    *has_mined_current_epoch = false;
    Ok(())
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
