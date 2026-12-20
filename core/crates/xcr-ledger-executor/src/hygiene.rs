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

//! Post-seal state hygiene orchestrator (`[C-02]`, `[C-06]`, `[E-05]`, `[S2-CRIT-1]`, `[S2-HIGH-1]`,
//! `C-C02`):
//! - Consensus-only proportional `ArchiveMode::RootOnly` dormant account archival persisting EVERY
//!   batch atomically via [`xcr_wal_store::WalRecord::ArchiveRootOnly`] (`archive_root_only_plan`
//!   -> `PersistentLedger::append_batch` inside `execute_atomic_operation_synced`, NEVER mutating
//!   RAM purely without WAL and NEVER excluding node-local addresses!).
//! - Retired shielded-pool era nullifier compaction via
//!   [`xcr_state::LedgerState::compact_retired_era_nullifiers_auto`], strictly reading populated
//!   non-zero `retired_era_note_roots[era]` (never substituting `Hash32::ZERO`).
//! - Leak-free epoch state-diff root consumption (`take_epoch_state_diff_root`, guaranteed to drain
//!   `epoch_mutated_keys` on BOTH error and completion), zero-balance miner eviction, old
//!   non-nullifier finalized-tx pruning, and closed-contract pruning via
//!   [`xcr_state::LedgerState::run_post_seal_hygiene`].
//! - Zero-reload streaming WAL checkpoint compaction when accounts or nullifiers were evicted and
//!   `persist_wal_compaction` is enabled.

use std::collections::{BTreeSet, VecDeque};
use std::io;

use xcr_primitives::{Address, Amount, EpochId, Hash32};
use xcr_state::archival::{
    ArchivedBatchRoot, DEFAULT_DORMANT_THRESHOLD_EPOCHS, DUST_ACCOUNT_ARCHIVAL_EPOCHS,
    DUST_ACCOUNT_THRESHOLD_BITS, MAX_ARCHIVE_BATCH, proportional_archival_sweep_limit,
};
use xcr_state::{LedgerState, RetiredEraRecord};
use xcr_wal_store::PersistentLedger;

/// Consensus-derived account set protected from `RootOnly` dormant archival at an epoch seal
/// (`C-C02`).
///
/// Built strictly from deterministic consensus state known identically to every validating node
/// (active committee members and seal-pinned accounts; `LedgerState::select_dormant_archivable_bucketed`
/// automatically also protects all accounts referenced by active contracts, state bonds, vaults,
/// legacy splits, estate escrows, guardians, copilots, deposit filters, handles, orders, tokens,
/// LP shares, extensions, and agent quota policies via `LedgerState::collect_protected_accounts`).
///
/// **INVARIANT (`C-C02`):** NEVER insert node-local addresses (`local_address`, `local_reward_pk`,
/// local wallet keys) into [`ConsensusExcludedAccounts`] — doing so diverges consensus
/// `state_merkle_root()` across nodes and forks Mainnet.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConsensusExcludedAccounts(BTreeSet<Address>);

impl ConsensusExcludedAccounts {
    /// Empty consensus-exclusion set (all on-chain protected accounts from
    /// `LedgerState::collect_protected_accounts` remain protected automatically).
    #[must_use]
    pub const fn empty() -> Self {
        Self(BTreeSet::new())
    }

    /// Constructs the deterministic consensus-derived exclusion set from the active epoch
    /// committee member addresses and seal-reserved account pins.
    #[must_use]
    pub fn from_consensus_inputs(
        committee_members: impl IntoIterator<Item = Address>,
        seal_pinned_accounts: impl IntoIterator<Item = Address>,
    ) -> Self {
        let mut set = BTreeSet::new();
        set.extend(committee_members);
        set.extend(seal_pinned_accounts);
        Self(set)
    }

    /// Borrows the underlying sorted set of consensus-excluded addresses.
    #[inline]
    #[must_use]
    pub fn as_set(&self) -> &BTreeSet<Address> {
        &self.0
    }

    /// Returns the number of explicitly excluded consensus addresses.
    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns `true` when no additional committee/seal addresses are excluded.
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// Parameters governing one post-seal hygiene pass executed at an epoch seal boundary.
#[derive(Clone, Debug)]
pub struct PostSealHygieneConfig {
    /// Dormancy threshold (in epochs) for funded accounts (`0` disables funded archival).
    pub dormancy_epochs: u64,
    /// Dormancy threshold (in epochs) for zero-balance accounts (`0` disables empty archival).
    pub empty_account_epochs: u64,
    /// Balance threshold (in bits) below which a non-zero account is classified as dust.
    pub dust_threshold_bits: u128,
    /// Dormancy threshold (in epochs) for dust-tier accounts (`0` disables dust archival).
    pub dust_archival_epochs: u64,
    /// Minimum resurrection fee threshold used by `ArchiveMode::RootOnly` to sweep uneconomical dust.
    pub min_resurrection_fee: Amount,
    /// Evict cached hybrid key bundles for archived accounts.
    pub evict_key_bundles: bool,
    /// Consensus-derived accounts protected from archival in this pass (active committee members
    /// and seal-pinned accounts — **NEVER** node-local keys; prefer
    /// [`tidy_ledger_after_seal_consensus_only`] / [`run_post_seal_hygiene_consensus`], which
    /// enforce [`ConsensusExcludedAccounts`] by type and ignore this field).
    pub excluded_accounts: BTreeSet<Address>,
    /// Grace epochs after a shielded-pool era retires before its nullifiers are compacted into a
    /// depth-48 `RetiredEraNullifierSet` non-membership root (`[E-05]`).
    pub retired_era_nullifier_grace_epochs: u64,
    /// Optional retention window (in epochs) for non-nullifier `finalized_txs` pruning (`[C-06]`).
    pub finalized_tx_retention_epochs: Option<u64>,
    /// Grace window (in seconds) before closed HTLC preimages are pruned from hot RAM.
    pub htlc_preimage_grace_secs: u64,
    /// When `true` (default), persists evicted dormant accounts and evicted retired-era nullifiers
    /// durably to disk via zero-reload [`PersistentLedger::compact_checkpoint_streaming`].
    pub persist_wal_compaction: bool,
}

impl Default for PostSealHygieneConfig {
    fn default() -> Self {
        Self {
            dormancy_epochs: DEFAULT_DORMANT_THRESHOLD_EPOCHS,
            empty_account_epochs: 43_200,
            dust_threshold_bits: DUST_ACCOUNT_THRESHOLD_BITS,
            dust_archival_epochs: DUST_ACCOUNT_ARCHIVAL_EPOCHS,
            min_resurrection_fee: Amount::from_bits(1_000),
            evict_key_bundles: true,
            excluded_accounts: BTreeSet::new(),
            retired_era_nullifier_grace_epochs: 365 * 1_440,
            finalized_tx_retention_epochs: Some(1_440),
            htlc_preimage_grace_secs: xcr_wal_store::HTLC_PREIMAGE_GRACE_SECS,
            persist_wal_compaction: true,
        }
    }
}

/// `(era, evicted_nullifier_count, retired_nullifier_root)` summary for one compacted retired era.
pub type CompactedRetiredEra = (u32, u64, [u8; 32]);

/// Deterministic summary returned by [`tidy_ledger_after_seal_consensus_only`],
/// [`run_post_seal_hygiene_consensus`], and [`run_post_seal_hygiene`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PostSealHygieneReport {
    /// `ArchiveMode::RootOnly` batch roots committed during this pass.
    pub archived_batch_roots: Vec<ArchivedBatchRoot>,
    /// Incremental dust swept into `dust_swept_bits` during this pass.
    pub dust_swept_delta_bits: u128,
    /// Total dormant accounts evicted from hot `accounts` RAM.
    pub dormant_accounts_evicted: usize,
    /// Retired shielded-pool eras compacted: `(era, evicted_nullifier_count, retired_nullifier_root)`.
    pub compacted_retired_eras: Vec<CompactedRetiredEra>,
    /// Epoch state-diff Merkle root computed while draining `epoch_mutated_keys` (`[S2-HIGH-1]`).
    pub epoch_state_diff_root: Hash32,
    /// Zero-balance `miner_balances` entries evicted.
    pub zero_miners_evicted: usize,
    /// Expired non-nullifier `finalized_txs` entries pruned.
    pub finalized_txs_pruned: usize,
    /// Closed contracts pruned from hot RAM.
    pub closed_contracts_pruned: usize,
    /// If streaming WAL checkpoint compaction ran to persist evictions, the new WAL record count.
    pub compacted_wal_records: Option<u64>,
}

/// Executes proportional `ArchiveMode::RootOnly` dormant account archival in `MAX_ARCHIVE_BATCH`
/// chunks, persisting EVERY batch atomically via [`xcr_wal_store::WalRecord::ArchiveRootOnly`]
/// through [`PersistentLedger::execute_atomic_operation_synced`] + [`PersistentLedger::append_batch`]
/// (or into the caller's open seal WAL commit group).
///
/// Never mutates in-memory ledger state without a matching durable `WalRecord::ArchiveRootOnly`
/// frame, and rolls back bit-for-bit via `LedgerUndoLog` on any WAL or planning error (`C-C02`).
pub fn archive_dormant_root_only_batches(
    ledger: &mut PersistentLedger,
    epoch: EpochId,
    cfg: &PostSealHygieneConfig,
    excluded: &BTreeSet<Address>,
) -> io::Result<(Vec<ArchivedBatchRoot>, u128, usize)> {
    let dormant_count = ledger.dormant_archivable_count(
        epoch.0,
        cfg.dormancy_epochs,
        cfg.empty_account_epochs,
        cfg.dust_threshold_bits,
        cfg.dust_archival_epochs,
    );
    let budget = proportional_archival_sweep_limit(dormant_count);
    if budget == 0 {
        return Ok((Vec::new(), 0, 0));
    }
    // `RB1-CRIT-04`: Promote cold-evicted dormant accounts (skipping protected/excluded entries)
    // BEFORE `select_dormant_archivable_bucketed` and `archive_root_only_plan` so cold-evicted
    // nodes archive the bit-identical victim set as full-RAM nodes.
    if ledger.has_cold_evicted_accounts() {
        ledger.promote_cold_accounts_for_dormancy_sweep_excluding(
            epoch.0,
            cfg.dormancy_epochs,
            cfg.empty_account_epochs,
            cfg.dust_threshold_bits,
            cfg.dust_archival_epochs,
            budget,
            excluded,
        )?;
    }
    let victims = ledger.select_dormant_archivable_bucketed(
        epoch.0,
        cfg.dormancy_epochs,
        cfg.empty_account_epochs,
        cfg.dust_threshold_bits,
        cfg.dust_archival_epochs,
        budget,
        excluded,
    );
    if victims.is_empty() {
        return Ok((Vec::new(), 0, 0));
    }

    ledger.execute_atomic_operation_synced(|staged| {
        let mut roots = Vec::new();
        let mut dust_swept_delta = 0u128;
        let mut evicted = 0usize;
        for chunk in victims.chunks(MAX_ARCHIVE_BATCH) {
            let Some((record, batch_opt, chunk_dust)) = staged
                .archive_root_only_plan(
                    chunk,
                    epoch,
                    cfg.min_resurrection_fee,
                    cfg.evict_key_bundles,
                )
                .map_err(|why| io::Error::new(io::ErrorKind::InvalidData, why))?
            else {
                continue;
            };
            let planned_root = batch_opt.as_ref().map(|b| b.tree.root());
            let before_accounts = staged.accounts.len();
            staged.append_batch(vec![record])?;
            evicted = evicted.saturating_add(before_accounts.saturating_sub(staged.accounts.len()));
            dust_swept_delta = dust_swept_delta.saturating_add(chunk_dust);
            if let Some(root) = planned_root
                && let Some(&batch_root) = staged.archived_batch_roots.get(&root)
            {
                roots.push(batch_root);
            }
        }
        Ok((roots, dust_swept_delta, evicted))
    })
}

/// Consensus-only `RootOnly` dormant account archival entrypoint (`C-C02`).
///
/// Strictly uses `consensus_excluded` (plus on-chain protected accounts from
/// `LedgerState::collect_protected_accounts`), completely ignoring `cfg.excluded_accounts` so
/// node-local addresses (`local_address`, `local_reward_pk`) can never influence archival or fork
/// `state_merkle_root()`. Persists every eviction atomically as `WalRecord::ArchiveRootOnly`.
pub fn archive_dormant_root_only_consensus(
    ledger: &mut PersistentLedger,
    epoch: EpochId,
    cfg: &PostSealHygieneConfig,
    consensus_excluded: &ConsensusExcludedAccounts,
) -> io::Result<(Vec<ArchivedBatchRoot>, u128, usize)> {
    archive_dormant_root_only_batches(ledger, epoch, cfg, consensus_excluded.as_set())
}

/// Canonical consensus-only post-seal hygiene pass for `xcr-node::apply_seal` (`C-C02`,
/// `[S2-CRIT-1]`, `[S2-HIGH-1]`).
///
/// Uses default protocol archival horizons and ONLY `consensus_excluded` (never node-local keys),
/// persists every dormant archival atomically via `WalRecord::ArchiveRootOnly`, validates real
/// non-zero `retired_era_note_roots[era]` before compacting retired eras, and guarantees
/// `epoch_mutated_keys` is drained on both error and completion.
pub fn tidy_ledger_after_seal_consensus_only(
    ledger: &mut PersistentLedger,
    epoch: EpochId,
    now_unix: u64,
    consensus_excluded: &ConsensusExcludedAccounts,
    persist_wal_compaction: bool,
) -> io::Result<PostSealHygieneReport> {
    let cfg = PostSealHygieneConfig {
        persist_wal_compaction,
        ..PostSealHygieneConfig::default()
    };
    run_post_seal_hygiene_consensus(ledger, epoch, now_unix, &cfg, consensus_excluded)
}

/// Executes one complete consensus-only post-seal hygiene pass against `ledger` at
/// `(epoch, now_unix)`, strictly using `consensus_excluded` (completely ignoring
/// `cfg.excluded_accounts`) so node-local keys can never fork archival (`C-C02`).
pub fn run_post_seal_hygiene_consensus(
    ledger: &mut PersistentLedger,
    epoch: EpochId,
    now_unix: u64,
    cfg: &PostSealHygieneConfig,
    consensus_excluded: &ConsensusExcludedAccounts,
) -> io::Result<PostSealHygieneReport> {
    run_post_seal_hygiene_inner(ledger, epoch, now_unix, cfg, consensus_excluded.as_set())
}

/// Executes one complete post-seal hygiene pass against `ledger` at `(epoch, now_unix)`:
/// 1. Proportional WAL-atomic `ArchiveMode::RootOnly` dormant account archival
///    (`archive_dormant_root_only_batches` emitting `WalRecord::ArchiveRootOnly`)
/// 2. Retired shielded-pool era nullifier compaction (`compact_retired_era_nullifiers_auto`)
///    strictly verifying non-zero `retired_era_note_roots[era]` (never substituting `Hash32::ZERO`)
/// 3. Epoch diff-root drain + zero miner eviction + finalized-tx cutoff pruning
///    (`LedgerState::run_post_seal_hygiene`), with guaranteed `epoch_mutated_keys` cleanup on error
/// 4. Closed-contract pruning (`PersistentLedger::prune_closed_contracts`)
/// 5. Zero-reload streaming WAL compaction (`compact_checkpoint_streaming`) when accounts or
///    nullifiers were evicted and `cfg.persist_wal_compaction` is enabled.
///
/// **Consensus invariant (`C-C02`):** `cfg.excluded_accounts` MUST contain ONLY consensus-derived
/// addresses (active committee members and seal-pinned accounts), never node-local addresses.
/// Prefer [`tidy_ledger_after_seal_consensus_only`] or [`run_post_seal_hygiene_consensus`].
pub fn run_post_seal_hygiene(
    ledger: &mut PersistentLedger,
    epoch: EpochId,
    now_unix: u64,
    cfg: &PostSealHygieneConfig,
) -> io::Result<PostSealHygieneReport> {
    run_post_seal_hygiene_inner(ledger, epoch, now_unix, cfg, &cfg.excluded_accounts)
}

/// Pre-compaction rollback snapshot covering every field mutated by
/// [`xcr_state::LedgerState::compact_retired_era_nullifiers_auto`] so any mid-loop era error OR
/// failed [`PersistentLedger::compact_checkpoint_streaming`] rolls RAM back bit-for-bit to the
/// exact pre-compaction `state_merkle_root()` (`RB1-CRIT-05`).
struct RetiredEraCompactionRollback {
    era_raw_nullifiers: Vec<(u32, Option<BTreeSet<[u8; 32]>>)>,
    era_nullifiers: Vec<(u32, Option<BTreeSet<Hash32>>)>,
    present_raw_nullifiers: Vec<[u8; 32]>,
    present_spent_nullifiers: Vec<Hash32>,
    frozen_era_roots: BTreeSet<Hash32>,
    recent_roots: VecDeque<Hash32>,
    pool_roots: BTreeSet<Hash32>,
    retired_era_archives: Vec<(u32, Option<RetiredEraRecord>)>,
    retired_era_note_roots: Vec<(u32, Option<[u8; 32]>)>,
    retired_era_nullifier_roots: Vec<(u32, Option<[u8; 32]>)>,
    era_retired_at: Vec<(u32, Option<u64>)>,
}

impl RetiredEraCompactionRollback {
    fn capture(ledger: &PersistentLedger, eligible_eras: &[(u32, Hash32)]) -> Self {
        let mut era_raw_nullifiers = Vec::with_capacity(eligible_eras.len());
        let mut era_nullifiers = Vec::with_capacity(eligible_eras.len());
        let mut present_raw_nullifiers = Vec::new();
        let mut present_spent_nullifiers = Vec::new();
        let mut retired_era_archives = Vec::with_capacity(eligible_eras.len());
        let mut retired_era_note_roots = Vec::with_capacity(eligible_eras.len());
        let mut retired_era_nullifier_roots = Vec::with_capacity(eligible_eras.len());
        let mut era_retired_at = Vec::with_capacity(eligible_eras.len());

        for &(era, _) in eligible_eras {
            let raw_set = ledger.pq_pool_era_raw_nullifiers.get(&era).cloned();
            if let Some(ref set) = raw_set {
                for &raw_nf in set {
                    if ledger.pq_pool_raw_nullifiers.contains(&raw_nf) {
                        present_raw_nullifiers.push(raw_nf);
                    }
                }
            }
            era_raw_nullifiers.push((era, raw_set));

            let keyed_set = ledger.pq_pool_era_nullifiers.get(&era).cloned();
            if let Some(ref set) = keyed_set {
                for &nf in set {
                    if ledger.spent_nullifiers.contains(&nf) {
                        present_spent_nullifiers.push(nf);
                    }
                }
            }
            era_nullifiers.push((era, keyed_set));

            retired_era_archives.push((era, ledger.retired_era_archives.get(&era).cloned()));
            retired_era_note_roots.push((era, ledger.retired_era_note_roots.get(&era).copied()));
            retired_era_nullifier_roots
                .push((era, ledger.retired_era_nullifier_roots.get(&era).copied()));
            era_retired_at.push((era, ledger.pq_pool_era_retired_at.get(&era).copied()));
        }

        Self {
            era_raw_nullifiers,
            era_nullifiers,
            present_raw_nullifiers,
            present_spent_nullifiers,
            frozen_era_roots: ledger.pq_pool_frozen_era_roots.clone(),
            recent_roots: ledger.pq_pool_recent_roots.clone(),
            pool_roots: ledger.pq_pool_roots.clone(),
            retired_era_archives,
            retired_era_note_roots,
            retired_era_nullifier_roots,
            era_retired_at,
        }
    }

    fn rollback(self, ledger: &mut PersistentLedger) {
        for (era, opt) in self.era_raw_nullifiers {
            match opt {
                Some(v) => {
                    ledger.pq_pool_era_raw_nullifiers.insert(era, v);
                }
                None => {
                    ledger.pq_pool_era_raw_nullifiers.remove(&era);
                }
            }
        }
        for (era, opt) in self.era_nullifiers {
            match opt {
                Some(v) => {
                    ledger.pq_pool_era_nullifiers.insert(era, v);
                }
                None => {
                    ledger.pq_pool_era_nullifiers.remove(&era);
                }
            }
        }
        for raw_nf in self.present_raw_nullifiers {
            ledger.pq_pool_raw_nullifiers.insert(raw_nf);
        }
        for nf in self.present_spent_nullifiers {
            ledger.spent_nullifiers.insert(nf);
        }
        ledger.pq_pool_frozen_era_roots = self.frozen_era_roots;
        ledger.pq_pool_recent_roots = self.recent_roots;
        ledger.pq_pool_roots = self.pool_roots;
        for (era, opt) in self.retired_era_archives {
            match opt {
                Some(v) => {
                    ledger.retired_era_archives.insert(era, v);
                }
                None => {
                    ledger.retired_era_archives.remove(&era);
                }
            }
        }
        for (era, opt) in self.retired_era_note_roots {
            match opt {
                Some(v) => {
                    ledger.retired_era_note_roots.insert(era, v);
                }
                None => {
                    ledger.retired_era_note_roots.remove(&era);
                }
            }
        }
        for (era, opt) in self.retired_era_nullifier_roots {
            match opt {
                Some(v) => {
                    ledger.retired_era_nullifier_roots.insert(era, v);
                }
                None => {
                    ledger.retired_era_nullifier_roots.remove(&era);
                }
            }
        }
        for (era, opt) in self.era_retired_at {
            match opt {
                Some(v) => {
                    ledger.pq_pool_era_retired_at.insert(era, v);
                }
                None => {
                    ledger.pq_pool_era_retired_at.remove(&era);
                }
            }
        }
        ledger.recompute_state_tree();
    }
}

#[inline]
fn is_retired_pool_era_eligible(
    state: &LedgerState,
    era: u32,
    retired_at: u64,
    sealed_epoch: EpochId,
    grace_epochs: u64,
) -> bool {
    era < state.pq_pool_active_era && retired_at.saturating_add(grace_epochs) <= sealed_epoch.0
}

/// Returns `true` iff `state` has at least one retired shielded-pool era eligible for nullifier
/// compaction at `sealed_epoch` under the default protocol grace window
/// (`PostSealHygieneConfig::default().retired_era_nullifier_grace_epochs`).
///
/// Uses the exact same eligibility predicate as retired-era compaction during post-seal hygiene so
/// node callers can enable immediate WAL checkpoint compaction specifically on era-retirement
/// boundary epochs while deferring routine compaction until after durable root/state flush
/// (`RB4-MED-01`).
#[must_use]
pub fn has_eligible_retired_pool_eras(state: &LedgerState, sealed_epoch: EpochId) -> bool {
    let grace_epochs = PostSealHygieneConfig::default().retired_era_nullifier_grace_epochs;
    state
        .pq_pool_era_retired_at
        .iter()
        .any(|(&era, &retired_at)| {
            is_retired_pool_era_eligible(state, era, retired_at, sealed_epoch, grace_epochs)
        })
}

fn compact_eligible_retired_eras(
    ledger: &mut PersistentLedger,
    epoch: EpochId,
    grace_epochs: u64,
    persist_wal_compaction: bool,
) -> io::Result<(
    Vec<CompactedRetiredEra>,
    u64,
    Option<RetiredEraCompactionRollback>,
)> {
    // `RB1-CRIT-05`: Retired-era compaction has no standalone WAL record — it is ONLY persisted
    // when `compact_checkpoint_streaming` writes a new checkpoint WAL. NEVER mutate consensus
    // state in RAM when `persist_wal_compaction == false` or while a WAL group/stage is open!
    if !persist_wal_compaction
        || ledger.engine().has_open_group()
        || ledger.engine().has_open_stage()
    {
        return Ok((Vec::new(), 0, None));
    }

    let eligible_era_ids: Vec<u32> = ledger
        .pq_pool_era_retired_at
        .iter()
        .filter(|&(&era, &retired_at)| {
            is_retired_pool_era_eligible(ledger, era, retired_at, epoch, grace_epochs)
        })
        .map(|(&era, _)| era)
        .collect();

    if eligible_era_ids.is_empty() {
        return Ok((Vec::new(), 0, None));
    }

    // Validate all eligible retired eras carry a real, rollover-populated non-zero note root
    // BEFORE mutating any era (`hygiene.rs:162`, fail-closed — NEVER substitute `Hash32::ZERO`!).
    let mut eligible_eras = Vec::with_capacity(eligible_era_ids.len());
    for era in eligible_era_ids {
        let raw_root = ledger.retired_era_note_roots.get(&era).copied().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "retired shielded-pool era {era} is missing its rollover-populated retired_era_note_roots entry"
                ),
            )
        })?;
        if raw_root == [0u8; 32] {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("retired shielded-pool era {era} has zero retired_era_note_roots entry"),
            ));
        }
        eligible_eras.push((era, Hash32(raw_root)));
    }

    let rollback = RetiredEraCompactionRollback::capture(ledger, &eligible_eras);
    let mut compacted_retired_eras = Vec::with_capacity(eligible_eras.len());
    let mut total_evicted_nullifiers = 0u64;
    for (era, frozen_note_root) in eligible_eras {
        match ledger.compact_retired_era_nullifiers_auto(
            era,
            epoch.0,
            grace_epochs,
            frozen_note_root,
        ) {
            Ok((evicted, nf_root)) => {
                total_evicted_nullifiers = total_evicted_nullifiers.saturating_add(evicted);
                compacted_retired_eras.push((era, evicted, nf_root));
            }
            Err(why) => {
                rollback.rollback(ledger);
                return Err(io::Error::new(io::ErrorKind::InvalidData, why));
            }
        }
    }
    Ok((
        compacted_retired_eras,
        total_evicted_nullifiers,
        Some(rollback),
    ))
}

fn run_post_seal_hygiene_inner(
    ledger: &mut PersistentLedger,
    epoch: EpochId,
    now_unix: u64,
    cfg: &PostSealHygieneConfig,
    excluded: &BTreeSet<Address>,
) -> io::Result<PostSealHygieneReport> {
    // Steps 1 & 2: WAL-atomic RootOnly archival + WAL-backed fail-closed retired-era compaction.
    let pre_res = (|| -> io::Result<_> {
        let (archived_batch_roots, dust_swept_delta_bits, dormant_accounts_evicted) =
            archive_dormant_root_only_batches(ledger, epoch, cfg, excluded)?;
        let (compacted_retired_eras, total_evicted_nullifiers, retired_era_rollback) =
            compact_eligible_retired_eras(
                ledger,
                epoch,
                cfg.retired_era_nullifier_grace_epochs,
                cfg.persist_wal_compaction,
            )?;
        Ok((
            archived_batch_roots,
            dust_swept_delta_bits,
            dormant_accounts_evicted,
            compacted_retired_eras,
            total_evicted_nullifiers,
            retired_era_rollback,
        ))
    })();

    let (
        archived_batch_roots,
        dust_swept_delta_bits,
        dormant_accounts_evicted,
        compacted_retired_eras,
        total_evicted_nullifiers,
        retired_era_rollback,
    ) = match pre_res {
        Ok(vals) => vals,
        Err(err) => {
            // Drain `epoch_mutated_keys` even on error so a failed archival or retired-era
            // compaction pass can NEVER leak mutated leaf keys into RAM across epochs!
            let _ = ledger.take_epoch_state_diff_root();
            return Err(err);
        }
    };

    // 3. Drain `epoch_mutated_keys`, evict zero `miner_balances`, prune aged `finalized_txs`.
    let cutoff = cfg
        .finalized_tx_retention_epochs
        .map(|ret| EpochId(epoch.0.saturating_sub(ret)));
    let (epoch_state_diff_root, zero_miners_evicted, finalized_txs_pruned) =
        ledger.run_post_seal_hygiene(cutoff);

    // 4. Prune closed contracts.
    let closed_contracts_pruned =
        ledger.prune_closed_contracts(now_unix, cfg.htlc_preimage_grace_secs);

    // 5. Durably persist account/nullifier evictions to disk via zero-reload streaming compaction.
    //    `RB1-CRIT-05`: If checkpoint compaction fails AFTER retired-era nullifier compaction
    //    mutated RAM, roll back the retired-era RAM mutations bit-for-bit so RAM and WAL NEVER
    //    diverge across reboot!
    let mut compacted_wal_records = None;
    if cfg.persist_wal_compaction
        && (dormant_accounts_evicted > 0
            || !compacted_retired_eras.is_empty()
            || total_evicted_nullifiers > 0)
    {
        match ledger.compact_checkpoint_streaming() {
            Ok(records) => compacted_wal_records = Some(records),
            Err(err) => {
                if let Some(rollback) = retired_era_rollback {
                    rollback.rollback(ledger);
                }
                ledger.epoch_mutated_keys.clear();
                return Err(err);
            }
        }
    }

    // Guarantee zero residual `epoch_mutated_keys` on completion.
    ledger.epoch_mutated_keys.clear();

    Ok(PostSealHygieneReport {
        archived_batch_roots,
        dust_swept_delta_bits,
        dormant_accounts_evicted,
        compacted_retired_eras,
        epoch_state_diff_root,
        zero_miners_evicted,
        finalized_txs_pruned,
        closed_contracts_pruned,
        compacted_wal_records,
    })
}
