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

//! Post-seal state hygiene orchestrator (`[C-02]`, `[C-06]`, `[E-05]`, `EX-05`, `CR-17`):
//! - Consensus-mutating epoch archival (`ArchiveRootOnly`), settled-legacy compaction
//!   (`CompactSettledLegacy`), free-transfer slot pruning (`PruneFreeTransfersBeforeDay`), and
//!   retired shielded-pool era nullifier compaction (`CompactRetiredEra`) execute **exclusively**
//!   inside `xcr-protocol`'s `EpochSealCommitPlan::commit_into` in the single atomic seal WAL
//!   stage (`EX-05`).
//! - `run_post_seal_hygiene_inner` / [`tidy_ledger_after_seal_consensus_only`] /
//!   [`run_post_seal_hygiene_consensus`] are strictly **root-preserving** local maintenance
//!   passes: draining `epoch_mutated_keys` (`take_epoch_state_diff_root`), evicting zero-balance
//!   miners and expired non-nullifier `finalized_txs`, pruning non-consensus closed contract
//!   metadata (`prune_closed_contracts`), optionally evicting unreferenced cold accounts when
//!   `ledger.cold_eviction_enabled()` (`evict_cold_accounts`), and streaming WAL checkpoint
//!   compaction (`compact_checkpoint_streaming`).
//! - Explicit manual/test helper [`archive_dormant_root_only_batches`] persists `ArchiveRootOnly`
//!   atomically via `execute_atomic_operation_synced` + `archive_root_only_plan` + `append_batch`
//!   when invoked directly, and is NEVER called by `run_post_seal_hygiene_inner`.

use std::collections::BTreeSet;
use std::io;

use xcr_primitives::{Address, Amount, EpochId, Hash32};
use xcr_state::LedgerState;
use xcr_state::archival::{
    ArchivedBatchRoot, DEFAULT_DORMANT_THRESHOLD_EPOCHS, DUST_ACCOUNT_ARCHIVAL_EPOCHS,
    DUST_ACCOUNT_THRESHOLD_BITS, MAX_ARCHIVE_BATCH, MAX_EPOCH_ARCHIVAL_SWEEP,
    proportional_archival_sweep_limit,
};
use xcr_wal_store::PersistentLedger;

/// Default maximum number of hot accounts retained in RAM by `run_post_seal_hygiene_inner` when
/// `ledger.cold_eviction_enabled()` is active (`CR-17`).
pub const DEFAULT_HYGIENE_MAX_HOT_ACCOUNTS: usize = 250_000;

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
    /// Used ONLY by explicit [`archive_dormant_root_only_batches`] calls (`EX-05`).
    pub dormancy_epochs: u64,
    /// Dormancy threshold (in epochs) for zero-balance accounts (`0` disables empty archival).
    /// Used ONLY by explicit [`archive_dormant_root_only_batches`] calls (`EX-05`).
    pub empty_account_epochs: u64,
    /// Balance threshold (in bits) below which a non-zero account is classified as dust.
    /// Used ONLY by explicit [`archive_dormant_root_only_batches`] calls (`EX-05`).
    pub dust_threshold_bits: u128,
    /// Dormancy threshold (in epochs) for dust-tier accounts (`0` disables dust archival).
    /// Used ONLY by explicit [`archive_dormant_root_only_batches`] calls (`EX-05`).
    pub dust_archival_epochs: u64,
    /// Minimum resurrection fee threshold used by explicit [`archive_dormant_root_only_batches`].
    pub min_resurrection_fee: Amount,
    /// Evict cached hybrid key bundles for archived accounts in explicit archival helper.
    pub evict_key_bundles: bool,
    /// Consensus-derived accounts protected from eviction in this pass (active committee members
    /// and seal-pinned accounts — **NEVER** node-local keys; prefer
    /// [`tidy_ledger_after_seal_consensus_only`] / [`run_post_seal_hygiene_consensus`], which
    /// enforce [`ConsensusExcludedAccounts`] by type and ignore this field).
    pub excluded_accounts: BTreeSet<Address>,
    /// Grace epochs after a shielded-pool era retires before its nullifiers are eligible for
    /// compaction inside `xcr-protocol`'s `EpochSealCommitPlan::commit_into` (`[E-05]`).
    pub retired_era_nullifier_grace_epochs: u64,
    /// Optional retention window (in epochs) for non-nullifier `finalized_txs` pruning (`[C-06]`).
    pub finalized_tx_retention_epochs: Option<u64>,
    /// Grace window (in seconds) before closed HTLC preimages are pruned from hot RAM.
    pub htlc_preimage_grace_secs: u64,
    /// When `true` (default), persists non-consensus pruning via zero-reload
    /// [`PersistentLedger::compact_checkpoint_streaming`].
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
    /// Always empty in root-preserving post-seal hygiene (`EX-05`: consensus `ArchiveRootOnly`
    /// runs exclusively inside `xcr-protocol`'s `EpochSealCommitPlan::commit_into`).
    pub archived_batch_roots: Vec<ArchivedBatchRoot>,
    /// Always `0` in root-preserving post-seal hygiene (`EX-05`).
    pub dust_swept_delta_bits: u128,
    /// Always `0` in root-preserving post-seal hygiene (`EX-05`).
    pub dormant_accounts_evicted: usize,
    /// Always empty in root-preserving post-seal hygiene (`EX-05`: retired-era nullifier
    /// compaction runs exclusively via WAL-atomic `CompactRetiredEra` inside
    /// `EpochSealCommitPlan::commit_into`).
    pub compacted_retired_eras: Vec<CompactedRetiredEra>,
    /// Epoch state-diff Merkle root computed while draining `epoch_mutated_keys` (`[S2-HIGH-1]`).
    pub epoch_state_diff_root: Hash32,
    /// Zero-balance `miner_balances` entries evicted.
    pub zero_miners_evicted: usize,
    /// Expired non-nullifier `finalized_txs` entries pruned.
    pub finalized_txs_pruned: usize,
    /// Closed non-consensus contract metadata entries pruned from hot RAM.
    pub closed_contracts_pruned: usize,
    /// If streaming WAL checkpoint compaction ran, the new WAL record count.
    pub compacted_wal_records: Option<u64>,
}

/// Executes proportional `ArchiveMode::RootOnly` dormant account archival in `MAX_ARCHIVE_BATCH`
/// chunks, persisting EVERY batch atomically via [`xcr_wal_store::WalRecord::ArchiveRootOnly`]
/// through [`PersistentLedger::execute_atomic_operation_synced`] + [`PersistentLedger::append_batch`].
///
/// Standalone manual/test helper ONLY (`EX-05`): production epoch seals execute consensus
/// `ArchiveRootOnly` atomically inside `xcr-protocol`'s `EpochSealCommitPlan::commit_into`, NOT
/// via `run_post_seal_hygiene_inner`.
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

/// Consensus-only `RootOnly` dormant account archival helper (`C-C02`), ignoring
/// `cfg.excluded_accounts` in favor of `consensus_excluded`.
pub fn archive_dormant_root_only_consensus(
    ledger: &mut PersistentLedger,
    epoch: EpochId,
    cfg: &PostSealHygieneConfig,
    consensus_excluded: &ConsensusExcludedAccounts,
) -> io::Result<(Vec<ArchivedBatchRoot>, u128, usize)> {
    archive_dormant_root_only_batches(ledger, epoch, cfg, consensus_excluded.as_set())
}

/// Spills coldest unreferenced accounts to `DiskStateStore` when `ledger.cold_eviction_enabled()`,
/// strictly excluding `excluded`, active handle owners, open book-order makers, and accounts with
/// active contract references (`CR-17`). Preserves `state_merkle_root()` bit-for-bit.
pub fn evict_cold_accounts(
    ledger: &mut PersistentLedger,
    max_hot_accounts: usize,
    excluded: &BTreeSet<Address>,
) -> io::Result<usize> {
    if !ledger.cold_eviction_enabled() {
        return Ok(0);
    }
    let mut pinned = excluded.clone();
    for h in ledger.handles.values() {
        pinned.insert(h.owner);
    }
    for o in ledger.book_orders.values() {
        if !o.closed && o.remaining_units > 0 {
            pinned.insert(o.maker);
        }
    }
    ledger.evict_cold_accounts_keeping_hot(max_hot_accounts, &pinned)
}

/// Promotes all cold-evicted accounts referenced by seal-time legacy advancement, estate window
/// closure, handle expiry, cancellable-send settlement, vault withdrawal release, milestone-pledge
/// settlement, held-payment expiry refund, and atomic-swap-offer expiry sweep (`CR-17`).
///
/// Callers invoking `xcr_state_transition` sweep planners directly (such as `xcr-node::seal_apply`)
/// can call this helper once prior to building seal hygiene records so cold-evicted nodes produce
/// bit-identical results to full-RAM nodes.
pub fn promote_cold_accounts_for_seal_sweeps(
    ledger: &mut PersistentLedger,
    reserved: &BTreeSet<Address>,
) -> io::Result<usize> {
    if !ledger.has_cold_evicted_accounts() {
        return Ok(0);
    }
    let mut to_promote: Vec<Address> = Vec::new();
    let mut push_if_cold = |addr: Address| {
        if !ledger.accounts.contains_key(&addr) {
            to_promote.push(addr);
        }
    };
    for &addr in reserved {
        push_if_cold(addr);
    }
    for h in ledger.handles.values() {
        push_if_cold(h.owner);
    }
    for s in ledger.cancellable_sends.values() {
        if s.is_pending() {
            push_if_cold(s.sender);
            push_if_cold(s.recipient);
        }
    }
    for (&owner, v) in &ledger.vaults {
        if !v.pending.is_empty() {
            push_if_cold(owner);
            // `DA-C3 F-01E`: Promote every queued Safety Vault withdrawal destination so
            // matured settlement never sees a cold-evicted destination as missing.
            for w in &v.pending {
                push_if_cold(w.destination);
            }
        }
    }
    for p in ledger.milestone_pledges.values() {
        if p.is_live() {
            push_if_cold(p.creator);
            push_if_cold(p.beneficiary);
            for &(backer, _) in &p.pledges {
                push_if_cold(backer);
            }
            for &(backer, _) in &p.owed {
                push_if_cold(backer);
            }
        }
    }
    for hp in ledger.held_payments.values() {
        if !hp.closed {
            push_if_cold(hp.sender);
            push_if_cold(hp.recipient);
        }
    }
    for offer in ledger.swap_offers.values() {
        push_if_cold(offer.maker_address);
    }
    for (&owner, st) in &ledger.legacy_states {
        push_if_cold(owner);
        if let Some(policy) = &st.policy {
            for alloc in &policy.allocations {
                push_if_cold(alloc.destination);
            }
        }
    }
    for (&owner, escrow) in &ledger.estate_escrows {
        if !escrow.cascaded {
            push_if_cold(owner);
        }
    }
    ledger.promote_cold_accounts(&to_promote)
}

/// Promotes ALL cold-evicted accounts required before executing an epoch seal through
/// `xcr_epoch_kernel::consensus_driver::EpochSealCommitPlan::commit_into` (`RB2-E1`):
/// 1. Calls [`promote_cold_accounts_for_seal_sweeps`] for reserved accounts and every live
///    contract/legacy/handle/vault/pledge/held-payment/swap-offer participant.
/// 2. Promotes every address in `reward_and_relay_addrs` AND any rotated genesis account resolved
///    through `ledger.active_pubkey_to_account` / `ledger.key_records` /
///    `ledger.canonical_account_for_pubkey` so cold-evicted miners and relayers NEVER have their
///    prior balance overwritten to `0 + reward`.
/// 3. Promotes cold-evicted dormant accounts eligible under `archival_rules` at `next_epoch`
///    (bounded by [`MAX_EPOCH_ARCHIVAL_SWEEP`], matching `build_epoch_archival_plan`) via
///    [`PersistentLedger::promote_cold_accounts_for_dormancy_sweep_excluding`] so cold-evicted
///    nodes archive the bit-identical victim set as full-RAM nodes.
pub fn promote_cold_accounts_for_seal_execution(
    ledger: &mut PersistentLedger,
    reserved: &BTreeSet<Address>,
    reward_and_relay_addrs: &[Address],
    next_epoch: EpochId,
    archival_rules: &xcr_consensus::StateHygieneRules,
    archival_excluded: &BTreeSet<Address>,
) -> io::Result<usize> {
    if !ledger.has_cold_evicted_accounts() {
        return Ok(0);
    }

    // 1. Promote all seal-reserved and live contract/sweep accounts.
    let mut total_promoted = promote_cold_accounts_for_seal_sweeps(ledger, reserved)?;

    // 2. Promote all miner/relay reward recipients AND any rotated genesis targets.
    let mut reward_to_promote: Vec<Address> = Vec::new();
    let mut resolved_reward_set: BTreeSet<Address> = BTreeSet::new();
    {
        let mut collect_addr_and_rotated = |addr: Address| {
            resolved_reward_set.insert(addr);
            if !ledger.accounts.contains_key(&addr) {
                reward_to_promote.push(addr);
            }
            if let Some(owners) = ledger.active_pubkey_to_account.get(&addr) {
                for &genesis in owners {
                    resolved_reward_set.insert(genesis);
                    if !ledger.accounts.contains_key(&genesis) {
                        reward_to_promote.push(genesis);
                    }
                }
            } else if !ledger.key_records.is_empty() && ledger.active_pubkey_to_account.is_empty() {
                for (&genesis, rec) in &ledger.key_records {
                    if rec.active_pubkey.to_address() == addr {
                        resolved_reward_set.insert(genesis);
                        if !ledger.accounts.contains_key(&genesis) {
                            reward_to_promote.push(genesis);
                        }
                    }
                }
            }
            if let Some(rec) = ledger.key_records.get(&addr) {
                let canon = ledger.canonical_account_for_pubkey(&rec.active_pubkey);
                resolved_reward_set.insert(canon);
                if !ledger.accounts.contains_key(&canon) {
                    reward_to_promote.push(canon);
                }
                let active_addr = rec.active_pubkey.to_address();
                resolved_reward_set.insert(active_addr);
                if !ledger.accounts.contains_key(&active_addr) {
                    reward_to_promote.push(active_addr);
                }
            }
            if let Some(stored) = ledger.accounts.get(&addr) {
                let canon = ledger.canonical_account_for_pubkey(&stored.public_key);
                resolved_reward_set.insert(canon);
                if !ledger.accounts.contains_key(&canon) {
                    reward_to_promote.push(canon);
                }
            }
        };
        for &addr in reward_and_relay_addrs {
            collect_addr_and_rotated(addr);
        }
        for &addr in reserved {
            collect_addr_and_rotated(addr);
        }
    }
    if !reward_to_promote.is_empty() {
        total_promoted =
            total_promoted.saturating_add(ledger.promote_cold_accounts(&reward_to_promote)?);
    }

    // 3. Promote cold-evicted dormant accounts matching `build_epoch_archival_plan` BEFORE
    //    `EpochSealCommitPlan::commit_into` selects archival victims.
    let archive_dormancy = archival_rules.account_archive_dormancy_epochs;
    let empty_archival = archival_rules.empty_account_archival_epochs;
    if archive_dormancy > 0 || empty_archival > 0 {
        let (dust_threshold_bits, dust_archival_epochs) = if archive_dormancy > 0 {
            (DUST_ACCOUNT_THRESHOLD_BITS, DUST_ACCOUNT_ARCHIVAL_EPOCHS)
        } else {
            (0, 0)
        };
        let count_cap = MAX_EPOCH_ARCHIVAL_SWEEP.saturating_mul(20);
        let dormant_count = ledger.dormant_archivable_count_capped(
            next_epoch.0,
            archive_dormancy,
            empty_archival,
            dust_threshold_bits,
            dust_archival_epochs,
            count_cap,
        );
        let budget = proportional_archival_sweep_limit(dormant_count).min(MAX_EPOCH_ARCHIVAL_SWEEP);
        if budget > 0 {
            // Union `archival_excluded` with `reserved`, resolved reward/relay targets, and any
            // legacy allocation destinations (all already hot from steps 1-2) so accounts that
            // `EpochSealCommitPlan::hygiene_excluded_accounts` will skip never short-change the
            // dormancy promotion scan!
            let mut effective_excluded = archival_excluded.clone();
            effective_excluded.extend(reserved.iter().copied());
            effective_excluded.extend(resolved_reward_set);
            for st in ledger.legacy_states.values() {
                if let Some(policy) = &st.policy {
                    for alloc in &policy.allocations {
                        effective_excluded.insert(alloc.destination);
                    }
                }
            }
            total_promoted = total_promoted.saturating_add(
                ledger.promote_cold_accounts_for_dormancy_sweep_excluding(
                    next_epoch.0,
                    archive_dormancy,
                    empty_archival,
                    dust_threshold_bits,
                    dust_archival_epochs,
                    budget,
                    &effective_excluded,
                )?,
            );
        }
    }

    Ok(total_promoted)
}

/// Canonical root-preserving post-seal hygiene pass for `xcr-node::apply_seal` (`EX-05`,
/// `C-C02`, `[S2-HIGH-1]`, `CR-17`).
///
/// Never mutates consensus `state_merkle_root()` — all consensus archival, retired-era nullifier
/// compaction, settled-legacy compaction, and free-transfer pruning execute atomically inside
/// `xcr-protocol`'s `EpochSealCommitPlan::commit_into`.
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

/// Executes one strictly root-preserving post-seal hygiene pass against `ledger` at
/// `(epoch, now_unix)`, strictly using `consensus_excluded` (ignoring `cfg.excluded_accounts`).
pub fn run_post_seal_hygiene_consensus(
    ledger: &mut PersistentLedger,
    epoch: EpochId,
    now_unix: u64,
    cfg: &PostSealHygieneConfig,
    consensus_excluded: &ConsensusExcludedAccounts,
) -> io::Result<PostSealHygieneReport> {
    run_post_seal_hygiene_inner(ledger, epoch, now_unix, cfg, consensus_excluded.as_set())
}

/// Executes one strictly root-preserving post-seal local hygiene pass against `ledger` at
/// `(epoch, now_unix)` (`EX-05`):
/// 1. Drains `epoch_mutated_keys` (`take_epoch_state_diff_root`), evicts zero `miner_balances`,
///    and prunes aged non-nullifier `finalized_txs` (`LedgerState::run_post_seal_hygiene`)
/// 2. Prunes non-consensus closed contract metadata (`PersistentLedger::prune_closed_contracts`,
///    strictly preserving `free_transfers_used_today` and `state_tree`)
/// 3. Evicts unreferenced cold accounts when `ledger.cold_eviction_enabled()`
///    ([`evict_cold_accounts`], excluding active handle owners, open book-order makers, and active
///    contract participants)
/// 4. Optionally compacts the WAL via zero-reload streaming compaction
///    (`compact_checkpoint_streaming`) when `cfg.persist_wal_compaction` is enabled and no WAL
///    group or stage is open.
///
/// Asserts that `ledger.state_merkle_root()` is 100% UNCHANGED before vs after execution.
pub fn run_post_seal_hygiene(
    ledger: &mut PersistentLedger,
    epoch: EpochId,
    now_unix: u64,
    cfg: &PostSealHygieneConfig,
) -> io::Result<PostSealHygieneReport> {
    run_post_seal_hygiene_inner(ledger, epoch, now_unix, cfg, &cfg.excluded_accounts)
}

#[inline]
fn is_retired_pool_era_eligible(
    state: &LedgerState,
    era: u32,
    retired_at: u64,
    sealed_epoch: EpochId,
    grace_epochs: u64,
) -> bool {
    era < state.pq_pool_active_era
        && !state.is_era_compacted(era)
        && retired_at.saturating_add(grace_epochs) <= sealed_epoch.0
}

/// Returns `true` iff `state` has at least one uncompacted retired shielded-pool era eligible for
/// nullifier compaction at `sealed_epoch` under the default protocol grace window
/// (`PostSealHygieneConfig::default().retired_era_nullifier_grace_epochs`).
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

/// Appends canonical WAL bond-refund records
/// (`WalRecord::SetStateBondLockWithOwner { locked_bond_bits: 0 }` + `WalRecord::UpsertAccount`
/// / `WalRecord::Archive(ArchiveRecord::Snapshot)`) for all closed contracts eligible for pruning
/// at `(now_unix, htlc_preimage_grace_secs)` into `ledger`'s currently open atomic WAL commit
/// group BEFORE `SealCommitTx::commit()` (`DA-P4-HIGH-02`, `RC-CORE-1-02`).
///
/// Must be called inside an open WAL group (`ledger.engine().has_open_group() == true`),
/// guaranteeing that any `SealCommitTx` rollback reverts every bond refund atomically via
/// `LedgerUndoLog` while post-commit [`run_post_seal_hygiene_consensus`] stays 100%
/// `state_merkle_root()`-preserving (`EX-05`). Transparently promotes any cold-evicted bond
/// owners before building records and matches
/// `xcr_state_transition::fee_market::prune_closed_contracts_with_bond_refunds` predicates
/// bit-for-bit.
///
/// Returns `(refunded_contract_count, total_refunded_bond_bits)`.
pub fn append_pre_commit_contract_bond_refunds_into_wal(
    ledger: &mut PersistentLedger,
    now_unix: u64,
    htlc_preimage_grace_secs: u64,
) -> io::Result<(usize, u128)> {
    ledger.append_prune_closed_contracts_bond_refunds_into_open_group(
        now_unix,
        htlc_preimage_grace_secs,
    )
}

fn run_post_seal_hygiene_inner(
    ledger: &mut PersistentLedger,
    epoch: EpochId,
    now_unix: u64,
    cfg: &PostSealHygieneConfig,
    excluded: &BTreeSet<Address>,
) -> io::Result<PostSealHygieneReport> {
    let root_before = ledger.state_merkle_root();

    // 1. Drain `epoch_mutated_keys` and evict zero `miner_balances` (strictly root-preserving).
    //    `finalized_tx_order` is consensus-committed in `state_tree` (`S-01`) and pruned
    //    deterministically during daily settlement (`DA-P3-3`), so local post-seal hygiene MUST
    //    pass `None` to preserve `state_merkle_root()` (`EX-05`).
    let _ = cfg.finalized_tx_retention_epochs;
    let _ = epoch;
    let (epoch_state_diff_root, zero_miners_evicted, finalized_txs_pruned) =
        ledger.run_post_seal_hygiene(None);

    // 2. Strictly root-preserving RAM-only eviction of closed non-consensus contract metadata
    //    whose state bonds were already refunded pre-commit via
    //    [`append_pre_commit_contract_bond_refunds_into_wal`] (`EX-05`, `DA-P4-HIGH-02`,
    //    `RC-CORE-1-02`). Emits zero post-commit WAL records and preserves
    //    `free_transfers_used_today` and `state_tree` bit-for-bit.
    let closed_contracts_pruned =
        ledger.prune_closed_contracts_ram_only(now_unix, cfg.htlc_preimage_grace_secs);

    // 3. Evict cold unreferenced accounts to `DiskStateStore` when opted in (`CR-17`), excluding
    //    active handle owners, open book-order makers, and accounts with active contract refs.
    if ledger.cold_eviction_enabled() {
        let _ = evict_cold_accounts(ledger, DEFAULT_HYGIENE_MAX_HOT_ACCOUNTS, excluded)?;
    }

    // 4. Optional zero-reload streaming WAL compaction when requested and no WAL group/stage is open.
    let mut compacted_wal_records = None;
    if cfg.persist_wal_compaction
        && !ledger.engine().has_open_group()
        && !ledger.engine().has_open_stage()
    {
        match ledger.compact_checkpoint_streaming() {
            Ok(records) => compacted_wal_records = Some(records),
            Err(err) => {
                ledger.epoch_mutated_keys.clear();
                return Err(err);
            }
        }
    }

    // Guarantee zero residual `epoch_mutated_keys` on completion.
    ledger.epoch_mutated_keys.clear();

    // Strict `EX-05` invariant: post-seal local hygiene MUST NEVER mutate consensus
    // `state_merkle_root()`!
    let root_after = ledger.state_merkle_root();
    debug_assert_eq!(
        root_after, root_before,
        "EX-05: run_post_seal_hygiene_inner must never mutate consensus state_merkle_root()"
    );
    if root_after != root_before {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "EX-05 invariant violation: post-seal hygiene unexpectedly mutated state_merkle_root()",
        ));
    }

    Ok(PostSealHygieneReport {
        archived_batch_roots: Vec::new(),
        dust_swept_delta_bits: 0,
        dormant_accounts_evicted: 0,
        compacted_retired_eras: Vec::new(),
        epoch_state_diff_root,
        zero_miners_evicted,
        finalized_txs_pruned,
        closed_contracts_pruned,
        compacted_wal_records,
    })
}
