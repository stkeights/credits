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

//! Post-seal state hygiene orchestrator (`[C-02]`, `[C-06]`, `[E-05]`, `[S2-CRIT-1]`, `[S2-HIGH-1]`):
//! - Proportional `ArchiveMode::RootOnly` dormant account archival via
//!   [`xcr_state::LedgerState::archive_dormant_root_only_batches`]
//! - Retired shielded-pool era nullifier compaction via
//!   [`xcr_state::LedgerState::compact_retired_era_nullifiers_auto`]
//! - Epoch state-diff root consumption (`take_epoch_state_diff_root`, stopping unbounded
//!   `epoch_mutated_keys` RAM growth), zero-balance miner eviction, old non-nullifier finalized-tx
//!   pruning, and closed-contract pruning via [`xcr_state::LedgerState::run_post_seal_hygiene`]
//! - Zero-reload streaming WAL checkpoint compaction when accounts or nullifiers were evicted so
//!   every hygiene mutation is 100% crash-durable on restart.

use std::collections::BTreeSet;
use std::io;

use xcr_primitives::{Address, Amount, EpochId, Hash32};
use xcr_state::archival::{
    ArchivedBatchRoot, DEFAULT_DORMANT_THRESHOLD_EPOCHS, DUST_ACCOUNT_ARCHIVAL_EPOCHS,
    DUST_ACCOUNT_THRESHOLD_BITS,
};
use xcr_wal_store::PersistentLedger;

/// Parameters governing one [`run_post_seal_hygiene`] pass executed at an epoch seal boundary.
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
    /// Accounts protected from archival in this pass (e.g., active validators or treasury).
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

/// Deterministic summary returned by [`run_post_seal_hygiene`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PostSealHygieneReport {
    /// `ArchiveMode::RootOnly` batch roots committed during this pass.
    pub archived_batch_roots: Vec<ArchivedBatchRoot>,
    /// Incremental dust swept into `dust_swept_bits` during this pass.
    pub dust_swept_delta_bits: u128,
    /// Total dormant accounts evicted from hot `accounts` RAM.
    pub dormant_accounts_evicted: usize,
    /// Retired shielded-pool eras compacted: `(era, evicted_nullifier_count, retired_nullifier_root)`.
    pub compacted_retired_eras: Vec<(u32, u64, [u8; 32])>,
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

/// Executes one complete post-seal hygiene pass against `ledger` at `(epoch, now_unix)`:
/// 1. Proportional `ArchiveMode::RootOnly` dormant account archival (`archive_dormant_root_only_batches`)
/// 2. Retired shielded-pool era nullifier compaction (`compact_retired_era_nullifiers_auto`)
/// 3. Epoch diff-root drain + zero miner eviction + finalized-tx cutoff pruning (`LedgerState::run_post_seal_hygiene`)
/// 4. Closed-contract pruning (`PersistentLedger::prune_closed_contracts`)
/// 5. Zero-reload streaming WAL compaction (`compact_checkpoint_streaming`) when accounts or
///    nullifiers were evicted and `cfg.persist_wal_compaction` is enabled.
pub fn run_post_seal_hygiene(
    ledger: &mut PersistentLedger,
    epoch: EpochId,
    now_unix: u64,
    cfg: &PostSealHygieneConfig,
) -> io::Result<PostSealHygieneReport> {
    // 1. Proportional RootOnly dormant archival (`[C-02]`, `[S2-CRIT-1]`).
    let (archived_batch_roots, dust_swept_delta_bits, dormant_accounts_evicted) = ledger
        .archive_dormant_root_only_batches(
            epoch.0,
            cfg.dormancy_epochs,
            cfg.empty_account_epochs,
            cfg.dust_threshold_bits,
            cfg.dust_archival_epochs,
            cfg.min_resurrection_fee,
            cfg.evict_key_bundles,
            &cfg.excluded_accounts,
            true,
        )
        .map_err(|why| io::Error::new(io::ErrorKind::InvalidData, why))?;

    // 2. Compact any retired shielded-pool eras past their grace period (`[E-05]`).
    let eligible_eras: Vec<(u32, Hash32)> = ledger
        .pq_pool_era_retired_at
        .iter()
        .filter(|&(&era, &retired_at)| {
            era < ledger.pq_pool_active_era
                && retired_at.saturating_add(cfg.retired_era_nullifier_grace_epochs) <= epoch.0
        })
        .map(|(&era, _)| {
            let note_root = ledger
                .retired_era_note_roots
                .get(&era)
                .copied()
                .map_or(Hash32::ZERO, Hash32);
            (era, note_root)
        })
        .collect();
    let mut compacted_retired_eras = Vec::with_capacity(eligible_eras.len());
    let mut total_evicted_nullifiers = 0u64;
    for (era, frozen_note_root) in eligible_eras {
        let (evicted, nf_root) = ledger
            .compact_retired_era_nullifiers_auto(
                era,
                epoch.0,
                cfg.retired_era_nullifier_grace_epochs,
                frozen_note_root,
            )
            .map_err(|why| io::Error::new(io::ErrorKind::InvalidData, why))?;
        total_evicted_nullifiers = total_evicted_nullifiers.saturating_add(evicted);
        compacted_retired_eras.push((era, evicted, nf_root));
    }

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
    let mut compacted_wal_records = None;
    if cfg.persist_wal_compaction
        && (dormant_accounts_evicted > 0
            || !compacted_retired_eras.is_empty()
            || total_evicted_nullifiers > 0)
    {
        compacted_wal_records = Some(ledger.compact_checkpoint_streaming()?);
    }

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
