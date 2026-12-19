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

//! SetPqPoolFastState, RecordSpentNullifiers, and UpsertPqPool.

use alloc::vec::Vec;
use xcr_primitives::{Address, Amount, EpochId, Hash32};

use crate::archival::RetiredEraRecord;
use crate::ledger_state::LedgerState;
use crate::state_leaves::{
    null_leaf_hash, pq_bal_leaf_hash, pq_frontier_leaf_hash, pq_note_leaf_hash, pq_root_leaf_hash,
};

/// Maximum number of rolling per-transaction note-tree anchor roots retained in
/// [`LedgerState::pq_pool_roots`]. Permanent frozen Era roots are retained alongside this window
/// so consensus RAM stays bounded at 1M/1B users.
pub const MAX_RECENT_PQ_POOL_ROOTS: usize = 4_096;

impl LedgerState {
    /// Records a shielded-pool spent nullifier tagged with its `era` in both
    /// [`Self::pq_pool_era_nullifiers`] and hot [`Self::spent_nullifiers`] + [`Self::state_tree`]
    /// (`Upgrade #15b`). Ignored if `era` has already been compacted.
    pub fn record_era_nullifier(&mut self, era: u32, nf: Hash32) {
        if self.retired_era_archives.contains_key(&era) {
            return;
        }
        self.pq_pool_era_nullifiers
            .entry(era)
            .or_default()
            .insert(nf);
        if self.spent_nullifiers.insert(nf) {
            let leaf = null_leaf_hash(&nf);
            self.state_tree.insert(leaf);
            self.epoch_mutated_keys.insert(leaf);
        }
    }

    /// Marks shielded-pool `era` as retired at `retired_at_epoch`, starting the post-retirement
    /// grace period enforced by [`Self::compact_retired_era_nullifiers`] (`Upgrade #15b`).
    pub fn mark_era_retired(&mut self, era: u32, retired_at_epoch: u64) {
        if !self.retired_era_archives.contains_key(&era) {
            self.pq_pool_era_retired_at
                .entry(era)
                .or_insert(retired_at_epoch);
        }
    }

    /// Returns the compact [`RetiredEraRecord`] for a compacted shielded-pool era, if any.
    #[inline]
    pub fn retired_era_archive(&self, era: u32) -> Option<&RetiredEraRecord> {
        self.retired_era_archives.get(&era)
    }

    /// Returns `true` iff shielded-pool `era` has been compacted into [`Self::retired_era_archives`].
    #[inline]
    pub fn is_era_compacted(&self, era: u32) -> bool {
        self.retired_era_archives.contains_key(&era)
    }

    /// Compacts all hot spent nullifiers belonging to a retired shielded-pool `era` once
    /// `current_epoch >= retired_at_epoch + grace_epochs` (`Upgrade #15b`):
    /// - Enforces that `era` was marked retired via [`Self::mark_era_retired`] and its grace
    ///   window has elapsed (and rejects duplicate compaction or zero `frozen_note_root`).
    /// - Evicts every nullifier of `era` from [`Self::pq_pool_era_nullifiers`], hot
    ///   [`Self::spent_nullifiers`], and [`Self::state_tree`] (and retires `frozen_note_root`
    ///   from active `pq_pool_roots` if present).
    /// - Commits a single compact [`RetiredEraRecord`] into [`Self::retired_era_archives`] and
    ///   [`Self::state_tree`], returning the exact number of evicted hot nullifiers.
    pub fn compact_retired_era_nullifiers(
        &mut self,
        era: u32,
        current_epoch: u64,
        grace_epochs: u64,
        frozen_note_root: Hash32,
        unspent_archive_root: Hash32,
    ) -> Result<u64, &'static str> {
        if self.retired_era_archives.contains_key(&era) {
            return Err("era already compacted");
        }
        if frozen_note_root == Hash32::ZERO {
            return Err("frozen_note_root must be non-zero");
        }
        let Some(&retired_at_epoch) = self.pq_pool_era_retired_at.get(&era) else {
            return Err("era has not been marked retired");
        };
        let Some(eligible_epoch) = retired_at_epoch.checked_add(grace_epochs) else {
            return Err("era grace period epoch overflow");
        };
        if current_epoch < eligible_epoch {
            return Err("era retirement grace period has not elapsed");
        }

        let mut evicted = 0u64;
        if let Some(era_nfs) = self.pq_pool_era_nullifiers.remove(&era) {
            for nf in era_nfs {
                let still_in_other_era = self
                    .pq_pool_era_nullifiers
                    .values()
                    .any(|other| other.contains(&nf));
                if !still_in_other_era && self.spent_nullifiers.remove(&nf) {
                    let leaf = null_leaf_hash(&nf);
                    self.state_tree.remove(&leaf);
                    self.epoch_mutated_keys.insert(leaf);
                    evicted = evicted.saturating_add(1);
                }
            }
        }

        // Deactivate `frozen_note_root` from active spend anchors so spent notes from the
        // compacted era cannot be replayed once their hot nullifiers are evicted.
        self.pq_pool_frozen_era_roots.remove(&frozen_note_root);
        self.pq_pool_recent_roots.retain(|r| r != &frozen_note_root);
        if self.pq_pool_roots.remove(&frozen_note_root) {
            let root_leaf = pq_root_leaf_hash(&frozen_note_root);
            self.state_tree.remove(&root_leaf);
            self.epoch_mutated_keys.insert(root_leaf);
        }

        let record = RetiredEraRecord {
            era,
            frozen_note_root,
            retired_at_epoch,
            unspent_archive_root,
            evicted_nullifier_count: evicted,
        };
        let rec_leaf = record.leaf_hash();
        self.retired_era_archives.insert(era, record);
        self.state_tree.insert(rec_leaf);
        self.epoch_mutated_keys.insert(rec_leaf);
        self.pq_pool_era_retired_at.remove(&era);
        Ok(evicted)
    }

    /// Permanently records a frozen Era anchor root in [`Self::pq_pool_roots`], exempting it from
    /// rolling FIFO eviction.
    pub fn record_pq_pool_frozen_era_root(&mut self, root: Hash32, update_acc: bool) {
        let newly_frozen = self.pq_pool_frozen_era_roots.insert(root);
        let newly_inserted = self.pq_pool_roots.insert(root);
        if newly_frozen && !newly_inserted {
            self.pq_pool_recent_roots.retain(|r| r != &root);
        }
        if newly_inserted && update_acc {
            self.state_tree.insert(pq_root_leaf_hash(&root));
        }
    }

    /// Records a rolling per-transaction note-tree anchor root in [`Self::pq_pool_roots`],
    /// evicting the oldest non-frozen rolling anchor once more than
    /// [`MAX_RECENT_PQ_POOL_ROOTS`] rolling anchors are tracked.
    pub fn record_pq_pool_root(&mut self, root: Hash32, update_acc: bool) {
        if self.pq_pool_frozen_era_roots.contains(&root) {
            if self.pq_pool_roots.insert(root) && update_acc {
                self.state_tree.insert(pq_root_leaf_hash(&root));
            }
            return;
        }
        if self.pq_pool_roots.insert(root) {
            self.pq_pool_recent_roots.push_back(root);
            if update_acc {
                self.state_tree.insert(pq_root_leaf_hash(&root));
            }
            while self.pq_pool_recent_roots.len() > MAX_RECENT_PQ_POOL_ROOTS {
                if let Some(evicted) = self.pq_pool_recent_roots.pop_front()
                    && !self.pq_pool_frozen_era_roots.contains(&evicted)
                    && self.pq_pool_roots.remove(&evicted)
                    && update_acc
                {
                    self.state_tree.remove(&pq_root_leaf_hash(&evicted));
                }
            }
        }
    }
    pub(super) fn apply_set_pq_pool_fast_state(
        &mut self,
        anchors: Vec<Hash32>,
        mut frozen: Vec<(Hash32, EpochId, Hash32)>,
        update_acc: bool,
    ) {
        frozen.sort_unstable();
        let next = crate::PqPoolFastState { anchors, frozen };
        if update_acc && self.pq_pool_fast != next {
            let old_h = (!self.pq_pool_fast.is_empty()).then(|| self.pq_pool_fast.leaf_hash());
            let new_h = (!next.is_empty()).then(|| next.leaf_hash());
            self.state_tree.replace(old_h.as_ref(), new_h);
        }
        self.pq_pool_fast = next;
    }

    pub(super) fn apply_record_spent_nullifiers(
        &mut self,
        nullifiers: Vec<Hash32>,
        update_acc: bool,
    ) {
        for nf in nullifiers {
            self.insert_nullifier_mem(nf, update_acc);
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn apply_upsert_pq_pool(
        &mut self,
        tx_id: Hash32,
        nullifiers: Vec<Hash32>,
        notes: Vec<Vec<u8>>,
        roots: Vec<Hash32>,
        frontier: Vec<u8>,
        new_pool_balance: Amount,
        account_updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
        update_acc: bool,
    ) -> bool {
        if self.spent_nullifiers.contains(&tx_id) {
            return false;
        }
        let check_rec = crate::WalRecord::UpsertPqPool {
            tx_id,
            nullifiers: Vec::new(),
            notes: Vec::new(),
            roots: Vec::new(),
            frontier: Vec::new(),
            new_pool_balance,
            account_updates: account_updates.clone(),
            fee_burned,
        };
        if self.check_pq_pool_record(&check_rec).is_err() {
            return false;
        }
        self.apply_pq_pool_mutations(
            nullifiers,
            notes,
            roots,
            frontier,
            new_pool_balance,
            true,
            update_acc,
        );
        self.apply_account_and_burn_updates(account_updates, fee_burned, update_acc);
        self.insert_nullifier_mem(tx_id, update_acc);
        self.record_finalized_tx(tx_id);
        true
    }

    /// Snapshot-only shielded pool restore (bypasses turnstile delta check; never invoked by
    /// `apply_in_memory`).
    pub(super) fn apply_snapshot_pq_pool(
        &mut self,
        nullifiers: Vec<Hash32>,
        notes: Vec<Vec<u8>>,
        roots: Vec<Hash32>,
        frontier: Vec<u8>,
        pool_balance: Amount,
        update_acc: bool,
    ) {
        self.apply_pq_pool_mutations(
            nullifiers,
            notes,
            roots,
            frontier,
            pool_balance,
            false,
            update_acc,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_pq_pool_mutations(
        &mut self,
        nullifiers: Vec<Hash32>,
        notes: Vec<Vec<u8>>,
        roots: Vec<Hash32>,
        frontier: Vec<u8>,
        new_pool_balance: Amount,
        freeze_prefix_eras: bool,
        update_acc: bool,
    ) {
        if !frontier.is_empty() {
            if update_acc && self.pq_pool_frontier != frontier {
                let old_h = (!self.pq_pool_frontier.is_empty())
                    .then(|| pq_frontier_leaf_hash(&self.pq_pool_frontier));
                let new_h = pq_frontier_leaf_hash(&frontier);
                self.state_tree.replace(old_h.as_ref(), Some(new_h));
            }
            self.pq_pool_frontier = frontier;
        }
        for nf in nullifiers {
            self.insert_nullifier_mem(nf, update_acc);
        }
        for n in notes {
            let idx = self.pq_pool_notes.len() as u64;
            if update_acc {
                self.state_tree.insert(pq_note_leaf_hash(idx, &n));
            }
            self.pq_pool_notes.push(n);
        }
        if freeze_prefix_eras && roots.len() > 1 {
            // In `UpsertPqPool`, any roots before the last are frozen completed Era roots; the
            // final root is the active era's rolling per-tx anchor.
            let last_idx = roots.len() - 1;
            for &r in &roots[..last_idx] {
                self.record_pq_pool_frozen_era_root(r, update_acc);
            }
            self.record_pq_pool_root(roots[last_idx], update_acc);
        } else {
            for r in roots {
                self.record_pq_pool_root(r, update_acc);
            }
        }
        if self.pq_pool_balance != new_pool_balance {
            let old_pool = self.pq_pool_balance;
            self.locked_contracts_total_bits =
                self.locked_contracts_total_bits - old_pool.bits() + new_pool_balance.bits();
            self.pq_pool_balance = new_pool_balance;
            if update_acc {
                let old_h = (!old_pool.is_zero()).then(|| pq_bal_leaf_hash(old_pool));
                let new_h =
                    (!new_pool_balance.is_zero()).then(|| pq_bal_leaf_hash(new_pool_balance));
                self.state_tree.replace(old_h.as_ref(), new_h);
            }
        }
    }
}

#[cfg(test)]
mod bounded_root_tests {
    use super::*;
    use crate::WalRecord;

    fn hash_from_u64(v: u64) -> Hash32 {
        let mut bytes = [0u8; 32];
        bytes[..8].copy_from_slice(&v.to_le_bytes());
        Hash32(bytes)
    }

    #[test]
    fn pq_pool_roots_caps_rolling_anchors_preserves_frozen_eras_and_matches_recompute() {
        let mut st = LedgerState::new();
        let frozen_era_0 = hash_from_u64(0xFFFF_0000);
        let frozen_era_1 = hash_from_u64(0xFFFF_0001);

        // Apply an era-rollover `UpsertPqPool`: prefix roots are permanently frozen Era roots,
        // last root is rolling.
        st.apply_in_memory(
            WalRecord::UpsertPqPool {
                tx_id: hash_from_u64(999_999),
                nullifiers: Vec::new(),
                notes: Vec::new(),
                roots: vec![frozen_era_0, frozen_era_1, hash_from_u64(0)],
                frontier: Vec::new(),
                new_pool_balance: Amount::ZERO,
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        assert!(st.pq_pool_frozen_era_roots.contains(&frozen_era_0));
        assert!(st.pq_pool_frozen_era_roots.contains(&frozen_era_1));

        // Insert `MAX_RECENT_PQ_POOL_ROOTS + 128` distinct rolling anchors.
        let total_rolling = (MAX_RECENT_PQ_POOL_ROOTS + 128) as u64;
        for i in 1..total_rolling {
            st.record_pq_pool_root(hash_from_u64(i), true);
        }

        // Rolling anchors are strictly capped at `MAX_RECENT_PQ_POOL_ROOTS`, while both permanent
        // frozen era roots remain present.
        assert_eq!(st.pq_pool_recent_roots.len(), MAX_RECENT_PQ_POOL_ROOTS);
        assert_eq!(st.pq_pool_roots.len(), MAX_RECENT_PQ_POOL_ROOTS + 2);
        assert!(st.pq_pool_roots.contains(&frozen_era_0));
        assert!(st.pq_pool_roots.contains(&frozen_era_1));
        // Oldest 128 rolling roots (0..128) were evicted; newest 4_096 remain.
        assert!(!st.pq_pool_roots.contains(&hash_from_u64(0)));
        assert!(!st.pq_pool_roots.contains(&hash_from_u64(127)));
        assert!(st.pq_pool_roots.contains(&hash_from_u64(128)));
        assert!(st.pq_pool_roots.contains(&hash_from_u64(total_rolling - 1)));

        // Incremental state root matches full recompute bit-for-bit.
        let inc_root = st.state_merkle_root();
        st.recompute_state_tree();
        assert_eq!(st.state_merkle_root(), inc_root);
    }

    #[test]
    fn rolling_era_nullifier_compaction_evicts_hot_nullifiers_and_commits_retired_record() {
        let mut st = LedgerState::new();
        let era0_root = hash_from_u64(0xE0_0001);
        let era0_unspent = hash_from_u64(0xE0_9999);
        let era1_root = hash_from_u64(0xE1_0001);

        st.record_pq_pool_frozen_era_root(era0_root, true);
        st.record_pq_pool_frozen_era_root(era1_root, true);

        // Record 64 nullifiers in Era 0 and 8 nullifiers in active Era 1.
        for i in 0..64u64 {
            st.record_era_nullifier(0, hash_from_u64(1_000 + i));
        }
        for i in 0..8u64 {
            st.record_era_nullifier(1, hash_from_u64(2_000 + i));
        }
        assert_eq!(st.spent_nullifiers.len(), 72);
        assert_eq!(st.pq_pool_era_nullifiers[&0].len(), 64);
        assert_eq!(st.pq_pool_era_nullifiers[&1].len(), 8);
        let root_before = st.state_merkle_root();

        // Compaction MUST fail while Era 0 is not marked retired.
        assert!(
            st.compact_retired_era_nullifiers(0, 10_000, 100, era0_root, era0_unspent)
                .is_err()
        );
        assert_eq!(st.spent_nullifiers.len(), 72);
        assert_eq!(st.state_merkle_root(), root_before);

        // Mark Era 0 retired at epoch 500; grace window is 200 epochs (eligible at epoch 700).
        st.mark_era_retired(0, 500);
        assert!(
            st.compact_retired_era_nullifiers(0, 699, 200, era0_root, era0_unspent)
                .is_err()
        );
        assert_eq!(st.spent_nullifiers.len(), 72);
        assert_eq!(st.state_merkle_root(), root_before);

        // Zero frozen_note_root MUST be rejected.
        assert!(
            st.compact_retired_era_nullifiers(0, 700, 200, Hash32::ZERO, era0_unspent)
                .is_err()
        );

        // At epoch 700 (`700 >= 500 + 200`), compaction succeeds!
        let evicted = st
            .compact_retired_era_nullifiers(0, 700, 200, era0_root, era0_unspent)
            .expect("compaction after grace period");
        assert_eq!(evicted, 64);
        assert!(st.is_era_compacted(0));
        assert!(!st.pq_pool_era_nullifiers.contains_key(&0));
        assert!(!st.pq_pool_roots.contains(&era0_root));
        assert!(st.pq_pool_roots.contains(&era1_root));

        // All 64 Era-0 nullifiers were evicted from hot `spent_nullifiers`; only Era 1's 8 remain!
        assert_eq!(st.spent_nullifiers.len(), 8);
        for i in 0..64u64 {
            assert!(!st.spent_nullifiers.contains(&hash_from_u64(1_000 + i)));
        }
        for i in 0..8u64 {
            assert!(st.spent_nullifiers.contains(&hash_from_u64(2_000 + i)));
        }

        // Compact `RetiredEraRecord` is stored and committed in `state_merkle_root()`.
        let rec = *st.retired_era_archive(0).expect("retired era record");
        assert_eq!(
            rec,
            RetiredEraRecord {
                era: 0,
                frozen_note_root: era0_root,
                retired_at_epoch: 500,
                unspent_archive_root: era0_unspent,
                evicted_nullifier_count: 64,
            }
        );
        assert!(st.state_tree.contains(&rec.leaf_hash()));
        let compacted_root = st.state_merkle_root();
        assert_ne!(compacted_root, root_before);

        // Full `recompute_state_tree()` matches incremental compacted root bit-for-bit!
        st.recompute_state_tree();
        assert_eq!(st.state_merkle_root(), compacted_root);

        // Duplicate compaction is rejected, and recording new nullifiers into compacted Era 0 is ignored.
        assert!(
            st.compact_retired_era_nullifiers(0, 800, 200, era0_root, era0_unspent)
                .is_err()
        );
        st.record_era_nullifier(0, hash_from_u64(9_999));
        assert!(!st.spent_nullifiers.contains(&hash_from_u64(9_999)));

        // Compacting Era 1 shrinks hot `spent_nullifiers` all the way to 0!
        st.mark_era_retired(1, 750);
        let evicted_1 = st
            .compact_retired_era_nullifiers(1, 950, 200, era1_root, hash_from_u64(0xE1_9999))
            .expect("compact era 1");
        assert_eq!(evicted_1, 8);
        assert!(st.spent_nullifiers.is_empty());
        assert_eq!(st.retired_era_archives.len(), 2);
        let zero_hot_root = st.state_merkle_root();
        assert_ne!(zero_hot_root, compacted_root);
        st.recompute_state_tree();
        assert_eq!(st.state_merkle_root(), zero_hot_root);
    }
}
