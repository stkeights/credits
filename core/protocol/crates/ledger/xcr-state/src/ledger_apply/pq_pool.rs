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
use xcr_crypto::PublicKey;
use xcr_primitives::{AccountState, Address, Amount, EpochId, Hash32};
use xcr_stark::field::{Fp, P};
use xcr_stark::rpo::{self, Digest};

use crate::archival::RetiredEraRecord;
use crate::ledger_state::LedgerState;
use crate::records::{BackupNoteFrontier384, StoredAccount};
use crate::state_leaves::{
    null_leaf_hash, pq_bal_leaf_hash, pq_frontier_leaf_hash, pq_nullifier_key,
    pq_pool_era_nullifier_leaf_hash, pq_pool_era_retired_at_leaf_hash, pq_pool_meta_leaf_hash,
    pq_pool_note_acc_step, pq_pool_raw_nullifier_leaf_hash, pq_recent_root_edge_leaf_hash,
    pq_recent_root_head_leaf_hash, pq_recent_root_tail_leaf_hash, pq_root_leaf_hash,
    retired_era_note_root_leaf_hash, retired_era_nullifier_root_leaf_hash,
    revival_nullifier_leaf_hash,
};

/// Maximum number of rolling per-transaction note-tree anchor roots retained in
/// [`LedgerState::pq_pool_roots`]. Permanent frozen Era roots are retained alongside this window
/// so consensus RAM stays bounded at 1M/1B users.
pub const MAX_RECENT_PQ_POOL_ROOTS: usize = 4_096;

/// Maximum number of encrypted shielded-pool note ciphertexts retained in hot
/// [`LedgerState::pq_pool_notes`] sliding DA cache (`[E-05]`). Consensus tracks the authoritative
/// global count in [`LedgerState::pq_pool_total_notes`] and active era in
/// [`LedgerState::pq_pool_active_era`], keeping hot RAM strictly `O(1)` across 100B+ notes.
pub const MAX_HOT_POOL_NOTE_CIPHERTEXTS: usize = 4_096;

/// Capacity of a single shielded-pool note era (`2^32` notes, matching `TREE_DEPTH = 32`).
pub const PQ_POOL_ERA_CAPACITY: u64 = 1u64 << 32;

/// Canonical encoded byte length of a depth-32 `NoteFrontier` (`len: u64 (8 B) || 32 × 32 B`).
pub const PQ_POOL_FRONTIER_ENCODED_LEN: usize = 8 + 32 * 32;

/// Extracts the leaf count (`len: u64`) from an encoded `NoteFrontier` byte slice, returning `0`
/// for the empty slice (`NoteFrontier::default()`), or `None` if malformed (`RA2-CRIT-01`).
#[inline]
pub fn pq_pool_frontier_len(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() {
        return Some(0);
    }
    if bytes.len() != PQ_POOL_FRONTIER_ENCODED_LEN {
        return None;
    }
    Some(u64::from_le_bytes(bytes[..8].try_into().ok()?))
}

/// Computes the canonical spend-anchor lookup key stored in [`LedgerState::pq_pool_roots`] and
/// [`LedgerState::pq_pool_frozen_era_roots`] for `(era, raw_note_root)` (`RA2-HIGH-01`).
///
/// Matches `xcr_stark_circuits::pool::anchor_key` bit-for-bit: Era 0 uses the raw 32-byte RPO
/// digest directly; Era `>= 1` hashes `(era, raw_note_root)` under `"XCR.POOL.ERA_ANCHOR.V1"`.
#[inline]
pub fn pq_pool_era_anchor_key(era: u32, raw_note_root: &Hash32) -> Hash32 {
    if era == 0 {
        *raw_note_root
    } else {
        xcr_crypto::domain_hash(
            "XCR.POOL.ERA_ANCHOR.V1",
            &[&era.to_le_bytes(), raw_note_root.as_bytes()],
        )
    }
}

/// Maximum valid shielded-pool era index (`u32::MAX - 2`, matching `MAX_NOTE_ERA`).
pub const MAX_PQ_POOL_ERA: u32 = u32::MAX - 2;

/// Default depth of the compacted 128-bit sorted retired-era nullifier gap tree (`2^48` gaps),
/// bit-identical to `xcr_stark_circuits::pool_air::era_migration::MAX_REVIVAL_GAP_DEPTH`.
pub const REVIVAL_GAP_TREE_DEPTH: usize = 48;

/// RPO-256 domain tag for 128-bit sorted retired-era nullifier gap leaves (`< NF_DOMAIN`),
/// bit-identical to `xcr_stark_circuits::pool_air::era_migration::REVIVAL_GAP_LEAF_DOMAIN`.
pub const REVIVAL_GAP_LEAF_DOMAIN: u64 = 0x5245_5632;

#[inline]
fn rpo_digest_from_bytes(bytes: &[u8; 32]) -> Option<Digest> {
    let mut out = [Fp::ZERO; 4];
    for (i, slot) in out.iter_mut().enumerate() {
        let v = u64::from_le_bytes(bytes[i * 8..(i + 1) * 8].try_into().ok()?);
        if v >= P {
            return None;
        }
        *slot = Fp::new(v);
    }
    Some(out)
}

#[inline]
fn rpo_digest_to_bytes(d: &Digest) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, fp) in d.iter().enumerate() {
        out[i * 8..(i + 1) * 8].copy_from_slice(&fp.value().to_le_bytes());
    }
    out
}

/// Computes the canonical depth-`depth` (`1..=48`) RPO-256 sorted 128-bit non-membership gap root
/// over a retired era's spent nullifiers (`[E-05]`).
///
/// Produces the **exact bit-identical root** as
/// `xcr_stark_circuits::pool_air::era_migration::RetiredEraNullifierSet::from_spent_bytes(depth, spent).root()`
/// without pulling `xcr-stark-circuits` into `xcr-state`.
pub fn compute_retired_era_nullifier_gap_root<'a>(
    depth: usize,
    raw_nullifiers: impl IntoIterator<Item = &'a [u8; 32]>,
) -> [u8; 32] {
    let depth = depth.clamp(1, REVIVAL_GAP_TREE_DEPTH);
    let mut keys: Vec<(u64, u64)> = raw_nullifiers
        .into_iter()
        .filter_map(rpo_digest_from_bytes)
        .map(|d| (d[0].value(), d[1].value()))
        .collect();
    keys.push((0, 0));
    keys.push((P - 1, P - 1));
    keys.sort_unstable();
    keys.dedup();

    let mut empty = Vec::with_capacity(depth + 1);
    empty.push([Fp::ZERO; 4]);
    for d in 0..depth {
        let prev = empty[d];
        empty.push(rpo::merge(&prev, &prev));
    }

    let mut level: Vec<Digest> = keys
        .windows(2)
        .map(|w| {
            rpo::merge_in_domain(
                &[
                    Fp::new(w[0].0),
                    Fp::new(w[0].1),
                    Fp::new(w[1].0),
                    Fp::new(w[1].1),
                ],
                &[Fp::ZERO; 4],
                Fp::new(REVIVAL_GAP_LEAF_DOMAIN),
            )
        })
        .collect();

    if level.is_empty() {
        return rpo_digest_to_bytes(&empty[depth]);
    }

    for empty_at_lvl in empty.iter().take(depth) {
        let next_len = level.len().div_ceil(2);
        let mut next = Vec::with_capacity(next_len);
        let mut idx = 0usize;
        while idx < level.len() {
            let left = level[idx];
            let right = if idx + 1 < level.len() {
                level[idx + 1]
            } else {
                *empty_at_lvl
            };
            next.push(rpo::merge(&left, &right));
            idx += 2;
        }
        level = next;
    }

    rpo_digest_to_bytes(&level[0])
}

impl LedgerState {
    /// Derives the deterministic active shielded-pool era index from `total_notes` (`[E-05]`).
    #[inline]
    pub const fn active_pq_pool_era_for_total_notes(total_notes: u64) -> u32 {
        let era = total_notes / PQ_POOL_ERA_CAPACITY;
        if era > MAX_PQ_POOL_ERA as u64 {
            MAX_PQ_POOL_ERA
        } else {
            era as u32
        }
    }

    /// Returns `true` when any decoupled shielded-pool metadata field is non-default.
    #[inline]
    pub fn has_pq_pool_meta(&self) -> bool {
        self.pq_pool_total_notes > 0
            || self.pq_pool_active_era > 0
            || self.pq_pool_note_acc != Hash32::ZERO
            || self.pq_pool_backup_root_384 != [0u8; 48]
    }

    /// Returns the `O(1)` consensus metadata leaf for the shielded pool, or `None` while empty.
    #[inline]
    pub fn pq_pool_meta_leaf(&self) -> Option<Hash32> {
        self.has_pq_pool_meta().then(|| {
            pq_pool_meta_leaf_hash(
                self.pq_pool_total_notes,
                self.pq_pool_active_era,
                &self.pq_pool_note_acc,
                &self.pq_pool_backup_root_384,
            )
        })
    }

    /// Updates the parallel `SHAKE256-384` `BackupNoteTree384` root for Year-200 Suite `0x03`
    /// emergency pool exit (`[E-05]`, `[E-06]`).
    pub fn set_pq_pool_backup_root_384(&mut self, backup_root_384: [u8; 48], update_acc: bool) {
        if self.pq_pool_backup_root_384 == backup_root_384 {
            return;
        }
        let old_leaf = update_acc.then(|| self.pq_pool_meta_leaf()).flatten();
        self.pq_pool_backup_root_384 = backup_root_384;
        if update_acc {
            let new_leaf = self.pq_pool_meta_leaf();
            self.state_tree.replace(old_leaf.as_ref(), new_leaf);
        }
    }

    /// Appends one 48-byte `SHAKE256-384` backup note commitment to
    /// [`Self::pq_pool_backup_frontier_384`], advancing
    /// [`Self::pq_pool_backup_tree_384_leaves_count`] and [`Self::pq_pool_backup_root_384`]
    /// atomically (`P-C03`), returning `(global_position, new_backup_root_384)`.
    pub fn append_pq_pool_backup_note_384(
        &mut self,
        backup_cm: [u8; 48],
        update_acc: bool,
    ) -> Result<(u64, [u8; 48]), &'static str> {
        let old_frontier_leaf = (update_acc && !self.pq_pool_backup_frontier_384.is_empty())
            .then(|| self.pq_pool_backup_frontier_384.leaf_hash());
        let pos = self.pq_pool_backup_frontier_384.append(backup_cm)?;
        self.pq_pool_backup_tree_384_leaves_count = self.pq_pool_backup_frontier_384.leaves_count;
        let new_root = self.pq_pool_backup_frontier_384.root();
        self.set_pq_pool_backup_root_384(new_root, update_acc);
        if update_acc {
            let new_frontier_leaf = Some(self.pq_pool_backup_frontier_384.leaf_hash());
            self.state_tree
                .replace(old_frontier_leaf.as_ref(), new_frontier_leaf);
        }
        Ok((pos, new_root))
    }

    /// Appends a batch of 48-byte `SHAKE256-384` backup note commitments atomically (`P-C03`),
    /// returning the updated [`Self::pq_pool_backup_root_384`].
    pub fn append_pq_pool_backup_notes_384(
        &mut self,
        backup_cms: &[[u8; 48]],
        update_acc: bool,
    ) -> Result<[u8; 48], &'static str> {
        if backup_cms.is_empty() {
            return Ok(self.pq_pool_backup_root_384);
        }
        let mut staged = self.pq_pool_backup_frontier_384.clone();
        for &cm in backup_cms {
            let _ = staged.append(cm)?;
        }
        let new_root = staged.root();
        self.set_pq_pool_backup_frontier_384_mem(staged, update_acc);
        Ok(new_root)
    }

    /// Restores or sets [`Self::pq_pool_backup_frontier_384`], synchronizing
    /// [`Self::pq_pool_backup_tree_384_leaves_count`] and (when non-empty)
    /// [`Self::pq_pool_backup_root_384`] (`P-C03`).
    pub fn set_pq_pool_backup_frontier_384_mem(
        &mut self,
        frontier: BackupNoteFrontier384,
        update_acc: bool,
    ) {
        if !frontier.is_valid() {
            return;
        }
        let old_leaf = (update_acc && !self.pq_pool_backup_frontier_384.is_empty())
            .then(|| self.pq_pool_backup_frontier_384.leaf_hash());
        let new_leaf = (update_acc && !frontier.is_empty()).then(|| frontier.leaf_hash());
        self.pq_pool_backup_tree_384_leaves_count = frontier.leaves_count;
        let computed_root = (!frontier.is_empty()).then(|| frontier.root());
        self.pq_pool_backup_frontier_384 = frontier;
        if update_acc && old_leaf != new_leaf {
            self.state_tree.replace(old_leaf.as_ref(), new_leaf);
        }
        if let Some(root) = computed_root {
            self.set_pq_pool_backup_root_384(root, update_acc);
        }
    }

    /// Appends [`crate::WalRecord::SetPqPoolBackupFrontier384`] when the incremental 384-bit
    /// backup note frontier is non-empty.
    pub fn push_pq_pool_backup_frontier_384_snapshot(&self, out: &mut Vec<crate::WalRecord>) {
        if !self.pq_pool_backup_frontier_384.is_empty() {
            out.push(crate::WalRecord::SetPqPoolBackupFrontier384 {
                frontier: self.pq_pool_backup_frontier_384.clone(),
            });
        }
    }

    /// Records `note_root` as the frozen note-tree root for retired shielded-pool `era` (`P-C07`),
    /// updating [`Self::retired_era_note_roots`] and `state_tree` when non-zero.
    pub fn record_retired_era_note_root_mem(
        &mut self,
        era: u32,
        note_root: [u8; 32],
        update_acc: bool,
    ) {
        if note_root == [0u8; 32] {
            return;
        }
        let old = self.retired_era_note_roots.insert(era, note_root);
        if update_acc && old != Some(note_root) {
            let old_leaf = old
                .as_ref()
                .map(|r| retired_era_note_root_leaf_hash(era, r));
            let new_leaf = retired_era_note_root_leaf_hash(era, &note_root);
            self.state_tree.replace(old_leaf.as_ref(), Some(new_leaf));
        }
    }

    /// Records a raw 32-byte RPO shielded-pool spend nullifier for `era`, indexing the raw digest
    /// in both [`Self::pq_pool_raw_nullifiers`] (canonical pool-only RPO set for `SpentKeyGaps`,
    /// `[C-15]`) and [`Self::pq_pool_era_raw_nullifiers`] (for exact `RetiredEraNullifierSet`
    /// gap-root compaction, `[E-05]`), plus its keyed [`pq_nullifier_key`] entry in
    /// `pq_pool_era_nullifiers` and `spent_nullifiers`.
    pub fn record_era_raw_nullifier(&mut self, era: u32, raw_nf: [u8; 32], update_acc: bool) {
        if self.retired_era_archives.contains_key(&era) {
            return;
        }
        self.pq_pool_era_raw_nullifiers
            .entry(era)
            .or_default()
            .insert(raw_nf);
        if self.pq_pool_raw_nullifiers.insert(raw_nf) && update_acc {
            self.state_tree
                .insert(pq_pool_raw_nullifier_leaf_hash(&raw_nf));
        }
        let key = pq_nullifier_key(&raw_nf);
        self.record_era_nullifier_mem(era, key, update_acc);
    }

    /// Records a shielded-pool spent nullifier tagged with its `era` in both
    /// [`Self::pq_pool_era_nullifiers`] and hot [`Self::spent_nullifiers`] + [`Self::state_tree`]
    /// (`Upgrade #15b`). Ignored if `era` has already been compacted.
    pub fn record_era_nullifier(&mut self, era: u32, nf: Hash32) {
        let was_in_era = self
            .pq_pool_era_nullifiers
            .get(&era)
            .is_some_and(|s| s.contains(&nf));
        if self.record_era_nullifier_mem(era, nf, true) {
            self.epoch_mutated_keys.insert(null_leaf_hash(&nf));
        }
        if !was_in_era
            && self
                .pq_pool_era_nullifiers
                .get(&era)
                .is_some_and(|s| s.contains(&nf))
        {
            self.epoch_mutated_keys
                .insert(pq_pool_era_nullifier_leaf_hash(era, &nf));
        }
    }

    /// Like [`Self::record_era_nullifier`], with explicit `update_acc` control (does not touch
    /// `epoch_mutated_keys` directly so `apply_record_in_memory` tracking / undo stays exact).
    /// Returns `true` iff `nf` was newly inserted into `spent_nullifiers`.
    pub fn record_era_nullifier_mem(&mut self, era: u32, nf: Hash32, update_acc: bool) -> bool {
        if self.retired_era_archives.contains_key(&era) {
            return false;
        }
        if self
            .pq_pool_era_nullifiers
            .entry(era)
            .or_default()
            .insert(nf)
            && update_acc
        {
            self.state_tree
                .insert(pq_pool_era_nullifier_leaf_hash(era, &nf));
        }
        if self.spent_nullifiers.insert(nf) {
            if update_acc {
                self.state_tree.insert(null_leaf_hash(&nf));
            }
            return true;
        }
        false
    }

    /// Marks shielded-pool `era` as retired at `retired_at_epoch`, starting the post-retirement
    /// grace period enforced by [`Self::compact_retired_era_nullifiers`] (`Upgrade #15b`) and
    /// committing the retirement epoch to `state_tree` (`06 MED-05`).
    pub fn mark_era_retired(&mut self, era: u32, retired_at_epoch: u64) {
        if self.mark_era_retired_mem(era, retired_at_epoch, true) {
            self.epoch_mutated_keys
                .insert(pq_pool_era_retired_at_leaf_hash(era, retired_at_epoch));
        }
    }

    /// Like [`Self::mark_era_retired`], with explicit `update_acc` control. Returns `true` iff
    /// `era` was newly marked retired.
    pub fn mark_era_retired_mem(
        &mut self,
        era: u32,
        retired_at_epoch: u64,
        update_acc: bool,
    ) -> bool {
        if self.retired_era_archives.contains_key(&era)
            || self.pq_pool_era_retired_at.contains_key(&era)
        {
            return false;
        }
        self.pq_pool_era_retired_at.insert(era, retired_at_epoch);
        if update_acc {
            self.state_tree
                .insert(pq_pool_era_retired_at_leaf_hash(era, retired_at_epoch));
        }
        true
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

        // Validate raw RPO nullifier completeness BEFORE mutating any state (`P-C07`): never fall
        // back to SHA-256 `keyed_nfs`, which would build a corrupted gap tree letting spent notes
        // pass revival non-membership proofs.
        let effective_unspent_archive_root = if unspent_archive_root != Hash32::ZERO {
            unspent_archive_root
        } else {
            let keyed_opt = self.pq_pool_era_nullifiers.get(&era);
            let raw_opt = self.pq_pool_era_raw_nullifiers.get(&era);
            let has_keyed = keyed_opt.is_some_and(|k| !k.is_empty());
            if has_keyed {
                let Some(raw) = raw_opt.filter(|r| !r.is_empty()) else {
                    return Err("missing raw RPO nullifiers for retired era gap-root derivation");
                };
                let raw_keys: alloc::collections::BTreeSet<Hash32> =
                    raw.iter().map(pq_nullifier_key).collect();
                if keyed_opt.is_some_and(|keyed| keyed.iter().any(|k| !raw_keys.contains(k))) {
                    return Err(
                        "incomplete raw RPO nullifiers for retired era gap-root derivation",
                    );
                }
                Hash32(compute_retired_era_nullifier_gap_root(
                    REVIVAL_GAP_TREE_DEPTH,
                    raw.iter(),
                ))
            } else if let Some(raw) = raw_opt.filter(|r| !r.is_empty()) {
                Hash32(compute_retired_era_nullifier_gap_root(
                    REVIVAL_GAP_TREE_DEPTH,
                    raw.iter(),
                ))
            } else {
                Hash32(compute_retired_era_nullifier_gap_root(
                    REVIVAL_GAP_TREE_DEPTH,
                    core::iter::empty::<&[u8; 32]>(),
                ))
            }
        };

        let mut evicted = 0u64;
        let raw_nfs = self.pq_pool_era_raw_nullifiers.remove(&era);
        let keyed_nfs = self.pq_pool_era_nullifiers.remove(&era);

        if let Some(era_raw_nfs) = raw_nfs {
            for raw_nf in era_raw_nfs {
                let still_in_other_era = self
                    .pq_pool_era_raw_nullifiers
                    .values()
                    .any(|other| other.contains(&raw_nf));
                if !still_in_other_era && self.pq_pool_raw_nullifiers.remove(&raw_nf) {
                    let raw_leaf = pq_pool_raw_nullifier_leaf_hash(&raw_nf);
                    self.state_tree.remove(&raw_leaf);
                    self.epoch_mutated_keys.insert(raw_leaf);
                }
            }
        }

        if let Some(era_nfs) = keyed_nfs {
            for nf in era_nfs {
                let era_leaf = pq_pool_era_nullifier_leaf_hash(era, &nf);
                self.state_tree.remove(&era_leaf);
                self.epoch_mutated_keys.insert(era_leaf);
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

        // Deactivate `era`'s spend anchor from active anchors so spent notes from the compacted
        // era cannot be replayed once their hot nullifiers are evicted (`RA2-HIGH-01`: Era 0 uses
        // the raw RPO root directly; Era >= 1 keys active anchors under `XCR.POOL.ERA_ANCHOR.V1`).
        let anchor = pq_pool_era_anchor_key(era, &frozen_note_root);
        self.pq_pool_frozen_era_roots.remove(&anchor);
        self.remove_from_recent_pq_pool_roots(&anchor, true);
        if self.pq_pool_roots.remove(&anchor) {
            let root_leaf = pq_root_leaf_hash(&anchor);
            self.state_tree.remove(&root_leaf);
            self.epoch_mutated_keys.insert(root_leaf);
        }

        let record = RetiredEraRecord {
            era,
            frozen_note_root,
            retired_at_epoch,
            unspent_archive_root: effective_unspent_archive_root,
            evicted_nullifier_count: evicted,
        };
        let rec_leaf = record.leaf_hash();
        self.retired_era_archives.insert(era, record);
        self.state_tree.insert(rec_leaf);
        self.epoch_mutated_keys.insert(rec_leaf);

        let old_note_root = self.retired_era_note_roots.insert(era, frozen_note_root.0);
        let new_note_leaf = retired_era_note_root_leaf_hash(era, &frozen_note_root.0);
        let old_note_leaf = old_note_root
            .as_ref()
            .map(|r| retired_era_note_root_leaf_hash(era, r));
        self.state_tree
            .replace(old_note_leaf.as_ref(), Some(new_note_leaf));
        self.epoch_mutated_keys.insert(new_note_leaf);

        let old_nf_root = self
            .retired_era_nullifier_roots
            .insert(era, effective_unspent_archive_root.0);
        let new_nf_leaf =
            retired_era_nullifier_root_leaf_hash(era, &effective_unspent_archive_root.0);
        let old_nf_leaf = old_nf_root
            .as_ref()
            .map(|r| retired_era_nullifier_root_leaf_hash(era, r));
        self.state_tree
            .replace(old_nf_leaf.as_ref(), Some(new_nf_leaf));
        self.epoch_mutated_keys.insert(new_nf_leaf);

        if let Some(prev_retired_at) = self.pq_pool_era_retired_at.remove(&era) {
            let retired_leaf = pq_pool_era_retired_at_leaf_hash(era, prev_retired_at);
            self.state_tree.remove(&retired_leaf);
            self.epoch_mutated_keys.insert(retired_leaf);
        }
        Ok(evicted)
    }

    /// Compacts a retired shielded-pool era and automatically derives its canonical depth-48
    /// `RetiredEraNullifierSet` sorted non-membership gap root from the era's recorded nullifiers,
    /// returning `(evicted_nullifier_count, retired_nullifier_root)` (`[E-05]`).
    pub fn compact_retired_era_nullifiers_auto(
        &mut self,
        era: u32,
        current_epoch: u64,
        grace_epochs: u64,
        frozen_note_root: Hash32,
    ) -> Result<(u64, [u8; 32]), &'static str> {
        let evicted = self.compact_retired_era_nullifiers(
            era,
            current_epoch,
            grace_epochs,
            frozen_note_root,
            Hash32::ZERO,
        )?;
        let nf_root = self
            .retired_era_nullifier_roots
            .get(&era)
            .copied()
            .unwrap_or([0u8; 32]);
        Ok((evicted, nf_root))
    }

    /// Applies a verified zero-knowledge Era-Migration Revival (`[E-05]`): migrates an unspent
    /// cold-storage note from a compacted `retired_era` into [`Self::pq_pool_active_era`] while
    /// keeping `pq_pool_balance` strictly conserved (1:1 value preservation inside the turnstile).
    ///
    /// Callers (`xcr-state-transition`) MUST verify `EraMigrationRevivalProof` against
    /// `(retired_era_note_roots[retired_era], retired_era_nullifier_roots[retired_era],
    /// pq_pool_active_era)` before invoking this mutation.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_era_migration_revival(
        &mut self,
        retired_era: u32,
        expected_retired_note_root: [u8; 32],
        expected_retired_nullifier_root: [u8; 32],
        revival_nullifier: [u8; 32],
        new_encrypted_note: Vec<u8>,
        new_pool_root: Hash32,
        new_frontier: Vec<u8>,
        new_backup_root_384: Option<[u8; 48]>,
        update_acc: bool,
    ) -> Result<u64, &'static str> {
        if retired_era >= self.pq_pool_active_era {
            return Err("retired_era must be strictly less than active era");
        }
        if expected_retired_note_root == [0u8; 32] || expected_retired_nullifier_root == [0u8; 32] {
            return Err("retired era roots must be non-zero");
        }
        if self.retired_era_note_roots.get(&retired_era) != Some(&expected_retired_note_root) {
            return Err("retired_era_note_root mismatch");
        }
        if self.retired_era_nullifier_roots.get(&retired_era)
            != Some(&expected_retired_nullifier_root)
        {
            return Err("retired_era_nullifier_root mismatch");
        }
        if revival_nullifier == [0u8; 32] {
            return Err("revival_nullifier must be non-zero");
        }
        if self.revival_nullifiers.contains(&revival_nullifier) {
            return Err("revival_nullifier already spent");
        }
        if new_pool_root == Hash32::ZERO {
            return Err("new_pool_root must be non-zero");
        }

        self.revival_nullifiers.insert(revival_nullifier);
        if update_acc {
            let nf_leaf = revival_nullifier_leaf_hash(&revival_nullifier);
            self.state_tree.insert(nf_leaf);
            self.epoch_mutated_keys.insert(nf_leaf);
        }

        let pre_era = self.pq_pool_active_era;
        let old_meta = update_acc.then(|| self.pq_pool_meta_leaf()).flatten();
        let new_note_idx = self.append_pool_note_decoupled(new_encrypted_note, update_acc);
        if let Some(backup_root) = new_backup_root_384 {
            self.pq_pool_backup_root_384 = backup_root;
        }
        if update_acc {
            let new_meta = self.pq_pool_meta_leaf();
            self.state_tree.replace(old_meta.as_ref(), new_meta);
            if let Some(leaf) = new_meta {
                self.epoch_mutated_keys.insert(leaf);
            }
        }

        let completed_exact_era_boundary = pq_pool_frontier_len(&new_frontier)
            == Some(PQ_POOL_ERA_CAPACITY)
            || (self.pq_pool_active_era > pre_era
                && self
                    .pq_pool_total_notes
                    .is_multiple_of(PQ_POOL_ERA_CAPACITY));
        if completed_exact_era_boundary {
            if update_acc && !self.pq_pool_frontier.is_empty() {
                let old_h = pq_frontier_leaf_hash(&self.pq_pool_frontier);
                self.state_tree.remove(&old_h);
                self.epoch_mutated_keys.insert(old_h);
            }
            self.pq_pool_frontier.clear();
        } else if !new_frontier.is_empty() {
            if update_acc && self.pq_pool_frontier != new_frontier {
                let old_h = (!self.pq_pool_frontier.is_empty())
                    .then(|| pq_frontier_leaf_hash(&self.pq_pool_frontier));
                let new_h = pq_frontier_leaf_hash(&new_frontier);
                self.state_tree.replace(old_h.as_ref(), Some(new_h));
                self.epoch_mutated_keys.insert(new_h);
            }
            self.pq_pool_frontier = new_frontier;
        }
        self.record_pq_pool_root(new_pool_root, update_acc);
        Ok(new_note_idx)
    }

    /// Applies a verified Suite `0x03` (`M31` + `SHAKE256-384`) Emergency Pool Exit (`[E-05]`,
    /// `[E-06]`): burns the one-time `exit_nullifier`, deducts `exit_amount` from
    /// [`Self::pq_pool_balance`] (strict turnstile cap), and credits `recipient` on Layer 1.
    ///
    /// Callers (`xcr-state-transition`) MUST verify `EmergencyExitProof` against
    /// `self.pq_pool_backup_root_384` (or a frozen RPO root) before invoking this mutation.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_emergency_pool_exit(
        &mut self,
        exit_nullifier: [u8; 32],
        recipient: Address,
        recipient_pubkey: Option<PublicKey>,
        exit_amount: Amount,
        expected_backup_root_384: Option<[u8; 48]>,
        update_acc: bool,
    ) -> Result<Amount, &'static str> {
        if exit_nullifier == [0u8; 32] {
            return Err("exit_nullifier must be non-zero");
        }
        if self.revival_nullifiers.contains(&exit_nullifier) {
            return Err("emergency exit nullifier already spent");
        }
        if exit_amount.is_zero() {
            return Err("emergency exit amount must be positive");
        }
        let Some(next_pool_bal) = self.pq_pool_balance.checked_sub(exit_amount) else {
            return Err("emergency exit exceeds shielded pool turnstile balance");
        };
        if let Some(expected_backup) = expected_backup_root_384
            && (expected_backup == [0u8; 48] || self.pq_pool_backup_root_384 != expected_backup)
        {
            return Err("pq_pool_backup_root_384 mismatch");
        }

        let next_stored = match self.accounts.get(&recipient) {
            Some(existing) => {
                let next_bal = existing
                    .state
                    .balance
                    .checked_add(exit_amount)
                    .ok_or("recipient balance overflow on emergency pool exit")?;
                let mut state = existing.state.clone();
                state.balance = next_bal;
                StoredAccount {
                    public_key: existing.public_key,
                    state,
                }
            }
            None => {
                let pk = if let Some(kr) = self.key_records.get(&recipient) {
                    kr.active_pubkey
                } else {
                    let supplied = recipient_pubkey
                        .ok_or("recipient_pubkey required to onboard absent exit recipient")?;
                    if supplied.to_address() != recipient {
                        return Err("recipient_pubkey does not derive recipient address");
                    }
                    supplied
                };
                StoredAccount {
                    public_key: pk,
                    state: AccountState::new(exit_amount, Amount::ZERO),
                }
            }
        };

        self.revival_nullifiers.insert(exit_nullifier);
        if update_acc {
            let nf_leaf = revival_nullifier_leaf_hash(&exit_nullifier);
            self.state_tree.insert(nf_leaf);
            self.epoch_mutated_keys.insert(nf_leaf);
        }

        let old_pool_bal = self.pq_pool_balance;
        self.pq_pool_balance = next_pool_bal;
        self.locked_contracts_total_bits = self
            .locked_contracts_total_bits
            .saturating_sub(exit_amount.bits());
        if update_acc {
            let old_h = (!old_pool_bal.is_zero()).then(|| pq_bal_leaf_hash(old_pool_bal));
            let new_h = (!next_pool_bal.is_zero()).then(|| pq_bal_leaf_hash(next_pool_bal));
            self.state_tree.replace(old_h.as_ref(), new_h);
            if let Some(h) = new_h {
                self.epoch_mutated_keys.insert(h);
            }
        }

        self.upsert_account_mem(recipient, next_stored, update_acc);
        Ok(next_pool_bal)
    }

    /// Applies a [`crate::WalRecord::SetPqPoolMeta`] record restoring decoupled shielded-pool
    /// consensus metadata (`[E-05]`).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn apply_set_pq_pool_meta(
        &mut self,
        total_notes: u64,
        active_era: u32,
        note_acc: Hash32,
        backup_root_384: [u8; 48],
        retired_era_note_roots: Vec<(u32, Hash32)>,
        retired_era_nullifier_roots: Vec<(u32, Hash32)>,
        revival_nullifiers: Vec<Hash32>,
        update_acc: bool,
    ) {
        let old_meta = update_acc.then(|| self.pq_pool_meta_leaf()).flatten();
        self.pq_pool_total_notes = total_notes;
        self.pq_pool_active_era = active_era;
        self.pq_pool_note_acc = note_acc;
        self.pq_pool_backup_root_384 = backup_root_384;
        self.pq_pool_notes_window_start =
            total_notes.saturating_sub(self.pq_pool_notes.len() as u64);
        if update_acc {
            let new_meta = self.pq_pool_meta_leaf();
            self.state_tree.replace(old_meta.as_ref(), new_meta);
        }
        for (era, root) in retired_era_note_roots {
            let old = self.retired_era_note_roots.insert(era, root.0);
            if update_acc {
                let old_h = old
                    .as_ref()
                    .map(|r| retired_era_note_root_leaf_hash(era, r));
                let new_h = retired_era_note_root_leaf_hash(era, &root.0);
                self.state_tree.replace(old_h.as_ref(), Some(new_h));
            }
        }
        for (era, root) in retired_era_nullifier_roots {
            let old = self.retired_era_nullifier_roots.insert(era, root.0);
            if update_acc {
                let old_h = old
                    .as_ref()
                    .map(|r| retired_era_nullifier_root_leaf_hash(era, r));
                let new_h = retired_era_nullifier_root_leaf_hash(era, &root.0);
                self.state_tree.replace(old_h.as_ref(), Some(new_h));
            }
        }
        for nf in revival_nullifiers {
            if self.revival_nullifiers.insert(nf.0) && update_acc {
                self.state_tree.insert(revival_nullifier_leaf_hash(&nf.0));
            }
        }
    }

    /// Appends [`crate::WalRecord::RecordPqPoolEraNullifiers`] snapshot records covering every
    /// uncompacted era's raw RPO spend nullifiers (`[C-15]`) and keyed era nullifiers
    /// (`06 MED-05`).
    pub fn push_pq_pool_era_nullifiers_snapshot(&self, out: &mut Vec<crate::WalRecord>) {
        use alloc::collections::BTreeSet;
        const CHUNK: usize = 1_024;
        let mut eras: BTreeSet<u32> = BTreeSet::new();
        for &era in self.pq_pool_era_nullifiers.keys() {
            if !self.retired_era_archives.contains_key(&era) {
                eras.insert(era);
            }
        }
        for &era in self.pq_pool_era_raw_nullifiers.keys() {
            if !self.retired_era_archives.contains_key(&era) {
                eras.insert(era);
            }
        }
        let mut covered_raw: BTreeSet<[u8; 32]> = BTreeSet::new();
        for era in eras {
            let raw_list: Vec<Hash32> = self
                .pq_pool_era_raw_nullifiers
                .get(&era)
                .map(|set| {
                    set.iter()
                        .map(|&raw| {
                            covered_raw.insert(raw);
                            Hash32(raw)
                        })
                        .collect()
                })
                .unwrap_or_default();
            let raw_keys: BTreeSet<Hash32> =
                raw_list.iter().map(|r| pq_nullifier_key(&r.0)).collect();
            let keyed_only: Vec<Hash32> = self
                .pq_pool_era_nullifiers
                .get(&era)
                .map(|set| {
                    set.iter()
                        .filter(|nf| !raw_keys.contains(*nf))
                        .copied()
                        .collect()
                })
                .unwrap_or_default();
            if raw_list.is_empty() && keyed_only.is_empty() {
                continue;
            }
            let raw_chunks: Vec<&[Hash32]> = raw_list.chunks(CHUNK).collect();
            let keyed_chunks: Vec<&[Hash32]> = keyed_only.chunks(CHUNK).collect();
            let count = raw_chunks.len().max(keyed_chunks.len());
            for i in 0..count {
                out.push(crate::WalRecord::RecordPqPoolEraNullifiers {
                    era,
                    keyed_nullifiers: keyed_chunks.get(i).map_or(Vec::new(), |c| c.to_vec()),
                    raw_nullifiers: raw_chunks.get(i).map_or(Vec::new(), |c| c.to_vec()),
                });
            }
        }
        let orphan_raw: Vec<Hash32> = self
            .pq_pool_raw_nullifiers
            .iter()
            .filter(|raw| !covered_raw.contains(*raw))
            .map(|&raw| Hash32(raw))
            .collect();
        for chunk in orphan_raw.chunks(CHUNK) {
            out.push(crate::WalRecord::RecordPqPoolEraNullifiers {
                era: self.pq_pool_active_era,
                keyed_nullifiers: Vec::new(),
                raw_nullifiers: chunk.to_vec(),
            });
        }
    }

    /// Appends one or more [`crate::WalRecord::SetPqPoolMeta`] snapshot records whenever decoupled
    /// shielded-pool metadata or retired-era revival state is present (`[E-05]`), followed by
    /// [`Self::push_pq_pool_era_nullifiers_snapshot`] (`[C-15]` / `06 MED-05`).
    pub fn push_pq_pool_meta_snapshot(&self, out: &mut Vec<crate::WalRecord>) {
        if self.has_pq_pool_meta()
            || !self.retired_era_note_roots.is_empty()
            || !self.retired_era_nullifier_roots.is_empty()
            || !self.revival_nullifiers.is_empty()
        {
            const CHUNK: usize = 512;
            let note_roots: Vec<(u32, Hash32)> = self
                .retired_era_note_roots
                .iter()
                .map(|(&era, &r)| (era, Hash32(r)))
                .collect();
            let nf_roots: Vec<(u32, Hash32)> = self
                .retired_era_nullifier_roots
                .iter()
                .map(|(&era, &r)| (era, Hash32(r)))
                .collect();
            let rev_nfs: Vec<Hash32> = self.revival_nullifiers.iter().map(|&r| Hash32(r)).collect();
            let note_chunks: Vec<&[(u32, Hash32)]> = note_roots.chunks(CHUNK).collect();
            let nf_chunks: Vec<&[(u32, Hash32)]> = nf_roots.chunks(CHUNK).collect();
            let rev_chunks: Vec<&[Hash32]> = rev_nfs.chunks(CHUNK).collect();
            let count = note_chunks
                .len()
                .max(nf_chunks.len())
                .max(rev_chunks.len())
                .max(1);
            for i in 0..count {
                out.push(crate::WalRecord::SetPqPoolMeta {
                    total_notes: self.pq_pool_total_notes,
                    active_era: self.pq_pool_active_era,
                    note_acc: self.pq_pool_note_acc,
                    backup_root_384: self.pq_pool_backup_root_384,
                    retired_era_note_roots: note_chunks.get(i).map_or(Vec::new(), |c| c.to_vec()),
                    retired_era_nullifier_roots: nf_chunks
                        .get(i)
                        .map_or(Vec::new(), |c| c.to_vec()),
                    revival_nullifiers: rev_chunks.get(i).map_or(Vec::new(), |c| c.to_vec()),
                });
            }
        }
        self.push_pq_pool_era_nullifiers_snapshot(out);
    }

    /// Applies [`crate::WalRecord::RecordPqPoolEraNullifiers`] (`[C-15]` / `06 MED-05`).
    pub(crate) fn apply_record_pq_pool_era_nullifiers(
        &mut self,
        era: u32,
        keyed_nullifiers: Vec<Hash32>,
        raw_nullifiers: Vec<Hash32>,
        update_acc: bool,
    ) {
        if self.retired_era_archives.contains_key(&era) {
            return;
        }
        for raw in raw_nullifiers {
            self.record_era_raw_nullifier(era, raw.0, update_acc);
        }
        for nf in keyed_nullifiers {
            let _ = self.record_era_nullifier_mem(era, nf, update_acc);
        }
    }

    /// Appends a single encrypted note ciphertext to the decoupled bounded hot window while
    /// advancing authoritative `pq_pool_total_notes`, `pq_pool_active_era`, and `pq_pool_note_acc`.
    fn append_pool_note_decoupled(&mut self, note: Vec<u8>, update_acc: bool) -> u64 {
        let idx = self.pq_pool_total_notes;
        self.pq_pool_note_acc = pq_pool_note_acc_step(&self.pq_pool_note_acc, idx, &note);
        self.pq_pool_total_notes = self.pq_pool_total_notes.saturating_add(1);
        let next_era = Self::active_pq_pool_era_for_total_notes(self.pq_pool_total_notes);
        if next_era > self.pq_pool_active_era {
            let active_epoch = self.seal_clock.map_or(self.latest_epoch.0, |c| c.epoch.0);
            for retired in self.pq_pool_active_era..next_era {
                let _ = self.mark_era_retired_mem(retired, active_epoch, update_acc);
            }
            self.pq_pool_active_era = next_era;
        }
        self.pq_pool_notes.push(note);
        if self.pq_pool_notes.len() > MAX_HOT_POOL_NOTE_CIPHERTEXTS {
            let excess = self.pq_pool_notes.len() - MAX_HOT_POOL_NOTE_CIPHERTEXTS;
            self.pq_pool_notes.drain(..excess);
            self.pq_pool_notes_window_start = self
                .pq_pool_notes_window_start
                .saturating_add(excess as u64);
        }
        idx
    }

    /// Removes any occurrences of `root` from [`Self::pq_pool_recent_roots`] while maintaining the
    /// `O(1)` FIFO order leaves (`HEAD`/`EDGE`/`TAIL`) in `state_tree` (`[C-08]`).
    fn remove_from_recent_pq_pool_roots(&mut self, root: &Hash32, update_acc: bool) {
        while let Some(idx) = self.pq_pool_recent_roots.iter().position(|r| r == root) {
            let prev = idx
                .checked_sub(1)
                .and_then(|i| self.pq_pool_recent_roots.get(i).copied());
            let next = self.pq_pool_recent_roots.get(idx + 1).copied();
            self.pq_pool_recent_roots.remove(idx);
            if update_acc {
                match (prev, next) {
                    (None, None) => {
                        self.state_tree.remove(&pq_recent_root_head_leaf_hash(root));
                        self.state_tree.remove(&pq_recent_root_tail_leaf_hash(root));
                    }
                    (None, Some(n)) => {
                        self.state_tree.remove(&pq_recent_root_head_leaf_hash(root));
                        self.state_tree
                            .remove(&pq_recent_root_edge_leaf_hash(root, &n));
                        self.state_tree.insert(pq_recent_root_head_leaf_hash(&n));
                    }
                    (Some(p), None) => {
                        self.state_tree
                            .remove(&pq_recent_root_edge_leaf_hash(&p, root));
                        self.state_tree.remove(&pq_recent_root_tail_leaf_hash(root));
                        self.state_tree.insert(pq_recent_root_tail_leaf_hash(&p));
                    }
                    (Some(p), Some(n)) => {
                        self.state_tree
                            .remove(&pq_recent_root_edge_leaf_hash(&p, root));
                        self.state_tree
                            .remove(&pq_recent_root_edge_leaf_hash(root, &n));
                        self.state_tree
                            .insert(pq_recent_root_edge_leaf_hash(&p, &n));
                    }
                }
            }
        }
    }

    /// Permanently records a frozen Era anchor root in [`Self::pq_pool_roots`], exempting it from
    /// rolling FIFO eviction.
    pub fn record_pq_pool_frozen_era_root(&mut self, root: Hash32, update_acc: bool) {
        let newly_frozen = self.pq_pool_frozen_era_roots.insert(root);
        let newly_inserted = self.pq_pool_roots.insert(root);
        if newly_frozen && !newly_inserted {
            self.remove_from_recent_pq_pool_roots(&root, update_acc);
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
            let prev_tail = self.pq_pool_recent_roots.back().copied();
            self.pq_pool_recent_roots.push_back(root);
            if update_acc {
                self.state_tree.insert(pq_root_leaf_hash(&root));
                match prev_tail {
                    None => {
                        self.state_tree.insert(pq_recent_root_head_leaf_hash(&root));
                        self.state_tree.insert(pq_recent_root_tail_leaf_hash(&root));
                    }
                    Some(prev) => {
                        self.state_tree
                            .remove(&pq_recent_root_tail_leaf_hash(&prev));
                        self.state_tree
                            .insert(pq_recent_root_edge_leaf_hash(&prev, &root));
                        self.state_tree.insert(pq_recent_root_tail_leaf_hash(&root));
                    }
                }
            }
            while self.pq_pool_recent_roots.len() > MAX_RECENT_PQ_POOL_ROOTS {
                if let Some(evicted) = self.pq_pool_recent_roots.pop_front() {
                    if update_acc {
                        self.state_tree
                            .remove(&pq_recent_root_head_leaf_hash(&evicted));
                        match self.pq_pool_recent_roots.front().copied() {
                            Some(next) => {
                                self.state_tree
                                    .remove(&pq_recent_root_edge_leaf_hash(&evicted, &next));
                                self.state_tree.insert(pq_recent_root_head_leaf_hash(&next));
                            }
                            None => {
                                self.state_tree
                                    .remove(&pq_recent_root_tail_leaf_hash(&evicted));
                            }
                        }
                    }
                    if !self.pq_pool_frozen_era_roots.contains(&evicted)
                        && self.pq_pool_roots.remove(&evicted)
                        && update_acc
                    {
                        self.state_tree.remove(&pq_root_leaf_hash(&evicted));
                    }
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
        // Snapshot `pq_pool_active_era` BEFORE appending `notes` (`P-C07`), because crossing
        // `PQ_POOL_ERA_CAPACITY` (`2^32`) advances `pq_pool_active_era` (`0 -> 1`) during note
        // append; prefix-freezing MUST retire `pre_notes_active_era` (never brand-new Era 1!).
        let pre_notes_active_era = self.pq_pool_active_era;

        // `RA2-CRIT-02`: Record `UpsertPqPool.nullifiers` / `SnapshotPqPool.nullifiers` into global
        // `spent_nullifiers` ONLY — NEVER blindly file them into `pq_pool_era_nullifiers[active_era]`,
        // which would misfile cross-era Era 0 spends during Era 1's grace period and non-RPO
        // emergency-exit / revival markers and brick Era 1 compaction! Explicit era-scoped
        // attribution arrives canonically via `WalRecord::RecordPqPoolEraNullifiers`.
        for nf in nullifiers {
            self.insert_nullifier_mem(nf, update_acc);
        }

        if !notes.is_empty() {
            let old_meta = update_acc.then(|| self.pq_pool_meta_leaf()).flatten();
            for n in notes {
                let _ = self.append_pool_note_decoupled(n, update_acc);
            }
            if update_acc {
                let new_meta = self.pq_pool_meta_leaf();
                self.state_tree.replace(old_meta.as_ref(), new_meta);
            }
        }

        // `RA2-CRIT-01`: Enforce ONE canonical invariant across exact `2^32` note boundaries:
        // `pq_pool_active_era == total_notes / 2^32` ALWAYS matches
        // `pq_pool_frontier.len() == total_notes % 2^32`. Whenever an era reaches its exact
        // `2^32`-th note, eagerly reset `pq_pool_frontier` to empty (`NoteFrontier::default()`).
        let completed_exact_era_boundary = freeze_prefix_eras
            && (pq_pool_frontier_len(&frontier) == Some(PQ_POOL_ERA_CAPACITY)
                || (self.pq_pool_active_era > pre_notes_active_era
                    && self
                        .pq_pool_total_notes
                        .is_multiple_of(PQ_POOL_ERA_CAPACITY)));
        if completed_exact_era_boundary {
            if update_acc && !self.pq_pool_frontier.is_empty() {
                let old_h = pq_frontier_leaf_hash(&self.pq_pool_frontier);
                self.state_tree.remove(&old_h);
            }
            self.pq_pool_frontier.clear();
        } else if !frontier.is_empty() {
            if update_acc && self.pq_pool_frontier != frontier {
                let old_h = (!self.pq_pool_frontier.is_empty())
                    .then(|| pq_frontier_leaf_hash(&self.pq_pool_frontier));
                let new_h = pq_frontier_leaf_hash(&frontier);
                self.state_tree.replace(old_h.as_ref(), Some(new_h));
            }
            self.pq_pool_frontier = frontier;
        }

        if freeze_prefix_eras && roots.len() > 1 {
            // In `UpsertPqPool`, any roots before the last are frozen completed Era roots; the
            // final root is the active era's rolling per-tx anchor.
            let last_idx = roots.len() - 1;
            let active_epoch = self.seal_clock.map_or(self.latest_epoch.0, |c| c.epoch.0);
            for (era_offset, &r) in roots[..last_idx].iter().enumerate() {
                let retired_era = pre_notes_active_era.saturating_add(era_offset as u32);
                self.record_pq_pool_frozen_era_root(r, update_acc);
                let _ = self.mark_era_retired_mem(retired_era, active_epoch, update_acc);
                // `RA2-HIGH-01`: Only Era 0 uses raw RPO `Digest` directly as its anchor key;
                // Era >= 1 stores a BLAKE3 `XCR.POOL.ERA_ANCHOR.V1` key in `roots`, so raw RPO
                // `retired_era_note_roots[retired_era]` for Era >= 1 MUST come from `SetPqPoolMeta`.
                if retired_era == 0 && r != Hash32::ZERO {
                    self.record_retired_era_note_root_mem(0, r.0, update_acc);
                }
            }
            self.record_pq_pool_root(roots[last_idx], update_acc);
        } else if freeze_prefix_eras
            && roots.len() == 1
            && self.pq_pool_active_era > pre_notes_active_era
            && self.pq_pool_total_notes
                == u64::from(self.pq_pool_active_era).saturating_mul(PQ_POOL_ERA_CAPACITY)
        {
            // Exact boundary note (`2^32`-th note): `roots[0]` is the completed frozen era's
            // anchor key (`completed_era = active_era - 1`). Record its raw RPO root directly
            // ONLY for Era 0 (`RA2-HIGH-01`); Era >= 1 supplies raw RPO via `SetPqPoolMeta`.
            let completed_era = self.pq_pool_active_era - 1;
            let r = roots[0];
            self.record_pq_pool_frozen_era_root(r, update_acc);
            if completed_era == 0 && r != Hash32::ZERO {
                self.record_retired_era_note_root_mem(0, r.0, update_acc);
            }
        } else {
            for r in roots {
                self.record_pq_pool_root(r, update_acc);
            }
        }
        if self.pq_pool_balance != new_pool_balance {
            let old_pool = self.pq_pool_balance;
            self.locked_contracts_total_bits = self
                .locked_contracts_total_bits
                .saturating_sub(old_pool.bits())
                .saturating_add(new_pool_balance.bits());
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
        let root_after_retire = st.state_merkle_root();
        assert_ne!(root_after_retire, root_before);
        assert!(
            st.compact_retired_era_nullifiers(0, 699, 200, era0_root, era0_unspent)
                .is_err()
        );
        assert_eq!(st.spent_nullifiers.len(), 72);
        assert_eq!(st.state_merkle_root(), root_after_retire);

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

    fn make_frontier_bytes(len: u64, fill_byte: u8) -> Vec<u8> {
        let mut out = vec![0u8; PQ_POOL_FRONTIER_ENCODED_LEN];
        out[..8].copy_from_slice(&len.to_le_bytes());
        if len > 0 {
            out[8..40].fill(fill_byte);
        }
        out
    }

    #[test]
    fn ra2_crit01_exact_2_32_boundary_resets_frontier_and_preserves_era1() {
        let mut st = LedgerState::new();
        st.latest_epoch = EpochId(200);
        st.pq_pool_total_notes = PQ_POOL_ERA_CAPACITY - 1;
        st.pq_pool_active_era = 0;
        st.pq_pool_frontier = make_frontier_bytes(PQ_POOL_ERA_CAPACITY - 1, 0x33);
        st.recompute_state_tree();

        // Exact 2^32-th note completes Era 0 and MUST eagerly reset `pq_pool_frontier` to empty
        // (`NoteFrontier::default()`, `len() == 0`) so `active_era == total_notes / 2^32` ALWAYS
        // agrees with `frontier.len() == total_notes % 2^32`.
        let era0_frozen_root = hash_from_u64(0xAA00_0001);
        let boundary_rec = WalRecord::UpsertPqPool {
            tx_id: hash_from_u64(0xBB00_0001),
            nullifiers: Vec::new(),
            notes: vec![vec![0x01; 16]],
            roots: vec![era0_frozen_root],
            frontier: make_frontier_bytes(PQ_POOL_ERA_CAPACITY, 0x44),
            new_pool_balance: Amount::ZERO,
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        };
        let pre_root = st.state_merkle_root();
        let mut undo = crate::LedgerUndoLog::begin(&st);
        undo.apply_in_memory(&mut st, boundary_rec.clone(), true);

        assert_eq!(st.pq_pool_total_notes, PQ_POOL_ERA_CAPACITY);
        assert_eq!(st.pq_pool_active_era, 1);
        assert!(st.pq_pool_frontier.is_empty());
        assert_eq!(pq_pool_frontier_len(&st.pq_pool_frontier), Some(0));
        assert_eq!(st.pq_pool_era_retired_at.get(&0), Some(&200));
        assert!(!st.pq_pool_era_retired_at.contains_key(&1));
        assert_eq!(st.retired_era_note_roots.get(&0), Some(&era0_frozen_root.0));
        let boundary_inc_root = st.state_merkle_root();
        st.recompute_state_tree();
        assert_eq!(st.state_merkle_root(), boundary_inc_root);

        // Undo rollback restores full pre-boundary frontier and Era 0 state bit-for-bit.
        undo.rollback(&mut st);
        assert_eq!(st.pq_pool_active_era, 0);
        assert_eq!(
            pq_pool_frontier_len(&st.pq_pool_frontier),
            Some(PQ_POOL_ERA_CAPACITY - 1)
        );
        assert_eq!(st.state_merkle_root(), pre_root);

        // Re-apply boundary note, then apply the (2^32 + 1)-th note in Era 1.
        st.apply_in_memory(boundary_rec, true);
        let era1_anchor_1 = pq_pool_era_anchor_key(1, &hash_from_u64(0xAA01_0001));
        let next_rec = WalRecord::UpsertPqPool {
            tx_id: hash_from_u64(0xBB00_0002),
            nullifiers: Vec::new(),
            notes: vec![vec![0x02; 16]],
            roots: vec![era1_anchor_1],
            frontier: make_frontier_bytes(1, 0x55),
            new_pool_balance: Amount::ZERO,
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        };
        st.apply_in_memory(next_rec, true);

        assert_eq!(st.pq_pool_total_notes, PQ_POOL_ERA_CAPACITY + 1);
        assert_eq!(st.pq_pool_active_era, 1);
        assert_eq!(pq_pool_frontier_len(&st.pq_pool_frontier), Some(1));
        assert!(
            !st.pq_pool_era_retired_at.contains_key(&1),
            "Era 1 must NOT be prematurely retired after (2^32 + 1)-th note"
        );
        assert!(st.pq_pool_roots.contains(&era1_anchor_1));
        assert!(!st.pq_pool_frozen_era_roots.contains(&era1_anchor_1));
        let inc2 = st.state_merkle_root();
        st.recompute_state_tree();
        assert_eq!(st.state_merkle_root(), inc2);
    }

    #[test]
    fn ra2_crit02_cross_era_spend_and_emergency_exit_do_not_poison_active_era_compaction() {
        let mut st = LedgerState::new();
        st.latest_epoch = EpochId(300);
        st.pq_pool_total_notes = PQ_POOL_ERA_CAPACITY + 5;
        st.pq_pool_active_era = 1;
        let era0_root = hash_from_u64(0xE0_AA00);
        let era1_raw_root = hash_from_u64(0xE1_BB00);
        let era1_anchor = pq_pool_era_anchor_key(1, &era1_raw_root);
        st.record_pq_pool_frozen_era_root(era0_root, true);
        st.mark_era_retired(0, 250);
        st.record_pq_pool_frozen_era_root(era1_anchor, true);
        st.recompute_state_tree();

        // Spend an Era 0 note during Era 1's grace period: `UpsertPqPool` carries the keyed
        // nullifier + `RecordPqPoolEraNullifiers` explicitly attributes it to `era: 0`.
        let era0_raw_nf = [0x11u8; 32];
        let era0_keyed_nf = pq_nullifier_key(&era0_raw_nf);
        st.apply_in_memory(
            WalRecord::UpsertPqPool {
                tx_id: hash_from_u64(0xCC01),
                nullifiers: vec![era0_keyed_nf],
                notes: Vec::new(),
                roots: Vec::new(),
                frontier: Vec::new(),
                new_pool_balance: Amount::ZERO,
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        st.apply_in_memory(
            WalRecord::RecordPqPoolEraNullifiers {
                era: 0,
                keyed_nullifiers: Vec::new(),
                raw_nullifiers: vec![Hash32(era0_raw_nf)],
            },
            true,
        );

        // Also record a non-RPO emergency-exit / revival marker inside `UpsertPqPool.nullifiers`:
        // it must stay in global `spent_nullifiers` and NEVER pollute `pq_pool_era_nullifiers[1]`.
        let emergency_marker = hash_from_u64(0xDEAD_BEEF);
        st.apply_in_memory(
            WalRecord::UpsertPqPool {
                tx_id: hash_from_u64(0xCC02),
                nullifiers: vec![emergency_marker],
                notes: Vec::new(),
                roots: Vec::new(),
                frontier: Vec::new(),
                new_pool_balance: Amount::ZERO,
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );

        // Record an authentic Era 1 spend via `RecordPqPoolEraNullifiers { era: 1, ... }`.
        let era1_raw_nf = [0x22u8; 32];
        let era1_keyed_nf = pq_nullifier_key(&era1_raw_nf);
        st.apply_in_memory(
            WalRecord::RecordPqPoolEraNullifiers {
                era: 1,
                keyed_nullifiers: Vec::new(),
                raw_nullifiers: vec![Hash32(era1_raw_nf)],
            },
            true,
        );

        assert!(!st.pq_pool_era_nullifiers[&1].contains(&era0_keyed_nf));
        assert!(!st.pq_pool_era_nullifiers[&1].contains(&emergency_marker));
        assert!(st.pq_pool_era_nullifiers[&0].contains(&era0_keyed_nf));
        assert!(st.pq_pool_era_nullifiers[&1].contains(&era1_keyed_nf));

        // Era 0 compacts cleanly and evicts `era0_keyed_nf` from hot `spent_nullifiers`.
        let (ev0, _) = st
            .compact_retired_era_nullifiers_auto(0, 400, 100, era0_root)
            .expect("Era 0 must compact cleanly");
        assert_eq!(ev0, 1);
        assert!(!st.spent_nullifiers.contains(&era0_keyed_nf));
        assert!(st.spent_nullifiers.contains(&emergency_marker));

        // Era 1 also compacts cleanly with zero poisoning from Era 0 or emergency markers!
        st.mark_era_retired(1, 450);
        let (ev1, _) = st
            .compact_retired_era_nullifiers_auto(1, 600, 100, era1_raw_root)
            .expect("Era 1 must compact cleanly without misfiled nullifier poisoning");
        assert_eq!(ev1, 1);
        assert!(!st.spent_nullifiers.contains(&era1_keyed_nf));
        assert!(st.spent_nullifiers.contains(&emergency_marker));
        let inc = st.state_merkle_root();
        st.recompute_state_tree();
        assert_eq!(st.state_merkle_root(), inc);
    }

    #[test]
    fn ra2_high01_era1_compaction_deactivates_anchor_key_and_preserves_raw_rpo_root() {
        let mut st = LedgerState::new();
        st.latest_epoch = EpochId(500);
        st.pq_pool_total_notes = PQ_POOL_ERA_CAPACITY * 2 - 1;
        st.pq_pool_active_era = 1;
        st.recompute_state_tree();

        // Roll over Era 1 -> Era 2 with BLAKE3 `anchor_key(1, era1_raw_rpo)` in `UpsertPqPool.roots`.
        let era1_raw_rpo = hash_from_u64(0x1111_2222);
        let era1_anchor = pq_pool_era_anchor_key(1, &era1_raw_rpo);
        assert_ne!(era1_anchor, era1_raw_rpo);
        let era2_anchor = pq_pool_era_anchor_key(2, &hash_from_u64(0x2222_3333));

        st.apply_in_memory(
            WalRecord::UpsertPqPool {
                tx_id: hash_from_u64(0xDD01),
                nullifiers: Vec::new(),
                notes: vec![vec![0xA1; 16], vec![0xA2; 16]],
                roots: vec![era1_anchor, era2_anchor],
                frontier: make_frontier_bytes(1, 0x77),
                new_pool_balance: Amount::ZERO,
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );

        // `apply_pq_pool_mutations` MUST NOT pollute `retired_era_note_roots[1]` with BLAKE3 `anchor_key`!
        assert!(st.pq_pool_frozen_era_roots.contains(&era1_anchor));
        assert!(st.pq_pool_roots.contains(&era1_anchor));
        assert_eq!(st.pq_pool_era_retired_at.get(&1), Some(&500));
        assert!(
            !st.retired_era_note_roots.contains_key(&1),
            "BLAKE3 anchor_key(1, r) must NEVER be written into retired_era_note_roots[1]"
        );

        // Supply canonical raw RPO root via `SetPqPoolMeta` and compact Era 1 after grace window.
        st.apply_in_memory(
            WalRecord::SetPqPoolMeta {
                total_notes: st.pq_pool_total_notes,
                active_era: st.pq_pool_active_era,
                note_acc: st.pq_pool_note_acc,
                backup_root_384: st.pq_pool_backup_root_384,
                retired_era_note_roots: vec![(1, era1_raw_rpo)],
                retired_era_nullifier_roots: Vec::new(),
                revival_nullifiers: Vec::new(),
            },
            true,
        );
        assert_eq!(st.retired_era_note_roots.get(&1), Some(&era1_raw_rpo.0));

        let (evicted, _) = st
            .compact_retired_era_nullifiers_auto(1, 700, 100, era1_raw_rpo)
            .expect("Era 1 compaction");
        assert_eq!(evicted, 0);
        // Active BLAKE3 spend anchor MUST be deactivated, while raw RPO root stays in `retired_era_note_roots[1]`.
        assert!(!st.pq_pool_roots.contains(&era1_anchor));
        assert!(!st.pq_pool_frozen_era_roots.contains(&era1_anchor));
        assert!(st.pq_pool_roots.contains(&era2_anchor));
        assert_eq!(st.retired_era_note_roots.get(&1), Some(&era1_raw_rpo.0));
        assert_eq!(
            st.retired_era_archive(1).unwrap().frozen_note_root,
            era1_raw_rpo
        );
        let inc = st.state_merkle_root();
        st.recompute_state_tree();
        assert_eq!(st.state_merkle_root(), inc);
    }
}
