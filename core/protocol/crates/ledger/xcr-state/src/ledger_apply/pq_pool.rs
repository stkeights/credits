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
use crate::records::StoredAccount;
use crate::state_leaves::{
    null_leaf_hash, pq_bal_leaf_hash, pq_frontier_leaf_hash, pq_nullifier_key,
    pq_pool_meta_leaf_hash, pq_pool_note_acc_step, pq_root_leaf_hash,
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

    /// Records a raw 32-byte RPO shielded-pool spend nullifier for `era`, indexing both the raw
    /// digest (for exact `RetiredEraNullifierSet` gap-root compaction) and its keyed entry
    /// [`pq_nullifier_key`] in `pq_pool_era_nullifiers` + `spent_nullifiers` (`[E-05]`).
    pub fn record_era_raw_nullifier(&mut self, era: u32, raw_nf: [u8; 32], update_acc: bool) {
        if self.retired_era_archives.contains_key(&era) {
            return;
        }
        self.pq_pool_era_raw_nullifiers
            .entry(era)
            .or_default()
            .insert(raw_nf);
        let key = pq_nullifier_key(&raw_nf);
        self.record_era_nullifier_mem(era, key, update_acc);
    }

    /// Records a shielded-pool spent nullifier tagged with its `era` in both
    /// [`Self::pq_pool_era_nullifiers`] and hot [`Self::spent_nullifiers`] + [`Self::state_tree`]
    /// (`Upgrade #15b`). Ignored if `era` has already been compacted.
    pub fn record_era_nullifier(&mut self, era: u32, nf: Hash32) {
        if self.record_era_nullifier_mem(era, nf, true) {
            self.epoch_mutated_keys.insert(null_leaf_hash(&nf));
        }
    }

    /// Like [`Self::record_era_nullifier`], with explicit `update_acc` control (does not touch
    /// `epoch_mutated_keys` directly so `apply_record_in_memory` tracking / undo stays exact).
    /// Returns `true` iff `nf` was newly inserted into `spent_nullifiers`.
    pub fn record_era_nullifier_mem(&mut self, era: u32, nf: Hash32, update_acc: bool) -> bool {
        if self.retired_era_archives.contains_key(&era) {
            return false;
        }
        self.pq_pool_era_nullifiers
            .entry(era)
            .or_default()
            .insert(nf);
        if self.spent_nullifiers.insert(nf) {
            if update_acc {
                self.state_tree.insert(null_leaf_hash(&nf));
            }
            return true;
        }
        false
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
        let raw_nfs = self.pq_pool_era_raw_nullifiers.remove(&era);
        let keyed_nfs = self.pq_pool_era_nullifiers.remove(&era);
        let effective_unspent_archive_root = if unspent_archive_root != Hash32::ZERO {
            unspent_archive_root
        } else if let Some(ref raw) = raw_nfs {
            Hash32(compute_retired_era_nullifier_gap_root(
                REVIVAL_GAP_TREE_DEPTH,
                raw.iter(),
            ))
        } else if let Some(ref keyed) = keyed_nfs {
            Hash32(compute_retired_era_nullifier_gap_root(
                REVIVAL_GAP_TREE_DEPTH,
                keyed.iter().map(|h| &h.0),
            ))
        } else {
            Hash32(compute_retired_era_nullifier_gap_root(
                REVIVAL_GAP_TREE_DEPTH,
                core::iter::empty::<&[u8; 32]>(),
            ))
        };

        if let Some(era_nfs) = keyed_nfs {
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

        self.pq_pool_era_retired_at.remove(&era);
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

        let old_meta = update_acc.then(|| self.pq_pool_meta_leaf()).flatten();
        let new_note_idx = self.append_pool_note_decoupled(new_encrypted_note);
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

        if !new_frontier.is_empty() {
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

    /// Appends one or more [`crate::WalRecord::SetPqPoolMeta`] snapshot records whenever decoupled
    /// shielded-pool metadata or retired-era revival state is present (`[E-05]`).
    pub fn push_pq_pool_meta_snapshot(&self, out: &mut Vec<crate::WalRecord>) {
        if !self.has_pq_pool_meta()
            && self.retired_era_note_roots.is_empty()
            && self.retired_era_nullifier_roots.is_empty()
            && self.revival_nullifiers.is_empty()
        {
            return;
        }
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
                retired_era_nullifier_roots: nf_chunks.get(i).map_or(Vec::new(), |c| c.to_vec()),
                revival_nullifiers: rev_chunks.get(i).map_or(Vec::new(), |c| c.to_vec()),
            });
        }
    }

    /// Appends a single encrypted note ciphertext to the decoupled bounded hot window while
    /// advancing authoritative `pq_pool_total_notes`, `pq_pool_active_era`, and `pq_pool_note_acc`.
    fn append_pool_note_decoupled(&mut self, note: Vec<u8>) -> u64 {
        let idx = self.pq_pool_total_notes;
        self.pq_pool_note_acc = pq_pool_note_acc_step(&self.pq_pool_note_acc, idx, &note);
        self.pq_pool_total_notes = self.pq_pool_total_notes.saturating_add(1);
        let next_era = Self::active_pq_pool_era_for_total_notes(self.pq_pool_total_notes);
        if next_era > self.pq_pool_active_era {
            let active_epoch = self.seal_clock.map_or(self.latest_epoch.0, |c| c.epoch.0);
            for retired in self.pq_pool_active_era..next_era {
                self.mark_era_retired(retired, active_epoch);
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
        let active_era = self.pq_pool_active_era;
        if freeze_prefix_eras {
            for nf in nullifiers {
                let _ = self.record_era_nullifier_mem(active_era, nf, update_acc);
            }
        } else {
            for nf in nullifiers {
                self.insert_nullifier_mem(nf, update_acc);
                if !self.retired_era_archives.contains_key(&active_era) {
                    self.pq_pool_era_nullifiers
                        .entry(active_era)
                        .or_default()
                        .insert(nf);
                }
            }
        }
        if !notes.is_empty() {
            let old_meta = update_acc.then(|| self.pq_pool_meta_leaf()).flatten();
            for n in notes {
                let _ = self.append_pool_note_decoupled(n);
            }
            if update_acc {
                let new_meta = self.pq_pool_meta_leaf();
                self.state_tree.replace(old_meta.as_ref(), new_meta);
            }
        }
        if freeze_prefix_eras && roots.len() > 1 {
            // In `UpsertPqPool`, any roots before the last are frozen completed Era roots; the
            // final root is the active era's rolling per-tx anchor.
            let last_idx = roots.len() - 1;
            let active_epoch = self.seal_clock.map_or(self.latest_epoch.0, |c| c.epoch.0);
            for (era_offset, &r) in roots[..last_idx].iter().enumerate() {
                self.record_pq_pool_frozen_era_root(r, update_acc);
                self.mark_era_retired(
                    self.pq_pool_active_era.saturating_add(era_offset as u32),
                    active_epoch,
                );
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
