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

//! The epoch's share DAG and its settlement into rewards.

use std::collections::{BTreeMap, BTreeSet};

use xcr_primitives::{Address, Amount, EpochId, FeeSplit, Hash32};

use crate::difficulty::digest_difficulty_q8;
use crate::share::{
    ComputeShare, DIFFICULTY_Q8_ONE_BIT, MAX_CPU_SHARES_PER_WORKER, MAX_SHARE_PARENTS,
    MIN_ZK_ZERO_BITS, ShareError, WorkProof, compute_share_id, share_worker,
};
use crate::vm::{PoncVmConfig, execute_ponc_vm};
use crate::{INITIAL_EPOCH_EMISSION_BITS, TAIL_EPOCH_EMISSION_BITS};
use crate::{
    canonical_cpu_share_weight_at_q8_with_baseline, canonical_zk_share_weight, execute_zk_fold_vm,
};

/// Deterministic epoch payout summary produced directly at Layer 1 without mining pools.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochSettlement {
    pub epoch: EpochId,
    pub minted_emission: Amount,
    pub worker_fee_pool: Amount,
    pub endurance_drip: Amount,
    pub endurance_deposited: Amount,
    pub burned_fees: Amount,
    pub payouts: Vec<(Address, Amount, u64)>, // (worker, XCR earned, verified weight)
}

/// Epoch settlement together with the separate forwarding-pool payout breakdown.
/// Keeps [`EpochSettlement`] fields unchanged while exposing exact per-relay payouts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForwardingSettlement {
    pub settlement: EpochSettlement,
    pub work_pool_paid: Amount,
    pub forwarding_pool_paid: Amount,
    pub relay_payouts: BTreeMap<Address, Amount>,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct WorkerShareIndex {
    total_weight: u64,
    cpu_and_relay_weight: u64,
    zk_weight: u64,
    cpu_indices: Vec<usize>,
    zk_indices: Vec<usize>,
    relay_indices: Vec<usize>,
}

impl WorkerShareIndex {
    #[inline]
    fn recompute_total_weight(&mut self, shares: &[ComputeShare]) {
        // PoNC compute weight strictly excludes `EdgeRelay` shares so relay receipts
        // never inflate PoNC work-pool shares or quorum committee election weight.
        let mut cpu = 0u64;
        for &idx in &self.cpu_indices {
            cpu = cpu.saturating_add(shares[idx].verified_weight);
        }
        let mut zk = 0u64;
        for &idx in &self.zk_indices {
            zk = zk.saturating_add(shares[idx].verified_weight);
        }
        self.cpu_and_relay_weight = cpu;
        self.zk_weight = zk;
        self.total_weight = cpu.saturating_add(zk);
    }
}

/// Protocol-native Share-DAG tracking all valid participant shares within a single epoch.
#[derive(Clone, Debug)]
pub struct EpochShareDag {
    pub epoch: EpochId,
    pub epoch_seed: Hash32,
    pub min_cpu_zero_bits: u32,
    /// Fractional `Q8.8` difficulty floor (`min_cpu_zero_bits * 256` unless scaled dynamically).
    pub min_difficulty_q8: u32,
    /// Undecayed epoch baseline `Q8.8` difficulty used for `verified_weight` normalization (`C-4`).
    /// Never lowered by mid-epoch Dead-Man silence decay so pre-decay and post-decay shares retain
    /// one consistent weight scale.
    pub weight_base_q8: u32,
    /// Maximum basis-point share (`0..=10_000`) that `RecursiveZkState` proofs may claim of epoch
    /// settlement & committee weight when CPU shares are present (`10_000` = uncapped).
    pub max_zk_share_bps: u16,
    pub vm_config: PoncVmConfig,
    pub allow_recursive_zk: bool,
    pub allow_edge_relay: bool,
    shares: Vec<ComputeShare>,
    /// Maps `share.id -> (share_vec_index, child_ref_count)` for `O(log S)` duplicate/parent checks.
    id_index: BTreeMap<Hash32, (usize, usize)>,
    /// Share IDs upgraded out of active slots, kept valid as historical DAG parents (`validate_parents`).
    retired_ids: BTreeSet<Hash32>,
    /// Deduplicates `(author, kind_tag, nonce)` so a single mined nonce cannot fill multiple slots.
    seen_nonces: BTreeSet<(Address, u8, u64)>,
    /// Maps `author -> WorkerShareIndex` in deterministic `Address` order for `O(log W)` upserts and `O(W)` settlement.
    worker_index: BTreeMap<Address, WorkerShareIndex>,
}

/// The weight of a share is the one its work digest gives. A copy that claims less is not
/// that share: the id does not cover the weight, so the first copy a node stores would
/// otherwise be the one that is paid.
fn require_exact_weight(claimed: u64, canonical: u64) -> Result<(), ShareError> {
    if claimed == canonical && claimed != 0 {
        Ok(())
    } else {
        Err(ShareError::InvalidWeight {
            claimed,
            max_allowed: canonical,
        })
    }
}

impl EpochShareDag {
    pub const fn new(
        epoch: EpochId,
        epoch_seed: Hash32,
        min_cpu_zero_bits: u32,
        vm_config: PoncVmConfig,
    ) -> Self {
        let base_q8 = min_cpu_zero_bits.saturating_mul(DIFFICULTY_Q8_ONE_BIT);
        Self {
            epoch,
            epoch_seed,
            min_cpu_zero_bits,
            min_difficulty_q8: base_q8,
            weight_base_q8: base_q8,
            max_zk_share_bps: 10_000,
            vm_config,
            allow_recursive_zk: false,
            allow_edge_relay: crate::forwarding_pay::edge_relay_accepted(),
            shares: Vec::new(),
            id_index: BTreeMap::new(),
            retired_ids: BTreeSet::new(),
            seen_nonces: BTreeSet::new(),
            worker_index: BTreeMap::new(),
        }
    }

    /// Configures whether `RecursiveZkState` work proofs are accepted in this epoch.
    pub const fn with_recursive_zk(mut self, allow_recursive_zk: bool) -> Self {
        self.allow_recursive_zk = allow_recursive_zk;
        self
    }

    /// Configures whether `EdgeRelay` receipt-root shares are accepted into this epoch's Share-DAG.
    /// Defaults to [`crate::edge_relay_accepted`] (`false` at genesis).
    pub const fn with_edge_relay(mut self, allow_edge_relay: bool) -> Self {
        self.allow_edge_relay = allow_edge_relay;
        self
    }

    /// Configures the fractional `Q8.8` CPU share difficulty floor and undecayed weight baseline
    /// for this epoch.
    pub const fn with_min_difficulty_q8(mut self, min_difficulty_q8: u32) -> Self {
        self.min_difficulty_q8 = min_difficulty_q8;
        self.weight_base_q8 = min_difficulty_q8;
        self.min_cpu_zero_bits = min_difficulty_q8 / DIFFICULTY_Q8_ONE_BIT;
        self
    }

    /// Sets the undecayed epoch baseline `Q8.8` difficulty used for `verified_weight`
    /// normalization without altering the active admission floor `min_difficulty_q8` (`C-4`).
    pub const fn with_weight_base_q8(mut self, weight_base_q8: u32) -> Self {
        self.weight_base_q8 = weight_base_q8;
        self
    }

    /// Updates both the undecayed baseline `weight_base_q8` and active `min_difficulty_q8`
    /// when initializing a new epoch's bounded difficulty (`SR-16`, `C-4`).
    pub fn set_baseline_difficulty_q8(&mut self, baseline_q8: u32) {
        self.weight_base_q8 = baseline_q8;
        self.min_difficulty_q8 = baseline_q8;
        self.min_cpu_zero_bits = baseline_q8 / DIFFICULTY_Q8_ONE_BIT;
    }

    /// Updates the active `Q8.8` admission threshold in-place (used during Dead-Man silence decay)
    /// without lowering `weight_base_q8` so already-mined digests never shift weight (`C-4`).
    pub fn set_min_difficulty_q8(&mut self, min_difficulty_q8: u32) {
        self.min_difficulty_q8 = min_difficulty_q8;
        self.min_cpu_zero_bits = min_difficulty_q8 / DIFFICULTY_Q8_ONE_BIT;
    }

    /// Caps the maximum share (`0..=10_000` bps) of epoch settlement & committee weight that
    /// `RecursiveZkState` provers may claim whenever at least one CPU worker participates.
    pub const fn with_max_zk_share_bps(mut self, max_zk_share_bps: u16) -> Self {
        self.max_zk_share_bps = if max_zk_share_bps > 10_000 {
            10_000
        } else {
            max_zk_share_bps
        };
        self
    }

    #[inline]
    fn work_nonce_key(share: &ComputeShare) -> Option<(Address, u8, u64)> {
        match &share.work {
            WorkProof::CpuVm { nonce, .. } => Some((share.author, 0, *nonce)),
            WorkProof::RecursiveZkState { zk_nonce, .. } => Some((share.author, 2, *zk_nonce)),
            WorkProof::EdgeRelay { .. } | WorkProof::EarnOnlyCpu { .. } => None,
        }
    }

    pub fn shares(&self) -> &[ComputeShare] {
        &self.shares
    }

    pub fn tip_ids(&self, max_tips: usize) -> Vec<Hash32> {
        self.shares
            .iter()
            .rev()
            .take(max_tips)
            .map(|s| s.id)
            .collect()
    }

    fn validate_parents(&self, parents: &[Hash32]) -> Result<(), ShareError> {
        if parents.len() > MAX_SHARE_PARENTS {
            return Err(ShareError::TooManyParents {
                count: parents.len(),
                max_allowed: MAX_SHARE_PARENTS,
            });
        }
        let mut seen = BTreeSet::new();
        for parent in parents {
            if !seen.insert(*parent) {
                return Err(ShareError::DuplicateParent(*parent));
            }
            if !self.id_index.contains_key(parent) {
                return Err(ShareError::UnknownParent(*parent));
            }
        }
        Ok(())
    }

    /// Fast ~150 ns header, parent, work-gate, `share.id`, difficulty, and weight pre-check that
    /// rejects low-difficulty or malformed spam before allocating or executing the `2 MiB` PoNC VM.
    pub fn precheck_share_header(&self, share: &ComputeShare) -> Result<(), ShareError> {
        if share.epoch != self.epoch {
            return Err(ShareError::WrongEpoch {
                expected: self.epoch,
                actual: share.epoch,
            });
        }
        if self.id_index.contains_key(&share.id) || self.retired_ids.contains(&share.id) {
            return Err(ShareError::DuplicateShare(share.id));
        }
        if let Some(nonce_key) = Self::work_nonce_key(share)
            && self.seen_nonces.contains(&nonce_key)
        {
            return Err(ShareError::DuplicateShare(share.id));
        }
        self.validate_parents(&share.parents)?;
        match &share.work {
            // Mining is for nodes: earn-only work, once mined by phones, is never accepted.
            WorkProof::EarnOnlyCpu { .. } => return Err(ShareError::EarnOnlyRefused),
            WorkProof::CpuVm { digest, .. } => {
                Self::check_share_id(share, digest)?;
                let diff_q8 = digest_difficulty_q8(digest);
                if diff_q8 < self.min_difficulty_q8 {
                    return Err(ShareError::InsufficientDifficulty {
                        required_zeros: self.min_difficulty_q8.div_ceil(DIFFICULTY_Q8_ONE_BIT),
                        actual_zeros: digest.leading_zeros(),
                    });
                }
                let max_allowed = canonical_cpu_share_weight_at_q8_with_baseline(
                    digest,
                    self.min_difficulty_q8,
                    self.weight_base_q8,
                );
                require_exact_weight(share.verified_weight, max_allowed)?;
            }
            WorkProof::RecursiveZkState {
                verified_tx_count,
                proof_digest,
                ..
            } => {
                if !self.allow_recursive_zk {
                    return Err(ShareError::RecursiveZkDisabled);
                }
                if *verified_tx_count == 0 {
                    return Err(ShareError::InvalidDigest);
                }
                Self::check_share_id(share, proof_digest)?;
                let zeros = proof_digest.leading_zeros();
                if zeros < MIN_ZK_ZERO_BITS {
                    return Err(ShareError::InsufficientDifficulty {
                        required_zeros: MIN_ZK_ZERO_BITS,
                        actual_zeros: zeros,
                    });
                }
                let max_allowed =
                    canonical_zk_share_weight(proof_digest, *verified_tx_count, MIN_ZK_ZERO_BITS);
                require_exact_weight(share.verified_weight, max_allowed)?;
            }
            WorkProof::EdgeRelay {
                relayed_packets,
                receipt_root,
            } => {
                if *relayed_packets == 0 || *receipt_root == Hash32::ZERO {
                    return Err(ShareError::InvalidDigest);
                }
                if share.signal_bits != 0 {
                    return Err(ShareError::UnboundSignalBits);
                }
                if share.reward.is_some() {
                    return Err(ShareError::UnboundReward);
                }
                Self::check_share_id(share, receipt_root)?;
                if !self.allow_edge_relay {
                    return crate::refuse_edge_relay();
                }
                if share.verified_weight != 0 {
                    return Err(ShareError::InvalidWeight {
                        claimed: share.verified_weight,
                        max_allowed: 0,
                    });
                }
            }
        }
        Ok(())
    }

    fn validate_work(&self, share: &ComputeShare) -> Result<(), ShareError> {
        match &share.work {
            WorkProof::EarnOnlyCpu { .. } => return Err(ShareError::EarnOnlyRefused),
            WorkProof::CpuVm { nonce, digest } => {
                // Reject mismatched IDs, low-difficulty, and invalid-weight spam BEFORE executing
                // the 2 MiB PoNC VM (`M-9`, `C-4`):
                Self::check_share_id(share, digest)?;
                let diff_q8 = digest_difficulty_q8(digest);
                if diff_q8 < self.min_difficulty_q8 {
                    return Err(ShareError::InsufficientDifficulty {
                        required_zeros: self.min_difficulty_q8.div_ceil(DIFFICULTY_Q8_ONE_BIT),
                        actual_zeros: digest.leading_zeros(),
                    });
                }
                let max_allowed = canonical_cpu_share_weight_at_q8_with_baseline(
                    digest,
                    self.min_difficulty_q8,
                    self.weight_base_q8,
                );
                require_exact_weight(share.verified_weight, max_allowed)?;
                let worker = share_worker(&share.author, share.reward.as_ref());
                let expected = execute_ponc_vm(
                    &self.epoch_seed,
                    &worker,
                    *nonce,
                    share.signal_bits,
                    &self.vm_config,
                );
                if &expected != digest {
                    return Err(ShareError::InvalidDigest);
                }
            }
            WorkProof::RecursiveZkState {
                verified_tx_count,
                zk_nonce,
                state_root,
                proof_digest,
            } => {
                if !self.allow_recursive_zk {
                    return Err(ShareError::RecursiveZkDisabled);
                }
                if *verified_tx_count == 0 {
                    return Err(ShareError::InvalidDigest);
                }
                Self::check_share_id(share, proof_digest)?;
                let zeros = proof_digest.leading_zeros();
                if zeros < MIN_ZK_ZERO_BITS {
                    return Err(ShareError::InsufficientDifficulty {
                        required_zeros: MIN_ZK_ZERO_BITS,
                        actual_zeros: zeros,
                    });
                }
                let max_allowed =
                    canonical_zk_share_weight(proof_digest, *verified_tx_count, MIN_ZK_ZERO_BITS);
                require_exact_weight(share.verified_weight, max_allowed)?;
                let expected = execute_zk_fold_vm(
                    self.epoch,
                    &self.epoch_seed,
                    &share_worker(&share.author, share.reward.as_ref()),
                    state_root,
                    *verified_tx_count,
                    *zk_nonce,
                    share.signal_bits,
                );
                if &expected != proof_digest {
                    return Err(ShareError::InvalidDigest);
                }
            }
            WorkProof::EdgeRelay {
                relayed_packets,
                receipt_root,
            } => {
                if *relayed_packets == 0 || *receipt_root == Hash32::ZERO {
                    return Err(ShareError::InvalidDigest);
                }
                // Relay work doesn't bind signal bits, so a relay share can't carry any.
                if share.signal_bits != 0 {
                    return Err(ShareError::UnboundSignalBits);
                }
                // Nor can it commit to a reward address.
                if share.reward.is_some() {
                    return Err(ShareError::UnboundReward);
                }
                Self::check_share_id(share, receipt_root)?;
                if !self.allow_edge_relay {
                    return crate::refuse_edge_relay();
                }
                if share.verified_weight != 0 {
                    return Err(ShareError::InvalidWeight {
                        claimed: share.verified_weight,
                        max_allowed: 0,
                    });
                }
            }
        }
        Ok(())
    }

    /// The share id must be the one its fields and work digest give, so ids (used for parents,
    /// duplicates and seal commitments) can't be swapped between shares or carry other bits.
    fn check_share_id(share: &ComputeShare, work_digest: &Hash32) -> Result<(), ShareError> {
        let expected = compute_share_id(
            share.epoch,
            &share.author,
            &share.parents,
            work_digest,
            share.signal_bits,
        );
        if share.id == expected {
            Ok(())
        } else {
            Err(ShareError::IdMismatch)
        }
    }

    /// Returns `true` iff `self.shares[idx]` is a childless leaf (referenced by zero shares in
    /// `self.shares` and not listed in `new_share.parents`) and may therefore be safely evicted
    /// without cascade-orphaning any descendant share (`CONS-01`).
    fn share_is_evictable_by(&self, idx: usize, new_share: &ComputeShare) -> bool {
        let old_id = &self.shares[idx].id;
        if new_share.parents.contains(old_id) {
            return false;
        }
        if self.id_index.get(old_id).is_some_and(|&(_, refs)| refs > 0) {
            return false;
        }
        !self.shares.iter().any(|s| s.parents.contains(old_id))
    }

    /// Counts `(cpu_shares, zk_shares)` currently credited toward `beneficiary` (`reward` Account if
    /// bound, else `author`) so Sybil `author` keys paying the same `reward` Account cannot multiply
    /// share slots (`CONS-10`).
    fn beneficiary_share_counts(&self, beneficiary: &Address) -> (usize, usize) {
        let (mut cpu, mut zk) = (0usize, 0usize);
        for s in &self.shares {
            if s.reward.unwrap_or(s.author) == *beneficiary {
                match s.work {
                    WorkProof::CpuVm { .. } => cpu += 1,
                    WorkProof::RecursiveZkState { .. } => zk += 1,
                    WorkProof::EdgeRelay { .. } | WorkProof::EarnOnlyCpu { .. } => {}
                }
            }
        }
        (cpu, zk)
    }

    fn replace_share_at(&mut self, replace_idx: usize, new_share: ComputeShare) {
        debug_assert!(self.share_is_evictable_by(replace_idx, &new_share));
        let new_author = new_share.author;
        let new_id = new_share.id;
        let new_is_cpu = matches!(new_share.work, WorkProof::CpuVm { .. });
        let new_is_zk = matches!(new_share.work, WorkProof::RecursiveZkState { .. });
        let new_is_relay = matches!(new_share.work, WorkProof::EdgeRelay { .. });
        let nonce_key = Self::work_nonce_key(&new_share);
        let old_share = core::mem::replace(&mut self.shares[replace_idx], new_share);
        let old_author = old_share.author;

        self.id_index.remove(&old_share.id);
        self.retired_ids.insert(old_share.id);
        for p in &old_share.parents {
            if let Some(entry) = self.id_index.get_mut(p) {
                entry.1 = entry.1.saturating_sub(1);
            }
        }
        self.id_index.insert(new_id, (replace_idx, 0));
        if let Some(key) = nonce_key {
            self.seen_nonces.insert(key);
        }
        for p in &self.shares[replace_idx].parents {
            if let Some(entry) = self.id_index.get_mut(p) {
                entry.1 += 1;
            }
        }
        if old_author != new_author {
            let mut remove_old = false;
            if let Some(old_entry) = self.worker_index.get_mut(&old_author) {
                match old_share.work {
                    WorkProof::CpuVm { .. } => {
                        old_entry.cpu_indices.retain(|&idx| idx != replace_idx);
                    }
                    WorkProof::RecursiveZkState { .. } => {
                        old_entry.zk_indices.retain(|&idx| idx != replace_idx);
                    }
                    WorkProof::EdgeRelay { .. } => {
                        old_entry.relay_indices.retain(|&idx| idx != replace_idx);
                    }
                    WorkProof::EarnOnlyCpu { .. } => {}
                }
                old_entry.recompute_total_weight(&self.shares);
                remove_old = old_entry.cpu_indices.is_empty()
                    && old_entry.zk_indices.is_empty()
                    && old_entry.relay_indices.is_empty();
            }
            if remove_old {
                self.worker_index.remove(&old_author);
            }
            let new_entry = self.worker_index.entry(new_author).or_default();
            if new_is_cpu {
                new_entry.cpu_indices.push(replace_idx);
            } else if new_is_zk {
                new_entry.zk_indices.push(replace_idx);
            } else if new_is_relay {
                new_entry.relay_indices.push(replace_idx);
            }
            new_entry.recompute_total_weight(&self.shares);
        } else if let Some(worker_entry) = self.worker_index.get_mut(&new_author) {
            worker_entry.recompute_total_weight(&self.shares);
        }
    }

    /// Validates PoNC proof + DAG parent links and inserts `share` into the Epoch Share-DAG.
    pub fn submit_share(&mut self, share: ComputeShare) -> Result<(), ShareError> {
        if share.epoch != self.epoch {
            return Err(ShareError::WrongEpoch {
                expected: self.epoch,
                actual: share.epoch,
            });
        }
        if self.id_index.contains_key(&share.id) || self.retired_ids.contains(&share.id) {
            return Err(ShareError::DuplicateShare(share.id));
        }
        let nonce_key = Self::work_nonce_key(&share);
        if let Some(key) = nonce_key
            && self.seen_nonces.contains(&key)
        {
            return Err(ShareError::DuplicateShare(share.id));
        }
        self.validate_parents(&share.parents)?;
        self.validate_work(&share)?;

        let idx = self.shares.len();
        for p in &share.parents {
            if let Some(entry) = self.id_index.get_mut(p) {
                entry.1 += 1;
            }
        }
        self.id_index.insert(share.id, (idx, 0));
        if let Some(key) = nonce_key {
            self.seen_nonces.insert(key);
        }

        let author = share.author;
        let worker_entry = self.worker_index.entry(author).or_default();
        match &share.work {
            WorkProof::CpuVm { .. } => worker_entry.cpu_indices.push(idx),
            // Refused by `validate_work` above.
            WorkProof::EarnOnlyCpu { .. } => {}
            WorkProof::RecursiveZkState { .. } => worker_entry.zk_indices.push(idx),
            WorkProof::EdgeRelay { .. } => {
                // Bind the receipt-root share in the DAG without adding any PoNC compute weight.
                worker_entry.relay_indices.push(idx);
            }
        }
        self.shares.push(share);
        if let Some(entry) = self.worker_index.get_mut(&author) {
            entry.recompute_total_weight(&self.shares);
        }
        Ok(())
    }

    /// Validates `share` and retains up to `MAX_CPU_SHARES_PER_WORKER` highest-weight `CpuVm`
    /// shares per `author` (and per effective `reward` beneficiary), upgrading the weakest
    /// childless leaf slot while never evicting any share referenced as a parent (`CONS-01`).
    /// Returns `Ok(true)` if the Share-DAG was newly inserted or upgraded with higher compute weight.
    pub fn upsert_best_cpu_share(&mut self, share: ComputeShare) -> Result<bool, ShareError> {
        if share.epoch != self.epoch {
            return Err(ShareError::WrongEpoch {
                expected: self.epoch,
                actual: share.epoch,
            });
        }
        let (kind_tag, nonce) = match &share.work {
            WorkProof::CpuVm { nonce, .. } => (0u8, *nonce),
            WorkProof::EarnOnlyCpu { .. } => return Err(ShareError::EarnOnlyRefused),
            WorkProof::RecursiveZkState { .. } => return self.upsert_best_zk_share(share),
            WorkProof::EdgeRelay { .. } => return self.upsert_best_edge_relay_share(share),
        };
        if self.id_index.contains_key(&share.id)
            || self.retired_ids.contains(&share.id)
            || self.seen_nonces.contains(&(share.author, kind_tag, nonce))
        {
            return Ok(false);
        }

        let beneficiary = share.reward.unwrap_or(share.author);
        let author_cpu_count = self
            .worker_index
            .get(&share.author)
            .map_or(0, |w| w.cpu_indices.len());
        let ben_cpu_count = self.beneficiary_share_counts(&beneficiary).0;

        let replace_idx = match (
            author_cpu_count >= MAX_CPU_SHARES_PER_WORKER,
            ben_cpu_count >= MAX_CPU_SHARES_PER_WORKER,
        ) {
            (false, false) => {
                self.submit_share(share)?;
                return Ok(true);
            }
            (true, false) => {
                let slots = &self.worker_index[&share.author].cpu_indices;
                let Some(rep_idx) = slots
                    .iter()
                    .copied()
                    .filter(|&idx| self.share_is_evictable_by(idx, &share))
                    .min_by_key(|&idx| self.shares[idx].verified_weight)
                else {
                    return Ok(false);
                };
                rep_idx
            }
            (false, true) => {
                // C-3: Beneficiary slots are full across authors (e.g. unauthenticated griefing
                // shares naming `reward = Some(victim)`). Evict the weakest childless CPU share
                // sharing `beneficiary` across ALL authors if `share` has strictly higher weight!
                let Some(rep_idx) = (0..self.shares.len())
                    .filter(|&idx| {
                        let s = &self.shares[idx];
                        matches!(s.work, WorkProof::CpuVm { .. })
                            && s.reward.unwrap_or(s.author) == beneficiary
                            && self.share_is_evictable_by(idx, &share)
                    })
                    .min_by_key(|&idx| self.shares[idx].verified_weight)
                else {
                    return Ok(false);
                };
                rep_idx
            }
            (true, true) => {
                // Both author and beneficiary are at capacity: replace the weakest childless CPU
                // share belonging to `share.author` that also credits `beneficiary` so neither cap
                // can be exceeded.
                let slots = &self.worker_index[&share.author].cpu_indices;
                let Some(rep_idx) = slots
                    .iter()
                    .copied()
                    .filter(|&idx| {
                        let s = &self.shares[idx];
                        s.reward.unwrap_or(s.author) == beneficiary
                            && self.share_is_evictable_by(idx, &share)
                    })
                    .min_by_key(|&idx| self.shares[idx].verified_weight)
                else {
                    return Ok(false);
                };
                rep_idx
            }
        };

        if share.verified_weight <= self.shares[replace_idx].verified_weight {
            return Ok(false);
        }

        // Cryptographically validate the stronger candidate before replacing in-place:
        self.validate_parents(&share.parents)?;
        self.validate_work(&share)?;
        self.replace_share_at(replace_idx, share);
        Ok(true)
    }

    /// Retains at most 1 highest-weight `RecursiveZkState` share per `author` (and per effective
    /// `reward` beneficiary) in the current epoch, upgrading in-place only when childless (`CONS-01`).
    pub fn upsert_best_zk_share(&mut self, share: ComputeShare) -> Result<bool, ShareError> {
        if share.epoch != self.epoch {
            return Err(ShareError::WrongEpoch {
                expected: self.epoch,
                actual: share.epoch,
            });
        }
        let zk_nonce = match &share.work {
            WorkProof::RecursiveZkState { zk_nonce, .. } => {
                if !self.allow_recursive_zk {
                    return Err(ShareError::RecursiveZkDisabled);
                }
                *zk_nonce
            }
            _ => return Err(ShareError::EdgeRelayDisabled),
        };
        if self.id_index.contains_key(&share.id)
            || self.retired_ids.contains(&share.id)
            || self.seen_nonces.contains(&(share.author, 2, zk_nonce))
        {
            return Ok(false);
        }
        let beneficiary = share.reward.unwrap_or(share.author);
        let author_zk_idx = self
            .worker_index
            .get(&share.author)
            .and_then(|w| w.zk_indices.first().copied());
        let ben_zk_count = self.beneficiary_share_counts(&beneficiary).1;

        let idx = match (author_zk_idx, ben_zk_count >= 1) {
            (None, false) => {
                self.submit_share(share)?;
                return Ok(true);
            }
            (Some(author_idx), false) => {
                if !self.share_is_evictable_by(author_idx, &share) {
                    return Ok(false);
                }
                author_idx
            }
            (None, true) => {
                // C-3: Evict the weakest childless ZK share across ALL authors sharing `beneficiary`.
                let Some(rep_idx) = (0..self.shares.len())
                    .filter(|&i| {
                        let s = &self.shares[i];
                        matches!(s.work, WorkProof::RecursiveZkState { .. })
                            && s.reward.unwrap_or(s.author) == beneficiary
                            && self.share_is_evictable_by(i, &share)
                    })
                    .min_by_key(|&i| self.shares[i].verified_weight)
                else {
                    return Ok(false);
                };
                rep_idx
            }
            (Some(author_idx), true) => {
                let s = &self.shares[author_idx];
                if s.reward.unwrap_or(s.author) != beneficiary
                    || !self.share_is_evictable_by(author_idx, &share)
                {
                    return Ok(false);
                }
                author_idx
            }
        };
        if share.verified_weight <= self.shares[idx].verified_weight {
            return Ok(false);
        }
        // Validate candidate before replacing in-place (preserving old ID in `retired_ids`):
        self.validate_parents(&share.parents)?;
        self.validate_work(&share)?;
        self.replace_share_at(idx, share);
        Ok(true)
    }

    /// Retains at most 1 highest-packet-count `EdgeRelay` commitment share per `author` in this
    /// epoch when `allow_edge_relay` is enabled, upgrading in-place only when childless (`CONS-01`).
    /// Never adds any PoNC compute or committee election weight.
    pub fn upsert_best_edge_relay_share(
        &mut self,
        share: ComputeShare,
    ) -> Result<bool, ShareError> {
        if share.epoch != self.epoch {
            return Err(ShareError::WrongEpoch {
                expected: self.epoch,
                actual: share.epoch,
            });
        }
        let relayed_packets = match &share.work {
            WorkProof::EdgeRelay {
                relayed_packets, ..
            } => {
                if !self.allow_edge_relay {
                    crate::refuse_edge_relay()?;
                    unreachable!("refuse_edge_relay always errs while EdgeRelay is gated off");
                }
                *relayed_packets
            }
            _ => return Err(ShareError::EdgeRelayDisabled),
        };
        if relayed_packets == 0 {
            return Err(ShareError::InvalidDigest);
        }
        if self.id_index.contains_key(&share.id) || self.retired_ids.contains(&share.id) {
            return Ok(false);
        }
        let existing_idx = self
            .worker_index
            .get(&share.author)
            .and_then(|w| w.relay_indices.first().copied());
        let Some(idx) = existing_idx else {
            self.submit_share(share)?;
            return Ok(true);
        };
        if !self.share_is_evictable_by(idx, &share) {
            return Ok(false);
        }
        let prev_packets = match self.shares[idx].work {
            WorkProof::EdgeRelay {
                relayed_packets, ..
            } => relayed_packets,
            _ => 0,
        };
        if relayed_packets <= prev_packets {
            return Ok(false);
        }
        self.validate_parents(&share.parents)?;
        self.validate_work(&share)?;
        self.replace_share_at(idx, share);
        Ok(true)
    }

    /// Returns `(author, relayed_packets, receipt_root)` for every `EdgeRelay` commitment share
    /// currently in this epoch's Share-DAG.
    pub fn edge_relay_commitments(&self) -> Vec<(Address, u32, Hash32)> {
        self.shares
            .iter()
            .filter_map(|s| match s.work {
                WorkProof::EdgeRelay {
                    relayed_packets,
                    receipt_root,
                } => Some((s.author, relayed_packets, receipt_root)),
                _ => None,
            })
            .collect()
    }

    /// Returns the sum of `verified_weight` currently credited to `author` in this epoch.
    pub fn worker_weight(&self, author: &Address) -> u64 {
        self.worker_index
            .get(author)
            .map_or(0, |entry| entry.total_weight)
    }

    /// Smooth Phase-1 disinflationary curve approaching `TAIL_EPOCH_EMISSION_BITS`.
    /// Genesis premine before Epoch 0 settlement is strictly `0.000000 XCR`.
    pub fn phase1_epoch_emission(epoch: EpochId) -> Amount {
        // Halves the above-tail bootstrap bonus every 525,600 epochs (~1 year of 1-min epochs).
        let halvings = (epoch.0 / 525_600).min(63);
        let bonus = (INITIAL_EPOCH_EMISSION_BITS - TAIL_EPOCH_EMISSION_BITS) >> halvings;
        Amount::from_bits(TAIL_EPOCH_EMISSION_BITS + bonus)
    }

    /// Distributes epoch emission + `70%` of transaction fees proportionally across all Share-DAG
    /// contributors (convenience wrapper with `endurance_drip = 0`).
    pub fn settle_epoch(&self, collected_fees: Amount) -> EpochSettlement {
        self.settle_epoch_with_endurance(collected_fees, Amount::ZERO)
    }

    /// Distributes epoch emission + `70%` immediate worker fees + `endurance_drip` from the
    /// on-chain `SecurityEndurancePool` proportionally across all Share-DAG contributors, while
    /// routing `15%` to `endurance_deposited` and permanently burning `15%`.
    pub fn settle_epoch_with_endurance(
        &self,
        collected_fees: Amount,
        endurance_drip: Amount,
    ) -> EpochSettlement {
        self.settle_split(FeeSplit::compute(collected_fees), endurance_drip)
    }

    /// Settles an epoch whose fees were already part-burned as they were charged: the ledger
    /// burns each fee's `15%` the moment it charges it, so a seal settles only the unburned
    /// remainder, `unburned_fees`, and divides it `70 : 15` between the epoch's workers and the
    /// `SecurityEndurancePool` ([`FeeSplit::settle_unburned`]), burning nothing more. What the
    /// payouts and the pool receive is exactly `minted_emission + unburned_fees +
    /// endurance_drip`, to the bit; an epoch with no work pays its whole unburned fees into the
    /// pool and mints nothing.
    pub fn settle_epoch_unburned(
        &self,
        unburned_fees: Amount,
        endurance_drip: Amount,
    ) -> EpochSettlement {
        self.settle_split(FeeSplit::settle_unburned(unburned_fees), endurance_drip)
    }

    /// Settles an epoch on a network whose seals take the burn (`legacy_supply_floor_bps`): the fees
    /// were charged whole ([`FeeSplit::charged_for_seal`]), and the seal splits them
    /// `70 / 15 / 15` with [`FeeSplit::compute_with_legacy_supply_floor`], so while
    /// `circulating_supply` is below `supply_floor` the `15%` burn goes to the
    /// `SecurityEndurancePool` instead. Workers' `70%` is the same either way.
    pub fn settle_epoch_with_legacy_supply_floor(
        &self,
        fees: Amount,
        circulating_supply: Amount,
        supply_floor: Amount,
        endurance_drip: Amount,
    ) -> EpochSettlement {
        self.settle_split(
            FeeSplit::compute_with_legacy_supply_floor(fees, circulating_supply, supply_floor),
            endurance_drip,
        )
    }

    /// Settles an epoch with a pre-computed [`FeeSplit`] (such as
    /// [`FeeSplit::compute_with_supply_line`]) and `endurance_drip`.
    pub fn settle_epoch_with_split(
        &self,
        split: FeeSplit,
        endurance_drip: Amount,
    ) -> EpochSettlement {
        self.settle_split(split, endurance_drip)
    }

    /// Settles an epoch with a pre-computed [`FeeSplit`], `endurance_drip`, and separate
    /// forwarding-pool distribution at `phi_bps` over verified `relay_credits`.
    ///
    /// - When `phi_bps == 0` or no relay has positive √-credit weight, delegates directly to the
    ///   work-only settlement path so inactive epochs are bit-for-bit identical.
    /// - When active and PoNC compute work is present, splits total distributable bits into
    ///   `(forwarding_pool_bits, work_pool_bits)` via [`crate::split_reward_pools`] (hard-capped
    ///   at 50% for forwarding), pays `work_pool_bits` by PoNC compute weight, pays
    ///   `forwarding_pool_bits` by `⌊√credit⌋` weight across relays, and merges relay payouts into
    ///   `settlement.payouts` WITHOUT altering any address's PoNC `work_weight` (relay-only nodes
    ///   carry `work_weight = 0`, so they never gain quorum committee election weight).
    /// - Conserves total distributable bits to the single bit:
    ///   `sum(payouts) == minted_emission + worker_fee_pool + endurance_drip`.
    pub fn settle_split_with_forwarding(
        &self,
        split: FeeSplit,
        endurance_drip: Amount,
        phi_bps: u16,
        relay_credits: &BTreeMap<Address, u128>,
    ) -> EpochSettlement {
        self.settle_split_with_forwarding_breakdown(split, endurance_drip, phi_bps, relay_credits)
            .settlement
    }

    /// Same as [`Self::settle_split_with_forwarding`], also returning the exact work-pool total,
    /// forwarding-pool total, and per-relay payout breakdown.
    pub fn settle_split_with_forwarding_breakdown(
        &self,
        split: FeeSplit,
        endurance_drip: Amount,
        phi_bps: u16,
        relay_credits: &BTreeMap<Address, u128>,
    ) -> ForwardingSettlement {
        let relay_entries: Vec<(Address, u128, u64)> = if phi_bps > 0 {
            relay_credits
                .iter()
                .filter_map(|(&addr, &credit)| {
                    let w = crate::forwarding_pay::forwarding_weight(credit);
                    (w > 0).then_some((addr, credit, w))
                })
                .collect()
        } else {
            Vec::new()
        };
        let total_relay_weight: u128 = relay_entries.iter().map(|&(_, _, w)| u128::from(w)).sum();

        if phi_bps == 0 || total_relay_weight == 0 {
            let settlement = self.settle_split(split, endurance_drip);
            let work_pool_paid = Amount::from_bits(
                settlement
                    .payouts
                    .iter()
                    .map(|(_, amt, _)| amt.bits())
                    .sum(),
            );
            return ForwardingSettlement {
                settlement,
                work_pool_paid,
                forwarding_pool_paid: Amount::ZERO,
                relay_payouts: BTreeMap::new(),
            };
        }

        let effective_weights = self.effective_work_weights();
        let total_work_weight: u128 = effective_weights.iter().map(|&(_, w)| u128::from(w)).sum();
        if total_work_weight == 0 {
            let settlement = self.settle_split(split, endurance_drip);
            return ForwardingSettlement {
                settlement,
                work_pool_paid: Amount::ZERO,
                forwarding_pool_paid: Amount::ZERO,
                relay_payouts: BTreeMap::new(),
            };
        }

        let minted_emission = Self::phase1_epoch_emission(self.epoch);
        let distributable_bits = minted_emission
            .saturating_add(split.worker_reward)
            .saturating_add(endurance_drip)
            .bits();
        let (forwarding_pool_bits, work_pool_bits) =
            crate::forwarding_pay::split_reward_pools(distributable_bits, phi_bps);

        let mut work_allocated: u64 = 0;
        let mut work_payouts: Vec<(Address, Amount, u64)> =
            Vec::with_capacity(effective_weights.len());
        for (addr, w) in effective_weights {
            let share_bits = ((work_pool_bits as u128 * (w as u128)) / total_work_weight) as u64;
            work_allocated += share_bits;
            work_payouts.push((addr, Amount::from_bits(share_bits), w));
        }
        let work_remainder = work_pool_bits.saturating_sub(work_allocated);
        if work_remainder > 0
            && let Some(top) = work_payouts.iter_mut().max_by_key(|(_, _, w)| *w)
        {
            top.1 = top.1.saturating_add(Amount::from_bits(work_remainder));
        }

        let credit_slice: Vec<u128> = relay_entries.iter().map(|&(_, credit, _)| credit).collect();
        let mut raw_fwd_bits =
            crate::forwarding_pay::split_forwarding_pool(forwarding_pool_bits, &credit_slice);
        let fwd_allocated: u64 = raw_fwd_bits.iter().copied().sum();
        let fwd_remainder = forwarding_pool_bits.saturating_sub(fwd_allocated);
        if fwd_remainder > 0
            && let Some((top_idx, _)) = relay_entries
                .iter()
                .enumerate()
                .max_by_key(|&(_, &(_, _, w))| w)
        {
            raw_fwd_bits[top_idx] = raw_fwd_bits[top_idx].saturating_add(fwd_remainder);
        }

        let mut merged: BTreeMap<Address, (Amount, u64)> = BTreeMap::new();
        for (addr, amt, work_w) in work_payouts {
            merged.insert(addr, (amt, work_w));
        }
        let mut relay_payouts: BTreeMap<Address, Amount> = BTreeMap::new();
        for ((addr, _, _), bits) in relay_entries.into_iter().zip(raw_fwd_bits) {
            if bits == 0 {
                continue;
            }
            let fwd_amt = Amount::from_bits(bits);
            relay_payouts.insert(addr, fwd_amt);
            merged
                .entry(addr)
                .and_modify(|(amt, _work_w)| {
                    *amt = amt.saturating_add(fwd_amt);
                })
                .or_insert((fwd_amt, 0));
        }
        let payouts: Vec<(Address, Amount, u64)> = merged
            .into_iter()
            .map(|(addr, (amt, work_w))| (addr, amt, work_w))
            .collect();

        ForwardingSettlement {
            settlement: EpochSettlement {
                epoch: self.epoch,
                minted_emission,
                worker_fee_pool: split.worker_reward,
                endurance_drip,
                endurance_deposited: split.endurance_deposit,
                burned_fees: split.burned,
                payouts,
            },
            work_pool_paid: Amount::from_bits(work_pool_bits),
            forwarding_pool_paid: Amount::from_bits(forwarding_pool_bits),
            relay_payouts,
        }
    }

    fn effective_work_weights(&self) -> Vec<(Address, u64)> {
        // `worker_index` (`BTreeMap<Address, WorkerShareIndex>`) is already keyed in canonical `Address` order!
        // Apply `max_zk_share_bps` work-class quota when both CPU and ZK shares participate so
        // specialized datacenter provers can never crowd consumer `CpuVm` laptops out of committees:
        let raw_cpu_total: u128 = self
            .worker_index
            .values()
            .map(|e| e.cpu_and_relay_weight as u128)
            .sum();
        let raw_zk_total: u128 = self
            .worker_index
            .values()
            .map(|e| e.zk_weight as u128)
            .sum();
        let zk_cap_opt: Option<u128> =
            if self.max_zk_share_bps < 10_000 && raw_cpu_total > 0 && raw_zk_total > 0 {
                let cap = if self.max_zk_share_bps == 0 {
                    0
                } else {
                    raw_cpu_total.saturating_mul(self.max_zk_share_bps as u128)
                        / ((10_000 - self.max_zk_share_bps) as u128)
                };
                (raw_zk_total > cap).then_some(cap)
            } else {
                None
            };

        let zk_top_bonus_addrs: BTreeSet<Address> = match zk_cap_opt {
            Some(cap) if cap > 0 => {
                let sum_scaled: u128 = self
                    .worker_index
                    .values()
                    .map(|entry| (entry.zk_weight as u128).saturating_mul(cap) / raw_zk_total)
                    .sum();
                let rem = cap.saturating_sub(sum_scaled) as usize;
                if rem == 0 {
                    BTreeSet::new()
                } else {
                    let mut candidates: Vec<(u64, Address)> = self
                        .worker_index
                        .iter()
                        .filter(|(_, entry)| entry.zk_weight > 0)
                        .map(|(&addr, entry)| (entry.zk_weight, addr))
                        .collect();
                    candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
                    candidates.into_iter().take(rem).map(|(_, a)| a).collect()
                }
            }
            _ => BTreeSet::new(),
        };

        self.worker_index
            .iter()
            .filter_map(|(&addr, entry)| {
                let eff_zk = match zk_cap_opt {
                    Some(0) => 0,
                    Some(cap) => {
                        let scaled_u128 =
                            (entry.zk_weight as u128).saturating_mul(cap) / raw_zk_total;
                        let scaled = u64::try_from(scaled_u128).unwrap_or(u64::MAX);
                        if zk_top_bonus_addrs.contains(&addr) {
                            scaled.saturating_add(1)
                        } else {
                            scaled
                        }
                    }
                    None => entry.zk_weight,
                };
                let w = entry.cpu_and_relay_weight.saturating_add(eff_zk);
                (w > 0).then_some((addr, w))
            })
            .collect()
    }

    fn settle_split(&self, split: FeeSplit, endurance_drip: Amount) -> EpochSettlement {
        let minted_emission = Self::phase1_epoch_emission(self.epoch);
        let distributable_bits = minted_emission
            .saturating_add(split.worker_reward)
            .saturating_add(endurance_drip)
            .bits();

        let effective_weights = self.effective_work_weights();

        let total_weight: u128 = effective_weights.iter().map(|&(_, w)| w as u128).sum();
        if total_weight == 0 {
            return EpochSettlement {
                epoch: self.epoch,
                minted_emission: Amount::ZERO,
                worker_fee_pool: Amount::ZERO,
                endurance_drip: Amount::ZERO,
                // Nobody to pay: the workers' share of the fees waits in the pool too, so no
                // fee is lost, and so is the drip the caller already took out of the pool for
                // the workers, which goes back in. Otherwise those bits would leave the pool
                // and reach no one, and issued money would no longer equal circulating plus
                // burned plus pooled.
                endurance_deposited: split
                    .endurance_deposit
                    .saturating_add(split.worker_reward)
                    .saturating_add(endurance_drip),
                burned_fees: split.burned,
                payouts: Vec::new(),
            };
        }

        let mut allocated: u64 = 0;
        let mut payouts = Vec::with_capacity(effective_weights.len());
        for (addr, w) in effective_weights {
            let share_bits = ((distributable_bits as u128 * (w as u128)) / total_weight) as u64;
            allocated += share_bits;
            payouts.push((addr, Amount::from_bits(share_bits), w));
        }
        // Assign any integer division remainder bits deterministically to the highest-weight contributor.
        let remainder = distributable_bits.saturating_sub(allocated);
        if remainder > 0
            && let Some(top) = payouts.iter_mut().max_by_key(|(_, _, w)| *w)
        {
            top.1 = top.1.saturating_add(Amount::from_bits(remainder));
        }

        EpochSettlement {
            epoch: self.epoch,
            minted_emission,
            worker_fee_pool: split.worker_reward,
            endurance_drip,
            endurance_deposited: split.endurance_deposit,
            burned_fees: split.burned,
            payouts,
        }
    }
}

// xcr-rename: keep-begin (deprecated aliases for renamed items; docs/NAMING_MIGRATION.md)
#[allow(dead_code, clippy::too_many_arguments)]
impl EpochShareDag {
    #[deprecated(
        since = "0.5.8",
        note = "renamed to `settle_epoch_with_legacy_supply_floor` (docs/NAMING_MIGRATION.md)"
    )]
    #[inline]
    pub fn settle_epoch_with_supply_guard(
        &self,
        fees: Amount,
        circulating_supply: Amount,
        supply_floor: Amount,
        endurance_drip: Amount,
    ) -> EpochSettlement {
        Self::settle_epoch_with_legacy_supply_floor(
            self,
            fees,
            circulating_supply,
            supply_floor,
            endurance_drip,
        )
    }
}
// xcr-rename: keep-end
