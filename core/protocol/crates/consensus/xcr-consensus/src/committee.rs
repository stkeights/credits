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

//! The epoch's committee: how its members are drawn from the work they did, how one entity's
//! weight is capped, and the quorum their votes must reach.

use super::*;
use alloc::vec;
use alloc::vec::Vec;

/// Active validator elected from the sliding-window Epoch Share-DAG (no staking monopoly).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuorumMember {
    pub address: Address,
    pub public_key: PublicKey,
    pub weight: u64,
    pub wan_rtt_ms: u16,
}

/// Default genesis committee size that votes on finality in one epoch (`21` members): with
/// quantum-safe hybrid votes (about 3.4 KB each) a quorum certificate of 21 members still fits
/// one 64 KiB transport packet.
pub const DEFAULT_COMMITTEE_MEMBERS: usize = 21;

/// Maximum committee size supported per epoch (`64` members), matching
/// [`crate::sharding::MIN_SAFE_VALIDATORS_PER_SHARD`] so BFT-safe sharding is reachable.
pub const MAX_COMMITTEE_MEMBERS: usize = 64;

/// Fixed top-K candidate pool bound (`60` epochs × `192` shares = `11,520`) for deterministic
/// `O(N log N)` committee selection.
pub const MAX_ELECTION_CANDIDATES: usize = 11_520;

/// Legacy constant retained as deprecated after deleting the `SR-20` quorum step-down.
#[deprecated(
    since = "0.5.7",
    note = "SR-20 quorum step-down removed; quorum never drops below floor(2W/3)+1"
)]
pub const PROLONGED_SILENCE_START_INTERVALS: u64 = 4_320;

/// Legacy constant retained as deprecated after deleting the `SR-20` quorum step-down.
#[deprecated(
    since = "0.5.7",
    note = "SR-20 quorum step-down removed; quorum never drops below floor(2W/3)+1"
)]
pub const PROLONGED_SILENCE_STEP_INTERVALS: u64 = 360;

/// Legacy constant retained as deprecated after deleting the `SR-20` quorum step-down.
#[deprecated(
    since = "0.5.7",
    note = "SR-20 quorum step-down removed; quorum never drops below floor(2W/3)+1"
)]
pub const MIN_PROLONGED_SILENCE_CPU_SHARES: usize = 64;

/// Maximum validator seats admitted from any single public `/16` IPv4 (including IPv4-mapped
/// IPv6 `::ffff:a.b.c.d`) or `/32` IPv6 routing prefix during committee candidate filtering.
pub const MAX_VALIDATORS_PER_SUBNET: usize = 2;

/// Maximum validator seats admitted with unknown/relayed (`None`) IP addresses during committee
/// candidate filtering so unknown-IP Sybils can never capture a BFT quorum.
pub const MAX_UNKNOWN_IP_VALIDATORS: usize = 2;

/// Canonical routing-prefix bucket used to cap single-datacenter cloud VM concentration while
/// exempting only local loopback addresses. Unspecified addresses (`0.0.0.0`, `[::]`) are placed
/// in a dedicated capped bucket ([`Self::Unspecified`]) rather than uncapped [`Self::Loopback`]
/// (`HIGH-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum IpSubnetBucket {
    Loopback,
    Unspecified,
    V4Slash16([u8; 2]),
    V6Slash32([u8; 4]),
}

impl IpSubnetBucket {
    /// Classifies `ip` into its subnet diversity bucket:
    /// - Loopback (`127.0.0.0/8`, `[::1]`) maps to [`Self::Loopback`] so local multi-node test
    ///   setups never throttle.
    /// - Unspecified (`0.0.0.0`, `[::]`) maps to [`Self::Unspecified`] (`HIGH-04`) so spoofed or
    ///   unbound listener addresses NEVER bypass subnet caps as uncapped `Loopback`.
    /// - IPv4 `a.b.c.d` and IPv4-mapped IPv6 `::ffff:a.b.c.d` (`ip.to_canonical()`) both map to
    ///   [`Self::V4Slash16([a, b])`] so dual-stack cloud hosts cannot double their seat quota.
    /// - All other IPv6 addresses map to [`Self::V6Slash32`] (first 32 bits, big-endian, matching
    ///   RIR ISP/cloud allocation granularity so a single `/32` cloud block cannot farm `/48`s).
    pub fn of_ip(ip: core::net::IpAddr) -> Self {
        let canonical = ip.to_canonical();
        if canonical.is_loopback() {
            return Self::Loopback;
        }
        if canonical.is_unspecified() {
            return Self::Unspecified;
        }
        match canonical {
            core::net::IpAddr::V4(v4) => {
                let octets = v4.octets();
                Self::V4Slash16([octets[0], octets[1]])
            }
            core::net::IpAddr::V6(v6) => {
                let octets = v6.octets();
                Self::V6Slash32([octets[0], octets[1], octets[2], octets[3]])
            }
        }
    }
}

/// Equalizes every candidate with `weight >= min_weight.max(1)` to `weight = 1` during the
/// initial launch window (`epoch.0 < launch_equal_seat_epochs`), giving every distinct
/// PoNC-verified worker one equal lottery ticket and one equal voting seat while leaving epoch
/// mining rewards untouched.
///
/// **Sybil cap:** Callers MUST gate candidates by verified PoNC difficulty (e.g.
/// [`crate::MAINNET_GENESIS_CPU_ZERO_BITS`] = 13) and subnet diversity
/// ([`filter_candidates_by_subnet_cap`]); candidates below `min_weight` are zeroed out during the
/// launch window so dust identities cannot dilute equal seats.
pub fn equalize_launch_hour_weights_with_floor(
    epoch: EpochId,
    launch_equal_seat_epochs: u64,
    min_weight: u64,
    candidates: &mut [QuorumMember],
) {
    let floor = min_weight.max(1);
    if epoch.0 < launch_equal_seat_epochs {
        for m in candidates.iter_mut() {
            if m.weight >= floor {
                m.weight = 1;
            } else {
                m.weight = 0;
            }
        }
    }
}

/// Equalizes every positive-weight candidate to `weight = 1` during the initial launch window
/// (`epoch.0 < launch_equal_seat_epochs`), delegating to
/// [`equalize_launch_hour_weights_with_floor`] with `min_weight = 1`.
///
/// **Sybil cap:** See [`equalize_launch_hour_weights_with_floor`].
pub fn equalize_launch_hour_weights(
    epoch: EpochId,
    launch_equal_seat_epochs: u64,
    candidates: &mut [QuorumMember],
) {
    equalize_launch_hour_weights_with_floor(epoch, launch_equal_seat_epochs, 1, candidates);
}

/// Filters committee candidates by public `/16` IPv4 and `/32` IPv6 subnet diversity:
/// - Orders candidates deterministically by `(member.weight DESC, member.address ASC)` before
///   counting per-subnet admissions, then restores deterministic `address ASC` order.
/// - Admits all [`IpSubnetBucket::Loopback`] entries without limit (local test networks), caps
///   `None` (unknown/relayed IP) seats at [`MAX_UNKNOWN_IP_VALIDATORS`]` .min(max_per_subnet.max(1))`
///   so unknown-IP Sybils cannot capture a BFT quorum, and admits at most `max_per_subnet.max(1)`
///   entries per [`IpSubnetBucket::V4Slash16`] or [`IpSubnetBucket::V6Slash32`] bucket.
/// - If `candidates.len() >= 3` and strict subnet capping would leave fewer than `3` candidates,
///   admits overflow candidates in rank order up to `3` total seats so a small single-LAN
///   bootstrap never stalls below the 3-member BFT minimum.
pub fn filter_candidates_by_subnet_cap(
    mut candidates: Vec<(QuorumMember, Option<core::net::IpAddr>)>,
    max_per_subnet: usize,
) -> Vec<QuorumMember> {
    let cap = max_per_subnet.max(1);
    let unknown_cap = MAX_UNKNOWN_IP_VALIDATORS.min(cap);
    let total_candidates = candidates.len();
    candidates.sort_by(|(a, _), (b, _)| {
        b.weight
            .cmp(&a.weight)
            .then_with(|| a.address.cmp(&b.address))
    });
    let mut bucket_counts: BTreeMap<IpSubnetBucket, usize> = BTreeMap::new();
    let mut unknown_ip_count = 0usize;
    let mut admitted: Vec<QuorumMember> = Vec::with_capacity(total_candidates);
    let mut overflow: Vec<QuorumMember> = Vec::new();
    for (member, maybe_ip) in candidates {
        match maybe_ip.map(IpSubnetBucket::of_ip) {
            Some(IpSubnetBucket::Loopback) => {
                admitted.push(member);
            }
            None | Some(IpSubnetBucket::Unspecified) => {
                if unknown_ip_count < unknown_cap {
                    unknown_ip_count += 1;
                    admitted.push(member);
                } else {
                    overflow.push(member);
                }
            }
            Some(bucket) => {
                let count = bucket_counts.entry(bucket).or_insert(0);
                if *count < cap {
                    *count += 1;
                    admitted.push(member);
                } else {
                    overflow.push(member);
                }
            }
        }
    }
    if total_candidates >= 3 && admitted.len() < 3 {
        let needed = 3 - admitted.len();
        admitted.extend(overflow.into_iter().take(needed));
    }
    admitted.sort_by_key(|m| m.address);
    admitted
}

/// Compact 1-indexed Fenwick tree (Binary Indexed Tree) over `u128` weights for `O(log N)`
/// deterministic weighted sampling without replacement (no `Vec::remove` `O(kN)` `memmove`).
struct WeightFenwick {
    tree: Vec<u128>,
    highest_bit: usize,
}

impl WeightFenwick {
    fn new(weights: &[u64]) -> Self {
        let n = weights.len();
        let mut tree = vec![0u128; n + 1];
        for (i, &w) in weights.iter().enumerate() {
            let idx = i + 1;
            tree[idx] += u128::from(w);
            let parent = idx + idx.isolate_lowest_one();
            if parent <= n {
                tree[parent] += tree[idx];
            }
        }
        let highest_bit = if n == 0 {
            0
        } else {
            1usize << (usize::BITS - 1 - n.leading_zeros())
        };
        Self { tree, highest_bit }
    }

    fn sub(&mut self, index: usize, delta: u128) {
        let n = self.tree.len() - 1;
        let mut idx = index + 1;
        while idx <= n {
            self.tree[idx] = self.tree[idx].saturating_sub(delta);
            idx += idx.isolate_lowest_one();
        }
    }

    /// Returns the smallest 0-based index `i` whose prefix sum `sum(0..=i) > target`.
    fn find_by_prefix(&self, mut target: u128) -> usize {
        let n = self.tree.len() - 1;
        let mut idx = 0usize;
        let mut bit = self.highest_bit;
        while bit > 0 {
            let next = idx + bit;
            if next <= n && self.tree[next] <= target {
                target -= self.tree[next];
                idx = next;
            }
            bit >>= 1;
        }
        idx.min(n - 1)
    }
}

/// Draws up to `max_members` of `candidates` without replacement, each draw in proportion to
/// weight, deterministically from `seed`. Bounds input to the top [`MAX_ELECTION_CANDIDATES`] by
/// `(weight DESC, address ASC)` via `select_nth_unstable_by` and uses a Fenwick tree for
/// `O(N log N)` total work with zero `Vec::remove` shifts. Integer arithmetic only.
fn draw_committee(
    mut candidates: Vec<QuorumMember>,
    epoch: EpochId,
    seed: &Hash32,
    max_members: usize,
) -> Vec<QuorumMember> {
    if candidates.len() <= max_members {
        return candidates;
    }
    if candidates.len() > MAX_ELECTION_CANDIDATES {
        candidates.select_nth_unstable_by(MAX_ELECTION_CANDIDATES - 1, |a, b| {
            b.weight
                .cmp(&a.weight)
                .then_with(|| a.address.cmp(&b.address))
        });
        candidates.truncate(MAX_ELECTION_CANDIDATES);
    }
    candidates.sort_by_key(|m| m.address);
    let weights: Vec<u64> = candidates.iter().map(|m| m.weight).collect();
    let mut remaining: u128 = weights.iter().map(|&w| u128::from(w)).sum();
    let mut fenwick = WeightFenwick::new(&weights);
    let mut slots: Vec<Option<QuorumMember>> = candidates.into_iter().map(Some).collect();
    let mut chosen = Vec::with_capacity(max_members);
    for round in 0..max_members as u32 {
        if remaining == 0 {
            break;
        }
        let h = domain_hash(
            "XCR.CONSENSUS.COMMITTEE_LOTTERY.V1",
            &[
                seed.as_bytes(),
                &epoch.0.to_le_bytes(),
                &round.to_le_bytes(),
            ],
        );
        let draw = u128::from_le_bytes(h.as_bytes()[..16].try_into().expect("16 bytes"));
        let target = draw % remaining;
        let pick = fenwick.find_by_prefix(target);
        if let Some(member) = slots[pick].take() {
            let w = u128::from(member.weight);
            fenwick.sub(pick, w);
            remaining -= w;
            chosen.push(member);
        }
    }
    chosen
}

/// Enforces the BFT single-entity voting weight cap (`<= total / 3`, and strictly `3 * cap < total`
/// when `>= 4` members serve so no single entity can unilaterally finalize or stall quorum) via
/// deterministic integer water-filling binary search.
pub(crate) fn cap_single_entity_weights(members: &mut [QuorumMember]) {
    let n = members.len();
    if n < 3 {
        return;
    }
    let max_raw = members.iter().map(|m| m.weight).max().unwrap_or(0);
    if max_raw <= 1 {
        return;
    }
    let satisfies = |cap: u64| -> bool {
        let sum: u128 = members.iter().map(|m| m.weight.min(cap) as u128).sum();
        let triple = (cap as u128) * 3;
        if n >= 4 { sum > triple } else { sum >= triple }
    };
    if satisfies(max_raw) {
        return;
    }
    let mut lo = 1u64;
    let mut hi = max_raw;
    while lo < hi {
        let mid = lo + (hi - lo).div_ceil(2);
        if satisfies(mid) {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    for m in members.iter_mut() {
        if m.weight > lo {
            m.weight = lo;
        }
    }
}

/// Meritocratic BFT signing committee for a given epoch.
#[derive(Clone, Debug)]
pub struct QuorumCommittee {
    pub epoch: EpochId,
    members: Vec<QuorumMember>,
    total_weight: u64,
    total_weight_u128: u128,
    quorum_latency_ms: u16,
    /// Hybrid (Schnorr + ML-DSA-65) validators' key bundles, needed to verify their votes.
    /// Only bundles matching a member's committed key are kept.
    key_bundles: BTreeMap<Address, HybridKeyBundle>,
    /// Hybrid (Schnorr + ML-DSA-87) validators' key bundles (`[E-04]`).
    key_bundles_87: BTreeMap<Address, xcr_crypto::HybridKeyBundle87>,
}

impl QuorumCommittee {
    pub fn new(epoch: EpochId, mut members: Vec<QuorumMember>) -> Self {
        members.retain(|m| m.weight > 0);
        members.sort_by_key(|a| a.address);
        members.dedup_by(|b, a| {
            if a.address == b.address {
                a.weight = a.weight.saturating_add(b.weight);
                true
            } else {
                false
            }
        });
        let mut total_weight_u128: u128 = members.iter().map(|m| u128::from(m.weight)).sum();
        while total_weight_u128 > u128::from(u64::MAX) {
            let mut all_one = true;
            for m in &mut members {
                m.weight = (m.weight >> 1).max(1);
                if m.weight > 1 {
                    all_one = false;
                }
            }
            total_weight_u128 = members.iter().map(|m| u128::from(m.weight)).sum();
            if all_one {
                break;
            }
        }
        let total_weight = u64::try_from(total_weight_u128).unwrap_or(u64::MAX);
        let threshold_u128 = (total_weight_u128 * 2) / 3 + 1;
        let quorum_latency_ms = if members.is_empty() {
            0
        } else {
            let mut by_rtt: Vec<(u16, u64)> =
                members.iter().map(|m| (m.wan_rtt_ms, m.weight)).collect();
            by_rtt.sort_unstable_by_key(|&(rtt, _)| rtt);
            let mut acc = 0u128;
            let mut lat = 0u16;
            for (rtt, weight) in by_rtt {
                acc = acc.saturating_add(u128::from(weight));
                if acc >= threshold_u128 {
                    lat = rtt;
                    break;
                }
            }
            lat
        };
        Self {
            epoch,
            members,
            total_weight,
            total_weight_u128,
            quorum_latency_ms,
            key_bundles: BTreeMap::new(),
            key_bundles_87: BTreeMap::new(),
        }
    }

    /// Strictly validates and constructs a [`QuorumCommittee`] from untrusted wire seats
    /// (`CONS-06`): rejects empty committees, zero-weight seats, duplicate addresses, public-key
    /// address mismatches, or total weight overflowing `u64::MAX`.
    pub fn try_new(epoch: EpochId, mut members: Vec<QuorumMember>) -> Option<Self> {
        if members.is_empty() {
            return None;
        }
        let mut total_u128 = 0u128;
        for m in &members {
            if m.weight == 0 || m.public_key.to_address() != m.address {
                return None;
            }
            total_u128 = total_u128.checked_add(u128::from(m.weight))?;
        }
        if total_u128 > u128::from(u64::MAX) {
            return None;
        }
        members.sort_by_key(|a| a.address);
        if members.windows(2).any(|w| w[0].address == w[1].address) {
            return None;
        }
        Some(Self::new(epoch, members))
    }

    /// Records a hybrid validator's key bundle if it belongs to a member of this committee
    /// (it must hash to that member's committed key). Returns `true` if newly recorded.
    pub fn attach_key_bundle(&mut self, bundle: &HybridKeyBundle) -> bool {
        let pk = PublicKey {
            scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
            merkle_root: bundle.commitment(),
        };
        let addr = pk.to_address();
        if self.key_bundles.contains_key(&addr)
            || !self.get_member(&addr).is_some_and(|m| m.public_key == pk)
        {
            return false;
        }
        self.key_bundles.insert(addr, bundle.clone());
        true
    }

    /// The key bundle recorded for member `addr`, if any.
    pub fn key_bundle(&self, addr: &Address) -> Option<&HybridKeyBundle> {
        self.key_bundles.get(addr)
    }

    /// Records a Hybrid ML-DSA-87 validator's key bundle if it belongs to a member of this
    /// committee (`[E-04]`). Returns `true` if newly recorded.
    pub fn attach_key_bundle87(&mut self, bundle: &xcr_crypto::HybridKeyBundle87) -> bool {
        let pk = PublicKey {
            scheme: SignatureScheme::HybridMlDsa87,
            merkle_root: bundle.commitment(),
        };
        let addr = pk.to_address();
        if self.key_bundles_87.contains_key(&addr)
            || !self.get_member(&addr).is_some_and(|m| m.public_key == pk)
        {
            return false;
        }
        self.key_bundles_87.insert(addr, bundle.clone());
        true
    }

    /// The Hybrid ML-DSA-87 key bundle recorded for member `addr`, if any (`[E-04]`).
    pub fn key_bundle87(&self, addr: &Address) -> Option<&xcr_crypto::HybridKeyBundle87> {
        self.key_bundles_87.get(addr)
    }

    /// Returns `true` iff `scheme` is a supported post-quantum validator BFT signature suite
    /// (`ML-DSA-65 Hybrid`, `ML-DSA-87 Hybrid`, `SLH-DSA-128s/f`, or post-lattice `SLH-DSA-256s`
    /// `0x07`) (`[E-04]`).
    #[inline]
    pub const fn is_post_quantum_validator_scheme(scheme: SignatureScheme) -> bool {
        matches!(
            scheme,
            SignatureScheme::HybridSchnorr25519MlDsa65
                | SignatureScheme::HybridMlDsa87
                | SignatureScheme::SlhDsa
                | SignatureScheme::SlhDsa256s
        )
    }

    /// Hybrid members whose key bundle hasn't been recorded yet (their votes can't be checked).
    pub fn members_missing_key_bundles(&self) -> Vec<Address> {
        self.members
            .iter()
            .filter(|m| {
                m.public_key.scheme == SignatureScheme::HybridSchnorr25519MlDsa65
                    && !self.key_bundles.contains_key(&m.address)
            })
            .map(|m| m.address)
            .collect()
    }

    /// Elects the next epoch's committee from a finalized PoNC `EpochSettlement`, seeding the
    /// lottery from the settlement itself. Live nodes use [`Self::elect_by_weighted_lottery`]
    /// with the epoch seed; this form serves simulations and the single-node daemon.
    pub fn elect_from_settlement(
        next_epoch: EpochId,
        settlement: &EpochSettlement,
        directory: &[(Address, PublicKey, u16)],
    ) -> Self {
        let mut payout_bytes = Vec::with_capacity(settlement.payouts.len() * 40);
        for (addr, _, weight) in &settlement.payouts {
            payout_bytes.extend_from_slice(addr.as_bytes());
            payout_bytes.extend_from_slice(&weight.to_le_bytes());
        }
        let seed = domain_hash(
            "XCR.CONSENSUS.SETTLEMENT_SEED.V1",
            &[&settlement.epoch.0.to_le_bytes(), &payout_bytes],
        );
        Self::elect_by_weighted_lottery(next_epoch, settlement, directory, &seed)
    }

    /// Elects the next epoch's committee directly from an [`EpochShareDag`], drawing up to
    /// [`MAX_COMMITTEE_MEMBERS`] weighted by verified work, and enforcing the `<= 1/3`
    /// single-entity BFT weight cap.
    pub fn elect_from_shares(
        next_epoch: EpochId,
        dag: &EpochShareDag,
        directory: &[(Address, PublicKey, u16)],
    ) -> Self {
        let mut settlement = dag.settle_epoch(Amount::ZERO);
        settlement.payouts.retain(|(_, _, w)| *w > 0);
        let mut payout_bytes = Vec::with_capacity(settlement.payouts.len() * 40);
        for (addr, _, weight) in &settlement.payouts {
            payout_bytes.extend_from_slice(addr.as_bytes());
            payout_bytes.extend_from_slice(&weight.to_le_bytes());
        }
        let seed = domain_hash(
            "XCR.CONSENSUS.SHARES_SEED.V1",
            &[
                &dag.epoch.0.to_le_bytes(),
                dag.epoch_seed.as_bytes(),
                &payout_bytes,
            ],
        );
        Self::elect_by_weighted_lottery_capped(
            next_epoch,
            &settlement,
            directory,
            &seed,
            MAX_COMMITTEE_MEMBERS,
        )
    }

    /// Elects the next epoch's committee: every miner in the settlement that has a known
    /// validator key is a candidate. With at most [`MAX_COMMITTEE_MEMBERS`] candidates all of
    /// them serve; otherwise [`MAX_COMMITTEE_MEMBERS`] are drawn without replacement, each draw
    /// in proportion to verified work, from `seed` (the epoch seed, known to every node and fixed
    /// before the epoch's shares are mined). Anyone can be drawn; heavier miners more often.
    ///
    /// The cap keeps quorum certificates of quantum-safe (hybrid) votes within one transport
    /// packet (`docs/QUANTUM_READINESS.md` item 7). Mining rewards are unaffected: they still go to
    /// every miner in the settlement.
    ///
    /// When `>= 3` members serve, any single machine's *voting* weight is capped at `<= 1/3` of
    /// the committee (`others_sum / 2`), so no one rig can finalize alone or stall the quorum.
    pub fn elect_by_weighted_lottery(
        next_epoch: EpochId,
        settlement: &EpochSettlement,
        directory: &[(Address, PublicKey, u16)],
        seed: &Hash32,
    ) -> Self {
        Self::elect_by_weighted_lottery_capped(
            next_epoch,
            settlement,
            directory,
            seed,
            MAX_COMMITTEE_MEMBERS,
        )
    }

    /// Builds the positive-weight candidate list from a finalized [`EpochSettlement`] and known
    /// validator `directory` without modifying `settlement.payouts`.
    pub fn candidates_from_settlement(
        settlement: &EpochSettlement,
        directory: &[(Address, PublicKey, u16)],
    ) -> Vec<QuorumMember> {
        let mut candidates = Vec::with_capacity(settlement.payouts.len());
        let is_strictly_sorted = directory.windows(2).all(|w| w[0].0 < w[1].0);
        if is_strictly_sorted {
            for (addr, _reward, weight) in &settlement.payouts {
                if *weight == 0 {
                    continue;
                }
                if let Ok(idx) = directory.binary_search_by(|(a, _, _)| a.cmp(addr)) {
                    let (_, pk, rtt_ms) = directory[idx];
                    candidates.push(QuorumMember {
                        address: *addr,
                        public_key: pk,
                        weight: *weight,
                        wan_rtt_ms: rtt_ms,
                    });
                }
            }
        } else {
            let mut dir_map: BTreeMap<Address, (PublicKey, u16)> = BTreeMap::new();
            for &(addr, pk, rtt_ms) in directory {
                dir_map.entry(addr).or_insert((pk, rtt_ms));
            }
            for (addr, _reward, weight) in &settlement.payouts {
                if *weight == 0 {
                    continue;
                }
                if let Some(&(pk, rtt_ms)) = dir_map.get(addr) {
                    candidates.push(QuorumMember {
                        address: *addr,
                        public_key: pk,
                        weight: *weight,
                        wan_rtt_ms: rtt_ms,
                    });
                }
            }
        }
        candidates
    }

    /// Elects up to `max_members` from pre-filtered/pre-weighted `candidates` by deterministic
    /// weighted lottery and enforces the single-entity `< 1/3` BFT voting weight cap.
    ///
    /// Deduplicates candidates by `address` (merging weights) BEFORE lottery drawing and single-
    /// entity capping so duplicate entries can never win multiple seats or bypass the `< 1/3`
    /// cap (`LOW-03`).
    pub fn elect_candidates_by_weighted_lottery_capped(
        next_epoch: EpochId,
        mut candidates: Vec<QuorumMember>,
        seed: &Hash32,
        max_members: usize,
    ) -> Self {
        candidates.retain(|m| m.weight > 0);
        candidates.sort_by_key(|m| m.address);
        candidates.dedup_by(|b, a| {
            if a.address == b.address {
                a.weight = a.weight.saturating_add(b.weight);
                true
            } else {
                false
            }
        });
        let mut members = draw_committee(candidates, next_epoch, seed, max_members.max(1));
        cap_single_entity_weights(&mut members);
        Self::new(next_epoch, members)
    }

    /// [`Self::elect_by_weighted_lottery`] with the committee cap taken from the rules in force
    /// (`ProtocolRules::max_committee_members`) instead of the genesis value.
    pub fn elect_by_weighted_lottery_capped(
        next_epoch: EpochId,
        settlement: &EpochSettlement,
        directory: &[(Address, PublicKey, u16)],
        seed: &Hash32,
        max_members: usize,
    ) -> Self {
        let candidates = Self::candidates_from_settlement(settlement, directory);
        Self::elect_candidates_by_weighted_lottery_capped(next_epoch, candidates, seed, max_members)
    }

    /// Staggered 3-cohort committee election from pre-filtered/pre-weighted `all_candidates` with
    /// PoNC warmup filtering (`docs/SELF_REGULATION.md` §2.2 `SR-03`, `docs/CONSENSUS_PONC.md` §4.2.2).
    pub fn elect_candidates_with_cohort_and_warmup(
        next_epoch: EpochId,
        mut all_candidates: Vec<QuorumMember>,
        seed: &Hash32,
        max_members: usize,
        prev_committee: Option<&QuorumCommittee>,
        proven_miners: Option<&BTreeSet<Address>>,
    ) -> Self {
        let cap = max_members.max(1);
        all_candidates.retain(|m| m.weight > 0);
        // Deduplicate candidates by `address` (merging weights) BEFORE warmup filtering, cohort
        // retention, lottery drawing, and `< 1/3` capping so a single validator can never occupy
        // multiple cohort slots or bypass the single-entity weight cap.
        all_candidates.sort_by_key(|m| m.address);
        all_candidates.dedup_by(|b, a| {
            if a.address == b.address {
                a.weight = a.weight.saturating_add(b.weight);
                true
            } else {
                false
            }
        });

        let candidates = if let Some(proven) = proven_miners {
            let warm: Vec<QuorumMember> = all_candidates
                .iter()
                .filter(|m| proven.contains(&m.address))
                .cloned()
                .collect();
            if warm.len() >= cap.min(all_candidates.len()) && !warm.is_empty() {
                warm
            } else {
                all_candidates
            }
        } else {
            all_candidates
        };

        let keep_limit = (cap * 2) / 3;
        let mut selected = Vec::with_capacity(cap);
        let mut pool = candidates;

        if keep_limit > 0
            && pool.len() > cap
            && let Some(prev) = prev_committee
        {
            let prev_addrs: BTreeSet<Address> = prev.members().iter().map(|m| m.address).collect();
            let raw_pool_weight: u128 = pool.iter().map(|m| u128::from(m.weight)).sum();
            let per_miner_cap = (raw_pool_weight / 3).max(1);
            let total_pool_weight: u128 = pool
                .iter()
                .map(|m| u128::from(m.weight).min(per_miner_cap))
                .sum();
            // Require retained incumbents to hold at least 1/4 of the average candidate weight
            // (with each miner's contribution capped at 1/3 of the pool) so >4*cap equal miners
            // retain cohort stability while 1-dust-share Sybil incumbents cannot cling to seats.
            let min_incumbent_weight: u128 =
                (total_pool_weight / (u128::from(pool.len() as u64) * 4)).max(1);
            let mut eligible_incumbents: Vec<QuorumMember> = Vec::new();
            let mut challengers: Vec<QuorumMember> = Vec::with_capacity(pool.len());
            for m in pool {
                if prev_addrs.contains(&m.address) && u128::from(m.weight) >= min_incumbent_weight {
                    eligible_incumbents.push(m);
                } else {
                    challengers.push(m);
                }
            }
            let cohort_seed = domain_hash(
                "XCR.CONSENSUS.COHORT_ROTATION.V1",
                &[seed.as_bytes(), &next_epoch.0.to_le_bytes()],
            );
            let retained = draw_committee(
                eligible_incumbents.clone(),
                next_epoch,
                &cohort_seed,
                keep_limit,
            );
            let retained_addrs: BTreeSet<Address> = retained.iter().map(|m| m.address).collect();
            selected.extend(retained);
            for m in eligible_incumbents {
                if !retained_addrs.contains(&m.address) {
                    challengers.push(m);
                }
            }
            pool = challengers;
        }

        let need = cap.saturating_sub(selected.len());
        if need > 0 && !pool.is_empty() {
            selected.extend(draw_committee(pool, next_epoch, seed, need));
        }
        cap_single_entity_weights(&mut selected);
        Self::new(next_epoch, selected)
    }

    /// Staggered 3-cohort committee election with PoNC warmup filtering
    /// (`docs/SELF_REGULATION.md` §2.2 `SR-03`, `docs/CONSENSUS_PONC.md` §4.2.2):
    /// 1. Prefers candidates in `proven_miners` (miners who already completed prior sealed work)
    ///    whenever at least `max_members` such miners participate in `settlement`, filtering out
    ///    single-epoch launch-day curiosity churn while gracefully falling back on small meshes.
    /// 2. Retains up to `2 * max_members / 3` (`14` of `21`) active incumbents from
    ///    `prev_committee` who also mined in `settlement`, guaranteeing `> 33.3%` adjacent-epoch
    ///    committee overlap while rotating `1/3` of seats every epoch via a deterministic hash.
    /// 3. Draws the remaining seats without replacement proportional to verified PoNC weight and
    ///    enforces the `< 1/3` single-entity BFT weight cap.
    pub fn elect_with_cohort_and_warmup(
        next_epoch: EpochId,
        settlement: &EpochSettlement,
        directory: &[(Address, PublicKey, u16)],
        seed: &Hash32,
        max_members: usize,
        prev_committee: Option<&QuorumCommittee>,
        proven_miners: Option<&BTreeSet<Address>>,
    ) -> Self {
        let all_candidates = Self::candidates_from_settlement(settlement, directory);
        Self::elect_candidates_with_cohort_and_warmup(
            next_epoch,
            all_candidates,
            seed,
            max_members,
            prev_committee,
            proven_miners,
        )
    }

    #[inline]
    pub fn members(&self) -> &[QuorumMember] {
        &self.members
    }

    #[inline]
    pub fn get_member(&self, addr: &Address) -> Option<&QuorumMember> {
        let mut idx = self
            .members
            .binary_search_by(|m| m.address.cmp(addr))
            .ok()?;
        while idx > 0 && self.members[idx - 1].address == *addr {
            idx -= 1;
        }
        Some(&self.members[idx])
    }

    #[inline]
    pub const fn total_weight(&self) -> u64 {
        self.total_weight
    }

    /// Byzantine fault-tolerant quorum threshold in `u128`: `floor(2 * W / 3) + 1`.
    #[inline]
    pub const fn quorum_threshold_u128(&self) -> u128 {
        (self.total_weight_u128 * 2) / 3 + 1
    }

    /// Byzantine fault-tolerant quorum threshold: `floor(2 * W / 3) + 1`, computed in `u128`
    /// so large weights `> u64::MAX / 2` never saturate early to `1/3` (`CONS-06`).
    #[inline]
    pub const fn quorum_threshold(&self) -> u64 {
        let q = self.quorum_threshold_u128();
        if q > u64::MAX as u128 {
            u64::MAX
        } else {
            q as u64
        }
    }

    /// Optimistic 1-RTT fast-finality threshold in `u128` (`C-01`): `floor(5 * W / 6) + 1`.
    #[inline]
    pub const fn optimistic_quorum_threshold_u128(&self) -> u128 {
        (self.total_weight_u128 * 5) / 6 + 1
    }

    /// Optimistic 1-RTT fast-finality threshold (`C-01`): `floor(5 * W / 6) + 1`, computed in
    /// `u128` so large weights never overflow.
    #[inline]
    pub const fn optimistic_quorum_threshold(&self) -> u64 {
        let q = self.optimistic_quorum_threshold_u128();
        if q > u64::MAX as u128 {
            u64::MAX
        } else {
            q as u64
        }
    }

    /// Returns the precomputed 1-RTT WAN latency (in ms) when cumulative vote weight reaches `2f + 1`.
    #[inline]
    pub const fn fast_path_quorum_latency_ms(&self) -> u16 {
        self.quorum_latency_ms
    }

    /// Strict BFT safety: quorum never drops below `floor(2W/3)+1`; prolonged outages recover via
    /// `C-03` inactivity leak or social checkpoint.
    ///
    /// The legacy `SR-20` time-based quorum step-down has been removed so two conflicting forks
    /// can never be certified during an extended network partition.
    pub fn quorum_threshold_after_silence(
        &self,
        _silent_intervals: u64,
        _verified_cpu_shares: usize,
    ) -> u64 {
        self.quorum_threshold()
    }
}

// ---------------------------------------------------------------------------------------------- //
// C-02: Secret Post-Quantum Hash-Chain VRF Sortition                                             //
// ---------------------------------------------------------------------------------------------- //

/// Default length of a validator's SHA3-256 hash chain for `C-02` PQ VRF sortition.
pub const VRF_CHAIN_LEN: u32 = 256;

/// Derives the public VRF anchor `A = H^chain_len(seed)` via iterated SHA3-256 (`C-02`).
pub fn vrf_anchor_from_seed(seed: &[u8; 32], chain_len: u32) -> [u8; 32] {
    let mut cur = *seed;
    for _ in 0..chain_len {
        cur = xcr_crypto::sha3_256(&cur);
    }
    cur
}

/// Computes the secret reveal `s_slot = H^(chain_len - slot)(seed)` for `slot <= chain_len` (`C-02`).
pub fn vrf_reveal_for_slot(seed: &[u8; 32], chain_len: u32, slot: u32) -> Option<[u8; 32]> {
    let steps = chain_len.checked_sub(slot)?;
    Some(vrf_anchor_from_seed(seed, steps))
}

/// Verifies that `H^slot(reveal) == anchor` in constant time (`C-02`).
/// Rejects `slot == 0` and `slot > VRF_CHAIN_LEN`.
pub fn vrf_verify_reveal(anchor: &[u8; 32], reveal: &[u8; 32], slot: u32) -> bool {
    if slot == 0 || slot > VRF_CHAIN_LEN {
        return false;
    }
    let computed = vrf_anchor_from_seed(reveal, slot);
    xcr_crypto::ct_eq_slice(&computed, anchor)
}

/// Incremental `O(slot - prev_slot)` verification: checks `prev_slot < slot <= VRF_CHAIN_LEN`,
/// `slot - prev_slot <= VRF_CHAIN_LEN`, and `H^(slot - prev_slot)(reveal) == prev_reveal` in
/// constant time (`C-02`).
pub fn vrf_verify_step(
    prev_reveal: &[u8; 32],
    prev_slot: u32,
    reveal: &[u8; 32],
    slot: u32,
) -> bool {
    if slot <= prev_slot || slot > VRF_CHAIN_LEN || (slot - prev_slot) > VRF_CHAIN_LEN {
        return false;
    }
    let delta = slot - prev_slot;
    let computed = vrf_anchor_from_seed(reveal, delta);
    xcr_crypto::ct_eq_slice(&computed, prev_reveal)
}

/// Computes the VRF sortition output `SHA3-256("XCR-VRF-v1" || beacon || share_id || reveal)` (`C-02`).
pub fn vrf_output(beacon: &Hash32, share_id: &Hash32, reveal: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 10 + 32 + 32 + 32];
    buf[..10].copy_from_slice(b"XCR-VRF-v1");
    buf[10..42].copy_from_slice(beacon.as_bytes());
    buf[42..74].copy_from_slice(share_id.as_bytes());
    buf[74..106].copy_from_slice(reveal);
    xcr_crypto::sha3_256(&buf)
}

/// Exact integer `256`-bit check for `y_top128 * total_weight < target_committee * weight * 2^128`
/// (`C-02`). Uses zero floating-point arithmetic and never overflows.
pub fn vrf_is_selected(
    output: &[u8; 32],
    weight: u128,
    total_weight: u128,
    target_committee: u32,
) -> bool {
    if weight == 0 || total_weight == 0 || target_committee == 0 {
        return false;
    }
    let Some(rhs_hi) = u128::from(target_committee).checked_mul(weight) else {
        // `target_committee * weight >= 2^128` => `rhs >= 2^256 > y_top128 * total_weight`.
        return true;
    };
    let y_top128 = u128::from_be_bytes(output[..16].try_into().expect("16 bytes"));
    let mask = 0xffff_ffff_ffff_ffffu128;
    let a_lo = y_top128 & mask;
    let a_hi = y_top128 >> 64;
    let b_lo = total_weight & mask;
    let b_hi = total_weight >> 64;
    let ll = a_lo * b_lo;
    let lh = a_lo * b_hi;
    let hl = a_hi * b_lo;
    let hh = a_hi * b_hi;
    let (mid, carry1) = lh.overflowing_add(hl);
    let (_lo, carry2) = ll.overflowing_add(mid << 64);
    let lhs_hi = hh + (mid >> 64) + ((carry1 as u128) << 64) + (carry2 as u128);
    // Since `rhs = (rhs_hi, 0)`, `(lhs_hi, lhs_lo) < (rhs_hi, 0)` iff `lhs_hi < rhs_hi`.
    lhs_hi < rhs_hi
}

#[cfg(test)]
#[allow(deprecated)]
mod prolonged_silence_tests {
    use super::*;

    fn sample_committee(weights: &[u64]) -> QuorumCommittee {
        let members = weights
            .iter()
            .enumerate()
            .map(|(i, &weight)| {
                let kp = Keypair::from_seed(SignatureScheme::Ed25519, [(i as u8) + 1; 32]);
                QuorumMember {
                    address: kp.address(),
                    public_key: kp.public_key(),
                    weight,
                    wan_rtt_ms: 50,
                }
            })
            .collect();
        QuorumCommittee::new(EpochId(1), members)
    }

    #[test]
    fn prolonged_silence_under_72h_keeps_strict_two_thirds_quorum() {
        let committee = sample_committee(&[100, 100, 100, 100, 100, 100]); // W = 600
        let strict = committee.quorum_threshold();
        assert_eq!(strict, 401);

        // 24-hour network split (1,440 intervals) and 71h59m (4,319 intervals) stay strict.
        assert_eq!(committee.quorum_threshold_after_silence(0, 128), strict);
        assert_eq!(committee.quorum_threshold_after_silence(1_440, 128), strict);
        assert_eq!(
            committee.quorum_threshold_after_silence(PROLONGED_SILENCE_START_INTERVALS - 1, 128),
            strict
        );
    }

    #[test]
    fn prolonged_silence_below_64_cpu_shares_keeps_strict_two_thirds_quorum() {
        let committee = sample_committee(&[100, 100, 100, 100, 100, 100]);
        let strict = committee.quorum_threshold();

        assert_eq!(
            committee.quorum_threshold_after_silence(PROLONGED_SILENCE_START_INTERVALS, 0),
            strict
        );
        assert_eq!(
            committee.quorum_threshold_after_silence(
                PROLONGED_SILENCE_START_INTERVALS + 10_000,
                MIN_PROLONGED_SILENCE_CPU_SHARES - 1,
            ),
            strict
        );
    }

    #[test]
    fn quorum_threshold_after_silence_never_drops_below_strict_two_thirds() {
        let committee = sample_committee(&[120, 120, 120, 120, 120, 120]); // W = 720
        let strict = committee.quorum_threshold(); // 481
        assert_eq!(strict, 481);

        // SR-20 deleted: even after arbitrary prolonged silence, quorum stays strictly floor(2W/3)+1.
        for intervals in [
            0,
            PROLONGED_SILENCE_START_INTERVALS,
            PROLONGED_SILENCE_START_INTERVALS + PROLONGED_SILENCE_STEP_INTERVALS,
            PROLONGED_SILENCE_START_INTERVALS + 1_000_000,
            u64::MAX,
        ] {
            assert_eq!(
                committee
                    .quorum_threshold_after_silence(intervals, MIN_PROLONGED_SILENCE_CPU_SHARES),
                strict
            );
        }
    }

    #[test]
    fn pq_hash_chain_vrf_sortition_round_trips_and_selects_exactly() {
        let seed = [0x42u8; 32];
        let anchor = vrf_anchor_from_seed(&seed, VRF_CHAIN_LEN);
        assert!(vrf_reveal_for_slot(&seed, VRF_CHAIN_LEN, VRF_CHAIN_LEN + 1).is_none());

        let r1 = vrf_reveal_for_slot(&seed, VRF_CHAIN_LEN, 1).unwrap();
        let r5 = vrf_reveal_for_slot(&seed, VRF_CHAIN_LEN, 5).unwrap();
        assert!(vrf_verify_reveal(&anchor, &r1, 1));
        assert!(vrf_verify_reveal(&anchor, &r5, 5));
        assert!(!vrf_verify_reveal(&anchor, &r5, 4));
        assert!(vrf_verify_step(&r1, 1, &r5, 5));
        assert!(!vrf_verify_step(&r1, 1, &r1, 1));
        assert!(!vrf_verify_step(&r5, 5, &r1, 1));
        assert!(!vrf_verify_reveal(&anchor, &anchor, 0));
        assert!(!vrf_verify_reveal(&anchor, &r1, VRF_CHAIN_LEN + 1));
        assert!(!vrf_verify_reveal(&anchor, &r1, u32::MAX));
        assert!(!vrf_verify_step(&r1, 1, &r5, VRF_CHAIN_LEN + 1));
        assert!(!vrf_verify_step(&r1, 1, &r5, u32::MAX));

        let out = vrf_output(&Hash32([0xaa; 32]), &Hash32([0xbb; 32]), &r5);
        assert_ne!(out, [0u8; 32]);

        // Exact boundary checks for 50% selection probability:
        let mut just_below = [0u8; 32];
        just_below[..16].copy_from_slice(&((1u128 << 127) - 1).to_be_bytes());
        let mut exact_half = [0u8; 32];
        exact_half[..16].copy_from_slice(&(1u128 << 127).to_be_bytes());
        assert!(vrf_is_selected(&just_below, 1, 2, 1));
        assert!(!vrf_is_selected(&exact_half, 1, 2, 1));
        assert!(vrf_is_selected(&[0xff; 32], 1, 1, 1));
        assert!(!vrf_is_selected(&[0x00; 32], 0, 100, 1));
    }

    fn make_member(seed_idx: u16, weight: u64) -> QuorumMember {
        let mut seed = [0u8; 32];
        seed[..2].copy_from_slice(&seed_idx.to_le_bytes());
        let kp = Keypair::from_seed(SignatureScheme::Ed25519, seed);
        QuorumMember {
            address: kp.address(),
            public_key: kp.public_key(),
            weight,
            wan_rtt_ms: 40,
        }
    }

    #[test]
    fn equalize_launch_hour_weights_applies_only_before_epoch_60_and_preserves_zero_weights() {
        let base = vec![
            make_member(1, 50_000),
            make_member(2, 250),
            make_member(3, 1),
            make_member(4, 0),
        ];

        // Epochs 0..60 equalize every positive-weight candidate to 1 seat:
        for ep in [0u64, 1, 30, 59] {
            let mut cands = base.clone();
            equalize_launch_hour_weights(EpochId(ep), crate::LAUNCH_EQUAL_SEAT_EPOCHS, &mut cands);
            assert_eq!(
                cands.iter().map(|m| m.weight).collect::<Vec<_>>(),
                vec![1, 1, 1, 0],
                "epoch {ep}"
            );
        }

        // Epoch >= 60 (and networks with `launch_equal_seat_epochs == 0`) keep proportional weights:
        for (ep, window) in [(60u64, 60u64), (61, 60), (0, 0), (5, 0)] {
            let mut cands = base.clone();
            equalize_launch_hour_weights(EpochId(ep), window, &mut cands);
            assert_eq!(
                cands.iter().map(|m| m.weight).collect::<Vec<_>>(),
                vec![50_000, 250, 1, 0],
                "epoch {ep} window {window}"
            );
        }

        // Equalized lottery prevents a 500x whale from dominating draws during launch hour:
        let whale = make_member(10, 50_000);
        let mut raw_pool = vec![whale.clone()];
        for i in 11..=50u16 {
            raw_pool.push(make_member(i, 100));
        }
        let mut whale_drawn_launch = 0usize;
        let mut whale_drawn_post_launch = 0usize;
        for round in 0..50u8 {
            let seed = Hash32([round; 32]);
            let mut launch_pool = raw_pool.clone();
            equalize_launch_hour_weights(EpochId(10), 60, &mut launch_pool);
            let comm_launch = QuorumCommittee::elect_candidates_by_weighted_lottery_capped(
                EpochId(10),
                launch_pool,
                &seed,
                10,
            );
            assert!(comm_launch.members().iter().all(|m| m.weight == 1));
            if comm_launch.get_member(&whale.address).is_some() {
                whale_drawn_launch += 1;
            }

            let mut post_pool = raw_pool.clone();
            equalize_launch_hour_weights(EpochId(60), 60, &mut post_pool);
            let comm_post = QuorumCommittee::elect_candidates_by_weighted_lottery_capped(
                EpochId(60),
                post_pool,
                &seed,
                10,
            );
            if comm_post.get_member(&whale.address).is_some() {
                whale_drawn_post_launch += 1;
            }
        }
        // Under 1-seat equal lottery (10 of 41 seats ~ 24.4%), whale is drawn far less than post-launch (~100%):
        assert!(
            whale_drawn_launch <= 25 && whale_drawn_post_launch >= 45,
            "launch={whale_drawn_launch}, post_launch={whale_drawn_post_launch}"
        );
    }

    #[test]
    fn subnet_diversity_cap_throttles_ipv4_ipv4_mapped_v6_ipv6_slash32_and_unknown_ips() {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

        // 1. Bucket equivalence: IPv4, IPv4-mapped IPv6, IPv6 /32, loopback, and unspecified.
        assert_eq!(
            IpSubnetBucket::of_ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            IpSubnetBucket::Loopback
        );
        assert_eq!(
            IpSubnetBucket::of_ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            IpSubnetBucket::Unspecified
        );
        assert_eq!(
            IpSubnetBucket::of_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)),
            IpSubnetBucket::Loopback
        );
        assert_eq!(
            IpSubnetBucket::of_ip(IpAddr::V6(Ipv6Addr::UNSPECIFIED)),
            IpSubnetBucket::Unspecified
        );
        assert_eq!(
            IpSubnetBucket::of_ip(IpAddr::V6(Ipv4Addr::UNSPECIFIED.to_ipv6_mapped())),
            IpSubnetBucket::Unspecified
        );
        assert_eq!(
            IpSubnetBucket::of_ip(IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped())),
            IpSubnetBucket::Loopback
        );

        let v4 = IpAddr::V4(Ipv4Addr::new(54, 210, 12, 9));
        let v4_mapped = IpAddr::V6(Ipv4Addr::new(54, 210, 99, 201).to_ipv6_mapped());
        assert_eq!(
            IpSubnetBucket::of_ip(v4),
            IpSubnetBucket::V4Slash16([54, 210])
        );
        assert_eq!(
            IpSubnetBucket::of_ip(v4_mapped),
            IpSubnetBucket::V4Slash16([54, 210]),
            "dual-stack ::ffff:a.b.c.d must share the IPv4 /16 quota"
        );

        // Distinct /48s inside the same /32 cloud allocation MUST share one /32 bucket!
        let v6_a: IpAddr = "2001:0db8:85a3:0001::1".parse().unwrap();
        let v6_b: IpAddr = "2001:0db8:ffff:0002::99".parse().unwrap();
        let v6_other: IpAddr = "2001:0db9:85a3:0001::1".parse().unwrap();
        assert_eq!(
            IpSubnetBucket::of_ip(v6_a),
            IpSubnetBucket::V6Slash32([0x20, 0x01, 0x0d, 0xb8])
        );
        assert_eq!(IpSubnetBucket::of_ip(v6_a), IpSubnetBucket::of_ip(v6_b));
        assert_ne!(IpSubnetBucket::of_ip(v6_a), IpSubnetBucket::of_ip(v6_other));

        // 2. 100 cloud VMs in one `/16` (50 IPv4 + 50 IPv4-mapped IPv6 `::ffff:54.210.x.y`)
        //    plus 10 cloud VMs across different `/48`s in one IPv6 `/32`, plus 3 home miners,
        //    3 loopback nodes, and 15 high-weight unknown-IP (`None`) Sybils.
        let mut candidates: Vec<(QuorumMember, Option<IpAddr>)> = Vec::new();
        for i in 0..100u16 {
            let member = make_member(100 + i, u64::from(1_000 + i)); // highest weights: i=99 (1099), i=98 (1098)
            let ip = if i % 2 == 0 {
                IpAddr::V4(Ipv4Addr::new(54, 210, (i / 2) as u8, (i + 1) as u8))
            } else {
                IpAddr::V6(Ipv4Addr::new(54, 210, (i / 2) as u8, (i + 1) as u8).to_ipv6_mapped())
            };
            candidates.push((member, Some(ip)));
        }
        let top_v4_a = make_member(100 + 99, 1_099).address;
        let top_v4_b = make_member(100 + 98, 1_098).address;

        for i in 0..10u16 {
            let member = make_member(300 + i, u64::from(500 + i));
            // Distinct /48 prefixes inside the same 2600:1f18::/32 allocation.
            let ip: IpAddr = format!("2600:1f18:{:04x}:0001::1", 0x2400 + i)
                .parse()
                .unwrap();
            candidates.push((member, Some(ip)));
        }
        let top_v6_a = make_member(300 + 9, 509).address;
        let top_v6_b = make_member(300 + 8, 508).address;

        // 3 distinct residential subnets + 3 loopback entries:
        let home1 = make_member(1, 50);
        let home2 = make_member(2, 60);
        let home3 = make_member(3, 70);
        candidates.push((home1.clone(), Some("73.15.44.9".parse().unwrap())));
        candidates.push((home2.clone(), Some("88.42.10.2".parse().unwrap())));
        candidates.push((home3.clone(), Some("2a01:4f8:0c17:1::2".parse().unwrap())));

        let loop_v4 = make_member(4, 10);
        let loop_v6 = make_member(5, 10);
        let loop_mapped = make_member(6, 10);
        candidates.push((loop_v4.clone(), Some(IpAddr::V4(Ipv4Addr::LOCALHOST))));
        candidates.push((loop_v6.clone(), Some(IpAddr::V6(Ipv6Addr::LOCALHOST))));
        candidates.push((
            loop_mapped.clone(),
            Some(IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped())),
        ));

        // 15 high-weight unknown-IP (`None`) Sybils: at most MAX_UNKNOWN_IP_VALIDATORS (2) admitted!
        for i in 0..15u16 {
            candidates.push((make_member(700 + i, u64::from(5_000 + i)), None));
        }
        let top_unknown_a = make_member(700 + 14, 5_014).address;
        let top_unknown_b = make_member(700 + 13, 5_013).address;
        let blocked_unknown = make_member(700 + 12, 5_012).address;

        // Reverse copy must produce the exact same deterministic result regardless of input order:
        let mut reversed = candidates.clone();
        reversed.reverse();

        let filtered = filter_candidates_by_subnet_cap(candidates, MAX_VALIDATORS_PER_SUBNET);
        let filtered_rev = filter_candidates_by_subnet_cap(reversed, MAX_VALIDATORS_PER_SUBNET);
        assert_eq!(filtered, filtered_rev);

        // Expect: 2 from 54.210/16 + 2 from 2600:1f18::/32 + 3 home + 3 loopback + 2 unknown = 12 total!
        assert_eq!(filtered.len(), 12);
        assert!(filtered.windows(2).all(|w| w[0].address < w[1].address));
        let addrs: BTreeSet<Address> = filtered.iter().map(|m| m.address).collect();
        for expected in [
            top_v4_a,
            top_v4_b,
            top_v6_a,
            top_v6_b,
            home1.address,
            home2.address,
            home3.address,
            loop_v4.address,
            loop_v6.address,
            loop_mapped.address,
            top_unknown_a,
            top_unknown_b,
        ] {
            assert!(addrs.contains(&expected));
        }
        assert!(!addrs.contains(&blocked_unknown));

        // 3. Single-LAN tiny bootstrap fallback: 5 nodes all in `198.51.100.x` (`/16` = `198.51`)
        //    must still admit 3 candidates (in rank order) so BFT minimum 3 never deadlocks!
        let lan: Vec<(QuorumMember, Option<IpAddr>)> = (0..5u16)
            .map(|i| {
                (
                    make_member(500 + i, u64::from(10 + i)),
                    Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, (i + 1) as u8))),
                )
            })
            .collect();
        let lan_filtered = filter_candidates_by_subnet_cap(lan, MAX_VALIDATORS_PER_SUBNET);
        assert_eq!(lan_filtered.len(), 3);
        let lan_addrs: BTreeSet<Address> = lan_filtered.iter().map(|m| m.address).collect();
        assert!(lan_addrs.contains(&make_member(504, 14).address));
        assert!(lan_addrs.contains(&make_member(503, 13).address));
        assert!(lan_addrs.contains(&make_member(502, 12).address));

        // 4. HIGH-04: Unspecified IPv4 (`0.0.0.0`) & IPv6 (`[::]`) Sybils MUST NOT bypass subnet
        //    capping as uncapped `Loopback` — they share the strict `MAX_UNKNOWN_IP_VALIDATORS` cap!
        let mut unspec_flood: Vec<(QuorumMember, Option<IpAddr>)> = Vec::new();
        for i in 0..10u16 {
            unspec_flood.push((
                make_member(800 + i, 9_000 + u64::from(i)),
                Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            ));
            unspec_flood.push((
                make_member(820 + i, 9_000 + u64::from(i)),
                Some(IpAddr::V6(Ipv6Addr::UNSPECIFIED)),
            ));
        }
        // Add 3 honest residential miners so we don't hit the <3 LAN bootstrap fallback.
        unspec_flood.push((make_member(901, 100), Some("11.1.1.1".parse().unwrap())));
        unspec_flood.push((make_member(902, 100), Some("22.2.2.2".parse().unwrap())));
        unspec_flood.push((make_member(903, 100), Some("33.3.3.3".parse().unwrap())));
        let unspec_filtered =
            filter_candidates_by_subnet_cap(unspec_flood, MAX_VALIDATORS_PER_SUBNET);
        // Exactly 3 honest + at most MAX_UNKNOWN_IP_VALIDATORS (2) unspecified = 5 total!
        assert_eq!(unspec_filtered.len(), 3 + MAX_UNKNOWN_IP_VALIDATORS);

        // 5. LOW-03: Duplicate addresses passed to `elect_candidates_by_weighted_lottery_capped`
        //    are merged BEFORE drawing & `< 1/3` capping so a duplicate whale cannot bypass the cap!
        let whale = make_member(950, 500);
        let dup_pool = vec![
            whale.clone(),
            whale.clone(),
            whale.clone(),
            make_member(951, 100),
            make_member(952, 100),
            make_member(953, 100),
        ];
        let comm = QuorumCommittee::elect_candidates_by_weighted_lottery_capped(
            EpochId(2),
            dup_pool,
            &Hash32([0x33; 32]),
            4,
        );
        assert_eq!(comm.members().len(), 4);
        let whale_w = comm.get_member(&whale.address).unwrap().weight;
        assert!(
            u128::from(whale_w) * 3 < u128::from(comm.total_weight()),
            "merged duplicate whale weight {whale_w} must stay strictly < 1/3 of {}",
            comm.total_weight()
        );

        // 6. Duplicate addresses passed to `elect_candidates_with_cohort_and_warmup` MUST be
        //    merged BEFORE cohort retention so one incumbent cannot occupy multiple cohort seats
        //    or bypass the `< 1/3` BFT single-entity cap!
        let inc_whale = make_member(960, 400);
        let prev_members: Vec<QuorumMember> = (960..966u16).map(|i| make_member(i, 100)).collect();
        let prev_comm = QuorumCommittee::new(EpochId(1), prev_members);
        let mut cohort_dups = vec![
            inc_whale.clone(),
            inc_whale.clone(),
            inc_whale.clone(),
            inc_whale.clone(),
        ];
        for i in 961..970u16 {
            cohort_dups.push(make_member(i, 100));
        }
        let cohort_comm = QuorumCommittee::elect_candidates_with_cohort_and_warmup(
            EpochId(2),
            cohort_dups,
            &Hash32([0x44; 32]),
            6,
            Some(&prev_comm),
            None,
        );
        assert_eq!(
            cohort_comm.members().len(),
            6,
            "duplicate incumbent entries must not shrink committee below cap"
        );
        if let Some(m) = cohort_comm.get_member(&inc_whale.address) {
            assert!(
                u128::from(m.weight) * 3 < u128::from(cohort_comm.total_weight()),
                "merged duplicate cohort incumbent weight {} must stay strictly < 1/3 of {}",
                m.weight,
                cohort_comm.total_weight()
            );
        }
    }
}
