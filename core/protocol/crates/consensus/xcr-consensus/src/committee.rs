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

/// Active validator elected from the sliding-window Epoch Share-DAG (no staking monopoly).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuorumMember {
    pub address: Address,
    pub public_key: PublicKey,
    pub weight: u64,
    pub wan_rtt_ms: u16,
}

/// Largest committee that votes on finality in one epoch (`docs/QUANTUM_READINESS.md` item 7): with
/// quantum-safe hybrid votes (about 3.4 KB each) a quorum certificate of 21 members still fits
/// one transport packet.
pub const MAX_COMMITTEE_MEMBERS: usize = 21;

/// Continuous unsealed 60-second intervals (`4,320` = 72 hours) before the prolonged-silence
/// quorum threshold may step down (`SR-20`).
pub const PROLONGED_SILENCE_START_INTERVALS: u64 = 4_320;

/// Unsealed intervals per reduction step (`360` = 6 hours) after
/// [`PROLONGED_SILENCE_START_INTERVALS`] (`SR-20`).
pub const PROLONGED_SILENCE_STEP_INTERVALS: u64 = 360;

/// Minimum verified PoNC CPU shares required before the prolonged-silence quorum threshold
/// relaxes below `floor(2 * W / 3) + 1` (`SR-20`).
pub const MIN_PROLONGED_SILENCE_CPU_SHARES: usize = 64;

/// Draws up to `max_members` of `candidates` without replacement, each draw in proportion to
/// weight, deterministically from `seed`. Integer arithmetic only, so every node computes the
/// same committee.
fn draw_committee(
    mut candidates: Vec<QuorumMember>,
    epoch: EpochId,
    seed: &Hash32,
    max_members: usize,
) -> Vec<QuorumMember> {
    if candidates.len() <= max_members {
        return candidates;
    }
    candidates.sort_by_key(|m| m.address);
    let mut remaining: u128 = candidates.iter().map(|m| m.weight as u128).sum();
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
        let mut target = draw % remaining;
        let mut pick = candidates.len() - 1;
        for (i, m) in candidates.iter().enumerate() {
            if target < m.weight as u128 {
                pick = i;
                break;
            }
            target -= m.weight as u128;
        }
        let member = candidates.remove(pick);
        remaining -= member.weight as u128;
        chosen.push(member);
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
        let total_weight_u128: u128 = members.iter().map(|m| u128::from(m.weight)).sum();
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

    /// [`Self::elect_by_weighted_lottery`] with the committee cap taken from the rules in force
    /// (`ProtocolRules::max_committee_members`) instead of the genesis value.
    pub fn elect_by_weighted_lottery_capped(
        next_epoch: EpochId,
        settlement: &EpochSettlement,
        directory: &[(Address, PublicKey, u16)],
        seed: &Hash32,
        max_members: usize,
    ) -> Self {
        let mut members = Vec::with_capacity(settlement.payouts.len());
        let is_strictly_sorted = directory.windows(2).all(|w| w[0].0 < w[1].0);
        if is_strictly_sorted {
            for (addr, _reward, weight) in &settlement.payouts {
                if let Ok(idx) = directory.binary_search_by(|(a, _, _)| a.cmp(addr)) {
                    let (_, pk, rtt_ms) = directory[idx];
                    members.push(QuorumMember {
                        address: *addr,
                        public_key: pk,
                        weight: *weight,
                        wan_rtt_ms: rtt_ms,
                    });
                }
            }
        } else {
            let mut dir_map: HashMap<Address, (PublicKey, u16)> =
                HashMap::with_capacity(directory.len());
            for &(addr, pk, rtt_ms) in directory {
                dir_map.entry(addr).or_insert((pk, rtt_ms));
            }
            for (addr, _reward, weight) in &settlement.payouts {
                if let Some(&(pk, rtt_ms)) = dir_map.get(addr) {
                    members.push(QuorumMember {
                        address: *addr,
                        public_key: pk,
                        weight: *weight,
                        wan_rtt_ms: rtt_ms,
                    });
                }
            }
        }
        members.retain(|m| m.weight > 0);
        let mut members = draw_committee(members, next_epoch, seed, max_members.max(1));
        cap_single_entity_weights(&mut members);
        Self::new(next_epoch, members)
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
        let cap = max_members.max(1);
        let mut all_candidates = Vec::with_capacity(settlement.payouts.len());
        let is_strictly_sorted = directory.windows(2).all(|w| w[0].0 < w[1].0);
        if is_strictly_sorted {
            for (addr, _reward, weight) in &settlement.payouts {
                if *weight == 0 {
                    continue;
                }
                if let Ok(idx) = directory.binary_search_by(|(a, _, _)| a.cmp(addr)) {
                    let (_, pk, rtt_ms) = directory[idx];
                    all_candidates.push(QuorumMember {
                        address: *addr,
                        public_key: pk,
                        weight: *weight,
                        wan_rtt_ms: rtt_ms,
                    });
                }
            }
        } else {
            let mut dir_map: HashMap<Address, (PublicKey, u16)> =
                HashMap::with_capacity(directory.len());
            for &(addr, pk, rtt_ms) in directory {
                dir_map.entry(addr).or_insert((pk, rtt_ms));
            }
            for (addr, _reward, weight) in &settlement.payouts {
                if *weight == 0 {
                    continue;
                }
                if let Some(&(pk, rtt_ms)) = dir_map.get(addr) {
                    all_candidates.push(QuorumMember {
                        address: *addr,
                        public_key: pk,
                        weight: *weight,
                        wan_rtt_ms: rtt_ms,
                    });
                }
            }
        }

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
            let mut active_incumbents: Vec<(Hash32, QuorumMember)> = Vec::new();
            let mut challengers: Vec<QuorumMember> = Vec::with_capacity(pool.len());
            for m in pool {
                if prev_addrs.contains(&m.address) {
                    let score = domain_hash(
                        "XCR.CONSENSUS.COHORT_ROTATION.V1",
                        &[
                            seed.as_bytes(),
                            &next_epoch.0.to_le_bytes(),
                            m.address.as_bytes(),
                        ],
                    );
                    active_incumbents.push((score, m));
                } else {
                    challengers.push(m);
                }
            }
            active_incumbents.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
            for (idx, (_, member)) in active_incumbents.into_iter().enumerate() {
                if idx < keep_limit {
                    selected.push(member);
                } else {
                    challengers.push(member);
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

    /// Byzantine fault-tolerant quorum threshold: `floor(2 * W / 3) + 1`, computed in `u128`
    /// so large weights `> u64::MAX / 2` never saturate early to `1/3` (`CONS-06`).
    #[inline]
    pub const fn quorum_threshold(&self) -> u64 {
        let q = (self.total_weight_u128 * 2) / 3 + 1;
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

    /// Prolonged-silence quorum threshold (`SR-20`): keeps strict `floor(2 * W / 3) + 1` across
    /// all normal rounds and partitions shorter than 72 continuous hours (`4,320` unsealed
    /// intervals) or lacking `64` verified PoNC CPU shares, then steps down every 6 hours (`360`
    /// intervals) by `max(W / 24, 1)` while staying strictly above one third of total committee
    /// weight (`floor(W / 3) + 1`) so two disjoint `< 1/3` minorities can never both seal.
    pub fn quorum_threshold_after_silence(
        &self,
        silent_intervals: u64,
        verified_cpu_shares: usize,
    ) -> u64 {
        let strict = self.quorum_threshold();
        if silent_intervals < PROLONGED_SILENCE_START_INTERVALS
            || verified_cpu_shares < MIN_PROLONGED_SILENCE_CPU_SHARES
            || self.total_weight() == 0
        {
            return strict;
        }
        let steps = u128::from(
            (silent_intervals - PROLONGED_SILENCE_START_INTERVALS)
                / PROLONGED_SILENCE_STEP_INTERVALS,
        ) + 1;
        let step_reduction = u128::from((self.total_weight() / 24).max(1));
        let reduction = steps.saturating_mul(step_reduction);
        let floor = (self.total_weight() / 3).saturating_add(1);
        let reduced = u128::from(strict).saturating_sub(reduction);
        reduced.max(u128::from(floor)).min(u128::from(strict)) as u64
    }
}

#[cfg(test)]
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
    fn prolonged_silence_at_or_past_72h_with_64_shares_steps_down_and_floors_above_one_third() {
        let committee = sample_committee(&[120, 120, 120, 120, 120, 120]); // W = 720, W/24 = 30
        let strict = committee.quorum_threshold(); // 481
        let floor = (committee.total_weight() / 3) + 1; // 241 (> 240 = W/3)
        assert_eq!(strict, 481);
        assert_eq!(floor, 241);

        // Step 1 at 72h (4,320 intervals): 481 - 30 = 451.
        let t0 = committee.quorum_threshold_after_silence(
            PROLONGED_SILENCE_START_INTERVALS,
            MIN_PROLONGED_SILENCE_CPU_SHARES,
        );
        assert_eq!(t0, 451);

        // Step 2 at 78h (4,680 intervals): 481 - 60 = 421.
        let t1 = committee.quorum_threshold_after_silence(
            PROLONGED_SILENCE_START_INTERVALS + PROLONGED_SILENCE_STEP_INTERVALS,
            MIN_PROLONGED_SILENCE_CPU_SHARES,
        );
        assert_eq!(t1, 421);
        assert!(t1 < t0);

        // Smooth monotonic descent across 6-hour steps, strictly bounded below by `W/3 + 1`.
        let mut prev = strict;
        for step in 0..20u64 {
            let intervals =
                PROLONGED_SILENCE_START_INTERVALS + step * PROLONGED_SILENCE_STEP_INTERVALS;
            let cur = committee
                .quorum_threshold_after_silence(intervals, MIN_PROLONGED_SILENCE_CPU_SHARES);
            assert!(cur <= prev);
            assert!(cur >= floor);
            assert!(u128::from(cur) * 3 > u128::from(committee.total_weight()));
            prev = cur;
        }
        assert_eq!(
            committee.quorum_threshold_after_silence(u64::MAX, MIN_PROLONGED_SILENCE_CPU_SHARES),
            floor
        );
    }
}
