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

//! The rules of a seal: what its votes are cast on, which shares it may hold, and when a
//! validator may vote for it.

use std::collections::{BTreeMap, BTreeSet};

use xcr_consensus::{QuorumCommittee, RuleSchedule};
use xcr_crypto::{PublicKey, chain_domain_hash, domain_hash};
use xcr_ponc::{
    ComputeShare, DIFFICULTY_Q8_ONE_BIT, EpochSettlement, EpochShareDag, MAX_CPU_SHARES_PER_WORKER,
    WorkProof, digest_difficulty_q8,
};
use xcr_primitives::{
    Address, Amount, ChainDomain, EpochId, FeeSplit, Hash32, SecurityEndurancePool,
    next_trailing_fee_ems_bits,
};
use xcr_wire_protocol::p2p::{P2pMessage, SealHeader, SealReserves};

use crate::epoch::{
    MAX_UPWARD_EPOCH_STEP_Q8, derive_decayed_difficulty_bounded_q8, derive_decayed_difficulty_q8,
    EpochSeedDelay, derive_epoch_seed, derive_epoch_seed_with_delay_proof, new_share_dag,
    share_reward_key_allowed,
};
use crate::seal_shares::{AuthorShares, author_shares, omission_is_justified, select_seal_shares};

/// A seal's shares, each with its author's key and the reward key its miner chose.
pub type SealShares = Vec<(ComputeShare, PublicKey, PublicKey)>;

/// A newly proposed seal may be dated at most this far behind a validator's clock.
pub const SEAL_TIME_MAX_BEHIND_SECS: u64 = 30;
/// A seal may be dated at most this far ahead of a node's clock.
pub const SEAL_TIME_MAX_AHEAD_SECS: u64 = 10;
/// How many epoch lengths a seal's time may move past the previous seal's
/// ([`seal_time_cap_secs`], `docs/CONSENSUS_PONC.md` §4.2.4). One is the seal's own epoch; the
/// second covers rounds that fail and a seal that is slow to spread (a whole epoch of failed
/// rounds, far more than the round timeouts of §4.2 add up to in practice); the third lets
/// consensus time, once it has fallen behind (after a halt, say), catch up with the clocks at
/// twice the speed they run, without ever jumping.
pub const SEAL_TIME_CAP_EPOCHS: u64 = 3;

/// The least a seal's time must move past the previous seal's: one second, the resolution of
/// seal times, so seal times strictly increase. Epochs shorter than a second (test networks
/// only) cannot each take a new second without running ahead of every clock, so there seal times
/// only may not go back.
pub const fn seal_time_floor_secs(epoch_interval_ms: u64) -> u64 {
    if epoch_interval_ms >= 1_000 { 1 } else { 0 }
}

/// The most a seal's time may move past the previous seal's: [`SEAL_TIME_CAP_EPOCHS`] epoch
/// lengths, in whole seconds rounded up, and never less than the floor. A quorum whose clocks are
/// all wrong (spoofed NTP, say) can move consensus time this far per seal and no further, so no
/// single seal makes every timelock expire at once.
pub const fn seal_time_cap_secs(epoch_interval_ms: u64) -> u64 {
    let cap = (SEAL_TIME_CAP_EPOCHS.saturating_mul(epoch_interval_ms)).div_ceil(1_000);
    let floor = seal_time_floor_secs(epoch_interval_ms);
    if cap > floor { cap } else { floor }
}

/// The time a proposer gives a new seal: its clock, kept between the floor and the cap from the
/// previous seal ([`seal_time_floor_secs`], [`seal_time_cap_secs`]) where the rules turn them on
/// (`seal_time_cap_epoch_ms` is the epoch length then, `None` otherwise: the clock, never
/// earlier than the previous seal). Epoch 0's seal, with no previous seal
/// (`last_seal_time_unix == 0`), takes the clock as it is.
pub fn proposed_seal_time(
    now_unix: u64,
    last_seal_time_unix: u64,
    seal_time_cap_epoch_ms: Option<u64>,
) -> u64 {
    let Some(epoch_interval_ms) = seal_time_cap_epoch_ms else {
        return now_unix.max(last_seal_time_unix);
    };
    if last_seal_time_unix == 0 {
        return now_unix;
    }
    let floor = last_seal_time_unix.saturating_add(seal_time_floor_secs(epoch_interval_ms));
    let cap = last_seal_time_unix.saturating_add(seal_time_cap_secs(epoch_interval_ms));
    now_unix.clamp(floor, cap)
}

/// The contents of a seal, as its id commits to them: the contract operations in the order they
/// run, what is reserved for them, the fees it settles, and every share exactly as it is
/// gossiped (its work, weight and reward) with the keys named for it.
pub fn seal_body_digest(
    ops: &[Hash32],
    reserves: &SealReserves,
    settled_fees: Amount,
    shares: &[(ComputeShare, PublicKey, PublicKey)],
) -> Hash32 {
    let mut reserved = Vec::with_capacity(reserves.encoded_len());
    reserves.encode_into(&mut reserved);
    let mut op_ids = Vec::with_capacity(ops.len() * 32);
    for op in ops {
        op_ids.extend_from_slice(op.as_bytes());
    }
    let mut share_hashes = Vec::with_capacity(shares.len() * 32);
    for (share, author_pubkey, reward_pubkey) in shares {
        let encoded = P2pMessage::GossipShare {
            share: share.clone(),
            author_pubkey: *author_pubkey,
            reward_pubkey: *reward_pubkey,
        }
        .encode();
        share_hashes
            .extend_from_slice(domain_hash("XCR.MESH.SEAL.SHARE.V3", &[&encoded]).as_bytes());
    }
    domain_hash(
        "XCR.MESH.SEAL_BODY.V1",
        &[
            &(ops.len() as u32).to_le_bytes(),
            &op_ids,
            &reserved,
            &settled_fees.bits().to_le_bytes(),
            &(shares.len() as u32).to_le_bytes(),
            &share_hashes,
        ],
    )
}

/// Supply-line body digest (`XCR.MESH.SEAL_BODY.V2`, `docs/SUPPLY_MANAGEMENT.md` §2.4,
/// `docs/SELF_REGULATION.md` `SR-01`), committing to `trailing_fee_ems_after_bits` without altering
/// `SealHeader::ENCODED_LEN`.
pub fn seal_body_digest_v2(
    ops: &[Hash32],
    reserves: &SealReserves,
    settled_fees: Amount,
    shares: &[(ComputeShare, PublicKey, PublicKey)],
    trailing_fee_ems_after_bits: u128,
) -> Hash32 {
    let v1 = seal_body_digest(ops, reserves, settled_fees, shares);
    domain_hash(
        "XCR.MESH.SEAL_BODY.V2",
        &[v1.as_bytes(), &trailing_fee_ems_after_bits.to_le_bytes()],
    )
}

/// Computes the canonical `body_digest` (`V1` or `V2`) before a seal is applied, given the
/// ledger's `fee_year_before_bits`.
pub fn seal_body_digest_for_epoch(
    rules: &xcr_consensus::ProtocolRules,
    fee_year_before_bits: u128,
    ops: &[Hash32],
    reserves: &SealReserves,
    settled_fees: Amount,
    shares: &[(ComputeShare, PublicKey, PublicKey)],
) -> Hash32 {
    if rules.supply_line {
        let after = next_trailing_fee_ems_bits(fee_year_before_bits, settled_fees);
        seal_body_digest_v2(ops, reserves, settled_fees, shares, after)
    } else {
        seal_body_digest(ops, reserves, settled_fees, shares)
    }
}

/// Computes the canonical `body_digest` (`V1` or `V2`) from a snapshot taken right after the seal
/// was applied (`trailing_fee_ems_after_bits`).
pub fn seal_body_digest_after_apply(
    rules: &xcr_consensus::ProtocolRules,
    trailing_fee_ems_after_bits: u128,
    ops: &[Hash32],
    reserves: &SealReserves,
    settled_fees: Amount,
    shares: &[(ComputeShare, PublicKey, PublicKey)],
) -> Hash32 {
    if rules.supply_line {
        seal_body_digest_v2(
            ops,
            reserves,
            settled_fees,
            shares,
            trailing_fee_ems_after_bits,
        )
    } else {
        seal_body_digest(ops, reserves, settled_fees, shares)
    }
}

/// A seal's id: what its votes are cast on. It commits, bound to the network and its genesis,
/// to everything in `header`: the epoch and its seed, the seal before it, the time, the
/// contents, and what applying the seal leads to (the next epoch's seed and committee and the
/// Security Endurance Pool). Changing any of them gives a different seal, so a certificate on
/// this id proves the whole header.
///
/// The ledger's state root is not in it. Instant payments are final when the committee
/// certifies them and are not ordered by seals, so two honest nodes can apply a seal on top of
/// different sets of payments; no root can be agreed on before the vote. What a node held when
/// an epoch opened is attested in the next seal's precommits instead
/// (`xcr_consensus::SealCertificate::attests_state_root`).
pub fn seal_header_id(chain: &ChainDomain, header: &SealHeader) -> Hash32 {
    let mut bytes = Vec::with_capacity(SealHeader::ENCODED_LEN);
    header.encode_into(&mut bytes);
    chain_domain_hash("XCR.MESH.SEAL.V6", chain, &[&bytes])
}

/// The root of a committee: its epoch and every member's address, key and voting weight, in
/// address order. A seal names the committee it elects by this root.
pub fn committee_root(committee: &QuorumCommittee) -> Hash32 {
    let members = committee.members();
    let mut bytes = Vec::with_capacity(members.len() * 73);
    for m in members {
        bytes.extend_from_slice(m.address.as_bytes());
        bytes.push(m.public_key.scheme as u8);
        bytes.extend_from_slice(m.public_key.merkle_root.as_bytes());
        bytes.extend_from_slice(&m.weight.to_le_bytes());
    }
    domain_hash(
        "XCR.MESH.COMMITTEE.V1",
        &[
            &committee.epoch.0.to_le_bytes(),
            &(members.len() as u32).to_le_bytes(),
            &bytes,
        ],
    )
}

/// What applying a seal leads to, which every node computes alike from the seal: the epoch's
/// payouts, the next epoch's committee and seed, and the Security Endurance Pool afterwards.
pub struct SealOutcome {
    pub settlement: EpochSettlement,
    pub next_committee: QuorumCommittee,
    pub next_epoch_seed: Hash32,
    pub endurance_after: SecurityEndurancePool,
    pub trailing_fee_ems_after_bits: u128,
    pub unreplenished_archived_after_bits: u64,
    pub uses_supply_line_body_v2: bool,
}

/// The money supply as a seal finds it, before its own operations run: what circulates (the
/// ledger's `circulating_supply`, the Endurance Pool and fees waiting for a seal included),
/// everything ever burned, and—on networks with `supply_line`—archived cold balances and the
/// 1-year fee moving sum (`A`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SupplyBeforeSeal {
    pub circulating: Amount,
    pub burned: Amount,
    pub archived_bits: u128,
    pub trailing_fee_ems_bits: u128,
    pub unreplenished_archived_bits: u64,
}

impl SupplyBeforeSeal {
    /// `floor_bps` basis points of everything ever issued.
    pub fn floor(&self, floor_bps: u16) -> Amount {
        let issued = self.circulating.bits() as u128 + self.burned.bits() as u128;
        let floor = issued * floor_bps as u128 / 10_000;
        Amount::from_bits(floor.min(u64::MAX as u128) as u64)
    }

    /// Live non-archived money supply (`S - archived_bits`) compared against the 1-year fee line.
    pub const fn live_supply_bits(&self) -> u128 {
        (self.circulating.bits() as u128).saturating_sub(self.archived_bits)
    }
}

/// Commitment to the share ids in the order already used for seal entropy (`id` ascending).
fn sorted_share_id_commitment(sorted_share_ids: &[Hash32]) -> Hash32 {
    let mut bytes = Vec::with_capacity(4 + sorted_share_ids.len().saturating_mul(32));
    bytes.extend_from_slice(&(sorted_share_ids.len() as u32).to_le_bytes());
    for id in sorted_share_ids {
        bytes.extend_from_slice(id.as_bytes());
    }
    domain_hash("XCR.MESH.SORTED_SHARE_IDS.V1", &[&bytes])
}

/// Moves any part of `settlement`'s burn that would leave circulating supply below
/// `floor_bps` of everything issued, or that supply cannot cover, into the endurance deposit.
fn retain_burn_above_supply_floor(
    settlement: &mut EpochSettlement,
    supply: &SupplyBeforeSeal,
    floor_bps: u16,
) {
    if floor_bps == 0 || settlement.burned_fees.is_zero() {
        return;
    }
    let circulating = u128::from(supply.circulating.bits());
    let burned_before = u128::from(supply.burned.bits());
    let minted = u128::from(settlement.minted_emission.bits());
    let burn = u128::from(settlement.burned_fees.bits());
    let Some(gross) = circulating.checked_add(minted) else {
        return;
    };
    let issued_after = circulating.saturating_add(burned_before).saturating_add(minted);
    let floor = issued_after.saturating_mul(u128::from(floor_bps)) / 10_000;
    let max_burn = gross.saturating_sub(floor).min(gross);
    if burn <= max_burn {
        return;
    }
    let allowed = max_burn.min(burn);
    let Some(excess) = u64::try_from(burn - allowed).ok() else {
        return;
    };
    let Some(allowed_bits) = u64::try_from(allowed).ok() else {
        return;
    };
    let Some(pooled) = settlement
        .endurance_deposited
        .checked_add(Amount::from_bits(excess))
    else {
        return;
    };
    settlement.burned_fees = Amount::from_bits(allowed_bits);
    settlement.endurance_deposited = pooled;
}

/// Computes what applying a seal for `sealing_epoch` leads to (see [`SealOutcome`]).
pub fn seal_outcome(
    rules: &RuleSchedule,
    sealing_epoch: EpochId,
    epoch_seed: &Hash32,
    settled_fees: Amount,
    supply: SupplyBeforeSeal,
    verified: &VerifiedSeal,
    endurance_before: SecurityEndurancePool,
) -> SealOutcome {
    seal_outcome_with_context(
        rules,
        sealing_epoch,
        epoch_seed,
        settled_fees,
        supply,
        verified,
        endurance_before,
        None,
        None,
    )
}

/// [`seal_outcome`] with optional incumbent committee and proven multi-epoch miner set for
/// networks that run staggered 3-cohort committee rotation (`ProtocolRules::cohort_committee_rotation`).
#[allow(clippy::too_many_arguments)]
pub fn seal_outcome_with_context(
    rules: &RuleSchedule,
    sealing_epoch: EpochId,
    epoch_seed: &Hash32,
    settled_fees: Amount,
    supply: SupplyBeforeSeal,
    verified: &VerifiedSeal,
    endurance_before: SecurityEndurancePool,
    current_committee: Option<&QuorumCommittee>,
    proven_miners: Option<&BTreeSet<Address>>,
) -> SealOutcome {
    let mut endurance_after = endurance_before;
    let r_sealing = rules.rules_at(sealing_epoch);
    let (mut settlement, trailing_fee_ems_after_bits, unreplenished_archived_after_bits) =
        if r_sealing.supply_line {
            let emission = EpochShareDag::phase1_epoch_emission(sealing_epoch);
            let (split, relief_used) = FeeSplit::compute_with_supply_line(
                settled_fees,
                emission,
                supply.live_supply_bits(),
                supply.trailing_fee_ems_bits,
                supply.unreplenished_archived_bits,
            );
            let drip = endurance_after.release_for_epoch_with_inflow(split.endurance_deposit);
            let settlement = verified.dag.settle_epoch_with_split(split, drip);
            (
                settlement,
                next_trailing_fee_ems_bits(supply.trailing_fee_ems_bits, settled_fees),
                supply
                    .unreplenished_archived_bits
                    .saturating_sub(relief_used),
            )
        } else if r_sealing.legacy_supply_floor_bps == 0 {
            let drip = endurance_after.release_for_epoch();
            (
                verified.dag.settle_epoch_unburned(settled_fees, drip),
                supply.trailing_fee_ems_bits,
                supply.unreplenished_archived_bits,
            )
        } else {
            let drip = endurance_after.release_for_epoch();
            (
                verified.dag.settle_epoch_with_legacy_supply_floor(
                    settled_fees,
                    supply.circulating,
                    supply.floor(r_sealing.legacy_supply_floor_bps),
                    drip,
                ),
                supply.trailing_fee_ems_bits,
                supply.unreplenished_archived_bits,
            )
        };
    // The supply line can otherwise burn the whole fee-burn share with no stop at the floor the
    // schedule already advertises. The excess burn goes to the endurance pool, the same place the
    // floor sends it, so a settlement this function returns still conserves the fee.
    if r_sealing.legacy_supply_floor_bps != 0 {
        retain_burn_above_supply_floor(
            &mut settlement,
            &supply,
            r_sealing.legacy_supply_floor_bps,
        );
    }
    endurance_after.deposit(settlement.endurance_deposited);
    let next_epoch = EpochId(sealing_epoch.0.saturating_add(1));
    let r_next = rules.rules_at(next_epoch);
    let mut candidates =
        QuorumCommittee::candidates_from_settlement(&settlement, &verified.directory);
    xcr_consensus::equalize_launch_hour_weights(
        next_epoch,
        r_next.launch_equal_seat_epochs,
        &mut candidates,
    );
    let next_committee = if r_next.cohort_committee_rotation {
        QuorumCommittee::elect_candidates_with_cohort_and_warmup(
            next_epoch,
            candidates,
            epoch_seed,
            r_next.max_committee_members,
            current_committee,
            proven_miners,
        )
    } else {
        QuorumCommittee::elect_candidates_by_weighted_lottery_capped(
            next_epoch,
            candidates,
            epoch_seed,
            r_next.max_committee_members,
        )
    };
    // CONS-11: Mix canonical sorted `(share.id, pow_digest)` across all verified shares without
    // malleable `settled_fees` so proposers cannot grind `next_epoch_seed` by tweaking fee bits.
    let mut share_entropy: Vec<(Hash32, Hash32)> = verified
        .dag
        .shares()
        .iter()
        .map(|sh| {
            let pow = match &sh.work {
                WorkProof::CpuVm { digest, .. } | WorkProof::EarnOnlyCpu { digest, .. } => *digest,
                WorkProof::RecursiveZkState { proof_digest, .. } => *proof_digest,
                WorkProof::EdgeRelay { receipt_root, .. } => *receipt_root,
            };
            (sh.id, pow)
        })
        .collect();
    share_entropy.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    let mut commitment = Vec::with_capacity(44 + share_entropy.len().saturating_mul(64));
    commitment.extend_from_slice(epoch_seed.as_bytes());
    commitment.extend_from_slice(&sealing_epoch.0.to_le_bytes());
    commitment.extend_from_slice(&(share_entropy.len() as u32).to_le_bytes());
    for (id, pow) in &share_entropy {
        commitment.extend_from_slice(id.as_bytes());
        commitment.extend_from_slice(pow.as_bytes());
    }
    let mut seal_digest = domain_hash("XCR.MESH.SEAL_ENTROPY.V2", &[&commitment]);
    for step in 0u32..64 {
        seal_digest = domain_hash(
            "XCR.MESH.SEAL_ENTROPY_STEP.V2",
            &[&step.to_le_bytes(), seal_digest.as_bytes()],
        );
    }
    // SR-21: On networks with `supply_line` enabled, the next seed is the output of a full
    // sequential delay, checked by `derive_epoch_seed_with_delay_proof`. A proof that skips
    // steps does not become a seed. The delay is bound to the seal entropy digest and, separately,
    // to the sorted share-id commitment. Networks without `supply_line` keep the undelayed digest.
    let next_epoch_seed = if r_sealing.supply_line {
        let sorted_share_ids: Vec<Hash32> = share_entropy.iter().map(|(id, _)| *id).collect();
        let sorted_share_root = sorted_share_id_commitment(&sorted_share_ids);
        let proof = xcr_consensus::sequential_seed_delay::prove_ungrindable_epoch_seed(
            epoch_seed,
            next_epoch,
            &seal_digest,
            &sorted_share_root,
            xcr_consensus::sequential_seed_delay::DEFAULT_SEED_VDF_ITERATIONS,
        );
        derive_epoch_seed_with_delay_proof(
            rules.network(),
            next_epoch,
            &seal_digest,
            Some(EpochSeedDelay {
                prev_seed: epoch_seed,
                quorum_cert_digest: &seal_digest,
                sorted_share_root: &sorted_share_root,
                proof: &proof,
            }),
        )
        .expect("the delay proof this seal just built verifies")
    } else {
        derive_epoch_seed(rules.network(), next_epoch, &seal_digest)
    };
    SealOutcome {
        settlement,
        next_epoch_seed,
        next_committee,
        endurance_after,
        trailing_fee_ems_after_bits,
        unreplenished_archived_after_bits,
        uses_supply_line_body_v2: r_sealing.supply_line,
    }
}

/// Adds the upgrade signals of the shares a seal for `sealed_epoch` paid to the signalling tally
/// (`docs/UPGRADES.md` §3), each share at its verified weight, discounted when its miner runs a
/// release more than a few protocol versions old ([`RuleSchedule::record_epoch_share_signals`]).
/// Every node calls it once a seal is applied, with the seal's own shares, so all of them count
/// the same compute.
pub fn record_seal_signals(
    rules: &mut RuleSchedule,
    sealed_epoch: EpochId,
    sealed_shares: &[(ComputeShare, PublicKey, PublicKey)],
) {
    let signals: Vec<(u64, u32)> = sealed_shares
        .iter()
        .map(|(share, _, _)| (share.verified_weight, share.signal_bits))
        .collect();
    rules.record_epoch_share_signals(sealed_epoch, &signals);
}

/// The header of a seal for `epoch` with these contents and this outcome.
#[allow(clippy::too_many_arguments)]
pub fn seal_header(
    epoch: EpochId,
    epoch_seed: &Hash32,
    prev_seal_id: &Hash32,
    time_unix: u64,
    ops: &[Hash32],
    reserves: &SealReserves,
    settled_fees: Amount,
    shares: &[(ComputeShare, PublicKey, PublicKey)],
    outcome: &SealOutcome,
) -> SealHeader {
    let body_digest = if outcome.uses_supply_line_body_v2 {
        seal_body_digest_v2(
            ops,
            reserves,
            settled_fees,
            shares,
            outcome.trailing_fee_ems_after_bits,
        )
    } else {
        seal_body_digest(ops, reserves, settled_fees, shares)
    };
    SealHeader {
        epoch,
        epoch_seed: *epoch_seed,
        prev_seal_id: *prev_seal_id,
        time_unix,
        body_digest,
        next_epoch_seed: outcome.next_epoch_seed,
        next_committee_root: committee_root(&outcome.next_committee),
        endurance_after: outcome.endurance_after.balance,
    }
}

/// Why a seal's shares were refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SealRejected(pub &'static str);

impl core::fmt::Display for SealRejected {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.0)
    }
}

/// A verified seal under judgement: its time, the fees it settles, its shares as verified and
/// each author's shares in it.
pub struct SealToJudge<'a> {
    pub time_unix: u64,
    pub settled_fees: Amount,
    pub verified: &'a VerifiedSeal,
    pub authors: &'a BTreeMap<Address, AuthorShares>,
}

/// What the judging validator knows: its clock, the last seal's time, the weight each author
/// has had for the grace period, its own Share-DAG and the fees it has seen paid.
pub struct ValidatorView<'a> {
    pub now_unix: u64,
    /// The previous seal's time (0 before Epoch 0's seal).
    pub last_seal_time_unix: u64,
    /// The network's epoch length where the rules bound how far one seal's time may move
    /// (`ProtocolRules::seal_time_cap`; [`seal_time_floor_secs`], [`seal_time_cap_secs`]).
    /// `None` where they don't: a seal's time then only may not go back.
    pub seal_time_cap_epoch_ms: Option<u64>,
    /// Each author's weight this validator has known of for the grace period.
    pub settled_work: &'a [(Address, u64)],
    pub dag: &'a EpochShareDag,
    pub share_meta: &'a BTreeMap<Address, (PublicKey, PublicKey)>,
    pub unsettled_fee_bits: i64,
}

/// The shares of a seal after every one has been checked ([`verify_seal_shares`]): the Share-DAG
/// they form, the authors who may be drawn for the next committee, and the key each author's
/// rewards are paid to.
pub struct VerifiedSeal {
    /// The seal's shares, checked, as a Share-DAG.
    pub dag: EpochShareDag,
    /// The seal's authors, by address, with their keys and vote weight. Each runs a node, so
    /// each may vote.
    pub directory: Vec<(Address, PublicKey, u16)>,
    /// The reward key of every author.
    pub reward_pks: BTreeMap<Address, PublicKey>,
}

impl VerifiedSeal {
    /// The work the seal credits to `author`.
    pub fn author_weight(&self, author: &Address) -> u64 {
        self.dag.worker_weight(author)
    }

    /// Authors in the seal: each runs a node, so each may vote.
    pub fn voting_author_count(&self) -> usize {
        self.directory.len()
    }
}

/// Checks every share of a seal for `sealing_epoch` against `rules` and the epoch's seed: its
/// epoch and author, the reward key its miner chose, its parents and its work. Changes nothing.
pub fn verify_seal_shares(
    rules: &RuleSchedule,
    sealing_epoch: EpochId,
    epoch_seed: &Hash32,
    last_seal_shares: &[(ComputeShare, PublicKey, PublicKey)],
    sealed_shares: &[(ComputeShare, PublicKey, PublicKey)],
) -> Result<VerifiedSeal, SealRejected> {
    verify_seal_shares_with_decay(
        rules,
        sealing_epoch,
        epoch_seed,
        last_seal_shares,
        sealed_shares,
        0,
    )
}

/// Stateless upper bound on the parent epoch's `min_difficulty_q8` (`SR-16`):
/// 1. Every CPU share admitted to the parent seal satisfied `digest_difficulty_q8(d) >= prev_q8`,
///    so `prev_q8 <= min_d digest_difficulty_q8(d)`.
/// 2. Starting from `floor_q8` at `Epoch 0`, difficulty rises by at most
///    [`MAX_UPWARD_EPOCH_STEP_Q8`] per epoch, so `prev_q8 <= floor_q8 + parent_epoch * step`.
fn stateless_parent_difficulty_ceiling_q8(
    floor_q8: u32,
    sealing_epoch: EpochId,
    last_seal_shares: &[(ComputeShare, PublicKey, PublicKey)],
) -> Option<u32> {
    let weakest_parent_q8 = last_seal_shares
        .iter()
        .filter_map(|(sh, _, _)| match &sh.work {
            WorkProof::CpuVm { digest, .. } => Some(digest_difficulty_q8(digest)),
            _ => None,
        })
        .min()?;
    let parent_epochs_from_genesis = sealing_epoch.0.saturating_sub(1).min(256) as u32;
    let genesis_ramp_ceiling = floor_q8
        .saturating_add(parent_epochs_from_genesis.saturating_mul(MAX_UPWARD_EPOCH_STEP_Q8));
    Some(weakest_parent_q8.min(genesis_ramp_ceiling))
}

/// [`verify_seal_shares`] with consensus-verifiable Dead-Man silence decay
/// (`max_silent_intervals`, derived from `seal.time_unix - last_seal_time_unix` and BFT round).
pub fn verify_seal_shares_with_decay(
    rules: &RuleSchedule,
    sealing_epoch: EpochId,
    epoch_seed: &Hash32,
    last_seal_shares: &[(ComputeShare, PublicKey, PublicKey)],
    sealed_shares: &[(ComputeShare, PublicKey, PublicKey)],
    max_silent_intervals: u64,
) -> Result<VerifiedSeal, SealRejected> {
    verify_seal_shares_with_bounded_decay(
        rules,
        sealing_epoch,
        epoch_seed,
        None,
        last_seal_shares,
        sealed_shares,
        max_silent_intervals,
    )
}

/// [`verify_seal_shares_with_decay`] with an optional explicit `prev_difficulty_q8` for the
/// upward difficulty step cap (`SR-16`). When `prev_difficulty_q8` is `None` (for example during
/// stateless parent-share verification), `prev_difficulty_q8` is bounded by the parent seal's
/// weakest admitted share and the genesis upward step-cap envelope so burst-capped seals verify
/// cleanly while steady high-difficulty epochs continue rejecting low-difficulty spam.
pub fn verify_seal_shares_with_bounded_decay(
    rules: &RuleSchedule,
    sealing_epoch: EpochId,
    epoch_seed: &Hash32,
    prev_difficulty_q8: Option<u32>,
    last_seal_shares: &[(ComputeShare, PublicKey, PublicKey)],
    sealed_shares: &[(ComputeShare, PublicKey, PublicKey)],
    max_silent_intervals: u64,
) -> Result<VerifiedSeal, SealRejected> {
    if sealing_epoch.0.checked_add(1).is_none() {
        return Err(SealRejected("seal epoch overflow"));
    }
    let r_sealing = rules.rules_at(sealing_epoch);
    let floor_q8 = r_sealing
        .min_cpu_zero_bits
        .saturating_mul(DIFFICULTY_Q8_ONE_BIT);
    let effective_prev_q8 = prev_difficulty_q8.or_else(|| {
        if r_sealing.dynamic_ponc_difficulty {
            stateless_parent_difficulty_ceiling_q8(floor_q8, sealing_epoch, last_seal_shares)
        } else {
            None
        }
    });
    let max_k = max_silent_intervals.min(64);
    let candidate_q8 = |k: u64| match effective_prev_q8 {
        Some(prev_q8) => {
            derive_decayed_difficulty_bounded_q8(r_sealing, Some(prev_q8), last_seal_shares, k)
        }
        None => derive_decayed_difficulty_q8(r_sealing, last_seal_shares, k),
    };
    // C-4: Keep the undecayed epoch baseline `base_q8` for `verified_weight` normalization while
    // using the decayed `effective_q8` strictly as the admission floor, so pre-decay and post-decay
    // shares verify side-by-side in one seal without `2^k` weight divergence.
    let base_q8 = candidate_q8(0);
    let effective_q8 = candidate_q8(max_k);
    let mut verified_dag = new_share_dag(rules, sealing_epoch, *epoch_seed)
        .with_min_difficulty_q8(effective_q8)
        .with_weight_base_q8(base_q8);
    let mut directory = Vec::with_capacity(sealed_shares.len());
    let mut reward_pks: BTreeMap<Address, PublicKey> = BTreeMap::new();

    // One reward key per author, so a seal can't pay an author's shares to different keys.
    let mut keys_named: BTreeMap<Address, &PublicKey> = BTreeMap::new();
    for (sh, _, rew_pk) in sealed_shares {
        if keys_named
            .insert(sh.author, rew_pk)
            .is_some_and(|earlier| earlier != rew_pk)
        {
            return Err(SealRejected(
                "a seal names two reward keys for one share author",
            ));
        }
    }

    // A seal credits each author (and each effective reward beneficiary, `CONS-10`) with no more
    // shares than a node keeps for it (its best two CPU shares and its best one state proof).
    let mut kept: BTreeMap<Address, [usize; 2]> = BTreeMap::new();
    let mut kept_beneficiaries: BTreeMap<Address, [usize; 2]> = BTreeMap::new();
    for (sh, _, _) in sealed_shares {
        let (slot, most) = match &sh.work {
            WorkProof::CpuVm { .. } => (0, MAX_CPU_SHARES_PER_WORKER),
            WorkProof::RecursiveZkState { .. } => (1, 1),
            WorkProof::EdgeRelay { .. } => continue,
            // Mining is for nodes: no network accepts the earn-only work phones once did.
            WorkProof::EarnOnlyCpu { .. } => {
                return Err(SealRejected(
                    "a seal carries earn-only work, which no network accepts",
                ));
            }
        };
        let counts = kept.entry(sh.author).or_default();
        counts[slot] += 1;
        let ben_counts = kept_beneficiaries
            .entry(sh.reward.unwrap_or(sh.author))
            .or_default();
        ben_counts[slot] += 1;
        if counts[slot] > most || ben_counts[slot] > most {
            return Err(SealRejected(
                "a seal credits an author with more shares than a node keeps for it",
            ));
        }
    }

    let mut ready_ids: BTreeSet<Hash32> = BTreeSet::new();
    let mut remaining: Vec<(ComputeShare, PublicKey, PublicKey)> = sealed_shares.to_vec();
    while !remaining.is_empty() {
        let before = remaining.len();
        let mut next_pass = Vec::new();
        for (sh, val_pk, rew_pk) in remaining {
            if sh.epoch != sealing_epoch || val_pk.to_address() != sh.author {
                return Err(SealRejected("invalid share author or epoch in a seal"));
            }
            // Whoever builds the seal chooses its shares, but not where their rewards go.
            if !share_reward_key_allowed(rules.rules_at(sealing_epoch), &sh, &val_pk, &rew_pk) {
                return Err(SealRejected(
                    "a share in a seal pays a reward key its miner didn't choose",
                ));
            }
            let parents_ready = sh.parents.iter().all(|p| ready_ids.contains(p));
            if parents_ready {
                let sh_id = sh.id;
                verified_dag
                    .submit_share(sh.clone())
                    .map_err(|_| SealRejected("a seal's PoNC proof is invalid"))?;
                ready_ids.insert(sh_id);
                if !reward_pks.contains_key(&sh.author) {
                    directory.push((sh.author, val_pk, 165u16));
                }
                reward_pks.insert(sh.author, rew_pk);
            } else {
                next_pass.push((sh, val_pk, rew_pk));
            }
        }
        if next_pass.len() == before {
            return Err(SealRejected(
                "a seal contains an unresolvable Share-DAG parent",
            ));
        }
        remaining = next_pass;
    }
    directory.sort_by_key(|(addr, _, _)| *addr);
    Ok(VerifiedSeal {
        dag: verified_dag,
        directory,
        reward_pks,
    })
}

/// Whether `seal` credits every settled author achievable inside a valid parent-closed seal
/// (`select_seal_shares(view.dag, view.share_meta)`, `CONS-01`) with at least that work, leaving
/// an author out only where the seal had no capacity for it or its ancestor closure.
pub fn covers_known_work(view: &ValidatorView<'_>, seal: &SealToJudge<'_>) -> bool {
    let mut selectable_cache: Option<(BTreeMap<Address, AuthorShares>, u128)> = None;
    let proposal_work: u128 = seal
        .verified
        .dag
        .shares()
        .iter()
        .map(|s| u128::from(s.verified_weight))
        .sum();
    for &(author, settled) in view.settled_work {
        if settled == 0 {
            continue;
        }
        let credited = seal.verified.author_weight(&author);
        if credited >= settled {
            continue;
        }
        if credited > 0 {
            return false;
        }
        let (selectable_authors, selectable_settled_work) =
            selectable_cache.get_or_insert_with(|| {
                let selected = select_seal_shares(view.dag, view.share_meta);
                let map = author_shares(&selected, |a| view.dag.worker_weight(a));
                let settled_map: BTreeMap<Address, u64> =
                    view.settled_work.iter().copied().collect();
                let achievable_settled: u128 = map
                    .keys()
                    .filter_map(|a| settled_map.get(a))
                    .map(|&w| u128::from(w))
                    .sum();
                (map, achievable_settled)
            });
        // CONS-01: If `author` is not even included in `select_seal_shares(view.dag, view.share_meta)`
        // (either missing from `view.dag` or excluded by parent-closed capacity bounds), do not
        // demand its inclusion in `seal`.
        let Some(own) = selectable_authors.get(&author) else {
            continue;
        };
        let omitted = AuthorShares {
            weight: settled,
            ..*own
        };
        if !omission_is_justified(seal.authors, &author, omitted)
            && proposal_work < *selectable_settled_work
        {
            return false;
        }
    }
    true
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// A validator's verdict on a proposed seal.
pub enum Verdict {
    Valid,
    Invalid,
    /// Everything checks out except that the seal settles fees this node hasn't seen paid yet.
    AwaitingFees,
    /// The seal lists contract operations this node does not hold yet.
    AwaitingOps,
    /// The seal reserves Accounts or stealth outputs whose payments have not all reached this
    /// node yet.
    AwaitingReserves,
}

/// A validator's verdict on a seal whose shares already verified. `first_proposal` is whether
/// the seal is proposed for the first time (a seal proposed again in a later round keeps the
/// time a quorum accepted then).
pub fn judge_seal(
    seal: &SealToJudge<'_>,
    first_proposal: bool,
    view: &ValidatorView<'_>,
) -> Verdict {
    judge_seal_with_ops(seal, first_proposal, view, 0, 0)
}

/// [`judge_seal`] with explicit `ops_count` (contract operations included in the seal body) and
/// `matured_fee_floor_bits` (`CONS-11`): rejects `settled_fees == 0` transaction/fee starvation
/// whenever known valid operations are sealed (`ops_count > 0`) or matured unsettled fees exist.
pub fn judge_seal_with_ops(
    seal: &SealToJudge<'_>,
    first_proposal: bool,
    view: &ValidatorView<'_>,
    ops_count: usize,
    matured_fee_floor_bits: u64,
) -> Verdict {
    if seal.time_unix > view.now_unix.saturating_add(SEAL_TIME_MAX_AHEAD_SECS) {
        return Verdict::Invalid;
    }
    // Consensus time moves forward by at least the floor and at most the cap per seal, whatever
    // the clocks say (`docs/CONSENSUS_PONC.md` §4.2.4). Epoch 0's seal has no previous seal.
    let last = view.last_seal_time_unix;
    let catching_up = match view.seal_time_cap_epoch_ms {
        None if seal.time_unix < last => return Verdict::Invalid,
        None => false,
        Some(_) if last == 0 => false,
        Some(epoch_interval_ms) => {
            let floor = last.saturating_add(seal_time_floor_secs(epoch_interval_ms));
            let cap = last.saturating_add(seal_time_cap_secs(epoch_interval_ms));
            if seal.time_unix < floor || seal.time_unix > cap {
                return Verdict::Invalid;
            }
            seal.time_unix == cap
        }
    };
    // A seal proposed again in a later round was dated when it was first proposed, and a quorum
    // of the committee accepted its time then. A seal dated exactly at the cap is consensus time
    // catching up after falling behind, so it may be further behind the clock.
    if first_proposal
        && !catching_up
        && seal.time_unix.saturating_add(SEAL_TIME_MAX_BEHIND_SECS) < view.now_unix
    {
        return Verdict::Invalid;
    }
    if seal.verified.voting_author_count() == 0 {
        return Verdict::Invalid;
    }
    if !covers_known_work(view, seal) {
        return Verdict::Invalid;
    }
    let seen_fees = view.unsettled_fee_bits.max(0) as u64;
    if seal.settled_fees.bits() > seen_fees {
        return Verdict::AwaitingFees;
    }
    // CONS-11: Prevent `settled_fees = 0` starvation when sealed ops or matured fees exist.
    let required_floor = matured_fee_floor_bits
        .min(seen_fees)
        .max(u64::from(ops_count > 0 && seen_fees > 0));
    if seal.settled_fees.bits() < required_floor || (ops_count > 0 && seal.settled_fees.is_zero()) {
        return Verdict::Invalid;
    }
    Verdict::Valid
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};
    use xcr_consensus::{NetworkProfile, RuleSchedule};
    use xcr_crypto::{Keypair, SignatureScheme};
    use xcr_ponc::{DIFFICULTY_Q8_ONE_BIT, WorkProof};
    use xcr_wire_protocol::p2p::MAX_EPOCH_SEAL_SHARES;

    use crate::epoch::{derive_epoch_difficulty_q8, new_share_dag};
    use crate::seal_shares::{author_shares, select_seal_shares};

    #[test]
    fn parent_closed_share_selection_prevents_over_cap_deadlock_and_eviction_orphaning() {
        let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let r0 = rules.rules_at(EpochId(0));
        let seed = Hash32([0x31; 32]);

        // --- Part A (`CONS-01` parent-eviction griefing attempt) ---
        let mut dag = new_share_dag(&rules, EpochId(0), seed);
        let mut meta = BTreeMap::new();
        let kp_a = Keypair::from_seed(SignatureScheme::Ed25519, [0x11; 32]);
        let kp_b = Keypair::from_seed(SignatureScheme::Ed25519, [0x22; 32]);
        meta.insert(kp_a.address(), (kp_a.public_key(), kp_a.public_key()));
        meta.insert(kp_b.address(), (kp_b.public_key(), kp_b.public_key()));

        let s_a0 = ComputeShare::mine_cpu_share(
            EpochId(0),
            &seed,
            kp_a.address(),
            None,
            vec![],
            0,
            r0.min_cpu_zero_bits,
            &r0.ponc_vm,
        );
        dag.submit_share(s_a0.clone()).expect("s_a0 valid");

        // Honest miner B chains off `s_a0`.
        let s_b = ComputeShare::mine_cpu_share(
            EpochId(0),
            &seed,
            kp_b.address(),
            None,
            vec![s_a0.id],
            0,
            r0.min_cpu_zero_bits,
            &r0.ponc_vm,
        );
        dag.submit_share(s_b.clone()).expect("s_b valid");

        // Miner A attempts to flood upgrades via live share intake (`upsert_best_cpu_share`) to
        // evict `s_a0` while `s_b` depends on it.
        let mut nonce_cursor = 1_000;
        for _ in 0..8 {
            let replacement = ComputeShare::mine_cpu_share(
                EpochId(0),
                &seed,
                kp_a.address(),
                None,
                vec![],
                nonce_cursor,
                r0.min_cpu_zero_bits + 2,
                &r0.ponc_vm,
            );
            nonce_cursor = match &replacement.work {
                WorkProof::CpuVm { nonce, .. } => nonce + 1,
                _ => nonce_cursor + 1,
            };
            let _ = dag.upsert_best_cpu_share(replacement).expect("no error");
        }

        let selected = select_seal_shares(&dag, &meta);
        let selected_ids: BTreeSet<Hash32> = selected.iter().map(|(s, _, _)| s.id).collect();
        assert!(
            selected_ids.contains(&s_a0.id),
            "referenced parent s_a0 must never be evicted"
        );
        assert!(
            selected_ids.contains(&s_b.id),
            "honest descendant s_b must never be orphaned"
        );
        let verified_a =
            verify_seal_shares(&rules, EpochId(0), &seed, &[], &selected).expect("selected valid");
        let authors_a = author_shares(&selected, |addr| verified_a.author_weight(addr));
        let settled_a: Vec<(Address, u64)> = meta
            .keys()
            .map(|addr| (*addr, dag.worker_weight(addr)))
            .collect();
        let verdict_a = judge_seal(
            &SealToJudge {
                time_unix: 1_000,
                verified: &verified_a,
                authors: &authors_a,
                settled_fees: Amount::ZERO,
            },
            true,
            &ValidatorView {
                now_unix: 1_000,
                last_seal_time_unix: 0,
                seal_time_cap_epoch_ms: Some(60_000),
                settled_work: &settled_a,
                dag: &dag,
                share_meta: &meta,
                unsettled_fee_bits: 0,
            },
        );
        assert_eq!(verdict_a, Verdict::Valid);

        // --- Part B (`CONS-01` > MAX_EPOCH_SEAL_SHARES cap parent-closed selection & liveness) ---
        let fast_rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_activation(EpochId(1), |r| {
                r.min_cpu_zero_bits = 1;
                r.ponc_vm = xcr_ponc::PoncVmConfig {
                    scratchpad_words: 64,
                    rounds: 64,
                };
            })
            .expect("fast local test rules");
        let rf = fast_rules.rules_at(EpochId(1));
        let mut big_dag = new_share_dag(&fast_rules, EpochId(1), seed);
        let mut big_meta = BTreeMap::new();
        let total_authors = MAX_EPOCH_SEAL_SHARES + 8; // 520 > 512 cap

        // Mine `heavy_child`'s parent `light_parent` with exact 1-zero-bit difficulty so every
        // 2-zero-bit middle author outranks `light_parent` (`ranked 520th` overall).
        let kp_light = Keypair::from_seed(SignatureScheme::Ed25519, [0xff; 32]);
        big_meta.insert(
            kp_light.address(),
            (kp_light.public_key(), kp_light.public_key()),
        );
        let mut light_nonce = 0u64;
        let light_parent = loop {
            if let Some(sh) = ComputeShare::try_cpu_share_at_nonce(
                EpochId(1),
                &seed,
                kp_light.address(),
                None,
                vec![],
                light_nonce,
                rf.min_cpu_zero_bits,
                &rf.ponc_vm,
            ) && ComputeShare::try_cpu_share_at_nonce(
                EpochId(1),
                &seed,
                kp_light.address(),
                None,
                vec![],
                light_nonce,
                rf.min_cpu_zero_bits + 1,
                &rf.ponc_vm,
            )
            .is_none()
            {
                break sh;
            }
            light_nonce += 1;
        };
        big_dag.submit_share(light_parent.clone()).unwrap();

        let mut max_mid_weight = 0u64;
        // Insert 518 middle authors with strictly higher weight (`>= min_cpu_zero_bits + 1`).
        for idx in 1..(total_authors - 1) {
            let mut seed_bytes = [0x50u8; 32];
            seed_bytes[0] = (idx & 0xff) as u8;
            seed_bytes[1] = ((idx >> 8) & 0xff) as u8;
            let kp = Keypair::from_seed(SignatureScheme::Ed25519, seed_bytes);
            big_meta.insert(kp.address(), (kp.public_key(), kp.public_key()));
            let sh = ComputeShare::mine_cpu_share(
                EpochId(1),
                &seed,
                kp.address(),
                None,
                vec![],
                0,
                rf.min_cpu_zero_bits + 1,
                &rf.ponc_vm,
            );
            assert!(sh.verified_weight > light_parent.verified_weight);
            max_mid_weight = max_mid_weight.max(sh.verified_weight);
            big_dag.submit_share(sh).unwrap();
        }

        // Heaviest author chains directly off `light_parent` (`ranked 520th`)!
        // Naive top-512 truncation would drop `light_parent` and cascade-orphan `heavy_child`,
        // deadlocking `judge_seal`!
        let kp_heavy = Keypair::from_seed(SignatureScheme::Ed25519, [0x01; 32]);
        big_meta.insert(
            kp_heavy.address(),
            (kp_heavy.public_key(), kp_heavy.public_key()),
        );
        let mut heavy_nonce = 0u64;
        let heavy_child = loop {
            let sh = ComputeShare::mine_cpu_share(
                EpochId(1),
                &seed,
                kp_heavy.address(),
                None,
                vec![light_parent.id],
                heavy_nonce,
                rf.min_cpu_zero_bits + 4,
                &rf.ponc_vm,
            );
            if sh.verified_weight > max_mid_weight {
                break sh;
            }
            heavy_nonce = match &sh.work {
                WorkProof::CpuVm { nonce, .. } => nonce + 1,
                _ => heavy_nonce + 1,
            };
        };
        big_dag.submit_share(heavy_child.clone()).unwrap();
        assert_eq!(big_dag.shares().len(), total_authors);

        let selected_big = select_seal_shares(&big_dag, &big_meta);
        assert_eq!(selected_big.len(), MAX_EPOCH_SEAL_SHARES);
        let selected_big_ids: BTreeSet<Hash32> =
            selected_big.iter().map(|(s, _, _)| s.id).collect();
        assert!(
            selected_big_ids.contains(&heavy_child.id)
                && selected_big_ids.contains(&light_parent.id),
            "parent-closed selection must retain light_parent so heavy_child is not orphaned"
        );

        let verified_big = verify_seal_shares(&fast_rules, EpochId(1), &seed, &[], &selected_big)
            .expect("512-share parent-closed selection must verify cleanly");
        let authors_big = author_shares(&selected_big, |addr| verified_big.author_weight(addr));
        // Every one of the 520 authors is settled in `ValidatorView`: proves `covers_known_work`
        // compares against parent-closed selectable work rather than raw 520-author settled work!
        let settled_big: Vec<(Address, u64)> = big_meta
            .keys()
            .map(|addr| (*addr, big_dag.worker_weight(addr)))
            .collect();
        let verdict_big = judge_seal(
            &SealToJudge {
                time_unix: 1_000,
                verified: &verified_big,
                authors: &authors_big,
                settled_fees: Amount::ZERO,
            },
            true,
            &ValidatorView {
                now_unix: 1_000,
                last_seal_time_unix: 0,
                seal_time_cap_epoch_ms: Some(60_000),
                settled_work: &settled_big,
                dag: &big_dag,
                share_meta: &big_meta,
                unsettled_fee_bits: 0,
            },
        );
        assert_eq!(
            verdict_big,
            Verdict::Valid,
            "judge_seal must compare against parent-closed achievable work and never deadlock >512"
        );
    }

    #[test]
    fn sparse_difficulty_clamp_fee_starvation_guard_and_multi_share_entropy() {
        let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let mut dyn_rules = *rules.rules_at(EpochId(0));
        dyn_rules.dynamic_ponc_difficulty = true;
        dyn_rules.min_cpu_zero_bits = 10;

        // 1. CONS-10: Sparse window (10 shares at 24.0 zero bits, < 192 target) steps down by at
        //    most 1.0 bit (`23.0` bits) instead of collapsing toward the `10.0`-bit genesis floor.
        let kp = Keypair::from_seed(SignatureScheme::Ed25519, [0x77; 32]);
        let mut digest_24 = [0xffu8; 32];
        digest_24[0] = 0;
        digest_24[1] = 0;
        digest_24[2] = 0; // 24 leading zero bits (`24 * 256` + frac)
        let sparse_shares: Vec<(ComputeShare, PublicKey, PublicKey)> = (0..10u64)
            .map(|n| {
                let s = ComputeShare {
                    id: Hash32([n as u8; 32]),
                    epoch: EpochId(0),
                    author: kp.address(),
                    parents: vec![],
                    work: WorkProof::CpuVm {
                        nonce: n,
                        digest: Hash32(digest_24),
                    },
                    verified_weight: 1 << 24,
                    signal_bits: 0,
                    reward: None,
                };
                (s, kp.public_key(), kp.public_key())
            })
            .collect();
        let next_q8 = derive_epoch_difficulty_q8(&dyn_rules, &sparse_shares);
        assert!(
            (23 * DIFFICULTY_Q8_ONE_BIT..24 * DIFFICULTY_Q8_ONE_BIT + 256).contains(&next_q8),
            "sparse window must step down by <= 1.0 bit from parent shares, got {next_q8}"
        );

        // 2. CONS-11: `judge_seal_with_ops` rejects `settled_fees == 0` starvation when ops or
        //    matured fees exist, and `seal_outcome` entropy is invariant to `settled_fees` while
        //    mixing every share's PoW digest.
        let seed = Hash32([0x88; 32]);
        let r0 = rules.rules_at(EpochId(0));
        let mut dag = new_share_dag(&rules, EpochId(0), seed);
        let mut meta = BTreeMap::new();
        let kp1 = Keypair::from_seed(SignatureScheme::Ed25519, [0x91; 32]);
        let kp2 = Keypair::from_seed(SignatureScheme::Ed25519, [0x92; 32]);
        meta.insert(kp1.address(), (kp1.public_key(), kp1.public_key()));
        meta.insert(kp2.address(), (kp2.public_key(), kp2.public_key()));
        let sh1 = ComputeShare::mine_cpu_share(
            EpochId(0),
            &seed,
            kp1.address(),
            None,
            vec![],
            0,
            r0.min_cpu_zero_bits,
            &r0.ponc_vm,
        );
        let sh2 = ComputeShare::mine_cpu_share(
            EpochId(0),
            &seed,
            kp2.address(),
            None,
            vec![],
            0,
            r0.min_cpu_zero_bits,
            &r0.ponc_vm,
        );
        let sh2_alt = ComputeShare::mine_cpu_share(
            EpochId(0),
            &seed,
            kp2.address(),
            None,
            vec![],
            999,
            r0.min_cpu_zero_bits,
            &r0.ponc_vm,
        );
        dag.submit_share(sh1.clone()).unwrap();
        dag.submit_share(sh2.clone()).unwrap();

        let selected = select_seal_shares(&dag, &meta);
        let verified = verify_seal_shares(&rules, EpochId(0), &seed, &[], &selected).unwrap();
        let authors = author_shares(&selected, |addr| verified.author_weight(addr));
        let settled_two: Vec<(Address, u64)> = meta
            .keys()
            .map(|addr| (*addr, dag.worker_weight(addr)))
            .collect();
        let view = ValidatorView {
            now_unix: 1_000,
            last_seal_time_unix: 0,
            seal_time_cap_epoch_ms: Some(60_000),
            settled_work: &settled_two,
            dag: &dag,
            share_meta: &meta,
            unsettled_fee_bits: 5_000,
        };

        // Starving fees (`settled_fees = 0`) when `ops_count = 1` or `matured_fee_floor_bits = 500` -> Invalid!
        assert_eq!(
            judge_seal_with_ops(
                &SealToJudge {
                    time_unix: 1_000,
                    verified: &verified,
                    authors: &authors,
                    settled_fees: Amount::ZERO,
                },
                true,
                &view,
                1,
                0,
            ),
            Verdict::Invalid
        );
        assert_eq!(
            judge_seal_with_ops(
                &SealToJudge {
                    time_unix: 1_000,
                    verified: &verified,
                    authors: &authors,
                    settled_fees: Amount::from_bits(499),
                },
                true,
                &view,
                1,
                500,
            ),
            Verdict::Invalid
        );
        assert_eq!(
            judge_seal_with_ops(
                &SealToJudge {
                    time_unix: 1_000,
                    verified: &verified,
                    authors: &authors,
                    settled_fees: Amount::from_bits(500),
                },
                true,
                &view,
                1,
                500,
            ),
            Verdict::Valid
        );

        // `next_epoch_seed` is invariant to `settled_fees` (no fee-omission seed grinding)
        // and changes when any share's PoW digest changes.
        let out_zero_fee = seal_outcome(
            &rules,
            EpochId(0),
            &seed,
            Amount::ZERO,
            SupplyBeforeSeal::default(),
            &verified,
            SecurityEndurancePool::default(),
        );
        let out_nonzero_fee = seal_outcome(
            &rules,
            EpochId(0),
            &seed,
            Amount::from_bits(5_000),
            SupplyBeforeSeal::default(),
            &verified,
            SecurityEndurancePool::default(),
        );
        assert_eq!(
            out_zero_fee.next_epoch_seed, out_nonzero_fee.next_epoch_seed,
            "proposer fee selection must not grind next_epoch_seed"
        );

        let alt_shares = vec![
            (sh1, kp1.public_key(), kp1.public_key()),
            (sh2_alt, kp2.public_key(), kp2.public_key()),
        ];
        let verified_alt = verify_seal_shares(&rules, EpochId(0), &seed, &[], &alt_shares).unwrap();
        let out_alt = seal_outcome(
            &rules,
            EpochId(0),
            &seed,
            Amount::ZERO,
            SupplyBeforeSeal::default(),
            &verified_alt,
            SecurityEndurancePool::default(),
        );
        assert_ne!(
            out_zero_fee.next_epoch_seed, out_alt.next_epoch_seed,
            "changing any share's PoW digest must change multi-share next_epoch_seed"
        );
    }

    /// CLAIM-SAFE-18
    #[test]
    fn supply_line_sequential_seed_delay_and_bounded_difficulty_verification() {
        // 1. SR-21: Networks with `supply_line` enabled run `DEFAULT_SEED_VDF_ITERATIONS` (4,096)
        //    sequential delay steps over the canonical Share-DAG commitment before deriving
        //    `next_epoch_seed`.
        let supply_rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_activation(EpochId(1), |r| {
                r.supply_line = true;
            })
            .expect("supply_line test schedule");
        let seed = Hash32([0x44; 32]);
        let r1 = supply_rules.rules_at(EpochId(1));
        let kp = Keypair::from_seed(SignatureScheme::Ed25519, [0x61; 32]);
        let sh = ComputeShare::mine_cpu_share(
            EpochId(1),
            &seed,
            kp.address(),
            None,
            vec![],
            0,
            r1.min_cpu_zero_bits,
            &r1.ponc_vm,
        );
        let shares = vec![(sh.clone(), kp.public_key(), kp.public_key())];
        let verified = verify_seal_shares(&supply_rules, EpochId(1), &seed, &[], &shares).unwrap();
        let outcome = seal_outcome(
            &supply_rules,
            EpochId(1),
            &seed,
            Amount::ZERO,
            SupplyBeforeSeal::default(),
            &verified,
            SecurityEndurancePool::default(),
        );
        let pow = match &sh.work {
            WorkProof::CpuVm { digest, .. } => *digest,
            _ => unreachable!(),
        };
        let mut commitment = Vec::new();
        commitment.extend_from_slice(seed.as_bytes());
        commitment.extend_from_slice(&1u64.to_le_bytes());
        commitment.extend_from_slice(&1u32.to_le_bytes());
        commitment.extend_from_slice(sh.id.as_bytes());
        commitment.extend_from_slice(pow.as_bytes());
        let mut seal_digest = domain_hash("XCR.MESH.SEAL_ENTROPY.V2", &[&commitment]);
        for step in 0u32..64 {
            seal_digest = domain_hash(
                "XCR.MESH.SEAL_ENTROPY_STEP.V2",
                &[&step.to_le_bytes(), seal_digest.as_bytes()],
            );
        }
        let sorted_share_root = sorted_share_id_commitment(&[sh.id]);
        assert_ne!(seal_digest, sorted_share_root);
        let vdf = xcr_consensus::sequential_seed_delay::prove_ungrindable_epoch_seed(
            &seed,
            EpochId(2),
            &seal_digest,
            &sorted_share_root,
            xcr_consensus::sequential_seed_delay::DEFAULT_SEED_VDF_ITERATIONS,
        );
        let expected_seed = derive_epoch_seed(supply_rules.network(), EpochId(2), &vdf.output_seed);
        let undelayed_seed = derive_epoch_seed(supply_rules.network(), EpochId(2), &seal_digest);
        assert_eq!(outcome.next_epoch_seed, expected_seed);
        assert_ne!(outcome.next_epoch_seed, undelayed_seed);

        // 2. SR-16: `verify_seal_shares_with_decay` and `verify_seal_shares_with_bounded_decay`
        //    bound upward single-epoch bursts by `+1.0` bit without allowing low-difficulty spam
        //    on steady high-difficulty chains.
        let dyn_schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_activation(EpochId(1), |r| {
                r.dynamic_ponc_difficulty = true;
                r.min_cpu_zero_bits = 1;
                r.ponc_vm = xcr_ponc::PoncVmConfig {
                    scratchpad_words: 64,
                    rounds: 64,
                };
            })
            .expect("dynamic test schedule");
        let rd = dyn_schedule.rules_at(EpochId(1));
        let floor_q8 = rd.min_cpu_zero_bits * DIFFICULTY_Q8_ONE_BIT; // 1.0 bit = 256
        let mut burst_digest = [0xffu8; 32];
        burst_digest[0] = 0; // >= 8 leading zero bits (vs 1-bit parent floor)
        let parent_weight =
            xcr_ponc::canonical_cpu_share_weight_at_q8(&Hash32(burst_digest), floor_q8);
        let parent_burst: Vec<(ComputeShare, PublicKey, PublicKey)> = (0
            ..xcr_ponc::DEFAULT_TARGET_EPOCH_SHARES)
            .map(|i| {
                let s = ComputeShare {
                    id: Hash32([(i & 0xff) as u8; 32]),
                    epoch: EpochId(0),
                    author: kp.address(),
                    parents: vec![],
                    work: WorkProof::CpuVm {
                        nonce: i as u64,
                        digest: Hash32(burst_digest),
                    },
                    verified_weight: parent_weight,
                    signal_bits: 0,
                    reward: None,
                };
                (s, kp.public_key(), kp.public_key())
            })
            .collect();

        let bounded_child_q8 =
            crate::epoch::derive_epoch_difficulty_bounded_q8(rd, Some(floor_q8), &parent_burst);
        assert_eq!(bounded_child_q8, floor_q8 + MAX_UPWARD_EPOCH_STEP_Q8); // 2.0 bits, not 8.0 bits

        // Mine a child share at 2 zero bits (`bounded_child_q8`), well below the 8-bit burst.
        let seed1 = Hash32([0x55; 32]);
        let mut nonce = 0u64;
        let child_share = loop {
            let candidate = ComputeShare::mine_cpu_share(
                EpochId(1),
                &seed1,
                kp.address(),
                None,
                vec![],
                nonce,
                2,
                &rd.ponc_vm,
            );
            let d = match &candidate.work {
                WorkProof::CpuVm { digest, .. } => digest,
                _ => unreachable!(),
            };
            if digest_difficulty_q8(d) < 6 * DIFFICULTY_Q8_ONE_BIT {
                break candidate;
            }
            nonce = match &candidate.work {
                WorkProof::CpuVm { nonce: n, .. } => n + 1,
                _ => nonce + 1,
            };
        };
        let child_sealed = vec![(child_share, kp.public_key(), kp.public_key())];
        verify_seal_shares(
            &dyn_schedule,
            EpochId(1),
            &seed1,
            &parent_burst,
            &child_sealed,
        )
        .expect("bounded +1.0 bit child share at Epoch 1 must verify after Epoch 0 burst");

        // At Epoch 20 on a steady 8-bit chain (`prev_difficulty_q8 = None`), a 2-bit spam share is
        // rejected, while explicit `Some(floor_q8)` accepts a genuine burst-capped Epoch 20 share.
        let mut nonce20 = 0u64;
        let share_e20 = loop {
            let candidate = ComputeShare::mine_cpu_share(
                EpochId(20),
                &seed1,
                kp.address(),
                None,
                vec![],
                nonce20,
                2,
                &rd.ponc_vm,
            );
            let d = match &candidate.work {
                WorkProof::CpuVm { digest, .. } => digest,
                _ => unreachable!(),
            };
            if digest_difficulty_q8(d) < 6 * DIFFICULTY_Q8_ONE_BIT {
                break candidate;
            }
            nonce20 = match &candidate.work {
                WorkProof::CpuVm { nonce: n, .. } => n + 1,
                _ => nonce20 + 1,
            };
        };
        let sealed_e20 = vec![(share_e20, kp.public_key(), kp.public_key())];
        assert!(
            verify_seal_shares(
                &dyn_schedule,
                EpochId(20),
                &seed1,
                &parent_burst,
                &sealed_e20
            )
            .is_err(),
            "steady high-difficulty chain at Epoch 20 must reject 2-bit spam without prior low difficulty"
        );
        verify_seal_shares_with_bounded_decay(
            &dyn_schedule,
            EpochId(20),
            &seed1,
            Some(floor_q8),
            &parent_burst,
            &sealed_e20,
            0,
        )
        .expect("explicit prev_difficulty_q8 = floor_q8 caps upward step at Epoch 20");
    }

    #[test]
    fn launch_hour_equalizes_committee_seats_without_altering_work_proportional_payouts() {
        let schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_activation(EpochId(1), |r| {
                r.launch_equal_seat_epochs = xcr_consensus::LAUNCH_EQUAL_SEAT_EPOCHS;
                r.cohort_committee_rotation = true;
                r.min_cpu_zero_bits = 1;
                r.ponc_vm = xcr_ponc::PoncVmConfig {
                    scratchpad_words: 64,
                    rounds: 64,
                };
            })
            .expect("launch-hour test schedule");

        let kps: Vec<Keypair> = (0..4u8)
            .map(|i| Keypair::from_seed(SignatureScheme::Ed25519, [0x70 + i; 32]))
            .collect();
        let heavy_addr = kps[0].address();

        // Seal both inside launch hour (`sealing_epoch = 1` -> `next_epoch = 2 < 60`, and
        // `sealing_epoch = 58` -> `next_epoch = 59 < 60`) and right at exit
        // (`sealing_epoch = 59` -> `next_epoch = 60 >= 60`).
        for &sealing_ep in &[1u64, 58, 59] {
            let epoch = EpochId(sealing_ep);
            let r = schedule.rules_at(epoch);
            let seed = Hash32([sealing_ep as u8; 32]);

            let mut shares = Vec::with_capacity(4);
            // Miner 0 mines a much heavier share (`min_cpu_zero_bits + 5`); Miners 1..=3 mine
            // exact `min_cpu_zero_bits` shares so Miner 0 has >= 16x the raw PoNC work!
            let heavy_sh = ComputeShare::mine_cpu_share(
                epoch,
                &seed,
                heavy_addr,
                None,
                vec![],
                0,
                r.min_cpu_zero_bits + 5,
                &r.ponc_vm,
            );
            shares.push((heavy_sh.clone(), kps[0].public_key(), kps[0].public_key()));

            let mut max_light_weight = 0u64;
            for kp in &kps[1..] {
                let mut nonce = 0u64;
                let light_sh = loop {
                    if let Some(sh) = ComputeShare::try_cpu_share_at_nonce(
                        epoch,
                        &seed,
                        kp.address(),
                        None,
                        vec![],
                        nonce,
                        r.min_cpu_zero_bits,
                        &r.ponc_vm,
                    ) && ComputeShare::try_cpu_share_at_nonce(
                        epoch,
                        &seed,
                        kp.address(),
                        None,
                        vec![],
                        nonce,
                        r.min_cpu_zero_bits + 1,
                        &r.ponc_vm,
                    )
                    .is_none()
                    {
                        break sh;
                    }
                    nonce += 1;
                };
                max_light_weight = max_light_weight.max(light_sh.verified_weight);
                shares.push((light_sh, kp.public_key(), kp.public_key()));
            }
            assert!(heavy_sh.verified_weight >= max_light_weight * 16);

            let verified = verify_seal_shares(&schedule, epoch, &seed, &[], &shares).unwrap();
            let outcome = seal_outcome(
                &schedule,
                epoch,
                &seed,
                Amount::ZERO,
                SupplyBeforeSeal::default(),
                &verified,
                SecurityEndurancePool::default(),
            );

            // 1. Mining payouts (`100 XCR` = `100_000_000` bits) remain 100% work-proportional in ALL epochs!
            let total_paid: u64 = outcome
                .settlement
                .payouts
                .iter()
                .map(|(_, amt, _)| amt.bits())
                .sum();
            assert_eq!(total_paid, crate::money::epoch_emission(epoch).bits());
            let heavy_payout = outcome
                .settlement
                .payouts
                .iter()
                .find(|(a, _, _)| *a == heavy_addr)
                .expect("heavy miner paid");
            assert_eq!(heavy_payout.2, heavy_sh.verified_weight);
            for (addr, amt, raw_w) in &outcome.settlement.payouts {
                if *addr != heavy_addr {
                    assert!(
                        heavy_payout.1.bits() >= amt.bits() * 16,
                        "epoch {sealing_ep}: heavy payout {} must stay >= 16x light payout {}",
                        heavy_payout.1.bits(),
                        amt.bits()
                    );
                    assert!(*raw_w <= max_light_weight);
                }
            }

            // 2. Committee weights equalize to `1` for `next_epoch < 60` (`2` and `59`), and switch
            //    to proportional PoNC weights (with `< 1/3` BFT cap) at `next_epoch == 60`!
            let next_epoch = sealing_ep + 1;
            assert_eq!(outcome.next_committee.epoch, EpochId(next_epoch));
            assert_eq!(outcome.next_committee.members().len(), 4);
            if next_epoch < xcr_consensus::LAUNCH_EQUAL_SEAT_EPOCHS {
                for m in outcome.next_committee.members() {
                    assert_eq!(
                        m.weight, 1,
                        "next_epoch {next_epoch} must use 1-seat equal weight"
                    );
                }
                assert_eq!(outcome.next_committee.total_weight(), 4);
                assert_eq!(outcome.next_committee.quorum_threshold(), 3);
            } else {
                let heavy_member = outcome
                    .next_committee
                    .get_member(&heavy_addr)
                    .expect("heavy miner in committee");
                for m in outcome.next_committee.members() {
                    if m.address != heavy_addr {
                        assert!(
                            heavy_member.weight > m.weight,
                            "next_epoch {next_epoch} must restore proportional PoNC voting weight"
                        );
                    }
                }
                assert!(
                    u128::from(heavy_member.weight) * 3
                        < u128::from(outcome.next_committee.total_weight())
                );
            }
        }
    }

    #[test]
    fn c4_mixed_pre_and_post_silence_decay_shares_verify_in_one_seal() {
        let schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_activation(EpochId(1), |r| {
                r.dynamic_ponc_difficulty = true;
                r.min_cpu_zero_bits = 13;
                r.ponc_vm = xcr_ponc::PoncVmConfig {
                    scratchpad_words: 64,
                    rounds: 64,
                };
            })
            .expect("dynamic 13-bit test schedule");
        let r1 = schedule.rules_at(EpochId(1));
        let base_q8 = 13 * DIFFICULTY_Q8_ONE_BIT;
        let decayed_q8 = 12 * DIFFICULTY_Q8_ONE_BIT;
        let seed = Hash32([0xc4; 32]);

        let kp_pre = Keypair::from_seed(SignatureScheme::Ed25519, [0x11; 32]);
        let kp_post = Keypair::from_seed(SignatureScheme::Ed25519, [0x22; 32]);
        let kp_low = Keypair::from_seed(SignatureScheme::Ed25519, [0x33; 32]);

        // Pre-decay share meeting the 13-bit baseline:
        let pre_share = ComputeShare::mine_cpu_share_with_baseline(
            EpochId(1),
            &seed,
            kp_pre.address(),
            None,
            vec![],
            0,
            0,
            base_q8,
            base_q8,
            &r1.ponc_vm,
        );
        // Post-decay share in [12 bits, 13 bits) with weight normalized to undecayed 13-bit base_q8:
        let mut nonce = 0u64;
        let post_share = loop {
            let sh = ComputeShare::mine_cpu_share_with_baseline(
                EpochId(1),
                &seed,
                kp_post.address(),
                None,
                vec![],
                nonce,
                0,
                decayed_q8,
                base_q8,
                &r1.ponc_vm,
            );
            let WorkProof::CpuVm {
                nonce: found_nonce,
                digest,
            } = sh.work
            else {
                unreachable!()
            };
            if digest_difficulty_q8(&digest) < base_q8 {
                break sh;
            }
            nonce = found_nonce.wrapping_add(1);
        };
        // Below-decayed-floor share (< 12 bits) that must still be rejected at 1 silent interval:
        let mut low_nonce = 0u64;
        let low_share = loop {
            let sh = ComputeShare::mine_cpu_share_with_baseline(
                EpochId(1),
                &seed,
                kp_low.address(),
                None,
                vec![],
                low_nonce,
                0,
                11 * DIFFICULTY_Q8_ONE_BIT,
                base_q8,
                &r1.ponc_vm,
            );
            let WorkProof::CpuVm {
                nonce: found_nonce,
                digest,
            } = sh.work
            else {
                unreachable!()
            };
            if digest_difficulty_q8(&digest) < decayed_q8 {
                break sh;
            }
            low_nonce = found_nonce.wrapping_add(1);
        };

        let mixed = vec![
            (pre_share.clone(), kp_pre.public_key(), kp_pre.public_key()),
            (
                post_share.clone(),
                kp_post.public_key(),
                kp_post.public_key(),
            ),
        ];
        // Both orderings (`[pre, post]` and `[post, pre]`) MUST verify cleanly at 1 silent interval!
        let verified_a =
            verify_seal_shares_with_decay(&schedule, EpochId(1), &seed, &[], &mixed, 1)
                .expect("mixed pre-decay (13-bit) + post-decay (12-bit) seal must verify");
        assert_eq!(verified_a.dag.shares().len(), 2);
        assert_eq!(
            verified_a.author_weight(&kp_pre.address()),
            pre_share.verified_weight
        );
        assert_eq!(
            verified_a.author_weight(&kp_post.address()),
            post_share.verified_weight
        );

        let mixed_rev = vec![mixed[1].clone(), mixed[0].clone()];
        let verified_b =
            verify_seal_shares_with_decay(&schedule, EpochId(1), &seed, &[], &mixed_rev, 1)
                .expect("reversed post+pre seal must verify identically");
        assert_eq!(verified_b.dag.shares().len(), 2);

        // Without silence decay (`max_silent_intervals = 0`), the 12-bit share is rejected:
        assert!(verify_seal_shares_with_decay(&schedule, EpochId(1), &seed, &[], &mixed, 0).is_err());

        // An 11-bit share is still rejected at `max_silent_intervals = 1`:
        let with_low = vec![
            mixed[0].clone(),
            (low_share, kp_low.public_key(), kp_low.public_key()),
        ];
        assert!(
            verify_seal_shares_with_decay(&schedule, EpochId(1), &seed, &[], &with_low, 1).is_err()
        );
    }
}
