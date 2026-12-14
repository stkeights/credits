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

//! The chain of certified seals, and how a node that catches up checks it.
//!
//! A node that falls behind must not take a peer's word for the epoch, its seed or its
//! committee, nor for the ledger it would adopt (audit finding XCR-04). It checks instead a
//! chain of seal headers from a point it already trusts: Epoch 0's seal, valid by its work, or
//! the latest seal it applied itself. Each later seal must carry the certificate of the
//! committee the seal before it elected, and names in its header the committee it elects in
//! turn, so trust is handed from committee to committee and never taken from the peer.
//!
//! A ledger snapshot is taken right after one of those seals. The ledger's state root cannot be
//! in a seal's id (instant payments are not ordered by seals), so it is attested by the next
//! seal's certificate: its precommits name the state root each signer held when it applied the
//! seal, and a snapshot is adopted only when precommits holding more than a third of that
//! committee's weight name its root ([`check_certified_snapshot`]). Members holding less than a
//! third may be faulty, so at least one honest member held exactly that state.
//!
//! **Checkpoints.** Walking every seal from Epoch 0 grows without bound (each certificate holds
//! up to 21 hybrid signatures, about 50 KB). Every [`checkpoint_interval`] epochs, the members of
//! the committee that the previous checkpoint seal elected also sign a handover to the new
//! checkpoint seal ([`HandoverCertificate`]). A chain may then go from one checkpoint to the
//! next with a single link proven by that handover ([`SealProof::Handover`]), so a joiner checks
//! one link per checkpoint interval plus the seals since the last checkpoint, and a node keeps
//! only those. Trust still passes only from a committee to the committee it elected or vouched
//! for, starting from a seal the joiner already trusts.

use std::collections::BTreeMap;

use xcr_consensus::{
    HandoverCertificate, NetworkProfile, QuorumCommittee, QuorumMember, RuleSchedule,
    SealCertificate,
};
use xcr_crypto::{HybridKeyBundle, PublicKey};
use xcr_ponc::{ComputeShare, WorkProof};
use xcr_primitives::{
    Address, Amount, ChainDomain, DigestWidth, EpochId, Hash32, SecurityEndurancePool,
    StateCommitment,
};
use xcr_wire_protocol::p2p::{SealHeader, SealReserves};

use crate::epoch::prolonged_silence_elapsed_intervals;
use crate::seal::{
    SealShares, SupplyBeforeSeal, committee_root, seal_body_digest, seal_body_digest_v2,
    seal_header_id, seal_outcome, seal_outcome_with_context, verify_seal_shares,
    verify_seal_shares_with_decay,
};

/// Canonical Mainnet `Epoch 0` seal pin (`None` prior to launch; set in the first post-launch
/// release to refuse costless post-launch Sybil `Epoch 0` seal forgeries, `CONS-02`).
pub const MAINNET_GENESIS_SEAL_ID: Option<Hash32> = None;

/// Why a chain of seals was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainRejected(pub &'static str);

impl core::fmt::Display for ChainRejected {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.0)
    }
}

/// Epochs between two checkpoints: a checkpoint seal is the seal of an epoch that is a
/// multiple of this (Epoch 0's seal is the first). About a day on the public networks (one
/// epoch a minute) and a few seconds on a development network.
pub const fn checkpoint_interval(network: NetworkProfile) -> u64 {
    match network {
        NetworkProfile::Mainnet | NetworkProfile::TestnetBeta => 1_440,
        NetworkProfile::LocalDevnet => 8,
    }
}

/// Whether the seal of `epoch` is a checkpoint seal on `network`.
pub const fn is_checkpoint(network: NetworkProfile, epoch: EpochId) -> bool {
    epoch.0.is_multiple_of(checkpoint_interval(network))
}

/// What proves one seal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SealProof {
    /// Epoch 0's seal, valid by the work of its shares (no committee exists before it).
    Genesis(SealShares),
    /// A later seal: precommits of its epoch's committee worth a quorum.
    Certified(SealCertificate),
    /// A checkpoint seal, vouched for by the committee the previous checkpoint seal elected
    /// (see the module documentation). It follows that previous checkpoint seal directly.
    Handover(HandoverCertificate),
}

/// One seal in the chain: its header, what proves it, and the committee it elects for the next
/// epoch (address, key, voting weight, in address order).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealLink {
    pub header: SealHeader,
    pub proof: SealProof,
    pub next_committee: Vec<(Address, PublicKey, u64)>,
}

impl SealLink {
    /// The seal's id on `chain`.
    pub fn seal_id(&self, chain: &ChainDomain) -> Hash32 {
        seal_header_id(chain, &self.header)
    }

    /// The committee this seal elects, as a [`QuorumCommittee`] (without key bundles).
    pub fn elected_committee(&self) -> QuorumCommittee {
        QuorumCommittee::new(
            EpochId(self.header.epoch.0.saturating_add(1)),
            self.next_committee
                .iter()
                .map(|&(address, public_key, weight)| QuorumMember {
                    address,
                    public_key,
                    weight,
                    wan_rtt_ms: 165,
                })
                .collect(),
        )
    }

    /// Strictly validates `self.header.epoch.0.checked_add(1)` and constructs the elected
    /// [`QuorumCommittee`] via [`QuorumCommittee::try_new`] (`CONS-03`, `CONS-06`).
    pub fn try_elected_committee(&self) -> Option<QuorumCommittee> {
        let next_epoch = EpochId(self.header.epoch.0.checked_add(1)?);
        QuorumCommittee::try_new(
            next_epoch,
            self.next_committee
                .iter()
                .map(|&(address, public_key, weight)| QuorumMember {
                    address,
                    public_key,
                    weight,
                    wan_rtt_ms: 165,
                })
                .collect(),
        )
    }

    /// The seats of `committee`, as a link lists them.
    pub fn seats_of(committee: &QuorumCommittee) -> Vec<(Address, PublicKey, u64)> {
        committee
            .members()
            .iter()
            .map(|m| (m.address, m.public_key, m.weight))
            .collect()
    }
}

/// Where a chain of seals has got to: the last seal checked and what it leads to.
#[derive(Clone, Debug)]
pub struct ChainTip {
    /// The epoch the last seal opened (Epoch 0 before any seal).
    pub next_epoch: EpochId,
    /// The last seal's id (zero before any seal).
    pub seal_id: Hash32,
    /// The seed of `next_epoch`.
    pub next_epoch_seed: Hash32,
    /// The committee of `next_epoch` (none before Epoch 0 is sealed).
    pub committee: Option<QuorumCommittee>,
    /// The time the last seal carries (zero before any seal).
    pub time_unix: u64,
    /// The Security Endurance Pool after the last seal.
    pub endurance: Amount,
    /// Cumulative verified compute / certified committee work along this chain (`CONS-02`).
    pub cumulative_work: u128,
}

impl ChainTip {
    /// The start of the chain: nothing sealed yet, Epoch 0 with seed `epoch0_seed`.
    pub fn genesis(epoch0_seed: Hash32) -> Self {
        Self {
            next_epoch: EpochId(0),
            seal_id: Hash32::ZERO,
            next_epoch_seed: epoch0_seed,
            committee: None,
            time_unix: 0,
            endurance: Amount::ZERO,
            cumulative_work: 0,
        }
    }

    /// The tip after `link`, which must already have been checked against this tip.
    pub fn after(chain: &ChainDomain, link: &SealLink) -> Self {
        // C-6: Only verified Epoch 0 PoNC shares contribute to `cumulative_work`; certified and
        // handover links carry unverified self-declared committee weights and contribute `0`.
        let link_work: u128 = match &link.proof {
            SealProof::Genesis(shares) => shares
                .iter()
                .map(|(sh, _, _)| u128::from(sh.verified_weight))
                .sum(),
            SealProof::Certified(_) | SealProof::Handover(_) => 0,
        };
        Self {
            next_epoch: EpochId(link.header.epoch.0.saturating_add(1)),
            seal_id: link.seal_id(chain),
            next_epoch_seed: link.header.next_epoch_seed,
            committee: Some(link.elected_committee()),
            time_unix: link.header.time_unix,
            endurance: link.header.endurance_after,
            cumulative_work: link_work,
        }
    }
}

/// Attaches every bundle in `bundles` that belongs to a member of `committee`.
fn attach_bundles(committee: &mut QuorumCommittee, bundles: &BTreeMap<Address, HybridKeyBundle>) {
    for member in committee.members_missing_key_bundles() {
        if let Some(bundle) = bundles.get(&member) {
            committee.attach_key_bundle(bundle);
        }
    }
}

/// Verifies `certificate` against `committee` under the prolonged-silence quorum threshold
/// ([`QuorumCommittee::quorum_threshold_after_silence`], `SR-20`). Below `4,320` unsealed
/// intervals (72 hours) or `64` verified PoNC CPU shares, this enforces the strict
/// `floor(2 * W / 3) + 1` threshold identically to [`SealCertificate::verify`].
pub fn verify_certificate_after_silence(
    chain: &ChainDomain,
    committee: &QuorumCommittee,
    certificate: &SealCertificate,
    silent_intervals: u64,
    verified_cpu_shares: usize,
) -> bool {
    if committee.epoch != certificate.epoch
        || certificate.precommits.is_empty()
        || certificate.precommits.len() > committee.members().len()
    {
        return false;
    }
    let threshold = committee.quorum_threshold_after_silence(silent_intervals, verified_cpu_shares);
    if threshold == committee.quorum_threshold() {
        return certificate.verify(chain, committee);
    }
    let signers = certificate.signers_in(chain, committee);
    if signers.len() != certificate.precommits.len() {
        return false;
    }
    let weight: u128 = signers.values().map(|&w| u128::from(w)).sum();
    weight >= u128::from(threshold)
}

/// [`verify_certificate_after_silence`] enforcing `median_seal_clock` and `state_commitment_width`
/// policy on every precommit.
pub fn verify_certificate_after_silence_with_policy(
    chain: &ChainDomain,
    committee: &QuorumCommittee,
    certificate: &SealCertificate,
    silent_intervals: u64,
    verified_cpu_shares: usize,
    require_clock_samples: bool,
    expected_width: DigestWidth,
) -> bool {
    if !certificate
        .precommits
        .iter()
        .all(|p| p.matches_policy(require_clock_samples, expected_width))
    {
        return false;
    }
    verify_certificate_after_silence(
        chain,
        committee,
        certificate,
        silent_intervals,
        verified_cpu_shares,
    )
}

/// Checks `link` against `tip` and returns the tip after it. `bundles` holds the hybrid
/// validator key bundles the certificate's signers need; `min_genesis_authors` is how many
/// distinct authors Epoch 0's seal needs (`min_quorum_peers`).
pub fn check_seal_link(
    chain: &ChainDomain,
    rules: &RuleSchedule,
    min_genesis_authors: usize,
    tip: &ChainTip,
    link: &SealLink,
    bundles: &BTreeMap<Address, HybridKeyBundle>,
) -> Result<ChainTip, ChainRejected> {
    let default_pin = if rules.network() == NetworkProfile::Mainnet {
        MAINNET_GENESIS_SEAL_ID
    } else {
        None
    };
    check_seal_link_with_genesis_pin(
        chain,
        rules,
        min_genesis_authors,
        default_pin,
        tip,
        link,
        bundles,
    )
}

pub fn check_seal_link_with_genesis_pin(
    chain: &ChainDomain,
    rules: &RuleSchedule,
    min_genesis_authors: usize,
    expected_genesis_seal_id: Option<Hash32>,
    tip: &ChainTip,
    link: &SealLink,
    bundles: &BTreeMap<Address, HybridKeyBundle>,
) -> Result<ChainTip, ChainRejected> {
    check_seal_link_inner(
        chain,
        rules,
        min_genesis_authors,
        expected_genesis_seal_id,
        tip,
        link,
        bundles,
        None,
    )
}

/// Checks a certified `link` after prolonged unsealed silence (`>= 72` hours, `SR-20`),
/// verifying `recovery_shares` against `(link.header.epoch, link.header.epoch_seed)` before
/// allowing [`QuorumCommittee::quorum_threshold_after_silence`] to step down below `2/3 + 1`.
#[allow(clippy::too_many_arguments)]
pub fn check_seal_link_after_prolonged_silence(
    chain: &ChainDomain,
    rules: &RuleSchedule,
    min_genesis_authors: usize,
    tip: &ChainTip,
    link: &SealLink,
    bundles: &BTreeMap<Address, HybridKeyBundle>,
    epoch_interval_secs: u64,
    last_seal_shares: &[(ComputeShare, PublicKey, PublicKey)],
    recovery_shares: &[(ComputeShare, PublicKey, PublicKey)],
) -> Result<ChainTip, ChainRejected> {
    let default_pin = if rules.network() == NetworkProfile::Mainnet {
        MAINNET_GENESIS_SEAL_ID
    } else {
        None
    };
    let silence_context = match &link.proof {
        SealProof::Certified(_certificate) => {
            // C-2: Compute prolonged silence strictly from monotonic wall-clock timestamps —
            // NEVER from `certificate.round`, which a minority could spoof in 1 second to bypass
            // the 72-hour gate or trigger emergency difficulty decay.
            let silent_intervals = prolonged_silence_elapsed_intervals(
                tip.time_unix,
                link.header.time_unix,
                epoch_interval_secs,
            );
            let verified = verify_seal_shares_with_decay(
                rules,
                link.header.epoch,
                &link.header.epoch_seed,
                last_seal_shares,
                recovery_shares,
                silent_intervals,
            )
            .map_err(|r| ChainRejected(r.0))?;
            // C-2: Cryptographically bind `recovery_shares` to `link.header.body_digest`,
            // `link.header.next_epoch_seed`, and `link.header.next_committee_root` so detached
            // shares cannot authorize an arbitrary header or fabricated committee weights.
            let outcome = seal_outcome_with_context(
                rules,
                link.header.epoch,
                &link.header.epoch_seed,
                Amount::ZERO,
                SupplyBeforeSeal::default(),
                &verified,
                SecurityEndurancePool {
                    balance: tip.endurance,
                },
                tip.committee.as_ref(),
                None,
            );
            let expected_body = if outcome.uses_supply_line_body_v2 {
                seal_body_digest_v2(
                    &[],
                    &SealReserves::default(),
                    Amount::ZERO,
                    recovery_shares,
                    outcome.trailing_fee_ems_after_bits,
                )
            } else {
                seal_body_digest(&[], &SealReserves::default(), Amount::ZERO, recovery_shares)
            };
            if link.header.body_digest != expected_body {
                return Err(ChainRejected(
                    "a recovery seal's body digest does not match its verified shares",
                ));
            }
            if outcome.next_epoch_seed != link.header.next_epoch_seed
                || committee_root(&outcome.next_committee) != link.header.next_committee_root
            {
                return Err(ChainRejected(
                    "a recovery seal does not lead where its verified shares dictate",
                ));
            }
            let verified_cpu_shares = verified
                .dag
                .shares()
                .iter()
                .filter(|sh| matches!(sh.work, WorkProof::CpuVm { .. }))
                .count();
            for (addr, pk, _) in &link.next_committee {
                let ok = verified
                    .directory
                    .binary_search_by(|(a, _, _)| a.cmp(addr))
                    .is_ok_and(|idx| verified.directory[idx].1 == *pk);
                if !ok {
                    return Err(ChainRejected(
                        "the committee a seal elects is not backed by its verified shares",
                    ));
                }
            }
            if link.next_committee.len() >= 3 {
                let total: u128 = link
                    .next_committee
                    .iter()
                    .map(|&(_, _, w)| u128::from(w))
                    .sum();
                let n = link.next_committee.len();
                if link.next_committee.iter().any(|&(_, _, w)| {
                    if n >= 4 {
                        u128::from(w) * 3 >= total
                    } else {
                        u128::from(w) * 3 > total
                    }
                }) {
                    return Err(ChainRejected("a seal elects a malformed committee"));
                }
            }
            Some((silent_intervals, verified_cpu_shares))
        }
        _ => None,
    };
    check_seal_link_inner(
        chain,
        rules,
        min_genesis_authors,
        default_pin,
        tip,
        link,
        bundles,
        silence_context,
    )
}

#[allow(clippy::too_many_arguments)]
fn check_seal_link_inner(
    chain: &ChainDomain,
    rules: &RuleSchedule,
    min_genesis_authors: usize,
    expected_genesis_seal_id: Option<Hash32>,
    tip: &ChainTip,
    link: &SealLink,
    bundles: &BTreeMap<Address, HybridKeyBundle>,
    silence_relief: Option<(u64, usize)>,
) -> Result<ChainTip, ChainRejected> {
    let header = &link.header;
    // CONS-03: Reject `EpochId(u64::MAX)` before any arithmetic or committee construction.
    let next_epoch = header
        .epoch
        .0
        .checked_add(1)
        .map(EpochId)
        .ok_or(ChainRejected("seal epoch overflow"))?;

    if let SealProof::Handover(_) = &link.proof {
        // A skip link: from the checkpoint seal the tip is at to the next checkpoint seal. Its
        // previous seal and seed belong to seals it skips, so the handover vouches for them.
        let interval = checkpoint_interval(rules.network());
        let Some(from) = tip.next_epoch.0.checked_sub(1) else {
            return Err(ChainRejected("only Epoch 0's seal is proven by work"));
        };
        if !from.is_multiple_of(interval) || Some(header.epoch.0) != from.checked_add(interval) {
            return Err(ChainRejected(
                "a handover does not lead from one checkpoint to the next",
            ));
        }
    } else {
        if header.epoch != tip.next_epoch {
            return Err(ChainRejected("a seal is missing from the chain"));
        }
        if header.prev_seal_id != tip.seal_id {
            return Err(ChainRejected("a seal does not follow the seal before it"));
        }
        if header.epoch_seed != tip.next_epoch_seed {
            return Err(ChainRejected("a seal names the wrong epoch seed"));
        }
    }
    if header.time_unix < tip.time_unix {
        return Err(ChainRejected("a seal is dated before the seal before it"));
    }
    // CONS-08: Accommodate signalled `max_committee_members` upgrades across `Handover` skip-links
    // when intermediate epochs were skipped, while sequential links enforce exact `rules_at`.
    let max_members = if matches!(link.proof, SealProof::Handover(_)) {
        rules.max_signalled_committee_bound_at(next_epoch)
    } else {
        rules.rules_at(next_epoch).max_committee_members
    };
    if link.next_committee.is_empty()
        || link.next_committee.len() > max_members
        || link
            .next_committee
            .windows(2)
            .any(|pair| pair[0].0 >= pair[1].0)
    {
        return Err(ChainRejected("a seal elects a malformed committee"));
    }
    // CONS-06: Validate zero weights, public-key addresses, and `u64` weight-sum overflow via
    // `try_elected_committee` (`QuorumCommittee::try_new`) BEFORE certificate verification.
    let Some(elected) = link.try_elected_committee() else {
        return Err(ChainRejected("a seal elects a malformed committee"));
    };
    if elected.members().len() != link.next_committee.len() {
        return Err(ChainRejected("a seal elects a malformed committee"));
    }
    if committee_root(&elected) != header.next_committee_root {
        return Err(ChainRejected(
            "the committee a seal elects is not the one its header names",
        ));
    }
    let id = link.seal_id(chain);
    let verified_work_delta: u128 = match (&link.proof, &tip.committee) {
        (SealProof::Genesis(shares), None) => {
            if header.epoch != EpochId(0) || tip.seal_id != Hash32::ZERO {
                return Err(ChainRejected("only Epoch 0's seal is proven by work"));
            }
            if let Some(pinned) = expected_genesis_seal_id
                && id != pinned
            {
                return Err(ChainRejected(
                    "Epoch 0's seal does not match the pinned genesis seal",
                ));
            }
            let verified = verify_seal_shares(rules, EpochId(0), &header.epoch_seed, &[], shares)
                .map_err(|rejected| ChainRejected(rejected.0))?;
            if verified.voting_author_count() < min_genesis_authors.max(1) {
                return Err(ChainRejected(
                    "Epoch 0's seal carries work from too few authors",
                ));
            }
            let outcome = seal_outcome(
                rules,
                EpochId(0),
                &header.epoch_seed,
                Amount::ZERO,
                SupplyBeforeSeal::default(),
                &verified,
                SecurityEndurancePool {
                    balance: tip.endurance,
                },
            );
            let expected_body = if outcome.uses_supply_line_body_v2 {
                seal_body_digest_v2(
                    &[],
                    &SealReserves::default(),
                    Amount::ZERO,
                    shares,
                    outcome.trailing_fee_ems_after_bits,
                )
            } else {
                seal_body_digest(&[], &SealReserves::default(), Amount::ZERO, shares)
            };
            if header.body_digest != expected_body {
                return Err(ChainRejected(
                    "Epoch 0's seal is not the one its header names",
                ));
            }
            if outcome.next_epoch_seed != header.next_epoch_seed
                || committee_root(&outcome.next_committee) != header.next_committee_root
                || outcome.endurance_after.balance != header.endurance_after
            {
                return Err(ChainRejected(
                    "Epoch 0's seal does not lead where its header says",
                ));
            }
            verified
                .dag
                .shares()
                .iter()
                .map(|sh| u128::from(sh.verified_weight))
                .sum()
        }
        (SealProof::Certified(certificate), Some(committee)) => {
            if committee.epoch != header.epoch
                || certificate.epoch != header.epoch
                || certificate.seal_id != id
            {
                return Err(ChainRejected("a certificate is for another seal"));
            }
            let rules_at_epoch = rules.rules_at(header.epoch);
            let mut committee = committee.clone();
            attach_bundles(&mut committee, bundles);
            let verified_ok = match silence_relief {
                Some((silent_intervals, verified_cpu_shares)) => {
                    verify_certificate_after_silence_with_policy(
                        chain,
                        &committee,
                        certificate,
                        silent_intervals,
                        verified_cpu_shares,
                        rules_at_epoch.median_seal_clock,
                        rules_at_epoch.state_commitment_width,
                    )
                }
                None => certificate.verify_with_policy(
                    chain,
                    &committee,
                    rules_at_epoch.median_seal_clock,
                    rules_at_epoch.state_commitment_width,
                ),
            };
            if !verified_ok {
                return Err(ChainRejected(
                    "a seal's certificate is not signed by a quorum of its committee",
                ));
            }
            // C-6: Do not inflate `cumulative_work` with unchecked self-declared committee weights.
            0
        }
        (SealProof::Handover(handover), Some(committee)) => {
            if handover.from_epoch.0.checked_add(1) != Some(tip.next_epoch.0)
                || handover.from_seal_id != tip.seal_id
                || handover.to_epoch != header.epoch
                || handover.to_seal_id != id
            {
                return Err(ChainRejected("a handover is for another seal"));
            }
            let mut committee = committee.clone();
            attach_bundles(&mut committee, bundles);
            if !handover.verify(chain, &committee) {
                return Err(ChainRejected(
                    "a handover is not signed by a quorum of the checkpoint committee",
                ));
            }
            // C-6: Do not inflate `cumulative_work` with unchecked self-declared committee weights.
            0
        }
        (SealProof::Genesis(_), Some(_)) => {
            return Err(ChainRejected("only Epoch 0's seal is proven by work"));
        }
        (SealProof::Certified(_) | SealProof::Handover(_), None) => {
            return Err(ChainRejected("Epoch 0's seal must be proven by its work"));
        }
    };
    let mut next_tip = ChainTip::after(chain, link);
    next_tip.next_epoch = next_epoch;
    next_tip.committee = Some(elected);
    next_tip.cumulative_work = tip.cumulative_work.saturating_add(verified_work_delta);
    Ok(next_tip)
}

/// Whether a node whose only seal is an Epoch 0 that no certificate has followed yet may leave
/// it for the chain `links`, which starts from a different Epoch 0.
///
/// Epoch 0's seal is valid by work alone, so nodes that start a network together can each seal
/// one, and a seal elects the next committee from the authors it credits. `own` is the committee
/// the node's own Epoch 0 seal elected. While no certificate of `own` follows that seal, the node
/// holds it provisionally: it leaves it only for a chain that members of `own` holding **more
/// than a third** of its weight have signed, by a precommit in one of the chain's certificates or
/// a signature in one of its handovers. Members holding a third or less may be faulty, so at
/// least one honest member of the node's own committee follows that chain; and once that much of
/// `own` follows another chain, `own` can no longer certify a seal of the node's chain without
/// some of them signing twice. A minority that seals an Epoch 0 of its own, and certifies seals
/// after it among itself, therefore cannot pull the node over. The chain itself must still be
/// checked from Epoch 0 ([`check_seal_chain`]): this only decides whether the node may start
/// from Epoch 0 rather than from its own seal. "More work" plays no part.
pub fn backs_rival_genesis(chain: &ChainDomain, own: &QuorumCommittee, links: &[SealLink]) -> bool {
    let mut signers: BTreeMap<Address, u64> = BTreeMap::new();
    for link in links {
        let signed = match &link.proof {
            SealProof::Genesis(_) => continue,
            SealProof::Certified(certificate) => certificate.signers_in(chain, own),
            SealProof::Handover(handover) => handover.signers_in(chain, own),
        };
        signers.extend(signed);
    }
    let weight: u128 = signers.values().map(|w| u128::from(*w)).sum();
    weight * 3 > u128::from(own.total_weight())
}

/// Checks a chain of seals from a point this node already trusts, and returns the tips after
/// each seal it had not yet reached.
///
/// `trusted` lists the points this node trusts, latest first: the last seal it applied, the
/// last checkpoint seal it holds, and Epoch 0 ([`ChainTip::genesis`]). The chain is checked
/// from the latest of them it reaches: the link that opened that tip's epoch must have the
/// tip's seal id (a different one is a fork, which refuses the whole chain). A chain that keeps
/// only checkpoints and recent seals may skip a node's last seal; it must then reach the node's
/// last checkpoint seal instead. A gap, a link out of order or a fork refuses the whole chain.
pub fn check_seal_chain(
    chain: &ChainDomain,
    rules: &RuleSchedule,
    min_genesis_authors: usize,
    trusted: &[ChainTip],
    links: &[SealLink],
    bundles: &BTreeMap<Address, HybridKeyBundle>,
) -> Result<Vec<ChainTip>, ChainRejected> {
    let default_pin = if rules.network() == NetworkProfile::Mainnet {
        MAINNET_GENESIS_SEAL_ID
    } else {
        None
    };
    check_seal_chain_with_genesis_pin(
        chain,
        rules,
        min_genesis_authors,
        default_pin,
        trusted,
        links,
        bundles,
    )
}

pub fn check_seal_chain_with_genesis_pin(
    chain: &ChainDomain,
    rules: &RuleSchedule,
    min_genesis_authors: usize,
    expected_genesis_seal_id: Option<Hash32>,
    trusted: &[ChainTip],
    links: &[SealLink],
    bundles: &BTreeMap<Address, HybridKeyBundle>,
) -> Result<Vec<ChainTip>, ChainRejected> {
    // CONS-03: Reject `EpochId(u64::MAX)` on any untrusted link upfront before matching `trusted`.
    if links
        .iter()
        .any(|link| link.header.epoch.0.checked_add(1).is_none())
    {
        return Err(ChainRejected("seal epoch overflow"));
    }
    let mut start = None;
    for from in trusted {
        if from.next_epoch == EpochId(0) {
            start = Some((0, from));
            break;
        }
        let Some(joined) = links
            .iter()
            .position(|link| link.header.epoch.0.checked_add(1) == Some(from.next_epoch.0))
        else {
            continue;
        };
        if links[joined].seal_id(chain) != from.seal_id {
            return Err(ChainRejected(
                "the chain forks from the seals this node has applied",
            ));
        }
        start = Some((joined + 1, from));
        break;
    }
    let Some((start, from)) = start else {
        return Err(ChainRejected(
            "the chain does not reach the last seal this node trusts",
        ));
    };
    let mut tip = from.clone();
    let mut tips = Vec::with_capacity(links.len() - start);
    for link in &links[start..] {
        tip = check_seal_link_with_genesis_pin(
            chain,
            rules,
            min_genesis_authors,
            expected_genesis_seal_id,
            &tip,
            link,
            bundles,
        )?;
        tips.push(tip.clone());
    }
    Ok(tips)
}

/// Checks a peer's catch-up snapshot: `links` from a point this node trusts (`trusted`, as for
/// [`check_seal_chain`]), through the seal the snapshot was taken right after and one more seal,
/// whose certificate attests the snapshot's state root. `staged_root` is the root this node computed itself from the
/// snapshot's state. Returns the tip at the snapshot (the seal it was taken after) and the
/// tips after every seal this node had not reached.
///
/// The snapshot is refused unless every link checks out and the last seal's certificate has
/// precommits holding more than a third of its committee's weight that name `staged_root`.
pub fn check_certified_snapshot(
    chain: &ChainDomain,
    rules: &RuleSchedule,
    min_genesis_authors: usize,
    trusted: &[ChainTip],
    links: &[SealLink],
    bundles: &BTreeMap<Address, HybridKeyBundle>,
    staged_root: &Hash32,
) -> Result<(ChainTip, Vec<ChainTip>), ChainRejected> {
    check_certified_snapshot_commitment(
        chain,
        rules,
        min_genesis_authors,
        trusted,
        links,
        bundles,
        &StateCommitment::v1(*staged_root),
    )
}

/// Checks a peer's catch-up snapshot against a versioned [`StateCommitment`]:
/// verifies the seal chain, checks that `staged_commitment.digest_width()` matches
/// `rules.rules_at(at_epoch).state_commitment_width`, and requires precommits holding more than a
/// third of the attesting committee's weight to attest `staged_commitment`.
pub fn check_certified_snapshot_commitment(
    chain: &ChainDomain,
    rules: &RuleSchedule,
    min_genesis_authors: usize,
    trusted: &[ChainTip],
    links: &[SealLink],
    bundles: &BTreeMap<Address, HybridKeyBundle>,
    staged_commitment: &StateCommitment,
) -> Result<(ChainTip, Vec<ChainTip>), ChainRejected> {
    let tips = check_seal_chain(chain, rules, min_genesis_authors, trusted, links, bundles)?;
    let (Some(last), true) = (links.last(), tips.len() >= 2) else {
        return Err(ChainRejected(
            "the chain does not reach past the seals this node has applied",
        ));
    };
    let at = &tips[tips.len() - 2];
    let SealProof::Certified(certificate) = &last.proof else {
        return Err(ChainRejected("no certificate attests the snapshot"));
    };
    let Some(committee) = at.committee.as_ref() else {
        return Err(ChainRejected("no committee attests the snapshot"));
    };
    let expected_width = rules.rules_at(last.header.epoch).state_commitment_width;
    if staged_commitment.digest_width() != expected_width {
        return Err(ChainRejected(
            "the snapshot's state commitment width does not match the rules in force",
        ));
    }
    if !certificate.attests_state_commitment(committee, staged_commitment) {
        return Err(ChainRejected(
            "the snapshot's state root is not the one the committee attests",
        ));
    }
    Ok((at.clone(), tips))
}

/// Stateful seal-chain verifier (`CONS-02`) supporting an optional post-launch genesis seal pin
/// (`expected_genesis_seal_id`) and verified cumulative-work tracking (`cumulative_work: u128`) so
/// initial sync can replace an unpinned, unfinalized `Epoch 0`-only provisional chain when a valid
/// chain with strictly higher verified cumulative work / certified handovers arrives, while
/// refusing forged genesis forks once pinned or finalized by a committee certificate.
#[derive(Clone, Debug)]
pub struct SealChain {
    chain: ChainDomain,
    rules: RuleSchedule,
    min_genesis_authors: usize,
    epoch0_seed: Hash32,
    expected_genesis_seal_id: Option<Hash32>,
    links: Vec<SealLink>,
    tips: Vec<ChainTip>,
    cumulative_work: u128,
}

impl SealChain {
    pub fn new(
        chain: ChainDomain,
        rules: RuleSchedule,
        min_genesis_authors: usize,
        epoch0_seed: Hash32,
    ) -> Self {
        let expected_genesis_seal_id = if rules.network() == NetworkProfile::Mainnet {
            MAINNET_GENESIS_SEAL_ID
        } else {
            None
        };
        Self {
            chain,
            rules,
            min_genesis_authors,
            epoch0_seed,
            expected_genesis_seal_id,
            links: Vec::new(),
            tips: Vec::new(),
            cumulative_work: 0,
        }
    }

    /// Configures an explicit genesis `Epoch 0` seal pin (`Some(seal_id)` post-launch).
    pub fn with_expected_genesis_seal(mut self, expected_genesis_seal_id: Option<Hash32>) -> Self {
        self.expected_genesis_seal_id = expected_genesis_seal_id;
        self
    }

    #[inline]
    pub const fn expected_genesis_seal_id(&self) -> Option<Hash32> {
        self.expected_genesis_seal_id
    }

    #[inline]
    pub const fn cumulative_work(&self) -> u128 {
        self.cumulative_work
    }

    pub fn links(&self) -> &[SealLink] {
        &self.links
    }

    pub fn latest_tip(&self) -> ChainTip {
        self.tips
            .last()
            .cloned()
            .unwrap_or_else(|| ChainTip::genesis(self.epoch0_seed))
    }

    /// Returns `true` iff this chain currently holds only an unpinned, unfinalized `Epoch 0` seal
    /// with zero `Certified` or `Handover` follow-up seals.
    pub fn is_unfinalized_epoch0_only(&self) -> bool {
        self.expected_genesis_seal_id.is_none()
            && self.links.len() == 1
            && matches!(self.links[0].proof, SealProof::Genesis(_))
    }

    /// Verifies and adopts an incoming batch of seals / handovers (`CONS-02`):
    /// - Enforces `expected_genesis_seal_id` whenever pinned.
    /// - Extends the existing chain from trusted tips when `incoming` continues it.
    /// - Replaces a provisional, unpinned `Epoch 0`-only chain when `incoming` is a valid chain
    ///   from `Epoch 0` with strictly higher verified cumulative work (and either certified
    ///   committee follow-up/handover links, `> 1/3` own-committee support, or strictly heavier
    ///   verified `Epoch 0` work), preventing permanent fake-Epoch-0 lock-in during initial sync.
    pub fn accept_handover_batch(
        &mut self,
        incoming: &[SealLink],
        bundles: &BTreeMap<Address, HybridKeyBundle>,
    ) -> Result<ChainTip, ChainRejected> {
        if incoming.is_empty() {
            return Ok(self.latest_tip());
        }
        let genesis_tip = ChainTip::genesis(self.epoch0_seed);
        if self.links.is_empty() {
            let new_tips = check_seal_chain_with_genesis_pin(
                &self.chain,
                &self.rules,
                self.min_genesis_authors,
                self.expected_genesis_seal_id,
                std::slice::from_ref(&genesis_tip),
                incoming,
                bundles,
            )?;
            if let Some(last) = new_tips.last() {
                self.cumulative_work = last.cumulative_work;
                self.links = incoming.to_vec();
                self.tips = new_tips;
            }
            return Ok(self.latest_tip());
        }

        let mut trusted = Vec::with_capacity(3);
        if let Some(last) = self.tips.last() {
            trusted.push(last.clone());
        }
        for (link, tip) in self.links.iter().zip(self.tips.iter()).rev() {
            if is_checkpoint(self.rules.network(), link.header.epoch)
                && trusted.first().map(|t| t.seal_id) != Some(tip.seal_id)
            {
                trusted.push(tip.clone());
                break;
            }
        }

        match check_seal_chain_with_genesis_pin(
            &self.chain,
            &self.rules,
            self.min_genesis_authors,
            self.expected_genesis_seal_id,
            &trusted,
            incoming,
            bundles,
        ) {
            Ok(appended_tips) => {
                if let Some(last) = appended_tips.last() {
                    let existing_len = incoming.len().saturating_sub(appended_tips.len());
                    self.cumulative_work = last.cumulative_work;
                    self.links.extend_from_slice(&incoming[existing_len..]);
                    self.tips.extend(appended_tips);
                }
                Ok(self.latest_tip())
            }
            Err(err) if self.is_unfinalized_epoch0_only() => {
                let candidate_tips = check_seal_chain_with_genesis_pin(
                    &self.chain,
                    &self.rules,
                    self.min_genesis_authors,
                    self.expected_genesis_seal_id,
                    std::slice::from_ref(&genesis_tip),
                    incoming,
                    bundles,
                )?;
                let Some(candidate_last) = candidate_tips.last() else {
                    return Err(err);
                };
                // C-6: Never abandon a provisional Epoch 0 chain for a rival genesis unless > 1/3
                // of our own Epoch 0 committee cryptographically signed the rival chain
                // (`backs_rival_genesis`), preventing costless Sybil Epoch 0 chain hijacks even
                // when the rival appends self-certified follow-up links.
                let own_backs = self
                    .tips
                    .first()
                    .and_then(|t| t.committee.as_ref())
                    .is_some_and(|own| {
                        let mut own_with_bundles = own.clone();
                        attach_bundles(&mut own_with_bundles, bundles);
                        backs_rival_genesis(&self.chain, &own_with_bundles, incoming)
                    });
                if own_backs {
                    self.cumulative_work = candidate_last.cumulative_work;
                    self.links = incoming.to_vec();
                    self.tips = candidate_tips;
                    Ok(self.latest_tip())
                } else {
                    Err(err)
                }
            }
            Err(err) => Err(err),
        }
    }
}

#[cfg(test)]
mod prolonged_silence_chain_tests {
    use super::*;
    use xcr_consensus::{
        MIN_PROLONGED_SILENCE_CPU_SHARES, PROLONGED_SILENCE_START_INTERVALS,
        PROLONGED_SILENCE_STEP_INTERVALS, SealPrecommit, SealVoteKind, seal_vote_signing_bytes,
    };
    use xcr_crypto::{Keypair, SignatureScheme, domain_hash};

    #[test]
    fn prolonged_silence_certificate_and_link_require_72h_plus_64_cpu_shares_and_exceed_one_third()
    {
        let chain = ChainDomain::new("xcr-silence-test", Hash32::ZERO);
        let fast_rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_activation(EpochId(1), |r| {
                r.min_cpu_zero_bits = 1;
                r.ponc_vm = xcr_ponc::PoncVmConfig {
                    scratchpad_words: 64,
                    rounds: 64,
                };
            })
            .expect("fast test schedule");
        let r1 = fast_rules.rules_at(EpochId(1));

        // 6 equal-weight committee members (`W = 600`, strict = `401`, floor = `201`).
        let mut keys: Vec<Keypair> = (0..6u8)
            .map(|i| Keypair::from_seed(SignatureScheme::Ed25519, [0x20 + i; 32]))
            .collect();
        keys.sort_by_key(|k| k.address());
        let committee = QuorumCommittee::new(
            EpochId(1),
            keys.iter()
                .map(|kp| QuorumMember {
                    address: kp.address(),
                    public_key: kp.public_key(),
                    weight: 100,
                    wan_rtt_ms: 40,
                })
                .collect(),
        );
        let tip = ChainTip {
            next_epoch: EpochId(1),
            seal_id: domain_hash("XCR.TEST", &[b"parent"]),
            next_epoch_seed: domain_hash("XCR.TEST", &[b"seed1"]),
            committee: Some(committee.clone()),
            time_unix: 10_000,
            endurance: Amount::ZERO,
            cumulative_work: 600,
        };

        // Mine 64 real CPU shares across 32 authors (2 shares each, or 64 distinct authors).
        let recovery_shares: Vec<(ComputeShare, PublicKey, PublicKey)> = (0
            ..MIN_PROLONGED_SILENCE_CPU_SHARES)
            .map(|idx| {
                let mut s = [0x80u8; 32];
                s[0] = idx as u8;
                let miner = Keypair::from_seed(SignatureScheme::Ed25519, s);
                let sh = ComputeShare::mine_cpu_share(
                    EpochId(1),
                    &tip.next_epoch_seed,
                    miner.address(),
                    None,
                    vec![],
                    0,
                    r1.min_cpu_zero_bits,
                    &r1.ponc_vm,
                );
                (sh, miner.public_key(), miner.public_key())
            })
            .collect();

        // Build the canonical recovery outcome and header cryptographically bound to `recovery_shares`.
        let silent_intervals =
            PROLONGED_SILENCE_START_INTERVALS + 4 * PROLONGED_SILENCE_STEP_INTERVALS;
        let real_elapsed_secs = silent_intervals * 60; // 96 real wall-clock hours
        let verified_recovery = verify_seal_shares_with_decay(
            &fast_rules,
            EpochId(1),
            &tip.next_epoch_seed,
            &[],
            &recovery_shares,
            silent_intervals,
        )
        .expect("recovery shares verify");
        let outcome = seal_outcome_with_context(
            &fast_rules,
            EpochId(1),
            &tip.next_epoch_seed,
            Amount::ZERO,
            SupplyBeforeSeal::default(),
            &verified_recovery,
            SecurityEndurancePool {
                balance: tip.endurance,
            },
            tip.committee.as_ref(),
            None,
        );
        let next_comm = outcome.next_committee.clone();
        let header = crate::seal::seal_header(
            EpochId(1),
            &tip.next_epoch_seed,
            &tip.seal_id,
            tip.time_unix + real_elapsed_secs,
            &[],
            &SealReserves::default(),
            Amount::ZERO,
            &recovery_shares,
            &outcome,
        );
        let seal_id = seal_header_id(&chain, &header);

        let sign_header_with =
            |hdr: &SealHeader, round: u32, count: usize, keys: &mut [Keypair]| -> SealCertificate {
                let sid = seal_header_id(&chain, hdr);
                let root = domain_hash("XCR.TEST", &[b"state"]);
                let precommits = keys[..count]
                    .iter_mut()
                    .map(|kp| {
                        let reported_unix = Some(hdr.time_unix);
                        let msg = seal_vote_signing_bytes(
                            &chain,
                            EpochId(1),
                            round,
                            SealVoteKind::Precommit,
                            Some(sid),
                            root,
                            reported_unix,
                            None,
                        );
                        SealPrecommit {
                            validator: kp.address(),
                            state_root: root,
                            signature: kp.sign(&msg).to_bytes(),
                            reported_unix,
                            wide_state_commitment: None,
                        }
                    })
                    .collect();
                SealCertificate {
                    epoch: EpochId(1),
                    round,
                    seal_id: sid,
                    precommits,
                }
            };

        // 6 equal-weight members (`W = 600`): strict 2/3+1 = 401 (5 members), >1/2 floor = 301 (4 members).
        // 4 of 6 (`weight = 400`) < strict 401 and >= 301 floor; 3 of 6 (`300 == W/2`) and 2 of 6 (`200`) fail!
        let cert_majority = sign_header_with(&header, 0, 4, &mut keys); // weight 400 (> 50%, < 2/3+1)
        let cert_half = sign_header_with(&header, 0, 3, &mut keys); // weight 300 (== 50%, <= floor-1)
        let cert_third = sign_header_with(&header, 0, 2, &mut keys); // weight 200 (1/3)
        let _ = seal_id;

        // 1. Header-only `check_seal_link` ALWAYS enforces strict 2/3 + 1 (`401`).
        let link_majority = SealLink {
            header: header.clone(),
            proof: SealProof::Certified(cert_majority.clone()),
            next_committee: SealLink::seats_of(&next_comm),
        };
        assert!(
            check_seal_link(
                &chain,
                &fast_rules,
                3,
                &tip,
                &link_majority,
                &BTreeMap::new()
            )
            .is_err()
        );

        // 2. `< 72h` or `< 64` CPU shares rejects `cert_majority`.
        assert!(!verify_certificate_after_silence(
            &chain,
            &committee,
            &cert_majority,
            1_440,
            64
        ));
        assert!(
            check_seal_link_after_prolonged_silence(
                &chain,
                &fast_rules,
                3,
                &tip,
                &link_majority,
                &BTreeMap::new(),
                60,
                &[],
                &recovery_shares[..63],
            )
            .is_err()
        );

        // 3. Real `>= 72h` (96h wall-clock) + `64` bound CPU shares accepts `cert_majority` (`weight = 400`).
        let next_tip = check_seal_link_after_prolonged_silence(
            &chain,
            &fast_rules,
            3,
            &tip,
            &link_majority,
            &BTreeMap::new(),
            60,
            &[],
            &recovery_shares,
        )
        .expect(">50% surviving committee must recover after >= 72h with 64 bound CPU shares");
        assert_eq!(next_tip.next_epoch, EpochId(2));

        // 4. C-2 negative test: short wall-clock time (`tip + 180s`) with spoofed `round = 40_000`
        //    MUST be REJECTED (round spoofing can never bypass the 72h wall-clock gate)!
        let mut spoofed_header = header.clone();
        spoofed_header.time_unix = tip.time_unix + 180;
        let cert_spoofed_round = sign_header_with(&spoofed_header, 40_000, 4, &mut keys);
        let link_spoofed = SealLink {
            header: spoofed_header,
            proof: SealProof::Certified(cert_spoofed_round),
            next_committee: SealLink::seats_of(&next_comm),
        };
        assert!(
            check_seal_link_after_prolonged_silence(
                &chain,
                &fast_rules,
                3,
                &tip,
                &link_spoofed,
                &BTreeMap::new(),
                60,
                &[],
                &recovery_shares,
            )
            .is_err(),
            "spoofed round=40_000 at tip+180s must never bypass 72h prolonged-silence gate"
        );

        // 5. C-2 negative test: detached/tampered `body_digest` not bound to `recovery_shares` is REJECTED.
        let mut tampered_header = header.clone();
        tampered_header.body_digest = domain_hash("XCR.TEST", &[b"detached-body"]);
        let cert_tampered = sign_header_with(&tampered_header, 0, 4, &mut keys);
        let link_tampered = SealLink {
            header: tampered_header,
            proof: SealProof::Certified(cert_tampered),
            next_committee: SealLink::seats_of(&next_comm),
        };
        assert!(
            check_seal_link_after_prolonged_silence(
                &chain,
                &fast_rules,
                3,
                &tip,
                &link_tampered,
                &BTreeMap::new(),
                60,
                &[],
                &recovery_shares,
            )
            .is_err(),
            "recovery link with body_digest not bound to recovery_shares must be rejected"
        );

        // 6. `<= 1/2` (`weight = 300`) and `<= 1/3` (`weight = 200`) are NEVER accepted at any silence duration.
        assert!(!verify_certificate_after_silence(
            &chain,
            &committee,
            &cert_half,
            u64::MAX,
            128
        ));
        assert!(!verify_certificate_after_silence(
            &chain,
            &committee,
            &cert_third,
            u64::MAX,
            128
        ));
        for weak_cert in [cert_half, cert_third] {
            let link_weak = SealLink {
                header: header.clone(),
                proof: SealProof::Certified(weak_cert),
                next_committee: SealLink::seats_of(&next_comm),
            };
            assert!(
                check_seal_link_after_prolonged_silence(
                    &chain,
                    &fast_rules,
                    3,
                    &tip,
                    &link_weak,
                    &BTreeMap::new(),
                    60,
                    &[],
                    &recovery_shares,
                )
                .is_err()
            );
        }
    }
}
