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

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use xcr_consensus::{
    HandoverCertificate, MAINNET_GENESIS_CONVERGENCE_EPOCHS, MAINNET_GENESIS_UNIX, NetworkProfile,
    QuorumCommittee, QuorumMember, RuleSchedule, SealCertificate,
};
use xcr_crypto::{HybridKeyBundle, PublicKey};
use xcr_ponc::{ComputeShare, DIFFICULTY_Q8_ONE_BIT, PoncVmConfig, physical_share_work_u128};
use xcr_primitives::{
    Address, Amount, ChainDomain, DigestWidth, EpochId, Hash32, SecurityEndurancePool,
    StateCommitment,
};
use xcr_wire_protocol::p2p::{MAX_EPOCH_SEAL_SHARES, SealHeader, SealReserves};

use crate::epoch::prolonged_silence_elapsed_intervals;
use crate::seal::{
    RelaySealContext, SEAL_TIME_MAX_AHEAD_SECS, SealShares, SupplyBeforeSeal, committee_root,
    seal_body_digest_v3, seal_chain_domain_hash, seal_header_id, seal_outcome,
    seal_outcome_with_relay_context, verify_seal_shares_with_bounded_decay,
};

/// Canonical Mainnet `Epoch 0` seal pin (`None` prior to launch; set in the first post-launch
/// release to refuse costless post-launch Sybil `Epoch 0` seal forgeries, `CONS-02`).
pub const MAINNET_GENESIS_SEAL_ID: Option<Hash32> = None;

/// Deterministic Mainnet Genesis Convergence Window (`60` epochs = 1 hour) during which disjoint
/// zero-seed islands anchored to the same `ChainDomain` + Bitcoin genesis checkpoint converge onto
/// the strictly heavier cumulative physical-PoNC-work chain (`[LB-1]`).
pub const GENESIS_CONVERGENCE_EPOCHS: u64 = MAINNET_GENESIS_CONVERGENCE_EPOCHS;

/// Validates that an `Epoch 0` genesis seal respects the network's minimum open mining window
/// (`min_genesis_open_secs`: `1,800` s on Mainnet, `120` s on TestnetBeta, `0` s on LocalDevnet)
/// after the Bitcoin genesis unlock timestamp (`[LB-2]`, `P-C02`).
///
/// On [`NetworkProfile::Mainnet`], `btc_genesis_unlock_unix` is **strictly required** (`Some`);
/// missing unlock timestamps fail closed instead of falling back to `MAINNET_GENESIS_UNIX`.
pub fn validate_genesis_open_window(
    network: NetworkProfile,
    seal_time_unix: u64,
    btc_genesis_unlock_unix: Option<u64>,
) -> Result<(), ChainRejected> {
    let min_open = network.min_genesis_open_secs();
    if min_open == 0 {
        return Ok(());
    }
    let unlock_base = match (network, btc_genesis_unlock_unix) {
        (NetworkProfile::Mainnet, Some(t)) => t.max(MAINNET_GENESIS_UNIX),
        (NetworkProfile::Mainnet, None) => {
            return Err(ChainRejected(
                "Mainnet Epoch 0 requires a verified Bitcoin genesis unlock timestamp",
            ));
        }
        (_, Some(t)) => t,
        (_, None) => return Ok(()),
    };
    let earliest_legal = unlock_base.saturating_add(min_open);
    if seal_time_unix < earliest_legal {
        return Err(ChainRejected(
            "Epoch 0's seal closed before the minimum genesis open mining window elapsed",
        ));
    }
    Ok(())
}

/// Wall-clock-bound [`validate_genesis_open_window`] (`P-C02`): rejects future-dated genesis seals
/// (`seal_time_unix > now_unix + SEAL_TIME_MAX_AHEAD_SECS`) AND requires BOTH `seal_time_unix` and
/// the local wall clock `now_unix` to clear the minimum genesis open window so 3 Sybils cannot
/// bypass `MIN_GENESIS_OPEN_SECS` (`1,800` s) by forging `header.time_unix = T_conf + 1_800` at
/// `now_unix = T_conf + 1`.
pub fn validate_genesis_open_window_at(
    network: NetworkProfile,
    seal_time_unix: u64,
    now_unix: u64,
    btc_genesis_unlock_unix: Option<u64>,
) -> Result<(), ChainRejected> {
    if seal_time_unix > now_unix.saturating_add(SEAL_TIME_MAX_AHEAD_SECS) {
        return Err(ChainRejected(
            "a seal is dated ahead of the local wall clock",
        ));
    }
    validate_genesis_open_window(network, seal_time_unix, btc_genesis_unlock_unix)?;
    validate_genesis_open_window(network, now_unix, btc_genesis_unlock_unix)?;
    Ok(())
}

/// Hard physical upper bound on the un-normalized PoNC work (`u128`) a single epoch seal may ever
/// legitimately produce (`MAX_EPOCH_SEAL_SHARES * 2^96 * mem_mib_factor`, `P-C01`).
///
/// Rejects forged `u128::MAX` and physically impossible `cumulative_ponc_work` jumps on every
/// `Certified` / `Handover` link even before witness verification.
#[inline]
pub const fn max_epoch_physical_work_u128(vm_config: &PoncVmConfig) -> u128 {
    let scratchpad_bytes = (vm_config.scratchpad_words as u128).saturating_mul(8);
    let raw_mib = scratchpad_bytes / (1024 * 1024);
    let mem_mib_factor = if raw_mib < 1 { 1 } else { raw_mib };
    (MAX_EPOCH_SEAL_SHARES as u128)
        .saturating_mul(1u128 << 96)
        .saturating_mul(mem_mib_factor)
}

/// Cryptographic share/body witness binding a certified epoch seal's shares directly to
/// `header.body_digest` and `header.cumulative_ponc_work` (`P-C01`).
///
/// Without a verified [`EpochWorkWitness`], a `SealProof::Certified` or `SealProof::Handover`
/// link NEVER inflates a chain's verified `cumulative_work`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochWorkWitness {
    pub ops: Vec<Hash32>,
    pub reserves: SealReserves,
    pub settled_fees: Amount,
    pub shares: SealShares,
    pub trailing_fee_ems_after_bits: Option<u128>,
    pub prev_difficulty_q8: Option<u32>,
    pub prev_seal_shares: SealShares,
    pub silent_intervals: u64,
}

/// Deterministic fork-choice comparator for zero-seed multi-island genesis convergence (`[LB-1]`,
/// `[C-03]`): returns `true` iff `(candidate_work, candidate_epoch0_seal_id)` strictly beats
/// `(local_work, local_epoch0_seal_id)` by:
/// 1. Strictly higher cumulative physical PoNC work (`candidate_work > local_work`), OR
/// 2. On an exact physical-work tie, strictly lower `epoch_0_seal_id` (lexicographic bytes),
///    guaranteeing symmetric total-order convergence across all islands.
#[inline]
pub fn rival_chain_beats_local_in_convergence(
    local_work: u128,
    local_epoch0_seal_id: &Hash32,
    candidate_work: u128,
    candidate_epoch0_seal_id: &Hash32,
) -> bool {
    candidate_work > local_work
        || (candidate_work == local_work
            && candidate_epoch0_seal_id.as_bytes() < local_epoch0_seal_id.as_bytes())
}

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

/// Modified Exponential Subjective Scoring (MESS, `C-04`, `A2-MED-01`): returns the minimum
/// cumulative PoNC work threshold a surprise rival chain delayed by `delay_secs` must strictly
/// exceed to overtake `local_work`:
/// `local_work * (1 + min(31, ceil(delay_secs / base_secs)^2))`.
///
/// Uses ceiling division (`div_ceil`) and overflow-free `u128` saturating arithmetic so any
/// non-zero delay (`delay_secs >= 1`) incurs at least a `2x` penalty (eliminating the `59s`
/// zero-penalty bypass). When `delay_secs == 0`, returns `local_work`; when `base_secs == 0`
/// and `delay_secs > 0`, applies the maximum `32x` multiplier.
pub const fn mess_required_work(local_work: u128, delay_secs: u64, base_secs: u64) -> u128 {
    if delay_secs == 0 {
        return local_work;
    }
    let penalty: u128 = if base_secs == 0 {
        31
    } else {
        let ratio = delay_secs.div_ceil(base_secs);
        let r = ratio as u128;
        let sq = r.saturating_mul(r);
        if sq > 31 { 31 } else { sq }
    };
    local_work.saturating_mul(1 + penalty)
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
    /// Cryptographically verified cumulative physical PoNC work along this chain (`CONS-02`,
    /// `P-C01`). Only `SealProof::Genesis` shares and certified links verified with an
    /// [`EpochWorkWitness`] contribute to this value; self-asserted header claims NEVER inflate it.
    pub cumulative_work: u128,
    /// Latest monotonically checked `header.cumulative_ponc_work` observed along this chain
    /// (bounded by [`max_epoch_physical_work_u128`]; never trusted for rival fork-choice).
    pub claimed_header_work: u128,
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
            claimed_header_work: 0,
        }
    }

    /// The tip after `link`, which must already have been checked against this tip.
    ///
    /// Prefer [`Self::after_with_rules`] or [`Self::after_with_vm`] whenever the network's
    /// [`PoncVmConfig`] is known so Mainnet's 2 MiB scratchpad factor is preserved.
    pub fn after(chain: &ChainDomain, link: &SealLink) -> Self {
        Self::after_with_vm(chain, link, &PoncVmConfig::devnet_profile())
    }

    /// [`Self::after`] using `rules.rules_at(link.header.epoch).ponc_vm` and overflow-safe
    /// saturating accumulation.
    pub fn after_with_rules(chain: &ChainDomain, rules: &RuleSchedule, link: &SealLink) -> Self {
        let vm_config = rules.rules_at(link.header.epoch).ponc_vm;
        Self::after_with_vm(chain, link, &vm_config)
    }

    /// [`Self::after`] parameterized by an explicit [`PoncVmConfig`] with saturating sum
    /// (never panicking on overflow).
    ///
    /// `RA2-LOW-01`: Only `SealProof::Genesis(shares)` contributes verified physical share work;
    /// `SealProof::Certified` and `SealProof::Handover` links add `0` unverified work (self-asserted
    /// `link.header.cumulative_ponc_work` is recorded in `claimed_header_work` only and NEVER copied
    /// into `cumulative_work` without an [`EpochWorkWitness`]).
    pub fn after_with_vm(chain: &ChainDomain, link: &SealLink, vm_config: &PoncVmConfig) -> Self {
        let cumulative_work: u128 = match &link.proof {
            SealProof::Genesis(shares) => shares
                .iter()
                .map(|(sh, _, _)| physical_share_work_u128(sh, vm_config))
                .fold(0u128, u128::saturating_add),
            SealProof::Certified(_) | SealProof::Handover(_) => 0,
        };
        let claimed_header_work = if link.header.cumulative_ponc_work > 0 {
            link.header.cumulative_ponc_work
        } else {
            cumulative_work
        };
        Self {
            next_epoch: EpochId(link.header.epoch.0.saturating_add(1)),
            seal_id: link.seal_id(chain),
            next_epoch_seed: link.header.next_epoch_seed,
            committee: Some(link.elected_committee()),
            time_unix: link.header.time_unix,
            endurance: link.header.endurance_after,
            cumulative_work,
            claimed_header_work,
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

/// Verifies `certificate` against `committee`.
///
/// The legacy `SR-20` prolonged-silence quorum step-down has been removed: this function **always**
/// enforces the strict Byzantine quorum `floor(2 * W / 3) + 1`, matching
/// [`SealCertificate::verify`], regardless of `_silent_intervals` or `_verified_cpu_shares`.
pub fn verify_certificate_after_silence(
    chain: &ChainDomain,
    committee: &QuorumCommittee,
    certificate: &SealCertificate,
    _silent_intervals: u64,
    _verified_cpu_shares: usize,
) -> bool {
    if committee.epoch != certificate.epoch
        || certificate.precommits.is_empty()
        || certificate.precommits.len() > committee.members().len()
    {
        return false;
    }
    certificate.verify(chain, committee)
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
        None,
        None,
        None,
        tip,
        link,
        bundles,
    )
}

/// [`check_seal_link_with_genesis_pin`] with an explicit Bitcoin 6th-confirmation unlock timestamp
/// (`btc_genesis_unlock_unix`) enforcing `header.time_unix >= unlock_unix + min_genesis_open_secs`
/// on `Epoch 0` genesis seals (`[LB-2]`).
#[allow(clippy::too_many_arguments)]
pub fn check_seal_link_with_genesis_unlock_time(
    chain: &ChainDomain,
    rules: &RuleSchedule,
    min_genesis_authors: usize,
    expected_genesis_seal_id: Option<Hash32>,
    btc_genesis_unlock_unix: Option<u64>,
    tip: &ChainTip,
    link: &SealLink,
    bundles: &BTreeMap<Address, HybridKeyBundle>,
) -> Result<ChainTip, ChainRejected> {
    check_seal_link_inner(
        chain,
        rules,
        min_genesis_authors,
        expected_genesis_seal_id,
        btc_genesis_unlock_unix,
        None,
        None,
        tip,
        link,
        bundles,
    )
}

/// Primary wall-clock-enforcing seal link verifier (`P-C01`, `P-C02`): enforces
/// `header.time_unix <= now_unix + SEAL_TIME_MAX_AHEAD_SECS` on every link and
/// [`validate_genesis_open_window_at`] on `Epoch 0` genesis links.
#[allow(clippy::too_many_arguments)]
pub fn check_seal_link_with_clock(
    chain: &ChainDomain,
    rules: &RuleSchedule,
    min_genesis_authors: usize,
    expected_genesis_seal_id: Option<Hash32>,
    btc_genesis_unlock_unix: Option<u64>,
    now_unix: u64,
    tip: &ChainTip,
    link: &SealLink,
    bundles: &BTreeMap<Address, HybridKeyBundle>,
) -> Result<ChainTip, ChainRejected> {
    check_seal_link_inner(
        chain,
        rules,
        min_genesis_authors,
        expected_genesis_seal_id,
        btc_genesis_unlock_unix,
        Some(now_unix),
        None,
        tip,
        link,
        bundles,
    )
}

/// Primary wall-clock- and share-witness-enforcing seal link verifier (`P-C01`, `P-C02`):
/// verifies `work_witness` (when supplied on a `Certified` link) directly against
/// `header.body_digest` and `header.cumulative_ponc_work` so verified physical PoNC work
/// accumulates cryptographically without trusting self-asserted headers.
#[allow(clippy::too_many_arguments)]
pub fn check_seal_link_with_witness_at(
    chain: &ChainDomain,
    rules: &RuleSchedule,
    min_genesis_authors: usize,
    expected_genesis_seal_id: Option<Hash32>,
    btc_genesis_unlock_unix: Option<u64>,
    now_unix: u64,
    work_witness: Option<&EpochWorkWitness>,
    tip: &ChainTip,
    link: &SealLink,
    bundles: &BTreeMap<Address, HybridKeyBundle>,
) -> Result<ChainTip, ChainRejected> {
    check_seal_link_inner(
        chain,
        rules,
        min_genesis_authors,
        expected_genesis_seal_id,
        btc_genesis_unlock_unix,
        Some(now_unix),
        work_witness,
        tip,
        link,
        bundles,
    )
}

/// Checks a certified `link` after prolonged unsealed silence, verifying `recovery_shares`
/// against `(link.header.epoch, link.header.epoch_seed)` with silence-decayed difficulty and
/// real pre-halt `supply_before`.
///
/// The legacy `SR-20` reduced-quorum recovery has been removed:
/// - **Strict `floor(2W/3) + 1` quorum** is always enforced (never drops to `floor(W/2) + 1`).
/// - **Wall-clock bound** `link.header.time_unix <= now_unix + SEAL_TIME_MAX_AHEAD_SECS` is
///   enforced so a committee cannot fast-forward `time_unix` by 96h to forge a decayed seal.
/// - **Real pre-halt `supply_before`** is used instead of `SupplyBeforeSeal::default()`.
/// - **Exact `cumulative_ponc_work` & `endurance_after` binding (`06 HIGH-07`)**: recomputes
///   `tip.cumulative_work.saturating_add(outcome.epoch_physical_work_u128)` and
///   `outcome.endurance_after.balance` from `recovery_shares` — never trusting header fields
///   verbatim!
#[allow(clippy::too_many_arguments)]
pub fn check_seal_link_after_prolonged_silence(
    chain: &ChainDomain,
    rules: &RuleSchedule,
    min_genesis_authors: usize,
    tip: &ChainTip,
    link: &SealLink,
    bundles: &BTreeMap<Address, HybridKeyBundle>,
    now_unix: u64,
    epoch_interval_secs: u64,
    prev_difficulty_q8: Option<u32>,
    supply_before: SupplyBeforeSeal,
    last_seal_shares: &[(ComputeShare, PublicKey, PublicKey)],
    recovery_shares: &[(ComputeShare, PublicKey, PublicKey)],
) -> Result<ChainTip, ChainRejected> {
    check_seal_link_after_prolonged_silence_with_context(
        chain,
        rules,
        min_genesis_authors,
        tip,
        link,
        bundles,
        now_unix,
        epoch_interval_secs,
        prev_difficulty_q8,
        supply_before,
        last_seal_shares,
        recovery_shares,
        None,
        &[],
        &SealReserves::default(),
        Amount::ZERO,
        None,
    )
}

/// [`check_seal_link_after_prolonged_silence`] with full recovery seal context (`proven_miners`,
/// `ops`, `reserves`, `settled_fees`, and optional `relay_context`) (`06 HIGH-07`).
#[allow(clippy::too_many_arguments)]
pub fn check_seal_link_after_prolonged_silence_with_context(
    chain: &ChainDomain,
    rules: &RuleSchedule,
    min_genesis_authors: usize,
    tip: &ChainTip,
    link: &SealLink,
    bundles: &BTreeMap<Address, HybridKeyBundle>,
    now_unix: u64,
    epoch_interval_secs: u64,
    prev_difficulty_q8: Option<u32>,
    supply_before: SupplyBeforeSeal,
    last_seal_shares: &[(ComputeShare, PublicKey, PublicKey)],
    recovery_shares: &[(ComputeShare, PublicKey, PublicKey)],
    proven_miners: Option<&BTreeSet<Address>>,
    ops: &[Hash32],
    reserves: &SealReserves,
    settled_fees: Amount,
    relay_context: Option<&RelaySealContext>,
) -> Result<ChainTip, ChainRejected> {
    let default_pin = if rules.network() == NetworkProfile::Mainnet {
        MAINNET_GENESIS_SEAL_ID
    } else {
        None
    };
    let mut verified_recovery_work: Option<u128> = None;
    if let SealProof::Certified(_) = &link.proof {
        if link.header.time_unix > now_unix.saturating_add(SEAL_TIME_MAX_AHEAD_SECS) {
            return Err(ChainRejected(
                "a recovery seal is dated ahead of the local wall clock",
            ));
        }
        // Compute prolonged silence strictly from monotonic wall-clock timestamps — NEVER from
        // `certificate.round`.
        let silent_intervals = prolonged_silence_elapsed_intervals(
            tip.time_unix,
            link.header.time_unix,
            epoch_interval_secs,
        );
        let verified = verify_seal_shares_with_bounded_decay(
            rules,
            link.header.epoch,
            &link.header.epoch_seed,
            prev_difficulty_q8,
            last_seal_shares,
            recovery_shares,
            silent_intervals,
        )
        .map_err(|r| ChainRejected(r.0))?;
        let outcome = seal_outcome_with_relay_context(
            rules,
            link.header.epoch,
            &link.header.epoch_seed,
            settled_fees,
            supply_before,
            &verified,
            SecurityEndurancePool {
                balance: tip.endurance,
            },
            tip.committee.as_ref(),
            proven_miners,
            relay_context,
        );
        // [06 HIGH-07]: Compute exact `expected_cumulative` from verified recovery work matching
        // `seal_header_v2` — NEVER trust `link.header.cumulative_ponc_work` verbatim!
        let expected_cumulative = tip
            .claimed_header_work
            .max(tip.cumulative_work)
            .saturating_add(outcome.epoch_physical_work_u128);
        if link.header.cumulative_ponc_work != expected_cumulative {
            return Err(ChainRejected(
                "a recovery seal's cumulative PoNC work does not match its verified shares",
            ));
        }
        verified_recovery_work = Some(
            tip.cumulative_work
                .saturating_add(outcome.epoch_physical_work_u128),
        );
        if link.header.endurance_after != outcome.endurance_after.balance {
            return Err(ChainRejected(
                "a recovery seal's endurance_after does not match its verified settlement",
            ));
        }
        let expected_body = seal_body_digest_v3(
            ops,
            reserves,
            settled_fees,
            recovery_shares,
            outcome
                .uses_supply_line_body_v2
                .then_some(outcome.trailing_fee_ems_after_bits),
            outcome.relay_context_digest,
            outcome.payout_root,
            expected_cumulative,
            link.header.shard_id,
            link.header.chain_domain_hash,
            link.header.state_root,
        );
        if link.header.body_digest != expected_body {
            return Err(ChainRejected(
                "a recovery seal's body digest does not match its verified shares",
            ));
        }
        if outcome.next_epoch_seed != link.header.next_epoch_seed
            || committee_root(&outcome.next_committee) != link.header.next_committee_root
            || outcome.payout_root != link.header.payout_root
            || outcome.relay_context_digest != link.header.relay_context_digest
        {
            return Err(ChainRejected(
                "a recovery seal does not lead where its verified shares dictate",
            ));
        }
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
    }
    let mut next_tip = check_seal_link_inner(
        chain,
        rules,
        min_genesis_authors,
        default_pin,
        None,
        Some(now_unix),
        None,
        tip,
        link,
        bundles,
    )?;
    if let Some(verified_work) = verified_recovery_work {
        next_tip.cumulative_work = verified_work;
    }
    Ok(next_tip)
}

#[allow(clippy::too_many_arguments)]
fn check_seal_link_inner(
    chain: &ChainDomain,
    rules: &RuleSchedule,
    min_genesis_authors: usize,
    expected_genesis_seal_id: Option<Hash32>,
    btc_genesis_unlock_unix: Option<u64>,
    now_unix: Option<u64>,
    work_witness: Option<&EpochWorkWitness>,
    tip: &ChainTip,
    link: &SealLink,
    bundles: &BTreeMap<Address, HybridKeyBundle>,
) -> Result<ChainTip, ChainRejected> {
    let header = &link.header;
    // CONS-03: Reject `EpochId(u64::MAX)` before any arithmetic or committee construction.
    let next_epoch = header
        .epoch
        .0
        .checked_add(1)
        .map(EpochId)
        .ok_or(ChainRejected("seal epoch overflow"))?;
    // P-C02: Enforce wall-clock upper bound whenever `now_unix` is supplied.
    if let Some(now) = now_unix
        && header.time_unix > now.saturating_add(SEAL_TIME_MAX_AHEAD_SECS)
    {
        return Err(ChainRejected(
            "a seal is dated ahead of the local wall clock",
        ));
    }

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
    let prev_claimed_work = tip.claimed_header_work.max(tip.cumulative_work);
    let (next_verified_work, next_claimed_work): (u128, u128) = match (&link.proof, &tip.committee)
    {
        (SealProof::Genesis(shares), None) => {
            if header.epoch != EpochId(0) || tip.seal_id != Hash32::ZERO {
                return Err(ChainRejected("only Epoch 0's seal is proven by work"));
            }
            // [LB-2] / [P-C02] Enforce the minimum genesis open mining window (`1,800` s on
            // Mainnet, `120` s on TestnetBeta, `0` s on LocalDevnet) AND wall-clock bound when
            // `now_unix` is supplied, requiring an explicit Bitcoin unlock timestamp on Mainnet.
            match now_unix {
                Some(now) => validate_genesis_open_window_at(
                    rules.network(),
                    header.time_unix,
                    now,
                    btc_genesis_unlock_unix,
                )?,
                None => validate_genesis_open_window(
                    rules.network(),
                    header.time_unix,
                    btc_genesis_unlock_unix,
                )?,
            }
            if let Some(pinned) = expected_genesis_seal_id
                && id != pinned
            {
                return Err(ChainRejected(
                    "Epoch 0's seal does not match the pinned genesis seal",
                ));
            }
            if header.chain_domain_hash != Hash32::ZERO
                && header.chain_domain_hash != seal_chain_domain_hash(chain)
            {
                return Err(ChainRejected("Epoch 0's seal names the wrong chain domain"));
            }
            let floor_q8 = rules
                .rules_at(EpochId(0))
                .min_cpu_zero_bits
                .saturating_mul(DIFFICULTY_Q8_ONE_BIT);
            let verified = verify_seal_shares_with_bounded_decay(
                rules,
                EpochId(0),
                &header.epoch_seed,
                Some(floor_q8),
                &[],
                shares,
                0,
            )
            .map_err(|rejected| ChainRejected(rejected.0))?;
            if verified.cpu_voting_author_count() < min_genesis_authors.max(1) {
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
            // [C-03] Accumulate un-normalized physical PoNC expected work (NEVER divided by
            // `2^base_z`), preventing silence-decayed forks from beating honest Mainnet.
            let genesis_work = verified.dag.cumulative_physical_work_u128();
            let expected_body = seal_body_digest_v3(
                &[],
                &SealReserves::default(),
                Amount::ZERO,
                shares,
                outcome
                    .uses_supply_line_body_v2
                    .then_some(outcome.trailing_fee_ems_after_bits),
                outcome.relay_context_digest,
                outcome.payout_root,
                genesis_work,
                header.shard_id,
                header.chain_domain_hash,
                header.state_root,
            );
            if header.body_digest != expected_body {
                return Err(ChainRejected(
                    "Epoch 0's seal is not the one its header names",
                ));
            }
            if outcome.next_epoch_seed != header.next_epoch_seed
                || committee_root(&outcome.next_committee) != header.next_committee_root
                || outcome.endurance_after.balance != header.endurance_after
                || outcome.payout_root != header.payout_root
                || outcome.relay_context_digest != header.relay_context_digest
                || header.cumulative_ponc_work != genesis_work
            {
                return Err(ChainRejected(
                    "Epoch 0's seal does not lead where its header says",
                ));
            }
            (genesis_work, genesis_work)
        }
        (SealProof::Certified(certificate), Some(committee)) => {
            if committee.epoch != header.epoch
                || certificate.epoch != header.epoch
                || certificate.seal_id != id
            {
                return Err(ChainRejected("a certificate is for another seal"));
            }
            if header.cumulative_ponc_work < prev_claimed_work {
                return Err(ChainRejected("a seal's cumulative PoNC work decreased"));
            }
            let rules_at_epoch = rules.rules_at(header.epoch);
            let max_delta = max_epoch_physical_work_u128(&rules_at_epoch.ponc_vm);
            if header.cumulative_ponc_work == u128::MAX
                || header
                    .cumulative_ponc_work
                    .saturating_sub(prev_claimed_work)
                    > max_delta
            {
                return Err(ChainRejected(
                    "a seal's cumulative PoNC work exceeds the physical epoch upper bound",
                ));
            }
            let mut committee = committee.clone();
            attach_bundles(&mut committee, bundles);
            let verified_ok = certificate.verify_with_policy(
                chain,
                &committee,
                rules_at_epoch.median_seal_clock,
                rules_at_epoch.state_commitment_width,
            );
            if !verified_ok {
                return Err(ChainRejected(
                    "a seal's certificate is not signed by a quorum of its committee",
                ));
            }
            // P-C01: NEVER trust self-asserted `header.cumulative_ponc_work` on `Certified` links!
            // Only cryptographically verified shares bound to `header.body_digest` via an
            // `EpochWorkWitness` may advance `next_verified_work`.
            if let Some(witness) = work_witness {
                let verified = verify_seal_shares_with_bounded_decay(
                    rules,
                    header.epoch,
                    &header.epoch_seed,
                    witness.prev_difficulty_q8,
                    &witness.prev_seal_shares,
                    &witness.shares,
                    witness.silent_intervals,
                )
                .map_err(|r| ChainRejected(r.0))?;
                let verified_epoch_work = verified.dag.cumulative_physical_work_u128();
                let expected_cumulative = prev_claimed_work.saturating_add(verified_epoch_work);
                if header.cumulative_ponc_work != expected_cumulative {
                    return Err(ChainRejected(
                        "a certified seal's cumulative PoNC work does not match its verified shares",
                    ));
                }
                let expected_body = seal_body_digest_v3(
                    &witness.ops,
                    &witness.reserves,
                    witness.settled_fees,
                    &witness.shares,
                    witness.trailing_fee_ems_after_bits,
                    header.relay_context_digest,
                    header.payout_root,
                    expected_cumulative,
                    header.shard_id,
                    header.chain_domain_hash,
                    header.state_root,
                );
                if header.body_digest != expected_body {
                    return Err(ChainRejected(
                        "a certified seal's body digest does not match its verified shares",
                    ));
                }
                (
                    tip.cumulative_work.saturating_add(verified_epoch_work),
                    expected_cumulative,
                )
            } else {
                (tip.cumulative_work, header.cumulative_ponc_work)
            }
        }
        (SealProof::Handover(handover), Some(committee)) => {
            if handover.from_epoch.0.checked_add(1) != Some(tip.next_epoch.0)
                || handover.from_seal_id != tip.seal_id
                || handover.to_epoch != header.epoch
                || handover.to_seal_id != id
            {
                return Err(ChainRejected("a handover is for another seal"));
            }
            if header.cumulative_ponc_work < prev_claimed_work {
                return Err(ChainRejected("a seal's cumulative PoNC work decreased"));
            }
            let interval = checkpoint_interval(rules.network());
            let rules_at_epoch = rules.rules_at(header.epoch);
            let max_delta = max_epoch_physical_work_u128(&rules_at_epoch.ponc_vm)
                .saturating_mul(u128::from(interval));
            if header.cumulative_ponc_work == u128::MAX
                || header
                    .cumulative_ponc_work
                    .saturating_sub(prev_claimed_work)
                    > max_delta
            {
                return Err(ChainRejected(
                    "a seal's cumulative PoNC work exceeds the physical epoch upper bound",
                ));
            }
            let mut committee = committee.clone();
            attach_bundles(&mut committee, bundles);
            if !handover.verify_with_interval(chain, &committee, interval) {
                return Err(ChainRejected(
                    "a handover is not signed by a quorum of the checkpoint committee",
                ));
            }
            // P-C01: Handover links carry no per-epoch shares, so they NEVER inflate verified
            // `cumulative_work`.
            (tip.cumulative_work, header.cumulative_ponc_work)
        }
        (SealProof::Genesis(_), Some(_)) => {
            return Err(ChainRejected("only Epoch 0's seal is proven by work"));
        }
        (SealProof::Certified(_) | SealProof::Handover(_), None) => {
            return Err(ChainRejected("Epoch 0's seal must be proven by its work"));
        }
    };
    let mut next_tip = ChainTip::after_with_rules(chain, rules, link);
    next_tip.next_epoch = next_epoch;
    next_tip.committee = Some(elected);
    next_tip.cumulative_work = next_verified_work;
    next_tip.claimed_header_work = next_claimed_work;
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
    check_seal_chain_inner(
        chain,
        rules,
        min_genesis_authors,
        expected_genesis_seal_id,
        None,
        None,
        None,
        trusted,
        links,
        bundles,
    )
    .map(|(_, _, tips)| tips)
}

/// [`check_seal_chain_with_genesis_pin`] with an explicit Bitcoin 6th-confirmation unlock timestamp
/// enforcing the minimum genesis open mining window (`[LB-2]`).
#[allow(clippy::too_many_arguments)]
pub fn check_seal_chain_with_genesis_unlock_time(
    chain: &ChainDomain,
    rules: &RuleSchedule,
    min_genesis_authors: usize,
    expected_genesis_seal_id: Option<Hash32>,
    btc_genesis_unlock_unix: Option<u64>,
    trusted: &[ChainTip],
    links: &[SealLink],
    bundles: &BTreeMap<Address, HybridKeyBundle>,
) -> Result<Vec<ChainTip>, ChainRejected> {
    check_seal_chain_inner(
        chain,
        rules,
        min_genesis_authors,
        expected_genesis_seal_id,
        btc_genesis_unlock_unix,
        None,
        None,
        trusted,
        links,
        bundles,
    )
    .map(|(_, _, tips)| tips)
}

/// Primary wall-clock-enforcing seal-chain verifier (`P-C01`, `P-C02`).
#[allow(clippy::too_many_arguments)]
pub fn check_seal_chain_with_clock(
    chain: &ChainDomain,
    rules: &RuleSchedule,
    min_genesis_authors: usize,
    expected_genesis_seal_id: Option<Hash32>,
    btc_genesis_unlock_unix: Option<u64>,
    now_unix: u64,
    trusted: &[ChainTip],
    links: &[SealLink],
    bundles: &BTreeMap<Address, HybridKeyBundle>,
) -> Result<Vec<ChainTip>, ChainRejected> {
    check_seal_chain_inner(
        chain,
        rules,
        min_genesis_authors,
        expected_genesis_seal_id,
        btc_genesis_unlock_unix,
        Some(now_unix),
        None,
        trusted,
        links,
        bundles,
    )
    .map(|(_, _, tips)| tips)
}

/// Primary wall-clock- and share-witness-enforcing seal-chain verifier (`P-C01`, `P-C02`).
#[allow(clippy::too_many_arguments)]
pub fn check_seal_chain_with_witnesses_at(
    chain: &ChainDomain,
    rules: &RuleSchedule,
    min_genesis_authors: usize,
    expected_genesis_seal_id: Option<Hash32>,
    btc_genesis_unlock_unix: Option<u64>,
    now_unix: u64,
    witnesses: &BTreeMap<EpochId, EpochWorkWitness>,
    trusted: &[ChainTip],
    links: &[SealLink],
    bundles: &BTreeMap<Address, HybridKeyBundle>,
) -> Result<Vec<ChainTip>, ChainRejected> {
    check_seal_chain_inner(
        chain,
        rules,
        min_genesis_authors,
        expected_genesis_seal_id,
        btc_genesis_unlock_unix,
        Some(now_unix),
        Some(witnesses),
        trusted,
        links,
        bundles,
    )
    .map(|(_, _, tips)| tips)
}

#[allow(clippy::too_many_arguments)]
fn check_seal_chain_inner(
    chain: &ChainDomain,
    rules: &RuleSchedule,
    min_genesis_authors: usize,
    expected_genesis_seal_id: Option<Hash32>,
    btc_genesis_unlock_unix: Option<u64>,
    now_unix: Option<u64>,
    witnesses: Option<&BTreeMap<EpochId, EpochWorkWitness>>,
    trusted: &[ChainTip],
    links: &[SealLink],
    bundles: &BTreeMap<Address, HybridKeyBundle>,
) -> Result<(usize, usize, Vec<ChainTip>), ChainRejected> {
    // CONS-03: Reject `EpochId(u64::MAX)` on any untrusted link upfront before matching `trusted`.
    if links
        .iter()
        .any(|link| link.header.epoch.0.checked_add(1).is_none())
    {
        return Err(ChainRejected("seal epoch overflow"));
    }
    let mut start = None;
    for (trusted_idx, from) in trusted.iter().enumerate() {
        if from.next_epoch == EpochId(0) {
            start = Some((trusted_idx, 0, from));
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
        start = Some((trusted_idx, joined + 1, from));
        break;
    }
    let Some((trusted_idx, start, from)) = start else {
        return Err(ChainRejected(
            "the chain does not reach the last seal this node trusts",
        ));
    };
    let mut tip = from.clone();
    let mut tips = Vec::with_capacity(links.len() - start);
    for link in &links[start..] {
        let witness = witnesses.and_then(|w| w.get(&link.header.epoch));
        tip = check_seal_link_inner(
            chain,
            rules,
            min_genesis_authors,
            expected_genesis_seal_id,
            btc_genesis_unlock_unix,
            now_unix,
            witness,
            &tip,
            link,
            bundles,
        )?;
        tips.push(tip.clone());
    }
    Ok((trusted_idx, start, tips))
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

/// Stateful seal-chain verifier (`CONS-02`, `[LB-1]`, `[LB-2]`, `[C-03]`) supporting:
/// - Optional post-launch genesis seal pin (`expected_genesis_seal_id`),
/// - Minimum genesis open mining window enforcement (`btc_genesis_unlock_unix` +
///   `NetworkProfile::min_genesis_open_secs`),
/// - Deterministic zero-seed multi-island convergence during `epoch <= genesis_convergence_epochs`
///   onto the strictly heavier cumulative physical-PoNC-work chain (with lowest `epoch_0_seal_id`
///   tie-breaker) without requiring `> 1/3` committee overlap across disjoint islands,
/// - Strict `backs_rival_genesis` overlap and MESS fork resistance (`mess_required_work`) once
///   outside the convergence window so long-range reorgs remain impossible.
#[derive(Clone, Debug)]
pub struct SealChain {
    chain: ChainDomain,
    rules: RuleSchedule,
    min_genesis_authors: usize,
    epoch0_seed: Hash32,
    expected_genesis_seal_id: Option<Hash32>,
    btc_genesis_unlock_unix: Option<u64>,
    genesis_convergence_epochs: u64,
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
        let genesis_convergence_epochs = rules.network().genesis_convergence_epochs();
        Self {
            chain,
            rules,
            min_genesis_authors,
            epoch0_seed,
            expected_genesis_seal_id,
            btc_genesis_unlock_unix: None,
            genesis_convergence_epochs,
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

    /// Configures the verified Bitcoin 6th-confirmation unlock timestamp (`[LB-2]`).
    pub fn with_btc_genesis_unlock_unix(mut self, unlock_unix: u64) -> Self {
        self.btc_genesis_unlock_unix = Some(unlock_unix);
        self
    }

    /// Configures the Genesis Convergence Window length in epochs (`[LB-1]`).
    pub fn with_genesis_convergence_epochs(mut self, epochs: u64) -> Self {
        self.genesis_convergence_epochs = epochs;
        self
    }

    #[inline]
    pub const fn expected_genesis_seal_id(&self) -> Option<Hash32> {
        self.expected_genesis_seal_id
    }

    #[inline]
    pub const fn btc_genesis_unlock_unix(&self) -> Option<u64> {
        self.btc_genesis_unlock_unix
    }

    #[inline]
    pub const fn genesis_convergence_epochs(&self) -> u64 {
        self.genesis_convergence_epochs
    }

    #[inline]
    pub const fn cumulative_work(&self) -> u128 {
        self.cumulative_work
    }

    pub fn links(&self) -> &[SealLink] {
        &self.links
    }

    /// Returns the `Epoch 0` genesis seal ID of the currently held chain, if any.
    pub fn epoch0_seal_id(&self) -> Option<Hash32> {
        self.links.first().map(|l| l.seal_id(&self.chain))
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

    /// Returns `true` iff this chain is unpinned and still inside the deterministic Genesis
    /// Convergence Window (`epoch <= genesis_convergence_epochs`) (`[LB-1]`).
    pub fn is_in_genesis_convergence_window(&self) -> bool {
        self.expected_genesis_seal_id.is_none()
            && self.genesis_convergence_epochs > 0
            && !self.links.is_empty()
            && self.latest_tip().next_epoch.0 <= self.genesis_convergence_epochs
    }

    /// Returns `true` iff this chain holds a provisional genesis root (either unfinalized Epoch 0
    /// only OR still inside the Genesis Convergence Window) (`[LB-1]`).
    pub fn holds_provisional_genesis(&self) -> bool {
        self.is_unfinalized_epoch0_only() || self.is_in_genesis_convergence_window()
    }

    /// Returns `true` iff a post-convergence delayed rival fork carrying `candidate_work` strictly
    /// exceeds the Modified Exponential Subjective Scoring (MESS) threshold [`mess_required_work`]
    /// for `delay_secs` relative to `self.cumulative_work` (`[LB-1]`, `C-04`, `A2-MED-01`).
    #[inline]
    pub fn post_convergence_fork_meets_mess(&self, candidate_work: u128, delay_secs: u64) -> bool {
        let base_secs = self.rules.network().epoch_interval_secs().max(1);
        let required = mess_required_work(self.cumulative_work, delay_secs, base_secs);
        candidate_work > required
    }

    fn trusted_anchors(&self) -> (Vec<(usize, ChainTip)>, Vec<ChainTip>) {
        let mut trusted_entries: Vec<(usize, ChainTip)> = Vec::with_capacity(2);
        if let Some(last) = self.tips.last() {
            trusted_entries.push((self.tips.len(), last.clone()));
        }
        for (idx, (link, tip)) in self.links.iter().zip(self.tips.iter()).enumerate().rev() {
            if is_checkpoint(self.rules.network(), link.header.epoch)
                && trusted_entries.first().map(|(_, t)| t.seal_id) != Some(tip.seal_id)
            {
                trusted_entries.push((idx + 1, tip.clone()));
                break;
            }
        }
        let trusted: Vec<ChainTip> = trusted_entries.iter().map(|(_, t)| t.clone()).collect();
        (trusted_entries, trusted)
    }

    /// Verifies `incoming` and replaces the local chain if `incoming` is strictly better (`[LB-1]`,
    /// `[C-03]`, `P-C01`, `P-C02`).
    ///
    /// Prefer [`Self::replace_chain_if_better_at`] or
    /// [`Self::replace_chain_if_better_with_witnesses_at`] on live nodes so `now_unix` wall-clock
    /// bounds and certified-epoch share witnesses are enforced on every link.
    pub fn replace_chain_if_better(
        &mut self,
        incoming: &[SealLink],
        bundles: &BTreeMap<Address, HybridKeyBundle>,
        delay_secs: u64,
    ) -> Result<bool, ChainRejected> {
        self.replace_chain_if_better_inner(incoming, None, bundles, delay_secs, None)
    }

    /// Primary wall-clock-enforcing [`Self::replace_chain_if_better`] (`P-C01`, `P-C02`).
    pub fn replace_chain_if_better_at(
        &mut self,
        incoming: &[SealLink],
        bundles: &BTreeMap<Address, HybridKeyBundle>,
        delay_secs: u64,
        now_unix: u64,
    ) -> Result<bool, ChainRejected> {
        self.replace_chain_if_better_inner(incoming, None, bundles, delay_secs, Some(now_unix))
    }

    /// Primary wall-clock- and share-witness-enforcing [`Self::replace_chain_if_better`]
    /// (`P-C01`, `P-C02`): verifies `witnesses` on certified epochs so genuine convergence-window
    /// PoNC work accumulates cryptographically while forged self-asserted work is rejected.
    pub fn replace_chain_if_better_with_witnesses_at(
        &mut self,
        incoming: &[SealLink],
        witnesses: &BTreeMap<EpochId, EpochWorkWitness>,
        bundles: &BTreeMap<Address, HybridKeyBundle>,
        delay_secs: u64,
        now_unix: u64,
    ) -> Result<bool, ChainRejected> {
        self.replace_chain_if_better_inner(
            incoming,
            Some(witnesses),
            bundles,
            delay_secs,
            Some(now_unix),
        )
    }

    fn replace_chain_if_better_inner(
        &mut self,
        incoming: &[SealLink],
        witnesses: Option<&BTreeMap<EpochId, EpochWorkWitness>>,
        bundles: &BTreeMap<Address, HybridKeyBundle>,
        delay_secs: u64,
        now_unix: Option<u64>,
    ) -> Result<bool, ChainRejected> {
        if incoming.is_empty() {
            return Ok(false);
        }
        let genesis_tip = ChainTip::genesis(self.epoch0_seed);
        if self.links.is_empty() {
            let (_, _, new_tips) = check_seal_chain_inner(
                &self.chain,
                &self.rules,
                self.min_genesis_authors,
                self.expected_genesis_seal_id,
                self.btc_genesis_unlock_unix,
                now_unix,
                witnesses,
                core::slice::from_ref(&genesis_tip),
                incoming,
                bundles,
            )?;
            if let Some(last) = new_tips.last() {
                self.cumulative_work = last.cumulative_work;
                self.links = incoming.to_vec();
                self.tips = new_tips;
                return Ok(true);
            }
            return Ok(false);
        }

        let (trusted_entries, trusted) = self.trusted_anchors();
        match check_seal_chain_inner(
            &self.chain,
            &self.rules,
            self.min_genesis_authors,
            self.expected_genesis_seal_id,
            self.btc_genesis_unlock_unix,
            now_unix,
            witnesses,
            &trusted,
            incoming,
            bundles,
        ) {
            Ok((trusted_idx, start_idx, appended_tips)) => {
                if let Some(last) = appended_tips.last()
                    && last.next_epoch > self.latest_tip().next_epoch
                {
                    let keep_len = trusted_entries[trusted_idx].0;
                    self.links.truncate(keep_len);
                    self.tips.truncate(keep_len);
                    self.cumulative_work = last.cumulative_work;
                    self.links.extend_from_slice(&incoming[start_idx..]);
                    self.tips.extend(appended_tips);
                    return Ok(true);
                }
                Ok(false)
            }
            Err(err) if self.is_in_genesis_convergence_window() => {
                // [LB-1] / [P-C01] Inside the Genesis Convergence Window: disjoint zero-seed
                // islands converge strictly by CRYPTOGRAPHICALLY VERIFIED cumulative physical PoNC
                // work (`candidate_last.cumulative_work`, NEVER unverified self-asserted headers!).
                let (_, _, candidate_tips) = check_seal_chain_inner(
                    &self.chain,
                    &self.rules,
                    self.min_genesis_authors,
                    self.expected_genesis_seal_id,
                    self.btc_genesis_unlock_unix,
                    now_unix,
                    witnesses,
                    core::slice::from_ref(&genesis_tip),
                    incoming,
                    bundles,
                )?;
                let (Some(candidate_last), Some(cand_e0), Some(local_e0_id)) = (
                    candidate_tips.last(),
                    incoming.first(),
                    self.epoch0_seal_id(),
                ) else {
                    return Err(err);
                };
                if !matches!(cand_e0.proof, SealProof::Genesis(_)) {
                    return Err(err);
                }
                let cand_e0_id = cand_e0.seal_id(&self.chain);
                if rival_chain_beats_local_in_convergence(
                    self.cumulative_work,
                    &local_e0_id,
                    candidate_last.cumulative_work,
                    &cand_e0_id,
                ) {
                    self.cumulative_work = candidate_last.cumulative_work;
                    self.links = incoming.to_vec();
                    self.tips = candidate_tips;
                    Ok(true)
                } else {
                    Ok(false)
                }
            }
            Err(err) if self.is_unfinalized_epoch0_only() => {
                let (_, _, candidate_tips) = check_seal_chain_inner(
                    &self.chain,
                    &self.rules,
                    self.min_genesis_authors,
                    self.expected_genesis_seal_id,
                    self.btc_genesis_unlock_unix,
                    now_unix,
                    witnesses,
                    core::slice::from_ref(&genesis_tip),
                    incoming,
                    bundles,
                )?;
                let Some(candidate_last) = candidate_tips.last() else {
                    return Err(err);
                };
                // Post-convergence / C-6: require > 1/3 own-committee backing (`backs_rival_genesis`)
                // AND MESS work penalty when delayed (`delay_secs > 0`).
                let own_backs = self
                    .tips
                    .first()
                    .and_then(|t| t.committee.as_ref())
                    .is_some_and(|own| {
                        let mut own_with_bundles = own.clone();
                        attach_bundles(&mut own_with_bundles, bundles);
                        backs_rival_genesis(&self.chain, &own_with_bundles, incoming)
                    });
                let mess_ok = delay_secs == 0
                    || self.post_convergence_fork_meets_mess(
                        candidate_last.cumulative_work,
                        delay_secs,
                    );
                if own_backs && mess_ok {
                    self.cumulative_work = candidate_last.cumulative_work;
                    self.links = incoming.to_vec();
                    self.tips = candidate_tips;
                    Ok(true)
                } else {
                    Err(err)
                }
            }
            Err(err) => Err(err),
        }
    }

    /// Computes the conservative MESS fork-surprise delay in seconds (`RA2-MED-01`).
    ///
    /// Anchors `delay_secs` to BOTH the incoming tip timestamp AND the common-ancestor /
    /// fork-point timestamp (taking the maximum) so an attacker who withholds a rival fork cannot
    /// zero out MESS `delay_secs` by stamping `incoming.last().header.time_unix = now_unix`.
    fn compute_mess_delay_secs(&self, incoming: &[SealLink], reference_unix: u64) -> u64 {
        if self.links.is_empty() || incoming.is_empty() {
            return 0;
        }
        let incoming_tip_time = incoming.last().map_or(0, |l| l.header.time_unix);
        let tip_delay = reference_unix.saturating_sub(incoming_tip_time);

        let mut common_ancestor_time: Option<u64> = None;
        let mut first_divergent_incoming_time: Option<u64> = None;
        for link in incoming {
            let ep_idx = link.header.epoch.0 as usize;
            let matches_local = self
                .links
                .get(ep_idx)
                .is_some_and(|local| local.seal_id(&self.chain) == link.seal_id(&self.chain));
            if matches_local {
                common_ancestor_time = Some(link.header.time_unix);
            } else {
                first_divergent_incoming_time = Some(link.header.time_unix);
                break;
            }
        }

        let Some(first_div_time) = first_divergent_incoming_time else {
            return tip_delay;
        };
        let fork_point_time = match common_ancestor_time {
            Some(anc_time) => anc_time.min(first_div_time),
            None => self
                .links
                .first()
                .map_or(first_div_time, |l| l.header.time_unix.min(first_div_time)),
        };
        let fork_delay = reference_unix.saturating_sub(fork_point_time);
        tip_delay.max(fork_delay)
    }

    /// Verifies and adopts an incoming batch of seals / handovers (`CONS-02`, `[LB-1]`, `[LB-2]`,
    /// `A2-MED-02`, `RA2-MED-01`), passing the fork-point-anchored MESS delay into fork scoring.
    pub fn accept_handover_batch(
        &mut self,
        incoming: &[SealLink],
        bundles: &BTreeMap<Address, HybridKeyBundle>,
    ) -> Result<ChainTip, ChainRejected> {
        if incoming.is_empty() {
            return Ok(self.latest_tip());
        }
        let had_links = !self.links.is_empty();
        let prev_e0 = self.epoch0_seal_id();
        let delay_secs = if had_links {
            let local_time = self.latest_tip().time_unix;
            self.compute_mess_delay_secs(incoming, local_time)
        } else {
            0
        };
        let changed = self.replace_chain_if_better(incoming, bundles, delay_secs)?;
        if !changed
            && had_links
            && incoming.first().is_some_and(|l| {
                matches!(l.proof, SealProof::Genesis(_)) && Some(l.seal_id(&self.chain)) != prev_e0
            })
        {
            return Err(ChainRejected(
                "a rival chain during genesis convergence has insufficient physical PoNC work",
            ));
        }
        Ok(self.latest_tip())
    }

    /// Primary wall-clock-enforcing [`Self::accept_handover_batch`] (`P-C02`, `A2-MED-02`,
    /// `RA2-MED-01`): enforces `now_unix` on every link and computes the fork-point-anchored MESS
    /// surprise delay `max(reference_unix - incoming_tip_time, reference_unix - fork_point_time)`.
    pub fn accept_handover_batch_at(
        &mut self,
        incoming: &[SealLink],
        bundles: &BTreeMap<Address, HybridKeyBundle>,
        now_unix: u64,
    ) -> Result<ChainTip, ChainRejected> {
        self.accept_handover_batch_with_witnesses_at(incoming, &BTreeMap::new(), bundles, now_unix)
    }

    /// Primary wall-clock- and share-witness-enforcing [`Self::accept_handover_batch`] (`P-C01`,
    /// `P-C02`, `A2-MED-02`, `RA2-MED-01`).
    pub fn accept_handover_batch_with_witnesses_at(
        &mut self,
        incoming: &[SealLink],
        witnesses: &BTreeMap<EpochId, EpochWorkWitness>,
        bundles: &BTreeMap<Address, HybridKeyBundle>,
        now_unix: u64,
    ) -> Result<ChainTip, ChainRejected> {
        if incoming.is_empty() {
            return Ok(self.latest_tip());
        }
        let had_links = !self.links.is_empty();
        let prev_e0 = self.epoch0_seal_id();
        let delay_secs = if had_links {
            let reference_unix = self.latest_tip().time_unix.max(now_unix);
            self.compute_mess_delay_secs(incoming, reference_unix)
        } else {
            0
        };
        let witness_opt = (!witnesses.is_empty()).then_some(witnesses);
        let changed = self.replace_chain_if_better_inner(
            incoming,
            witness_opt,
            bundles,
            delay_secs,
            Some(now_unix),
        )?;
        if !changed
            && had_links
            && incoming.first().is_some_and(|l| {
                matches!(l.proof, SealProof::Genesis(_)) && Some(l.seal_id(&self.chain)) != prev_e0
            })
        {
            return Err(ChainRejected(
                "a rival chain during genesis convergence has insufficient physical PoNC work",
            ));
        }
        Ok(self.latest_tip())
    }
}

#[cfg(test)]
mod prolonged_silence_chain_tests {
    use super::*;
    use xcr_consensus::{SealPrecommit, SealVoteKind, seal_vote_signing_bytes};
    use xcr_crypto::{Keypair, SignatureScheme, domain_hash};

    #[test]
    fn prolonged_silence_enforces_strict_two_thirds_quorum_wall_clock_and_supply() {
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

        // 6 equal-weight committee members (`W = 600`, strict = `401` -> 5 of 6 required).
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
            claimed_header_work: 600,
        };

        let recovery_shares: Vec<(ComputeShare, PublicKey, PublicKey)> = (0..64)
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

        let silent_intervals = 5_760u64; // 96 hours
        let real_elapsed_secs = silent_intervals * 60;
        let now_unix = tip.time_unix + real_elapsed_secs;
        let prev_q8 = r1.min_cpu_zero_bits * DIFFICULTY_Q8_ONE_BIT;
        let verified_recovery = verify_seal_shares_with_bounded_decay(
            &fast_rules,
            EpochId(1),
            &tip.next_epoch_seed,
            Some(prev_q8),
            &[],
            &recovery_shares,
            silent_intervals,
        )
        .expect("recovery shares verify");
        let supply_before = SupplyBeforeSeal {
            circulating: Amount::from_bits(1_000_000_000_000),
            burned: Amount::from_bits(50_000_000_000),
            trailing_fee_ems_bits: 123_456,
            ..Default::default()
        };
        let outcome = crate::seal::seal_outcome_with_context(
            &fast_rules,
            EpochId(1),
            &tip.next_epoch_seed,
            Amount::ZERO,
            supply_before,
            &verified_recovery,
            SecurityEndurancePool {
                balance: tip.endurance,
            },
            tip.committee.as_ref(),
            None,
        );
        let next_comm = outcome.next_committee.clone();
        let header = crate::seal::seal_header_v2(
            &chain,
            0,
            EpochId(1),
            &tip.next_epoch_seed,
            &tip.seal_id,
            now_unix,
            Hash32::ZERO,
            tip.cumulative_work,
            &[],
            &SealReserves::default(),
            Amount::ZERO,
            &recovery_shares,
            &outcome,
        );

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

        let cert_quorum = sign_header_with(&header, 0, 5, &mut keys); // weight 500 >= 401
        let cert_majority = sign_header_with(&header, 0, 4, &mut keys); // weight 400 < 401
        let cert_half = sign_header_with(&header, 0, 3, &mut keys); // weight 300

        // 1. SR-20 removed: 4 of 6 (weight 400, >50% but <2/3+1) is REJECTED even after 96h!
        assert!(!verify_certificate_after_silence(
            &chain,
            &committee,
            &cert_majority,
            u64::MAX,
            1_000,
        ));
        assert!(!verify_certificate_after_silence(
            &chain,
            &committee,
            &cert_half,
            u64::MAX,
            1_000,
        ));
        let link_majority = SealLink {
            header: header.clone(),
            proof: SealProof::Certified(cert_majority),
            next_committee: SealLink::seats_of(&next_comm),
        };
        assert!(
            check_seal_link_after_prolonged_silence(
                &chain,
                &fast_rules,
                3,
                &tip,
                &link_majority,
                &BTreeMap::new(),
                now_unix,
                60,
                Some(prev_q8),
                supply_before,
                &[],
                &recovery_shares,
            )
            .is_err(),
            "SR-20 removed: 400 < 401 must be rejected even after 96h silence"
        );

        // 2. Strict 5 of 6 quorum (weight 500 >= 401) succeeds when `time_unix <= now_unix + 10`.
        let link_quorum = SealLink {
            header: header.clone(),
            proof: SealProof::Certified(cert_quorum),
            next_committee: SealLink::seats_of(&next_comm),
        };
        let next_tip = check_seal_link_after_prolonged_silence(
            &chain,
            &fast_rules,
            3,
            &tip,
            &link_quorum,
            &BTreeMap::new(),
            now_unix,
            60,
            Some(prev_q8),
            supply_before,
            &[],
            &recovery_shares,
        )
        .expect("strict 2/3+1 quorum must recover after silence");
        assert_eq!(next_tip.next_epoch, EpochId(2));
        assert_eq!(
            next_tip.cumulative_work,
            tip.cumulative_work + outcome.epoch_physical_work_u128
        );

        // 3. Fast-forwarding `time_unix` ahead of `now_unix + SEAL_TIME_MAX_AHEAD_SECS` is REJECTED!
        let err_ahead = check_seal_link_after_prolonged_silence(
            &chain,
            &fast_rules,
            3,
            &tip,
            &link_quorum,
            &BTreeMap::new(),
            now_unix - SEAL_TIME_MAX_AHEAD_SECS - 1,
            60,
            Some(prev_q8),
            supply_before,
            &[],
            &recovery_shares,
        )
        .expect_err("fast-forwarded time_unix must be rejected");
        assert_eq!(
            err_ahead,
            ChainRejected("a recovery seal is dated ahead of the local wall clock")
        );

        // 4. Detached/tampered `body_digest` not bound to `recovery_shares` is REJECTED.
        let mut tampered_header = header.clone();
        tampered_header.body_digest = domain_hash("XCR.TEST", &[b"detached-body"]);
        let cert_tampered = sign_header_with(&tampered_header, 0, 5, &mut keys);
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
                now_unix,
                60,
                Some(prev_q8),
                supply_before,
                &[],
                &recovery_shares,
            )
            .is_err()
        );

        // 5. [06 HIGH-07]: Forged `cumulative_ponc_work = u128::MAX` (even with recomputed
        //    `body_digest` and valid quorum signatures!) MUST be REJECTED!
        let mut forged_work_header = header.clone();
        forged_work_header.cumulative_ponc_work = u128::MAX;
        forged_work_header.body_digest = seal_body_digest_v3(
            &[],
            &SealReserves::default(),
            Amount::ZERO,
            &recovery_shares,
            outcome
                .uses_supply_line_body_v2
                .then_some(outcome.trailing_fee_ems_after_bits),
            outcome.relay_context_digest,
            outcome.payout_root,
            u128::MAX,
            forged_work_header.shard_id,
            forged_work_header.chain_domain_hash,
            forged_work_header.state_root,
        );
        let cert_forged_work = sign_header_with(&forged_work_header, 0, 5, &mut keys);
        let link_forged_work = SealLink {
            header: forged_work_header,
            proof: SealProof::Certified(cert_forged_work),
            next_committee: SealLink::seats_of(&next_comm),
        };
        let err_forged_work = check_seal_link_after_prolonged_silence(
            &chain,
            &fast_rules,
            3,
            &tip,
            &link_forged_work,
            &BTreeMap::new(),
            now_unix,
            60,
            Some(prev_q8),
            supply_before,
            &[],
            &recovery_shares,
        )
        .expect_err("forged cumulative_ponc_work = u128::MAX must be rejected");
        assert_eq!(
            err_forged_work,
            ChainRejected(
                "a recovery seal's cumulative PoNC work does not match its verified shares"
            )
        );

        // 6. [06 HIGH-07]: Tampered `endurance_after` MUST be REJECTED!
        let mut forged_endurance_header = header;
        forged_endurance_header.endurance_after = Amount::from_bits(999_999_999);
        let cert_forged_endurance = sign_header_with(&forged_endurance_header, 0, 5, &mut keys);
        let link_forged_endurance = SealLink {
            header: forged_endurance_header,
            proof: SealProof::Certified(cert_forged_endurance),
            next_committee: SealLink::seats_of(&next_comm),
        };
        let err_forged_endurance = check_seal_link_after_prolonged_silence(
            &chain,
            &fast_rules,
            3,
            &tip,
            &link_forged_endurance,
            &BTreeMap::new(),
            now_unix,
            60,
            Some(prev_q8),
            supply_before,
            &[],
            &recovery_shares,
        )
        .expect_err("tampered endurance_after must be rejected");
        assert_eq!(
            err_forged_endurance,
            ChainRejected(
                "a recovery seal's endurance_after does not match its verified settlement"
            )
        );
    }

    #[test]
    fn mess_required_work_scales_quadratically_and_caps_at_32x_without_overflow() {
        assert_eq!(mess_required_work(1_000, 0, 60), 1_000);
        // A2-MED-01: Any non-zero delay (`1..=60` s) uses `div_ceil` -> ratio 1 -> 2x penalty!
        assert_eq!(mess_required_work(1_000, 1, 60), 2_000);
        assert_eq!(mess_required_work(1_000, 59, 60), 2_000);
        assert_eq!(mess_required_work(1_000, 60, 60), 2_000);
        assert_eq!(mess_required_work(1_000, 61, 60), 5_000);
        assert_eq!(mess_required_work(1_000, 120, 60), 5_000);
        assert_eq!(mess_required_work(1_000, 300, 60), 26_000);
        assert_eq!(mess_required_work(1_000, 301, 60), 32_000);
        assert_eq!(mess_required_work(1_000, 360, 60), 32_000);
        assert_eq!(mess_required_work(1_000, u64::MAX, 60), 32_000);
        assert_eq!(mess_required_work(u128::MAX, 360, 60), u128::MAX);
        assert_eq!(mess_required_work(1_000, 1, 0), 32_000);
    }
}
