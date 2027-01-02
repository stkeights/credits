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
// :=========--------#####-----------------#####--------=========:  AGPL-3.0-only                 //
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

//! A proposed seal as a validator holds it, and its verdict on it (the rules are
//! `xcr_epoch_kernel::consensus_driver::judge_proposed_seal_step` and
//! `xcr_epoch_kernel::seal::judge_seal`).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: Indivisible validator seal-proposal evaluation, reserve checks, and
//!   `Verdict` rules delegate to `xcr_epoch_kernel::consensus_driver::judge_proposed_seal_step`;
//!   unilateral edits split validator agreement and fork Mainnet.

use super::*;

pub(super) use xcr_epoch_kernel::consensus_driver::{
    ProposedSealJudgeInput, SealJudgeOutcome, judge_proposed_seal_step,
};
#[cfg(test)]
use xcr_epoch_kernel::seal::SealToJudge;
pub(in crate::mesh_node) use xcr_epoch_kernel::seal::SupplyBeforeSeal;
pub(super) use xcr_epoch_kernel::seal::Verdict;
use xcr_epoch_kernel::seal::{
    RelaySealContext, SealHeaderContext, ValidatorView, seal_header_v2_with_relay_context,
};

/// A proposed seal whose shares have all been verified.
pub(in crate::mesh_node) struct SealBody {
    /// The first signed proposal seen for these contents.
    pub(in crate::mesh_node) proposal: SealProposal,
    pub(in crate::mesh_node) time_unix: u64,
    /// The contract operations the seal runs, in order.
    pub(in crate::mesh_node) ops: Vec<Hash32>,
    /// The Accounts and stealth outputs those operations may spend from, as they must stand
    /// when the operations run.
    pub(in crate::mesh_node) reserves: SealReserves,
    pub(in crate::mesh_node) settled_fees: Amount,
    pub(in crate::mesh_node) shares: SealShares,
    pub(in crate::mesh_node) verified: VerifiedSeal,
    #[cfg_attr(not(test), allow(dead_code))]
    pub(in crate::mesh_node) authors: BTreeMap<Address, AuthorShares>,
    /// What the seal's id commits to, its outcome as this node computed it included.
    pub(in crate::mesh_node) header: SealHeader,
    /// The committee the seal elects for the next epoch.
    pub(in crate::mesh_node) next_committee: QuorumCommittee,
}

impl SealBody {
    pub(super) fn message(&self) -> P2pMessage {
        P2pMessage::SealProposal {
            proposal: self.proposal.clone(),
            time_unix: self.time_unix,
            settled_fees: self.settled_fees,
            shares: self.shares.clone(),
            ops: self.ops.clone(),
            reserves: self.reserves.clone(),
            next_epoch_seed: self.header.next_epoch_seed,
            next_committee_root: self.header.next_committee_root,
            endurance_after: self.header.endurance_after,
        }
    }

    /// The seal as the chain of applied seals records it, with its certificate.
    pub(super) fn link(&self, certificate: SealCertificate) -> SealLink {
        SealLink {
            header: self.header.clone(),
            proof: SealProof::Certified(certificate),
            next_committee: SealLink::seats_of(&self.next_committee),
        }
    }
}

/// Where a seal sits: its epoch and seed, the seal before it, and the Security Endurance Pool
/// before it.
pub(in crate::mesh_node) struct SealPlace<'a> {
    pub(in crate::mesh_node) chain: ChainDomain,
    pub(in crate::mesh_node) shard_id: u16,
    pub(in crate::mesh_node) rules: &'a RuleSchedule,
    pub(in crate::mesh_node) epoch: EpochId,
    pub(in crate::mesh_node) epoch_seed: Hash32,
    pub(in crate::mesh_node) prev_seal_id: Hash32,
    pub(in crate::mesh_node) prev_cumulative_ponc_work: u128,
    pub(in crate::mesh_node) endurance: SecurityEndurancePool,
    /// The money supply before the seal ([`SupplyBeforeSeal`]).
    pub(in crate::mesh_node) supply: SupplyBeforeSeal,
    pub(in crate::mesh_node) current_committee: Option<&'a QuorumCommittee>,
    pub(in crate::mesh_node) proven_miners: BTreeSet<Address>,
}

/// The header of a seal with these verified contents at `place`, and the committee it elects:
/// what this node itself computes the seal leads to. Uses
/// [`seal_header_v2_with_relay_context`] so header construction and seal application commit
/// the exact same `relay_context_digest`, `payout_root`, and `body_digest` (`Boundary Audit P0.3`).
#[allow(clippy::too_many_arguments)]
pub(in crate::mesh_node) fn header_of(
    place: &SealPlace<'_>,
    time_unix: u64,
    ops: &[Hash32],
    reserves: &SealReserves,
    settled_fees: Amount,
    shares: &[(ComputeShare, PublicKey, PublicKey)],
    verified: &VerifiedSeal,
    relay_context: Option<&RelaySealContext>,
) -> (SealHeader, QuorumCommittee) {
    let ctx = SealHeaderContext {
        chain: place.chain,
        shard_id: place.shard_id,
        rules: place.rules,
        epoch: place.epoch,
        epoch_seed: place.epoch_seed,
        prev_seal_id: place.prev_seal_id,
        state_root: Hash32::ZERO,
        prev_cumulative_ponc_work: place.prev_cumulative_ponc_work,
        endurance_before: place.endurance,
        supply: place.supply,
        current_committee: place.current_committee,
        proven_miners: Some(&place.proven_miners),
    };
    let (header, outcome) = seal_header_v2_with_relay_context(
        &ctx,
        time_unix,
        ops,
        reserves,
        settled_fees,
        shares,
        verified,
        relay_context,
    );
    (header, outcome.next_committee)
}

/// An epoch length in whole milliseconds, as the seal-time floor and cap take it.
pub(in crate::mesh_node) fn epoch_interval_ms(epoch_interval: Duration) -> u64 {
    u64::try_from(epoch_interval.as_millis()).unwrap_or(u64::MAX)
}

/// Runs the indivisible canonical validator pre-vote seal judgment pipeline via
/// [`xcr_epoch_kernel::consensus_driver::judge_proposed_seal_step`], passing canonical persisted
/// `prev_difficulty_q8` (`C-02`).
#[allow(clippy::too_many_arguments)]
pub(super) fn judge_proposed_seal(
    rules: &RuleSchedule,
    sealing_epoch: EpochId,
    epoch_seed: &Hash32,
    prev_difficulty_q8: Option<u32>,
    last_seal_shares: &[(ComputeShare, PublicKey, PublicKey)],
    max_silent_intervals: u64,
    proposal_round: u32,
    body: &SealBody,
    first_proposal: bool,
    now_unix: u64,
    last_seal_time_unix: u64,
    seal_time_cap_epoch: Option<Duration>,
    prev_cert_mtp_unix: Option<u64>,
    known: &KnownWork,
    dag: &EpochShareDag,
    share_meta: &BTreeMap<Address, (PublicKey, PublicKey)>,
    unsettled_fee_bits: i128,
    certified_waves: &BTreeMap<u64, (xcr_consensus::DagOrderCertificate, Vec<Hash32>)>,
    runnable_certified_ops: Option<&BTreeSet<Hash32>>,
    relay_bundles_by_root: &BTreeMap<(Address, Hash32), Vec<xcr_ponc::SignedRelayReceipt>>,
    locked_payment_accounts: &BTreeSet<Address>,
    locked_payment_stealth: &BTreeSet<Address>,
    zk_batch_proofs: &[xcr_ponc::ZkFoldBatchProof],
    expected_prev_state_root: Option<Hash32>,
    expected_tx_batch_root: Option<Hash32>,
    excluded_validators: Option<&BTreeSet<Address>>,
    current_committee: Option<&QuorumCommittee>,
    eligible_edge_relays: Option<&BTreeSet<Address>>,
    voted_wave_ids: Option<&BTreeSet<u64>>,
    local_observed_confirm_ms: Option<u64>,
) -> SealJudgeOutcome {
    let settled = known.settled_for_proposal(dag, proposal_round, &body.verified);
    let view = ValidatorView {
        now_unix,
        last_seal_time_unix,
        seal_time_cap_epoch_ms: seal_time_cap_epoch.map(epoch_interval_ms),
        prev_cert_mtp_unix,
        settled_work: &settled,
        dag,
        share_meta,
        unsettled_fee_bits,
    };
    let input = ProposedSealJudgeInput {
        rules,
        sealing_epoch,
        epoch_seed,
        prev_difficulty_q8,
        last_seal_shares,
        max_silent_intervals,
        time_unix: body.time_unix,
        settled_fees: body.settled_fees,
        sealed_shares: &body.shares,
        ops: &body.ops,
        reserves: &body.reserves,
        first_proposal,
        view: &view,
        certified_waves,
        runnable_certified_ops,
        relay_bundles_by_root,
        locked_payment_accounts,
        locked_payment_stealth,
        zk_batch_proofs,
        expected_prev_state_root,
        expected_tx_batch_root,
        excluded_validators,
        current_committee,
        eligible_edge_relays,
        voted_wave_ids,
        local_observed_confirm_ms,
    };
    judge_proposed_seal_step(&input)
}

/// A validator's verdict on a seal whose shares already verified (`xcr_epoch_kernel::seal::judge_seal`).
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(super) fn judge_seal(
    body: &SealBody,
    first_proposal: bool,
    now_unix: u64,
    last_seal_time_unix: u64,
    seal_time_cap_epoch: Option<Duration>,
    prev_cert_mtp_unix: Option<u64>,
    known: &KnownWork,
    dag: &EpochShareDag,
    share_meta: &BTreeMap<Address, (PublicKey, PublicKey)>,
    unsettled_fee_bits: i128,
) -> Verdict {
    let seal = SealToJudge {
        time_unix: body.time_unix,
        settled_fees: body.settled_fees,
        verified: &body.verified,
        authors: &body.authors,
    };
    let settled = known.settled_for_dag(dag);
    let view = ValidatorView {
        now_unix,
        last_seal_time_unix,
        seal_time_cap_epoch_ms: seal_time_cap_epoch.map(epoch_interval_ms),
        prev_cert_mtp_unix,
        settled_work: &settled,
        dag,
        share_meta,
        unsettled_fee_bits,
    };
    xcr_epoch_kernel::seal::judge_seal_with_ops_and_unsettled_fees(
        &seal,
        first_proposal,
        &view,
        body.ops.len(),
    )
}

/// A node's verdict on Epoch 0's seal from a peer while the node itself is still in Epoch 0
/// with no committee. Every such seal, including one dated before this node's Epoch 0 opened
/// (`opened_unix`), is judged as a committee member judges any seal: dated close to this node's
/// clock, and crediting every author this node has itself known of for a while with at least
/// the work it knows of. Age alone is not acceptance. The seal is not [`Verdict::Valid`] until
/// this node's own epoch interval has elapsed, and a seal dated more than
/// [`SEAL_TIME_MAX_AHEAD_SECS`] ahead of the clock is invalid. A minority that seals an Epoch 0
/// of its own first, leaving out the miners this node hears, does not take the node with it.
#[allow(clippy::too_many_arguments)]
pub(super) fn judge_genesis_seal(
    network: NetworkProfile,
    btc_genesis_unlock_unix: Option<u64>,
    time_unix: u64,
    verified: &VerifiedSeal,
    authors: &BTreeMap<Address, AuthorShares>,
    now_unix: u64,
    open_for: Duration,
    epoch_interval: Duration,
    known: &KnownWork,
    dag: &EpochShareDag,
    share_meta: &BTreeMap<Address, (PublicKey, PublicKey)>,
) -> Verdict {
    let settled = known.settled_for_dag(dag);
    xcr_epoch_kernel::node_consensus_rules::judge_genesis_seal_pure_with_window(
        network,
        btc_genesis_unlock_unix,
        time_unix,
        verified,
        authors,
        now_unix,
        u64::try_from(open_for.as_millis()).unwrap_or(u64::MAX),
        epoch_interval_ms(epoch_interval),
        &settled,
        dag,
        share_meta,
    )
}
