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

//! Indivisible pure `#![no_std]` Sans-I/O consensus drivers for validator pre-vote seal judgment,
//! atomic epoch-seal WAL application, and canonical protocol constitution self-audit.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: Pre-vote seal judgment order, atomic epoch-seal WAL application order,
//!   money-rule supply conservation checks, and constitutional self-audit gates are consensus
//!   rules shared identically by every node; unilateral edits fork Mainnet.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;
use core::fmt;

use xcr_consensus::{
    Activation, BOOTSTRAP_SUNSET_EPOCHS, ConsensusClock, DagOrderCertificate,
    LAUNCH_EQUAL_SEAT_EPOCHS, MAINNET_GENESIS_CPU_ZERO_BITS, MAINNET_MAX_ZK_WORK_SHARE_BPS,
    MAX_BOOTSTRAP_SUNSET_EPOCHS, NetworkProfile, QuorumCommittee, RuleSchedule, is_core_module,
    mainnet_recursive_zk_class_is_capped, seed_delay_digests_match_pins,
};
use xcr_crypto::{PublicKey, Sha3_256};
use xcr_ponc::{ComputeShare, SignedRelayReceipt};
use xcr_primitives::{Address, Amount, EpochId, Hash32, SecurityEndurancePool};
use xcr_state::{MAX_PQ_POOL_ANCHORS, WalByteSink, WalEngine, WalEngineError, WalRecord};
use xcr_wire_protocol::p2p::{MAX_SEAL_RESERVED_ACCOUNTS, MAX_SEAL_RESERVED_STEALTH, SealReserves};

use crate::bft_dag_order::{DagOrderRefCheck, check_seal_dag_order_ref, verify_certified_op_order};
use crate::constitution::{
    NETWORKS, check_successor_report, money_report, pool_turnstile_guard_lines,
    verify_pool_turnstile_guards,
};
use crate::money::check_settlement_mint;
use crate::relay_bundle::judge_seal_relay_commitments;
use crate::seal::{
    RelaySealContext, SealOutcome, SealToJudge, ValidatorView, Verdict, VerifiedSeal,
    judge_seal_with_ops_and_unsettled_fees, seal_outcome_with_relay_context,
    verify_seal_shares_with_bounded_decay,
};
use crate::seal_apply_plan::{
    DAILY_ARCHIVAL_INTERVAL, SealApplyPlanError, advance_consensus_clock,
    build_daily_archival_plan, build_seal_wal_records_with_lane_counts, issued_before_seal,
    proven_miners_of, reserved_accounts_from_reserves, supply_before_seal,
};
use crate::seal_chain::SealProof;
use crate::seal_shares::author_shares;

// ============================================================================================== //
// 1. Indivisible validator pre-vote seal judgment
// ============================================================================================== //

/// Complete pure inputs to [`judge_proposed_seal_step`].
pub struct ProposedSealJudgeInput<'a> {
    /// Active protocol rule schedule.
    pub rules: &'a RuleSchedule,
    /// Epoch being sealed.
    pub sealing_epoch: EpochId,
    /// Active epoch seed.
    pub epoch_seed: &'a Hash32,
    /// Prior tracked Q8.8 PoNC difficulty for the upward `+1 bit/epoch` step cap.
    pub prev_difficulty_q8: Option<u32>,
    /// Shares from the last applied seal (for dynamic PoNC difficulty derivation).
    pub last_seal_shares: &'a [(ComputeShare, PublicKey, PublicKey)],
    /// Consensus-verifiable silent intervals for Dead-Man difficulty decay (`0` normally).
    pub max_silent_intervals: u64,
    /// Proposed seal timestamp (Unix seconds).
    pub time_unix: u64,
    /// Fees claimed to settle in the proposed seal.
    pub settled_fees: Amount,
    /// Proposed seal shares `(share, author_pubkey, reward_pubkey)`.
    pub sealed_shares: &'a [(ComputeShare, PublicKey, PublicKey)],
    /// Proposed contract operation IDs in execution order.
    pub ops: &'a [Hash32],
    /// Proposed seal reserves (account nonce pins, stealth reservations, pool/relay/DAG refs).
    pub reserves: &'a SealReserves,
    /// Whether this seal is proposed for the first time (vs. re-proposed in a later round).
    pub first_proposal: bool,
    /// Validator's local view (clock, last seal time, MTP, settled work, Share-DAG, unsettled fees).
    pub view: &'a ValidatorView<'a>,
    /// Locally held verified BFT DAG certified waves for `sealing_epoch`.
    pub certified_waves: &'a BTreeMap<u64, (DagOrderCertificate, Vec<Hash32>)>,
    /// Runnable subset of certified BFT DAG ops (`None` if any certified op body is missing).
    pub runnable_certified_ops: Option<&'a BTreeSet<Hash32>>,
    /// Locally held verified `EdgeRelay` receipt bundles keyed by `(relay_node, receipt_root)`.
    pub relay_bundles_by_root: &'a BTreeMap<(Address, Hash32), Vec<SignedRelayReceipt>>,
    /// Accounts that currently hold an unapplied locked fast-path payment vote on this validator.
    pub locked_payment_accounts: &'a BTreeSet<Address>,
    /// Stealth outputs that currently hold an unapplied locked fast-path payment vote on this validator.
    pub locked_payment_stealth: &'a BTreeSet<Address>,
}

/// Pure verdict and mandatory payment-guard freeze sets returned by [`judge_proposed_seal_step`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealJudgeOutcome {
    /// Final canonical validator verdict on the proposed seal.
    pub verdict: Verdict,
    /// Accounts the validator must freeze in its payment guard before casting a vote (empty
    /// whenever `verdict != Verdict::Valid`).
    pub required_frozen_accounts: BTreeSet<Address>,
    /// Stealth outputs the validator must freeze in its payment guard before casting a vote
    /// (empty whenever `verdict != Verdict::Valid`).
    pub required_frozen_stealth: BTreeSet<Address>,
}

impl SealJudgeOutcome {
    /// Returns `true` iff every pre-vote check passed (`self.verdict == Verdict::Valid`).
    #[must_use]
    #[inline]
    pub const fn is_valid(&self) -> bool {
        matches!(self.verdict, Verdict::Valid)
    }
}

#[inline]
fn reject_seal(verdict: Verdict) -> SealJudgeOutcome {
    SealJudgeOutcome {
        verdict,
        required_frozen_accounts: BTreeSet::new(),
        required_frozen_stealth: BTreeSet::new(),
    }
}

fn reserves_lists_are_well_formed(reserves: &SealReserves) -> bool {
    if reserves.account_nonce_pins.len() > MAX_SEAL_RESERVED_ACCOUNTS
        || reserves.stealth.len() > MAX_SEAL_RESERVED_STEALTH
    {
        return false;
    }
    if !reserves
        .account_nonce_pins
        .windows(2)
        .all(|w| w[0].0 < w[1].0)
    {
        return false;
    }
    if reserves.stealth.iter().any(|(_, amt)| amt.is_zero())
        || !reserves.stealth.windows(2).all(|w| w[0].0 < w[1].0)
    {
        return false;
    }
    true
}

/// Executes EVERY validator pre-vote seal check in one indivisible locked canonical sequence:
///
/// 1. Verify seal shares and derive per-author weights
///    ([`verify_seal_shares_with_bounded_decay`] + [`author_shares`]).
/// 2. Check MTP clock tolerance, known-work grace coverage, and fee floor
///    ([`judge_seal_with_ops_and_unsettled_fees`]).
/// 3. Check BFT DAG order reference and certified operation prefix/order/anti-omission rules
///    ([`check_seal_dag_order_ref`] + [`verify_certified_op_order`]).
/// 4. Check `EdgeRelay` commitments and receipt bundle availability
///    ([`judge_seal_relay_commitments`]).
/// 5. Check `SealReserves` structural invariants and cross-path payment-guard freeze
///    compatibility (refuses to vote with [`Verdict::AwaitingReserves`] if any account or stealth
///    output reserved by `reserves` has an unapplied locked fast-path payment vote).
#[must_use]
pub fn judge_proposed_seal_step(input: &ProposedSealJudgeInput<'_>) -> SealJudgeOutcome {
    // 1. Verify seal shares & compute per-author weights.
    let Ok(verified) = verify_seal_shares_with_bounded_decay(
        input.rules,
        input.sealing_epoch,
        input.epoch_seed,
        input.prev_difficulty_q8,
        input.last_seal_shares,
        input.sealed_shares,
        input.max_silent_intervals,
    ) else {
        return reject_seal(Verdict::Invalid);
    };
    let authors = author_shares(input.sealed_shares, |addr| verified.author_weight(addr));

    // 2. Check MTP clock tolerance, known-work grace coverage, and fee floor.
    let seal_to_judge = SealToJudge {
        time_unix: input.time_unix,
        settled_fees: input.settled_fees,
        verified: &verified,
        authors: &authors,
    };
    let base_verdict = judge_seal_with_ops_and_unsettled_fees(
        &seal_to_judge,
        input.first_proposal,
        input.view,
        input.ops.len(),
    );
    if base_verdict != Verdict::Valid {
        return reject_seal(base_verdict);
    }

    // 3. Check BFT DAG order reference and certified op ordering.
    let r_sealing = input.rules.rules_at(input.sealing_epoch);
    match check_seal_dag_order_ref(
        r_sealing.certified_bft_dag_ordering,
        input.sealing_epoch,
        input.reserves,
        input.certified_waves,
    ) {
        DagOrderRefCheck::ValidNoWaves => {}
        DagOrderRefCheck::AwaitingWaves(_) => return reject_seal(Verdict::AwaitingOps),
        DagOrderRefCheck::MismatchNeedsSync(_)
        | DagOrderRefCheck::MissingCommitment
        | DagOrderRefCheck::Invalid => return reject_seal(Verdict::Invalid),
        DagOrderRefCheck::CheckOps { certified_ops } => {
            let Some(runnable) = input.runnable_certified_ops else {
                return reject_seal(Verdict::AwaitingOps);
            };
            if !verify_certified_op_order(input.ops, &certified_ops, runnable) {
                return reject_seal(Verdict::Invalid);
            }
        }
    }

    // 4. Check EdgeRelay commitments and receipt bundle availability.
    let edge_relay_active = r_sealing.edge_relay_rewards && xcr_ponc::edge_relay_accepted();
    let commitments = verified.dag.edge_relay_commitments();
    if let Some(relay_verdict) = judge_seal_relay_commitments(
        edge_relay_active,
        input.sealing_epoch,
        &commitments,
        input.reserves,
        input.relay_bundles_by_root,
    ) {
        return reject_seal(relay_verdict);
    }

    // 5. Check reserves structural well-formedness & cross-path payment-guard freeze compatibility.
    if !reserves_lists_are_well_formed(input.reserves) {
        return reject_seal(Verdict::Invalid);
    }
    let required_frozen_accounts = reserved_accounts_from_reserves(input.reserves);
    let required_frozen_stealth: BTreeSet<Address> =
        input.reserves.stealth.iter().map(|&(a, _)| a).collect();

    let account_conflict = required_frozen_accounts
        .iter()
        .any(|a| input.locked_payment_accounts.contains(a));
    let stealth_conflict = required_frozen_stealth
        .iter()
        .any(|s| input.locked_payment_stealth.contains(s));
    if account_conflict || stealth_conflict {
        return reject_seal(Verdict::AwaitingReserves);
    }

    // 6. All checks passed; return Valid with exact freeze sets.
    SealJudgeOutcome {
        verdict: Verdict::Valid,
        required_frozen_accounts,
        required_frozen_stealth,
    }
}

// ============================================================================================== //
// 2. Indivisible atomic epoch-seal WAL application
// ============================================================================================== //

/// Complete pure inputs to [`apply_verified_seal_step`].
pub struct VerifiedSealApplyInput<'a> {
    /// Epoch being sealed.
    pub sealing_epoch: EpochId,
    /// Active epoch seed.
    pub epoch_seed: &'a Hash32,
    /// Seal timestamp (Unix seconds).
    pub seal_time_unix: u64,
    /// Fees settled by this seal.
    pub settled_fees: Amount,
    /// Verified shares carried in the seal.
    pub sealed_shares: &'a [(ComputeShare, PublicKey, PublicKey)],
    /// Pre-verified [`VerifiedSeal`] corresponding to `sealed_shares`.
    pub verified: &'a VerifiedSeal,
    /// Seal reserves (for excluding reserved accounts from daily archival sweeps).
    pub reserves: &'a SealReserves,
    /// Security Endurance Pool balance entering this seal.
    pub endurance_before: SecurityEndurancePool,
    /// Incumbent committee for `sealing_epoch` (`None` at Epoch 0 genesis).
    pub current_committee: Option<&'a QuorumCommittee>,
    /// Optional EdgeRelay receipt and latency context when `edge_relay_rewards` is active.
    pub relay_context: Option<&'a RelaySealContext>,
    /// Seal finality proof used to advance the committee-weighted median clock.
    pub proof: &'a SealProof,
    /// Consensus MTP clock state before applying this seal.
    pub clock_before: ConsensusClock,
    /// Epoch interval in milliseconds (for bounded MTP clock advancement).
    pub epoch_interval_ms: u64,
    /// Optional post-seal shielded-pool anchor root to record in `PqPoolFastState` when
    /// `ProtocolRules::fast_pool_spends` is active.
    pub seal_pool_anchor: Option<Hash32>,
    /// Optional additional post-settlement hygiene WAL records (e.g. legacy policy or abandoned
    /// handle updates) to commit atomically inside the same WAL batch.
    pub extra_wal_records: &'a [WalRecord],
}

/// Deterministic output returned by [`apply_verified_seal_step`] once the WAL batch commits.
pub struct SealApplyOutput {
    /// Deterministic epoch settlement, next committee, next seed, and updated pools/EMA/phi.
    pub outcome: SealOutcome,
    /// Updated committee-weighted median-time-past [`ConsensusClock`].
    pub new_clock: ConsensusClock,
    /// New certified `prev_cert_mtp_unix` (`Some(mtp)` when derived from certified precommit
    /// clock samples, `None` when falling back to `seal_time_unix`).
    pub prev_cert_mtp_unix: Option<u64>,
    /// Canonical post-seal `LedgerState::state_merkle_root()`.
    pub new_state_root: Hash32,
    /// Total number of [`WalRecord`]s atomically validated and committed in this seal batch.
    pub applied_record_count: usize,
}

/// Deterministic refusal reason returned by [`apply_verified_seal_step`].
/// On any error, `engine`, `rules`, and the caller's clock remain completely unchanged.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SealApplyStepError<E> {
    /// Epoch-seal planning failed (money-rule schedule violation or reward balance overflow).
    Plan(SealApplyPlanError),
    /// Atomic WAL batch validation or durable sink commit failed (engine rolled back).
    Wal(WalEngineError<E>),
}

impl<E: fmt::Display> fmt::Display for SealApplyStepError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Plan(err) => write!(f, "seal apply plan refused: {err}"),
            Self::Wal(err) => write!(f, "seal WAL batch commit failed: {err}"),
        }
    }
}

impl<E: fmt::Debug + fmt::Display> core::error::Error for SealApplyStepError<E> {}

/// Deep-module commit plan (`P4`) unifying verified seal settlement inputs, consensus-deterministic
/// three-room lane counts (`fast_pay_count`, `sealed_ops_count`, `pool_spend_count`), pre-seal
/// dust-drip tracking, consensus-only daily-archival hygiene exclusion sets, and atomic WAL commit
/// execution via [`Self::commit_into`].
///
/// Existing callers using [`VerifiedSealApplyInput`] + [`apply_verified_seal_step`] remain
/// source-compatible and delegate directly through [`EpochSealCommitPlan`].
pub struct EpochSealCommitPlan<'a> {
    /// Core verified seal inputs (epoch, seed, shares, reserves, committee, relay, proof, clock).
    pub input: &'a VerifiedSealApplyInput<'a>,
    /// Consensus-deterministic fast-path payment count for `sealing_epoch` (fed into
    /// `WalRecord::SetLaneFeeMarket` instead of hardcoding `0`).
    pub fast_pay_count: usize,
    /// Number of contract operations included in the sealing epoch's `ops` slice (combined with
    /// `reserves.dag_batches.op_count` via `max` so non-DAG sealed ops are never undercounted).
    pub sealed_ops_count: usize,
}

impl<'a> EpochSealCommitPlan<'a> {
    /// Builds a commit plan from a [`VerifiedSealApplyInput`].
    #[must_use]
    pub const fn from_apply_input(input: &'a VerifiedSealApplyInput<'a>) -> Self {
        Self {
            input,
            fast_pay_count: 0,
            sealed_ops_count: 0,
        }
    }

    /// Sets the consensus-deterministic `fast_pay_count` observed for the sealing epoch.
    #[must_use]
    pub const fn with_fast_pay_count(mut self, fast_pay_count: usize) -> Self {
        self.fast_pay_count = fast_pay_count;
        self
    }

    /// Sets the sealed contract operation count from `ops.len()`.
    #[must_use]
    pub const fn with_sealed_ops_count(mut self, sealed_ops_count: usize) -> Self {
        self.sealed_ops_count = sealed_ops_count;
        self
    }

    /// Sets the sealed contract operation count directly from `ops`.
    #[must_use]
    pub const fn with_sealed_ops(mut self, ops: &[Hash32]) -> Self {
        self.sealed_ops_count = ops.len();
        self
    }

    /// Sets both `fast_pay_count` and `sealed_ops_count` (`ops.len()`).
    #[must_use]
    pub const fn with_lane_counts(
        mut self,
        fast_pay_count: usize,
        sealed_ops_count: usize,
    ) -> Self {
        self.fast_pay_count = fast_pay_count;
        self.sealed_ops_count = sealed_ops_count;
        self
    }

    /// Computes the canonical consensus-deterministic three-room lane counts
    /// `(fast_pay_count, contract_op_count, pool_spend_count)` for `WalRecord::SetLaneFeeMarket`.
    #[must_use]
    pub fn sealed_lane_counts(&self) -> (usize, usize, usize) {
        let dag_op_count = self
            .input
            .reserves
            .dag_batches
            .map_or(0, |dag_ref| dag_ref.op_count as usize);
        let pool_spend_count = self
            .input
            .reserves
            .pool
            .map_or(0, |pool_ref| pool_ref.spends as usize);
        (
            self.fast_pay_count,
            self.sealed_ops_count.max(dag_op_count),
            pool_spend_count,
        )
    }

    /// Computes the canonical consensus-only account exclusion set for daily cold-account archival:
    /// every account reserved in `reserves.account_nonce_pins`, every account credited in
    /// `settlement_records`, and every account mutated in `input.extra_wal_records`.
    #[must_use]
    pub fn hygiene_excluded_accounts(&self, settlement_records: &[WalRecord]) -> BTreeSet<Address> {
        let mut excluded = reserved_accounts_from_reserves(self.input.reserves);
        for rec in settlement_records {
            if let WalRecord::UpsertAccount { address, .. } = rec {
                excluded.insert(*address);
            }
        }
        for rec in self.input.extra_wal_records {
            for (addr, _) in rec.account_updates() {
                excluded.insert(*addr);
            }
            if let WalRecord::UpsertAccount { address, .. } = rec {
                excluded.insert(*address);
            }
        }
        excluded
    }

    /// Executes the entire indivisible atomic epoch-seal WAL application pipeline strictly
    /// following [`crate::seal_apply_order::POST_SEAL_HYGIENE_ORDER`].
    pub fn commit_into<S: WalByteSink>(
        &self,
        engine: &mut WalEngine,
        sink: &mut S,
        rules: &mut RuleSchedule,
    ) -> Result<SealApplyOutput, SealApplyStepError<S::Error>> {
        let input = self.input;

        // 1. Extract pre-seal supply (strictly anchored to `engine.dust_swept_dripped_bits` with
        //    zero caller override so swept dust drips into the Security Endurance Pool at most
        //    once, `P-C10`, `RA2-MED-03`) and proven multi-epoch miners.
        let supply = supply_before_seal(engine);
        let proven_miners = proven_miners_of(engine);

        // 2. Compute deterministic seal outcome (settlement, next committee, next seed, EMA, phi).
        let outcome = seal_outcome_with_relay_context(
            rules,
            input.sealing_epoch,
            input.epoch_seed,
            input.settled_fees,
            supply,
            input.verified,
            input.endurance_before,
            input.current_committee,
            Some(&proven_miners),
            input.relay_context,
        );

        // 3. Enforce money-rule supply-conservation invariant before staging or writing WAL records.
        check_settlement_mint(
            rules.network(),
            issued_before_seal(engine),
            input.sealing_epoch,
            outcome.settlement.minted_emission,
        )
        .map_err(|err| SealApplyStepError::Plan(SealApplyPlanError::MoneyRule(err)))?;

        // 4. Build the canonical settlement WAL batch against a cloned candidate RuleSchedule so
        //    any validation or sink error leaves `rules` bit-for-bit untouched.
        let mut candidate_rules = rules.clone();
        let sealed_lane_counts = self.sealed_lane_counts();
        let settlement_records = build_seal_wal_records_with_lane_counts(
            &mut candidate_rules,
            engine,
            input.sealing_epoch,
            input.settled_fees,
            input.sealed_shares,
            input.verified,
            &outcome,
            sealed_lane_counts,
        )
        .map_err(SealApplyStepError::Plan)?;

        let archival_excluded = self.hygiene_excluded_accounts(&settlement_records);

        // Open an indivisible `O(k)` undo-log stage so post-settlement hygiene steps observe the
        // exact post-apply `LedgerState` (`POST_SEAL_HYGIENE_ORDER`) while rolling back atomically
        // on any error (`06 HIGH-06`).
        engine
            .begin_stage()
            .map_err(|err| SealApplyStepError::Wal(err.widen()))?;

        // Step 1 (POST_SEAL_HYGIENE_ORDER): Append settlement batch (including SetEpochDifficulty
        // + SetLaneFeeMarket) into the open stage.
        if let Err(err) = engine.validate_and_append_batch(sink, settlement_records, false) {
            let _ = engine.abort_stage();
            return Err(SealApplyStepError::Wal(err));
        }

        // Steps 2-3 (POST_SEAL_HYGIENE_ORDER): Stage caller-provided post-settlement hygiene
        // records (legacy advancement and abandoned handle release) before daily archival inspects
        // state.
        if !input.extra_wal_records.is_empty()
            && let Err(err) =
                engine.validate_and_append_batch(sink, input.extra_wal_records.to_vec(), false)
        {
            let _ = engine.abort_stage();
            return Err(SealApplyStepError::Wal(err));
        }

        // Step 4 (POST_SEAL_HYGIENE_ORDER): Compute daily cold-account archival directly on the
        // POST-settlement / POST-extra `engine.state()`.
        let sealing_rules = *rules.rules_at(input.sealing_epoch);
        let next_epoch = EpochId(input.sealing_epoch.0.saturating_add(1));
        let next_rules = *candidate_rules.rules_at(next_epoch);
        let mut prune_fast_tx_ids_keep: Option<usize> = None;
        if next_epoch.0.is_multiple_of(DAILY_ARCHIVAL_INTERVAL) {
            let daily_plan = build_daily_archival_plan(
                &sealing_rules,
                engine.state(),
                next_epoch,
                input.seal_time_unix,
                &archival_excluded,
            );
            prune_fast_tx_ids_keep = daily_plan.prune_fast_tx_ids_keep;
            if !daily_plan.wal_records.is_empty()
                && let Err(err) =
                    engine.validate_and_append_batch(sink, daily_plan.wal_records, false)
            {
                let _ = engine.abort_stage();
                return Err(SealApplyStepError::Wal(err));
            }
        }

        // Step 6 (POST_SEAL_HYGIENE_ORDER): Record post-seal shielded-pool anchor against
        // `next_rules.fast_pool_spends` (`candidate_rules.rules_at(next_epoch)`) and POST-extra
        // `engine.pq_pool_fast`.
        if next_rules.fast_pool_spends
            && let Some(anchor) = input.seal_pool_anchor
            && anchor != Hash32::ZERO
            && engine.pq_pool_fast.anchors.last() != Some(&anchor)
        {
            let mut next_fast = engine.pq_pool_fast.clone();
            next_fast.anchors.push(anchor);
            if next_fast.anchors.len() > MAX_PQ_POOL_ANCHORS {
                let excess = next_fast.anchors.len() - MAX_PQ_POOL_ANCHORS;
                next_fast.anchors.drain(..excess);
            }
            if let Err(err) =
                engine.validate_and_append_batch(sink, alloc::vec![next_fast.to_record()], false)
            {
                let _ = engine.abort_stage();
                return Err(SealApplyStepError::Wal(err));
            }
        }

        // 5. Commit the ENTIRE staged batch atomically via WalEngine (`sync_now = true`; full
        //    `O(k)` undo-log rollback on any sink/encode error).
        let applied_record_count = engine.staged_record_count();
        engine
            .commit_stage_into(sink, true)
            .map_err(SealApplyStepError::Wal)?;

        // Commit updated signal/holder tallies into `rules` ONLY after WAL durability succeeded.
        *rules = candidate_rules;

        // Step 5 (POST_SEAL_HYGIENE_ORDER): Prune superseded non-nullifier fast-path tx IDs on the
        // daily archival cadence after durable WAL commit succeeded.
        if let Some(keep) = prune_fast_tx_ids_keep {
            engine.state_mut().prune_superseded_fast_tx_ids(keep);
        }

        // 6. Advance the consensus MTP clock.
        let mut new_clock = input.clock_before;
        let prev_cert_mtp_unix = advance_consensus_clock(
            &mut new_clock,
            input.sealing_epoch,
            input.seal_time_unix,
            input.proof,
            input.current_committee,
            input.epoch_interval_ms,
        );

        // 7. Return deterministic post-seal output.
        let new_state_root = engine.state().state_merkle_root();
        Ok(SealApplyOutput {
            outcome,
            new_clock,
            prev_cert_mtp_unix,
            new_state_root,
            applied_record_count,
        })
    }
}

/// Executes the ENTIRE canonical epoch-seal application pipeline in one indivisible atomic step
/// via [`EpochSealCommitPlan::from_apply_input`].
///
/// Callers with non-zero fast-path payments or sealed contract ops should prefer
/// [`apply_verified_seal_step_with_lanes`] or [`EpochSealCommitPlan`].
pub fn apply_verified_seal_step<S: WalByteSink>(
    engine: &mut WalEngine,
    sink: &mut S,
    rules: &mut RuleSchedule,
    input: &VerifiedSealApplyInput<'_>,
) -> Result<SealApplyOutput, SealApplyStepError<S::Error>> {
    EpochSealCommitPlan::from_apply_input(input).commit_into(engine, sink, rules)
}

/// Like [`apply_verified_seal_step`], supplying real consensus-deterministic `fast_pay_count` and
/// `sealed_ops_count` (`ops.len()`) into [`EpochSealCommitPlan`] so all three rooms of
/// `LaneFeeMarket` step accurately on every epoch seal.
pub fn apply_verified_seal_step_with_lanes<S: WalByteSink>(
    engine: &mut WalEngine,
    sink: &mut S,
    rules: &mut RuleSchedule,
    input: &VerifiedSealApplyInput<'_>,
    fast_pay_count: usize,
    sealed_ops_count: usize,
) -> Result<SealApplyOutput, SealApplyStepError<S::Error>> {
    EpochSealCommitPlan::from_apply_input(input)
        .with_lane_counts(fast_pay_count, sealed_ops_count)
        .commit_into(engine, sink, rules)
}

// ============================================================================================== //
// 3. Canonical protocol constitution & cryptographic pin self-audit
// ============================================================================================== //

/// Deterministic audit report returned by [`verify_protocol_constitution_and_pins`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProtocolAuditReport {
    /// Total number of constitutional lines generated for the challenge (money report + pool guards).
    pub report_line_count: usize,
    /// `true` once `xcr_crypto::verify_backend_bit_exact` succeeded on the active backend.
    pub backend_parity_verified: bool,
    /// `true` once Mainnet `RuleSchedule`, core module protection, and sunset bounds verified.
    pub mainnet_schedule_verified: bool,
    /// `true` once shielded-pool turnstile conservation guards passed.
    pub pool_turnstile_verified: bool,
    /// Deterministic SHA3-256 digest over the challenge, every money-report line, and the pool guard lines.
    pub constitution_digest: Hash32,
}

/// Runs the single canonical in-protocol self-audit verifying:
///
/// 1. Active cryptographic backend bit-exact parity against [`xcr_crypto::ScalarBackend`].
/// 2. Canonical Mainnet [`RuleSchedule`] launch invariants, frozen core module IDs (`0..16`),
///    [`BOOTSTRAP_SUNSET_EPOCHS`] ceiling, ZK work-share cap, and sequential seed-delay pins.
/// 3. [`money_report`] + [`check_successor_report`] self-consistency across all networks and
///    shielded-pool turnstile guard verification ([`verify_pool_turnstile_guards`]).
///
/// Returns a deterministic [`ProtocolAuditReport`] containing the line count, verification flags,
/// and SHA3-256 constitution digest for `challenge`.
pub fn verify_protocol_constitution_and_pins(
    challenge: &Hash32,
) -> Result<ProtocolAuditReport, &'static str> {
    // 1. Hardware / SIMD cryptographic backend bit-exact parity gate.
    xcr_crypto::verify_backend_bit_exact(xcr_crypto::active_crypto_backend())
        .map_err(|_| "active crypto backend failed bit-exact parity against ScalarBackend")?;

    // 2. Canonical RuleSchedule invariants (all networks + Mainnet launch/core/sunset guards).
    for (network, _) in NETWORKS {
        RuleSchedule::for_network(network).check()?;
    }

    let mainnet = RuleSchedule::for_network(NetworkProfile::Mainnet);
    let Some(genesis_entry) = mainnet.entries().first() else {
        return Err("mainnet rule schedule is empty");
    };
    if genesis_entry.activation != Activation::Genesis || genesis_entry.rules.version != 1 {
        return Err("mainnet rule schedule must start with version-1 genesis");
    }
    let r0 = mainnet.rules_at(EpochId(0));
    if r0.min_cpu_zero_bits != MAINNET_GENESIS_CPU_ZERO_BITS {
        return Err("mainnet genesis min_cpu_zero_bits drifted from launch floor");
    }
    if r0.launch_equal_seat_epochs != LAUNCH_EQUAL_SEAT_EPOCHS {
        return Err("mainnet launch_equal_seat_epochs drifted from launch constant");
    }
    if !r0.hybrid_accounts_only
        || r0.polls_enabled
        || r0.demo_fiat_mediator_enabled
        || !r0.reward_bound_shares
        || !r0.recursive_zk_fold_enabled
        || !r0.dynamic_ponc_difficulty
        || !r0.stateless_guardian_keys
        || !r0.pool_note_eras
        || !r0.seal_time_cap
        || !r0.key_rotation.enabled
        || !r0.shielded_pool_deposits
        || !r0.records_release_handover
        || !r0.fast_pool_spends
        || !r0.supply_line
        || !r0.elastic_fee_rooms
        || !r0.cohort_committee_rotation
        || !r0.edge_relay_rewards
        || !r0.certified_bft_dag_ordering
        || !r0.records_work_rate
        || !r0.median_seal_clock
        || r0.ponc_vm != xcr_ponc::PoncVmConfig::laptop_l3_profile()
        || r0.max_zk_work_share_bps != MAINNET_MAX_ZK_WORK_SHARE_BPS
    {
        return Err("mainnet genesis rule flags violate constitutional safety invariants");
    }
    if !mainnet_recursive_zk_class_is_capped() {
        return Err("mainnet recursive ZK work share cap pin check failed");
    }
    if !seed_delay_digests_match_pins() {
        return Err("sequential seed-delay pin digests diverged");
    }
    for module_id in 0u16..16 {
        if !is_core_module(module_id) {
            return Err("frozen core module ID is not protected by is_core_module");
        }
    }
    if is_core_module(16) {
        return Err("non-core module ID 16 wrongly classified as a frozen core module");
    }
    if BOOTSTRAP_SUNSET_EPOCHS == 0 || BOOTSTRAP_SUNSET_EPOCHS > MAX_BOOTSTRAP_SUNSET_EPOCHS {
        return Err("BOOTSTRAP_SUNSET_EPOCHS violates constitutional sunset bounds");
    }

    // 3. Constitution money report self-consistency + shielded-pool turnstile conservation check.
    let report_lines = money_report(challenge);
    if report_lines.is_empty() {
        return Err("constitution money report is empty");
    }
    for (network, _) in NETWORKS {
        check_successor_report(&report_lines, &report_lines, network, 0)
            .map_err(|_| "constitution money report failed self-consistency verification")?;
    }
    verify_pool_turnstile_guards()?;
    let guard_lines = pool_turnstile_guard_lines();

    // 4. Compute deterministic SHA3-256 constitution digest over challenge + all lines.
    let total_lines = report_lines.len().saturating_add(guard_lines.len());
    let mut hasher = Sha3_256::new();
    hasher.update(challenge.as_bytes());
    hasher.update(&(total_lines as u64).to_le_bytes());
    for line in &report_lines {
        hasher.update(&(line.len() as u32).to_le_bytes());
        hasher.update(line.as_bytes());
    }
    for line in &guard_lines {
        hasher.update(&(line.len() as u32).to_le_bytes());
        hasher.update(line.as_bytes());
    }
    let constitution_digest = Hash32::from_bytes(hasher.finalize());

    Ok(ProtocolAuditReport {
        report_line_count: total_lines,
        backend_parity_verified: true,
        mainnet_schedule_verified: true,
        pool_turnstile_verified: true,
        constitution_digest,
    })
}

// ============================================================================================== //
// Unit tests
// ============================================================================================== //

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use xcr_consensus::{
        QuorumMember, SealCertificate, SealPrecommit, compute_batch_digest, dag_order_vote_message,
    };
    use xcr_crypto::{Keypair, SignatureScheme};
    use xcr_ponc::{EpochShareDag, RelayTrafficKind, SignedRelayReceipt, compute_receipt_root};
    use xcr_state::WAL_MAGIC;
    use xcr_wire_protocol::p2p::{SealDagOrderRef, SealRelayRef};

    use crate::bft_dag_order::compute_dag_order_ref;
    use crate::epoch::{derive_epoch_seed, new_share_dag};
    use crate::relay_bundle::{build_seal_relay_ref, relay_packet_digest};
    use crate::seal::verify_seal_shares;

    struct MemWalSink {
        bytes: Vec<u8>,
        sync_calls: usize,
        fail_next_append: bool,
    }

    impl MemWalSink {
        fn new() -> Self {
            Self {
                bytes: WAL_MAGIC.to_vec(),
                sync_calls: 0,
                fail_next_append: false,
            }
        }
    }

    impl WalByteSink for MemWalSink {
        type Error = &'static str;

        fn append_bytes(&mut self, bytes: &[u8], sync_now: bool) -> Result<(), Self::Error> {
            let pre_len = self.bytes.len();
            self.bytes.extend_from_slice(bytes);
            if self.fail_next_append {
                self.fail_next_append = false;
                self.bytes.truncate(pre_len);
                return Err("injected WAL sink failure");
            }
            if sync_now {
                self.sync_calls += 1;
            }
            Ok(())
        }

        fn sync_durably(&mut self) -> Result<(), Self::Error> {
            self.sync_calls += 1;
            Ok(())
        }
    }

    fn mine_single_cpu_share(
        rules: &RuleSchedule,
        epoch: EpochId,
        seed: &Hash32,
        kp: &Keypair,
    ) -> ComputeShare {
        let r = rules.rules_at(epoch);
        ComputeShare::mine_cpu_share(
            epoch,
            seed,
            kp.address(),
            None,
            Vec::new(),
            0,
            r.min_cpu_zero_bits,
            &r.ponc_vm,
        )
    }

    #[test]
    fn judge_proposed_seal_step_runs_all_five_checks_in_canonical_order() {
        let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_activation(EpochId(1), |r| {
                r.edge_relay_rewards = true;
                r.certified_bft_dag_ordering = true;
            })
            .expect("test schedule");
        let chain = NetworkProfile::LocalDevnet.chain_domain();
        let epoch = EpochId(1);
        let seed = derive_epoch_seed(NetworkProfile::LocalDevnet, epoch, &Hash32([0x07; 32]));

        let mut miner = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x21; 32]);
        let mut peer = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x22; 32]);
        let relay_addr = miner.address();

        // Build verified relay receipt bundle and EdgeRelay commitment share.
        let pkt = relay_packet_digest(1, &Hash32([0x99; 32]));
        let receipt = SignedRelayReceipt::sign_with_hybrid(
            chain,
            epoch,
            relay_addr,
            RelayTrafficKind::FastPayment,
            pkt,
            &mut peer,
        )
        .unwrap();
        let receipts = vec![receipt];
        let receipt_root = compute_receipt_root(epoch, relay_addr, &receipts);
        let cpu_share = mine_single_cpu_share(&rules, epoch, &seed, &miner);
        let relay_pow_bits = new_share_dag(&rules, epoch, seed).effective_edge_relay_pow_bits();
        let relay_share = ComputeShare::mine_edge_relay_share(
            epoch,
            &seed,
            relay_addr,
            vec![],
            1,
            receipt_root,
            relay_pow_bits,
        )
        .expect("valid authenticated relay share");

        let sealed_shares = vec![
            (cpu_share.clone(), miner.public_key(), miner.public_key()),
            (relay_share, miner.public_key(), miner.public_key()),
        ];

        // Build local Share-DAG and share_meta matching the proposal.
        let mut dag: EpochShareDag = new_share_dag(&rules, epoch, seed);
        dag.submit_share(cpu_share).unwrap();
        let mut share_meta = BTreeMap::new();
        share_meta.insert(miner.address(), (miner.public_key(), miner.public_key()));
        let settled_work = vec![(miner.address(), dag.worker_weight(&miner.address()))];

        // Build certified BFT DAG wave for ops = [op_a].
        let op_a = Hash32([0xa1; 32]);
        let anchor_id = Hash32([0x55; 32]);
        let batch_digest = compute_batch_digest(epoch, 0, anchor_id, &[op_a]);
        let vote_msg = dag_order_vote_message(&chain, epoch, 0, anchor_id, batch_digest);
        let mut comm = QuorumCommittee::new(
            epoch,
            vec![QuorumMember {
                address: miner.address(),
                public_key: miner.public_key(),
                weight: 100,
                wan_rtt_ms: 0,
            }],
        );
        comm.attach_key_bundle(miner.hybrid_key_bundle().unwrap());
        let cert = DagOrderCertificate {
            epoch,
            wave: 0,
            anchor_id,
            batch_digest,
            votes: vec![(miner.address(), miner.sign(vote_msg.as_bytes()).to_bytes())],
        };
        let mut certified_waves = BTreeMap::new();
        certified_waves.insert(0u64, (cert, vec![op_a]));
        let dag_ref = compute_dag_order_ref(epoch, &certified_waves).unwrap();
        let runnable_ops: BTreeSet<Hash32> = [op_a].into_iter().collect();

        // Build SealReserves with account pin, stealth reservation, relay ref, and DAG ref.
        let reserved_acct = Address::from_bytes([0x71; 32]);
        let reserved_stealth = Address::from_bytes([0x72; 32]);
        let commitments = vec![(relay_addr, 1u32, receipt_root)];
        let relay_ref = build_seal_relay_ref(epoch, &commitments, 250);
        let reserves = SealReserves {
            account_nonce_pins: vec![(reserved_acct, 3)],
            stealth: vec![(reserved_stealth, Amount::from_bits(500))],
            pool: None,
            relay: Some(relay_ref),
            dag_batches: Some(dag_ref),
        };

        let mut relay_bundles = BTreeMap::new();
        relay_bundles.insert((relay_addr, receipt_root), receipts);

        let view = ValidatorView {
            now_unix: 1_800_000_060,
            last_seal_time_unix: 1_800_000_000,
            seal_time_cap_epoch_ms: Some(60_000),
            prev_cert_mtp_unix: Some(1_800_000_060),
            settled_work: &settled_work,
            dag: &dag,
            share_meta: &share_meta,
            unsettled_fee_bits: 1_000,
        };
        let empty_locks = BTreeSet::new();

        // Happy path: all 5 checks pass and return exact required freeze sets.
        let ok_outcome = judge_proposed_seal_step(&ProposedSealJudgeInput {
            rules: &rules,
            sealing_epoch: epoch,
            epoch_seed: &seed,
            prev_difficulty_q8: None,
            last_seal_shares: &[],
            max_silent_intervals: 0,
            time_unix: 1_800_000_060,
            settled_fees: Amount::from_bits(1_000),
            sealed_shares: &sealed_shares,
            ops: &[op_a],
            reserves: &reserves,
            first_proposal: true,
            view: &view,
            certified_waves: &certified_waves,
            runnable_certified_ops: Some(&runnable_ops),
            relay_bundles_by_root: &relay_bundles,
            locked_payment_accounts: &empty_locks,
            locked_payment_stealth: &empty_locks,
        });
        assert_eq!(ok_outcome.verdict, Verdict::Valid);
        assert!(ok_outcome.is_valid());
        assert_eq!(
            ok_outcome.required_frozen_accounts,
            [reserved_acct].into_iter().collect()
        );
        assert_eq!(
            ok_outcome.required_frozen_stealth,
            [reserved_stealth].into_iter().collect()
        );

        // Step 1 failure: bad share (empty sealed_shares -> zero voting authors / invalid).
        let bad_shares = judge_proposed_seal_step(&ProposedSealJudgeInput {
            rules: &rules,
            sealing_epoch: epoch,
            epoch_seed: &seed,
            prev_difficulty_q8: None,
            last_seal_shares: &[],
            max_silent_intervals: 0,
            time_unix: 1_800_000_060,
            settled_fees: Amount::from_bits(1_000),
            sealed_shares: &[],
            ops: &[op_a],
            reserves: &reserves,
            first_proposal: true,
            view: &view,
            certified_waves: &certified_waves,
            runnable_certified_ops: Some(&runnable_ops),
            relay_bundles_by_root: &relay_bundles,
            locked_payment_accounts: &empty_locks,
            locked_payment_stealth: &empty_locks,
        });
        assert_eq!(bad_shares.verdict, Verdict::Invalid);
        assert!(bad_shares.required_frozen_accounts.is_empty());

        // Step 2 failure: MTP clock tolerance exceeded (> 30s off expected MTP).
        let bad_clock = judge_proposed_seal_step(&ProposedSealJudgeInput {
            rules: &rules,
            sealing_epoch: epoch,
            epoch_seed: &seed,
            prev_difficulty_q8: None,
            last_seal_shares: &[],
            max_silent_intervals: 0,
            time_unix: 1_800_000_010, // 50s behind expected MTP 1_800_000_060
            settled_fees: Amount::from_bits(1_000),
            sealed_shares: &sealed_shares,
            ops: &[op_a],
            reserves: &reserves,
            first_proposal: true,
            view: &view,
            certified_waves: &certified_waves,
            runnable_certified_ops: Some(&runnable_ops),
            relay_bundles_by_root: &relay_bundles,
            locked_payment_accounts: &empty_locks,
            locked_payment_stealth: &empty_locks,
        });
        assert_eq!(bad_clock.verdict, Verdict::Invalid);

        // Step 3 failure: mismatched BFT DAG order reference.
        let bad_dag_reserves = SealReserves {
            dag_batches: Some(SealDagOrderRef {
                digest: Hash32([0xff; 32]),
                wave_count: 1,
                op_count: 1,
            }),
            ..reserves.clone()
        };
        let bad_dag = judge_proposed_seal_step(&ProposedSealJudgeInput {
            rules: &rules,
            sealing_epoch: epoch,
            epoch_seed: &seed,
            prev_difficulty_q8: None,
            last_seal_shares: &[],
            max_silent_intervals: 0,
            time_unix: 1_800_000_060,
            settled_fees: Amount::from_bits(1_000),
            sealed_shares: &sealed_shares,
            ops: &[op_a],
            reserves: &bad_dag_reserves,
            first_proposal: true,
            view: &view,
            certified_waves: &certified_waves,
            runnable_certified_ops: Some(&runnable_ops),
            relay_bundles_by_root: &relay_bundles,
            locked_payment_accounts: &empty_locks,
            locked_payment_stealth: &empty_locks,
        });
        assert_eq!(bad_dag.verdict, Verdict::Invalid);

        // Step 4 failure: missing local EdgeRelay receipt bundle -> AwaitingOps, and bad ref -> Invalid.
        let empty_bundles = BTreeMap::new();
        let awaiting_relay = judge_proposed_seal_step(&ProposedSealJudgeInput {
            rules: &rules,
            sealing_epoch: epoch,
            epoch_seed: &seed,
            prev_difficulty_q8: None,
            last_seal_shares: &[],
            max_silent_intervals: 0,
            time_unix: 1_800_000_060,
            settled_fees: Amount::from_bits(1_000),
            sealed_shares: &sealed_shares,
            ops: &[op_a],
            reserves: &reserves,
            first_proposal: true,
            view: &view,
            certified_waves: &certified_waves,
            runnable_certified_ops: Some(&runnable_ops),
            relay_bundles_by_root: &empty_bundles,
            locked_payment_accounts: &empty_locks,
            locked_payment_stealth: &empty_locks,
        });
        assert_eq!(awaiting_relay.verdict, Verdict::AwaitingOps);

        let bad_relay_reserves = SealReserves {
            relay: Some(SealRelayRef {
                receipt_bundle_digest: Hash32([0xee; 32]),
                confirm_ms: 250,
                relay_count: 1,
            }),
            ..reserves.clone()
        };
        let bad_relay = judge_proposed_seal_step(&ProposedSealJudgeInput {
            rules: &rules,
            sealing_epoch: epoch,
            epoch_seed: &seed,
            prev_difficulty_q8: None,
            last_seal_shares: &[],
            max_silent_intervals: 0,
            time_unix: 1_800_000_060,
            settled_fees: Amount::from_bits(1_000),
            sealed_shares: &sealed_shares,
            ops: &[op_a],
            reserves: &bad_relay_reserves,
            first_proposal: true,
            view: &view,
            certified_waves: &certified_waves,
            runnable_certified_ops: Some(&runnable_ops),
            relay_bundles_by_root: &relay_bundles,
            locked_payment_accounts: &empty_locks,
            locked_payment_stealth: &empty_locks,
        });
        assert_eq!(bad_relay.verdict, Verdict::Invalid);

        // Step 5 failure: unapplied locked payment vote on a reserved account or stealth output.
        let locked_acct: BTreeSet<Address> = [reserved_acct].into_iter().collect();
        let conflict_acct = judge_proposed_seal_step(&ProposedSealJudgeInput {
            rules: &rules,
            sealing_epoch: epoch,
            epoch_seed: &seed,
            prev_difficulty_q8: None,
            last_seal_shares: &[],
            max_silent_intervals: 0,
            time_unix: 1_800_000_060,
            settled_fees: Amount::from_bits(1_000),
            sealed_shares: &sealed_shares,
            ops: &[op_a],
            reserves: &reserves,
            first_proposal: true,
            view: &view,
            certified_waves: &certified_waves,
            runnable_certified_ops: Some(&runnable_ops),
            relay_bundles_by_root: &relay_bundles,
            locked_payment_accounts: &locked_acct,
            locked_payment_stealth: &empty_locks,
        });
        assert_eq!(conflict_acct.verdict, Verdict::AwaitingReserves);
        assert!(conflict_acct.required_frozen_accounts.is_empty());
        assert!(conflict_acct.required_frozen_stealth.is_empty());

        let locked_stealth: BTreeSet<Address> = [reserved_stealth].into_iter().collect();
        let conflict_stealth = judge_proposed_seal_step(&ProposedSealJudgeInput {
            rules: &rules,
            sealing_epoch: epoch,
            epoch_seed: &seed,
            prev_difficulty_q8: None,
            last_seal_shares: &[],
            max_silent_intervals: 0,
            time_unix: 1_800_000_060,
            settled_fees: Amount::from_bits(1_000),
            sealed_shares: &sealed_shares,
            ops: &[op_a],
            reserves: &reserves,
            first_proposal: true,
            view: &view,
            certified_waves: &certified_waves,
            runnable_certified_ops: Some(&runnable_ops),
            relay_bundles_by_root: &relay_bundles,
            locked_payment_accounts: &empty_locks,
            locked_payment_stealth: &locked_stealth,
        });
        assert_eq!(conflict_stealth.verdict, Verdict::AwaitingReserves);
    }

    #[test]
    fn apply_verified_seal_step_commits_atomically_advances_clock_and_rolls_back_on_sink_error() {
        let mut rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let epoch0 = EpochId(0);
        let seed0 = derive_epoch_seed(NetworkProfile::LocalDevnet, epoch0, &Hash32::ZERO);
        let miner = Keypair::from_seed(SignatureScheme::Ed25519, [0x31; 32]);
        let share0 = mine_single_cpu_share(&rules, epoch0, &seed0, &miner);
        let sealed_shares0 = vec![(share0, miner.public_key(), miner.public_key())];
        let verified0 = verify_seal_shares(&rules, epoch0, &seed0, &[], &sealed_shares0).unwrap();

        let mut engine = WalEngine::new_empty();
        let mut sink = MemWalSink::new();
        let root_before = engine.state().state_merkle_root();
        let seq_before = engine.next_seq();
        let rules_before = rules.clone();
        let reserves = SealReserves::default();

        // 1. Inject sink failure -> atomic rollback: engine state root, next_seq, sink bytes, and
        //    RuleSchedule remain bit-for-bit untouched (zero half-applied seals).
        sink.fail_next_append = true;
        let err = apply_verified_seal_step(
            &mut engine,
            &mut sink,
            &mut rules,
            &VerifiedSealApplyInput {
                sealing_epoch: epoch0,
                epoch_seed: &seed0,
                seal_time_unix: 1_800_000_000,
                settled_fees: Amount::from_bits(250),
                sealed_shares: &sealed_shares0,
                verified: &verified0,
                reserves: &reserves,
                endurance_before: SecurityEndurancePool::default(),
                current_committee: None,
                relay_context: None,
                proof: &SealProof::Genesis(Vec::new()),
                clock_before: ConsensusClock::new(0),
                epoch_interval_ms: 60_000,
                seal_pool_anchor: Some(Hash32([0xaa; 32])),
                extra_wal_records: &[],
            },
        )
        .err()
        .expect("sink error must abort seal application");
        assert!(matches!(
            err,
            SealApplyStepError::Wal(WalEngineError::Sink("injected WAL sink failure"))
        ));
        assert_eq!(engine.state().state_merkle_root(), root_before);
        assert_eq!(engine.next_seq(), seq_before);
        assert_eq!(sink.bytes, WAL_MAGIC);
        assert_eq!(rules, rules_before);
        assert!(proven_miners_of(&engine).is_empty());

        // 2. Retry with healthy sink -> full atomic commit + pool anchor + clock advancement.
        let out0 = apply_verified_seal_step(
            &mut engine,
            &mut sink,
            &mut rules,
            &VerifiedSealApplyInput {
                sealing_epoch: epoch0,
                epoch_seed: &seed0,
                seal_time_unix: 1_800_000_000,
                settled_fees: Amount::from_bits(250),
                sealed_shares: &sealed_shares0,
                verified: &verified0,
                reserves: &reserves,
                endurance_before: SecurityEndurancePool::default(),
                current_committee: None,
                relay_context: None,
                proof: &SealProof::Genesis(Vec::new()),
                clock_before: ConsensusClock::new(0),
                epoch_interval_ms: 60_000,
                seal_pool_anchor: Some(Hash32([0xaa; 32])),
                extra_wal_records: &[],
            },
        )
        .expect("epoch 0 seal applies cleanly");
        assert_ne!(out0.new_state_root, root_before);
        assert_eq!(out0.new_state_root, engine.state().state_merkle_root());
        assert!(out0.applied_record_count >= 3);
        assert_eq!(sink.sync_calls, 1);
        assert_eq!(out0.new_clock.current_mtp_unix, 1_800_000_000);
        assert_eq!(out0.new_clock.last_epoch, EpochId(0));
        assert_eq!(out0.prev_cert_mtp_unix, None);
        assert!(proven_miners_of(&engine).contains(&miner.address()));
        assert!(engine.pq_pool_fast.is_anchor(&Hash32([0xaa; 32])));

        // 3. Re-applying Epoch 0 is refused by money rules before touching sink.
        let dup_err = apply_verified_seal_step(
            &mut engine,
            &mut sink,
            &mut rules,
            &VerifiedSealApplyInput {
                sealing_epoch: epoch0,
                epoch_seed: &seed0,
                seal_time_unix: 1_800_000_000,
                settled_fees: Amount::from_bits(250),
                sealed_shares: &sealed_shares0,
                verified: &verified0,
                reserves: &reserves,
                endurance_before: SecurityEndurancePool::default(),
                current_committee: None,
                relay_context: None,
                proof: &SealProof::Genesis(Vec::new()),
                clock_before: out0.new_clock,
                epoch_interval_ms: 60_000,
                seal_pool_anchor: None,
                extra_wal_records: &[],
            },
        )
        .err()
        .expect("duplicate epoch 0 must violate money rules");
        assert!(matches!(
            dup_err,
            SealApplyStepError::Plan(SealApplyPlanError::MoneyRule(_))
        ));
        assert_eq!(sink.sync_calls, 1);

        // 4. Epoch 1 with certified precommit clock samples advances ConsensusClock via weighted median.
        let epoch1 = EpochId(1);
        let seed1 = out0.outcome.next_epoch_seed;
        let share1 = mine_single_cpu_share(&rules, epoch1, &seed1, &miner);
        let sealed_shares1 = vec![(share1, miner.public_key(), miner.public_key())];
        let verified1 =
            verify_seal_shares(&rules, epoch1, &seed1, &sealed_shares0, &sealed_shares1).unwrap();
        let comm1 = QuorumCommittee::new(
            epoch1,
            vec![QuorumMember {
                address: miner.address(),
                public_key: miner.public_key(),
                weight: 100,
                wan_rtt_ms: 0,
            }],
        );
        let cert1 = SealCertificate {
            epoch: epoch1,
            round: 0,
            seal_id: Hash32([0xbb; 32]),
            precommits: vec![SealPrecommit {
                validator: miner.address(),
                state_root: out0.new_state_root,
                signature: Vec::new(),
                reported_unix: Some(1_800_000_060),
                wide_state_commitment: None,
            }],
        };
        let out1 = apply_verified_seal_step(
            &mut engine,
            &mut sink,
            &mut rules,
            &VerifiedSealApplyInput {
                sealing_epoch: epoch1,
                epoch_seed: &seed1,
                seal_time_unix: 1_800_000_060,
                settled_fees: Amount::from_bits(500),
                sealed_shares: &sealed_shares1,
                verified: &verified1,
                reserves: &reserves,
                endurance_before: out0.outcome.endurance_after,
                current_committee: Some(&comm1),
                relay_context: None,
                proof: &SealProof::Certified(cert1),
                clock_before: out0.new_clock,
                epoch_interval_ms: 60_000,
                seal_pool_anchor: None,
                extra_wal_records: &[],
            },
        )
        .expect("epoch 1 certified seal applies cleanly");
        assert_eq!(out1.prev_cert_mtp_unix, Some(1_800_000_060));
        assert_eq!(out1.new_clock.current_mtp_unix, 1_800_000_060);
        assert_eq!(out1.new_clock.last_epoch, EpochId(1));
        assert_eq!(sink.sync_calls, 2);
        // [C-02] / [C-24]: Verify SetEpochDifficulty and SetLaneFeeMarket were durably persisted.
        assert_eq!(
            engine.state().last_epoch_difficulty_q8_opt(),
            Some(verified1.dag.min_difficulty_q8)
        );
        assert!(engine.state().lane_fee_market.is_some());
    }

    #[test]
    fn high06_apply_verified_seal_step_runs_post_apply_hygiene_prunes_fast_txs_and_checks_next_rules()
     {
        use xcr_primitives::{AccountState, DEFAULT_ACCOUNT_DAILY_LIMIT};
        use xcr_state::archival::MAX_RECENT_FAST_TX_IDS;

        // Enable `fast_pool_spends` strictly at `next_epoch` (not `sealing_epoch`) to prove
        // `apply_verified_seal_step` checks `candidate_rules.rules_at(next_epoch).fast_pool_spends`.
        let sealing_epoch = EpochId(DAILY_ARCHIVAL_INTERVAL - 1);
        let next_epoch = EpochId(DAILY_ARCHIVAL_INTERVAL);
        let mut rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_activation(EpochId(0), |r| {
                r.fast_pool_spends = false;
                r.state_hygiene.empty_account_archival_epochs = 1;
            })
            .unwrap()
            .with_local_test_activation(next_epoch, |r| {
                r.fast_pool_spends = true;
            })
            .unwrap();
        let seed = derive_epoch_seed(
            NetworkProfile::LocalDevnet,
            sealing_epoch,
            &Hash32([0x44; 32]),
        );
        let miner = Keypair::from_seed(SignatureScheme::Ed25519, [0x81; 32]);
        let share = mine_single_cpu_share(&rules, sealing_epoch, &seed, &miner);
        let sealed_shares = vec![(share, miner.public_key(), miner.public_key())];
        let verified =
            verify_seal_shares(&rules, sealing_epoch, &seed, &[], &sealed_shares).unwrap();

        let mut engine = WalEngine::new_empty();
        let mut sink = MemWalSink::new();
        // Seed > MAX_RECENT_FAST_TX_IDS finalized non-nullifier tx IDs so daily pruning fires.
        for i in 0..(MAX_RECENT_FAST_TX_IDS + 5) {
            let mut h = [0u8; 32];
            h[..8].copy_from_slice(&(i as u64).to_le_bytes());
            engine
                .state_mut()
                .record_finalized_tx_at(Hash32(h), EpochId(i as u64));
        }
        // Seed a dormant empty account created at epoch 0 that becomes archivable on daily cadence.
        let dormant = Keypair::from_seed(SignatureScheme::Ed25519, [0x82; 32]);
        engine
            .validate_and_append(
                &mut sink,
                WalRecord::UpsertAccount {
                    address: dormant.address(),
                    public_key: dormant.public_key(),
                    state: AccountState::new(Amount::ZERO, DEFAULT_ACCOUNT_DAILY_LIMIT),
                },
                false,
            )
            .unwrap();
        let reserves = SealReserves::default();
        let anchor = Hash32([0xcd; 32]);
        let out = apply_verified_seal_step(
            &mut engine,
            &mut sink,
            &mut rules,
            &VerifiedSealApplyInput {
                sealing_epoch,
                epoch_seed: &seed,
                seal_time_unix: 1_900_000_000,
                settled_fees: Amount::from_bits(100),
                sealed_shares: &sealed_shares,
                verified: &verified,
                reserves: &reserves,
                endurance_before: SecurityEndurancePool::default(),
                current_committee: None,
                relay_context: None,
                proof: &SealProof::Genesis(Vec::new()),
                clock_before: ConsensusClock::new(0),
                epoch_interval_ms: 60_000,
                seal_pool_anchor: Some(anchor),
                extra_wal_records: &[],
            },
        )
        .expect("daily archival seal step must commit atomically");

        assert_eq!(out.new_state_root, engine.state().state_merkle_root());
        assert!(
            engine.pq_pool_fast.is_anchor(&anchor),
            "fast_pool_spends activating at next_epoch must record seal_pool_anchor"
        );
        assert!(
            !engine.state().accounts.contains_key(&dormant.address()),
            "daily archival sweep must archive dormant empty account on post-apply state"
        );
        assert_eq!(
            engine.state().finalized_txs.len(),
            MAX_RECENT_FAST_TX_IDS,
            "daily archival step must execute prune_superseded_fast_tx_ids"
        );
        assert_eq!(
            engine.state().last_epoch_difficulty_q8_opt(),
            Some(verified.dag.min_difficulty_q8)
        );
        assert!(engine.state().lane_fee_market.is_some());
    }

    #[test]
    fn verify_protocol_constitution_and_pins_succeeds_and_is_deterministic() {
        let challenge_a = Hash32([0x42; 32]);
        let challenge_b = Hash32([0x43; 32]);

        let report_a1 = verify_protocol_constitution_and_pins(&challenge_a)
            .expect("canonical protocol self-audit must pass");
        let report_a2 = verify_protocol_constitution_and_pins(&challenge_a)
            .expect("repeat self-audit must pass identically");
        let report_b = verify_protocol_constitution_and_pins(&challenge_b)
            .expect("second challenge self-audit must pass");

        assert!(report_a1.backend_parity_verified);
        assert!(report_a1.mainnet_schedule_verified);
        assert!(report_a1.pool_turnstile_verified);
        assert!(report_a1.report_line_count > 4_000);
        assert_ne!(report_a1.constitution_digest, Hash32::ZERO);
        assert_eq!(report_a1, report_a2);
        assert_ne!(report_a1.constitution_digest, report_b.constitution_digest);
    }

    #[test]
    fn epoch_seal_commit_plan_wires_real_fast_pay_and_ops_counts_into_lane_fee_market() {
        let mut rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_activation(EpochId(0), |r| {
                r.elastic_fee_rooms = true;
                r.fast_path_lane_capacity = 10;
                r.seal_lane_capacity = 10;
            })
            .unwrap();
        let epoch0 = EpochId(0);
        let seed0 = derive_epoch_seed(NetworkProfile::LocalDevnet, epoch0, &Hash32::ZERO);
        let miner = Keypair::from_seed(SignatureScheme::Ed25519, [0x91; 32]);
        let share0 = mine_single_cpu_share(&rules, epoch0, &seed0, &miner);
        let sealed_shares0 = vec![(share0, miner.public_key(), miner.public_key())];
        let verified0 = verify_seal_shares(&rules, epoch0, &seed0, &[], &sealed_shares0).unwrap();

        let mut engine = WalEngine::new_empty();
        let mut sink = MemWalSink::new();
        let reserves = SealReserves::default();
        let input = VerifiedSealApplyInput {
            sealing_epoch: epoch0,
            epoch_seed: &seed0,
            seal_time_unix: 1_800_000_000,
            settled_fees: Amount::from_bits(100),
            sealed_shares: &sealed_shares0,
            verified: &verified0,
            reserves: &reserves,
            endurance_before: SecurityEndurancePool::default(),
            current_committee: None,
            relay_context: None,
            proof: &SealProof::Genesis(Vec::new()),
            clock_before: ConsensusClock::new(0),
            epoch_interval_ms: 60_000,
            seal_pool_anchor: None,
            extra_wal_records: &[],
        };

        // Pass 100% congested fast-pay count (10/10) and contract ops (10/10) via EpochSealCommitPlan!
        let plan = EpochSealCommitPlan::from_apply_input(&input).with_lane_counts(10, 10);
        assert_eq!(plan.sealed_lane_counts(), (10, 10, 0));
        plan.commit_into(&mut engine, &mut sink, &mut rules)
            .expect("commit plan succeeds");
        let market_congested = engine.state().lane_fee_market.expect("market persisted");

        // Compare against an uncongested (0, 0) seal: congested base fees MUST strictly exceed quiet fees!
        let mut quiet_rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_activation(EpochId(0), |r| {
                r.elastic_fee_rooms = true;
                r.fast_path_lane_capacity = 10;
                r.seal_lane_capacity = 10;
            })
            .unwrap();
        let mut quiet_engine = WalEngine::new_empty();
        let mut quiet_sink = MemWalSink::new();
        apply_verified_seal_step(&mut quiet_engine, &mut quiet_sink, &mut quiet_rules, &input)
            .expect("quiet seal succeeds");
        let market_quiet = quiet_engine
            .state()
            .lane_fee_market
            .expect("quiet market persisted");

        assert!(
            market_congested.fast_pay_base_fee_bits > market_quiet.fast_pay_base_fee_bits,
            "real fast_pay_count=10 must raise fast_pay_base_fee_bits ({} vs {})",
            market_congested.fast_pay_base_fee_bits,
            market_quiet.fast_pay_base_fee_bits
        );
        assert!(
            market_congested.contract_seal_base_fee_bits > market_quiet.contract_seal_base_fee_bits,
            "real ops_count=10 must raise contract_seal_base_fee_bits ({} vs {})",
            market_congested.contract_seal_base_fee_bits,
            market_quiet.contract_seal_base_fee_bits
        );
    }

    #[test]
    fn pc10_dust_swept_drips_exactly_once_across_multi_epoch_seals_and_wal_replay() {
        use xcr_primitives::{AccountState, DEFAULT_ACCOUNT_DAILY_LIMIT};

        let mut rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let miner = Keypair::from_seed(SignatureScheme::Ed25519, [0x95; 32]);
        let dust_acct_1 = Keypair::from_seed(SignatureScheme::Ed25519, [0x96; 32]);
        let dust_acct_2 = Keypair::from_seed(SignatureScheme::Ed25519, [0x97; 32]);
        let reserves = SealReserves::default();

        let mut engine = WalEngine::new_empty();
        let mut sink = MemWalSink::new();

        // Seed and sweep D = 250_000 dust bits via real `ArchiveRootOnly` WAL record before Epoch 0.
        let d1: u128 = 250_000;
        engine
            .validate_and_append(
                &mut sink,
                WalRecord::UpsertAccount {
                    address: dust_acct_1.address(),
                    public_key: dust_acct_1.public_key(),
                    state: AccountState::new(Amount::from_bits(d1), DEFAULT_ACCOUNT_DAILY_LIMIT),
                },
                false,
            )
            .expect("seed dust account 1");
        let (arch_rec1, _, dust_delta1) = engine
            .state()
            .archive_root_only_plan(
                &[dust_acct_1.address()],
                EpochId(0),
                Amount::from_bits(1_000_000),
                false,
            )
            .expect("archive plan 1")
            .expect("present");
        assert_eq!(dust_delta1, d1);
        engine
            .validate_and_append(&mut sink, arch_rec1, true)
            .expect("commit archive 1");
        assert_eq!(engine.state().dust_swept_bits, d1);
        assert_eq!(engine.state().dust_swept_dripped_bits, 0);
        assert_eq!(engine.state().pending_dust_swept_bits(), d1);

        // Compute expected Endurance Pool transition on Epoch 0 WITHOUT dust for exact conservation comparison.
        let epoch0 = EpochId(0);
        let seed0 = derive_epoch_seed(NetworkProfile::LocalDevnet, epoch0, &Hash32::ZERO);
        let share0 = mine_single_cpu_share(&rules, epoch0, &seed0, &miner);
        let sealed0 = vec![(share0, miner.public_key(), miner.public_key())];
        let verified0 = verify_seal_shares(&rules, epoch0, &seed0, &[], &sealed0).unwrap();

        // First verify atomic rollback preserves `dust_swept_dripped_bits == 0` on WAL sink error!
        sink.fail_next_append = true;
        let rollback_err = apply_verified_seal_step(
            &mut engine,
            &mut sink,
            &mut rules,
            &VerifiedSealApplyInput {
                sealing_epoch: epoch0,
                epoch_seed: &seed0,
                seal_time_unix: 1_800_000_000,
                settled_fees: Amount::ZERO,
                sealed_shares: &sealed0,
                verified: &verified0,
                reserves: &reserves,
                endurance_before: SecurityEndurancePool::default(),
                current_committee: None,
                relay_context: None,
                proof: &SealProof::Genesis(Vec::new()),
                clock_before: ConsensusClock::new(0),
                epoch_interval_ms: 60_000,
                seal_pool_anchor: None,
                extra_wal_records: &[],
            },
        );
        assert!(rollback_err.is_err());
        assert_eq!(engine.state().dust_swept_dripped_bits, 0);
        assert_eq!(engine.state().pending_dust_swept_bits(), d1);

        // Apply Epoch 0 cleanly: +D1 MUST drip into `endurance_after` and persist `SetDustSweptDripped(D1)`.
        let out0 = apply_verified_seal_step(
            &mut engine,
            &mut sink,
            &mut rules,
            &VerifiedSealApplyInput {
                sealing_epoch: epoch0,
                epoch_seed: &seed0,
                seal_time_unix: 1_800_000_000,
                settled_fees: Amount::ZERO,
                sealed_shares: &sealed0,
                verified: &verified0,
                reserves: &reserves,
                endurance_before: SecurityEndurancePool::default(),
                current_committee: None,
                relay_context: None,
                proof: &SealProof::Genesis(Vec::new()),
                clock_before: ConsensusClock::new(0),
                epoch_interval_ms: 60_000,
                seal_pool_anchor: None,
                extra_wal_records: &[],
            },
        )
        .expect("epoch 0 seal commits");
        assert_eq!(out0.outcome.dust_swept_dripped_after_bits, d1);
        assert_eq!(
            out0.outcome.endurance_after.balance.bits(),
            out0.outcome.settlement.endurance_deposited.bits() + d1,
            "Epoch 0 must credit +D1 swept dust into endurance_after"
        );
        assert_eq!(engine.state().dust_swept_dripped_bits, d1);
        assert_eq!(engine.state().pending_dust_swept_bits(), 0);

        // Epochs 1, 2, 3: ZERO extra dust inflation! Every epoch must satisfy exact pool conservation:
        // `endurance_after == endurance_before - settlement.endurance_drip + settlement.endurance_deposited`.
        let mut prev_shares = sealed0;
        let mut prev_seed = out0.outcome.next_epoch_seed;
        let mut endurance = out0.outcome.endurance_after;
        let mut clock = out0.new_clock;
        for ep in 1u64..=3u64 {
            let epoch = EpochId(ep);
            let share = mine_single_cpu_share(&rules, epoch, &prev_seed, &miner);
            let sealed = vec![(share, miner.public_key(), miner.public_key())];
            let verified =
                verify_seal_shares(&rules, epoch, &prev_seed, &prev_shares, &sealed).unwrap();
            let endurance_before_bits = endurance.balance.bits();
            let out = apply_verified_seal_step(
                &mut engine,
                &mut sink,
                &mut rules,
                &VerifiedSealApplyInput {
                    sealing_epoch: epoch,
                    epoch_seed: &prev_seed,
                    seal_time_unix: 1_800_000_000 + ep * 60,
                    settled_fees: Amount::ZERO,
                    sealed_shares: &sealed,
                    verified: &verified,
                    reserves: &reserves,
                    endurance_before: endurance,
                    current_committee: None,
                    relay_context: None,
                    proof: &SealProof::Genesis(Vec::new()),
                    clock_before: clock,
                    epoch_interval_ms: 60_000,
                    seal_pool_anchor: None,
                    extra_wal_records: &[],
                },
            )
            .expect("subsequent epoch seal commits");

            let expected_endurance = endurance_before_bits
                - out.outcome.settlement.endurance_drip.bits()
                + out.outcome.settlement.endurance_deposited.bits();
            assert_eq!(
                out.outcome.endurance_after.balance.bits(),
                expected_endurance,
                "Epoch {ep} must NOT re-drip swept dust (zero recurring inflation)"
            );
            assert_eq!(out.outcome.dust_swept_dripped_after_bits, d1);
            assert_eq!(engine.state().dust_swept_dripped_bits, d1);
            assert_eq!(engine.state().pending_dust_swept_bits(), 0);

            prev_shares = sealed;
            prev_seed = out.outcome.next_epoch_seed;
            endurance = out.outcome.endurance_after;
            clock = out.new_clock;
        }

        // Sweep a second batch D2 = 75_000 before Epoch 4: Epoch 4 must drip ONLY +D2 (not D1+D2),
        // and Epoch 5 must drip 0.
        let d2: u128 = 75_000;
        engine
            .validate_and_append(
                &mut sink,
                WalRecord::UpsertAccount {
                    address: dust_acct_2.address(),
                    public_key: dust_acct_2.public_key(),
                    state: AccountState::new(Amount::from_bits(d2), DEFAULT_ACCOUNT_DAILY_LIMIT),
                },
                false,
            )
            .expect("seed dust account 2");
        let (arch_rec2, _, dust_delta2) = engine
            .state()
            .archive_root_only_plan(
                &[dust_acct_2.address()],
                EpochId(4),
                Amount::from_bits(1_000_000),
                false,
            )
            .expect("archive plan 2")
            .expect("present");
        assert_eq!(dust_delta2, d2);
        engine
            .validate_and_append(&mut sink, arch_rec2, true)
            .expect("commit archive 2");
        assert_eq!(engine.state().dust_swept_bits, d1 + d2);
        assert_eq!(engine.state().pending_dust_swept_bits(), d2);

        let epoch4 = EpochId(4);
        let share4 = mine_single_cpu_share(&rules, epoch4, &prev_seed, &miner);
        let sealed4 = vec![(share4, miner.public_key(), miner.public_key())];
        let verified4 =
            verify_seal_shares(&rules, epoch4, &prev_seed, &prev_shares, &sealed4).unwrap();
        let endurance_before_4 = endurance.balance.bits();
        let out4 = apply_verified_seal_step(
            &mut engine,
            &mut sink,
            &mut rules,
            &VerifiedSealApplyInput {
                sealing_epoch: epoch4,
                epoch_seed: &prev_seed,
                seal_time_unix: 1_800_000_240,
                settled_fees: Amount::ZERO,
                sealed_shares: &sealed4,
                verified: &verified4,
                reserves: &reserves,
                endurance_before: endurance,
                current_committee: None,
                relay_context: None,
                proof: &SealProof::Genesis(Vec::new()),
                clock_before: clock,
                epoch_interval_ms: 60_000,
                seal_pool_anchor: None,
                extra_wal_records: &[],
            },
        )
        .expect("epoch 4 seal commits");
        assert_eq!(
            out4.outcome.endurance_after.balance.bits(),
            endurance_before_4 - out4.outcome.settlement.endurance_drip.bits()
                + out4.outcome.settlement.endurance_deposited.bits()
                + d2,
            "Epoch 4 must drip ONLY incremental +D2"
        );
        assert_eq!(out4.outcome.dust_swept_dripped_after_bits, d1 + d2);
        assert_eq!(engine.state().dust_swept_dripped_bits, d1 + d2);
        assert_eq!(engine.state().pending_dust_swept_bits(), 0);

        // Full WAL replay from `sink.bytes` MUST reproduce exact `dust_swept_bits`,
        // `dust_swept_dripped_bits`, `state_merkle_root()`, and `state_merkle_root_384()`.
        let replay =
            WalEngine::from_replayed_wal_bytes(&sink.bytes, None).expect("WAL replay succeeds");
        assert_eq!(replay.engine.state().dust_swept_bits, d1 + d2);
        assert_eq!(replay.engine.state().dust_swept_dripped_bits, d1 + d2);
        assert_eq!(replay.engine.state().pending_dust_swept_bits(), 0);
        assert_eq!(
            replay.engine.state().state_merkle_root(),
            engine.state().state_merkle_root()
        );
        assert_eq!(
            replay.engine.state().build_state_tree_384().root(),
            engine.state().build_state_tree_384().root()
        );
    }
}
