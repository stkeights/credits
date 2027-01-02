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

//! Deep Module 3: [`ConsensusCoordinator`] — owns BFT epoch-seal agreement, Share-DAG,
//! committees, `ConsensusClock`, `ZkFoldBatchProof` / 2D-DA caches, `BftDagCoordinator`,
//! `RelayBook`, genesis unlock state, atomic [`ConsensusSealRollback`] guards, and the cohesive
//! [`ConsensusCoordinator::apply_verified_seal`] pipeline executing through
//! [`xcr_epoch_kernel::consensus_driver::EpochSealCommitPlan`].

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::time::Instant;

use xcr_consensus::{BitcoinGenesisChainProof, QuorumCommittee, RuleSchedule};
use xcr_crypto::{HybridKeyBundle, PublicKey};
use xcr_epoch_kernel::consensus_driver::{
    ConsensusLaneCounts, EpochSealCommitPlan, SealApplyStepError, VerifiedSealApplyInput,
};
use xcr_epoch_kernel::seal::{RelaySealContext, VerifiedSeal};
use xcr_epoch_kernel::seal_apply_plan;
use xcr_epoch_kernel::seal_chain::SealProof;
use xcr_p2p::SealReserves;
use xcr_ponc::{ComputeShare, EpochShareDag, ZkFoldBatchProof};
use xcr_primitives::{Address, Amount, EpochId, Hash32, SecurityEndurancePool};
use xcr_wal_store::PersistentLedger;

use super::StealthAnnouncement;
use super::VerifiedShareEntry;
use super::bft_dag_ordering::BftDagCoordinator;
use super::epoch_shares::{new_share_dag_with_history, save_last_seal_shares};
use super::gpu_prover::BackgroundGpuZkPool;
use super::handovers::HandoverGossip;
use super::ponc_miner::{BackgroundPoncPool, PONC_LOCAL_EPOCH_WEIGHT};
use super::relay_rewards::RelayBook;
use super::seal_agreement::SealAgreement;
use super::seal_apply::AppliedSealRuntimeDelta;
use super::stealth_store::{StealthExtraCandidates, StealthV3Meta};
use crate::genesis_unlock::GenesisUnlock;

/// Collects all miner, reward, and relay recipient addresses referenced by `shares` and
/// `relay_ctx` via ledger-aware canonical account resolution so
/// [`xcr_ledger_executor::hygiene::promote_cold_accounts_for_seal_execution`] promotes
/// cold-evicted recipients before `EpochSealCommitPlan::commit_into` (`RB2-E1`).
pub(super) fn collect_seal_reward_and_relay_addrs(
    ledger: &PersistentLedger,
    shares: &[(ComputeShare, PublicKey, PublicKey)],
    relay_ctx: Option<&RelaySealContext>,
) -> Vec<Address> {
    let mut addrs = Vec::with_capacity(shares.len().saturating_mul(3));
    for (sh, author_pk, reward_pk) in shares {
        addrs.push(sh.author);
        addrs.push(ledger.canonical_account_for_pubkey(author_pk));
        addrs.push(ledger.canonical_account_for_pubkey(reward_pk));
        if let Some(dest) = sh.reward {
            addrs.push(dest);
        }
    }
    if let Some(ctx) = relay_ctx {
        for receipt in &ctx.relay_receipts {
            addrs.push(receipt.relay_node);
        }
        addrs.extend(ctx.receiver_bundles.keys().copied());
    }
    addrs
}

/// Parameters for one verified epoch-seal commit through [`ConsensusCoordinator::apply_verified_seal`].
pub(super) struct VerifiedSealExecution<'a> {
    pub(super) sealing_epoch: EpochId,
    pub(super) settled_fees: Amount,
    pub(super) seal_time_unix: u64,
    pub(super) sealed_shares: &'a [(ComputeShare, PublicKey, PublicKey)],
    pub(super) verified: &'a VerifiedSeal,
    pub(super) reserves: &'a SealReserves,
    pub(super) relay_context: Option<&'a RelaySealContext>,
    pub(super) proof: &'a SealProof,
    pub(super) epoch_interval_ms: u64,
    /// Consensus-deterministic fast-pay lane count (`0` until sealed in `SealHeader`; NEVER
    /// derived from node-local `finalized_txs.len()` which varies across nodes and forks
    /// `state_merkle_root()`, `RB3-CRIT-01`).
    pub(super) fast_pay_count: usize,
    pub(super) sealed_ops_count: usize,
    pub(super) data_dir: Option<&'a Path>,
}

type StealthExtraCandidateList = Vec<(StealthAnnouncement, Vec<u8>)>;
type StealthV3MetaValue = ([u8; 16], Vec<u8>);

/// Lightweight `O(touched)` undo log for in-memory stealth sidecar maps mutated during
/// `apply_seal`, eliminating `~340 MiB` full-map cloning per seal (`HI-23`, `DM-B2`).
#[derive(Default)]
pub(super) struct StealthSealUndoLog {
    announcements: BTreeMap<Address, Option<StealthAnnouncement>>,
    extra_candidates: BTreeMap<Address, Option<StealthExtraCandidateList>>,
    memos: BTreeMap<Address, Option<Vec<u8>>>,
    v3_meta: BTreeMap<(Address, Hash32), Option<StealthV3MetaValue>>,
}

impl StealthSealUndoLog {
    pub(super) fn clear(&mut self) {
        self.announcements.clear();
        self.extra_candidates.clear();
        self.memos.clear();
        self.v3_meta.clear();
    }

    pub(super) fn record_announcement_before(
        &mut self,
        addr: Address,
        current: &BTreeMap<Address, StealthAnnouncement>,
    ) {
        self.announcements
            .entry(addr)
            .or_insert_with(|| current.get(&addr).cloned());
    }

    pub(super) fn record_removed_stealth_address(
        &mut self,
        addr: Address,
        announcements: &BTreeMap<Address, StealthAnnouncement>,
        extra_candidates: &StealthExtraCandidates,
        memos: &BTreeMap<Address, Vec<u8>>,
        v3_meta: &StealthV3Meta,
    ) {
        self.record_announcement_before(addr, announcements);
        self.extra_candidates
            .entry(addr)
            .or_insert_with(|| extra_candidates.get(&addr).cloned());
        self.memos
            .entry(addr)
            .or_insert_with(|| memos.get(&addr).cloned());
        for (&(a, k), v) in v3_meta.iter() {
            if a == addr {
                self.v3_meta
                    .entry((a, k))
                    .or_insert_with(|| Some(v.clone()));
            }
        }
    }

    pub(super) fn apply_rollback(
        &mut self,
        announcements: &mut BTreeMap<Address, StealthAnnouncement>,
        extra_candidates: &mut StealthExtraCandidates,
        memos: &mut BTreeMap<Address, Vec<u8>>,
        v3_meta: &mut StealthV3Meta,
    ) {
        for (addr, prev) in std::mem::take(&mut self.announcements) {
            match prev {
                Some(v) => {
                    announcements.insert(addr, v);
                }
                None => {
                    announcements.remove(&addr);
                }
            }
        }
        for (addr, prev) in std::mem::take(&mut self.extra_candidates) {
            match prev {
                Some(v) => {
                    extra_candidates.insert(addr, v);
                }
                None => {
                    extra_candidates.remove(&addr);
                }
            }
        }
        for (addr, prev) in std::mem::take(&mut self.memos) {
            match prev {
                Some(v) => {
                    memos.insert(addr, v);
                }
                None => {
                    memos.remove(&addr);
                }
            }
        }
        for (key, prev) in std::mem::take(&mut self.v3_meta) {
            match prev {
                Some(v) => {
                    v3_meta.insert(key, v);
                }
                None => {
                    v3_meta.remove(&key);
                }
            }
        }
    }
}

/// Atomic in-memory rollback snapshot for `apply_seal`, covering consensus state AND
/// `commit_reveal_pool` while touched stealth sidecar mutations are tracked in `O(touched)` via
/// [`StealthSealUndoLog`] (`BI-C03`, `RB3-MED-03`, `HI-23`, `DM-B2`).
pub(super) struct ConsensusSealRollback {
    rules: RuleSchedule,
    active_epoch: EpochId,
    active_epoch_seed: Hash32,
    unsettled_fee_bits: i128,
    endurance_pool: SecurityEndurancePool,
    committee: Option<QuorumCommittee>,
    last_seal_shares: Vec<(ComputeShare, PublicKey, PublicKey)>,
    share_dag: EpochShareDag,
    share_meta: BTreeMap<Address, (PublicKey, PublicKey)>,
    epoch_started_at: Instant,
    has_mined_current_epoch: bool,
    commit_reveal_pool: xcr_consensus::CommitRevealOrderPool,
}

/// Deep Module owning epoch-seal BFT consensus, PoNC share-DAG, committee state, ZK-fold batch
/// proofs, and deterministic shard-0 identity (`C-C03`).
pub(super) struct ConsensusCoordinator {
    pub(super) active_epoch: EpochId,
    pub(super) active_epoch_seed: Hash32,
    pub(super) epoch0_seed: Hash32,
    pub(super) epoch_started_at: Instant,
    pub(super) epoch_start_tx_count: usize,
    pub(super) committee: Option<QuorumCommittee>,
    pub(super) committee_history: VecDeque<QuorumCommittee>,
    pub(super) validator_bundles: BTreeMap<Address, HybridKeyBundle>,
    pub(super) endurance_pool: SecurityEndurancePool,
    pub(super) consensus_clock: xcr_consensus::bft_median_clock::ConsensusClock,
    pub(super) seal: SealAgreement,
    pub(super) handovers: HandoverGossip,
    pub(super) bft_dag: BftDagCoordinator,
    pub(super) share_dag: EpochShareDag,
    pub(super) share_meta: BTreeMap<Address, (PublicKey, PublicKey)>,
    pub(super) last_seal_shares: Vec<(ComputeShare, PublicKey, PublicKey)>,
    pub(super) last_epoch_difficulty_q8: Option<u32>,
    /// Cached `(epoch, min_difficulty_q8, weight_base_q8)` already persisted to `epoch_admission.bin`
    /// so `mine_and_seal` writes at most once per floor change instead of every 75 ms tick.
    pub(super) epoch_admission_persisted: Option<(EpochId, u32, u32)>,
    /// Cached disk read of `epoch_admission.bin` per epoch so `mine_and_seal` does not re-read
    /// disk on every 75 ms maintenance tick.
    pub(super) epoch_admission_loaded: Option<(EpochId, Option<(u32, u32)>)>,
    /// Set to `Some(active_epoch)` when any valid active-epoch `SealProposal` or `SealVote` is
    /// observed, allowing non-committee miners to freeze local share upgrades during seal voting.
    pub(super) observed_active_epoch_voting: Option<EpochId>,
    pub(super) has_mined_current_epoch: bool,
    pub(super) main_loop_mine_epoch: EpochId,
    pub(super) main_loop_mine_nonce: u64,
    pub(super) bg_ponc_pool: BackgroundPoncPool,
    pub(super) bg_gpu_zk_pool: BackgroundGpuZkPool,
    pub(super) verified_shares_cache: HashMap<Hash32, VerifiedShareEntry>,
    pub(super) in_flight_ponc_shares: BTreeSet<Hash32>,
    pub(super) verified_seal_cache: BTreeMap<(EpochId, Hash32, Hash32), VerifiedSeal>,
    pub(super) zk_batch_proofs: BTreeMap<Hash32, ZkFoldBatchProof>,
    pub(super) in_flight_zk_fold_proofs: BTreeSet<Hash32>,
    pub(super) da_cell_samples: BTreeMap<Hash32, Vec<Vec<u8>>>,
    pub(super) relay_book: RelayBook,
    /// Shard split telemetry controller (read-only telemetry until persisted consensus shard
    /// topology & partitioned committees/DAGs ship; `active_shard_id` stays pinned to `0`, `C-C03`).
    #[allow(dead_code)]
    pub(super) shard_controller: xcr_consensus::sharding::ShardSplitController,
    /// Deterministic consensus shard ID — ALWAYS `ShardId(0)` (`0u16`, `C-C03`).
    pub(super) active_shard_id: u16,
    pub(super) standby_locked: bool,
    pub(super) beacon_file: PathBuf,
    pub(super) genesis_headers_file: PathBuf,
    pub(super) genesis_proof: Option<GenesisUnlock>,
    pub(super) btc_proof_rx: Option<mpsc::Receiver<BitcoinGenesisChainProof>>,
    pub(super) btc_poll_stop: Arc<AtomicBool>,
    pub(super) btc_genesis_unlock_unix: Option<u64>,
}

impl ConsensusCoordinator {
    /// Captures all mutable epoch-transition fields prior to opening a seal WAL group so any
    /// failure rolls back memory bit-for-bit alongside `ledger.rollback_group()` (`RB3-MED-03`,
    /// `HI-23`, `DM-B2`). Stealth maps are restored in `O(touched)` via [`StealthSealUndoLog`].
    pub(super) fn snapshot_seal_rollback(
        &self,
        rules: &RuleSchedule,
        unsettled_fee_bits: i128,
        commit_reveal_pool: &xcr_consensus::CommitRevealOrderPool,
    ) -> ConsensusSealRollback {
        ConsensusSealRollback {
            rules: rules.clone(),
            active_epoch: self.active_epoch,
            active_epoch_seed: self.active_epoch_seed,
            unsettled_fee_bits,
            endurance_pool: self.endurance_pool,
            committee: self.committee.clone(),
            last_seal_shares: self.last_seal_shares.clone(),
            share_dag: self.share_dag.clone(),
            share_meta: self.share_meta.clone(),
            epoch_started_at: self.epoch_started_at,
            has_mined_current_epoch: self.has_mined_current_epoch,
            commit_reveal_pool: commit_reveal_pool.clone(),
        }
    }

    /// Restores the exact pre-seal in-memory state captured by [`Self::snapshot_seal_rollback`]
    /// together with the touched stealth entries recorded in `stealth_undo` (`RB3-MED-03`, `HI-23`).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn restore_seal_rollback(
        &mut self,
        snap: ConsensusSealRollback,
        rules: &mut RuleSchedule,
        unsettled_fee_bits: &mut i128,
        stealth_undo: &mut StealthSealUndoLog,
        stealth_announcements: &mut BTreeMap<Address, StealthAnnouncement>,
        stealth_extra_candidates: &mut StealthExtraCandidates,
        stealth_memos: &mut BTreeMap<Address, Vec<u8>>,
        stealth_v3_meta: &mut StealthV3Meta,
        commit_reveal_pool: &mut xcr_consensus::CommitRevealOrderPool,
    ) {
        *rules = snap.rules;
        self.active_epoch = snap.active_epoch;
        self.active_epoch_seed = snap.active_epoch_seed;
        *unsettled_fee_bits = snap.unsettled_fee_bits;
        self.endurance_pool = snap.endurance_pool;
        self.committee = snap.committee;
        self.last_seal_shares = snap.last_seal_shares;
        self.share_dag = snap.share_dag;
        self.share_meta = snap.share_meta;
        self.epoch_started_at = snap.epoch_started_at;
        self.has_mined_current_epoch = snap.has_mined_current_epoch;
        stealth_undo.apply_rollback(
            stealth_announcements,
            stealth_extra_candidates,
            stealth_memos,
            stealth_v3_meta,
        );
        *commit_reveal_pool = snap.commit_reveal_pool;
    }

    /// Clears epoch-scoped PoNC share, seal, ZK batch proof, and 2D DA caches on epoch rollover.
    pub(super) fn clear_epoch_verify_caches(&mut self) {
        self.verified_shares_cache.clear();
        self.in_flight_ponc_shares.clear();
        self.verified_seal_cache.clear();
        self.zk_batch_proofs.clear();
        self.in_flight_zk_fold_proofs.clear();
        self.da_cell_samples.clear();
        self.epoch_admission_persisted = None;
        self.epoch_admission_loaded = None;
        self.observed_active_epoch_voting = None;
        self.seal.clear_epoch_reconcile_state();
    }

    /// Returns verified [`ZkFoldBatchProof`]s cached for `(epoch, epoch_seed)`.
    pub(super) fn epoch_zk_batch_proofs(
        &self,
        epoch: EpochId,
        epoch_seed: &Hash32,
    ) -> Vec<ZkFoldBatchProof> {
        self.zk_batch_proofs
            .values()
            .filter(|p| p.epoch == epoch && p.epoch_seed == *epoch_seed)
            .cloned()
            .collect()
    }

    /// Cohesive Deep-Module seal commit pipeline replacing the 25-argument
    /// `apply_verified_seal_with_clock` (`C-C02`, `P-C10`, Phase-3 Deep Module 3).
    ///
    /// Executes indivisibly through [`EpochSealCommitPlan::from_apply_input`] +
    /// `.with_lane_counts(fast_pay_count, sealed_ops_count).commit_into(engine, sink, rules)` so
    /// real fast-pay and contract-op lane counts and canonical `dust_swept_dripped_bits` flow
    /// atomically inside the seal WAL commit!
    pub(super) fn apply_verified_seal(
        &mut self,
        rules: &mut RuleSchedule,
        ledger: &mut PersistentLedger,
        stealth_announcements: &mut BTreeMap<Address, StealthAnnouncement>,
        mut stealth_undo: Option<&mut StealthSealUndoLog>,
        unsettled_fee_bits: &mut i128,
        exec: VerifiedSealExecution<'_>,
    ) -> io::Result<AppliedSealRuntimeDelta> {
        let next_epoch = EpochId(exec.sealing_epoch.0.saturating_add(1));
        let r_sealing = *rules.rules_at(exec.sealing_epoch);
        let reserved = seal_apply_plan::reserved_accounts_from_reserves(exec.reserves);
        let reward_and_relay_addrs = if ledger.has_cold_evicted_accounts() {
            let addrs =
                collect_seal_reward_and_relay_addrs(ledger, exec.sealed_shares, exec.relay_context);
            // [DA-C3 F-01A]: Promote sweep and reward accounts unconditionally (even inside
            // `SealCommitTx`'s open WAL group, where `RunContractOps` may have created/mutated
            // contracts or handles) BEFORE planning `legacy_out` and `handle_sweep`.
            let _ = xcr_ledger_executor::hygiene::promote_cold_accounts_for_seal_sweeps(
                ledger, &reserved,
            )?;
            let _ = ledger.promote_cold_accounts_if_needed(&addrs)?;
            addrs
        } else {
            Vec::new()
        };

        let legacy_out = xcr_state_transition::legacy_distribution::advance_legacy_policies_records(
            &rules.network().chain_domain(),
            &r_sealing,
            ledger,
            next_epoch,
            &reserved,
        );
        let handle_sweep =
            xcr_state_transition::handle_sweep::build_abandoned_handle_release_records(
                &r_sealing,
                ledger,
                next_epoch.0,
                exec.seal_time_unix,
            );
        let mut extra_wal_records = Vec::with_capacity(
            legacy_out
                .records
                .len()
                .saturating_add(handle_sweep.records.len()),
        );
        extra_wal_records.extend(legacy_out.records);
        extra_wal_records.extend(handle_sweep.records);

        // [DA-C3 F-01A] / [RB2-E1] / [RB3-M1]: Run full cold-account promotion (including
        // `extra_wal_records` targets and post-op dormancy archival promotion) unconditionally
        // AFTER `RunContractOps` and `extra_wal_records` right before `plan.commit_into`, mirroring
        // `EpochSealCommitPlan::hygiene_excluded_accounts` strictly so cold-evicted nodes match
        // full-RAM nodes bit-for-bit!
        if ledger.has_cold_evicted_accounts() {
            let _ = ledger.promote_cold_accounts_for_records(&extra_wal_records)?;
            let mut archival_excluded = reserved.clone();
            archival_excluded.extend(reward_and_relay_addrs.iter().copied());
            for rec in &extra_wal_records {
                for (addr, _) in rec.account_updates() {
                    archival_excluded.insert(*addr);
                }
                if let xcr_state::WalRecord::UpsertAccount { address, .. } = rec {
                    archival_excluded.insert(*address);
                }
            }
            let _ = xcr_ledger_executor::hygiene::promote_cold_accounts_for_seal_execution(
                ledger,
                &reserved,
                &reward_and_relay_addrs,
                next_epoch,
                &r_sealing.state_hygiene,
                &archival_excluded,
            )?;
        }

        let seal_pool_anchor = match xcr_state_transition::pool_spends::current_note_root(ledger) {
            Some(anchor) => Some(anchor),
            None if rules.rules_at(next_epoch).fast_pool_spends => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "corrupted pq_pool_frontier in ledger",
                ));
            }
            None => None,
        };

        let input = VerifiedSealApplyInput {
            sealing_epoch: exec.sealing_epoch,
            epoch_seed: &self.active_epoch_seed,
            seal_time_unix: exec.seal_time_unix,
            settled_fees: exec.settled_fees,
            sealed_shares: exec.sealed_shares,
            verified: exec.verified,
            reserves: exec.reserves,
            endurance_before: self.endurance_pool,
            current_committee: self.committee.as_ref(),
            relay_context: exec.relay_context,
            proof: exec.proof,
            clock_before: self.consensus_clock,
            epoch_interval_ms: exec.epoch_interval_ms,
            seal_pool_anchor,
            extra_wal_records: &extra_wal_records,
            lane_counts: ConsensusLaneCounts::new(exec.fast_pay_count, exec.sealed_ops_count),
            excluded_validators: None,
        };
        let plan = EpochSealCommitPlan::from_apply_input(&input);

        let seal_res =
            ledger.with_engine_and_sink(|engine, sink| plan.commit_into(engine, sink, rules));
        let seal_out = match seal_res {
            Ok(out) => out,
            Err(SealApplyStepError::Plan(err)) => {
                return Err(io::Error::new(io::ErrorKind::InvalidData, err.to_string()));
            }
            Err(SealApplyStepError::Wal(err)) => {
                return Err(ledger.map_wal_engine_error_with_hint(err, None));
            }
        };

        // Mutate runtime state ONLY after `EpochSealCommitPlan::commit_into` succeeded.
        self.endurance_pool = seal_out.outcome.endurance_after;
        let settled_i128 = i128::try_from(exec.settled_fees.bits()).unwrap_or(i128::MAX);
        *unsettled_fee_bits = unsettled_fee_bits.saturating_sub(settled_i128);

        if !ledger.engine().has_open_group()
            && let Some(dir) = exec.data_dir
            && !legacy_out.new_announcements.is_empty()
        {
            xcr_ledger_executor::append_stealth_announcements_batch_nosync(
                dir,
                &legacy_out.new_announcements,
            )?;
            xcr_ledger_executor::sync_stealth_announcements_file(dir)?;
        }
        for addr in &legacy_out.removed_announcements {
            if let Some(undo) = stealth_undo.as_deref_mut() {
                undo.record_announcement_before(*addr, stealth_announcements);
            }
            stealth_announcements.remove(addr);
        }
        for (addr, ann) in &legacy_out.new_announcements {
            if let Some(undo) = stealth_undo.as_deref_mut() {
                undo.record_announcement_before(*addr, stealth_announcements);
            }
            stealth_announcements.insert(*addr, ann.clone());
        }

        // [EX-05]: Never call `ledger.prune_closed_contracts(...)` before `seal_chain.append` and
        // `commit_group()`; root-preserving post-seal hygiene runs strictly AFTER commit!

        self.last_seal_shares = exec.sealed_shares.to_vec();
        // [RB3-MED-03]: Defer writing `last_seal_shares.bin` when a WAL commit group is open;
        // `driving.rs::apply_seal` persists it strictly AFTER `seal_chain.append` and
        // `ledger.commit_group()` succeed!
        if !ledger.engine().has_open_group()
            && let Some(dir) = exec.data_dir
        {
            save_last_seal_shares(
                dir,
                exec.sealing_epoch,
                exec.seal_time_unix,
                exec.sealed_shares,
            );
        }

        self.committee = Some(seal_out.outcome.next_committee);
        self.active_epoch = next_epoch;
        self.active_epoch_seed = seal_out.outcome.next_epoch_seed;
        self.share_dag = new_share_dag_with_history(
            rules,
            self.active_epoch,
            self.active_epoch_seed,
            &self.last_seal_shares,
        );
        if let Some(prev_q8) = ledger.last_epoch_difficulty_q8_opt() {
            let next_bounded = xcr_epoch_kernel::derive_epoch_difficulty_bounded_q8(
                rules.rules_at(self.active_epoch),
                Some(prev_q8),
                &self.last_seal_shares,
            );
            self.share_dag.set_baseline_difficulty_q8(next_bounded);
        }
        self.share_meta.clear();
        PONC_LOCAL_EPOCH_WEIGHT.store(0, Ordering::Relaxed);
        self.epoch_started_at = Instant::now();
        self.has_mined_current_epoch = false;

        Ok(AppliedSealRuntimeDelta {
            new_clock: seal_out.new_clock,
            prev_cert_mtp_unix: seal_out.prev_cert_mtp_unix,
            added_stealth_announcements: legacy_out.new_announcements,
        })
    }
}
