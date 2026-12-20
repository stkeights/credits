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

//! Deep Module 1: [`NodeDurabilityEngine`] — owns WAL persistence, `PersistentLedger`,
//! `SealChainStore`, serialized `EpochStateWriter`, pinned catch-up snapshots, disk-indexed
//! stealth storage, crash-ordered WAL-before-stealth flushing, and the live Suite-`0x04`
//! `VerifiedEpochCheckpoint` prover (`XCRRCA01`).

use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use xcr_p2p::NodeRpcResponse;
use xcr_primitives::{Address, EpochId, Hash32};
use xcr_stark::{CommitteeMember, EpochCommitteeVote, RpoXmssKeypair, compute_committee_root};
use xcr_state::light_client::{PROOF_SUITE_RECURSIVE_STARK, RecursiveLightClientCheckpoint};
use xcr_wal_store::{PersistentLedger, RecursiveCheckpointAnchorRecord};

use super::StealthAnnouncement;
use super::epoch_state::{EpochStateSnapshot, EpochStateWriter};
use super::seal_chain_store::SealChainStore;
use super::seal_snapshot_store::SealSnapshotWriter;
use super::snapshot_server::SealSnapshot;
use super::state_sync_client::SyncPages;
use super::stealth_store::{
    StealthExtraCandidates, StealthIndexedLog, StealthV3Meta, sync_stealth_files,
};
use super::{PendingStealthGossip, SyncSnapshotCache, SyncSnapshotKey};

/// Maximum pending/cached recursive checkpoint transition descriptors retained in RAM.
const MAX_RECURSIVE_CHECKPOINT_JOBS: usize = 128;
/// Minimum global interval between remote `GetRecursiveCheckpoint` background prove schedules
/// (`RB3-CRIT-04`).
const RECURSIVE_CP_GLOBAL_COOLDOWN: Duration = Duration::from_secs(15);
/// Minimum per-IP interval between remote `GetRecursiveCheckpoint` background prove schedules
/// (`RB3-CRIT-04`).
const RECURSIVE_CP_PER_IP_COOLDOWN: Duration = Duration::from_secs(60);
/// Maximum distinct IP cooldown buckets tracked by `RecursiveCheckpointProver`.
const MAX_RECURSIVE_CP_IP_BUCKETS: usize = 1_024;

/// Inputs needed to prove one real Suite-`0x04` [`RecursiveLightClientCheckpoint`] (`[E-02]`).
#[derive(Clone, Debug)]
pub(super) struct RecursiveCheckpointJob {
    pub(super) prev_epoch: EpochId,
    pub(super) next_epoch: EpochId,
    pub(super) prev_state_root: Hash32,
    pub(super) next_state_root: Hash32,
    pub(super) next_committee_root: Hash32,
    pub(super) seal_id: Hash32,
    pub(super) quorum_weight: u128,
}

/// Derives this node's local deterministic RPO-XMSS checkpoint-attestation seed from `node_seed`
/// using SHA3-256 (avoiding unregistered `domain_hash` tags outside `xcr-protocol`).
pub(super) fn derive_checkpoint_rpo_seed(node_seed: &[u8; 32]) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(64);
    preimage.extend_from_slice(b"xcr-node-rpo-checkpoint-xmss-v1:");
    preimage.extend_from_slice(node_seed);
    xcr_crypto::sha3_256(&preimage)
}

/// Security-floor-compliant (`blowup = 16, queries = 32`) outer STARK parameters used in unit
/// tests to avoid unoptimized debug-mode `2^16` PoW grinding while still running full Layer-0
/// RPO-XMSS + recursive STARK verification (`xcr-state/src/light_client.rs`).
#[cfg(test)]
pub(super) const TEST_RECURSIVE_LC_OUTER_PARAMS: xcr_stark::StarkParams = xcr_stark::StarkParams {
    blowup: 16,
    queries: 32,
    grinding_bits: 0,
    fri_arity: 8,
    remainder_degree: 16,
};

/// Constructs, proves, and self-verifies a real Suite-`0x04` [`RecursiveLightClientCheckpoint`]
/// persisted as a [`RecursiveCheckpointAnchorRecord`] (`XCRRCA01`).
pub(super) fn prove_recursive_checkpoint_anchor(
    rpo_seed: &[u8; 32],
    job: &RecursiveCheckpointJob,
) -> Option<RecursiveCheckpointAnchorRecord> {
    if job.next_epoch.0 <= job.prev_epoch.0
        || job.next_state_root == Hash32::ZERO
        || job.next_committee_root == Hash32::ZERO
        || job.seal_id == Hash32::ZERO
    {
        return None;
    }
    let weight = job.quorum_weight.max(1);
    let mut kp = RpoXmssKeypair::for_epoch(rpo_seed, job.prev_epoch.0);
    let prev_committee = vec![CommitteeMember {
        public_key: kp.public_key(),
        weight,
    }];
    let prev_committee_root = Hash32(compute_committee_root(&prev_committee));
    let vote_msg = RecursiveLightClientCheckpoint::vote_message(
        job.prev_epoch,
        job.next_epoch,
        job.prev_state_root,
        job.next_state_root,
        prev_committee_root,
        job.next_committee_root,
        job.seal_id,
        weight,
        weight,
        1,
    );
    let signature = kp.sign_for_slot(0, 0, &vote_msg).ok()?;
    let votes = vec![EpochCommitteeVote {
        member_index: 0,
        signature,
    }];
    let mut prover_seed_input = Vec::with_capacity(80);
    prover_seed_input.extend_from_slice(b"xcr-node-rpo-checkpoint-proof-v1:");
    prover_seed_input.extend_from_slice(rpo_seed);
    prover_seed_input.extend_from_slice(&job.next_epoch.0.to_le_bytes());
    prover_seed_input.extend_from_slice(job.seal_id.as_bytes());
    let prover_seed = xcr_crypto::sha3_256(&prover_seed_input);

    #[cfg(not(test))]
    let checkpoint = RecursiveLightClientCheckpoint::prove(
        job.prev_epoch,
        job.next_epoch,
        job.prev_state_root,
        job.next_state_root,
        job.next_committee_root,
        job.seal_id,
        weight,
        &prev_committee,
        &votes,
        prover_seed,
    )?;
    #[cfg(not(test))]
    if !checkpoint.verify() {
        return None;
    }
    #[cfg(test)]
    let checkpoint = RecursiveLightClientCheckpoint::prove_with_params(
        job.prev_epoch,
        job.next_epoch,
        job.prev_state_root,
        job.next_state_root,
        job.next_committee_root,
        job.seal_id,
        weight,
        &prev_committee,
        &votes,
        &xcr_state::light_client::RECURSIVE_LC_INNER_PARAMS,
        &TEST_RECURSIVE_LC_OUTER_PARAMS,
        prover_seed,
    )?;
    #[cfg(test)]
    if !checkpoint.verify_with_params(
        &xcr_state::light_client::RECURSIVE_LC_INNER_PARAMS,
        &TEST_RECURSIVE_LC_OUTER_PARAMS,
    ) {
        return None;
    }
    let checkpoint_bytes = checkpoint.to_bytes();
    if checkpoint_bytes.len() > xcr_state::disk_formats::MAX_RECURSIVE_ANCHOR_BYTES {
        return None;
    }
    Some(RecursiveCheckpointAnchorRecord {
        proof_suite_id: PROOF_SUITE_RECURSIVE_STARK,
        from_epoch: job.prev_epoch.0,
        to_epoch: job.next_epoch.0,
        state_root: job.next_state_root,
        committee_root: job.next_committee_root,
        checkpoint_bytes,
    })
}

/// Non-blocking single-slot background prover generating Suite-`0x04` `VerifiedEpochCheckpoint`
/// anchors off the main consensus loop (`Item 9`, `RB3-CRIT-04`).
pub(super) struct RecursiveCheckpointProver {
    #[cfg_attr(not(test), allow(dead_code))]
    rpo_seed: [u8; 32],
    job_tx: Option<mpsc::SyncSender<RecursiveCheckpointJob>>,
    done_rx: mpsc::Receiver<RecursiveCheckpointAnchorRecord>,
    handle: Option<thread::JoinHandle<()>>,
    recent_jobs: BTreeMap<(u64, u64), RecursiveCheckpointJob>,
    last_remote_enqueue: Option<Instant>,
    per_ip_enqueue: BTreeMap<IpAddr, Instant>,
}

impl RecursiveCheckpointProver {
    pub(super) fn spawn(rpo_seed: [u8; 32]) -> io::Result<Self> {
        let (job_tx, job_rx) = mpsc::sync_channel::<RecursiveCheckpointJob>(2);
        let (done_tx, done_rx) = mpsc::channel::<RecursiveCheckpointAnchorRecord>();
        let worker_seed = rpo_seed;
        let handle = thread::Builder::new()
            .name("xcr-recursive-cp".to_owned())
            .spawn(move || {
                while let Ok(mut job) = job_rx.recv() {
                    while let Ok(newer) = job_rx.try_recv() {
                        job = newer;
                    }
                    if let Some(anchor) = prove_recursive_checkpoint_anchor(&worker_seed, &job)
                        && done_tx.send(anchor).is_err()
                    {
                        break;
                    }
                }
            })?;
        Ok(Self {
            rpo_seed,
            job_tx: Some(job_tx),
            done_rx,
            handle: Some(handle),
            recent_jobs: BTreeMap::new(),
            last_remote_enqueue: None,
            per_ip_enqueue: BTreeMap::new(),
        })
    }

    /// Records a sealed transition and optionally schedules background proving without ever
    /// blocking the consensus loop.
    pub(super) fn record_sealed_transition(
        &mut self,
        job: RecursiveCheckpointJob,
        prove_in_background: bool,
    ) {
        if self.recent_jobs.len() >= MAX_RECURSIVE_CHECKPOINT_JOBS
            && let Some(oldest) = self.recent_jobs.keys().next().copied()
        {
            self.recent_jobs.remove(&oldest);
        }
        self.recent_jobs
            .insert((job.prev_epoch.0, job.next_epoch.0), job.clone());
        if prove_in_background && let Some(tx) = &self.job_tx {
            let _ = tx.try_send(job);
        }
    }

    /// Drains all completed background Suite-`0x04` anchors.
    pub(super) fn drain_completed(&self) -> Vec<RecursiveCheckpointAnchorRecord> {
        let mut out = Vec::new();
        while let Ok(anchor) = self.done_rx.try_recv() {
            out.push(anchor);
        }
        out
    }

    /// Finds an exact recorded sealed transition whose `prev_epoch == from_epoch` (and matching
    /// `to_epoch` when specified) so `prev_state_root` is NEVER misbound to a different epoch
    /// (`RB3-CRIT-04`).
    pub(super) fn find_exact_job(
        &self,
        from_epoch: u64,
        to_epoch: Option<u64>,
    ) -> Option<RecursiveCheckpointJob> {
        match to_epoch {
            Some(target) => self.recent_jobs.get(&(from_epoch, target)).cloned(),
            None => self
                .recent_jobs
                .iter()
                .rev()
                .find(|&(&(f, _), _)| f == from_epoch)
                .map(|(_, j)| j.clone()),
        }
    }

    /// Enqueues at most 1 rate-limited background STARK proving job for an exact known sealed
    /// transition without ever blocking the main RPC event loop (`RB3-CRIT-04`).
    pub(super) fn enqueue_background_job_if_allowed(
        &mut self,
        src_ip: IpAddr,
        job: RecursiveCheckpointJob,
        now: Instant,
        strict_loopback: bool,
    ) -> bool {
        if !strict_loopback {
            if self
                .last_remote_enqueue
                .is_some_and(|t| now.saturating_duration_since(t) < RECURSIVE_CP_GLOBAL_COOLDOWN)
            {
                return false;
            }
            self.per_ip_enqueue
                .retain(|_, t| now.saturating_duration_since(*t) < RECURSIVE_CP_PER_IP_COOLDOWN);
            if self.per_ip_enqueue.contains_key(&src_ip) {
                return false;
            }
            if self.per_ip_enqueue.len() >= MAX_RECURSIVE_CP_IP_BUCKETS
                && let Some(oldest) = self
                    .per_ip_enqueue
                    .iter()
                    .min_by_key(|(_, t)| **t)
                    .map(|(&k, _)| k)
            {
                self.per_ip_enqueue.remove(&oldest);
            }
        }
        let Some(tx) = &self.job_tx else {
            return false;
        };
        if tx.try_send(job).is_ok() {
            if !strict_loopback {
                self.last_remote_enqueue = Some(now);
                self.per_ip_enqueue.insert(src_ip, now);
            }
            return true;
        }
        false
    }

    /// Test-only helper exercising exact job proving synchronously without misbinding
    /// `prev_epoch` (`RB3-CRIT-04`).
    #[cfg(test)]
    pub(super) fn prove_exact_job_for_test(
        &self,
        from_epoch: u64,
        to_epoch: Option<u64>,
    ) -> Option<RecursiveCheckpointAnchorRecord> {
        let job = self.find_exact_job(from_epoch, to_epoch)?;
        prove_recursive_checkpoint_anchor(&self.rpo_seed, &job)
    }

    /// Test-only helper intercepting enqueued background jobs on a bounded channel so unit tests
    /// can assert exact enqueue counts and rate-limit cooldowns without spawning a redundant
    /// debug-mode STARK proof (`RB3-CRIT-04`).
    #[cfg(test)]
    pub(super) fn intercept_jobs_for_test(&mut self) -> mpsc::Receiver<RecursiveCheckpointJob> {
        self.job_tx = None;
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        let (tx, rx) = mpsc::sync_channel::<RecursiveCheckpointJob>(2);
        self.job_tx = Some(tx);
        rx
    }
}

impl Drop for RecursiveCheckpointProver {
    fn drop(&mut self) {
        self.job_tx = None;
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

/// Deep Module owning all durable ledger, seal-chain, snapshot, epoch-state, and stealth-log
/// persistence for a running mesh node.
pub(super) struct NodeDurabilityEngine {
    pub(super) ledger: PersistentLedger,
    pub(super) seal_chain: SealChainStore,
    pub(super) epoch_state_writer: EpochStateWriter,
    pub(super) saved_epoch_state: Option<EpochStateSnapshot>,
    pub(super) seal_snapshots: VecDeque<SealSnapshot>,
    pub(super) seal_snapshot_writer: SealSnapshotWriter,
    pub(super) sync_snapshots: SyncSnapshotCache<SyncSnapshotKey, SyncPages>,
    pub(super) stealth_announcements: BTreeMap<Address, StealthAnnouncement>,
    pub(super) stealth_hot_order: VecDeque<Address>,
    pub(super) stealth_log: StealthIndexedLog,
    pub(super) stealth_dir_order: VecDeque<Hash32>,
    pub(super) stealth_directory: BTreeMap<Hash32, Vec<u8>>,
    pub(super) stealth_disk_dirty: bool,
    pub(super) stealth_extra_candidates: StealthExtraCandidates,
    pub(super) stealth_id_requests: BTreeMap<Hash32, Instant>,
    pub(super) stealth_memos: BTreeMap<Address, Vec<u8>>,
    pub(super) stealth_v3_meta: StealthV3Meta,
    pub(super) pending_stealth_gossip: VecDeque<PendingStealthGossip>,
    pub(super) last_stealth_flush: Instant,
    pub(super) last_wal_flush: Instant,
    pub(super) pending_durable_receipts: Vec<(SocketAddr, NodeRpcResponse)>,
    pub(super) recursive_checkpoint_prover: RecursiveCheckpointProver,
}

impl NodeDurabilityEngine {
    /// Strict crash-safe flush order (`Item 11`):
    /// 1. Flush the WAL group-commit buffer (`flush_pending_group_commit()`) FIRST.
    /// 2. If WAL flush fails, discard `pending_durable_receipts` and return `Err` fail-closed so
    ///    zero un-fsynced receipts are ever sent and stealth sidecars never advance ahead of WAL.
    /// 3. Only after WAL durability succeeds, sync dirty stealth sidecar files and return the
    ///    buffered client receipts ready to emit.
    pub(super) fn flush_wal_before_stealth(
        &mut self,
        data_dir: &Path,
        sync_stealth_if_dirty: bool,
    ) -> io::Result<Vec<(SocketAddr, NodeRpcResponse)>> {
        self.last_wal_flush = Instant::now();
        if let Err(err) = self.ledger.flush_pending_group_commit() {
            // Fail closed: never release durable receipts after a failed WAL flush.
            self.pending_durable_receipts.clear();
            return Err(err);
        }
        if sync_stealth_if_dirty && self.stealth_disk_dirty {
            sync_stealth_files(data_dir)?;
            self.stealth_disk_dirty = false;
            self.last_stealth_flush = Instant::now();
        }
        Ok(std::mem::take(&mut self.pending_durable_receipts))
    }

    /// Whether a periodic/group-commit/receipt WAL flush is due right now.
    pub(super) fn is_flush_due(&self, endpoint_has_pending_datagram: bool) -> (bool, bool) {
        let group_due = self.ledger.should_flush_pending_group_commit(
            256,
            2 * 1024 * 1024,
            Duration::from_millis(25),
        );
        let idle_receipts_due =
            !self.pending_durable_receipts.is_empty() && !endpoint_has_pending_datagram;
        let periodic_due = self.last_wal_flush.elapsed() >= Duration::from_millis(25);
        (group_due || idle_receipts_due || periodic_due, periodic_due)
    }

    /// Synchronously writes `epoch_state.bin` strictly through `EpochStateWriter::flush_sync`,
    /// serializing with any queued async snapshots on the single writer thread (`Item 11`).
    pub(super) fn save_epoch_state_sync(&mut self, snap: EpochStateSnapshot) -> io::Result<()> {
        self.epoch_state_writer.flush_sync(snap.clone())?;
        self.saved_epoch_state = Some(snap);
        Ok(())
    }

    /// Enqueues an async `epoch_state.bin` write if `snap` differs from `saved_epoch_state`.
    pub(super) fn save_epoch_state_if_changed(&mut self, snap: EpochStateSnapshot) {
        if self.saved_epoch_state.as_ref() != Some(&snap) {
            self.epoch_state_writer.save(snap.clone());
            self.saved_epoch_state = Some(snap);
        }
    }

    /// Adopts a staged WAL file via [`PersistentLedger::adopt_staged_wal_verified`], verifying
    /// both `state_merkle_root()` and any expected 384-bit root BEFORE swapping `credit.wal`
    /// (`C-C01`).
    pub(super) fn adopt_staged_wal_verified(
        &mut self,
        staged_path: &Path,
        expected_state_root: Hash32,
        expected_true_384: Option<[u8; 48]>,
    ) -> io::Result<()> {
        self.ledger.adopt_staged_wal_verified(
            staged_path,
            expected_state_root,
            expected_true_384,
        )?;
        // Enforce `cold_eviction_enabled == false` invariant across staged WAL adoption (`C-C01`).
        self.ledger.set_cold_eviction_enabled(false);
        Ok(())
    }

    /// Drains any background-proved Suite-`0x04` recursive checkpoints into `seal_chain`
    /// (`XCRRCA01`).
    pub(super) fn drain_ready_recursive_checkpoints(&mut self) {
        for anchor in self.recursive_checkpoint_prover.drain_completed() {
            if let Err(err) = self.seal_chain.store_recursive_checkpoint_anchor(anchor) {
                eprintln!("[checkpoint] failed to persist Suite-0x04 recursive anchor: {err}");
            }
        }
    }

    /// Serves an already-persisted/cached verified Suite-`0x04` recursive checkpoint anchor from
    /// `seal_chain` (`XCRRCA01`), NEVER running synchronous STARK proving on the main RPC event
    /// loop (`RB3-CRIT-04`).
    ///
    /// On a cache miss, if an exact known sealed transition exists whose `prev_state_root`
    /// authentically corresponds to `from_epoch` (never misbinding `prev_epoch`), schedules at
    /// most one rate-limited background prove job on the worker channel and returns `None`
    /// immediately so the caller responds `found: false` in `O(1)`.
    pub(super) fn lookup_recursive_checkpoint_nonblocking(
        &mut self,
        src_ip: IpAddr,
        from_epoch: u64,
        to_epoch: Option<u64>,
        active_epoch: EpochId,
        now: Instant,
        strict_loopback: bool,
    ) -> Option<RecursiveCheckpointAnchorRecord> {
        self.drain_ready_recursive_checkpoints();
        if let Some(existing) = self
            .seal_chain
            .find_recursive_checkpoint_anchor(from_epoch, to_epoch)
            .filter(|a| a.from_epoch == from_epoch || (from_epoch == 0 && to_epoch.is_none()))
            .or_else(|| {
                (from_epoch == 0 && to_epoch.is_none())
                    .then(|| self.seal_chain.latest_recursive_checkpoint_anchor())
                    .flatten()
            })
        {
            return Some(existing);
        }
        // Cache miss: optionally enqueue at most 1 rate-limited background proving job for an
        // exact verified sealed transition (NEVER synchronous STARK proving on main event loop!).
        if let Some(job) = self
            .recursive_checkpoint_prover
            .find_exact_job(from_epoch, to_epoch)
        {
            let _ = self
                .recursive_checkpoint_prover
                .enqueue_background_job_if_allowed(src_ip, job, now, strict_loopback);
            return None;
        }
        // Restart fallback (`RB3-CRIT-04`, `RB5-MED-01`): only enqueue the exact latest
        // single-epoch transition `(last_link.header.epoch -> sealed_next)` when
        // `from_epoch == last_link.header.epoch.0`, `ledger.state_merkle_root()` matches the
        // sealed root, AND `prev_state_root` is resolved STRICTLY from genesis default state
        // (`from_epoch == 0`) or an already-stored `RecursiveCheckpointAnchorRecord` with
        // `to_epoch == from_epoch` (`anchor.state_root` — NEVER from `SealSnapshot.commitment`!).
        let last_link = self.seal_chain.last()?.clone();
        let sealed_epoch = last_link.header.epoch.0;
        let sealed_next = sealed_epoch.saturating_add(1);
        if active_epoch.0 < sealed_next || from_epoch != sealed_epoch {
            return None;
        }
        if let Some(target) = to_epoch
            && target != sealed_next
        {
            return None;
        }
        let next_state_root = self.ledger.state_merkle_root();
        if next_state_root == Hash32::ZERO
            || (last_link.header.state_root != Hash32::ZERO
                && next_state_root != last_link.header.state_root)
        {
            return None;
        }
        let prev_state_root = if from_epoch == 0 {
            xcr_state::LedgerState::default().state_merkle_root()
        } else {
            self.seal_chain
                .find_recursive_checkpoint_anchor(from_epoch, Some(from_epoch))
                .filter(|a| a.to_epoch == from_epoch && a.state_root != Hash32::ZERO)
                .map(|a| a.state_root)?
        };
        let quorum_weight: u128 = last_link
            .next_committee
            .iter()
            .map(|(_, _, w)| u128::from(*w))
            .sum::<u128>()
            .max(1);
        let job = RecursiveCheckpointJob {
            prev_epoch: EpochId(from_epoch),
            next_epoch: EpochId(sealed_next),
            prev_state_root,
            next_state_root,
            next_committee_root: last_link.header.next_committee_root,
            seal_id: self.seal_chain.last_seal_id_raw(&last_link),
            quorum_weight,
        };
        let _ = self
            .recursive_checkpoint_prover
            .enqueue_background_job_if_allowed(src_ip, job, now, strict_loopback);
        None
    }
}
