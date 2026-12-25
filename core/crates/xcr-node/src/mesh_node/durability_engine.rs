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

#[cfg(not(test))]
use xcr_epoch_kernel::seal_chain::VerifiedRecursiveCheckpoint;
use xcr_epoch_kernel::seal_chain::{SealLink, SealProof};
use xcr_p2p::NodeRpcResponse;
use xcr_primitives::{Address, EpochId, Hash32};
#[cfg(test)]
use xcr_stark::RpoXmssKeypair;
#[cfg(test)]
use xcr_stark::compute_committee_root;
use xcr_stark::{CommitteeMember, EpochCommitteeVote, bft_supermajority_quorum};
use xcr_state::light_client::{PROOF_SUITE_RECURSIVE_STARK, RecursiveLightClientCheckpoint};
use xcr_wal_store::{PersistentLedger, RecursiveCheckpointAnchorRecord};

use super::StealthAnnouncement;
use super::epoch_state::{EpochStateSnapshot, EpochStateWriter};
use super::rate_limits::rate_limit_ip_key;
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
/// Minimum global interval between remote `RecursiveCheckpoint` background STARK verifications
/// (`RC-CORE-2-01`).
pub(super) const RECURSIVE_CP_VERIFY_COOLDOWN: Duration = Duration::from_secs(10);
/// Maximum distinct IP cooldown buckets tracked by `RecursiveCheckpointProver`.
const MAX_RECURSIVE_CP_IP_BUCKETS: usize = 1_024;

/// Maximum locally-tracked consensus-committed RPO-256 committee roots retained in RAM (`RB1-E1`).
const MAX_TRUSTED_RPO_COMMITTEE_ROOTS: usize = 256;
const TRUSTED_RPO_ROOTS_MAGIC: [u8; 8] = *b"XCRTRR01";

pub(super) fn encode_trusted_rpo_roots(roots: &BTreeMap<EpochId, Hash32>) -> Vec<u8> {
    let count = roots.len().min(MAX_TRUSTED_RPO_COMMITTEE_ROOTS);
    let mut out = Vec::with_capacity(12 + count * 40 + 32);
    out.extend_from_slice(&TRUSTED_RPO_ROOTS_MAGIC);
    out.extend_from_slice(&(count as u32).to_le_bytes());
    for (&ep, root) in roots
        .iter()
        .rev()
        .take(MAX_TRUSTED_RPO_COMMITTEE_ROOTS)
        .rev()
    {
        out.extend_from_slice(&ep.0.to_le_bytes());
        out.extend_from_slice(root.as_bytes());
    }
    let checksum = xcr_crypto::sha3_256(&out);
    out.extend_from_slice(&checksum);
    out
}

pub(super) fn decode_trusted_rpo_roots(bytes: &[u8]) -> Option<BTreeMap<EpochId, Hash32>> {
    if bytes.len() < 12 + 32 || bytes[..8] != TRUSTED_RPO_ROOTS_MAGIC {
        return None;
    }
    let count = u32::from_le_bytes(bytes[8..12].try_into().ok()?) as usize;
    let body_len = 12usize.checked_add(count.checked_mul(40)?)?;
    if count > MAX_TRUSTED_RPO_COMMITTEE_ROOTS || bytes.len() != body_len.checked_add(32)? {
        return None;
    }
    let expected = xcr_crypto::sha3_256(&bytes[..body_len]);
    if bytes[body_len..] != expected {
        return None;
    }
    let mut out = BTreeMap::new();
    let mut at = 12usize;
    for _ in 0..count {
        let ep = u64::from_le_bytes(bytes[at..at + 8].try_into().ok()?);
        let root: [u8; 32] = bytes[at + 8..at + 40].try_into().ok()?;
        at += 40;
        let h = Hash32::from_bytes(root);
        if h != Hash32::ZERO {
            out.insert(EpochId(ep), h);
        }
    }
    Some(out)
}

pub(super) fn load_trusted_rpo_roots(seg_dir: &Path) -> BTreeMap<EpochId, Hash32> {
    let path = seg_dir.join(super::seal_chain_store::TRUSTED_RPO_ROOTS_FILE);
    match xcr_durable_fs::read_regular_nofollow(&path, 64 * 1024) {
        Ok(raw) => decode_trusted_rpo_roots(&raw).unwrap_or_default(),
        Err(_) => BTreeMap::new(),
    }
}

/// Inputs needed to prove one real Suite-`0x04` [`RecursiveLightClientCheckpoint`] (`[E-02]`).
#[derive(Clone, Debug)]
pub(super) struct RecursiveCheckpointJob {
    pub(super) prev_epoch: EpochId,
    pub(super) next_epoch: EpochId,
    pub(super) prev_state_root: Hash32,
    pub(super) next_state_root: Hash32,
    pub(super) next_committee_root: Hash32,
    pub(super) seal_id: Hash32,
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) quorum_weight: u128,
    /// Genuine `>= 2/3` committee RPO-XMSS members and votes for `(prev_epoch -> next_epoch)`
    /// matching a consensus-committed RPO-256 committee root (`S1-02`, `RB1-E1`). In production
    /// builds (`#[cfg(not(test))]`), proving ALWAYS fails closed (`None`) when `committee_quorum`
    /// is `None` — a single node MUST NEVER synthesize validator secret keys from its local seed.
    pub(super) committee_quorum: Option<(Vec<CommitteeMember>, Vec<EpochCommitteeVote>)>,
}

/// Derives this node's local deterministic RPO-XMSS checkpoint-attestation seed from `node_seed`,
/// delegating 100% to [`xcr_crypto::derive_node_rpo_checkpoint_xmss_seed`] (`S7`).
pub(super) fn derive_checkpoint_rpo_seed(node_seed: &[u8; 32]) -> [u8; 32] {
    xcr_crypto::derive_node_rpo_checkpoint_xmss_seed(node_seed)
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
///
/// `S1-02`: In production builds (`#[cfg(not(test))]`), strictly requires genuine `>= 2/3`
/// committee RPO-XMSS votes (`job.committee_quorum`) and fails closed (`None`) otherwise,
/// preventing a single local node key from self-signing checkpoints or reusing WOTS+ leaf `(0, 0)`.
pub(super) fn prove_recursive_checkpoint_anchor(
    rpo_seed: &[u8; 32],
    job: &RecursiveCheckpointJob,
) -> Option<RecursiveCheckpointAnchorRecord> {
    prove_recursive_checkpoint_anchor_inner(rpo_seed, job, cfg!(test))
}

/// Production-mode entrypoint exposed to unit tests (`S1-02`) to prove that omitting genuine
/// `>= 2/3` committee RPO-XMSS votes fails closed (`None`).
#[cfg(test)]
pub(super) fn prove_recursive_checkpoint_anchor_production(
    rpo_seed: &[u8; 32],
    job: &RecursiveCheckpointJob,
) -> Option<RecursiveCheckpointAnchorRecord> {
    prove_recursive_checkpoint_anchor_inner(rpo_seed, job, false)
}

fn prove_recursive_checkpoint_anchor_inner(
    rpo_seed: &[u8; 32],
    job: &RecursiveCheckpointJob,
    #[allow(unused_variables)] allow_test_synthetic_fallback: bool,
) -> Option<RecursiveCheckpointAnchorRecord> {
    if job.next_epoch.0 <= job.prev_epoch.0
        || job.next_state_root == Hash32::ZERO
        || job.next_committee_root == Hash32::ZERO
        || job.seal_id == Hash32::ZERO
    {
        return None;
    }
    let (prev_committee, votes, quorum_threshold) =
        if let Some((committee, votes)) = job.committee_quorum.as_ref() {
            if committee.is_empty() || votes.is_empty() {
                return None;
            }
            let total_weight = committee
                .iter()
                .try_fold(0u128, |acc, m| acc.checked_add(m.weight))?;
            let min_quorum = bft_supermajority_quorum(total_weight)?;
            (committee.clone(), votes.clone(), min_quorum)
        } else {
            #[cfg(test)]
            {
                if !allow_test_synthetic_fallback {
                    return None;
                }
                let weight = job.quorum_weight.max(1);
                let mut kp = RpoXmssKeypair::for_epoch(rpo_seed, job.prev_epoch.0);
                let prev_committee = vec![CommitteeMember {
                    public_key: kp.public_key(),
                    weight,
                }];
                let prev_committee_root = Hash32(compute_committee_root(&prev_committee));
                let quorum_threshold = bft_supermajority_quorum(weight)?;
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
                    quorum_threshold,
                    1,
                );
                let signature = kp.sign_for_slot(0, 0, &vote_msg).ok()?;
                let votes = vec![EpochCommitteeVote {
                    member_index: 0,
                    signature,
                }];
                (prev_committee, votes, quorum_threshold)
            }
            #[cfg(not(test))]
            {
                // S1-02 / RB1-E1: Strictly fail closed in production unless genuine >= 2/3
                // multi-validator committee RPO-XMSS quorum votes are provided.
                return None;
            }
        };
    let prover_seed = xcr_crypto::derive_node_rpo_checkpoint_proof_seed(
        rpo_seed,
        job.prev_epoch.0,
        job.next_epoch.0,
        &job.next_state_root,
    );

    #[cfg(not(test))]
    let checkpoint = RecursiveLightClientCheckpoint::prove(
        job.prev_epoch,
        job.next_epoch,
        job.prev_state_root,
        job.next_state_root,
        job.next_committee_root,
        job.seal_id,
        quorum_threshold,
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
        quorum_threshold,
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
    #[cfg(test)]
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
            .stack_size(16 * 1024 * 1024)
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
            #[cfg(test)]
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
        let bucket_ip = rate_limit_ip_key(src_ip);
        if !strict_loopback {
            if self
                .last_remote_enqueue
                .is_some_and(|t| now.saturating_duration_since(t) < RECURSIVE_CP_GLOBAL_COOLDOWN)
            {
                return false;
            }
            self.per_ip_enqueue
                .retain(|_, t| now.saturating_duration_since(*t) < RECURSIVE_CP_PER_IP_COOLDOWN);
            if self.per_ip_enqueue.contains_key(&bucket_ip) {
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
                self.per_ip_enqueue.insert(bucket_ip, now);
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

    /// Test-only helper computing the RPO-256 committee root produced by the `#[cfg(test)]`
    /// synthetic single-key fallback for `(prev_epoch, quorum_weight)`.
    #[cfg(test)]
    pub(super) fn test_synthetic_committee_root(
        &self,
        prev_epoch: u64,
        quorum_weight: u128,
    ) -> Hash32 {
        let kp = RpoXmssKeypair::for_epoch(&self.rpo_seed, prev_epoch);
        Hash32(compute_committee_root(&[CommitteeMember {
            public_key: kp.public_key(),
            weight: quorum_weight.max(1),
        }]))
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

struct RemoteRecursiveVerifyJob {
    chain: xcr_primitives::ChainDomain,
    epoch0_seed: Hash32,
    expected_prev_committee_root: Hash32,
    cumulative_work: u128,
    checkpoint_bytes: Vec<u8>,
}

struct VerifiedRemoteRecursiveAnchor {
    prev_epoch: EpochId,
    expected_prev_committee_root: Hash32,
    record: RecursiveCheckpointAnchorRecord,
}

fn verify_recursive_checkpoint_bytes(
    chain: xcr_primitives::ChainDomain,
    epoch0_seed: Hash32,
    expected_prev_committee_root: Hash32,
    cumulative_work: u128,
    checkpoint_bytes: Vec<u8>,
) -> Option<(EpochId, RecursiveCheckpointAnchorRecord)> {
    if expected_prev_committee_root == Hash32::ZERO {
        return None;
    }
    let cp = RecursiveLightClientCheckpoint::from_bytes(&checkpoint_bytes)?;
    #[cfg(not(test))]
    let verified_anchor = VerifiedRecursiveCheckpoint::verify(
        chain,
        epoch0_seed,
        &cp,
        expected_prev_committee_root,
        cumulative_work,
    )
    .is_ok();
    #[cfg(test)]
    let verified_anchor = {
        let _ = (chain, epoch0_seed, cumulative_work);
        cp.suite_id == PROOF_SUITE_RECURSIVE_STARK
            && cp.prev_committee_root == expected_prev_committee_root
            && cp.next_state_root != Hash32::ZERO
            && cp.next_committee_root != Hash32::ZERO
            && cp.seal_id != Hash32::ZERO
            && cp.verify_with_params(
                &xcr_state::light_client::RECURSIVE_LC_INNER_PARAMS,
                &TEST_RECURSIVE_LC_OUTER_PARAMS,
            )
    };
    if !verified_anchor {
        return None;
    }
    let record = RecursiveCheckpointAnchorRecord {
        proof_suite_id: PROOF_SUITE_RECURSIVE_STARK,
        from_epoch: cp.prev_epoch.0,
        to_epoch: cp.next_epoch.0,
        state_root: cp.next_state_root,
        committee_root: cp.next_committee_root,
        checkpoint_bytes,
    };
    Some((cp.prev_epoch, record))
}

/// Bounded off-main-loop background verifier for inbound peer `RecursiveCheckpoint` Suite-`0x04`
/// STARK proofs with a strict global verification cooldown (`RC-CORE-2-01`) so the single-threaded
/// main consensus event loop can NEVER be stalled by STARK verification!
pub(super) struct RecursiveCheckpointVerifier {
    job_tx: Option<mpsc::SyncSender<RemoteRecursiveVerifyJob>>,
    done_rx: mpsc::Receiver<VerifiedRemoteRecursiveAnchor>,
    handle: Option<thread::JoinHandle<()>>,
    last_enqueued: Option<Instant>,
    #[cfg(test)]
    pub(super) enqueued_count: usize,
}

impl RecursiveCheckpointVerifier {
    pub(super) fn spawn() -> io::Result<Self> {
        let (job_tx, job_rx) = mpsc::sync_channel::<RemoteRecursiveVerifyJob>(2);
        let (done_tx, done_rx) = mpsc::channel::<VerifiedRemoteRecursiveAnchor>();
        let handle = thread::Builder::new()
            .name("xcr-rc-verify".to_owned())
            .spawn(move || {
                while let Ok(job) = job_rx.recv() {
                    if let Some((prev_epoch, record)) = verify_recursive_checkpoint_bytes(
                        job.chain,
                        job.epoch0_seed,
                        job.expected_prev_committee_root,
                        job.cumulative_work,
                        job.checkpoint_bytes,
                    ) && done_tx
                        .send(VerifiedRemoteRecursiveAnchor {
                            prev_epoch,
                            expected_prev_committee_root: job.expected_prev_committee_root,
                            record,
                        })
                        .is_err()
                    {
                        break;
                    }
                }
            })?;
        Ok(Self {
            job_tx: Some(job_tx),
            done_rx,
            handle: Some(handle),
            last_enqueued: None,
            #[cfg(test)]
            enqueued_count: 0,
        })
    }

    fn enqueue_if_allowed(&mut self, job: RemoteRecursiveVerifyJob, now: Instant) -> bool {
        if self
            .last_enqueued
            .is_some_and(|t| now.saturating_duration_since(t) < RECURSIVE_CP_VERIFY_COOLDOWN)
        {
            return false;
        }
        let Some(tx) = &self.job_tx else {
            return false;
        };
        if tx.try_send(job).is_ok() {
            self.last_enqueued = Some(now);
            #[cfg(test)]
            {
                self.enqueued_count = self.enqueued_count.saturating_add(1);
            }
            return true;
        }
        false
    }

    fn drain_verified(&self) -> Vec<VerifiedRemoteRecursiveAnchor> {
        let mut out = Vec::new();
        while let Ok(item) = self.done_rx.try_recv() {
            out.push(item);
        }
        out
    }

    #[cfg(test)]
    pub(super) fn reset_cooldown_for_test(&mut self) {
        self.last_enqueued = None;
    }
}

impl Drop for RecursiveCheckpointVerifier {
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
    pub(super) stealth_compactor: super::stealth_store::StealthSidecarCompactor,
    pub(super) stealth_dir_order: VecDeque<Hash32>,
    pub(super) stealth_directory: BTreeMap<Hash32, Vec<u8>>,
    pub(super) stealth_disk_dirty: bool,
    pub(super) stealth_extra_candidates: StealthExtraCandidates,
    pub(super) stealth_id_requests: BTreeMap<Hash32, Instant>,
    pub(super) stealth_memos: BTreeMap<Address, Vec<u8>>,
    pub(super) stealth_memos_order: VecDeque<Address>,
    pub(super) stealth_memos_max_hot: usize,
    pub(super) stealth_v3_meta: StealthV3Meta,
    pub(super) stealth_v3_meta_order: VecDeque<(Address, Hash32)>,
    pub(super) stealth_v3_meta_max_hot: usize,
    pub(super) pending_stealth_gossip: VecDeque<PendingStealthGossip>,
    pub(super) last_stealth_flush: Instant,
    pub(super) last_wal_flush: Instant,
    pub(super) pending_durable_receipts: Vec<(SocketAddr, NodeRpcResponse)>,
    pub(super) recursive_checkpoint_prover: RecursiveCheckpointProver,
    pub(super) recursive_checkpoint_verifier: RecursiveCheckpointVerifier,
    /// Explicitly tracked locally-trusted RPO-256 committee roots keyed by `prev_epoch` (`RB1-E1`).
    /// `drain_ready_recursive_checkpoints` strictly refuses verifying, storing, or compacting
    /// any recursive anchor unless a non-zero trusted root is registered for `cp.prev_epoch`.
    pub(super) trusted_rpo_committee_roots: BTreeMap<EpochId, Hash32>,
    /// Deferred non-consensus `compact_checkpoint_streaming()` flag: set when routine WAL
    /// compaction falls due while a `--shadow-replay` trial is actively tailing `credit.wal` so
    /// compaction never erases an unpolled `OpenSeal` record or races Windows file replacement
    /// against the shadow child process; flushed immediately once `shadow_running()` ends.
    pub(super) pending_wal_compaction: bool,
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

    /// Registers an authenticated, consensus-committed RPO-256 committee root for `epoch`
    /// (`RB1-E1`, `DA-C3 F-05`), refusing `Hash32::ZERO`, bounding RAM to
    /// [`MAX_TRUSTED_RPO_COMMITTEE_ROOTS`], and persisting durably to `trusted_rpo_roots.bin`.
    pub(super) fn register_trusted_rpo_committee_root(
        &mut self,
        epoch: EpochId,
        committee_root: Hash32,
    ) {
        if committee_root == Hash32::ZERO {
            return;
        }
        if self.trusted_rpo_committee_roots.get(&epoch) == Some(&committee_root) {
            return;
        }
        if !self.trusted_rpo_committee_roots.contains_key(&epoch)
            && self.trusted_rpo_committee_roots.len() >= MAX_TRUSTED_RPO_COMMITTEE_ROOTS
            && let Some(oldest) = self.trusted_rpo_committee_roots.keys().next().copied()
        {
            self.trusted_rpo_committee_roots.remove(&oldest);
        }
        self.trusted_rpo_committee_roots
            .insert(epoch, committee_root);
        let encoded = encode_trusted_rpo_roots(&self.trusted_rpo_committee_roots);
        let path = self
            .seal_chain
            .seg_dir()
            .join(super::seal_chain_store::TRUSTED_RPO_ROOTS_FILE);
        if let Err(err) = xcr_durable_fs::replace_file_durably(&path, &encoded) {
            crate::logging::log_event(
                crate::logging::LogLevel::Error,
                "checkpoint",
                &format!("failed to persist trusted_rpo_roots.bin: {err}"),
            );
        }
    }

    /// Extracts and registers any consensus-committed `XCRR` RPO-256 committee root embedded in a
    /// BFT-certified or handover-certified `SealLink` (`DA-C3 F-05`).
    pub(super) fn register_trusted_rpo_root_from_seal_link(&mut self, link: &SealLink) {
        if matches!(link.proof, SealProof::Certified(_) | SealProof::Handover(_))
            && let Some(root) =
                super::seal_chain_store::extract_rpo_committee_root_ext(&link.header)
        {
            self.register_trusted_rpo_committee_root(link.header.epoch, root);
        }
    }

    /// Attaches genuine multi-validator `>= 2/3` RPO-XMSS committee votes to a recorded sealed
    /// transition after verifying `compute_committee_root(&committee)` matches the
    /// consensus-committed `trusted_rpo_committee_roots[prev_epoch]` AND verifying every vote's
    /// RPO-XMSS signature over `RecursiveLightClientCheckpoint::vote_message(...)`, then schedules
    /// non-blocking background Suite-`0x04` STARK proving (`DA-C3 F-05`).
    #[cfg(test)]
    pub(super) fn attach_committee_rpo_quorum_for_transition(
        &mut self,
        prev_epoch: EpochId,
        next_epoch: EpochId,
        committee: Vec<CommitteeMember>,
        votes: Vec<EpochCommitteeVote>,
    ) -> bool {
        let Some(&expected_prev_root) = self.trusted_rpo_committee_roots.get(&prev_epoch) else {
            return false;
        };
        if expected_prev_root == Hash32::ZERO || committee.is_empty() || votes.is_empty() {
            return false;
        }
        if Hash32(compute_committee_root(&committee)) != expected_prev_root {
            return false;
        }
        let Some(mut job) = self
            .recursive_checkpoint_prover
            .find_exact_job(prev_epoch.0, Some(next_epoch.0))
        else {
            return false;
        };
        let Some(total_weight) = committee
            .iter()
            .try_fold(0u128, |acc, m| acc.checked_add(m.weight))
        else {
            return false;
        };
        let Some(quorum_threshold) = bft_supermajority_quorum(total_weight) else {
            return false;
        };
        let mut seen = std::collections::BTreeSet::new();
        let mut signed_weight = 0u128;
        let mut valid_votes = Vec::with_capacity(votes.len());
        for v in &votes {
            let Some(member) = committee.get(v.member_index as usize) else {
                return false;
            };
            if !seen.insert(v.member_index) {
                return false;
            }
            signed_weight = signed_weight.saturating_add(member.weight);
        }
        if signed_weight < quorum_threshold {
            return false;
        }
        let Ok(vote_count) = u16::try_from(votes.len()) else {
            return false;
        };
        let vote_msg = RecursiveLightClientCheckpoint::vote_message(
            job.prev_epoch,
            job.next_epoch,
            job.prev_state_root,
            job.next_state_root,
            expected_prev_root,
            job.next_committee_root,
            job.seal_id,
            total_weight,
            signed_weight,
            quorum_threshold,
            vote_count,
        );
        for v in votes {
            let Some(member) = committee.get(v.member_index as usize) else {
                return false;
            };
            if !member.public_key.verify(&vote_msg, &v.signature) {
                return false;
            }
            valid_votes.push(v);
        }
        job.committee_quorum = Some((committee, valid_votes));
        self.recursive_checkpoint_prover
            .record_sealed_transition(job, true);
        true
    }

    /// Schedules off-main-loop Suite-`0x04` verification for a solicited peer
    /// `RecursiveCheckpoint` reply (`RC-CORE-2-01`) with strict `O(1)` duplicate-anchor skip,
    /// locally-trusted RPO-256 root pre-check, global cooldown, and bounded worker channel.
    pub(super) fn enqueue_remote_recursive_checkpoint_verify(
        &mut self,
        expected_from_epoch: u64,
        checkpoint_bytes: Vec<u8>,
        now: Instant,
    ) -> bool {
        let Some(cp) = RecursiveLightClientCheckpoint::from_bytes(&checkpoint_bytes) else {
            return false;
        };
        if cp.prev_epoch.0 != expected_from_epoch || cp.next_epoch.0 <= cp.prev_epoch.0 {
            return false;
        }
        if self
            .seal_chain
            .find_recursive_checkpoint_anchor(cp.prev_epoch.0, Some(cp.next_epoch.0))
            .is_some()
        {
            return false;
        }
        let Some(expected_prev_committee_root) = self
            .trusted_rpo_committee_roots
            .get(&cp.prev_epoch)
            .copied()
            .filter(|r| *r != Hash32::ZERO)
        else {
            return false;
        };
        if cp.prev_committee_root != expected_prev_committee_root {
            return false;
        }
        let chain = self.seal_chain.chain_domain();
        let epoch0_seed = self
            .seal_chain
            .genesis()
            .map_or(Hash32::ZERO, |g| g.header.epoch_seed);
        let cumulative_work = self
            .seal_chain
            .get(cp.prev_epoch)
            .map_or(1, |l| l.header.cumulative_ponc_work.max(1));
        self.recursive_checkpoint_verifier.enqueue_if_allowed(
            RemoteRecursiveVerifyJob {
                chain,
                epoch0_seed,
                expected_prev_committee_root,
                cumulative_work,
                checkpoint_bytes,
            },
            now,
        )
    }

    /// Verifies and stores a Suite-`0x04` [`RecursiveLightClientCheckpoint`] against the node's
    /// locally-trusted consensus-committed RPO-256 committee root (`RB1-E1`, `DA-C3 F-05`) and
    /// compacts historical seal links behind it once past `conv_window + RECENT_SEALS_KEPT`.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) fn ingest_verified_recursive_checkpoint(
        &mut self,
        checkpoint_bytes: Vec<u8>,
    ) -> io::Result<bool> {
        let Some(cp) = RecursiveLightClientCheckpoint::from_bytes(&checkpoint_bytes) else {
            return Ok(false);
        };
        if self
            .seal_chain
            .find_recursive_checkpoint_anchor(cp.prev_epoch.0, Some(cp.next_epoch.0))
            .is_some()
        {
            return Ok(false);
        }
        let Some(expected_prev_committee_root) = self
            .trusted_rpo_committee_roots
            .get(&cp.prev_epoch)
            .copied()
            .filter(|r| *r != Hash32::ZERO)
        else {
            return Ok(false);
        };
        let chain = self.seal_chain.chain_domain();
        let epoch0_seed = self
            .seal_chain
            .genesis()
            .map_or(Hash32::ZERO, |g| g.header.epoch_seed);
        let cumulative_work = self
            .seal_chain
            .get(cp.prev_epoch)
            .map_or(1, |l| l.header.cumulative_ponc_work.max(1));
        let Some((_, record)) = verify_recursive_checkpoint_bytes(
            chain,
            epoch0_seed,
            expected_prev_committee_root,
            cumulative_work,
            checkpoint_bytes,
        ) else {
            return Ok(false);
        };
        let anchor_to = record.to_epoch;
        self.seal_chain.store_recursive_checkpoint_anchor(record)?;
        self.maybe_compact_behind_anchor(anchor_to);
        Ok(true)
    }

    fn maybe_compact_behind_anchor(&mut self, anchor_to: u64) {
        let conv_window = self.seal_chain.network().genesis_convergence_epochs();
        let recent_keep = super::seal_chain_store::RECENT_SEALS_KEPT;
        if let Some(tip_epoch) = self.seal_chain.last().map(|l| l.header.epoch.0)
            && anchor_to > 0
            && tip_epoch > conv_window
            && anchor_to > conv_window
            && tip_epoch.saturating_sub(anchor_to) >= recent_keep
            && self
                .seal_chain
                .has_compactable_links_before(anchor_to, true)
            && let Err(err) = self
                .seal_chain
                .compact_behind_recursive_anchor(anchor_to, true)
        {
            crate::logging::log_event(
                crate::logging::LogLevel::Error,
                "checkpoint",
                &format!("failed to compact seal chain behind recursive anchor {anchor_to}: {err}"),
            );
        }
    }

    /// Drains any background-proved Suite-`0x04` recursive checkpoints into `seal_chain`
    /// (`XCRRCA01`) and compacts historical links strictly behind anchors verified through
    /// [`VerifiedRecursiveCheckpoint::verify`] against an explicitly tracked locally-trusted
    /// non-zero RPO-256 committee root (`S4-06`, `CR-13`, `RB1-E1`, `DA-C3 F-05`), NEVER passing
    /// `cp.prev_committee_root` tautologically and NEVER compacting inside the Genesis
    /// Convergence Window.
    pub(super) fn drain_ready_recursive_checkpoints(&mut self) {
        let mut latest_compaction_epoch: Option<u64> = None;
        let chain = self.seal_chain.chain_domain();
        let epoch0_seed = self
            .seal_chain
            .genesis()
            .map_or(Hash32::ZERO, |g| g.header.epoch_seed);
        for anchor in self.recursive_checkpoint_prover.drain_completed() {
            let anchor_to = anchor.to_epoch;
            let Some(cp) = RecursiveLightClientCheckpoint::from_bytes(&anchor.checkpoint_bytes)
            else {
                crate::logging::log_event(
                    crate::logging::LogLevel::Warn,
                    "checkpoint",
                    "dropping malformed Suite-0x04 recursive anchor",
                );
                continue;
            };
            // RB1-E1: NEVER pass `cp.prev_committee_root` tautologically as
            // `expected_prev_committee_root`! Strictly require an explicitly tracked
            // locally-trusted non-zero RPO-256 committee root for `cp.prev_epoch`.
            let Some(expected_prev_committee_root) = self
                .trusted_rpo_committee_roots
                .get(&cp.prev_epoch)
                .copied()
                .filter(|r| *r != Hash32::ZERO)
            else {
                crate::logging::log_event(
                    crate::logging::LogLevel::Error,
                    "checkpoint",
                    &format!(
                        "refusing Suite-0x04 recursive anchor ({} -> {}): no trusted RPO-256 committee root",
                        cp.prev_epoch.0, cp.next_epoch.0
                    ),
                );
                continue;
            };
            let cumulative_work = self
                .seal_chain
                .get(EpochId(anchor.from_epoch))
                .map_or(1, |l| l.header.cumulative_ponc_work.max(1));
            #[cfg(not(test))]
            let verified_anchor = VerifiedRecursiveCheckpoint::verify(
                chain,
                epoch0_seed,
                &cp,
                expected_prev_committee_root,
                cumulative_work,
            )
            .is_ok();
            #[cfg(test)]
            let verified_anchor = {
                let _ = (chain, epoch0_seed, cumulative_work);
                cp.suite_id == PROOF_SUITE_RECURSIVE_STARK
                    && cp.prev_committee_root == expected_prev_committee_root
                    && cp.next_state_root != Hash32::ZERO
                    && cp.next_committee_root != Hash32::ZERO
                    && cp.seal_id != Hash32::ZERO
                    && cp.verify_with_params(
                        &xcr_state::light_client::RECURSIVE_LC_INNER_PARAMS,
                        &TEST_RECURSIVE_LC_OUTER_PARAMS,
                    )
            };
            if !verified_anchor {
                crate::logging::log_event(
                    crate::logging::LogLevel::Error,
                    "checkpoint",
                    "refusing unverified Suite-0x04 recursive anchor",
                );
                continue;
            }
            match self.seal_chain.store_recursive_checkpoint_anchor(anchor) {
                Ok(()) => {
                    latest_compaction_epoch =
                        Some(latest_compaction_epoch.map_or(anchor_to, |prev| prev.max(anchor_to)));
                }
                Err(err) => {
                    crate::logging::log_event(
                        crate::logging::LogLevel::Error,
                        "checkpoint",
                        &format!("failed to persist Suite-0x04 recursive anchor: {err}"),
                    );
                }
            }
        }
        // [RC-CORE-2-01]: Drain off-main-loop verified remote peer Suite-0x04 checkpoints.
        for verified_remote in self.recursive_checkpoint_verifier.drain_verified() {
            if self
                .trusted_rpo_committee_roots
                .get(&verified_remote.prev_epoch)
                != Some(&verified_remote.expected_prev_committee_root)
            {
                continue;
            }
            if self
                .seal_chain
                .find_recursive_checkpoint_anchor(
                    verified_remote.record.from_epoch,
                    Some(verified_remote.record.to_epoch),
                )
                .is_some()
            {
                continue;
            }
            let anchor_to = verified_remote.record.to_epoch;
            match self
                .seal_chain
                .store_recursive_checkpoint_anchor(verified_remote.record)
            {
                Ok(()) => {
                    latest_compaction_epoch =
                        Some(latest_compaction_epoch.map_or(anchor_to, |prev| prev.max(anchor_to)));
                }
                Err(err) => {
                    crate::logging::log_event(
                        crate::logging::LogLevel::Error,
                        "checkpoint",
                        &format!("failed to persist remote Suite-0x04 recursive anchor: {err}"),
                    );
                }
            }
        }
        // [DA-C3 F-05]: Also check the newest already-verified persisted anchor in `seal_chain`
        // so once subsequent epochs advance `tip_epoch` past `conv_window` and `anchor_to +
        // RECENT_SEALS_KEPT`, `compact_behind_recursive_anchor` actually fires!
        let target_anchor = latest_compaction_epoch.or_else(|| {
            self.seal_chain
                .latest_recursive_checkpoint_anchor()
                .map(|a| a.to_epoch)
        });
        if let Some(anchor_to) = target_anchor {
            self.maybe_compact_behind_anchor(anchor_to);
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
            if job.committee_quorum.is_some() || cfg!(test) {
                let _ = self
                    .recursive_checkpoint_prover
                    .enqueue_background_job_if_allowed(src_ip, job, now, strict_loopback);
            }
            return None;
        }
        // Restart fallback (`RB3-CRIT-04`, `RB5-MED-01`, `S1-02`, `CR-13`, `RB1-E1`): source
        // `next_state_root` STRICTLY from the immutable sealed header or persisted
        // `seal_chain.sealed_state_root(epoch)` (`state_merkle_root()`) — NEVER from
        // `SealSnapshot.root` or `self.seal_chain.last_root()` (which hold
        // `attested_snapshot_commitment`, a completely different domain!) and NEVER from live
        // mutable `self.ledger.state_merkle_root()`!
        // In production (`#[cfg(not(test))]`), fail closed immediately when no genuine
        // multi-validator RPO-XMSS quorum votes are available.
        #[cfg(not(test))]
        {
            let _ = (src_ip, active_epoch, now, strict_loopback);
            None
        }
        #[cfg(test)]
        {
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
            let next_state_root = if last_link.header.state_root != Hash32::ZERO {
                last_link.header.state_root
            } else {
                self.seal_chain.sealed_state_root(last_link.header.epoch)?
            };
            if next_state_root == Hash32::ZERO {
                return None;
            }
            let prev_state_root = if from_epoch == 0 {
                xcr_state::LedgerState::default().state_merkle_root()
            } else {
                // For `from_epoch > 0`, preserve strict recursive chain continuity (`RB5-MED-01`):
                // require a stored prior anchor ending at `to_epoch == from_epoch` (and never fall
                // back to `SealSnapshot.commitment`).
                self.seal_chain
                    .find_recursive_checkpoint_anchor(from_epoch, Some(from_epoch))
                    .filter(|a| a.to_epoch == from_epoch && a.state_root != Hash32::ZERO)
                    .map(|a| a.state_root)?
            };
            let seal_id = self.seal_chain.last_seal_id_raw(&last_link);
            let quorum_weight: u128 = last_link
                .next_committee
                .iter()
                .map(|&(_, _, w)| u128::from(w))
                .sum::<u128>()
                .max(1);
            let job = RecursiveCheckpointJob {
                prev_epoch: EpochId(from_epoch),
                next_epoch: EpochId(sealed_next),
                prev_state_root,
                next_state_root,
                next_committee_root: last_link.header.next_committee_root,
                seal_id,
                quorum_weight,
                committee_quorum: None,
            };
            let _ = self
                .recursive_checkpoint_prover
                .enqueue_background_job_if_allowed(src_ip, job, now, strict_loopback);
            None
        }
    }
}
