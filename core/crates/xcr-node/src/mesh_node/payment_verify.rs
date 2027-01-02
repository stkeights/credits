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

//! Checking payments, PoNC shares, and consensus tasks off the main loop using a bounded,
//! 3-lane prioritized worker pool ([`CryptoVerifyPool`], `[S3-05]`).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: Pure fast-pay types (`SenderKey`, `PaymentRejection`, `Verdict`),
//!   slot/output helpers, and plaintext commitment rules delegate to
//!   `xcr_state_transition::fast_pay`; this module retains the off-loop prioritized worker pool
//!   and batched Bulletproof/PQ-signature/PoNC verification orchestration.

use std::sync::Condvar;

use super::*;
pub(super) use xcr_state_transition::fast_pay::{
    PaymentRejection, SenderKey, Verdict, bulletproof_verdict, fast_path_slot,
    tx_funds_stealth_output,
};

pub(super) struct PendingQuorumRequest {
    pub(super) client_addr: SocketAddr,
    pub(super) tx: Transaction,
    pub(super) value_commitment: [u8; 32],
    pub(super) bulletproof_672: Vec<u8>,
    /// Verified votes so far (each from a distinct committee member) with their weights.
    pub(super) votes: Vec<(BatchVote, u64)>,
    pub(super) signed_weight: u64,
    /// The epoch every vote in `votes` was cast in. A certificate is checked against one
    /// epoch's committee, so votes from two epochs never go into one.
    pub(super) votes_epoch: EpochId,
    pub(super) started_at: Instant,
    pub(super) last_retry: Instant,
}

impl PendingQuorumRequest {
    /// Drops the votes gathered so far if they were cast in another epoch than `epoch`. Votes
    /// that straddle the close of an epoch cannot make a certificate: each member votes again
    /// in the new epoch when the request is next sent to it. Returns whether votes were
    /// dropped.
    pub(super) fn keep_votes_of(&mut self, epoch: EpochId) -> bool {
        if self.votes_epoch == epoch {
            return false;
        }
        self.votes_epoch = epoch;
        self.signed_weight = 0;
        let had_votes = !self.votes.is_empty();
        self.votes.clear();
        had_votes
    }
}

/// Work for the verifier pool: a payment's sender signature and its Bulletproof, the two
/// expensive checks, done off the main loop.
#[derive(Debug)]
pub(super) enum VerifyTask {
    ClientFastPay {
        client_addr: SocketAddr,
        tx: Transaction,
        sender: SenderKey,
        value_commitment: [u8; 32],
        bulletproof_672: Vec<u8>,
        /// `true` when `check_fast_transfer_signature` already succeeded before queuing.
        signature_preverified: bool,
    },
    PeerVote {
        peer_addr: SocketAddr,
        request_id: u64,
        tx: Transaction,
        sender: SenderKey,
        value_commitment: [u8; 32],
        bulletproof_672: Vec<u8>,
        /// `true` when `check_fast_transfer_signature` already succeeded before queuing.
        signature_preverified: bool,
    },
}

/// Highest-priority consensus verification job (`CommitteeConsensus` lane, `[S3-05]`).
pub(super) struct ConsensusVerifyJob {
    pub(super) id: Hash32,
    pub(super) work: Box<dyn FnOnce() -> bool + Send>,
}

/// Completed consensus verification verdict returned by [`CryptoVerifyPool`].
#[allow(dead_code)]
pub(super) struct ConsensusVerifyResult {
    pub(super) id: Hash32,
    pub(super) valid: bool,
}

/// Low-priority off-loop `GossipZkFoldBatchProof` verification job (`HI-25`), preventing
/// inbound Suite-`0x02` STARK verifications from stalling the single-threaded main loop.
pub(super) struct ZkFoldVerifyJob {
    pub(super) src: SocketAddr,
    pub(super) digest: Hash32,
    pub(super) proof: xcr_ponc::ZkFoldBatchProof,
}

/// Completed off-loop `GossipZkFoldBatchProof` verification result (`HI-25`).
pub(super) struct VerifiedZkFoldResult {
    pub(super) src: SocketAddr,
    pub(super) digest: Hash32,
    pub(super) proof: xcr_ponc::ZkFoldBatchProof,
    pub(super) valid: bool,
}

/// Bounded off-loop ZK-fold batch proof verification queue capacity (`HI-25`).
pub(super) const MAX_PENDING_ZK_FOLD_VERIFY_JOBS: usize = 64;

/// Low-priority PoNC compute share verification job (`PoncShare` lane, `[S3-05]`, `[S3-02]`),
/// offloading 2-MiB PoNC VM execution off the single-threaded event loop.
pub(super) struct PoncShareVerifyJob {
    pub(super) src: SocketAddr,
    pub(super) epoch: EpochId,
    pub(super) epoch_seed: Hash32,
    pub(super) min_difficulty_q8: u32,
    pub(super) weight_base_q8: u32,
    pub(super) rules: ProtocolRules,
    pub(super) share: ComputeShare,
    pub(super) author_pubkey: PublicKey,
    pub(super) reward_pubkey: PublicKey,
}

/// Completed off-loop PoNC share verification result.
pub(super) struct VerifiedPoncShareResult {
    pub(super) src: SocketAddr,
    pub(super) epoch: EpochId,
    pub(super) epoch_seed: Hash32,
    #[allow(dead_code)]
    pub(super) difficulty_q8: u32,
    #[allow(dead_code)]
    pub(super) weight_base_q8: u32,
    pub(super) share: ComputeShare,
    pub(super) author_pubkey: PublicKey,
    pub(super) reward_pubkey: PublicKey,
    pub(super) valid: bool,
}

/// Identifies a payment together with the exact signature, Bulletproof, and `tx.extensions`
/// (including `PoolInnocence` payloads, `HI-25`) bytes that were checked (`MED-04`, `RB1-M2`), so
/// a cached result is never reused for mutated signature, range-proof, or extension payloads.
pub(super) fn verified_key(
    tx: &Transaction,
    value_commitment: &[u8; 32],
    bulletproof_672: &[u8],
) -> ([u8; 32], Hash32) {
    (
        *value_commitment,
        domain_hash(
            "XCR.MESH.VERIFIED_SIG.V1",
            &[&tx.signature_bytes, bulletproof_672, &tx.extensions],
        ),
    )
}

/// Bounded FastPay verification queue capacity (`[S3-05]`).
pub(super) const MAX_PENDING_BP_VERIFY_JOBS: usize = 512;
/// Bounded Committee/Consensus verification queue capacity (`[S3-05]`).
pub(super) const MAX_PENDING_CONSENSUS_VERIFY_JOBS: usize = 128;
/// Bounded PoNC share verification queue capacity (`[S3-05]`).
pub(super) const MAX_PENDING_PONC_VERIFY_JOBS: usize = 256;

struct PriorityVerifyQueues {
    consensus: VecDeque<ConsensusVerifyJob>,
    fast_pay: VecDeque<VerifyTask>,
    ponc_shares: VecDeque<PoncShareVerifyJob>,
    zk_fold: VecDeque<ZkFoldVerifyJob>,
    shutdown: bool,
}

enum DequeuedWork {
    Consensus(ConsensusVerifyJob),
    FastPayBatch(Vec<VerifyTask>),
    PoncShare(Box<PoncShareVerifyJob>),
    ZkFold(Box<ZkFoldVerifyJob>),
    Shutdown,
}

/// Priority-aware sender handle for submitting `VerifyTask`s onto the `FastPayTx` lane
/// (exposes `.send()` and `.try_send()` for drop-in compatibility with existing callers).
#[derive(Clone)]
pub(super) struct FastPayJobSender {
    state: Arc<(Mutex<PriorityVerifyQueues>, Condvar)>,
}

impl FastPayJobSender {
    #[allow(clippy::result_large_err)]
    pub(super) fn try_send(&self, task: VerifyTask) -> Result<(), VerifyTask> {
        let mut guard = lock_or_recover(&self.state.0);
        if guard.shutdown || guard.fast_pay.len() >= MAX_PENDING_BP_VERIFY_JOBS {
            return Err(task);
        }
        guard.fast_pay.push_back(task);
        self.state.1.notify_one();
        Ok(())
    }

    #[cfg(test)]
    #[allow(clippy::result_large_err)]
    pub(super) fn send(&self, task: VerifyTask) -> Result<(), VerifyTask> {
        self.try_send(task)
    }
}

/// Prioritized background crypto/PoNC verification pool (`[S3-05]`):
/// - **Lane 0 (Highest):** `CommitteeConsensus` (BFT/seal verification)
/// - **Lane 1 (Medium):** `FastPayTx` (off-loop ML-DSA/SLH-DSA-256s + batched Bulletproofs)
/// - **Lane 2 (Lowest):** `PoncShare` (off-loop 2-MiB PoNC VM verification)
///
/// Workers always drain higher-priority lanes before pulling lower-priority work, guaranteeing
/// volumetric PoNC share bursts can never starve consensus or FastPay finality.
pub(super) struct CryptoVerifyPool {
    state: Arc<(Mutex<PriorityVerifyQueues>, Condvar)>,
    pub(super) job_tx: FastPayJobSender,
    pub(super) done_rx: mpsc::Receiver<(VerifyTask, Verdict)>,
    #[allow(dead_code)]
    pub(super) consensus_done_rx: mpsc::Receiver<ConsensusVerifyResult>,
    pub(super) ponc_done_rx: mpsc::Receiver<VerifiedPoncShareResult>,
    pub(super) zk_fold_done_rx: mpsc::Receiver<VerifiedZkFoldResult>,
    #[allow(dead_code)]
    worker_count: usize,
}

impl CryptoVerifyPool {
    /// Spawns a bounded prioritized worker pool (`num_cpus / 2`, clamped `2..=8` in release; `2`
    /// in debug so heavy PoNC jobs never head-of-line block FastPay or consensus).
    pub(super) fn new(chain: ChainDomain) -> Self {
        let workers = if cfg!(debug_assertions) {
            2
        } else {
            let cpus = thread::available_parallelism()
                .map(|p| p.get())
                .unwrap_or(4);
            (cpus / 2).clamp(2, 8)
        };
        let state = Arc::new((
            Mutex::new(PriorityVerifyQueues {
                consensus: VecDeque::with_capacity(MAX_PENDING_CONSENSUS_VERIFY_JOBS),
                fast_pay: VecDeque::with_capacity(MAX_PENDING_BP_VERIFY_JOBS),
                ponc_shares: VecDeque::with_capacity(MAX_PENDING_PONC_VERIFY_JOBS),
                zk_fold: VecDeque::with_capacity(MAX_PENDING_ZK_FOLD_VERIFY_JOBS),
                shutdown: false,
            }),
            Condvar::new(),
        ));
        let (done_tx, done_rx) = mpsc::channel::<(VerifyTask, Verdict)>();
        let (consensus_done_tx, consensus_done_rx) = mpsc::channel::<ConsensusVerifyResult>();
        let (ponc_done_tx, ponc_done_rx) = mpsc::channel::<VerifiedPoncShareResult>();
        let (zk_fold_done_tx, zk_fold_done_rx) = mpsc::channel::<VerifiedZkFoldResult>();

        for worker_idx in 0..workers {
            let shared = Arc::clone(&state);
            let tx_fp = done_tx.clone();
            let tx_cons = consensus_done_tx.clone();
            let tx_ponc = ponc_done_tx.clone();
            let tx_zk = zk_fold_done_tx.clone();
            let _ = thread::Builder::new()
                .name(format!("xcr-crypto-verify-{worker_idx}"))
                .spawn(move || {
                    let mut batch_seq = 0u64;
                    loop {
                        let work = {
                            let mut guard = lock_or_recover(&shared.0);
                            loop {
                                if let Some(job) = guard.consensus.pop_front() {
                                    break DequeuedWork::Consensus(job);
                                }
                                if !guard.fast_pay.is_empty() {
                                    let mut batch = Vec::with_capacity(16);
                                    while batch.len() < 16 {
                                        if let Some(t) = guard.fast_pay.pop_front() {
                                            batch.push(t);
                                        } else {
                                            break;
                                        }
                                    }
                                    break DequeuedWork::FastPayBatch(batch);
                                }
                                if let Some(job) = guard.ponc_shares.pop_front() {
                                    break DequeuedWork::PoncShare(Box::new(job));
                                }
                                if let Some(job) = guard.zk_fold.pop_front() {
                                    break DequeuedWork::ZkFold(Box::new(job));
                                }
                                if guard.shutdown {
                                    break DequeuedWork::Shutdown;
                                }
                                guard = shared
                                    .1
                                    .wait(guard)
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                            }
                        };

                        match work {
                            DequeuedWork::Shutdown => break,
                            DequeuedWork::Consensus(job) => {
                                let valid = (job.work)();
                                if tx_cons
                                    .send(ConsensusVerifyResult { id: job.id, valid })
                                    .is_err()
                                {
                                    break;
                                }
                            }
                            DequeuedWork::PoncShare(job) => {
                                let valid = verify_ponc_share_off_loop(&job);
                                if tx_ponc
                                    .send(VerifiedPoncShareResult {
                                        src: job.src,
                                        epoch: job.epoch,
                                        epoch_seed: job.epoch_seed,
                                        difficulty_q8: job.min_difficulty_q8,
                                        weight_base_q8: job.weight_base_q8,
                                        share: job.share,
                                        author_pubkey: job.author_pubkey,
                                        reward_pubkey: job.reward_pubkey,
                                        valid,
                                    })
                                    .is_err()
                                {
                                    break;
                                }
                            }
                            DequeuedWork::ZkFold(job) => {
                                let valid = job.proof.verify();
                                if tx_zk
                                    .send(VerifiedZkFoldResult {
                                        src: job.src,
                                        digest: job.digest,
                                        proof: job.proof,
                                        valid,
                                    })
                                    .is_err()
                                {
                                    break;
                                }
                            }
                            DequeuedWork::FastPayBatch(mut batch) => {
                                if !run_fast_pay_batch(
                                    &chain,
                                    worker_idx,
                                    &mut batch_seq,
                                    &mut batch,
                                    &tx_fp,
                                ) {
                                    break;
                                }
                            }
                        }
                    }
                });
        }
        let job_tx = FastPayJobSender {
            state: Arc::clone(&state),
        };
        Self {
            state,
            job_tx,
            done_rx,
            consensus_done_rx,
            ponc_done_rx,
            zk_fold_done_rx,
            worker_count: workers,
        }
    }

    /// Number of background verification worker threads in this pool.
    #[allow(dead_code)]
    pub(super) fn worker_count(&self) -> usize {
        self.worker_count
    }

    /// Submits a highest-priority committee/consensus verification job (`[S3-05]`).
    #[allow(dead_code)]
    pub(super) fn try_send_consensus(&self, job: ConsensusVerifyJob) -> bool {
        let mut guard = lock_or_recover(&self.state.0);
        if guard.shutdown || guard.consensus.len() >= MAX_PENDING_CONSENSUS_VERIFY_JOBS {
            return false;
        }
        guard.consensus.push_back(job);
        self.state.1.notify_one();
        true
    }

    /// Submits a low-priority inbound PoNC share for off-loop 2-MiB VM verification (`[S3-05]`).
    pub(super) fn try_send_ponc_share(&self, job: PoncShareVerifyJob) -> bool {
        let mut guard = lock_or_recover(&self.state.0);
        if guard.shutdown || guard.ponc_shares.len() >= MAX_PENDING_PONC_VERIFY_JOBS {
            return false;
        }
        guard.ponc_shares.push_back(job);
        self.state.1.notify_one();
        true
    }

    /// Submits an inbound `GossipZkFoldBatchProof` for off-loop Suite-`0x02` STARK verification
    /// (`HI-25`), preventing STARK verification bursts from blocking the main event loop.
    pub(super) fn try_send_zk_fold_verify(&self, job: ZkFoldVerifyJob) -> bool {
        let mut guard = lock_or_recover(&self.state.0);
        if guard.shutdown || guard.zk_fold.len() >= MAX_PENDING_ZK_FOLD_VERIFY_JOBS {
            return false;
        }
        guard.zk_fold.push_back(job);
        self.state.1.notify_one();
        true
    }
}

impl Drop for CryptoVerifyPool {
    fn drop(&mut self) {
        let mut guard = lock_or_recover(&self.state.0);
        guard.shutdown = true;
        self.state.1.notify_all();
    }
}

pub(super) fn verify_ponc_share_off_loop(job: &PoncShareVerifyJob) -> bool {
    if job.share.epoch != job.epoch || job.author_pubkey.to_address() != job.share.author {
        return false;
    }
    if !xcr_epoch_kernel::epoch::share_reward_key_allowed(
        &job.rules,
        &job.share,
        &job.author_pubkey,
        &job.reward_pubkey,
    ) {
        return false;
    }
    // Verify the expensive PoNC work proof deterministically off the main event loop.
    // Structural DAG checks (parent membership, per-author limits, edge-relay receipts)
    // run on the main thread when the verified share returns on `ponc_done_rx`.
    verify_work_proof_only(&job.share, job)
}

fn verify_work_proof_only(share: &ComputeShare, job: &PoncShareVerifyJob) -> bool {
    if !share.has_canonical_id_allowing_edge_relay(job.rules.edge_relay_rewards) {
        return false;
    }
    match &share.work {
        WorkProof::CpuVm { nonce, digest } => {
            let worker = xcr_ponc::share_worker(&share.author, share.reward.as_ref());
            let expected = xcr_ponc::execute_ponc_vm(
                &job.epoch_seed,
                &worker,
                *nonce,
                share.signal_bits,
                &job.rules.ponc_vm,
            );
            if expected != *digest {
                return false;
            }
            let diff_q8 = xcr_ponc::digest_difficulty_q8(digest);
            if diff_q8 < job.min_difficulty_q8 {
                return false;
            }
            let expected_weight = xcr_ponc::canonical_cpu_share_weight_at_q8_with_baseline(
                digest,
                job.min_difficulty_q8,
                job.weight_base_q8,
            );
            share.verified_weight == expected_weight && expected_weight > 0
        }
        WorkProof::EdgeRelay { .. } => job.rules.edge_relay_rewards,
        WorkProof::RecursiveZkState { .. } => job.rules.recursive_zk_fold_enabled,
        WorkProof::EarnOnlyCpu { .. } => true,
    }
}

/// Off-loop Proof-of-Innocence STARK check for `FastTransfer { innocence_nullifier: Some(nf) }`
/// (`HI-25`), moving heavy `verify_clean_origin` STARK computation strictly off the main loop.
fn verify_task_innocence_off_loop(tx: &Transaction) -> Verdict {
    let TransactionKind::FastTransfer {
        innocence_nullifier: Some(nf),
        ..
    } = &tx.kind
    else {
        return Ok(());
    };
    if *nf == Hash32::ZERO {
        return Err(PaymentRejection::InvalidInnocenceProof);
    }
    let Some(poi) =
        xcr_stark_circuits::association_set_proof::PoolInnocence::from_bytes(&tx.extensions)
    else {
        return Err(PaymentRejection::InvalidInnocenceProof);
    };
    if poi.proofs.len() != 1 {
        return Err(PaymentRejection::InvalidInnocenceProof);
    }
    let (st, pf) = &poi.proofs[0];
    if xcr_stark_circuits::pool::digest_bytes(&st.exclusion_nullifier) != *nf.as_bytes()
        || st.tx_binding != *tx.id.as_bytes()
        || xcr_stark_circuits::verify_clean_origin(st, pf).is_err()
    {
        return Err(PaymentRejection::InvalidInnocenceProof);
    }
    Ok(())
}

fn run_fast_pay_batch(
    chain: &ChainDomain,
    worker_idx: usize,
    batch_seq: &mut u64,
    batch: &mut Vec<VerifyTask>,
    tx_out: &mpsc::Sender<(VerifyTask, Verdict)>,
) -> bool {
    // Signatures first: a payment with a bad signature skips Bulletproof & Innocence STARK checks.
    let sig_verdicts: Vec<Verdict> = batch.iter().map(|t| task_signature(chain, t)).collect();

    if batch.len() == 1 {
        let Some(task) = batch.pop() else {
            return true;
        };
        let verdict = sig_verdicts
            .into_iter()
            .next()
            .unwrap_or(Ok(()))
            .and_then(|()| match task_plaintext_commitment_verdict(&task) {
                Some(v) => v,
                None => {
                    let (vc_bytes, bp_bytes) = task_commitment_and_proof(&task);
                    bulletproof_verdict(
                        PedersenCommitment::from_bytes(vc_bytes)
                            .zip(BulletproofRange64::from_bytes(bp_bytes, 64))
                            .is_some_and(|(vc, bp)| bp.verify(&vc, 64)),
                    )
                }
            })
            .and_then(|()| verify_task_innocence_off_loop(task_tx(&task)));
        return tx_out.send((task, verdict)).is_ok();
    }

    *batch_seq = batch_seq.wrapping_add(1);
    let os_ent = xcr_crypto::os_random_32();
    let entropy = domain_hash(
        "XCR.MESH.BP_BATCH_ENTROPY.V1",
        &[
            &(worker_idx as u64).to_le_bytes(),
            &batch_seq.to_le_bytes(),
            &os_ent,
        ],
    )
    .0;

    let plain_verdicts: Vec<Option<Verdict>> = batch
        .iter()
        .map(task_plaintext_commitment_verdict)
        .collect();

    let decoded: Vec<Option<(PedersenCommitment, BulletproofRange64)>> = batch
        .iter()
        .zip(&sig_verdicts)
        .zip(&plain_verdicts)
        .map(|((t, sig), plain)| {
            sig.as_ref().ok()?;
            if plain.is_some() {
                return None;
            }
            let (vc_b, bp_b) = task_commitment_and_proof(t);
            PedersenCommitment::from_bytes(vc_b).zip(BulletproofRange64::from_bytes(bp_b, 64))
        })
        .collect();

    let valid_refs: Vec<(&PedersenCommitment, &BulletproofRange64)> = decoded
        .iter()
        .filter_map(|opt| opt.as_ref().map(|(vc, bp)| (vc, bp)))
        .collect();

    let all_decoded_valid =
        !valid_refs.is_empty() && BulletproofRange64::verify_batch(&valid_refs, 64, &entropy);

    for (((task, dec_opt), plain_opt), sig) in std::mem::take(batch)
        .into_iter()
        .zip(decoded)
        .zip(plain_verdicts)
        .zip(sig_verdicts)
    {
        let verdict = sig
            .and_then(|()| match plain_opt {
                Some(v) => v,
                None => bulletproof_verdict(match dec_opt {
                    None => false,
                    Some(_) if all_decoded_valid => true,
                    Some((vc, bp)) => bp.verify(&vc, 64),
                }),
            })
            .and_then(|()| verify_task_innocence_off_loop(task_tx(&task)));
        if tx_out.send((task, verdict)).is_err() {
            return false;
        }
    }
    true
}

pub(super) fn task_signature(chain: &ChainDomain, task: &VerifyTask) -> Verdict {
    let (VerifyTask::ClientFastPay {
        tx,
        sender,
        signature_preverified,
        ..
    }
    | VerifyTask::PeerVote {
        tx,
        sender,
        signature_preverified,
        ..
    }) = task;
    if *signature_preverified {
        return Ok(());
    }
    check_fast_transfer_signature(chain, tx, sender)
}

pub(super) fn task_tx(task: &VerifyTask) -> &Transaction {
    match task {
        VerifyTask::ClientFastPay { tx, .. } | VerifyTask::PeerVote { tx, .. } => tx,
    }
}

/// Evaluates compact zero-range-proof commitment bindings, delegating to
/// [`xcr_state_transition::fast_pay::plaintext_commitment_verdict`].
pub(super) fn task_plaintext_commitment_verdict(task: &VerifyTask) -> Option<Verdict> {
    let tx = task_tx(task);
    let (vc_bytes, bp_bytes) = task_commitment_and_proof(task);
    xcr_state_transition::fast_pay::plaintext_commitment_verdict(tx, vc_bytes, bp_bytes)
}

pub(super) fn task_commitment_and_proof(task: &VerifyTask) -> (&[u8; 32], &[u8]) {
    match task {
        VerifyTask::ClientFastPay {
            value_commitment,
            bulletproof_672,
            ..
        }
        | VerifyTask::PeerVote {
            value_commitment,
            bulletproof_672,
            ..
        } => (value_commitment, bulletproof_672.as_slice()),
    }
}
