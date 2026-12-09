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

//! Checking payments off the main loop: pending quorum requests, the reasons a payment is refused and the verifier pool.

use super::*;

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
/// expensive checks, done off the main loop (`docs/CODE_EFFICIENCY_AND_QUALITY.md` §4.1).
pub(super) enum VerifyTask {
    ClientFastPay {
        client_addr: SocketAddr,
        tx: Transaction,
        sender: SenderKey,
        value_commitment: [u8; 32],
        bulletproof_672: Vec<u8>,
    },
    PeerVote {
        peer_addr: SocketAddr,
        request_id: u64,
        tx: Transaction,
        sender: SenderKey,
        value_commitment: [u8; 32],
        bulletproof_672: Vec<u8>,
    },
}

/// The sender's account key and published key bundle, copied from the ledger so a worker
/// thread can check the signature.
///
/// The key is the one that may act for the address now: the key it hashes from, or after a
/// key change the key record's active key (`docs/KEY_ROTATION_PLAN.md`). A key changes only in
/// a seal that reserves the Account, and while a seal that reserves it is being decided no
/// member votes for its payments (`payment_guards`), so a copy taken here cannot go stale
/// under a vote that counts.
pub(super) struct SenderKey {
    pub(super) public_key: PublicKey,
    pub(super) bundle: Option<HybridKeyBundle>,
}

/// Returns the single-owner non-equivocation lock slot `(address, nonce_or_zero)` for any
/// 1-RTT fast-path payment variant (`FastTransfer`, `BatchFastTransfer`, `DirectStealthTransfer`).
pub(super) fn fast_path_slot(tx: &Transaction) -> Option<(Address, u64)> {
    match &tx.kind {
        TransactionKind::FastTransfer { from, nonce, .. }
        | TransactionKind::BatchFastTransfer { from, nonce, .. } => Some((*from, *nonce)),
        TransactionKind::DirectStealthTransfer {
            input_one_time_address,
            ..
        } => Some((*input_one_time_address, 0)),
        _ => None,
    }
}

/// Returns `true` when `tx` funds `target` with a non-zero stealth output across any fast-path
/// payment variant (`FastTransfer`, `BatchFastTransfer`, or `DirectStealthTransfer`).
pub(super) fn tx_funds_stealth_output(tx: &Transaction, target: &Address) -> bool {
    match &tx.kind {
        TransactionKind::FastTransfer {
            to_stealth, amount, ..
        } => to_stealth == target && !amount.is_zero(),
        TransactionKind::BatchFastTransfer { outputs, .. }
        | TransactionKind::DirectStealthTransfer { outputs, .. } => outputs
            .iter()
            .any(|o| o.to_stealth == *target && !o.amount.is_zero()),
        _ => false,
    }
}

impl SenderKey {
    pub(super) fn of(tx: &Transaction, ledger: &PersistentLedger) -> Option<Self> {
        match &tx.kind {
            TransactionKind::FastTransfer { from, .. }
            | TransactionKind::BatchFastTransfer { from, .. } => {
                let account = ledger.accounts.get(from)?;
                let public_key = ledger
                    .key_records
                    .get(from)
                    .map_or(account.public_key, |record| record.active_pubkey);
                Some(Self {
                    public_key,
                    bundle: ledger.key_bundles.get(from).cloned(),
                })
            }
            TransactionKind::DirectStealthTransfer {
                input_one_time_address,
                spend_pub,
                ..
            } => {
                if !ledger
                    .stealth_utxos
                    .get(input_one_time_address)
                    .is_some_and(|amt| !amt.is_zero())
                {
                    return None;
                }
                Some(Self {
                    public_key: PublicKey {
                        scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
                        merkle_root: Hash32(*spend_pub),
                    },
                    bundle: None,
                })
            }
            _ => None,
        }
    }
}

/// What the verifier pool found: `Ok` if the signature and the Bulletproof both check out,
/// otherwise the reason to give the client.
pub(super) type Verdict = Result<(), PaymentRejection>;

/// Why a node refused a payment. Code can match on the reason; `Display` gives the text the
/// client sees in its receipt, unchanged from when these were plain strings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum PaymentRejection {
    Duplicate,
    NotFastTransfer,
    CommitmentMismatch,
    FeeTooLow,
    EquivocationLock,
    UnknownSender,
    InvalidSignature,
    MalformedSignature,
    KeyBundleRequired(SpendSignatureError),
    AmountOverflow,
    Account(AccountError),
    InvalidBulletproof,
    /// The committee is deciding a seal whose operations spend from the sender's Account or stealth output.
    HeldForSeal,
    /// The payment's `expires_epoch` has passed or exceeds the 24-hour maximum horizon (`IFR-12`).
    Expired(&'static str),
}

impl std::fmt::Display for PaymentRejection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Duplicate => f.write_str("rejected: duplicate transaction"),
            Self::NotFastTransfer => f.write_str("rejected: expected FastTransfer"),
            Self::CommitmentMismatch => f.write_str(
                "rejected: Pedersen value_commitment does not match signed tx commitment",
            ),
            Self::FeeTooLow => f.write_str("rejected: fee below base minimum"),
            Self::EquivocationLock => {
                f.write_str("rejected: double-spend equivocation lock conflict")
            }
            Self::UnknownSender => f.write_str("rejected: unknown sender Pocket"),
            Self::InvalidSignature => f.write_str("rejected: invalid sender signature"),
            Self::MalformedSignature => f.write_str("rejected: malformed sender signature"),
            Self::KeyBundleRequired(e) => write!(f, "rejected: {e}"),
            Self::AmountOverflow => write!(f, "{}", AccountError::AmountOverflow),
            Self::Account(e) => write!(f, "rejected: {e}"),
            Self::InvalidBulletproof => {
                f.write_str("rejected: 64-bit Bulletproof verification failed")
            }
            Self::HeldForSeal => f.write_str(
                "rejected: a contract operation of this Pocket is being sealed; send the \
                 payment again in a moment",
            ),
            Self::Expired(msg) => {
                if let Some(rest) = msg.strip_prefix("rejected: ") {
                    write!(f, "rejected: {rest}")
                } else {
                    write!(f, "rejected: {msg}")
                }
            }
        }
    }
}

/// Identifies a payment together with the exact signature that was checked, so a cached
/// result is never reused for different signature bytes.
pub(super) fn verified_key(tx: &Transaction, value_commitment: &[u8; 32]) -> ([u8; 32], Hash32) {
    (
        *value_commitment,
        domain_hash("XCR.MESH.VERIFIED_SIG.V1", &[&tx.signature_bytes]),
    )
}

/// Bounded Bulletproof verification queue capacity (`NODE-10`).
pub(super) const MAX_PENDING_BP_VERIFY_JOBS: usize = 256;

pub(super) struct BulletproofVerifierPool {
    pub(super) job_tx: mpsc::SyncSender<VerifyTask>,
    pub(super) done_rx: mpsc::Receiver<(VerifyTask, Verdict)>,
}

impl BulletproofVerifierPool {
    /// Workers that check payments signed for the network `chain`.
    pub(super) fn new(chain: ChainDomain) -> Self {
        let workers = if cfg!(debug_assertions) {
            1
        } else {
            thread::available_parallelism()
                .map(|p| p.get())
                .unwrap_or(1)
                .clamp(1, 8)
        };
        let (job_tx, job_rx) = mpsc::sync_channel::<VerifyTask>(MAX_PENDING_BP_VERIFY_JOBS);
        let (done_tx, done_rx) = mpsc::channel::<(VerifyTask, Verdict)>();
        let shared_rx = Arc::new(Mutex::new(job_rx));
        for worker_idx in 0..workers {
            let rx = Arc::clone(&shared_rx);
            let tx_out = done_tx.clone();
            thread::spawn(move || {
                let mut batch_seq = 0u64;
                loop {
                    let mut batch = Vec::with_capacity(16);
                    {
                        let guard = lock_or_recover(&rx);
                        let Ok(first) = guard.recv() else {
                            break;
                        };
                        batch.push(first);
                        while batch.len() < 16 {
                            match guard.try_recv() {
                                Ok(next) => batch.push(next),
                                Err(_) => break,
                            }
                        }
                    }

                    // Signatures first: a payment with a bad signature skips the Bulletproof.
                    let sig_verdicts: Vec<Verdict> =
                        batch.iter().map(|t| task_signature(&chain, t)).collect();

                    if batch.len() == 1 {
                        let task = batch.pop().unwrap();
                        let verdict =
                            sig_verdicts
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
                                });
                        if tx_out.send((task, verdict)).is_err() {
                            break;
                        }
                        continue;
                    }

                    batch_seq = batch_seq.wrapping_add(1);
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
                            PedersenCommitment::from_bytes(vc_b)
                                .zip(BulletproofRange64::from_bytes(bp_b, 64))
                        })
                        .collect();

                    let valid_refs: Vec<(&PedersenCommitment, &BulletproofRange64)> = decoded
                        .iter()
                        .filter_map(|opt| opt.as_ref().map(|(vc, bp)| (vc, bp)))
                        .collect();

                    let all_decoded_valid = !valid_refs.is_empty()
                        && BulletproofRange64::verify_batch(&valid_refs, 64, &entropy);

                    for (((task, dec_opt), plain_opt), sig) in batch
                        .into_iter()
                        .zip(decoded)
                        .zip(plain_verdicts)
                        .zip(sig_verdicts)
                    {
                        let verdict = sig.and_then(|()| match plain_opt {
                            Some(v) => v,
                            None => bulletproof_verdict(match dec_opt {
                                None => false,
                                Some(_) if all_decoded_valid => true,
                                Some((vc, bp)) => bp.verify(&vc, 64),
                            }),
                        });
                        if tx_out.send((task, verdict)).is_err() {
                            return;
                        }
                    }
                }
            });
        }
        Self { job_tx, done_rx }
    }
}

pub(super) fn bulletproof_verdict(ok: bool) -> Verdict {
    if ok {
        Ok(())
    } else {
        Err(PaymentRejection::InvalidBulletproof)
    }
}

pub(super) fn task_signature(chain: &ChainDomain, task: &VerifyTask) -> Verdict {
    let (VerifyTask::ClientFastPay { tx, sender, .. } | VerifyTask::PeerVote { tx, sender, .. }) =
        task;
    check_fast_transfer_signature(chain, tx, sender)
}

pub(super) fn task_tx(task: &VerifyTask) -> &Transaction {
    match task {
        VerifyTask::ClientFastPay { tx, .. } | VerifyTask::PeerVote { tx, .. } => tx,
    }
}

/// Evaluates compact zero-range-proof commitment bindings (`IFR-11`):
/// - Returns `None` only for `FastTransfer` carrying a non-empty 672-byte `BulletproofRange64`.
/// - Returns `Some(Ok(()))` when `bp_bytes.is_empty()` and `value_commitment` matches the exact
///   plaintext commitment rule (`plaintext_fast_transfer_commitment` or
///   `plain_wire_value_commitment`), skipping `BulletproofRange64` EC IPA verification.
/// - Fails closed (`Some(Err(..))`) on any forged commitment or unexpected proof payload.
pub(super) fn task_plaintext_commitment_verdict(task: &VerifyTask) -> Option<Verdict> {
    let tx = task_tx(task);
    let (vc_bytes, bp_bytes) = task_commitment_and_proof(task);
    match &tx.kind {
        TransactionKind::FastTransfer {
            from,
            amount,
            fee,
            nonce,
            commitment,
            ..
        } => {
            if !bp_bytes.is_empty() {
                return None;
            }
            if amount.checked_add(*fee).is_none() {
                return Some(Err(PaymentRejection::AmountOverflow));
            }
            let (expected_vc, expected_commit) =
                xcr_consensus::plaintext_fast_transfer_commitment(from, *nonce, *amount);
            if *vc_bytes == expected_vc && *commitment == expected_commit {
                Some(Ok(()))
            } else {
                Some(Err(PaymentRejection::CommitmentMismatch))
            }
        }
        TransactionKind::BatchFastTransfer { fee, .. }
        | TransactionKind::DirectStealthTransfer { fee, .. } => {
            if !bp_bytes.is_empty() {
                return Some(Err(PaymentRejection::InvalidBulletproof));
            }
            let Some(sum) = tx.checked_output_sum() else {
                return Some(Err(PaymentRejection::AmountOverflow));
            };
            if sum.checked_add(*fee).is_none() {
                return Some(Err(PaymentRejection::AmountOverflow));
            }
            if *vc_bytes == xcr_consensus::plain_wire_value_commitment(&tx.id) {
                Some(Ok(()))
            } else {
                Some(Err(PaymentRejection::CommitmentMismatch))
            }
        }
        _ => Some(Err(PaymentRejection::NotFastTransfer)),
    }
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
