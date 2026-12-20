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

//! PoNC recursive ZK-fold scratchpad context hash and work evaluation (`execute_zk_fold_vm`),
//! real Suite-`0x02` Goldilocks + RPO-256 DEEP-ALI/FRI STARK batch proofs ([`ZkFoldBatchProof`]
//! backed by [`xcr_stark_circuits::ZkFoldBatchAir`]), state-proof verifier traits
//! ([`ZkStateVerifier`]), and `W-02` `PoUSW` (Proof-of-Useful-STARK-Work) genesis hooks.
//!
//! **Security note:** The 8-round SHA-256 fold in [`execute_zk_fold_from_context`] and
//! [`execute_zk_fold_vm`] is a work-binding hash, NOT a zero-knowledge proof. `EpochShareDag`
//! unconditionally rejects `WorkProof::RecursiveZkState` shares unless a real [`ZkStateVerifier`]
//! validates `(epoch, state_root, verified_tx_count, proof_digest)` against a full-trace
//! Suite-`0x02` STARK proof covering ALL `1..=10_000` steps algebraically (zero spot-checking).

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;
use xcr_crypto::{SHA256_IV, domain_hash, sha256, sha256_compress_words};
use xcr_primitives::{Address, EpochId, Hash32};
use xcr_stark::field::Fp;
use xcr_stark::rpo;
use xcr_stark::rpo_merkle::{digest_from_bytes, digest_to_bytes};
use xcr_stark_circuits::{
    DOMAIN_ZK_FOLD_TX_STEP, MAX_ZK_FOLD_STARK_PROOF_BYTES, MAX_ZK_FOLD_STARK_STEPS,
    ZkFoldBatchStatement, prove_zk_fold_batch_stark, rpo_digest_from_hash32,
    rpo_zk_fold_final_state, rpo_zk_tx_batch_root, verify_zk_fold_batch_stark,
};

/// Pre-hashes the epoch-fixed ZK folding context (`epoch`, `epoch_seed`, `author`, `state_root`,
/// `verified_tx_count`) into a 32-byte seed passed to GPU (`wgpu` / headless OpenCL) workgroups.
pub fn zk_fold_context_hash(
    epoch: EpochId,
    epoch_seed: &Hash32,
    author: &Address,
    state_root: &Hash32,
    verified_tx_count: u32,
    signal_bits: u32,
) -> Hash32 {
    domain_hash(
        "XCR.PONC.ZK_FOLD_CTX.V3",
        &[
            &epoch.0.to_le_bytes(),
            epoch_seed.as_bytes(),
            author.as_bytes(),
            state_root.as_bytes(),
            &verified_tx_count.to_le_bytes(),
            &signal_bits.to_le_bytes(),
        ],
    )
}

/// Executes the **legacy placeholder** 8-round single-block RFC 6234 SHA-256 folding function.
///
/// **WARNING:** This is **NOT** a zero-knowledge proof of state execution; it only binds
/// `(context_hash, zk_nonce)` into a digest for deterministic work weighting and freeze-pin
/// compatibility. `EpochShareDag` requires an installed [`ZkStateVerifier`] before accepting any
/// `WorkProof::RecursiveZkState` share.
///
/// Bit-identical across pure `std` Rust (`xcr-ponc`), headless Linux OpenCL (`xcr-gpu-sys`),
/// and consumer desktop `wgpu` WGSL compute shaders (`xcr-desktop`):
/// - Round `0` hashes the 40-byte (`320`-bit) message `context_hash[0..32] || zk_nonce.to_be_bytes()`.
/// - Rounds `1..8` recursively hash the 36-byte (`288`-bit) message `prev_digest[0..32] || r.to_be_bytes()`.
#[inline]
pub fn execute_zk_fold_from_context(context_hash: &Hash32, zk_nonce: u64) -> Hash32 {
    let ctx_bytes = context_hash.as_bytes();
    let mut w = [0u32; 16];
    for (dst, chunk) in w[..8].iter_mut().zip(ctx_bytes.as_chunks::<4>().0.iter()) {
        *dst = u32::from_be_bytes(*chunk);
    }
    w[8] = (zk_nonce >> 32) as u32;
    w[9] = zk_nonce as u32;
    w[10] = 0x8000_0000;
    w[15] = 320; // 40 bytes * 8 bits

    let mut state = SHA256_IV;
    sha256_compress_words(&mut state, &mut w);

    for r in 1u32..8u32 {
        w[..8].copy_from_slice(&state);
        w[8] = r;
        w[9] = 0x8000_0000;
        w[10..15].fill(0);
        w[15] = 288; // 36 bytes * 8 bits
        state = SHA256_IV;
        sha256_compress_words(&mut state, &mut w);
    }

    let mut out = [0u8; 32];
    for (dst, &word) in out.as_chunks_mut::<4>().0.iter_mut().zip(state.iter()) {
        *dst = word.to_be_bytes();
    }
    Hash32::from_bytes(out)
}

/// Evaluates the **legacy placeholder** `RecursiveZkState` 8-round SHA-256 folding digest for a
/// given epoch context and `zk_nonce`. This is **NOT** a ZK proof; see [`ZkStateVerifier`].
pub fn execute_zk_fold_vm(
    epoch: EpochId,
    epoch_seed: &Hash32,
    author: &Address,
    state_root: &Hash32,
    verified_tx_count: u32,
    zk_nonce: u64,
    signal_bits: u32,
) -> Hash32 {
    let ctx = zk_fold_context_hash(
        epoch,
        epoch_seed,
        author,
        state_root,
        verified_tx_count,
        signal_bits,
    );
    execute_zk_fold_from_context(&ctx, zk_nonce)
}

/// Cryptographic verifier for `WorkProof::RecursiveZkState` epoch state proofs.
///
/// Without an installed verifier, `EpochShareDag` unconditionally rejects all
/// `RecursiveZkState` shares even when `allow_recursive_zk` is `true`, so the legacy 8-round
/// SHA-256 placeholder can never claim arbitrary `verified_tx_count` or `state_root`.
pub trait ZkStateVerifier: Send + Sync {
    /// Returns `true` iff `proof_digest` corresponds to a valid zero-knowledge proof attesting
    /// `verified_tx_count` verified transactions transitioning to `state_root` in `epoch`.
    fn verify_state_proof(
        &self,
        epoch: EpochId,
        state_root: &Hash32,
        verified_tx_count: u32,
        proof_digest: &Hash32,
    ) -> bool;
}

/// Explicit reject-all state-proof verifier for callers or tests that want `validate_work` to
/// reject every `RecursiveZkState` claim with [`crate::ShareError::InvalidZkProof`].
#[derive(Clone, Copy, Debug, Default)]
pub struct RejectAllZkStateVerifier;

impl ZkStateVerifier for RejectAllZkStateVerifier {
    fn verify_state_proof(
        &self,
        _epoch: EpochId,
        _state_root: &Hash32,
        _verified_tx_count: u32,
        _proof_digest: &Hash32,
    ) -> bool {
        false
    }
}

/// Maximum verified transaction count accepted per `RecursiveZkState` share by
/// [`CanonicalZkFoldVerifier`], matching [`MAX_ZK_FOLD_STARK_STEPS`] and the `10_000`-tx
/// saturation cap in [`crate::canonical_zk_share_weight`].
pub const MAX_ZK_VERIFIED_TX_COUNT: u32 = MAX_ZK_FOLD_STARK_STEPS;

/// Exact count of canonical statement endpoint commitments stored in
/// [`ZkFoldBatchProof::step_commitments`] (`[tx_batch_root, new_state_root]`).
pub const MAX_ZK_STEP_COMMITMENTS: usize = 2;

/// Maximum byte size permitted for [`ZkFoldBatchProof::proof_bytes`] (`256 KiB`), matching
/// [`MAX_ZK_FOLD_STARK_PROOF_BYTES`] for Suite-`0x02` DEEP-ALI/FRI STARK envelopes.
pub const MAX_ZK_FOLD_PROOF_BYTES: usize = MAX_ZK_FOLD_STARK_PROOF_BYTES;

const ZK_FOLD_CTX_TAG: &str = "XCR.PONC.ZK_FOLD_CTX.V3";
const ZK_FOLD_TRANSCRIPT_SUBTAG: &[u8] = b"ZK_FOLD_TRANSCRIPT_V1";

/// Minimum leading-zero bits required on a `RecursiveZkState` `proof_digest` scaled to
/// `verified_tx_count`:
///
/// `MIN_ZK_ZERO_BITS + floor(log2(verified_tx_count)) / 2`
///
/// - `1..=3` txs: `6` bits
/// - `16..=63` txs: `8` bits
/// - `256..=1_023` txs: `10` bits
/// - `4_096..=10_000` txs: `12` bits
///
/// Prevents unbacked high-`verified_tx_count` claims from passing at the minimal `6`-bit floor.
#[inline]
pub const fn min_zk_zero_bits_for_tx_count(verified_tx_count: u32) -> u32 {
    if verified_tx_count <= 1 {
        return crate::share::MIN_ZK_ZERO_BITS;
    }
    let clamped = if verified_tx_count > MAX_ZK_VERIFIED_TX_COUNT {
        MAX_ZK_VERIFIED_TX_COUNT
    } else {
        verified_tx_count
    };
    let log2 = 31 - clamped.leading_zeros();
    let scaled = crate::share::MIN_ZK_ZERO_BITS.saturating_add(log2 / 2);
    if scaled > crate::share::MAX_ZK_ZERO_BITS {
        crate::share::MAX_ZK_ZERO_BITS
    } else {
        scaled
    }
}

/// Domain tag binding a real verified STARK state-transition proof commitment to
/// `(epoch, prev_state_root, new_state_root, verified_tx_count, epoch_seed, stark_proof_digest)`.
pub const ZK_STATE_PROOF_COMMITMENT_DOMAIN: &str = "XCR.PONC.ZK_STATE_PROOF_COMMIT.V1";

/// Computes the canonical non-zero cryptographic commitment tying a verified STARK / recursive
/// fold state-transition proof to `(epoch, prev_state_root, new_state_root, verified_tx_count,
/// epoch_seed, stark_proof_digest)`.
pub fn zk_state_proof_commitment(
    epoch: EpochId,
    prev_state_root: &Hash32,
    new_state_root: &Hash32,
    verified_tx_count: u32,
    epoch_seed: &Hash32,
    stark_proof_digest: &Hash32,
) -> Hash32 {
    domain_hash(
        ZK_STATE_PROOF_COMMITMENT_DOMAIN,
        &[
            &epoch.0.to_le_bytes(),
            prev_state_root.as_bytes(),
            new_state_root.as_bytes(),
            &verified_tx_count.to_le_bytes(),
            epoch_seed.as_bytes(),
            stark_proof_digest.as_bytes(),
        ],
    )
}

/// Computes the canonical epoch-bound RPO-256 transaction-batch root committed by
/// [`ZkFoldBatchProof::tx_batch_root`] and verified inside [`xcr_stark_circuits::ZkFoldBatchAir`].
///
/// Returns [`Hash32::ZERO`] if `epoch_seed` is zero, `tx_digests` is empty,
/// `tx_digests.len() > MAX_ZK_VERIFIED_TX_COUNT`, or any transaction digest is [`Hash32::ZERO`].
pub fn compute_zk_tx_batch_root_for_epoch(
    epoch: EpochId,
    epoch_seed: &Hash32,
    tx_digests: &[Hash32],
) -> Hash32 {
    if *epoch_seed == Hash32::ZERO
        || tx_digests.is_empty()
        || tx_digests.len() > MAX_ZK_VERIFIED_TX_COUNT as usize
        || tx_digests.contains(&Hash32::ZERO)
    {
        return Hash32::ZERO;
    }
    rpo_zk_tx_batch_root(epoch.0, epoch_seed, tx_digests)
        .map(|d| Hash32::from_bytes(digest_to_bytes(&d)))
        .unwrap_or(Hash32::ZERO)
}

/// Computes the canonical epoch-bound RPO-256 final folded state root committed by
/// [`ZkFoldBatchProof::new_state_root`] and proven algebraically across all steps by
/// [`xcr_stark_circuits::ZkFoldBatchAir`].
///
/// Returns [`Hash32::ZERO`] if `epoch_seed` or `prev_state_root` is zero, `tx_digests` is empty,
/// `tx_digests.len() > MAX_ZK_VERIFIED_TX_COUNT`, or any transaction digest is [`Hash32::ZERO`].
pub fn compute_zk_fold_final_state_for_epoch(
    epoch: EpochId,
    epoch_seed: &Hash32,
    prev_state_root: &Hash32,
    tx_digests: &[Hash32],
) -> Hash32 {
    if *epoch_seed == Hash32::ZERO
        || *prev_state_root == Hash32::ZERO
        || tx_digests.is_empty()
        || tx_digests.len() > MAX_ZK_VERIFIED_TX_COUNT as usize
        || tx_digests.contains(&Hash32::ZERO)
    {
        return Hash32::ZERO;
    }
    rpo_zk_fold_final_state(epoch.0, epoch_seed, prev_state_root, tx_digests)
        .map(|d| Hash32::from_bytes(digest_to_bytes(&d)))
        .unwrap_or(Hash32::ZERO)
}

/// Computes a deterministic epoch-independent RPO-256 batch accumulator digest over `tx_digests`.
///
/// For the exact epoch- and seed-bound batch root committed inside [`ZkFoldBatchProof`], use
/// [`compute_zk_tx_batch_root_for_epoch`]. Returns [`Hash32::ZERO`] if `tx_digests` is empty,
/// exceeds [`MAX_ZK_VERIFIED_TX_COUNT`], or contains [`Hash32::ZERO`].
pub fn compute_zk_tx_batch_root(tx_digests: &[Hash32]) -> Hash32 {
    if tx_digests.is_empty()
        || tx_digests.len() > MAX_ZK_VERIFIED_TX_COUNT as usize
        || tx_digests.contains(&Hash32::ZERO)
    {
        return Hash32::ZERO;
    }
    let dom = Fp::new(DOMAIN_ZK_FOLD_TX_STEP);
    let mut acc = [
        Fp::new(tx_digests.len() as u64),
        Fp::ZERO,
        Fp::ZERO,
        Fp::ZERO,
    ];
    for tx in tx_digests {
        let tx_rpo = rpo_digest_from_hash32(tx);
        acc = rpo::merge_in_domain(&acc, &tx_rpo, dom);
    }
    Hash32::from_bytes(digest_to_bytes(&acc))
}

/// Cryptographic full-trace Suite-`0x02` Goldilocks + RPO-256 DEEP-ALI/FRI STARK batch execution
/// proof attesting that ALL `verified_tx_count` (`1..=10_000`) non-zero transactions committed by
/// `tx_batch_root` algebraically folded `prev_state_root` into `new_state_root` in `epoch` under
/// `epoch_seed` (via [`xcr_stark_circuits::ZkFoldBatchAir`], zero probabilistic spot-checking).
///
/// Verification checks:
/// 1. Non-zero distinct public inputs, `1 <= verified_tx_count <= MAX_ZK_VERIFIED_TX_COUNT`,
///    canonical Goldilocks limb encoding for `tx_batch_root` and `new_state_root`, exact
///    `step_commitments == [tx_batch_root, new_state_root]`, and proof length within
///    [`MAX_ZK_FOLD_PROOF_BYTES`].
/// 2. Full Suite-`0x02` ([`xcr_stark::PROOF_SUITE_GOLDILOCKS_SHA3_384_V1`]) DEEP-ALI + FRI STARK
///    verification via [`verify_zk_fold_batch_stark`] constraining all `verified_tx_count` steps
///    across both lockstep RPO-256 sponges (`>= 107`-bit Johnson-regime soundness up to 10,000
///    steps, `>= 109` bits for typical batches, and `128`-bit quantum BHT collision resistance).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZkFoldBatchProof {
    pub epoch: EpochId,
    pub epoch_seed: Hash32,
    pub prev_state_root: Hash32,
    pub tx_batch_root: Hash32,
    pub new_state_root: Hash32,
    pub verified_tx_count: u32,
    /// Canonical endpoint commitments `[tx_batch_root, new_state_root]`.
    pub step_commitments: Vec<Hash32>,
    /// Canonical Suite-`0x02` Goldilocks + RPO-256 + SHA3-384 STARK `ProofEnvelope` bytes.
    pub proof_bytes: Vec<u8>,
}

impl ZkFoldBatchProof {
    /// Executes the full dual-sponge RPO-256 lockstep trace over ALL `tx_digests` from
    /// `prev_state_root` and generates a real Suite-`0x02` DEEP-ALI/FRI STARK proof via
    /// [`prove_zk_fold_batch_stark`].
    ///
    /// Returns `None` if `epoch_seed == Hash32::ZERO`, `prev_state_root == Hash32::ZERO`,
    /// `tx_digests` is empty, `tx_digests.len() > MAX_ZK_VERIFIED_TX_COUNT`, any transaction
    /// digest is [`Hash32::ZERO`], or STARK proving fails.
    pub fn prove(
        epoch: EpochId,
        epoch_seed: Hash32,
        prev_state_root: Hash32,
        tx_digests: &[Hash32],
    ) -> Option<Self> {
        if epoch_seed == Hash32::ZERO
            || prev_state_root == Hash32::ZERO
            || tx_digests.is_empty()
            || tx_digests.len() > MAX_ZK_VERIFIED_TX_COUNT as usize
            || tx_digests.contains(&Hash32::ZERO)
        {
            return None;
        }
        let (stmt, proof_bytes) =
            prove_zk_fold_batch_stark(epoch.0, &epoch_seed, &prev_state_root, tx_digests)?;
        if proof_bytes.is_empty() || proof_bytes.len() > MAX_ZK_FOLD_PROOF_BYTES {
            return None;
        }
        let tx_batch_root = Hash32::from_bytes(digest_to_bytes(&stmt.tx_batch_root));
        let new_state_root = Hash32::from_bytes(digest_to_bytes(&stmt.new_state));
        if tx_batch_root == Hash32::ZERO
            || new_state_root == Hash32::ZERO
            || new_state_root == prev_state_root
        {
            return None;
        }
        let step_commitments = vec![tx_batch_root, new_state_root];
        Some(Self {
            epoch,
            epoch_seed,
            prev_state_root,
            tx_batch_root,
            new_state_root,
            verified_tx_count: stmt.verified_tx_count,
            step_commitments,
            proof_bytes,
        })
    }

    /// Reconstructs the canonical Goldilocks [`ZkFoldBatchStatement`] for this proof, returning
    /// `None` if either `tx_batch_root` or `new_state_root` contains non-canonical Goldilocks
    /// limbs `>= P` or structural invariants fail.
    #[must_use]
    pub fn statement(&self) -> Option<ZkFoldBatchStatement> {
        if self.epoch_seed == Hash32::ZERO
            || self.prev_state_root == Hash32::ZERO
            || self.tx_batch_root == Hash32::ZERO
            || self.new_state_root == Hash32::ZERO
            || self.prev_state_root == self.new_state_root
            || self.verified_tx_count == 0
            || self.verified_tx_count > MAX_ZK_VERIFIED_TX_COUNT
        {
            return None;
        }
        let tx_batch_root = digest_from_bytes(self.tx_batch_root.as_bytes())?;
        let new_state = digest_from_bytes(self.new_state_root.as_bytes())?;
        let stmt = ZkFoldBatchStatement {
            epoch: self.epoch.0,
            epoch_seed: self.epoch_seed,
            prev_state_root: self.prev_state_root,
            tx_batch_root,
            new_state,
            verified_tx_count: self.verified_tx_count,
        };
        stmt.check_invariants().then_some(stmt)
    }

    /// Cryptographically verifies the full Suite-`0x02` Goldilocks + RPO-256 DEEP-ALI/FRI STARK
    /// across ALL `verified_tx_count` steps without trusting any prover claim.
    pub fn verify(&self) -> bool {
        if self.proof_bytes.is_empty()
            || self.proof_bytes.len() > MAX_ZK_FOLD_PROOF_BYTES
            || self.step_commitments.len() != MAX_ZK_STEP_COMMITMENTS
            || self.step_commitments[0] != self.tx_batch_root
            || self.step_commitments[1] != self.new_state_root
        {
            return false;
        }
        let Some(stmt) = self.statement() else {
            return false;
        };
        verify_zk_fold_batch_stark(&stmt, &self.proof_bytes)
    }

    /// Canonical digest over the entire execution transcript (`tx_batch_root`, `step_commitments`,
    /// `proof_bytes`), used as `stark_proof_digest` inside [`zk_state_proof_commitment`].
    pub fn transcript_digest(&self) -> Hash32 {
        let mut ckpt_bytes = Vec::with_capacity(self.step_commitments.len().saturating_mul(32));
        for c in &self.step_commitments {
            ckpt_bytes.extend_from_slice(c.as_bytes());
        }
        let proof_hash = sha256(&self.proof_bytes);
        domain_hash(
            ZK_FOLD_CTX_TAG,
            &[
                ZK_FOLD_TRANSCRIPT_SUBTAG,
                &self.epoch.0.to_le_bytes(),
                self.epoch_seed.as_bytes(),
                self.prev_state_root.as_bytes(),
                self.tx_batch_root.as_bytes(),
                self.new_state_root.as_bytes(),
                &self.verified_tx_count.to_le_bytes(),
                &ckpt_bytes,
                &proof_hash,
            ],
        )
    }

    /// Canonical [`zk_state_proof_commitment`] binding this verified batch proof.
    pub fn commitment(&self) -> Hash32 {
        let transcript = self.transcript_digest();
        zk_state_proof_commitment(
            self.epoch,
            &self.prev_state_root,
            &self.new_state_root,
            self.verified_tx_count,
            &self.epoch_seed,
            &transcript,
        )
    }
}

/// Complete cryptographic share proof pairing a verified [`ZkFoldBatchProof`] with a specific
/// prover's mined `execute_zk_fold_vm` work binding (`proof_digest`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZkFoldShareProof {
    pub batch_proof: ZkFoldBatchProof,
    pub worker: Address,
    pub zk_nonce: u64,
    pub signal_bits: u32,
    pub proof_digest: Hash32,
}

impl ZkFoldShareProof {
    /// Verifies `batch_proof` and mines a valid `zk_nonce` meeting
    /// `min_zk_zero_bits.max(min_zk_zero_bits_for_tx_count(batch_proof.verified_tx_count))`.
    pub fn prove_and_mine(
        batch_proof: ZkFoldBatchProof,
        worker: Address,
        signal_bits: u32,
        min_zk_zero_bits: u32,
    ) -> Option<Self> {
        if !batch_proof.verify() {
            return None;
        }
        let required =
            min_zk_zero_bits.max(min_zk_zero_bits_for_tx_count(batch_proof.verified_tx_count));
        let ctx = zk_fold_context_hash(
            batch_proof.epoch,
            &batch_proof.epoch_seed,
            &worker,
            &batch_proof.new_state_root,
            batch_proof.verified_tx_count,
            signal_bits,
        );
        let mut zk_nonce = 0u64;
        loop {
            let proof_digest = execute_zk_fold_from_context(&ctx, zk_nonce);
            if proof_digest.leading_zeros() >= required {
                return Some(Self {
                    batch_proof,
                    worker,
                    zk_nonce,
                    signal_bits,
                    proof_digest,
                });
            }
            zk_nonce = zk_nonce.wrapping_add(1);
        }
    }

    /// Verifies the underlying [`ZkFoldBatchProof`], recomputes `execute_zk_fold_vm` ==
    /// `self.proof_digest`, and enforces `verified_tx_count`-scaled minimum work difficulty.
    pub fn verify(&self, min_zk_zero_bits: u32) -> bool {
        if !self.batch_proof.verify() {
            return false;
        }
        let required = min_zk_zero_bits.max(min_zk_zero_bits_for_tx_count(
            self.batch_proof.verified_tx_count,
        ));
        if self.proof_digest == Hash32::ZERO || self.proof_digest.leading_zeros() < required {
            return false;
        }
        let expected = execute_zk_fold_vm(
            self.batch_proof.epoch,
            &self.batch_proof.epoch_seed,
            &self.worker,
            &self.batch_proof.new_state_root,
            self.batch_proof.verified_tx_count,
            self.zk_nonce,
            self.signal_bits,
        );
        self.proof_digest == expected
    }
}

/// Canonical genesis [`ZkStateVerifier`] installed by [`crate::EpochShareDag::new`].
///
/// Performs real cryptographic verification against:
/// 1. Registered [`ZkFoldShareProof`]s (verifying the full Suite-`0x02` Goldilocks + RPO-256
///    DEEP-ALI/FRI STARK [`ZkFoldBatchProof`], `execute_zk_fold_vm` digest match, and
///    `verified_tx_count`-scaled work difficulty).
/// 2. A registered [`ZkFoldBatchProof`] (re-verifying the full Suite-`0x02` STARK proof,
///    recomputing and matching `verified_proof_commitment == batch_proof.commitment()`, matching
///    `epoch`, `state_root`, `verified_tx_count`, and tx-scaled work difficulty).
/// 3. An exact pinned `verified_proof_commitment` via [`Self::with_proof_commitment`] (strictly
///    verifying `*proof_digest == commitment` + tx-scaled work difficulty), or an externally
///    verified STARK transition via [`Self::with_verified_transition`] (recomputing and verifying
///    `zk_state_proof_commitment` + non-zero distinct roots + tx-scaled work difficulty).
///
/// Fails closed on any unbacked placeholder share (`Self::new()` without a registered real proof
/// rejects forged 20 µs shares while accepting real proofs via [`Self::register_batch_proof`],
/// [`Self::register_verified_batch_proof`], [`Self::register_share_proof`],
/// [`Self::from_batch_proof`], or [`Self::from_share_proof`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CanonicalZkFoldVerifier {
    /// Authoritative epoch state root that `state_root` MUST match when set.
    pub expected_state_root: Option<Hash32>,
    /// Non-zero cryptographic proof commitment (`proof_digest` for exact-digest pins, or
    /// `zk_state_proof_commitment(...)` for batch/transition bindings).
    pub verified_proof_commitment: Option<Hash32>,
    /// Optional pinned epoch that `epoch` must match when set.
    pub expected_epoch: Option<EpochId>,
    /// Optional pinned epoch seed that every batch/transition proof's `epoch_seed` MUST match
    /// when set (prevents future-epoch precomputation replay).
    pub expected_epoch_seed: Option<Hash32>,
    /// Optional pinned previous ledger state root that every batch/transition proof's
    /// `prev_state_root` MUST match when set.
    pub expected_prev_state_root: Option<Hash32>,
    /// Optional pinned transaction batch root that every batch proof's `tx_batch_root` MUST match
    /// when set.
    pub expected_tx_batch_root: Option<Hash32>,
    /// Optional pinned transaction count that `verified_tx_count` must match when set.
    pub expected_tx_count: Option<u32>,
    /// Verified cryptographic batch execution proof bound to this verifier.
    verified_batch_proof: Option<ZkFoldBatchProof>,
    /// Additional verified cryptographic batch execution proofs keyed by
    /// `(epoch, new_state_root, verified_tx_count) -> (proof, commitment)` so a single epoch seal
    /// may deterministically verify multiple distinct ZK batch proofs (`P-C09`).
    verified_batch_proofs: BTreeMap<(EpochId, Hash32, u32), (ZkFoldBatchProof, Hash32)>,
    /// Verified cryptographic share proofs indexed by their exact `proof_digest`.
    verified_share_proofs: BTreeMap<Hash32, ZkFoldShareProof>,
    /// External STARK transition inputs `(prev_state_root, epoch_seed, stark_proof_digest)`
    /// retained so `verify_state_proof` recomputes and verifies `verified_proof_commitment`.
    transition_binding: Option<(Hash32, Hash32, Hash32)>,
}

impl CanonicalZkFoldVerifier {
    /// Constructs a real verifier ready to register and verify cryptographic [`ZkFoldBatchProof`]
    /// and [`ZkFoldShareProof`] objects (failing closed on unbacked placeholder shares).
    pub const fn new() -> Self {
        Self {
            expected_state_root: None,
            verified_proof_commitment: None,
            expected_epoch: None,
            expected_epoch_seed: None,
            expected_prev_state_root: None,
            expected_tx_batch_root: None,
            expected_tx_count: None,
            verified_batch_proof: None,
            verified_batch_proofs: BTreeMap::new(),
            verified_share_proofs: BTreeMap::new(),
            transition_binding: None,
        }
    }

    /// Pins the authoritative `expected_epoch` that every proof MUST match.
    pub const fn with_expected_epoch(mut self, expected_epoch: EpochId) -> Self {
        self.expected_epoch = Some(expected_epoch);
        self
    }

    /// Pins the authoritative `expected_epoch_seed` that every batch/transition proof MUST match.
    pub const fn with_expected_epoch_seed(mut self, expected_epoch_seed: Hash32) -> Self {
        self.expected_epoch_seed = Some(expected_epoch_seed);
        self
    }

    /// Pins the authoritative `expected_prev_state_root` that every batch/transition proof MUST
    /// match.
    pub const fn with_expected_prev_state_root(mut self, expected_prev_state_root: Hash32) -> Self {
        self.expected_prev_state_root = Some(expected_prev_state_root);
        self
    }

    /// Pins the authoritative `expected_tx_batch_root` that every batch proof MUST match.
    pub const fn with_expected_tx_batch_root(mut self, expected_tx_batch_root: Hash32) -> Self {
        self.expected_tx_batch_root = Some(expected_tx_batch_root);
        self
    }

    #[inline]
    fn matches_pinned_batch_context(&self, proof: &ZkFoldBatchProof) -> bool {
        if let Some(ep) = self.expected_epoch
            && ep != proof.epoch
        {
            return false;
        }
        if let Some(seed) = self.expected_epoch_seed
            && (seed == Hash32::ZERO || seed != proof.epoch_seed)
        {
            return false;
        }
        if let Some(prev_root) = self.expected_prev_state_root
            && (prev_root == Hash32::ZERO || prev_root != proof.prev_state_root)
        {
            return false;
        }
        if let Some(tx_root) = self.expected_tx_batch_root
            && (tx_root == Hash32::ZERO || tx_root != proof.tx_batch_root)
        {
            return false;
        }
        true
    }

    /// Verifies a [`ZkFoldBatchProof`] cryptographically without mutating verifier state.
    #[inline]
    pub fn verify_batch_proof(proof: &ZkFoldBatchProof) -> bool {
        proof.verify()
    }

    /// Verifies a [`ZkFoldShareProof`] cryptographically against `min_zk_zero_bits`.
    #[inline]
    pub fn verify_share_proof(proof: &ZkFoldShareProof, min_zk_zero_bits: u32) -> bool {
        proof.verify(min_zk_zero_bits)
    }

    /// Constructs a verifier cryptographically bound to a verified [`ZkFoldBatchProof`].
    /// Returns `None` if `proof.verify()` fails.
    pub fn from_batch_proof(proof: ZkFoldBatchProof) -> Option<Self> {
        if !proof.verify() {
            return None;
        }
        let commitment = proof.commitment();
        let expected_state_root = Some(proof.new_state_root);
        let expected_epoch = Some(proof.epoch);
        let expected_epoch_seed = Some(proof.epoch_seed);
        let expected_prev_state_root = Some(proof.prev_state_root);
        let expected_tx_batch_root = Some(proof.tx_batch_root);
        let expected_tx_count = Some(proof.verified_tx_count);
        Some(Self {
            expected_state_root,
            verified_proof_commitment: Some(commitment),
            expected_epoch,
            expected_epoch_seed,
            expected_prev_state_root,
            expected_tx_batch_root,
            expected_tx_count,
            verified_batch_proof: Some(proof),
            verified_batch_proofs: BTreeMap::new(),
            verified_share_proofs: BTreeMap::new(),
            transition_binding: None,
        })
    }

    /// Constructs a verifier cryptographically bound to a verified [`ZkFoldShareProof`].
    /// Returns `None` if `proof.verify(MIN_ZK_ZERO_BITS)` fails.
    pub fn from_share_proof(proof: ZkFoldShareProof) -> Option<Self> {
        if !proof.verify(crate::share::MIN_ZK_ZERO_BITS) {
            return None;
        }
        let commitment = proof.proof_digest;
        let expected_state_root = Some(proof.batch_proof.new_state_root);
        let expected_epoch = Some(proof.batch_proof.epoch);
        let expected_epoch_seed = Some(proof.batch_proof.epoch_seed);
        let expected_prev_state_root = Some(proof.batch_proof.prev_state_root);
        let expected_tx_batch_root = Some(proof.batch_proof.tx_batch_root);
        let expected_tx_count = Some(proof.batch_proof.verified_tx_count);
        let mut share_proofs = BTreeMap::new();
        share_proofs.insert(commitment, proof);
        Some(Self {
            expected_state_root,
            verified_proof_commitment: Some(commitment),
            expected_epoch,
            expected_epoch_seed,
            expected_prev_state_root,
            expected_tx_batch_root,
            expected_tx_count,
            verified_batch_proof: None,
            verified_batch_proofs: BTreeMap::new(),
            verified_share_proofs: share_proofs,
            transition_binding: None,
        })
    }

    /// Cryptographically verifies and registers `proof` on this verifier instance.
    /// Returns `false` without mutating state if `proof.verify()` fails or conflicts with pinned
    /// epoch/epoch_seed/prev_state_root/tx_batch_root/state_root/tx_count constraints.
    pub fn register_batch_proof(&mut self, proof: ZkFoldBatchProof) -> bool {
        if !self.matches_pinned_batch_context(&proof) {
            return false;
        }
        if let Some(root) = self.expected_state_root
            && (root == Hash32::ZERO || root != proof.new_state_root)
        {
            return false;
        }
        if let Some(txs) = self.expected_tx_count
            && txs != proof.verified_tx_count
        {
            return false;
        }
        if !proof.verify() {
            return false;
        }
        let commitment = proof.commitment();
        self.expected_epoch = Some(proof.epoch);
        self.expected_epoch_seed = Some(proof.epoch_seed);
        self.expected_prev_state_root = Some(proof.prev_state_root);
        self.expected_tx_batch_root = Some(proof.tx_batch_root);
        self.expected_state_root = Some(proof.new_state_root);
        self.expected_tx_count = Some(proof.verified_tx_count);
        self.verified_proof_commitment = Some(commitment);
        self.verified_batch_proof = Some(proof);
        self.transition_binding = None;
        true
    }

    /// Cryptographically verifies and registers a [`ZkFoldBatchProof`] into the multi-proof
    /// verifier map without overwriting previously registered distinct batch proofs (`P-C09`).
    ///
    /// Enforces `expected_epoch`, `expected_epoch_seed`, `expected_prev_state_root`,
    /// `expected_tx_batch_root`, `expected_state_root`, and `expected_tx_count` when pinned on
    /// `self` and rejects invalid proofs without mutating state.
    pub fn register_verified_batch_proof(&mut self, proof: ZkFoldBatchProof) -> bool {
        if !self.matches_pinned_batch_context(&proof) {
            return false;
        }
        if let Some(root) = self.expected_state_root
            && (root == Hash32::ZERO || root != proof.new_state_root)
        {
            return false;
        }
        if let Some(txs) = self.expected_tx_count
            && txs != proof.verified_tx_count
        {
            return false;
        }
        if !proof.verify() {
            return false;
        }
        let commitment = proof.commitment();
        if commitment == Hash32::ZERO {
            return false;
        }
        let key = (proof.epoch, proof.new_state_root, proof.verified_tx_count);
        self.verified_batch_proofs.insert(key, (proof, commitment));
        true
    }

    /// Cryptographically verifies and registers a [`ZkFoldShareProof`] on this verifier instance.
    /// Returns `false` without mutating state if verification fails or conflicts with pinned fields.
    pub fn register_share_proof(&mut self, proof: ZkFoldShareProof) -> bool {
        if !self.matches_pinned_batch_context(&proof.batch_proof) {
            return false;
        }
        if let Some(root) = self.expected_state_root
            && (root == Hash32::ZERO || root != proof.batch_proof.new_state_root)
        {
            return false;
        }
        if let Some(txs) = self.expected_tx_count
            && txs != proof.batch_proof.verified_tx_count
        {
            return false;
        }
        if !proof.verify(crate::share::MIN_ZK_ZERO_BITS) {
            return false;
        }
        self.verified_share_proofs.insert(proof.proof_digest, proof);
        true
    }

    /// Constructs a verifier pinned to an authoritative `expected_state_root`.
    /// Remains fail-closed until a matching non-zero `proof_digest` commitment is attached via
    /// [`Self::with_proof_commitment`] or a real [`ZkFoldBatchProof`] is registered.
    pub const fn with_expected_state_root(expected_state_root: Hash32) -> Self {
        Self {
            expected_state_root: Some(expected_state_root),
            verified_proof_commitment: None,
            expected_epoch: None,
            expected_epoch_seed: None,
            expected_prev_state_root: None,
            expected_tx_batch_root: None,
            expected_tx_count: None,
            verified_batch_proof: None,
            verified_batch_proofs: BTreeMap::new(),
            verified_share_proofs: BTreeMap::new(),
            transition_binding: None,
        }
    }

    /// Pins an exact non-zero expected `proof_digest` commitment on this verifier.
    /// [`Self::verify_state_proof`] strictly requires `*proof_digest == commitment`.
    pub fn with_proof_commitment(mut self, commitment: Hash32) -> Self {
        self.verified_proof_commitment = Some(commitment);
        self.verified_batch_proof = None;
        self.transition_binding = None;
        self
    }

    /// Constructs a verifier cryptographically bound to an externally verified STARK state
    /// transition `(epoch, prev_state_root -> new_state_root, verified_tx_count, epoch_seed,
    /// stark_proof_digest)`.
    ///
    /// Returns a fail-closed verifier if any required input is zero, `prev_state_root ==
    /// new_state_root`, or `verified_tx_count` is outside `1..=MAX_ZK_VERIFIED_TX_COUNT`.
    pub fn with_verified_transition(
        epoch: EpochId,
        prev_state_root: Hash32,
        new_state_root: Hash32,
        verified_tx_count: u32,
        epoch_seed: Hash32,
        stark_proof_digest: Hash32,
    ) -> Self {
        if prev_state_root == Hash32::ZERO
            || new_state_root == Hash32::ZERO
            || prev_state_root == new_state_root
            || epoch_seed == Hash32::ZERO
            || stark_proof_digest == Hash32::ZERO
            || verified_tx_count == 0
            || verified_tx_count > MAX_ZK_VERIFIED_TX_COUNT
        {
            return Self::new();
        }
        let commitment = zk_state_proof_commitment(
            epoch,
            &prev_state_root,
            &new_state_root,
            verified_tx_count,
            &epoch_seed,
            &stark_proof_digest,
        );
        Self {
            expected_state_root: Some(new_state_root),
            verified_proof_commitment: Some(commitment),
            expected_epoch: Some(epoch),
            expected_epoch_seed: Some(epoch_seed),
            expected_prev_state_root: Some(prev_state_root),
            expected_tx_batch_root: None,
            expected_tx_count: Some(verified_tx_count),
            verified_batch_proof: None,
            verified_batch_proofs: BTreeMap::new(),
            verified_share_proofs: BTreeMap::new(),
            transition_binding: Some((prev_state_root, epoch_seed, stark_proof_digest)),
        }
    }
}

impl ZkStateVerifier for CanonicalZkFoldVerifier {
    fn verify_state_proof(
        &self,
        epoch: EpochId,
        state_root: &Hash32,
        verified_tx_count: u32,
        proof_digest: &Hash32,
    ) -> bool {
        if *state_root == Hash32::ZERO
            || *proof_digest == Hash32::ZERO
            || verified_tx_count == 0
            || verified_tx_count > MAX_ZK_VERIFIED_TX_COUNT
        {
            return false;
        }
        let required_zeros = min_zk_zero_bits_for_tx_count(verified_tx_count);
        if proof_digest.leading_zeros() < required_zeros {
            return false;
        }
        if let Some(expected_epoch) = self.expected_epoch
            && epoch != expected_epoch
        {
            return false;
        }
        if let Some(expected_txs) = self.expected_tx_count
            && verified_tx_count != expected_txs
        {
            return false;
        }
        if let Some(expected_root) = self.expected_state_root
            && (expected_root == Hash32::ZERO || *state_root != expected_root)
        {
            return false;
        }

        // 1. Registered cryptographic share proof (`ZkFoldShareProof`): verify full batch
        //    execution transcript + exact `execute_zk_fold_vm` digest match + pinned context.
        if let Some(share_proof) = self.verified_share_proofs.get(proof_digest) {
            return self.matches_pinned_batch_context(&share_proof.batch_proof)
                && share_proof.batch_proof.epoch == epoch
                && share_proof.batch_proof.new_state_root == *state_root
                && share_proof.batch_proof.verified_tx_count == verified_tx_count
                && share_proof.proof_digest == *proof_digest
                && share_proof.verify(crate::share::MIN_ZK_ZERO_BITS);
        }

        // 2. Registered cryptographic batch execution proof (`ZkFoldBatchProof`): verify full
        //    batch transcript + pinned context AND recompute `verified_proof_commitment == bp.commitment()`.
        if let Some(batch_proof) = &self.verified_batch_proof {
            let Some(commitment) = self.verified_proof_commitment else {
                return false;
            };
            if commitment == Hash32::ZERO
                || !self.matches_pinned_batch_context(batch_proof)
                || batch_proof.epoch != epoch
                || batch_proof.new_state_root != *state_root
                || batch_proof.verified_tx_count != verified_tx_count
                || !batch_proof.verify()
            {
                return false;
            }
            return batch_proof.commitment() == commitment;
        }

        // 2b. Registered multi-proof cryptographic batch execution proofs (`P-C09`):
        if let Some((batch_proof, commitment)) =
            self.verified_batch_proofs
                .get(&(epoch, *state_root, verified_tx_count))
        {
            return *commitment != Hash32::ZERO
                && self.matches_pinned_batch_context(batch_proof)
                && batch_proof.epoch == epoch
                && batch_proof.new_state_root == *state_root
                && batch_proof.verified_tx_count == verified_tx_count
                && batch_proof.verify()
                && batch_proof.commitment() == *commitment;
        }

        // 3. Pinned transition commitment or exact `proof_digest` commitment:
        let Some(expected_root) = self.expected_state_root else {
            return false;
        };
        let Some(commitment) = self.verified_proof_commitment else {
            return false;
        };
        if expected_root == Hash32::ZERO
            || *state_root != expected_root
            || commitment == Hash32::ZERO
        {
            return false;
        }
        if let Some((prev_root, epoch_seed, stark_digest)) = self.transition_binding {
            if prev_root == Hash32::ZERO
                || prev_root == *state_root
                || epoch_seed == Hash32::ZERO
                || stark_digest == Hash32::ZERO
            {
                return false;
            }
            if let Some(expected_seed) = self.expected_epoch_seed
                && (expected_seed == Hash32::ZERO || expected_seed != epoch_seed)
            {
                return false;
            }
            if let Some(expected_prev) = self.expected_prev_state_root
                && (expected_prev == Hash32::ZERO || expected_prev != prev_root)
            {
                return false;
            }
            if self.expected_tx_batch_root.is_some() {
                return false;
            }
            let recomputed = zk_state_proof_commitment(
                epoch,
                &prev_root,
                state_root,
                verified_tx_count,
                &epoch_seed,
                &stark_digest,
            );
            return commitment == recomputed;
        }

        // Direct `with_proof_commitment(commitment)` pin: fail closed if batch-only context pins
        // were set without a registered batch proof; otherwise strictly verify `proof_digest == commitment`.
        if self.expected_epoch_seed.is_some()
            || self.expected_prev_state_root.is_some()
            || self.expected_tx_batch_root.is_some()
        {
            return false;
        }
        *proof_digest == commitment
    }
}

/// Maximum share of epoch subsidy (`20%` = `2,000` bps) allocatable as a `PoUSW`
/// (Proof-of-Useful-STARK-Work) emission bonus (`W-02`). At least `80%` always stays unconditional
/// PoNC compute subsidy.
pub const MAX_POUSW_EMISSION_BONUS_BPS: u16 = 2_000;

/// Worker claim for a completed useful STARK verification job (`W-02` `PoUSW` genesis hook).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StarkJobClaim {
    pub job_id: Hash32,
    pub inputs_root: Hash32,
    pub suite_id: u8,
    pub proof_digest: Hash32,
    pub worker: Address,
}

/// Verifier interface for `W-02` `PoUSW` (Proof-of-Useful-STARK-Work) job claims.
///
/// Defaults to disabled/reject-all at genesis ([`DisabledZkJobVerifier`]) until Phase 2.
pub trait ZkJobVerifier: Send + Sync {
    /// Returns `true` iff `proof` cryptographically satisfies `claim`.
    fn verify_job(&self, claim: &StarkJobClaim, proof: &[u8]) -> bool;
}

/// Default genesis `PoUSW` verifier: rejects all STARK job claims until Phase 2 activation.
#[derive(Clone, Copy, Debug, Default)]
pub struct DisabledZkJobVerifier;

impl ZkJobVerifier for DisabledZkJobVerifier {
    fn verify_job(&self, _claim: &StarkJobClaim, _proof: &[u8]) -> bool {
        false
    }
}

/// Splits an epoch subsidy into `(pousw_bonus_bits, base_ponc_bits)`, clamping `bonus_bps` to
/// [`MAX_POUSW_EMISSION_BONUS_BPS`] (`<= 20%`) without `u128` overflow.
pub const fn split_pousw_emission_bonus(subsidy_bits: u128, bonus_bps: u16) -> (u128, u128) {
    let bps = if bonus_bps > MAX_POUSW_EMISSION_BONUS_BPS {
        MAX_POUSW_EMISSION_BONUS_BPS as u128
    } else {
        bonus_bps as u128
    };
    let bonus = (subsidy_bits / 10_000) * bps + ((subsidy_bits % 10_000) * bps) / 10_000;
    (bonus, subsidy_bits.saturating_sub(bonus))
}
