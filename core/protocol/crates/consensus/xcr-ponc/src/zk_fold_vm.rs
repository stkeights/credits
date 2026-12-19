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
//! real ZK state-proof verifier traits ([`ZkStateVerifier`]), and `W-02` `PoUSW`
//! (Proof-of-Useful-STARK-Work) genesis hooks.
//!
//! **Security note:** The 8-round SHA-256 fold in [`execute_zk_fold_from_context`] and
//! [`execute_zk_fold_vm`] is a **legacy placeholder / work-binding hash, NOT a zero-knowledge
//! proof**. `EpochShareDag` unconditionally rejects `WorkProof::RecursiveZkState` shares unless a
//! real [`ZkStateVerifier`] validates `(epoch, state_root, verified_tx_count, proof_digest)`.

use xcr_crypto::{SHA256_IV, domain_hash, sha256_compress_words};
use xcr_primitives::{Address, EpochId, Hash32};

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
/// [`CanonicalZkFoldVerifier`], matching the `10_000`-tx saturation cap in
/// [`crate::canonical_zk_share_weight`].
pub const MAX_ZK_VERIFIED_TX_COUNT: u32 = 10_000;

/// Domain tag binding a real verified STARK state-transition proof commitment to
/// `(epoch, prev_state_root, new_state_root, verified_tx_count, epoch_seed, stark_proof_digest)`.
pub const ZK_STATE_PROOF_COMMITMENT_DOMAIN: &str = "XCR.PONC.ZK_STATE_PROOF_COMMIT.V1";

/// Computes the canonical non-zero cryptographic commitment tying a verified STARK
/// state-transition proof to `(epoch, prev_state_root, new_state_root, verified_tx_count,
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

/// Default genesis [`ZkStateVerifier`] installed by [`crate::EpochShareDag::new`].
///
/// **Fail-closed by default (`[E-01]`):** [`Self::new`] leaves `expected_state_root` and
/// `verified_proof_commitment` unset (`None`) and unconditionally rejects all
/// `WorkProof::RecursiveZkState` shares so placeholder 8-round SHA-256 folds can NEVER be
/// accepted as valid ZK work on Mainnet or consensus sealing.
///
/// Shares are accepted ONLY when **both** an authoritative non-zero `expected_state_root` AND a
/// non-zero cryptographic `verified_proof_commitment` (produced from a real verified STARK
/// state-transition proof bound to `(prev_state_root, new_state_root, verified_tx_count,
/// epoch_seed)`) are explicitly pinned via [`Self::with_verified_transition`] or
/// [`Self::with_proof_commitment`].
///
/// Callers with a custom external STARK verifier may also install it via
/// [`crate::EpochShareDag::with_zk_verifier`] or [`crate::EpochShareDag::set_zk_verifier`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CanonicalZkFoldVerifier {
    /// Mandatory authoritative epoch state root that `state_root` MUST match (`None` fails closed).
    pub expected_state_root: Option<Hash32>,
    /// Mandatory non-zero cryptographic proof commitment binding a verified STARK state-transition
    /// proof to `expected_state_root` (`None` or `Some(Hash32::ZERO)` fails closed).
    pub verified_proof_commitment: Option<Hash32>,
    /// Optional pinned epoch that `epoch` must match when set.
    pub expected_epoch: Option<EpochId>,
    /// Optional pinned transaction count that `verified_tx_count` must match when set.
    pub expected_tx_count: Option<u32>,
}

impl CanonicalZkFoldVerifier {
    /// Constructs a fail-closed verifier (`expected_state_root: None`,
    /// `verified_proof_commitment: None`) that rejects all placeholder ZK shares until a real
    /// verified state-transition proof commitment is explicitly bound.
    pub const fn new() -> Self {
        Self {
            expected_state_root: None,
            verified_proof_commitment: None,
            expected_epoch: None,
            expected_tx_count: None,
        }
    }

    /// Constructs a verifier pinned to an authoritative `expected_state_root`.
    /// Remains fail-closed until a non-zero cryptographic proof commitment is attached via
    /// [`Self::with_proof_commitment`].
    pub const fn with_expected_state_root(expected_state_root: Hash32) -> Self {
        Self {
            expected_state_root: Some(expected_state_root),
            verified_proof_commitment: None,
            expected_epoch: None,
            expected_tx_count: None,
        }
    }

    /// Attaches a non-zero verified cryptographic proof commitment to this verifier.
    pub const fn with_proof_commitment(mut self, commitment: Hash32) -> Self {
        self.verified_proof_commitment = Some(commitment);
        self
    }

    /// Constructs a verifier cryptographically bound to a real verified STARK state transition
    /// `(epoch, prev_state_root -> new_state_root, verified_tx_count, epoch_seed, stark_proof_digest)`.
    /// Returns a fail-closed verifier if any required input is zero or `verified_tx_count == 0`.
    pub fn with_verified_transition(
        epoch: EpochId,
        prev_state_root: Hash32,
        new_state_root: Hash32,
        verified_tx_count: u32,
        epoch_seed: Hash32,
        stark_proof_digest: Hash32,
    ) -> Self {
        if new_state_root == Hash32::ZERO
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
            expected_tx_count: Some(verified_tx_count),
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
        let Some(expected_root) = self.expected_state_root else {
            return false;
        };
        let Some(commitment) = self.verified_proof_commitment else {
            return false;
        };
        if expected_root == Hash32::ZERO
            || commitment == Hash32::ZERO
            || *state_root == Hash32::ZERO
            || *state_root != expected_root
            || *proof_digest == Hash32::ZERO
            || verified_tx_count == 0
            || verified_tx_count > MAX_ZK_VERIFIED_TX_COUNT
            || proof_digest.leading_zeros() < crate::share::MIN_ZK_ZERO_BITS
        {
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
        true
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
