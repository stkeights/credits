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

//! Sequential iterated-SHA-256 epoch-seed anti-grinding delay (`VdfSeedProof`).

use alloc::vec::Vec;
use xcr_crypto::domain_hash;
use xcr_primitives::{EpochId, Hash32};

pub const DEFAULT_SEED_VDF_ITERATIONS: u32 = 4_096;
/// Mainnet target sequential VDF iteration count (`Q-03` PQ beacon).
pub const MAINNET_SEED_VDF_ITERATIONS: u32 = 65_536;
/// Nominal checkpoint count for [`MAINNET_SEED_VDF_ITERATIONS`] (16 segments of 4,096 steps).
pub const MAINNET_SEED_VDF_CHECKPOINTS: u32 = 16;
pub const SEED_VDF_CHECKPOINT_STRIDE: u32 = 512;

/// Timestamp observation signed by an active validator during epoch sealing.

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VdfSeedProof {
    pub epoch: EpochId,
    pub pre_delay_seed: Hash32,
    pub iterations: u32,
    pub checkpoints: Vec<Hash32>,
    pub output_seed: Hash32,
}

#[inline]
fn vdf_step(epoch: EpochId, step_index: u32, state: &Hash32) -> Hash32 {
    domain_hash(
        "XCR.SEED.VDF_STEP.V1",
        &[
            &epoch.0.to_le_bytes(),
            &step_index.to_le_bytes(),
            state.as_bytes(),
        ],
    )
}

/// Evaluates the sequential delay beacon over `(prev_seed, next_epoch, quorum_cert_digest, sorted_share_root)`.
pub fn prove_ungrindable_epoch_seed(
    prev_seed: &Hash32,
    next_epoch: EpochId,
    quorum_cert_digest: &Hash32,
    sorted_share_root: &Hash32,
    iterations: u32,
) -> VdfSeedProof {
    let pre_delay_seed = domain_hash(
        "XCR.SEED.PRE_VDF.V1",
        &[
            prev_seed.as_bytes(),
            &next_epoch.0.to_le_bytes(),
            quorum_cert_digest.as_bytes(),
            sorted_share_root.as_bytes(),
        ],
    );
    let mut cur = pre_delay_seed;
    let mut checkpoints = Vec::new();
    for step in 0..iterations {
        cur = vdf_step(next_epoch, step, &cur);
        if (step + 1) % SEED_VDF_CHECKPOINT_STRIDE == 0 && step + 1 < iterations {
            checkpoints.push(cur);
        }
    }
    VdfSeedProof {
        epoch: next_epoch,
        pre_delay_seed,
        iterations,
        checkpoints,
        output_seed: cur,
    }
}

/// Combines `>= 2f + 1` committee hash-chain VRF reveals via XOR (`Q-03`).
///
/// Order-independent (commutative and associative). Returns `[0u8; 32]` if `reveals` is empty.
pub fn combine_vrf_reveals(reveals: &[[u8; 32]]) -> [u8; 32] {
    let mut acc = [0u8; 32];
    for r in reveals {
        for (a, b) in acc.iter_mut().zip(r.iter()) {
            *a ^= *b;
        }
    }
    acc
}

/// Verifies a [`VdfSeedProof`] against its public inputs and intermediate segment checkpoints.
/// Rejects `proof.iterations == 0` (a zero-step proof skips the sequential delay entirely).
pub fn verify_ungrindable_epoch_seed(
    prev_seed: &Hash32,
    quorum_cert_digest: &Hash32,
    sorted_share_root: &Hash32,
    proof: &VdfSeedProof,
) -> bool {
    if proof.iterations == 0 {
        return false;
    }
    let expected_pre = domain_hash(
        "XCR.SEED.PRE_VDF.V1",
        &[
            prev_seed.as_bytes(),
            &proof.epoch.0.to_le_bytes(),
            quorum_cert_digest.as_bytes(),
            sorted_share_root.as_bytes(),
        ],
    );
    if proof.pre_delay_seed != expected_pre {
        return false;
    }
    let expected_ckpt_count = ((proof.iterations - 1) / SEED_VDF_CHECKPOINT_STRIDE) as usize;
    if proof.checkpoints.len() != expected_ckpt_count {
        return false;
    }
    let mut cur = expected_pre;
    let mut ckpt_idx = 0usize;
    for step in 0..proof.iterations {
        cur = vdf_step(proof.epoch, step, &cur);
        if (step + 1) % SEED_VDF_CHECKPOINT_STRIDE == 0 && step + 1 < proof.iterations {
            if proof.checkpoints[ckpt_idx] != cur {
                return false;
            }
            ckpt_idx += 1;
        }
    }
    cur == proof.output_seed
}

/// Verifies a [`VdfSeedProof`] and enforces `proof.iterations == expected_iterations` (rejecting
/// `expected_iterations == 0`).
pub fn verify_ungrindable_epoch_seed_exact(
    prev_seed: &Hash32,
    quorum_cert_digest: &Hash32,
    sorted_share_root: &Hash32,
    proof: &VdfSeedProof,
    expected_iterations: u32,
) -> bool {
    if expected_iterations == 0 || proof.iterations != expected_iterations {
        return false;
    }
    verify_ungrindable_epoch_seed(prev_seed, quorum_cert_digest, sorted_share_root, proof)
}

/// Output of a full sequential delay bound to the outgoing certificate and the sorted Share-DAG root.
///
/// `None` when `proof.iterations` is not [`DEFAULT_SEED_VDF_ITERATIONS`] or
/// [`verify_ungrindable_epoch_seed`] rejects the proof. Verification recomputes every step and
/// checks the checkpoint saved every [`SEED_VDF_CHECKPOINT_STRIDE`] steps. A shorter proof,
/// including a zero-step proof, is a skipped delay: its output is fixed as soon as the share
/// set is, so withholding a share could grind the next committee seed.
pub fn committed_seed_after_delay(
    prev_seed: &Hash32,
    quorum_cert_digest: &Hash32,
    sorted_share_root: &Hash32,
    proof: &VdfSeedProof,
) -> Option<Hash32> {
    if proof.iterations != DEFAULT_SEED_VDF_ITERATIONS {
        return None;
    }
    if !verify_ungrindable_epoch_seed(prev_seed, quorum_cert_digest, sorted_share_root, proof) {
        return None;
    }
    Some(proof.output_seed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ungrindable_vdf_epoch_seed_verifies_checkpoints_and_rejects_tampering() {
        let prev = Hash32::from_bytes([0x11; 32]);
        let qc = Hash32::from_bytes([0x22; 32]);
        let shares = Hash32::from_bytes([0x33; 32]);
        let proof = prove_ungrindable_epoch_seed(
            &prev,
            EpochId(42),
            &qc,
            &shares,
            DEFAULT_SEED_VDF_ITERATIONS,
        );
        assert_eq!(proof.checkpoints.len(), 7);
        assert!(verify_ungrindable_epoch_seed(&prev, &qc, &shares, &proof));

        let mut bad = proof;
        bad.checkpoints[3].0[0] ^= 1;
        assert!(!verify_ungrindable_epoch_seed(&prev, &qc, &shares, &bad));
    }

    /// Two full delay proofs commit two seeds. A proof that skips the iteration, a proof
    /// checked against the other share root, and a tampered checkpoint do not commit the
    /// undelayed output. The same inputs always commit the same seed.
    #[test]
    fn sequential_seed_two_delay_proofs_cannot_skip_the_delay() {
        let prev = Hash32::from_bytes([0x11; 32]);
        let qc = Hash32::from_bytes([0x22; 32]);
        let shares_a = Hash32::from_bytes([0x33; 32]);
        let shares_b = Hash32::from_bytes([0x44; 32]);
        let epoch = EpochId(7);
        let proof_a =
            prove_ungrindable_epoch_seed(&prev, epoch, &qc, &shares_a, DEFAULT_SEED_VDF_ITERATIONS);
        let proof_a_again =
            prove_ungrindable_epoch_seed(&prev, epoch, &qc, &shares_a, DEFAULT_SEED_VDF_ITERATIONS);
        let proof_b =
            prove_ungrindable_epoch_seed(&prev, epoch, &qc, &shares_b, DEFAULT_SEED_VDF_ITERATIONS);
        let seed_a = committed_seed_after_delay(&prev, &qc, &shares_a, &proof_a)
            .expect("a full delay proof commits a seed");
        let seed_a_again = committed_seed_after_delay(&prev, &qc, &shares_a, &proof_a_again)
            .expect("the same delay inputs commit the same seed");
        let seed_b = committed_seed_after_delay(&prev, &qc, &shares_b, &proof_b)
            .expect("a second full delay proof commits a seed");
        assert_eq!(seed_a, seed_a_again);
        assert_eq!(seed_a, proof_a.output_seed);
        assert_eq!(
            committed_seed_after_delay(&prev, &qc, &shares_a, &proof_a),
            Some(seed_a)
        );
        assert_ne!(seed_a, seed_b);
        assert_ne!(seed_a, proof_a.pre_delay_seed);
        assert_ne!(seed_b, proof_b.pre_delay_seed);
        assert!(committed_seed_after_delay(&prev, &qc, &shares_a, &proof_b).is_none());
        assert!(committed_seed_after_delay(&prev, &qc, &shares_b, &proof_a).is_none());

        let skipped = prove_ungrindable_epoch_seed(&prev, epoch, &qc, &shares_a, 0);
        assert!(!verify_ungrindable_epoch_seed(
            &prev, &qc, &shares_a, &skipped
        ));
        assert!(!verify_ungrindable_epoch_seed_exact(
            &prev, &qc, &shares_a, &skipped, 0
        ));
        assert!(committed_seed_after_delay(&prev, &qc, &shares_a, &skipped).is_none());
        assert_ne!(seed_a, skipped.output_seed);

        let short = prove_ungrindable_epoch_seed(
            &prev,
            epoch,
            &qc,
            &shares_a,
            SEED_VDF_CHECKPOINT_STRIDE + 1,
        );
        assert!(verify_ungrindable_epoch_seed(&prev, &qc, &shares_a, &short));
        assert!(verify_ungrindable_epoch_seed_exact(
            &prev,
            &qc,
            &shares_a,
            &short,
            SEED_VDF_CHECKPOINT_STRIDE + 1
        ));
        assert!(!verify_ungrindable_epoch_seed_exact(
            &prev,
            &qc,
            &shares_a,
            &short,
            DEFAULT_SEED_VDF_ITERATIONS
        ));
        assert!(committed_seed_after_delay(&prev, &qc, &shares_a, &short).is_none());
        assert_ne!(seed_a, short.output_seed);

        let mut tampered = proof_a;
        tampered.checkpoints[3].0[0] ^= 1;
        assert!(committed_seed_after_delay(&prev, &qc, &shares_a, &tampered).is_none());
        tampered.checkpoints = proof_a_again.checkpoints.clone();
        tampered.output_seed.0[0] ^= 1;
        assert!(committed_seed_after_delay(&prev, &qc, &shares_a, &tampered).is_none());
    }
}
