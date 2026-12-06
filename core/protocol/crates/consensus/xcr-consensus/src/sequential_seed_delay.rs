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

use xcr_crypto::domain_hash;
use xcr_primitives::{EpochId, Hash32};

pub const DEFAULT_SEED_VDF_ITERATIONS: u32 = 4_096;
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

/// Verifies a [`VdfSeedProof`] against its public inputs and intermediate segment checkpoints.
pub fn verify_ungrindable_epoch_seed(
    prev_seed: &Hash32,
    quorum_cert_digest: &Hash32,
    sorted_share_root: &Hash32,
    proof: &VdfSeedProof,
) -> bool {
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
    let expected_ckpt_count = if proof.iterations == 0 {
        0
    } else {
        ((proof.iterations - 1) / SEED_VDF_CHECKPOINT_STRIDE) as usize
    };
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

#[cfg(test)]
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
}
