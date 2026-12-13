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

//! Canonical Q8.8 difficulty-to-weight scoring for CPU scratchpad and ZK-fold shares.

use xcr_primitives::Hash32;

use crate::difficulty::{digest_difficulty_q8, extract_post_one_frac8};
use crate::share::DIFFICULTY_Q8_ONE_BIT;

pub fn canonical_zk_share_weight(
    proof_digest: &Hash32,
    verified_tx_count: u32,
    min_zk_zero_bits: u32,
) -> u64 {
    if verified_tx_count == 0 {
        return 0;
    }
    let z = proof_digest.leading_zeros();
    if z < min_zk_zero_bits {
        return 0;
    }
    let bonus_z = (z - min_zk_zero_bits).min(12);
    let top64 = u64::from_be_bytes(proof_digest.0[0..8].try_into().unwrap());
    let denom = if z < 64 {
        (((top64 << z) >> 55) as u128).clamp(256, 511)
    } else {
        256
    };
    let tx_factor = 150u128 + (verified_tx_count.min(10_000) as u128) * 8;
    let numer = (tx_factor * 256u128) << bonus_z;
    (numer / denom).max(1) as u64
}

/// Computes the cryptographically proven computational weight of a `CpuVm` digest admitted under
/// `min_difficulty_q8` while normalizing excess zero bits relative to the epoch's undecayed
/// `weight_base_q8` (`(weight_base_q8 / 256).saturating_sub(10)`).
///
/// Decoupling the admission floor (`min_difficulty_q8`) from the weight-normalization baseline
/// (`weight_base_q8`) ensures that mid-epoch Dead-Man silence decay never multiplies an already-mined
/// digest's `verified_weight` by `2^k`, allowing pre-decay and post-decay shares to coexist cleanly
/// in one epoch seal (`C-4`).
pub fn canonical_cpu_share_weight_at_q8_with_baseline(
    digest: &Hash32,
    min_difficulty_q8: u32,
    weight_base_q8: u32,
) -> u64 {
    if digest_difficulty_q8(digest) < min_difficulty_q8 {
        return 0;
    }
    let z = digest.leading_zeros();
    let base_z = (weight_base_q8 / DIFFICULTY_Q8_ONE_BIT).saturating_sub(10);
    let rel_z = z.saturating_sub(base_z).min(36);
    let denom = if z < 64 {
        let top64 = u64::from_be_bytes(digest.0[0..8].try_into().unwrap());
        (((top64 << z) >> 55) as u128).clamp(256, 511)
    } else {
        (256 + extract_post_one_frac8(digest, z)) as u128
    };
    let numer = (100u128 * 256u128) << rel_z;
    (numer / denom).max(1) as u64
}

/// Computes the cryptographically proven computational weight of a `CpuVm` digest against a
/// fractional `Q8.8` difficulty floor (`min_difficulty_q8`), normalizing excess zero bits relative
/// to `(min_difficulty_q8 / 256).saturating_sub(10)` so century-scale difficulty growth beyond 36
/// leading zero bits never hits a flat ceiling or overflows `u64`.
///
/// For `min_difficulty_q8 == min_zero_bits * 256` with `min_zero_bits <= 10` and `z < 64`, this
/// produces bit-for-bit identical weights to [`canonical_cpu_share_weight`].
pub fn canonical_cpu_share_weight_at_q8(digest: &Hash32, min_difficulty_q8: u32) -> u64 {
    canonical_cpu_share_weight_at_q8_with_baseline(digest, min_difficulty_q8, min_difficulty_q8)
}

/// Computes the cryptographically proven computational weight of a `CpuVm` digest.
///
/// Uses the exact leading-zero count `z` plus an 8-bit sub-bit mantissa (`denom in [256, 511]`)
/// so share weight scales smoothly and strictly monotonically with hash difficulty (`E[W] ∝ Hashes`)
/// without discrete `2x` cliff jumps, and cannot be forged without computing `execute_ponc_vm`.
pub fn canonical_cpu_share_weight(digest: &Hash32, min_zero_bits: u32) -> u64 {
    canonical_cpu_share_weight_at_q8(digest, min_zero_bits.saturating_mul(DIFFICULTY_Q8_ONE_BIT))
}

#[cfg(test)]
mod freeze_pins {
    use super::*;

    /// Absolute weight digests for the freeze suite: RecursiveZk enable must not redefine these.
    #[test]
    fn cpu_and_zk_weight_digests_are_pinned() {
        let zero = Hash32::ZERO;
        let ff = Hash32([0xff; 32]);
        let mut d24 = [0u8; 32];
        d24[3] = 0x80;
        let mut zk17 = [0u8; 32];
        zk17[2] = 0x80;
        assert_eq!(canonical_cpu_share_weight(&zero, 0), 6_871_947_673_600);
        assert_eq!(canonical_cpu_share_weight(&ff, 0), 50);
        assert_eq!(canonical_cpu_share_weight(&Hash32(d24), 10), 1_677_721_600);
        assert_eq!(canonical_zk_share_weight(&Hash32(zk17), 1, 6), 161_792);
        assert_eq!(canonical_zk_share_weight(&Hash32(zk17), 10, 6), 235_520);
    }
}
