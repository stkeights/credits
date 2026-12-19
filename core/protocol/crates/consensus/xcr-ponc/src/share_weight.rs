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
use crate::share::{ComputeShare, DIFFICULTY_Q8_ONE_BIT, WorkProof};
use crate::vm::PoncVmConfig;

/// Maximum leading-zero shift (`108` bits) applied when computing un-normalized physical hash
/// work in `u128`, giving `2^108` expected hashes with `>= 20` bits of headroom for memory
/// scaling and multi-century accumulation without overflow.
pub const MAX_PHYSICAL_WORK_ZERO_BITS: u32 = 108;

/// Computes the un-normalized **physical expected hash work** (`E[hashes] * mem_mib_factor`) of a
/// `CpuVm` digest, NEVER dividing by `2^base_z` (`[C-03]`):
///
/// $$\text{physical\_work} = \left\lfloor \frac{256 \cdot 2^{\min(z,\,108)}}{\text{denom}} \right\rfloor \cdot \max\!\left(1,\,\left\lfloor \frac{\text{scratchpad\_bytes}}{1\text{ MiB}} \right\rfloor\right)$$
///
/// where `z = digest.leading_zeros()` and `denom in [256, 511]` is the exact 8-bit sub-bit
/// mantissa. Because this metric is invariant to the epoch's `weight_base_q8` / silence decay, a
/// silence-decayed attacker fork with `16,384x` less physical work can never overtake honest
/// Mainnet in fork choice.
pub fn physical_cpu_digest_work_u128(digest: &Hash32, vm_config: &PoncVmConfig) -> u128 {
    let raw_z = digest.leading_zeros();
    let z = raw_z.min(MAX_PHYSICAL_WORK_ZERO_BITS);
    let denom = if raw_z < 64 {
        let top64 = u64::from_be_bytes(digest.0[0..8].try_into().unwrap());
        (((top64 << raw_z) >> 55) as u128).clamp(256, 511)
    } else {
        (256 + extract_post_one_frac8(digest, raw_z)) as u128
    };
    let expected_hashes = ((256u128) << z) / denom;
    let scratchpad_bytes = (vm_config.scratchpad_words as u128).saturating_mul(8);
    let mem_mib_factor = (scratchpad_bytes / (1024 * 1024)).max(1);
    expected_hashes.saturating_mul(mem_mib_factor).max(1)
}

/// Computes the un-normalized physical PoNC work (`u128`) contributed by a single verified
/// [`ComputeShare`] toward chain fork-choice (`cumulative_ponc_work`, `[C-03]`).
///
/// Strictly counts memory-hard `WorkProof::CpuVm` shares; `RecursiveZkState`, `EdgeRelay`, and
/// retired `EarnOnlyCpu` shares contribute `0` physical PoNC fork-choice work so cheap or
/// non-memory-hard proofs can never hijack fork choice.
pub fn physical_share_work_u128(share: &ComputeShare, vm_config: &PoncVmConfig) -> u128 {
    match &share.work {
        WorkProof::CpuVm { digest, .. } => physical_cpu_digest_work_u128(digest, vm_config),
        WorkProof::RecursiveZkState { .. }
        | WorkProof::EdgeRelay { .. }
        | WorkProof::EarnOnlyCpu { .. } => 0,
    }
}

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
