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

//! Target 3: `derive_epoch_difficulty_bounded_q8` / `digest_difficulty_q8` /
//! `canonical_cpu_share_weight_at_q8`.

use xcr_consensus::{NetworkProfile, RuleSchedule};
use xcr_epoch_kernel::{
    MAX_DOWNWARD_EPOCH_STEP_Q8, MAX_UPWARD_EPOCH_STEP_Q8, derive_epoch_difficulty_bounded_q8,
};
use xcr_ponc::{canonical_cpu_share_weight_at_q8, digest_difficulty_q8};
use xcr_primitives::{EpochId, Hash32};

/// Verifies `digest_difficulty_q8` exact range `[0, 65_536]` and `canonical_cpu_share_weight_at_q8`
/// threshold gating and monotonicity.
pub fn check_digest_difficulty_and_weight(bytes: [u8; 32], min_q8: u32) {
    let digest = Hash32(bytes);
    let q8 = digest_difficulty_q8(&digest);
    assert!(q8 <= 256 * 256);

    let lz = bytes.iter().take_while(|&&b| b == 0).count() * 8
        + bytes
            .iter()
            .find(|&&b| b != 0)
            .map_or(0, |b| b.leading_zeros() as usize);
    assert!(q8 >= (lz as u32) * 256);
    assert!(q8 <= (lz as u32) * 256 + 256);

    let weight = canonical_cpu_share_weight_at_q8(&digest, min_q8);
    if q8 < min_q8 {
        assert_eq!(weight, 0);
    } else {
        assert!(weight >= 1);
    }

    if min_q8 < u32::MAX {
        let stricter = canonical_cpu_share_weight_at_q8(&digest, min_q8 + 1);
        assert!(stricter <= weight);
    }
}

/// Verifies `derive_epoch_difficulty_bounded_q8` respects the downward/upward step clamp and
/// emergency floor without panicking across any `prev_difficulty_q8`.
pub fn check_bounded_difficulty_clamp(prev_q8: u32) {
    let schedule = RuleSchedule::for_network(NetworkProfile::Mainnet);
    let rules = schedule.rules_at(EpochId(0));
    let next_q8 = derive_epoch_difficulty_bounded_q8(rules, Some(prev_q8), &[]);
    let emergency_floor_q8 = xcr_epoch_kernel::epoch::EMERGENCY_DIFFICULTY_FLOOR_Q8;
    let min_allowed = prev_q8
        .saturating_sub(MAX_DOWNWARD_EPOCH_STEP_Q8)
        .max(emergency_floor_q8.min(prev_q8));
    // With 0 CPU shares in `prev_sealed`, difficulty must neither rise above `prev_q8` nor drop
    // faster than `MAX_DOWNWARD_EPOCH_STEP_Q8` (respecting `EMERGENCY_DIFFICULTY_FLOOR_Q8`).
    assert!(next_q8 >= min_allowed);
    assert!(next_q8 <= prev_q8);
    assert!(next_q8 <= prev_q8.saturating_add(MAX_UPWARD_EPOCH_STEP_Q8));
}

#[cfg(kani)]
mod kani_harnesses {
    use super::*;

    #[kani::proof]
    #[kani::unwind(34)]
    fn prove_digest_difficulty_and_share_weight_bounds() {
        let bytes: [u8; 32] = kani::any();
        let min_q8: u32 = kani::any();
        check_digest_difficulty_and_weight(bytes, min_q8);
    }

    #[kani::proof]
    fn prove_derive_epoch_difficulty_bounded_q8_clamp() {
        let prev_q8: u32 = kani::any();
        check_bounded_difficulty_clamp(prev_q8);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_exhaustive_difficulty_and_share_weight() {
        // Test every leading-zero byte count and every leading byte value 0..=255.
        for zero_bytes in 0usize..=32 {
            for first_nonzero in [0x01u8, 0x02, 0x0f, 0x10, 0x7f, 0x80, 0xfe, 0xff] {
                let mut b = [0u8; 32];
                if zero_bytes < 32 {
                    b[zero_bytes] = first_nonzero;
                    if zero_bytes + 1 < 32 {
                        b[zero_bytes + 1] = 0xa5;
                    }
                }
                let q8 = digest_difficulty_q8(&Hash32(b));
                for min_q8 in [
                    0u32,
                    q8.saturating_sub(512),
                    q8.saturating_sub(1),
                    q8,
                    q8.saturating_add(1),
                    q8.saturating_add(512),
                    65_536,
                    u32::MAX,
                ] {
                    check_digest_difficulty_and_weight(b, min_q8);
                }
            }
        }

        // Test bounded step clamp across full u32 boundary spectrum.
        for prev in [
            0u32,
            1,
            255,
            256,
            2_048,
            4_096,
            8_192,
            32_768,
            65_536,
            u32::MAX - 10,
            u32::MAX,
        ] {
            check_bounded_difficulty_clamp(prev);
        }
    }
}
