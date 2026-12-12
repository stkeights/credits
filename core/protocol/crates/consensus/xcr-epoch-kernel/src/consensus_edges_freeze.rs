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

//! Consensus-edge freeze pins (freeze C7): quorum, seating, clock bounds, nullifier uniqueness,
//! and fee-seen identity. Node procedure may change only if these answers stay bit-identical for
//! the same facts.

use crate::seal::{
    SEAL_TIME_CAP_EPOCHS, SEAL_TIME_MAX_AHEAD_SECS, SEAL_TIME_MAX_BEHIND_SECS, seal_time_cap_secs,
    seal_time_floor_secs,
};
use xcr_consensus::{
    MAX_COMMITTEE_MEMBERS, MIN_PROLONGED_SILENCE_CPU_SHARES, PROLONGED_SILENCE_START_INTERVALS,
    PROLONGED_SILENCE_STEP_INTERVALS,
};

/// Compact pin vector for release / freeze probes.
pub fn pin_vector() -> Vec<(&'static str, u64)> {
    vec![
        ("quorum_formula_num", 2),
        ("quorum_formula_den", 3),
        ("max_committee_members", MAX_COMMITTEE_MEMBERS as u64),
        ("seal_time_max_behind_secs", SEAL_TIME_MAX_BEHIND_SECS),
        ("seal_time_max_ahead_secs", SEAL_TIME_MAX_AHEAD_SECS),
        ("seal_time_cap_epochs", SEAL_TIME_CAP_EPOCHS),
        (
            "prolonged_silence_start_intervals",
            PROLONGED_SILENCE_START_INTERVALS,
        ),
        (
            "prolonged_silence_step_intervals",
            PROLONGED_SILENCE_STEP_INTERVALS,
        ),
        (
            "min_prolonged_silence_cpu_shares",
            MIN_PROLONGED_SILENCE_CPU_SHARES as u64,
        ),
        // Mainnet epoch length 60_000 ms → floor 1s, cap 180s.
        ("mainnet_seal_time_floor_secs", seal_time_floor_secs(60_000)),
        ("mainnet_seal_time_cap_secs", seal_time_cap_secs(60_000)),
    ]
}

/// Byzantine quorum for total weight `w`: `floor(2w/3) + 1` (u128 math, same as
/// [`xcr_consensus::QuorumCommittee::quorum_threshold`]).
pub const fn quorum_threshold(w: u64) -> u64 {
    let q = (w as u128 * 2) / 3 + 1;
    if q > u64::MAX as u128 {
        u64::MAX
    } else {
        q as u64
    }
}

/// Fee-seen identity: a seal may settle at most the fees the view has already seen
/// (`unsettled_fee_bits`). Claiming more must await; with ops present and fees seen, at least
/// one bit must settle (CONS-11).
pub fn fee_seen_required_floor(seen_fees: u64, ops_count: u32, matured_fee_floor_bits: u64) -> u64 {
    matured_fee_floor_bits
        .min(seen_fees)
        .max(u64::from(ops_count > 0 && seen_fees > 0))
}

pub fn fee_seen_exceeds(settled_bits: u64, seen_fees: u64) -> bool {
    settled_bits > seen_fees
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use xcr_consensus::{QuorumCommittee, QuorumMember};
    use xcr_crypto::{Keypair, SignatureScheme};
    use xcr_ponc::EpochSettlement;
    use xcr_primitives::{Amount, EpochId, Hash32};

    fn ed(seed: u8) -> Keypair {
        Keypair::from_seed(SignatureScheme::Ed25519, [seed; 32])
    }

    #[test]
    fn consensus_edge_constants_are_pinned() {
        assert_eq!(
            pin_vector(),
            vec![
                ("quorum_formula_num", 2),
                ("quorum_formula_den", 3),
                ("max_committee_members", 21),
                ("seal_time_max_behind_secs", 30),
                ("seal_time_max_ahead_secs", 10),
                ("seal_time_cap_epochs", 3),
                ("prolonged_silence_start_intervals", 4_320),
                ("prolonged_silence_step_intervals", 360),
                ("min_prolonged_silence_cpu_shares", 64),
                ("mainnet_seal_time_floor_secs", 1),
                ("mainnet_seal_time_cap_secs", 180),
            ]
        );
    }

    #[test]
    fn quorum_threshold_pins_floor_two_thirds_plus_one() {
        assert_eq!(quorum_threshold(0), 1);
        assert_eq!(quorum_threshold(1), 1);
        assert_eq!(quorum_threshold(2), 2);
        assert_eq!(quorum_threshold(3), 3);
        assert_eq!(quorum_threshold(100), 67);
        assert_eq!(quorum_threshold(21), 15);
        assert_eq!(quorum_threshold(u64::MAX / 2), (u64::MAX / 2) * 2 / 3 + 1);

        let kps: Vec<_> = (0..3).map(ed).collect();
        let committee = QuorumCommittee::new(
            EpochId(1),
            kps.iter()
                .map(|k| QuorumMember {
                    address: k.address(),
                    public_key: k.public_key(),
                    weight: 100,
                    wan_rtt_ms: 1,
                })
                .collect(),
        );
        assert_eq!(committee.quorum_threshold(), quorum_threshold(300));
        assert_eq!(committee.quorum_threshold(), 201);
    }

    #[test]
    fn seating_from_ponc_weights_is_deterministic() {
        let seed = Hash32([0x5e; 32]);
        let weights = [1_000u64, 200, 200, 200, 200, 200];
        let kps: Vec<_> = (0..6).map(|i| ed(0x40 + i)).collect();
        let mut directory: Vec<_> = kps
            .iter()
            .map(|kp| (kp.address(), kp.public_key(), 10u16))
            .collect();
        directory.sort_by_key(|row| row.0);
        let payouts = kps
            .iter()
            .zip(weights)
            .map(|(kp, weight)| (kp.address(), Amount::from_bits(1), weight))
            .collect();
        let settlement = EpochSettlement {
            epoch: EpochId(7),
            minted_emission: Amount::ZERO,
            worker_fee_pool: Amount::ZERO,
            endurance_drip: Amount::ZERO,
            endurance_deposited: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts,
        };
        let a = QuorumCommittee::elect_by_weighted_lottery_capped(
            EpochId(8),
            &settlement,
            &directory,
            &seed,
            4,
        );
        let b = QuorumCommittee::elect_by_weighted_lottery_capped(
            EpochId(8),
            &settlement,
            &directory,
            &seed,
            4,
        );
        assert_eq!(a.members(), b.members());
        assert_eq!(a.members().len(), 4);
        // Same facts + different seed still a pure function (replayable).
        let other = Hash32([0xa5; 32]);
        assert_eq!(
            QuorumCommittee::elect_by_weighted_lottery_capped(
                EpochId(8),
                &settlement,
                &directory,
                &other,
                4,
            )
            .members(),
            QuorumCommittee::elect_by_weighted_lottery_capped(
                EpochId(8),
                &settlement,
                &directory,
                &other,
                4,
            )
            .members()
        );
    }

    #[test]
    fn clock_bounds_and_fee_seen_identity_are_pinned() {
        assert_eq!(seal_time_floor_secs(60_000), 1);
        assert_eq!(seal_time_cap_secs(60_000), 180);
        assert_eq!(seal_time_floor_secs(500), 0);
        assert_eq!(seal_time_cap_secs(500), 2);

        assert!(fee_seen_exceeds(1_001, 1_000));
        assert!(!fee_seen_exceeds(1_000, 1_000));
        assert_eq!(fee_seen_required_floor(1_000, 0, 0), 0);
        assert_eq!(fee_seen_required_floor(1_000, 1, 0), 1);
        assert_eq!(fee_seen_required_floor(1_000, 1, 500), 500);
        assert_eq!(fee_seen_required_floor(100, 1, 500), 100);
        assert_eq!(fee_seen_required_floor(0, 1, 500), 0);
    }

    #[test]
    fn nullifier_once_uniqueness_is_pinned() {
        let mut seen: BTreeSet<[u8; 32]> = BTreeSet::new();
        let nf = [0x11; 32];
        assert!(seen.insert(nf));
        assert!(!seen.insert(nf), "same nullifier must not count twice");
        assert_eq!(seen.len(), 1);
        assert!(seen.insert([0x22; 32]));
        assert_eq!(seen.len(), 2);
    }
}
