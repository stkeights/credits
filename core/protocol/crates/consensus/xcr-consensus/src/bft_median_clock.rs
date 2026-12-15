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

//! Stake/compute-weighted Byzantine Fault Tolerant Median-Time-Past (`ConsensusClock`).

use std::collections::BTreeSet;

use xcr_primitives::{Address, EpochId};

/// Maximum forward consensus-clock advance per 60-second epoch (`180` seconds).
pub const MAX_CLOCK_STEP_PER_EPOCH_SECS: u64 = 180;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ValidatorTimeSample {
    pub validator: Address,
    pub weight: u64,
    pub reported_unix: u64,
}

/// Computes the stake/compute-weighted median Unix timestamp from deduplicated positive-weight
/// validator samples whose combined weight reaches `quorum_threshold`.
///
/// Accumulates weights in `u128` so large committee weights never saturate (`M-9`). Returns
/// `None` if `quorum_threshold == 0`, `samples` is empty, or deduplicated positive weight is
/// below `quorum_threshold`.
pub fn weighted_median_unix(
    samples: &[ValidatorTimeSample],
    quorum_threshold: u128,
) -> Option<u64> {
    if quorum_threshold == 0 || samples.is_empty() {
        return None;
    }
    let mut seen = BTreeSet::new();
    let mut deduped: Vec<(u64, u64)> = Vec::with_capacity(samples.len());
    let mut valid_weight: u128 = 0;
    for s in samples {
        if s.weight > 0 && seen.insert(s.validator) {
            deduped.push((s.reported_unix, s.weight));
            valid_weight += u128::from(s.weight);
        }
    }
    if valid_weight < quorum_threshold || deduped.is_empty() {
        return None;
    }
    deduped.sort_unstable_by_key(|&(ts, _)| ts);

    let mid = valid_weight / 2;
    let mut acc: u128 = 0;
    let mut raw_median = deduped[0].0;
    for &(ts, w) in &deduped {
        acc += u128::from(w);
        if acc > mid {
            raw_median = ts;
            break;
        }
    }
    Some(raw_median)
}

/// Monotonic Byzantine-resilient Median-Time-Past (`MTP`) consensus clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConsensusClock {
    pub current_mtp_unix: u64,
    pub last_epoch: EpochId,
}

impl ConsensusClock {
    pub const fn new(genesis_unix: u64) -> Self {
        Self {
            current_mtp_unix: genesis_unix,
            last_epoch: EpochId(0),
        }
    }

    /// Advances `current_mtp_unix` from deduplicated validator samples reaching `quorum_threshold`,
    /// clamping the step to `[min_step_secs, max(min_step_secs, max_step_secs)]`.
    /// Refuses stale/duplicate epochs (`epoch <= self.last_epoch`) and accumulates weights in
    /// `u128` so large committee weights never saturate (`M-9`).
    pub fn advance_from_quorum_bounded(
        &mut self,
        epoch: EpochId,
        samples: &[ValidatorTimeSample],
        quorum_threshold: u128,
        min_step_secs: u64,
        max_step_secs: u64,
    ) -> Option<u64> {
        if epoch <= self.last_epoch {
            return None;
        }
        let raw_median = weighted_median_unix(samples, quorum_threshold)?;
        let effective_max = max_step_secs.max(min_step_secs);
        let floor = self.current_mtp_unix.saturating_add(min_step_secs);
        let ceiling = self.current_mtp_unix.saturating_add(effective_max);
        self.current_mtp_unix = raw_median.clamp(floor, ceiling);
        self.last_epoch = epoch;
        Some(self.current_mtp_unix)
    }

    /// Advances `current_mtp_unix` from deduplicated validator samples reaching `quorum_threshold`,
    /// clamped to `[+1s, +MAX_CLOCK_STEP_PER_EPOCH_SECS]`.
    pub fn advance_from_quorum(
        &mut self,
        epoch: EpochId,
        samples: &[ValidatorTimeSample],
        quorum_threshold: u64,
    ) -> Option<u64> {
        self.advance_from_quorum_bounded(
            epoch,
            samples,
            u128::from(quorum_threshold),
            1,
            MAX_CLOCK_STEP_PER_EPOCH_SECS,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bft_consensus_clock_ignores_skewed_byzantine_clocks_and_stays_monotonic() {
        let mut clk = ConsensusClock::new(1_800_000_000);
        let samples = [
            ValidatorTimeSample {
                validator: Address::from_bytes([1; 32]),
                weight: 300,
                reported_unix: 0, // Byzantine clock reporting 1970!
            },
            ValidatorTimeSample {
                validator: Address::from_bytes([2; 32]),
                weight: 400,
                reported_unix: 1_800_000_060, // Honest +60s
            },
            ValidatorTimeSample {
                validator: Address::from_bytes([3; 32]),
                weight: 300,
                reported_unix: u64::MAX, // Byzantine clock reporting year 584B!
            },
        ];
        let mtp = clk.advance_from_quorum(EpochId(1), &samples, 667).unwrap();
        assert_eq!(mtp, 1_800_000_060);

        // Even if all clocks lag behind `current_mtp_unix`, MTP advances monotonically by +1s:
        let lagging = [ValidatorTimeSample {
            validator: Address::from_bytes([2; 32]),
            weight: 700,
            reported_unix: 1_800_000_055,
        }];
        assert_eq!(
            clk.advance_from_quorum(EpochId(2), &lagging, 667),
            Some(1_800_000_061)
        );
    }

    #[test]
    fn median_of_signed_samples_is_chosen() {
        let median_unix = 1_700_000_000u64;
        let mut clk = ConsensusClock::new(median_unix - 30);
        let samples = [
            ValidatorTimeSample {
                validator: Address::from_bytes([1; 32]),
                weight: 10,
                reported_unix: median_unix - 10_000,
            },
            ValidatorTimeSample {
                validator: Address::from_bytes([2; 32]),
                weight: 10,
                reported_unix: median_unix,
            },
            ValidatorTimeSample {
                validator: Address::from_bytes([3; 32]),
                weight: 10,
                reported_unix: median_unix + 10_000,
            },
        ];
        let mtp = clk
            .advance_from_quorum(EpochId(1), &samples, 1)
            .expect("quorum");
        assert_eq!(mtp, median_unix);
    }

    #[test]
    fn a_minority_outlier_cannot_move_the_clock_more_than_one_step() {
        let start = 1_700_000_000u64;
        let mut clk = ConsensusClock::new(start);
        let samples = [
            ValidatorTimeSample {
                validator: Address::from_bytes([1; 32]),
                weight: 100,
                reported_unix: start + 20,
            },
            ValidatorTimeSample {
                validator: Address::from_bytes([2; 32]),
                weight: 100,
                reported_unix: start + 20,
            },
            ValidatorTimeSample {
                validator: Address::from_bytes([3; 32]),
                weight: 100,
                reported_unix: start + 20,
            },
            ValidatorTimeSample {
                validator: Address::from_bytes([4; 32]),
                weight: 10,
                reported_unix: start + 1_000_000,
            },
        ];
        let mtp = clk
            .advance_from_quorum(EpochId(1), &samples, 200)
            .expect("quorum");
        assert_eq!(mtp, start + 20);
        assert!(mtp - start <= MAX_CLOCK_STEP_PER_EPOCH_SECS);
        assert_ne!(mtp, start + 1_000_000);
    }

    #[test]
    fn an_empty_sample_set_does_not_move_the_clock() {
        let start = 1_700_000_000u64;
        let mut clk = ConsensusClock::new(start);
        assert_eq!(clk.advance_from_quorum(EpochId(1), &[], 1), None);
        assert_eq!(clk.current_mtp_unix, start);
        assert_eq!(clk.last_epoch, EpochId(0));
    }

    #[test]
    fn m9_clock_rejects_stale_epochs_and_handles_u128_weight_sums() {
        let start = 1_700_000_000u64;
        let mut clk = ConsensusClock::new(start);
        let half_max = u64::MAX / 2;
        let samples = [
            ValidatorTimeSample {
                validator: Address::from_bytes([1; 32]),
                weight: half_max,
                reported_unix: start + 10,
            },
            ValidatorTimeSample {
                validator: Address::from_bytes([2; 32]),
                weight: half_max,
                reported_unix: start + 50,
            },
            ValidatorTimeSample {
                validator: Address::from_bytes([3; 32]),
                weight: half_max,
                reported_unix: start + 90,
            },
        ];
        // Epoch 0 is <= initial last_epoch (0) -> rejected.
        assert_eq!(clk.advance_from_quorum(EpochId(0), &samples, 1), None);
        // Epoch 2 succeeds and selects the exact weighted median (start + 50) without u64 saturation.
        assert_eq!(
            clk.advance_from_quorum(EpochId(2), &samples, u64::MAX),
            Some(start + 50)
        );
        // Replay of Epoch 2 or regression to Epoch 1 is rejected without moving MTP.
        assert_eq!(clk.advance_from_quorum(EpochId(2), &samples, 1), None);
        assert_eq!(clk.advance_from_quorum(EpochId(1), &samples, 1), None);
        assert_eq!(clk.current_mtp_unix, start + 50);
        assert_eq!(clk.last_epoch, EpochId(2));
    }

    #[test]
    fn weighted_median_unix_and_bounded_clock_respect_dedup_u128_and_custom_bounds() {
        let samples = [
            ValidatorTimeSample {
                validator: Address::from_bytes([1; 32]),
                weight: 100,
                reported_unix: 1_000,
            },
            // Duplicate validator 1 with massive weight must be ignored.
            ValidatorTimeSample {
                validator: Address::from_bytes([1; 32]),
                weight: u64::MAX,
                reported_unix: 9_999,
            },
            ValidatorTimeSample {
                validator: Address::from_bytes([2; 32]),
                weight: 200,
                reported_unix: 1_060,
            },
            ValidatorTimeSample {
                validator: Address::from_bytes([3; 32]),
                weight: 100,
                reported_unix: 5_000,
            },
        ];
        assert_eq!(weighted_median_unix(&samples, 0), None);
        assert_eq!(weighted_median_unix(&samples, 401), None);
        assert_eq!(weighted_median_unix(&samples, 400), Some(1_060));

        let mut clk = ConsensusClock::new(1_000);
        // Custom [min=5, max=30] clamps 1_060 down to 1_030.
        assert_eq!(
            clk.advance_from_quorum_bounded(EpochId(1), &samples, 300, 5, 30),
            Some(1_030)
        );
        // Custom min_step=0 when median lags keeps current_mtp_unix (clamped to floor = +0).
        let lagging = [ValidatorTimeSample {
            validator: Address::from_bytes([2; 32]),
            weight: 300,
            reported_unix: 900,
        }];
        assert_eq!(
            clk.advance_from_quorum_bounded(EpochId(2), &lagging, 300, 0, 10),
            Some(1_030)
        );
        // Inverted max < min never panics (clamps to min_step).
        assert_eq!(
            clk.advance_from_quorum_bounded(EpochId(3), &samples, 300, 15, 5),
            Some(1_045)
        );
    }
}
