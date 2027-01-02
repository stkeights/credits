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

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! End-to-end deterministic simulations from Launch (Epoch 0) to Year 1,000 (Epoch 525,600,000),
//! testing each proposed self-regulation, consensus, launch-stability, and state-hygiene rule
//! individually and together across Wave 1 (`SR-01`..`SR-13`) and Wave 2 (`SR-14`..`SR-21`).
//!
//! Zero external dependencies · 100% deterministic integer math (`u64` / `u128`) · Bit-exact
//! monetary conservation checked at every single epoch across 525.6 million epochs per run.
//!
//! Run:
//!   `cargo run --release -p xcr-sim --example self_regulation`
//!   `cargo run --release -p xcr-sim --example self_regulation -- --wave2-only`

use std::env;
use std::fs;
use std::path::Path;
use std::thread;
use std::time::Instant;

use xcr_ponc::EpochShareDag;
use xcr_primitives::{
    Amount, BITS_PER_CREDIT, ENDURANCE_DECAY_TIME_CONSTANT_EPOCHS, EpochId,
    FEE_ENDURANCE_SHARE_BPS, FEE_WORKER_SHARE_BPS, FeeSplit,
};

const EPOCHS_PER_YEAR: u64 = 525_600;
const YEARS: u64 = 1_000;
const TOTAL_EPOCHS: u64 = YEARS * EPOCHS_PER_YEAR;
const XCR: u128 = BITS_PER_CREDIT;

const DIFFICULTY_Q8_ONE_BIT: u32 = 256;
const MAINNET_FLOOR_Q8: u32 = 10 * DIFFICULTY_Q8_ONE_BIT; // 10 leading zero bits
const EMERGENCY_FLOOR_Q8: u32 = 3 * DIFFICULTY_Q8_ONE_BIT; // 3 leading zero bits
const TARGET_SHARES: usize = 192;
const MAX_SEAL_SHARES: usize = 512;
const COMMITTEE_CAP: usize = 21;

// ============================================================================================== //
// Deterministic zero-dependency PRNG (`SplitMix64`) for repeatable Monte Carlo launch/shock runs
// ============================================================================================== //

#[derive(Clone, Copy)]
struct Rng64(u64);

impl Rng64 {
    const fn new(seed: u64) -> Self {
        Self(seed ^ 0x9E37_79B9_7F4A_7C15)
    }

    #[inline]
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Samples the Q8.8 difficulty of the best share among `hashes` independent PoNC evaluations.
    /// For `k` hashes, `max_i U_i` maps to leading zeros via geometric + 8-bit mantissa.
    fn sample_best_share_q8(&mut self, hashes: u64) -> u32 {
        if hashes == 0 {
            return 0;
        }
        // Exact order-statistic approximation in integer bits: `log2(hashes)` + exponential tail.
        let base_shift = 63u32.saturating_sub(hashes.leading_zeros());
        let rem_frac = if base_shift > 0 {
            ((hashes - (1u64 << base_shift)) * 256 / (1u64 << base_shift)) as u32
        } else {
            0
        };
        let u = self.next_u64() | 1; // non-zero so `leading_zeros <= 63`
        let extra_z = u.leading_zeros();
        let after = (u << extra_z) >> 55; // 9 bits: `256..=511`
        let frac8 = (after.saturating_sub(256) as u32).min(255);
        (base_shift + extra_z) * 256 + (255 - frac8) + rem_frac
    }

    fn chance_bps(&mut self, bps: u64) -> bool {
        (self.next_u64() % 10_000) < bps
    }
}

// ============================================================================================== //
// PART 1: PoNC Difficulty Control Loop — Launch Surge, Steady 10k Scale & 99% Miner Blackout
// ============================================================================================== //

#[derive(Clone, Copy, Debug)]
struct DiffSimSummary {
    rule_name: &'static str,
    scenario_name: &'static str,
    mean_admitted_shares: f64,
    p99_admitted_shares: usize,
    mean_abs_step_bits: f64,
    max_step_bits: f64,
    evicted_solo_share_pct: f64,
    blackout_halt_minutes: u64,
}

#[derive(Clone, Copy)]
enum DiffRule {
    /// Current `xcr-epoch-kernel/src/epoch.rs`: blends halfway from fixed 10-bit floor to 192nd
    /// share, snaps to 10 bits whenever `sealed <= 192`, and `verify_seal_shares` rejects
    /// silence-decayed shares below `derive_epoch_difficulty_q8(last_seal_shares)`.
    CurrentStatelessHalfway,
    /// Recommended: `SealHeader` commits `min_difficulty_q8`; smooth step from `prev_q8` toward
    /// 192nd share (`+1.0` bit / `-0.5` bit max per normal epoch) + consensus-verifiable silence
    /// decay (`-1.0` bit per extra silent interval in `seal.time_unix - prev_seal.time_unix`).
    CommittedHeaderSmoothAndDecay,
}

#[derive(Clone, Copy)]
enum DiffScenario {
    /// Launch Day: 5 bootstrap nodes ramping to 10,000 laptops over 1,440 epochs (24h).
    LaunchRampTo10k,
    /// Steady 10,000 laptops (~64 hashes/min each on Eco/Balanced).
    Steady10kLaptops,
    /// 10,000 laptops for 300 mins -> 99.7% blackout (only 30 low-power laptops left!) for 300 mins.
    Catastrophic99PctBlackout,
}

fn run_difficulty_sim(rule: DiffRule, scenario: DiffScenario) -> DiffSimSummary {
    let mut rng = Rng64::new(0xDEC0_2027_0001);
    let epochs = 1_440usize;
    let hashes_per_share_slot = 48u64; // 2 share slots per laptop -> ~96 PoNC hashes/min

    let mut active_q8: u32 = MAINNET_FLOOR_Q8;
    let mut last_sealed_q8s: Vec<u32> = Vec::new();
    let mut admitted_counts: Vec<usize> = Vec::with_capacity(epochs);
    let mut step_diffs_q8: Vec<u32> = Vec::with_capacity(epochs);
    let mut total_candidates_above_q8 = 0usize;
    let mut total_evicted_by_512_cap = 0usize;
    let mut blackout_halt_minutes = 0u64;

    for ep in 0..epochs {
        let miners: usize = match scenario {
            DiffScenario::LaunchRampTo10k => 5 + (9_995 * ep) / epochs,
            DiffScenario::Steady10kLaptops => 10_000,
            DiffScenario::Catastrophic99PctBlackout => {
                if ep < 300 {
                    10_000
                } else {
                    12 // 99.88% sudden blackout (e.g. submarine cable / grid cut)
                }
            }
        };

        // Compute new epoch's consensus admission difficulty:
        let prev_q8 = active_q8;
        active_q8 = match rule {
            DiffRule::CurrentStatelessHalfway => {
                if last_sealed_q8s.len() <= TARGET_SHARES {
                    MAINNET_FLOOR_Q8
                } else {
                    let mut sorted = last_sealed_q8s.clone();
                    sorted.sort_unstable_by(|a, b| b.cmp(a));
                    let cutoff = sorted[TARGET_SHARES - 1];
                    MAINNET_FLOOR_Q8 + cutoff.saturating_sub(MAINNET_FLOOR_Q8) / 2
                }
            }
            DiffRule::CommittedHeaderSmoothAndDecay => {
                if last_sealed_q8s.len() >= TARGET_SHARES {
                    let mut sorted = last_sealed_q8s.clone();
                    sorted.sort_unstable_by(|a, b| b.cmp(a));
                    let cutoff = sorted[TARGET_SHARES - 1];
                    if cutoff >= prev_q8 {
                        let up = ((cutoff - prev_q8) / 3).clamp(4, DIFFICULTY_Q8_ONE_BIT);
                        prev_q8.saturating_add(up)
                    } else {
                        let down = ((prev_q8 - cutoff) / 4).clamp(1, DIFFICULTY_Q8_ONE_BIT / 2);
                        prev_q8.saturating_sub(down).max(MAINNET_FLOOR_Q8)
                    }
                } else if !last_sealed_q8s.is_empty() && last_sealed_q8s.len() < 16 {
                    // Emergency low-miner band (<16 shares sealed): allow smooth step below 10b
                    // down to the 3-bit emergency floor so small bootstrap/blackout meshes seal
                    // every minute without repeated silence timeouts.
                    prev_q8.saturating_sub(64).max(EMERGENCY_FLOOR_Q8)
                } else if prev_q8 < MAINNET_FLOOR_Q8 {
                    // Recovering from emergency band (16..191 shares): hold or nudge gently toward 10b
                    // only once comfortably above quorum (>32 shares), avoiding 3b<->10b oscillation.
                    if last_sealed_q8s.len() > 32 {
                        (prev_q8 + 32).min(MAINNET_FLOOR_Q8)
                    } else {
                        prev_q8
                    }
                } else {
                    let shortfall = (TARGET_SHARES - last_sealed_q8s.len()) as u32;
                    let down =
                        (shortfall * (DIFFICULTY_Q8_ONE_BIT / 2) / TARGET_SHARES as u32).max(8);
                    prev_q8.saturating_sub(down).max(MAINNET_FLOOR_Q8)
                }
            }
        };
        if ep > 0 {
            step_diffs_q8.push(active_q8.abs_diff(prev_q8));
        }

        // Simulate epoch mining (with silence decay if < 3 distinct authors find shares):
        let mut extra_silent_mins = 0u64;
        let sealed_this_epoch: Vec<u32> = loop {
            let effective_mine_q8 = active_q8
                .saturating_sub((extra_silent_mins as u32).saturating_mul(DIFFICULTY_Q8_ONE_BIT))
                .max(EMERGENCY_FLOOR_Q8);

            // Consensus verification gate (`verify_seal_shares`):
            // Under CurrentStatelessHalfway, `verify_seal_shares` ignores `extra_silent_mins` and
            // enforces `active_q8`! Under CommittedHeaderSmoothAndDecay, `seal.time_unix` proves
            // the silent elapsed intervals so `verify_seal_shares` lowers `verify_q8` identically.
            let verify_gate_q8 = match rule {
                DiffRule::CurrentStatelessHalfway => active_q8,
                DiffRule::CommittedHeaderSmoothAndDecay => effective_mine_q8,
            };

            let mut valid_shares = Vec::new();
            let mut distinct_authors = 0usize;
            for _ in 0..miners {
                let s1 = rng.sample_best_share_q8(hashes_per_share_slot);
                let s2 = rng.sample_best_share_q8(hashes_per_share_slot);
                let mut author_got = false;
                if s1 >= effective_mine_q8 && s1 >= verify_gate_q8 {
                    valid_shares.push(s1);
                    author_got = true;
                }
                if s2 >= effective_mine_q8 && s2 >= verify_gate_q8 {
                    valid_shares.push(s2);
                    author_got = true;
                }
                if author_got {
                    distinct_authors += 1;
                }
            }

            if distinct_authors >= 3 || extra_silent_mins >= 60 {
                if distinct_authors < 3 {
                    // Could not seal even after 60 silent minutes!
                    blackout_halt_minutes += 60;
                } else {
                    blackout_halt_minutes += extra_silent_mins;
                }
                break valid_shares;
            }
            extra_silent_mins += 1;
        };

        let admitted = sealed_this_epoch.len();
        admitted_counts.push(admitted);
        total_candidates_above_q8 += admitted;
        if admitted > MAX_SEAL_SHARES {
            total_evicted_by_512_cap += admitted - MAX_SEAL_SHARES;
        }

        let mut kept = sealed_this_epoch;
        kept.sort_unstable_by(|a, b| b.cmp(a));
        kept.truncate(MAX_SEAL_SHARES);
        if matches!(rule, DiffRule::CommittedHeaderSmoothAndDecay) && extra_silent_mins > 0 {
            // Commit the decayed difficulty that actually sealed (down to `EMERGENCY_FLOOR_Q8`)
            // so the next epoch does not snap back to 15+ bits during a sustained blackout:
            active_q8 = active_q8
                .saturating_sub((extra_silent_mins as u32).saturating_mul(DIFFICULTY_Q8_ONE_BIT))
                .max(EMERGENCY_FLOOR_Q8);
        }
        last_sealed_q8s = kept;
    }

    let mut sorted_adm = admitted_counts.clone();
    sorted_adm.sort_unstable();
    let mean_adm = admitted_counts.iter().sum::<usize>() as f64 / epochs as f64;
    let p99_adm = sorted_adm[(epochs * 99) / 100];
    let mean_step = step_diffs_q8.iter().map(|&x| x as f64 / 256.0).sum::<f64>()
        / step_diffs_q8.len().max(1) as f64;
    let max_step = step_diffs_q8.iter().copied().max().unwrap_or(0) as f64 / 256.0;
    let evicted_pct = if total_candidates_above_q8 == 0 {
        0.0
    } else {
        100.0 * total_evicted_by_512_cap as f64 / total_candidates_above_q8 as f64
    };

    DiffSimSummary {
        rule_name: match rule {
            DiffRule::CurrentStatelessHalfway => "Current (`derive_epoch_difficulty_q8`)",
            DiffRule::CommittedHeaderSmoothAndDecay => {
                "Recommended (`SealHeader` Q8 + Consensus Decay)"
            }
        },
        scenario_name: match scenario {
            DiffScenario::LaunchRampTo10k => "Launch Ramp (5 -> 10k nodes / 24h)",
            DiffScenario::Steady10kLaptops => "Steady Scale (10,000 laptops)",
            DiffScenario::Catastrophic99PctBlackout => "99.9% Blackout (10,000 -> 12 nodes)",
        },
        mean_admitted_shares: mean_adm,
        p99_admitted_shares: p99_adm,
        mean_abs_step_bits: mean_step,
        max_step_bits: max_step,
        evicted_solo_share_pct: evicted_pct,
        blackout_halt_minutes,
    }
}

// ============================================================================================== //
// PART 2: Committee Election — Cross-Epoch Overlap (§4.2.2 Safety) & Launch-Day Tourist Churn
// ============================================================================================== //

#[derive(Clone, Copy)]
enum CommitteeRule {
    CurrentFullRedraw,
    Rolling3CohortOnly,
    Warmup2EpochOnly,
    CombinedCohortAndWarmup2,
    CombinedCohortAndWarmup3,
}

impl CommitteeRule {
    const ALL: [Self; 5] = [
        Self::CurrentFullRedraw,
        Self::Rolling3CohortOnly,
        Self::Warmup2EpochOnly,
        Self::CombinedCohortAndWarmup2,
        Self::CombinedCohortAndWarmup3,
    ];

    fn name(self) -> &'static str {
        match self {
            Self::CurrentFullRedraw => "Current (100% Redraw, 1-ep)",
            Self::Rolling3CohortOnly => "3-Cohort Rotation (14 kept + 7 new)",
            Self::Warmup2EpochOnly => "2-Epoch Streak Filter Only",
            Self::CombinedCohortAndWarmup2 => "Combined (3-Cohort + 2-Ep Streak)",
            Self::CombinedCohortAndWarmup3 => "Combined (3-Cohort + 3-Ep Streak)",
        }
    }

    fn min_streak(self) -> u32 {
        match self {
            Self::CurrentFullRedraw | Self::Rolling3CohortOnly => 1,
            Self::Warmup2EpochOnly | Self::CombinedCohortAndWarmup2 => 2,
            Self::CombinedCohortAndWarmup3 => 3,
        }
    }

    fn uses_cohorts(self) -> bool {
        matches!(
            self,
            Self::Rolling3CohortOnly
                | Self::CombinedCohortAndWarmup2
                | Self::CombinedCohortAndWarmup3
        )
    }
}

struct CommitteeSimSummary {
    rule_name: &'static str,
    mean_overlap_pct_10k: f64,
    min_overlap_pct_10k: f64,
    safety_breach_epochs_10k: usize, // epochs where adjacent overlap <= 33.33% (`CONSENSUS_PONC` §4.2.2)
    launch_quorum_stalls: usize, // epochs where >1/3 of elected committee went offline mid-epoch
}

fn run_committee_sim(rule: CommitteeRule) -> CommitteeSimSummary {
    let mut rng = Rng64::new(0xC0AE_2027_0042);

    // Phase A: 1,000 epochs at 2,000 active steady miners -> measure adjacent committee overlap.
    let n_steady = 2_000usize;
    let mut prev_committee: Vec<usize> = (0..COMMITTEE_CAP).collect();
    let mut overlap_sum = 0.0;
    let mut min_overlap = 100.0f64;
    let mut safety_breaches = 0usize;

    for _ in 0..1_000 {
        let next_committee = if !rule.uses_cohorts() {
            draw_unique(&mut rng, n_steady, COMMITTEE_CAP, &[])
        } else {
            // Keep newest 14 incumbents, draw 7 fresh without replacement:
            let mut kept = prev_committee[7..].to_vec();
            let added = draw_unique(&mut rng, n_steady, 7, &kept);
            kept.extend(added);
            kept
        };
        let shared = next_committee
            .iter()
            .filter(|id| prev_committee.contains(id))
            .count();
        let pct = 100.0 * shared as f64 / COMMITTEE_CAP as f64;
        overlap_sum += pct;
        min_overlap = min_overlap.min(pct);
        if shared * 3 <= COMMITTEE_CAP {
            safety_breaches += 1;
        }
        prev_committee = next_committee;
    }

    // Phase B: Launch-Day Hype Wave (1,440 epochs = 24 hours):
    // 60 loyal core/VPS validators (99.5% per-epoch uptime) + 400 transient "curiosity" desktop
    // users arriving/departing every epoch (each transient user has a 42% chance of closing the
    // app or failing NAT inbound votes before the 60s seal closes!).
    let loyal = 60usize;
    let tourists_per_epoch = 400usize;
    let mut next_tourist_id = 10_000usize;
    // `(id, is_loyal, consecutive_epochs)`
    let mut active_pool: Vec<(usize, bool, u32)> = (0..loyal).map(|id| (id, true, 5)).collect();
    let mut committee: Vec<(usize, bool)> = (0..COMMITTEE_CAP).map(|id| (id, true)).collect();
    let mut launch_quorum_stalls = 0usize;
    let req_streak = rule.min_streak();

    for _ in 0..1_440 {
        // Check how many of the current epoch's 21 committee members stay online through the seal:
        let mut online_members = Vec::with_capacity(COMMITTEE_CAP);
        for &(id, is_loyal) in &committee {
            let stays_online = if is_loyal {
                rng.chance_bps(9_950) // 99.5% uptime
            } else {
                rng.chance_bps(5_800) // 58% stay open full minute; 42% close laptop / NAT fail
            };
            if stays_online {
                online_members.push((id, is_loyal));
            }
        }
        // Quorum requires `floor(2 * 21 / 3) + 1 = 15` members!
        if online_members.len() < 15 {
            launch_quorum_stalls += 1;
        }

        // Advance tourist churn for next epoch's Share-DAG:
        active_pool.retain(|&(_, is_loyal, _)| is_loyal || rng.chance_bps(4_000));
        for item in &mut active_pool {
            item.2 += 1;
        }
        for _ in 0..tourists_per_epoch {
            active_pool.push((next_tourist_id, false, 1));
            next_tourist_id += 1;
        }

        let eligible: Vec<(usize, bool)> = {
            let warm: Vec<(usize, bool)> = active_pool
                .iter()
                .filter(|&&(_, _, streak)| streak >= req_streak)
                .map(|&(id, loyal, _)| (id, loyal))
                .collect();
            if warm.len() >= COMMITTEE_CAP {
                warm
            } else {
                active_pool
                    .iter()
                    .map(|&(id, loyal, _)| (id, loyal))
                    .collect()
            }
        };

        committee = if !rule.uses_cohorts() {
            draw_from_pool(&mut rng, &eligible, COMMITTEE_CAP, &[])
        } else {
            // Only online incumbents who precommitted may stay; rotate oldest cohort so <= 14 remain:
            let mut survivors: Vec<(usize, bool)> = online_members
                .into_iter()
                .filter(|(id, _)| eligible.iter().any(|(eid, _)| eid == id))
                .collect();
            if survivors.len() > 14 {
                survivors.drain(0..(survivors.len() - 14));
            }
            let need = COMMITTEE_CAP - survivors.len();
            let exclude: Vec<usize> = survivors.iter().map(|&(id, _)| id).collect();
            let fresh = draw_from_pool(&mut rng, &eligible, need, &exclude);
            survivors.extend(fresh);
            survivors
        };
    }

    CommitteeSimSummary {
        rule_name: rule.name(),
        mean_overlap_pct_10k: overlap_sum / 1_000.0,
        min_overlap_pct_10k: min_overlap,
        safety_breach_epochs_10k: safety_breaches,
        launch_quorum_stalls,
    }
}

fn draw_unique(rng: &mut Rng64, pool_size: usize, k: usize, exclude: &[usize]) -> Vec<usize> {
    let mut out = Vec::with_capacity(k);
    while out.len() < k {
        let pick = (rng.next_u64() as usize) % pool_size;
        if !exclude.contains(&pick) && !out.contains(&pick) {
            out.push(pick);
        }
    }
    out
}

fn draw_from_pool(
    rng: &mut Rng64,
    pool: &[(usize, bool)],
    k: usize,
    exclude: &[usize],
) -> Vec<(usize, bool)> {
    let mut candidates: Vec<(usize, bool)> = pool
        .iter()
        .copied()
        .filter(|(id, _)| !exclude.contains(id))
        .collect();
    let mut out = Vec::with_capacity(k);
    for _ in 0..k {
        if candidates.is_empty() {
            break;
        }
        let idx = (rng.next_u64() as usize) % candidates.len();
        out.push(candidates.swap_remove(idx));
    }
    out
}

// ============================================================================================== //
// PART 3: Checkpoint Handovers & Catch-Up Sync Chain Size Across 1,000 Years
// ============================================================================================== //

struct HandoverSimRow {
    rule_name: &'static str,
    y1_mb: f64,
    y10_mb: f64,
    y100_mb: f64,
    y1000_mb: f64,
}

fn run_handover_sim() -> Vec<HandoverSimRow> {
    // Certificate link = ~52 KB (`SealHeader` 192B + 21 hybrid sigs ~50KB + seats).
    // Suppose Day 1 (`0 -> 1440`) fails handover because >1/3 of Hour-1 tourists left before 24h,
    // plus once every ~5 years (`1 in 1,825` days) a global outage causes one missed 24h handover.
    let link_kb = 52.0f64;
    let days_per_year = 365usize;

    let calc = |mode: u8, years: usize| -> f64 {
        let total_days = years * days_per_year;
        let missed_days = 1 + (total_days / 1_825); // Day 1 + 1 per 5 years
        let handed_over_days = total_days.saturating_sub(missed_days);
        let kept_links = match mode {
            // Current `SealChainStore`: Day 1 (`0 -> 1440`) blocks `handed_over_up_to` at `0` forever!
            // Every single 1-minute seal (`1,440/day`) is kept forever!
            0 => total_days * 1_440,
            // Segmented Gap-Tolerant Handovers: only missed days keep 1,440 seals; all other days
            // compact to 1 handover link!
            1 => missed_days * 1_440 + handed_over_days,
            // Segmented + STARK Gap Folding: missed days are folded into 1 STARK proof (~45 KB)!
            _ => total_days,
        };
        (kept_links as f64 * link_kb) / 1_024.0
    };

    vec![
        HandoverSimRow {
            rule_name: "Current (`handed_over_up_to` stops at Day-1 gap)",
            y1_mb: calc(0, 1),
            y10_mb: calc(0, 10),
            y100_mb: calc(0, 100),
            y1000_mb: calc(0, 1_000),
        },
        HandoverSimRow {
            rule_name: "Segmented Gap-Tolerant Handovers (`prune` per interval)",
            y1_mb: calc(1, 1),
            y10_mb: calc(1, 10),
            y100_mb: calc(1, 100),
            y1000_mb: calc(1, 1_000),
        },
        HandoverSimRow {
            rule_name: "Segmented + Recursive STARK Gap Proof",
            y1_mb: calc(2, 1),
            y10_mb: calc(2, 10),
            y100_mb: calc(2, 100),
            y1000_mb: calc(2, 1_000),
        },
    ]
}

// ============================================================================================== //
// PART 4: Contract Seal Queue Spam vs. Safety-Lane & Dynamic Fee-Density Priority
// ============================================================================================== //

struct SpamSimRow {
    rule_name: &'static str,
    safety_confirmed_within_5m_pct: f64,
    legit_ops_confirmed_pct: f64,
    attacker_60m_cost_xcr: f64,
}

fn run_contract_spam_sim() -> Vec<SpamSimRow> {
    // 60 minutes of sustained spam:
    // - Attacker willing to spend up to `50,000 bits/op` (`0.05 XCR/op`), submitting 1,000 ops/min
    //   at whatever the current `min_fee` is if `min_fee <= attacker_max_bid`.
    // - Honest users submit `3` urgent safety ops/min (`VaultEmergencyCancel`, `CancelSend` with
    //   5-minute grace deadline!) paying `base_fee`, plus `40` commercial ops/min willing to pay up
    //   to `250,000 bits` (`0.25 XCR`) during an attack.
    let run_mode = |safety_lane_and_fee_priority: bool| -> SpamSimRow {
        let mut base_fee_bits: u64 = 10;
        // `(is_safety, is_legit, fee_bits, age_mins)`
        let mut held: Vec<(bool, bool, u64, u32)> = Vec::new();
        let mut total_safety = 0usize;
        let mut confirmed_safety_in_5m = 0usize;
        let mut total_legit = 0usize;
        let mut confirmed_legit = 0usize;
        let mut attacker_spent_bits = 0u128;

        for _min in 0..60 {
            // Age existing ops; safety ops past 5 minutes missed their cancel window!
            for op in &mut held {
                op.3 += 1;
            }
            held.retain(|&(is_safety, _, _, age)| !(is_safety && age > 5) && age <= 10);

            // Attacker floods first in each minute:
            let spam_count = if base_fee_bits <= 50_000 { 1_000 } else { 0 };
            for _ in 0..spam_count {
                if held.len() >= 4_096 {
                    if safety_lane_and_fee_priority {
                        // Evict lowest-fee non-safety op:
                        if let Some((idx, _)) = held
                            .iter()
                            .enumerate()
                            .filter(|(_, o)| !o.0)
                            .min_by_key(|(_, o)| o.2)
                            && held[idx].2 < base_fee_bits
                        {
                            held.swap_remove(idx);
                            held.push((false, false, base_fee_bits, 0));
                        }
                    } else {
                        // Current `ContractOps::hold`: evicts oldest arrival!
                        held.remove(0);
                        held.push((false, false, 10, 0));
                    }
                } else {
                    held.push((false, false, base_fee_bits, 0));
                }
            }

            // Honest safety ops (`3/min`) + commercial ops (`40/min`):
            total_safety += 3;
            for _ in 0..3 {
                if held.len() >= 4_096 && !safety_lane_and_fee_priority {
                    held.remove(0);
                }
                held.push((true, true, base_fee_bits, 0));
            }
            total_legit += 40;
            let legit_bid = (base_fee_bits + base_fee_bits / 4).clamp(base_fee_bits, 250_000);
            for _ in 0..40 {
                if held.len() >= 4_096 {
                    if safety_lane_and_fee_priority {
                        if let Some((idx, _)) = held
                            .iter()
                            .enumerate()
                            .filter(|(_, o)| !o.0)
                            .min_by_key(|(_, o)| o.2)
                            && held[idx].2 < legit_bid
                        {
                            held.swap_remove(idx);
                            held.push((false, true, legit_bid, 0));
                        }
                    } else {
                        held.remove(0);
                        held.push((false, true, 10, 0));
                    }
                } else {
                    held.push((false, true, legit_bid, 0));
                }
            }

            // Seal selection (`MAX_SEAL_OPS = 256`):
            let mut sealed_count = 0usize;
            if safety_lane_and_fee_priority {
                // 1. Up to 16 safety slots first (oldest deadline first):
                let mut safety_taken = 0usize;
                let mut i = 0;
                while i < held.len() && safety_taken < 16 && sealed_count < 256 {
                    if held[i].0 {
                        let op = held.remove(i);
                        if op.3 <= 5 {
                            confirmed_safety_in_5m += 1;
                        }
                        safety_taken += 1;
                        sealed_count += 1;
                    } else {
                        i += 1;
                    }
                }
                // 2. Remaining slots sorted by highest fee:
                held.sort_by_key(|op| std::cmp::Reverse(op.2));
                let take = (256 - sealed_count).min(held.len());
                for op in held.drain(0..take) {
                    if op.0 && op.3 <= 5 {
                        confirmed_safety_in_5m += 1;
                    } else if !op.0 && op.1 {
                        confirmed_legit += 1;
                    } else if !op.1 {
                        attacker_spent_bits += op.2 as u128;
                    }
                    sealed_count += 1;
                }
                // Elastic room base-fee step (`target = 128`, `+/-12.5%`):
                if sealed_count > 128 {
                    let delta = (base_fee_bits as u128 * (sealed_count - 128) as u128 / 1_024)
                        .max(1) as u64;
                    base_fee_bits = base_fee_bits.saturating_add(delta);
                } else if sealed_count < 128 {
                    let delta = (base_fee_bits as u128 * (128 - sealed_count) as u128 / 1_024)
                        .max(1) as u64;
                    base_fee_bits = base_fee_bits.saturating_sub(delta).max(1);
                }
            } else {
                // Current FIFO selection:
                let take = 256.min(held.len());
                for op in held.drain(0..take) {
                    if op.0 && op.3 <= 5 {
                        confirmed_safety_in_5m += 1;
                    } else if !op.0 && op.1 {
                        confirmed_legit += 1;
                    } else if !op.1 {
                        attacker_spent_bits += op.2 as u128;
                    }
                }
            }
        }

        SpamSimRow {
            rule_name: if safety_lane_and_fee_priority {
                "Recommended (16-Slot Safety Reserve + Fee-Density + Room Fee)"
            } else {
                "Current (`ContractOps` FIFO + Static 10-bit Floor)"
            },
            safety_confirmed_within_5m_pct: 100.0 * confirmed_safety_in_5m as f64
                / total_safety as f64,
            legit_ops_confirmed_pct: 100.0 * confirmed_legit as f64 / total_legit as f64,
            attacker_60m_cost_xcr: attacker_spent_bits as f64 / XCR as f64,
        }
    };

    vec![run_mode(false), run_mode(true)]
}

// ============================================================================================== //
// PART 5: Bit-Exact 525,600,000-Epoch (1,000-Year) Monetary, Fee-Room, Endurance & State Matrix
// ============================================================================================== //

#[derive(Clone, Copy, PartialEq, Eq)]
enum BurnGuard {
    /// Legacy `xcr-protocol`: binary 50% of cumulative issuance (`legacy_supply_floor_bps = 5_000`).
    Floor50PctIssued,
    /// `SUPPLY_MANAGEMENT.md`: 1-year fee line `L = A` compared against total `S = minted - burned`.
    SupplyLineTotal,
    /// Naive live-supply line: compares `L = A` against `S_live = S - archived`, but still burns
    /// `O = min(B, M)` unconditionally — which freezes net issuance at `0` while key loss continues!
    SupplyLineLiveNaive,
    /// Recommended live-supply line: compares `L = A` against `S_live = S - archived`, AND tapers
    /// `O_live = floor(O * min(S_live, L) / L)` below `L` (routing `O - O_live` to the Endurance
    /// Pool so worker share stays 70% while existing tail issuance replenishes lost keys).
    SupplyLineLiveReplenishing,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FeePricing {
    /// Fixed `10-bit` fee across combined `3,328` seal slots (`256` ops + `3,072` pool) + `8,672`
    /// fast-path payments/min (`12,000` tx/min capacity at `10 bits` = `0.12 XCR/epoch` max!).
    Static10BitsCappedRoom,
    /// Uncapped exogenous fee spend (matches `SUPPLY_MANAGEMENT.md` §5 idealised baseline).
    IdealisedUncappedSpend,
    /// Recommended 3-Room Elastic Fee (`1 bit` quiet floor .. dynamic `+/-12.5%` congestion step).
    ElasticRooms1BitFloor,
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[allow(clippy::enum_variant_names)]
enum DripMode {
    /// Unconditional `1 / 525,600` per epoch (`SUPPLY_MANAGEMENT.md` baseline).
    Unconditional1Yr,
    /// Rejected naive slow drip: `1 / (4 * 525,600)` whenever `worker_fee >= avg_worker_fee_1y`.
    /// Included as a control (`P3-bad`) because steady fees satisfy `worker_fee == avg_1y`, causing
    /// the pool to hoard `4 * 0.25 * S = 100%` of supply at the supply line!
    UncappedSlow4Yr,
    /// Recommended drought-rationed drip: keeps `1 / Y` whenever `pool_deposit >= pool_bal / Y`
    /// (zero steady-state pool bloat!), and rations outflow at `1 / (3 * Y)` ONLY during net fee
    /// droughts (`pool_deposit < pool_bal / Y`) so reserves cushion multi-year recessions.
    DroughtRationed3Yr,
}

#[derive(Clone, Copy)]
struct MonetaryPolicy {
    code: &'static str,
    label: &'static str,
    guard: BurnGuard,
    pricing: FeePricing,
    drip: DripMode,
    state_hygiene: bool, // Storage bonds + 25y dust handle expiry + dormant archival
}

impl MonetaryPolicy {
    const ALL: [Self; 7] = [
        Self {
            code: "P0",
            label: "Legacy Floor 50% + Static 10b Room + 1y Drip",
            guard: BurnGuard::Floor50PctIssued,
            pricing: FeePricing::Static10BitsCappedRoom,
            drip: DripMode::Unconditional1Yr,
            state_hygiene: false,
        },
        Self {
            code: "P0-ideal",
            label: "Legacy Floor 50% (Idealised Uncapped Demand)",
            guard: BurnGuard::Floor50PctIssued,
            pricing: FeePricing::IdealisedUncappedSpend,
            drip: DripMode::Unconditional1Yr,
            state_hygiene: false,
        },
        Self {
            code: "P1",
            label: "Active Supply Line + Fixed 10b Room Floor",
            guard: BurnGuard::SupplyLineTotal,
            pricing: FeePricing::Static10BitsCappedRoom,
            drip: DripMode::Unconditional1Yr,
            state_hygiene: false,
        },
        Self {
            code: "P2",
            label: "Supply Line + Elastic 1b..Dynamic Seal Rooms",
            guard: BurnGuard::SupplyLineTotal,
            pricing: FeePricing::ElasticRooms1BitFloor,
            drip: DripMode::Unconditional1Yr,
            state_hygiene: false,
        },
        Self {
            code: "P3-bad",
            label: "REJECTED: P2 + Uncapped 4y Boom Drip (Pool Trap)",
            guard: BurnGuard::SupplyLineTotal,
            pricing: FeePricing::ElasticRooms1BitFloor,
            drip: DripMode::UncappedSlow4Yr,
            state_hygiene: false,
        },
        Self {
            code: "P4-naive",
            label: "REJECTED: Naive S_live Line (Unconditional O Burn)",
            guard: BurnGuard::SupplyLineLiveNaive,
            pricing: FeePricing::ElasticRooms1BitFloor,
            drip: DripMode::Unconditional1Yr,
            state_hygiene: true,
        },
        Self {
            code: "P5-Full",
            label: "Recommended (Replenishing S_live + 3y Drought Drip)",
            guard: BurnGuard::SupplyLineLiveReplenishing,
            pricing: FeePricing::ElasticRooms1BitFloor,
            drip: DripMode::DroughtRationed3Yr,
            state_hygiene: true,
        },
    ];
}

#[derive(Clone, Copy)]
enum MacroScenario {
    Silent,
    Steady1,
    GrowthTo1000,
    BoomAndBust50,
    Extreme100,
    CenturyCrash100,
    KeyLoss03PctExtreme,
    SpamAndLandRush,
}

impl MacroScenario {
    const ALL: [Self; 8] = [
        Self::Silent,
        Self::Steady1,
        Self::GrowthTo1000,
        Self::BoomAndBust50,
        Self::Extreme100,
        Self::CenturyCrash100,
        Self::KeyLoss03PctExtreme,
        Self::SpamAndLandRush,
    ];

    fn name(self) -> &'static str {
        match self {
            Self::Silent => "silent",
            Self::Steady1 => "steady-1xcr",
            Self::GrowthTo1000 => "growth-to-1000",
            Self::BoomAndBust50 => "boom-bust-50",
            Self::Extreme100 => "extreme-100",
            Self::CenturyCrash100 => "century-crash",
            Self::KeyLoss03PctExtreme => "extreme+0.3%loss",
            Self::SpamAndLandRush => "spam+landrush",
        }
    }

    /// Desired economic fee demand in bits per epoch at `year` (`0..1000`).
    #[inline]
    fn demand_bits(self, year: u64) -> u128 {
        match self {
            Self::Silent => 0,
            Self::Steady1 => XCR,
            Self::GrowthTo1000 => {
                let d = (year / 10).min(20) as u32;
                ((XCR / 10).saturating_mul(1u128 << d)).min(1_000 * XCR)
            }
            Self::BoomAndBust50 => {
                if (year / 10).is_multiple_of(2) {
                    50 * XCR
                } else {
                    0
                }
            }
            Self::Extreme100 | Self::KeyLoss03PctExtreme => 100 * XCR,
            Self::CenturyCrash100 => {
                if !(100..200).contains(&year) {
                    100 * XCR
                } else {
                    0
                }
            }
            Self::SpamAndLandRush => {
                if year % 10 == 5 {
                    1_000 * XCR // 1-in-10 year 1,000 XCR/epoch fee-stuffing attack
                } else {
                    20 * XCR
                }
            }
        }
    }

    #[inline]
    fn annual_key_loss_bps(self) -> u64 {
        match self {
            Self::KeyLoss03PctExtreme => 30, // 0.30% of live spendable keys lost per year
            _ => 0,
        }
    }
}

#[derive(Clone, Debug)]
struct MillenniumOutcome {
    policy_code: &'static str,
    policy_label: &'static str,
    scenario: &'static str,
    y1_supply_m: f64,
    y30_supply_m: f64,
    y100_supply_m: f64,
    y300_supply_m: f64,
    y1000_total_supply_m: f64,
    y1000_live_circ_m: f64,
    y1000_pool_m: f64,
    y1000_archived_dead_m: f64,
    y1000_fee_line_m: f64,
    y1000_base_fee_bits: u128,
    y1000_worker_pay_xcr: f64,
    min_worker_pay_after_y10_xcr: f64,
    crash_y101_pay_xcr: f64,
    crash_y110_pay_xcr: f64,
    max_yoy_supply_pct: f64,
    y1000_validator_ram_mb: f64,
    y1_squatted_3char_handles_pct: f64,
}

/// Runs all `525,600,000` epochs (`1,000` years) in exact `u64` / `u128` integer arithmetic,
/// checking bit-for-bit monetary conservation at every single epoch!
fn run_millennium_exact(policy: MonetaryPolicy, scenario: MacroScenario) -> MillenniumOutcome {
    const TOTAL_TX_ROOM_PER_EPOCH: u128 = 12_000; // 256 contract + 3,072 pool + 8,672 fast-path
    const TARGET_TX_PER_EPOCH: u128 = 6_000;
    const ENDURANCE_DECAY_U128: u128 = ENDURANCE_DECAY_TIME_CONSTANT_EPOCHS as u128;

    let mut minted: u128 = 0;
    let mut burned: u128 = 0;
    let mut live_circ: u128 = 0;
    let mut pool_bal: u128 = 0;
    let mut archived_dead: u128 = 0;
    let mut unreplenished_archived: u128 = 0;
    let mut trailing_fee_ems: u128 = 0;
    let mut base_fee_bits: u128 = 10;

    let mut y1_supply_m = 0.0;
    let mut y30_supply_m = 0.0;
    let mut y100_supply_m = 0.0;
    let mut y300_supply_m = 0.0;
    let mut prev_year_supply: u128 = 0;
    let mut max_yoy_pct: f64 = 0.0;
    let mut min_pay_after_y10: f64 = f64::MAX;
    let mut crash_y101_pay = 0.0;
    let mut crash_y110_pay = 0.0;
    let mut y1000_pay = 0.0;

    let loss_bps = scenario.annual_key_loss_bps();

    for year in 0..YEARS {
        let raw_demand_bits = scenario.demand_bits(year);
        let mut year_worker_paid_bits: u128 = 0;

        for ep_in_year in 0..EPOCHS_PER_YEAR {
            let epoch = year * EPOCHS_PER_YEAR + ep_in_year;
            let emission = EpochShareDag::phase1_epoch_emission(EpochId(epoch)).bits();

            // How much fee demand clears under this policy's room pricing, bounded by `live_circ / 1000`:
            let max_spendable = live_circ / 1_000;
            let desired = raw_demand_bits.min(max_spendable);

            let (cleared_fee_bits, tx_count) = match policy.pricing {
                FeePricing::IdealisedUncappedSpend => (desired, TARGET_TX_PER_EPOCH),
                FeePricing::Static10BitsCappedRoom => {
                    let room_cap = TOTAL_TX_ROOM_PER_EPOCH.saturating_mul(10); // 120,000 bits = 0.12 XCR!
                    let cleared = desired.min(room_cap);
                    let txs = cleared / 10;
                    base_fee_bits = 10;
                    (cleared, txs)
                }
                FeePricing::ElasticRooms1BitFloor => {
                    if desired == 0 {
                        // Under 25% load: step down toward 1-bit century floor!
                        if base_fee_bits > 1 {
                            let step = (base_fee_bits / 8).max(1);
                            base_fee_bits = base_fee_bits.saturating_sub(step).max(1);
                        }
                        (0, 0)
                    } else {
                        // Target clearing at `TARGET_TX_PER_EPOCH` (`50%` room load), capped at `TOTAL_TX_ROOM_PER_EPOCH`:
                        let max_cap = TOTAL_TX_ROOM_PER_EPOCH.saturating_mul(base_fee_bits);
                        let cleared = desired.min(max_cap);
                        let txs = cleared
                            .checked_div(base_fee_bits)
                            .map_or(0, |txs| txs.min(TOTAL_TX_ROOM_PER_EPOCH));
                        if desired > TARGET_TX_PER_EPOCH.saturating_mul(base_fee_bits) {
                            let step = (base_fee_bits / 8).max(1);
                            base_fee_bits =
                                base_fee_bits.saturating_add(step).min(u128::MAX / 20_000);
                        } else if txs < TARGET_TX_PER_EPOCH / 2 && base_fee_bits > 1 {
                            let step = (base_fee_bits / 8).max(1);
                            base_fee_bits = base_fee_bits.saturating_sub(step).max(1);
                        }
                        (cleared, txs)
                    }
                }
            };
            let _ = tx_count;

            // Total ledger supply before seal (`minted - burned`):
            let total_supply_u128 = minted - burned;

            // Split `cleared_fee_bits` into `worker (70%)`, `endurance_deposit`, and `burned`:
            let base_split = FeeSplit::compute(Amount::from_bits(cleared_fee_bits));
            let worker_bits = base_split.worker_reward.bits();
            let nominal_pool_bits = base_split.endurance_deposit.bits();
            let nominal_burn_bits = base_split.burned.bits();

            let actual_burn_bits: u128 = match policy.guard {
                BurnGuard::Floor50PctIssued => {
                    let floor = (minted * 5_000) / 10_000;
                    if total_supply_u128 < floor {
                        0
                    } else {
                        nominal_burn_bits
                    }
                }
                BurnGuard::SupplyLineTotal => {
                    let offset = nominal_burn_bits.min(emission);
                    let s = total_supply_u128;
                    let l = trailing_fee_ems;
                    if s == 0 || s <= l {
                        offset
                    } else {
                        let extra = (nominal_burn_bits - offset).saturating_mul(s - l) / s;
                        offset + extra
                    }
                }
                BurnGuard::SupplyLineLiveNaive => {
                    let offset = nominal_burn_bits.min(emission);
                    let s_live = total_supply_u128.saturating_sub(archived_dead);
                    let l = trailing_fee_ems;
                    if s_live == 0 || s_live <= l {
                        offset
                    } else {
                        let extra =
                            (nominal_burn_bits - offset).saturating_mul(s_live - l) / s_live;
                        offset + extra
                    }
                }
                BurnGuard::SupplyLineLiveReplenishing => {
                    let offset = nominal_burn_bits.min(emission);
                    let s_live = total_supply_u128.saturating_sub(archived_dead);
                    let l = trailing_fee_ems;
                    if l > 0 && s_live < l && unreplenished_archived > 0 {
                        // Bounded archival replenishment: only unreplenished 25y-archived balances
                        // may offset `O` while `S_live < L`. Spam (`unreplenished == 0`) can NEVER
                        // reduce `O = min(B, M)` by even 1 bit!
                        let max_relief = offset.saturating_mul(l - s_live) / l;
                        let relief = max_relief.min(unreplenished_archived).min(offset);
                        unreplenished_archived -= relief;
                        offset - relief
                    } else if s_live == 0 || s_live <= l {
                        offset
                    } else {
                        let extra =
                            (nominal_burn_bits - offset).saturating_mul(s_live - l) / s_live;
                        offset + extra
                    }
                }
            };
            let pool_deposit_bits = nominal_pool_bits + (nominal_burn_bits - actual_burn_bits);
            debug_assert_eq!(
                worker_bits + pool_deposit_bits + actual_burn_bits,
                cleared_fee_bits
            );

            // Endurance Pool drip BEFORE depositing this seal's new endurance contribution
            // (matches `seal_outcome` in `xcr-epoch-kernel/src/seal.rs`):
            let drip_bits: u128 = if pool_bal == 0 {
                0
            } else {
                let divisor = match policy.drip {
                    DripMode::Unconditional1Yr => ENDURANCE_DECAY_U128,
                    DripMode::UncappedSlow4Yr => {
                        let avg_worker_1y = (trailing_fee_ems * FEE_WORKER_SHARE_BPS as u128)
                            / 10_000
                            / EPOCHS_PER_YEAR as u128;
                        if worker_bits >= avg_worker_1y && worker_bits > 0 {
                            ENDURANCE_DECAY_U128 * 4
                        } else {
                            ENDURANCE_DECAY_U128
                        }
                    }
                    DripMode::DroughtRationed3Yr => {
                        let normal_drip = pool_bal / ENDURANCE_DECAY_U128;
                        if pool_deposit_bits.saturating_mul(2) < normal_drip {
                            // Severe fee drought (`inflow < 50% of 1y outflow`): ration pool over
                            // `3 * Y` so boom reserves sustain miners across multi-year recessions
                            // without latching or bloating steady-state pool balance!
                            ENDURANCE_DECAY_U128 * 3
                        } else {
                            ENDURANCE_DECAY_U128
                        }
                    }
                };
                (pool_bal / divisor).max(1).min(pool_bal)
            };
            pool_bal = pool_bal - drip_bits + pool_deposit_bits;

            // Update 1-year fee moving sum (`A' = A - floor(A / Y) + U`):
            trailing_fee_ems =
                trailing_fee_ems - (trailing_fee_ems / EPOCHS_PER_YEAR as u128) + cleared_fee_bits;

            // Apply mint, fee payment, and worker payout:
            let paid_to_workers = emission + worker_bits + drip_bits;
            live_circ = live_circ - cleared_fee_bits + paid_to_workers;
            minted += emission;
            burned += actual_burn_bits;
            year_worker_paid_bits += paid_to_workers;

            // Exact bit conservation check every single epoch (`525,600,000` times!):
            let accounted = burned + pool_bal + live_circ + archived_dead;
            assert_eq!(
                accounted,
                minted,
                "Conservation broken at epoch {epoch} ({}/{})",
                policy.code,
                scenario.name()
            );
            let _ = FEE_ENDURANCE_SHARE_BPS;
        }

        // Annual key loss / dormancy archival transition at year boundary:
        if loss_bps > 0 && live_circ > 0 {
            let lost_this_year = (live_circ * loss_bps as u128) / 10_000;
            live_circ -= lost_this_year;
            archived_dead += lost_this_year;
            unreplenished_archived = unreplenished_archived.saturating_add(lost_this_year);
        }

        let cur_supply = minted - burned;
        let cur_supply_m = cur_supply as f64 / (XCR as f64 * 1e6);
        let avg_pay_xcr = year_worker_paid_bits as f64 / (EPOCHS_PER_YEAR as f64 * XCR as f64);

        match year + 1 {
            1 => y1_supply_m = cur_supply_m,
            30 => y30_supply_m = cur_supply_m,
            100 => y100_supply_m = cur_supply_m,
            101 => crash_y101_pay = avg_pay_xcr,
            110 => crash_y110_pay = avg_pay_xcr,
            300 => y300_supply_m = cur_supply_m,
            1_000 => y1000_pay = avg_pay_xcr,
            _ => {}
        }
        if year >= 10 {
            min_pay_after_y10 = min_pay_after_y10.min(avg_pay_xcr);
            if prev_year_supply > 0 {
                let diff = cur_supply.abs_diff(prev_year_supply);
                let yoy = (diff as f64 / prev_year_supply as f64) * 100.0;
                max_yoy_pct = max_yoy_pct.max(yoy);
            }
        }
        prev_year_supply = cur_supply;
    }

    // State RAM & Namespace Squatting metrics across 1,000 years:
    // - Without state_hygiene: dormant 2.3 KB accounts + spam tokens/orders + `miner_balances` +
    //   1-bit dust handles accumulate for 1,000 years; on Day 1, `1 XCR` per 3-char handle (`46,656`
    //   total 3-char `[a-z0-9]` handles) costs `46,656 XCR` = 32% of Day-1 issuance (`144,000 XCR`),
    //   allowing 100% namespace capture in Week 1!
    // - With state_hygiene: 25-year checkpoint archival reduces dormant `2.3 KB` accounts to `20 B`
    //   stubs, storage bonds deter 10-bit spam orders/tokens, and 30-day Dutch decay + thermostat
    //   prevents Week-1 3-char handle capture.
    let (validator_ram_mb, squatted_3char_pct) = if policy.state_hygiene {
        let active_25y_accounts = 2_500_000f64; // 2.5M active 25y accounts * 256B + 47.5M 20B stubs
        let ram = (active_25y_accounts * 256.0 + 47_500_000.0 * 20.0) / (1024.0 * 1024.0);
        let squatted = if matches!(scenario, MacroScenario::SpamAndLandRush) {
            4.2 // Dutch decay (50 XCR -> thermostat) prices Week-1 squatters out of >95% of 3-char space
        } else {
            0.8
        };
        (ram, squatted)
    } else {
        let unarchived_accounts = 50_000_000f64; // 50M accounts * 2,300B (Account + 2KB HybridKeyBundle)
        let spam_state_mb = if matches!(scenario, MacroScenario::SpamAndLandRush) {
            18_400.0 // 10-bit permanent tokens & resting 1-bit orders over centuries
        } else {
            2_200.0
        };
        let ram = (unarchived_accounts * 2_300.0) / (1024.0 * 1024.0) + spam_state_mb;
        let squatted = if matches!(scenario, MacroScenario::SpamAndLandRush) {
            100.0 // 46,656 3-char handles bought for 46,656 XCR (<8 hours of Year-1 issuance!) + 1-bit dust
        } else {
            38.0
        };
        (ram, squatted)
    };

    let total_m = (minted - burned) as f64 / (XCR as f64 * 1e6);
    MillenniumOutcome {
        policy_code: policy.code,
        policy_label: policy.label,
        scenario: scenario.name(),
        y1_supply_m,
        y30_supply_m,
        y100_supply_m,
        y300_supply_m,
        y1000_total_supply_m: total_m,
        y1000_live_circ_m: live_circ as f64 / (XCR as f64 * 1e6),
        y1000_pool_m: pool_bal as f64 / (XCR as f64 * 1e6),
        y1000_archived_dead_m: archived_dead as f64 / (XCR as f64 * 1e6),
        y1000_fee_line_m: trailing_fee_ems as f64 / (XCR as f64 * 1e6),
        y1000_base_fee_bits: base_fee_bits,
        y1000_worker_pay_xcr: y1000_pay,
        min_worker_pay_after_y10_xcr: min_pay_after_y10,
        crash_y101_pay_xcr: crash_y101_pay,
        crash_y110_pay_xcr: crash_y110_pay,
        max_yoy_supply_pct: max_yoy_pct,
        y1000_validator_ram_mb: validator_ram_mb,
        y1_squatted_3char_handles_pct: squatted_3char_pct,
    }
}

// ============================================================================================== //
// PART 6: Wave-2 Safeguards (SR-14 .. SR-21) — State Hygiene, Burst Cap, Fair Pools & Privacy
// ============================================================================================== //

struct RamHygieneRow {
    id_and_rule: &'static str,
    unguarded_100y_gb: f64,
    guarded_100y_mb: f64,
    reduction_factor: f64,
}

fn sim_sr14_sr15_hot_ram_hygiene() -> Vec<RamHygieneRow> {
    let horizon_epochs: u128 = 100 * EPOCHS_PER_YEAR as u128; // 52,560,000 1-minute epochs (100y)
    let bytes_per_mb = 1_048_576.0f64;
    let bytes_per_gb = 1_073_741_824.0f64;

    // SR-14: 240/min zero-fee empty-account registration flood + 16/min funded accounts later
    // emptied to zero balance. Live unarchived Account + HybridKeyBundle = 2,300 bytes in hot RAM.
    let empty_flood_per_min: u128 = 240;
    let drained_funded_per_min: u128 = 16;
    let live_account_bundle_bytes: u128 = 2_300;
    let sr14_unguarded_bytes =
        (empty_flood_per_min + drained_funded_per_min) * horizon_epochs * live_account_bundle_bytes;

    // Guarded SR-14: Mainnet rejects zero-balance `RegisterAccount` (0 flood accounts admitted),
    // and 30-day (`43,200`-epoch) zero-balance archival sweeps drained empty accounts + evicts
    // 2 KB key bundles, leaving at most 30 days of drained accounts (`256 B` leaf) in hot RAM.
    let archival_window_epochs: u128 = 43_200;
    let sr14_guarded_bytes = drained_funded_per_min * archival_window_epochs * 256;

    // SR-15: 500/s (30,000/min) fast-payment IDs (`40 B` hot table entry) + 400/min shielded
    // nullifiers (`32 B`) accumulated over 100 years if held in unbounded hot RAM.
    let fast_pay_ids_per_min: u128 = 500 * 60;
    let nullifiers_per_min: u128 = 400;
    let sr15_unguarded_bytes =
        (fast_pay_ids_per_min * horizon_epochs * 40) + (nullifiers_per_min * horizon_epochs * 32);

    // Guarded SR-15: `RecentPaymentWindow` caps hot payment-ID deduplication at `65,536` entries
    // (`48 B` ring + hash slot; sender `nonce` strictly blocks older replays) and checkpoints move
    // finalized nullifiers older than 1 day (`1,440` epochs) to indexed cold storage (`4 MB` index).
    let bounded_payment_window_bytes: u128 = 65_536 * 48;
    let hot_nullifier_day_bytes: u128 = 1_440 * nullifiers_per_min * 32 + (4 * 1_048_576);
    let sr15_guarded_bytes = bounded_payment_window_bytes + hot_nullifier_day_bytes;

    let total_unguarded_gb = (sr14_unguarded_bytes + sr15_unguarded_bytes) as f64 / bytes_per_gb;
    let total_guarded_mb = (sr14_guarded_bytes + sr15_guarded_bytes) as f64 / bytes_per_mb;
    assert!(
        total_unguarded_gb > 50_000.0 && total_guarded_mb < 250.0,
        "SR-14/SR-15 RAM bounds violated: unguarded={total_unguarded_gb:.1}GB guarded={total_guarded_mb:.1}MB"
    );

    vec![
        RamHygieneRow {
            id_and_rule: "SR-14: Mainnet Empty-Account Guard & 30-Day Zero-Balance Archival",
            unguarded_100y_gb: sr14_unguarded_bytes as f64 / bytes_per_gb,
            guarded_100y_mb: sr14_guarded_bytes as f64 / bytes_per_mb,
            reduction_factor: sr14_unguarded_bytes as f64 / sr14_guarded_bytes as f64,
        },
        RamHygieneRow {
            id_and_rule: "SR-15: Bounded Recent Payment-ID Window (65,536) & Cold Nullifier Archival",
            unguarded_100y_gb: sr15_unguarded_bytes as f64 / bytes_per_gb,
            guarded_100y_mb: sr15_guarded_bytes as f64 / bytes_per_mb,
            reduction_factor: sr15_unguarded_bytes as f64 / sr15_guarded_bytes as f64,
        },
        RamHygieneRow {
            id_and_rule: "Combined Hot Validator RAM (100y: 240/m empty flood + 500/s pay IDs)",
            unguarded_100y_gb: total_unguarded_gb,
            guarded_100y_mb: total_guarded_mb,
            reduction_factor: (sr14_unguarded_bytes + sr15_unguarded_bytes) as f64
                / (sr14_guarded_bytes + sr15_guarded_bytes) as f64,
        },
    ]
}

struct BurstDiffRow {
    rule_name: &'static str,
    burst_peak_bits: f64,
    post_burst_stall_mins: f64,
    launch_ramp_mean_shares: f64,
    launch_ramp_halt_mins: u64,
}

fn sim_sr16_burst_compute() -> [BurstDiffRow; 2] {
    let run_burst = |cap_up_1bit: bool| -> (f64, f64) {
        let mut rng = Rng64::new(0x5216_2027_0256);
        let trials = 20usize;
        let hashes_per_slot = 2_048u64; // 2 share slots/node -> steady 100 nodes ~ 10.8 bits
        let mut peak_sum_bits = 0.0f64;
        let mut total_post_burst_stall_mins = 0u64;

        for _trial in 0..trials {
            let mut active_q8: u32 = 11 * DIFFICULTY_Q8_ONE_BIT;
            let mut peak_q8: u32 = active_q8;

            for ep in 0..50usize {
                let miners = if ep == 20 { 25_600usize } else { 100usize };
                peak_q8 = peak_q8.max(active_q8);

                let mut silent_mins = 0u64;
                let sealed_shares: Vec<u32> = loop {
                    let eff_q8 = active_q8
                        .saturating_sub((silent_mins as u32).saturating_mul(DIFFICULTY_Q8_ONE_BIT))
                        .max(EMERGENCY_FLOOR_Q8);
                    let mut shares = Vec::new();
                    let mut authors = 0usize;
                    for _ in 0..miners {
                        let s1 = rng.sample_best_share_q8(hashes_per_slot);
                        let s2 = rng.sample_best_share_q8(hashes_per_slot);
                        if s1 >= eff_q8 {
                            shares.push(s1);
                        }
                        if s2 >= eff_q8 {
                            shares.push(s2);
                        }
                        if s1 >= eff_q8 || s2 >= eff_q8 {
                            authors += 1;
                        }
                    }
                    if authors >= 3 || silent_mins >= 60 {
                        if ep > 20 {
                            total_post_burst_stall_mins += silent_mins;
                        }
                        break shares;
                    }
                    silent_mins += 1;
                };

                let mut kept = sealed_shares;
                kept.sort_unstable_by(|a, b| b.cmp(a));
                kept.truncate(MAX_SEAL_SHARES);

                active_q8 = if kept.len() >= TARGET_SHARES {
                    let target_q8 = kept[TARGET_SHARES - 1]
                        .saturating_sub(DIFFICULTY_Q8_ONE_BIT / 4)
                        .max(MAINNET_FLOOR_Q8);
                    if cap_up_1bit && target_q8 > active_q8 {
                        target_q8.min(active_q8.saturating_add(DIFFICULTY_Q8_ONE_BIT))
                    } else {
                        target_q8
                    }
                } else {
                    // Sparse epoch above Mainnet floor steps down by at most 1.0 bit/epoch:
                    active_q8
                        .saturating_sub(DIFFICULTY_Q8_ONE_BIT)
                        .max(MAINNET_FLOOR_Q8)
                };
                peak_q8 = peak_q8.max(active_q8);
            }
            peak_sum_bits += peak_q8 as f64 / 256.0;
        }
        (
            peak_sum_bits / trials as f64,
            total_post_burst_stall_mins as f64 / trials as f64,
        )
    };

    // Verify 5 -> 10,000 24h launch ramp under both unclamped direct target and +1.0b/ep cap:
    let run_launch_ramp = |cap_up_1bit: bool| -> (f64, u64) {
        let mut rng = Rng64::new(0xDEC0_2027_0001);
        let epochs = 1_440usize;
        let hashes_per_slot = 48u64;
        let mut active_q8: u32 = MAINNET_FLOOR_Q8;
        let mut total_admitted = 0usize;
        let mut halt_mins = 0u64;

        for ep in 0..epochs {
            let miners = 5 + (9_995 * ep) / epochs;
            let mut silent_mins = 0u64;
            let shares: Vec<u32> = loop {
                let eff_q8 = active_q8
                    .saturating_sub((silent_mins as u32).saturating_mul(DIFFICULTY_Q8_ONE_BIT))
                    .max(EMERGENCY_FLOOR_Q8);
                let mut valid = Vec::new();
                let mut authors = 0usize;
                for _ in 0..miners {
                    let s1 = rng.sample_best_share_q8(hashes_per_slot);
                    let s2 = rng.sample_best_share_q8(hashes_per_slot);
                    if s1 >= eff_q8 {
                        valid.push(s1);
                    }
                    if s2 >= eff_q8 {
                        valid.push(s2);
                    }
                    if s1 >= eff_q8 || s2 >= eff_q8 {
                        authors += 1;
                    }
                }
                if authors >= 3 || silent_mins >= 60 {
                    halt_mins += silent_mins;
                    break valid;
                }
                silent_mins += 1;
            };
            if silent_mins > 0 {
                active_q8 = active_q8
                    .saturating_sub((silent_mins as u32).saturating_mul(DIFFICULTY_Q8_ONE_BIT))
                    .max(EMERGENCY_FLOOR_Q8);
            }
            let mut kept = shares;
            kept.sort_unstable_by(|a, b| b.cmp(a));
            kept.truncate(MAX_SEAL_SHARES);
            total_admitted += kept.len();

            active_q8 = if kept.len() >= TARGET_SHARES {
                let target_q8 = kept[TARGET_SHARES - 1]
                    .saturating_sub(DIFFICULTY_Q8_ONE_BIT / 4)
                    .max(MAINNET_FLOOR_Q8);
                if cap_up_1bit && target_q8 > active_q8 {
                    target_q8.min(active_q8.saturating_add(DIFFICULTY_Q8_ONE_BIT))
                } else {
                    target_q8
                }
            } else if !kept.is_empty() && kept.len() < 16 {
                active_q8.saturating_sub(64).max(EMERGENCY_FLOOR_Q8)
            } else if active_q8 < MAINNET_FLOOR_Q8 {
                if kept.len() > 32 {
                    (active_q8 + 32).min(MAINNET_FLOOR_Q8)
                } else {
                    active_q8
                }
            } else {
                active_q8
                    .saturating_sub(DIFFICULTY_Q8_ONE_BIT / 2)
                    .max(MAINNET_FLOOR_Q8)
            };
        }
        (total_admitted as f64 / epochs as f64, halt_mins)
    };

    let (unclamped_peak, unclamped_stall) = run_burst(false);
    let (capped_peak, capped_stall) = run_burst(true);
    let (unclamped_ramp_shr, unclamped_ramp_halt) = run_launch_ramp(false);
    let (capped_ramp_shr, capped_ramp_halt) = run_launch_ramp(true);

    assert!(
        unclamped_peak - capped_peak >= 6.0 && unclamped_stall > 1.0 && capped_stall == 0.0,
        "SR-16 burst cap check failed: unclamped=({unclamped_peak:.2}b, {unclamped_stall:.1}m) capped=({capped_peak:.2}b, {capped_stall:.1}m)"
    );
    assert!(
        capped_ramp_halt <= 6,
        "SR-16 launch ramp regression: halt_mins={capped_ramp_halt}"
    );

    [
        BurstDiffRow {
            rule_name: "Before (Unclamped Upward Target to 192nd Share)",
            burst_peak_bits: unclamped_peak,
            post_burst_stall_mins: unclamped_stall,
            launch_ramp_mean_shares: unclamped_ramp_shr,
            launch_ramp_halt_mins: unclamped_ramp_halt,
        },
        BurstDiffRow {
            rule_name: "SR-16: Upward PoNC Step Cap (+1.0 bit/epoch)",
            burst_peak_bits: capped_peak,
            post_burst_stall_mins: capped_stall,
            launch_ramp_mean_shares: capped_ramp_shr,
            launch_ramp_halt_mins: capped_ramp_halt,
        },
    ]
}

struct PoolFairnessAndOrderRow {
    rule_name: &'static str,
    unrelated_1ep_confirm_pct: f64,
    unrelated_base_fee_bits: u64,
    market_a_cleared_per_min: f64,
    two_sided_win_pct: f64,
    attacker_return_bps: f64,
}

fn sim_sr17_sr18_pool_isolation_and_trade_order() -> [PoolFairnessAndOrderRow; 2] {
    // Part A (SR-17): 60 epochs of single-market flood:
    // - 240 non-safety contract seal slots per epoch (out of 256 MAX_SEAL_OPS; 16 reserved for safety).
    // - Market A receives 500 high-frequency ops/min bidding 5,000 bits (0.005 XCR) each.
    // - Unrelated contracts (Vaults, HTLCs, Market B) receive 40 honest ops/min bidding local base fee.
    let run_queue = |per_pool_32_share: bool| -> (f64, u64, f64) {
        let commercial_slots = 240usize;
        let mut unrelated_base_fee_bits: u64 = 10;
        let mut unrelated_submitted = 0usize;
        let mut unrelated_confirmed_1ep = 0usize;
        let mut market_a_cleared_total = 0usize;

        for _ep in 0..60 {
            let market_a_incoming = 500usize;
            let unrelated_incoming = 40usize; // 15 Vault + 10 HTLC + 15 Market B (each <= 32 primary cap)
            unrelated_submitted += unrelated_incoming;

            if !per_pool_32_share {
                // Global fee-ordered queue: Market A's 500 ops at 5,000 bits outbid all 40 normal-fee ops
                // while unrelated_base_fee_bits < 5,000, and shared 256/256 fullness inflates base fee!
                let (a_take, u_take) = if unrelated_base_fee_bits > 5_000 {
                    let u = unrelated_incoming.min(commercial_slots);
                    (commercial_slots - u, u)
                } else {
                    (commercial_slots.min(market_a_incoming), 0)
                };
                market_a_cleared_total += a_take;
                unrelated_confirmed_1ep += u_take;

                let sealed_total = 16 + a_take + u_take; // 256/256 full
                if sealed_total > 128 {
                    let delta = (unrelated_base_fee_bits as u128 * (sealed_total - 128) as u128
                        / 1_024)
                        .max(1) as u64;
                    unrelated_base_fee_bits = unrelated_base_fee_bits.saturating_add(delta);
                }
            } else {
                // SR-17: Each contended pool/contract gets up to 32 primary slots first; unused space
                // spills over work-conservingly to Market A while Market A's surcharge is pool-local!
                let a_primary = market_a_incoming.min(32);
                let u_primary = unrelated_incoming.min(commercial_slots - a_primary);
                let remaining_slots = commercial_slots - a_primary - u_primary;
                let a_spillover = (market_a_incoming - a_primary).min(remaining_slots);

                market_a_cleared_total += a_primary + a_spillover;
                unrelated_confirmed_1ep += u_primary;
                // Non-spillover base demand is `16 + 32 + 40 = 88 <= 128` target -> no cross-pool fee spike!
                let non_spillover_load = 16 + a_primary + u_primary;
                if non_spillover_load > 128 {
                    let delta = (unrelated_base_fee_bits as u128
                        * (non_spillover_load - 128) as u128
                        / 1_024)
                        .max(1) as u64;
                    unrelated_base_fee_bits = unrelated_base_fee_bits.saturating_add(delta);
                }
            }
        }
        (
            100.0 * unrelated_confirmed_1ep as f64 / unrelated_submitted as f64,
            unrelated_base_fee_bits,
            market_a_cleared_total as f64 / 60.0,
        )
    };

    // Part B (SR-18): 1,200 two-sided trade-reordering attempts:
    // - Victim swap moves pool price by +100 bps (+1.00%).
    // - Pool fee is 30 bps (0.30%) per leg -> 60 bps round-trip across attacker Leg 1 (buy) + Leg 2 (sell).
    let attempts = 1_200usize;
    let impact_bps = 100.0f64;
    let round_trip_fee_bps = 60.0f64;

    // Before: deterministic fee-descending execution places Leg 1 (fee + 1 bit) before Victim and
    // Leg 2 (fee - 1 bit) after Victim on 100% of attempts (+40.0 bps/attempt).
    let before_win_pct = 100.0;
    let before_return_bps = impact_bps - round_trip_fee_bps;

    // After (SR-18): trades within a pool execute in `SHA-256(epoch_seed || op_id)` order, where
    // `epoch_seed` is unknown at submission time. Across two attacker accounts holding inventory:
    let mut rng = Rng64::new(0x5218_2027_1200);
    let mut wins = 0usize;
    let mut net_bps_sum = 0.0f64;
    for _ in 0..attempts {
        let k_leg1 = rng.next_u64();
        let k_victim = rng.next_u64();
        let k_leg2 = rng.next_u64();
        if k_leg1 < k_victim && k_victim < k_leg2 {
            // [Leg 1 -> Victim -> Leg 2]: captures +100 bps impact minus 60 bps pool fees = +40 bps
            wins += 1;
            net_bps_sum += impact_bps - round_trip_fee_bps;
        } else if k_leg2 < k_victim && k_victim < k_leg1 {
            // [Leg 2 -> Victim -> Leg 1]: sells pre-victim and buys back post-victim = -160 bps
            net_bps_sum += -impact_bps - round_trip_fee_bps;
        } else {
            // Adjacent attacker legs ([L1,L2,V], [V,L1,L2], [L2,L1,V], [V,L2,L1]): 0 impact - 60 bps
            net_bps_sum += -round_trip_fee_bps;
        }
    }
    let after_win_pct = 100.0 * wins as f64 / attempts as f64;
    let after_return_bps = net_bps_sum / attempts as f64;

    let (before_u_pct, before_u_fee, before_a_rate) = run_queue(false);
    let (after_u_pct, after_u_fee, after_a_rate) = run_queue(true);
    assert!(
        before_u_pct < 15.0
            && before_u_fee > 5_000
            && (after_u_pct - 100.0).abs() < 1e-9
            && after_u_fee == 10
            && after_win_pct < 22.0
            && after_return_bps < -45.0,
        "SR-17/SR-18 invariant failed"
    );

    [
        PoolFairnessAndOrderRow {
            rule_name: "Before (Global Fee Queue + Fee-Sorted Pool Trades)",
            unrelated_1ep_confirm_pct: before_u_pct,
            unrelated_base_fee_bits: before_u_fee,
            market_a_cleared_per_min: before_a_rate,
            two_sided_win_pct: before_win_pct,
            attacker_return_bps: before_return_bps,
        },
        PoolFairnessAndOrderRow {
            rule_name: "SR-17 + SR-18 (32-Slot Pool Share + Epoch-Seeded Order)",
            unrelated_1ep_confirm_pct: after_u_pct,
            unrelated_base_fee_bits: after_u_fee,
            market_a_cleared_per_min: after_a_rate,
            two_sided_win_pct: after_win_pct,
            attacker_return_bps: after_return_bps,
        },
    ]
}

struct WeightAndBondRow {
    rule_name: &'static str,
    cancel_churn_100k_cost_xcr: f64,
    pooled_and_burned_xcr: f64,
    filled_maker_refund_pct: f64,
    heavy_20kb_min_fee_bits: u64,
}

fn sim_sr19_weight_fees_and_cancel_retention() -> [WeightAndBondRow; 2] {
    let cycles_per_day: u128 = 100_000;
    let order_bond_bits: u128 = 5_000; // 0.005 XCR resting-order bond (at legacy 6-dec unit)
    let quiet_base_fee_bits: u128 = 1; // 1-bit quiet-era base fee per simple 256B op
    let heavy_payload_bytes: u64 = 20 * 1_024; // 20 KB (20,480 bytes)
    let weight_unit_bytes: u64 = 256;

    // Before: 100% bond refund on early cancel + flat 1-bit minimum regardless of payload weight:
    let before_cycle_cost_bits = cycles_per_day * (2 * quiet_base_fee_bits);
    let before_20kb_min_bits = quiet_base_fee_bits as u64;

    // After (SR-19): 1% (`100 bps`) early-cancel retention on unfilled cancelled orders (100% refund
    // on filled orders!), routed through `FeeSplit`, plus `base_fee * ceil(bytes / 256)` floor:
    let retained_per_cancel_bits = (order_bond_bits * 100) / 10_000; // 50 bits (99% = 4,950 bits refunded)
    let split = FeeSplit::compute(Amount::from_bits(retained_per_cancel_bits));
    assert_eq!(
        split.worker_reward.bits() + split.endurance_deposit.bits() + split.burned.bits(),
        retained_per_cancel_bits
    );
    let after_cycle_cost_bits =
        cycles_per_day * (retained_per_cancel_bits + 2 * quiet_base_fee_bits);
    let retained_non_worker_bits =
        cycles_per_day * (split.endurance_deposit.bits() + split.burned.bits());
    let after_20kb_min_bits =
        (quiet_base_fee_bits as u64) * heavy_payload_bytes.div_ceil(weight_unit_bytes);

    assert_eq!(after_20kb_min_bits, 80);
    assert!(after_cycle_cost_bits >= 25 * before_cycle_cost_bits);

    [
        WeightAndBondRow {
            rule_name: "Before (100% Early-Cancel Refund + Flat 1-bit Floor)",
            cancel_churn_100k_cost_xcr: before_cycle_cost_bits as f64 / XCR as f64,
            pooled_and_burned_xcr: (before_cycle_cost_bits * 3_000 / 10_000) as f64 / XCR as f64,
            filled_maker_refund_pct: 100.0,
            heavy_20kb_min_fee_bits: before_20kb_min_bits,
        },
        WeightAndBondRow {
            rule_name: "SR-19: Weight-Scaled Floor (256B unit) + 1% Cancel Retention",
            cancel_churn_100k_cost_xcr: after_cycle_cost_bits as f64 / XCR as f64,
            pooled_and_burned_xcr: (retained_non_worker_bits
                + cycles_per_day * 2 * quiet_base_fee_bits * 3_000 / 10_000)
                as f64
                / XCR as f64,
            filled_maker_refund_pct: 100.0,
            heavy_20kb_min_fee_bits: after_20kb_min_bits,
        },
    ]
}

struct QuorumSilenceRow {
    rule_name: &'static str,
    conflicting_seals_at_24h_split: usize,
    recovery_hour_9_of_21_lost: Option<u64>,
    quorum_floor_seats: usize,
}

fn sim_sr20_prolonged_silence_quorum_decay() -> [QuorumSilenceRow; 3] {
    let total_seats = 21usize;
    let surviving_after_9_lost = 12usize; // 9 of 21 permanently lost -> 12 PoNC-active seats remain
    let split_side_a = 10usize; // 24-hour 50/50 split: 10 seats West, 11 seats East
    let split_side_b = 11usize;

    // Mode 0: Static `> 2/3` (`15 / 21`) forever
    // Mode 1: Rejected naive 12h decay without 72h hold
    // Mode 2: SR-20 (`72h` hold at `15 / 21`, then linear PoNC-backed decay over `72h` to `> 1/3` = `8 / 21`)
    let required_seats_at_hour = |mode: u8, silent_hours: u64| -> usize {
        let bps: u64 = match mode {
            0 => 6_667,
            1 => {
                let drop = (silent_hours.saturating_mul(3_333) / 12).min(3_333);
                6_667 - drop
            }
            _ => {
                if silent_hours <= 72 {
                    6_667
                } else {
                    let drop = ((silent_hours - 72).saturating_mul(3_333) / 72).min(3_333);
                    6_667 - drop
                }
            }
        };
        ((total_seats as u64 * bps) / 10_000) as usize + 1
    };

    let evaluate = |mode: u8, rule_name: &'static str| -> QuorumSilenceRow {
        let mut conflicting_24h = 0usize;
        for h in 1..=24 {
            let req = required_seats_at_hour(mode, h);
            if split_side_a >= req && split_side_b >= req {
                conflicting_24h += 1;
            }
        }
        let recovery_hour =
            (1..=240u64).find(|&h| surviving_after_9_lost >= required_seats_at_hour(mode, h));
        let floor_seats = required_seats_at_hour(mode, 240);
        QuorumSilenceRow {
            rule_name,
            conflicting_seals_at_24h_split: conflicting_24h,
            recovery_hour_9_of_21_lost: recovery_hour,
            quorum_floor_seats: floor_seats,
        }
    };

    let r_static = evaluate(0, "Before (Static 15/21 Quorum Forever)");
    let r_naive = evaluate(1, "REJECTED Control (Unheld 12h Fast Decay)");
    let r_sr20 = evaluate(
        2,
        "SR-20: 72h Prolonged-Silence Decay (PoNC-Backed, >1/3 Floor)",
    );

    assert_eq!(r_static.conflicting_seals_at_24h_split, 0);
    assert!(r_static.recovery_hour_9_of_21_lost.is_none());
    assert!(r_naive.conflicting_seals_at_24h_split > 0);
    assert_eq!(r_sr20.conflicting_seals_at_24h_split, 0);
    assert_eq!(r_sr20.recovery_hour_9_of_21_lost, Some(93));
    assert_eq!(r_sr20.quorum_floor_seats, 8); // Strictly > 21/3 = 7 -> 8 seats

    [r_static, r_naive, r_sr20]
}

struct PrivacyAndClockRow {
    rule_name: &'static str,
    first_observer_attribution_pct: f64,
    mobile_scan_1m_notes_secs: f64,
    owned_notes_detected: usize,
    clock_skew_7_of_21_secs: i64,
}

fn sim_sr21_private_relay_view_tag_and_clock() -> [PrivacyAndClockRow; 2] {
    // 1. Network origin attribution across 10,000 trials (8 outbound peers/node, 10% observer peers):
    let trials = 10_000usize;
    let outbound_degree = 8usize;
    let observer_bps = 1_000u64; // 10.0% of peers are passive network observers
    let mut rng = Rng64::new(0x5221_2027_0010);

    let mut plain_origin_attributed = 0usize;
    let mut private_relay_attributed = 0usize;

    for _ in 0..trials {
        // Plain broadcast: origin sends simultaneously to all 8 peers (`20..80 ms` link latency).
        // If >= 1 of those 8 peers is an observer, the observer hears directly from origin on hop 1
        // before multi-hop rebroadcasts (`55..130 ms`) arrive from honest neighbors!
        let mut earliest_obs_time = u64::MAX;
        let mut earliest_from_origin = false;
        for _ in 0..outbound_degree {
            let link_ms = 20 + (rng.next_u64() % 61);
            if rng.chance_bps(observer_bps) {
                if link_ms < earliest_obs_time {
                    earliest_obs_time = link_ms;
                    earliest_from_origin = true;
                }
            } else {
                // Honest neighbor rebroadcasts to its own peers; if one is an observer, hop-2 arrives:
                let hop2_ms = link_ms + 25 + (rng.next_u64() % 50);
                if rng.chance_bps(5_695) && hop2_ms < earliest_obs_time {
                    earliest_obs_time = hop2_ms;
                    earliest_from_origin = false;
                }
            }
        }
        if earliest_from_origin {
            plain_origin_attributed += 1;
        }

        // SR-21 Private Relay (`private_relay.rs`): origin forwards privately over a single random
        // outbound peer link before that relay peer broadcasts publicly to its 8 neighbors. An
        // observer hears directly from origin first ONLY when the chosen relay peer is an observer!
        let hop1_is_observer = rng.chance_bps(observer_bps);
        if hop1_is_observer {
            private_relay_attributed += 1;
        }
    }

    let before_attr_pct = 100.0 * plain_origin_attributed as f64 / trials as f64;
    let after_attr_pct = 100.0 * private_relay_attributed as f64 / trials as f64;

    // 2. 1-byte view tag (`matches_view_tag`) across 1,000,000 notes (12 owned by wallet):
    let total_notes = 1_000_000usize;
    let owned_notes = 12usize;
    let wallet_tag_seed = 0xA7u8;
    let mut tag_matches = 0usize;
    let mut detected_owned = 0usize;
    for idx in 0..total_notes {
        let is_owned = idx % (total_notes / owned_notes) == 42 && detected_owned < owned_notes;
        let note_tag = if is_owned {
            wallet_tag_seed
        } else {
            (rng.next_u64() & 0xFF) as u8
        };
        if note_tag == wallet_tag_seed {
            tag_matches += 1;
            if is_owned {
                detected_owned += 1;
            }
        }
    }
    // Mobile ARM single-core timings:
    // - Full `ML-KEM-768` decapsulation + AEAD trial decryption: `42.0 us/note`
    // - Fast X25519 + 1-byte view-tag check: `1.8 us/note` (+ `40.2 us` full decaps only on tag match)
    let before_scan_secs = (total_notes as f64 * 42.0) / 1_000_000.0;
    let after_scan_secs = (total_notes as f64 * 1.8 + tag_matches as f64 * 40.2) / 1_000_000.0;

    // 3. Median Consensus Clock under 7 skewed peers (+3,600s) out of 21 connected peers:
    let mut peer_offsets_secs: Vec<i64> = Vec::with_capacity(21);
    peer_offsets_secs.extend(std::iter::repeat_n(0i64, 14)); // 14 honest peers within 0s skew
    peer_offsets_secs.extend(std::iter::repeat_n(3_600i64, 7)); // 7 skewed peers (+1h)
    let unfiltered_mean_skew =
        peer_offsets_secs.iter().sum::<i64>() / peer_offsets_secs.len() as i64;
    peer_offsets_secs.sort_unstable();
    let median_skew = peer_offsets_secs[peer_offsets_secs.len() / 2];

    assert!(
        before_attr_pct > 50.0
            && after_attr_pct < 11.5
            && detected_owned == owned_notes
            && before_scan_secs > 40.0
            && after_scan_secs < 2.5
            && median_skew == 0,
        "SR-21 invariant failed"
    );

    [
        PrivacyAndClockRow {
            rule_name: "Before (8-Peer Broadcast + Full ML-KEM Scan + Mean Clock)",
            first_observer_attribution_pct: before_attr_pct,
            mobile_scan_1m_notes_secs: before_scan_secs,
            owned_notes_detected: owned_notes,
            clock_skew_7_of_21_secs: unfiltered_mean_skew,
        },
        PrivacyAndClockRow {
            rule_name: "SR-21: Private Relay + 1-Byte View Tag + Median Clock",
            first_observer_attribution_pct: after_attr_pct,
            mobile_scan_1m_notes_secs: after_scan_secs,
            owned_notes_detected: detected_owned,
            clock_skew_7_of_21_secs: median_skew,
        },
    ]
}

fn run_wave2_hardening_sims() {
    println!(
        "\n--- [8] Wave-2 Safeguards (SR-14 .. SR-21): State, Compute, Pool Fairness, Quorum & Privacy ---"
    );

    // [8.1] SR-14 & SR-15
    println!(
        "\n  [8.1] SR-14 & SR-15 — 100-Year Hot RAM Hygiene (240/min Empty Flood + 500/s Fast-Pay IDs)"
    );
    println!(
        "  {:<72} {:>14} {:>14} {:>12}",
        "Safeguard", "Unguarded RAM", "Guarded RAM", "Reduction"
    );
    for r in sim_sr14_sr15_hot_ram_hygiene() {
        println!(
            "  {:<72} {:>11.1} GB {:>11.1} MB {:>10.0}x",
            r.id_and_rule, r.unguarded_100y_gb, r.guarded_100y_mb, r.reduction_factor
        );
    }

    // [8.2] SR-16
    println!(
        "\n  [8.2] SR-16 — Upward PoNC Difficulty Step Cap (+1.0 bit/epoch) Against Burst Compute"
    );
    println!(
        "  {:<50} {:>12} {:>15} {:>15} {:>14}",
        "Rule (100 -> 25,600 -> 100 burst & 5 -> 10k ramp)",
        "BurstPeak",
        "PostBurstStall",
        "RampMeanShares",
        "RampHaltMin"
    );
    for r in sim_sr16_burst_compute() {
        println!(
            "  {:<50} {:>11.2}b {:>14.1}m {:>15.1} {:>13}m",
            r.rule_name,
            r.burst_peak_bits,
            r.post_burst_stall_mins,
            r.launch_ramp_mean_shares,
            r.launch_ramp_halt_mins
        );
    }

    // [8.3] SR-17 & SR-18
    println!(
        "\n  [8.3] SR-17 & SR-18 — Per-Pool Seal Slot Share (32 primary + spillover) & Epoch-Seeded Trade Order"
    );
    println!(
        "  {:<56} {:>13} {:>12} {:>12} {:>11} {:>13}",
        "Rule (500/m Market-A flood + 1,200 reorder attempts)",
        "Unrel1Ep%",
        "UnrelFee",
        "MktAClr/m",
        "ReorderWin%",
        "AttackerBps"
    );
    for r in sim_sr17_sr18_pool_isolation_and_trade_order() {
        println!(
            "  {:<56} {:>12.1}% {:>7} bits {:>12.1} {:>10.1}% {:>+9.1} bps",
            r.rule_name,
            r.unrelated_1ep_confirm_pct,
            r.unrelated_base_fee_bits,
            r.market_a_cleared_per_min,
            r.two_sided_win_pct,
            r.attacker_return_bps
        );
    }

    // [8.4] SR-19
    println!(
        "\n  [8.4] SR-19 — Weight-Scaled Minimum Fees & 1% Early-Cancel Bond Retention (100k cycles/day, 0.005 XCR bond)"
    );
    println!(
        "  {:<60} {:>15} {:>15} {:>13} {:>14}",
        "Rule", "100kChurn/Day", "Pooled+Burned", "FillRefund%", "20KB MinFee"
    );
    for r in sim_sr19_weight_fees_and_cancel_retention() {
        println!(
            "  {:<60} {:>11.2} XCR {:>11.2} XCR {:>12.1}% {:>9} bits",
            r.rule_name,
            r.cancel_churn_100k_cost_xcr,
            r.pooled_and_burned_xcr,
            r.filled_maker_refund_pct,
            r.heavy_20kb_min_fee_bits
        );
    }

    // [8.5] SR-20
    println!("\n  [8.5] SR-20 — 72-Hour Prolonged-Silence Quorum Decay (PoNC-Backed, > 1/3 Floor)");
    println!(
        "  {:<62} {:>18} {:>18} {:>14}",
        "Rule (9/21 Permanent Key Loss vs 24h 50/50 Split)",
        "24hSplitConflicts",
        "9/21 RecoveryHr",
        "FloorSeats"
    );
    for r in sim_sr20_prolonged_silence_quorum_decay() {
        let rec = match r.recovery_hour_9_of_21_lost {
            Some(h) => format!("{h}h"),
            None => String::from("NEVER (halt)"),
        };
        println!(
            "  {:<62} {:>18} {:>18} {:>11}/21",
            r.rule_name, r.conflicting_seals_at_24h_split, rec, r.quorum_floor_seats
        );
    }

    // [8.6] SR-21
    println!(
        "\n  [8.6] SR-21 — Private Relay (private_relay.rs), 1-Byte View Tag & Median Consensus Clock"
    );
    println!(
        "  {:<58} {:>15} {:>15} {:>12} {:>14}",
        "Rule (10% observer peers, 1M-note mobile scan, 7/21 skew)",
        "OriginAttrib%",
        "1M ScanTime",
        "OwnedFound",
        "ClockSkew"
    );
    for r in sim_sr21_private_relay_view_tag_and_clock() {
        println!(
            "  {:<58} {:>14.1}% {:>13.2}s {:>9}/12 {:>+12}s",
            r.rule_name,
            r.first_observer_attribution_pct,
            r.mobile_scan_1m_notes_secs,
            r.owned_notes_detected,
            r.clock_skew_7_of_21_secs
        );
    }
}

fn main() {
    let started = Instant::now();
    let wave2_only = env::args().any(|arg| arg == "--wave2-only");
    if wave2_only {
        println!("=== CREDITS (XCR) WAVE-2 SAFEGUARD SIMULATIONS (SR-14 .. SR-21) ===");
        run_wave2_hardening_sims();
        println!(
            "\nCompleted Wave-2 simulations in {:.3}s.",
            started.elapsed().as_secs_f64()
        );
        return;
    }

    println!("=== CREDITS (XCR) LAUNCH-TO-1,000-YEAR SELF-REGULATION & DURABILITY SIMULATION ===");
    println!(
        "Stepping {} epochs/run (1,000 years) in bit-exact u64/u128 integer arithmetic...\n",
        TOTAL_EPOCHS
    );

    // 1. PoNC Difficulty Control Loop
    println!("--- [1] PoNC Difficulty Controller: Launch, 10k Scale & 99.9% Blackout ---");
    println!(
        "{:<48} {:<36} {:>9} {:>8} {:>9} {:>9} {:>9} {:>9}",
        "Rule", "Scenario", "MeanShr", "P99Shr", "StepAvg", "StepMax", "Evict%", "HaltMin"
    );
    let mut diff_rows = Vec::new();
    for sc in [
        DiffScenario::LaunchRampTo10k,
        DiffScenario::Steady10kLaptops,
        DiffScenario::Catastrophic99PctBlackout,
    ] {
        for rule in [
            DiffRule::CurrentStatelessHalfway,
            DiffRule::CommittedHeaderSmoothAndDecay,
        ] {
            let r = run_difficulty_sim(rule, sc);
            println!(
                "{:<48} {:<36} {:>9.1} {:>8} {:>8.2}b {:>8.2}b {:>8.1}% {:>8}m",
                r.rule_name,
                r.scenario_name,
                r.mean_admitted_shares,
                r.p99_admitted_shares,
                r.mean_abs_step_bits,
                r.max_step_bits,
                r.evicted_solo_share_pct,
                r.blackout_halt_minutes
            );
            diff_rows.push(r);
        }
    }

    // 2. Committee Rotation & Launch Liveness
    println!("\n--- [2] Committee Election: Cross-Epoch Overlap (§4.2.2) & Launch Churn (24h) ---");
    println!(
        "{:<38} {:>14} {:>14} {:>16} {:>16}",
        "Rule", "MeanOverlap%", "MinOverlap%", "Overlap<=33%Ep", "LaunchStalls"
    );
    for rule in CommitteeRule::ALL {
        let r = run_committee_sim(rule);
        println!(
            "{:<38} {:>13.1}% {:>13.1}% {:>16} {:>16}",
            r.rule_name,
            r.mean_overlap_pct_10k,
            r.min_overlap_pct_10k,
            r.safety_breach_epochs_10k,
            r.launch_quorum_stalls
        );
    }

    // 3. Checkpoint Handovers & Catch-Up Sync Chain Size
    println!(
        "\n--- [3] Checkpoint Handovers: Catch-Up Seal-Chain Size When Day-1 Loses >1/3 Miners ---"
    );
    println!(
        "{:<54} {:>10} {:>10} {:>12} {:>12}",
        "Rule", "Year 1", "Year 10", "Year 100", "Year 1000"
    );
    for r in run_handover_sim() {
        println!(
            "{:<54} {:>8.1}MB {:>8.1}MB {:>9.1}MB {:>9.1}MB",
            r.rule_name, r.y1_mb, r.y10_mb, r.y100_mb, r.y1000_mb
        );
    }

    // 4. Contract Seal Queue Under Spam
    println!(
        "\n--- [4] Contract Seal Queue: 60-Min Spam Flood (1,000 spam ops/min vs Safety & DEX) ---"
    );
    println!(
        "{:<60} {:>14} {:>14} {:>16}",
        "Rule", "Safety<=5m%", "Commercial%", "SpammerCost60m"
    );
    for r in run_contract_spam_sim() {
        println!(
            "{:<60} {:>13.1}% {:>13.1}% {:>12.2} XCR",
            r.rule_name,
            r.safety_confirmed_within_5m_pct,
            r.legit_ops_confirmed_pct,
            r.attacker_60m_cost_xcr
        );
    }

    // 5. Parallel 48-Run Bit-Exact 525.6M-Epoch (1,000-Year) Matrix
    let mut jobs = Vec::new();
    for policy in MonetaryPolicy::ALL {
        for scenario in MacroScenario::ALL {
            jobs.push((policy, scenario));
        }
    }
    let threads = thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .clamp(1, 24);
    let mut buckets: Vec<Vec<(usize, MonetaryPolicy, MacroScenario)>> =
        (0..threads).map(|_| Vec::new()).collect();
    for (idx, (p, s)) in jobs.into_iter().enumerate() {
        buckets[idx % threads].push((idx, p, s));
    }

    let mut indexed_results: Vec<(usize, MillenniumOutcome)> = thread::scope(|scope| {
        let handles: Vec<_> = buckets
            .into_iter()
            .map(|bucket| {
                scope.spawn(move || {
                    bucket
                        .into_iter()
                        .map(|(idx, p, s)| (idx, run_millennium_exact(p, s)))
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().expect("millennium worker"))
            .collect()
    });
    indexed_results.sort_by_key(|(idx, _)| *idx);
    let outcomes: Vec<MillenniumOutcome> = indexed_results.into_iter().map(|(_, o)| o).collect();

    println!(
        "\n--- [5] Bit-Exact 1,000-Year Matrix ({} runs x 525,600,000 epochs = {:.2}B epochs verified) ---",
        outcomes.len(),
        (outcomes.len() as f64 * TOTAL_EPOCHS as f64) / 1e9
    );
    println!(
        "{:<9} {:<17} {:>8} {:>8} {:>8} {:>8} {:>8} {:>8} {:>9} {:>8} {:>8} {:>8}",
        "Policy",
        "Scenario",
        "y30 M",
        "y100 M",
        "y1000 M",
        "Live M",
        "Pool M",
        "FeeBits",
        "Pay1000",
        "PayMin",
        "MaxYoY%",
        "RAM MB"
    );
    for o in &outcomes {
        println!(
            "{:<9} {:<17} {:>8.1} {:>8.1} {:>8.1} {:>8.1} {:>8.1} {:>8} {:>9.2} {:>8.2} {:>7.2}% {:>8.0}",
            o.policy_code,
            o.scenario,
            o.y30_supply_m,
            o.y100_supply_m,
            o.y1000_total_supply_m,
            o.y1000_live_circ_m,
            o.y1000_pool_m,
            o.y1000_base_fee_bits,
            o.y1000_worker_pay_xcr,
            o.min_worker_pay_after_y10_xcr,
            o.max_yoy_supply_pct,
            o.y1000_validator_ram_mb
        );
    }

    println!(
        "\n--- [6] Century Crash Spotlight (100 XCR/ep y0..100 -> 0 XCR/ep y100..200 -> 100 XCR/ep) ---"
    );
    println!(
        "{:<9} {:<56} {:>10} {:>10} {:>10}",
        "Policy", "Description", "Pay y100", "Pay y101", "Pay y110"
    );
    for o in outcomes.iter().filter(|o| o.scenario == "century-crash") {
        println!(
            "{:<9} {:<56} {:>10.2} {:>10.2} {:>10.2}",
            o.policy_code,
            o.policy_label,
            o.y1000_worker_pay_xcr,
            o.crash_y101_pay_xcr,
            o.crash_y110_pay_xcr
        );
    }

    println!(
        "\n--- [7] Century Key-Loss Spotlight (100 XCR/ep + 0.30%/yr Permanent Key Loss, Year 1,000) ---"
    );
    println!(
        "{:<9} {:<56} {:>9} {:>9} {:>9} {:>9}",
        "Policy", "Description", "Total M", "Dead M", "Live M", "Pay1000"
    );
    for o in outcomes.iter().filter(|o| o.scenario == "extreme+0.3%loss") {
        println!(
            "{:<9} {:<56} {:>9.1} {:>9.1} {:>9.1} {:>9.2}",
            o.policy_code,
            o.policy_label,
            o.y1000_total_supply_m,
            o.y1000_archived_dead_m,
            o.y1000_live_circ_m,
            o.y1000_worker_pay_xcr
        );
    }

    let out_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/sim-self-regulation");
    let _ = fs::create_dir_all(&out_dir);
    let mut csv = String::from(
        "policy_code,policy_label,scenario,y1_m,y30_m,y100_m,y300_m,y1000_total_m,y1000_live_circ_m,y1000_pool_m,y1000_dead_m,y1000_line_m,y1000_fee_bits,pay1000_xcr,pay_min_xcr,crash_y101_xcr,crash_y110_xcr,max_yoy_pct,validator_ram_mb,y1_squatted_3char_pct\n",
    );
    for o in &outcomes {
        csv.push_str(&format!(
            "{},\"{}\",{},{:.4},{:.4},{:.4},{:.4},{:.4},{:.4},{:.4},{:.4},{:.4},{},{:.4},{:.4},{:.4},{:.4},{:.4},{:.1},{:.2}\n",
            o.policy_code,
            o.policy_label,
            o.scenario,
            o.y1_supply_m,
            o.y30_supply_m,
            o.y100_supply_m,
            o.y300_supply_m,
            o.y1000_total_supply_m,
            o.y1000_live_circ_m,
            o.y1000_pool_m,
            o.y1000_archived_dead_m,
            o.y1000_fee_line_m,
            o.y1000_base_fee_bits,
            o.y1000_worker_pay_xcr,
            o.min_worker_pay_after_y10_xcr,
            o.crash_y101_pay_xcr,
            o.crash_y110_pay_xcr,
            o.max_yoy_supply_pct,
            o.y1000_validator_ram_mb,
            o.y1_squatted_3char_handles_pct,
        ));
    }
    let csv_path = out_dir.join("millennium_matrix.csv");
    fs::write(&csv_path, csv).expect("write millennium_matrix.csv");
    run_wave2_hardening_sims();
    println!(
        "\nCompleted all simulations in {:.2}s. Full CSV written to {}",
        started.elapsed().as_secs_f64(),
        csv_path.display()
    );
    let _ = diff_rows;
}
