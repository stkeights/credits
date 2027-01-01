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

//! 1,000-year deterministic economic simulations coupling the forwarding-reward thermostat
//! (`xcr_ponc::ForwardingPhi`, `split_reward_pools`, `split_forwarding_pool`, `forwarding_weight`)
//! with the full Credits monetary economy (Phase-1 disinflationary issuance + tail emission,
//! `FeeSplit::compute_with_supply_line`, 1-year trailing fee EMS, and `SecurityEndurancePool`).

use xcr_ponc::{
    EPOCHS_PER_DAY, EpochShareDag, ForwardingPhi, MAX_RELAY_CREDIT_PER_PAIR_PER_EPOCH,
    MIN_DISTINCT_RELAY_PEERS_MAINNET, PHI_FLOOR_MIN_BPS, PHI_HARD_CAP_BPS, TARGET_GENESIS_MS,
    TARGET_MAX_MS, forwarding_weight, split_forwarding_pool, split_reward_pools,
};
use xcr_primitives::{
    Amount, BITS_PER_CREDIT, ENDURANCE_DECAY_TIME_CONSTANT_EPOCHS, EpochId,
    FEE_ENDURANCE_SHARE_BPS, FEE_WORKER_SHARE_BPS, FeeSplit, SecurityEndurancePool,
    next_trailing_fee_ems_bits,
};

use crate::{EPOCHS_PER_YEAR, Violation};

/// Mainnet days per 525,600-epoch year (`365 * 1,440 = 525,600`).
pub const DAYS_PER_YEAR: u64 = 365;

const _: () = assert!(
    DAYS_PER_YEAR * EPOCHS_PER_DAY == EPOCHS_PER_YEAR,
    "365 days * 1,440 epochs/day must equal 525,600 epochs/year"
);

/// Number of relay participants tracked in the Sybil & concentration roster.
pub const ROSTER_LEN: usize = 6;

/// Compile-time √-credit weights for the 6-relay roster (`[4, 8, 40, 0, 0, 6]`, sum = 58).
/// All weights and their sum share factor 2, so `floor(x * w / 58) == floor(x * (w/2) / 29)`.
const ROSTER_W0: u64 = 4;
const ROSTER_W1: u64 = 8;
const ROSTER_W2: u64 = 40;
const ROSTER_W5: u64 = 6;
const ROSTER_TOTAL_W: u64 = ROSTER_W0 + ROSTER_W1 + ROSTER_W2 + ROSTER_W5;
const ROSTER_HALF_TOTAL: u64 = ROSTER_TOTAL_W / 2;
const ROSTER_W0_HALF_U128: u128 = (ROSTER_W0 / 2) as u128;
const ROSTER_W1_HALF_U128: u128 = (ROSTER_W1 / 2) as u128;
const ROSTER_W2_HALF_U128: u128 = (ROSTER_W2 / 2) as u128;
const ROSTER_W5_HALF_U128: u128 = (ROSTER_W5 / 2) as u128;
const ROSTER_HALF_TOTAL_U128: u128 = ROSTER_HALF_TOTAL as u128;
const ENDURANCE_DECAY_U128: u128 = ENDURANCE_DECAY_TIME_CONSTANT_EPOCHS as u128;
const FEE_WORKER_BPS_U128: u128 = FEE_WORKER_SHARE_BPS as u128;
const FEE_ENDURANCE_BPS_U128: u128 = FEE_ENDURANCE_SHARE_BPS as u128;

/// Economic and adversarial regimes exercised across the 1,000-year forwarding simulation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForwardingRegime {
    /// Steady healthy network (`confirm_ms` near target, steady 1 XCR/epoch fee demand).
    SteadyHealthy,
    /// Sudden traffic and fee collapse (20y boom -> 480y 0-fee fast collapse -> 500y recovery).
    SuddenCollapse,
    /// Heavy fee demand (`100 XCR`/epoch) where nominal burn outruns tail issuance under the
    /// active supply line (`FeeSplit::compute_with_supply_line`).
    BurnOutrunsIssuanceSupplyLine,
    /// Sustained deliberate throttling attack (10y at 60,000 ms, 10y at `TARGET_MAX_MS`,
    /// 480y relentlessly above `TARGET_MAX_MS`, then 500y honest recovery).
    SustainedThrottlingAttack,
    /// Sybil & concentration attack vs honest peer splitting (`⌊√credit⌋` diminishing returns +
    /// per-pair cap + minimum distinct eligible peers).
    SybilAndConcentration,
}

impl ForwardingRegime {
    pub const ALL: [Self; 5] = [
        Self::SteadyHealthy,
        Self::SuddenCollapse,
        Self::BurnOutrunsIssuanceSupplyLine,
        Self::SustainedThrottlingAttack,
        Self::SybilAndConcentration,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Self::SteadyHealthy => "steady-healthy",
            Self::SuddenCollapse => "sudden-collapse",
            Self::BurnOutrunsIssuanceSupplyLine => "burn-outruns-issuance-supply-line",
            Self::SustainedThrottlingAttack => "sustained-throttling-attack",
            Self::SybilAndConcentration => "sybil-and-concentration",
        }
    }

    #[inline]
    fn demand_bits(self, year: u64) -> u128 {
        match self {
            Self::SteadyHealthy => BITS_PER_CREDIT,
            Self::SuddenCollapse => {
                if year < 20 {
                    50 * BITS_PER_CREDIT
                } else if year < 500 {
                    0
                } else {
                    10 * BITS_PER_CREDIT
                }
            }
            Self::BurnOutrunsIssuanceSupplyLine => 100 * BITS_PER_CREDIT,
            Self::SustainedThrottlingAttack => 5 * BITS_PER_CREDIT,
            Self::SybilAndConcentration => 10 * BITS_PER_CREDIT,
        }
    }

    #[inline]
    fn confirm_ms(self, year: u64, day_of_year: u64) -> u64 {
        let day = year * DAYS_PER_YEAR + day_of_year;
        match self {
            // Mild initial traffic wave (days 0..30) followed by steady operation inside the 5%
            // deadband of the settled target (~985 ms), proving phi adjusts smoothly and settles.
            Self::SteadyHealthy => {
                if day < 15 {
                    TARGET_GENESIS_MS + 200
                } else if day < 30 {
                    TARGET_GENESIS_MS - 200
                } else {
                    match day % 3 {
                        0 => TARGET_GENESIS_MS - 15,
                        1 => TARGET_GENESIS_MS,
                        _ => TARGET_GENESIS_MS + 15,
                    }
                }
            }
            Self::SuddenCollapse => {
                if year < 20 {
                    2_500
                } else if year < 500 {
                    50
                } else {
                    500
                }
            }
            Self::BurnOutrunsIssuanceSupplyLine => {
                if (year / 10).is_multiple_of(2) {
                    1_400
                } else {
                    700
                }
            }
            Self::SustainedThrottlingAttack => {
                if year < 10 {
                    60_000
                } else if year < 20 {
                    TARGET_MAX_MS
                } else if year < 500 {
                    TARGET_MAX_MS.saturating_mul(2)
                } else {
                    TARGET_GENESIS_MS
                }
            }
            Self::SybilAndConcentration => {
                if year < 5 {
                    1_150
                } else {
                    TARGET_GENESIS_MS
                }
            }
        }
    }
}

/// Applies Mainnet anti-collusion credit rules (`MAX_RELAY_CREDIT_PER_PAIR_PER_EPOCH = 16` and
/// `MIN_DISTINCT_RELAY_PEERS_MAINNET = 3`) to one relay's per-peer raw packet counts.
pub fn capped_relay_credit(per_peer_packets: &[u64]) -> u128 {
    let mut distinct_peers = 0usize;
    let mut total = 0u128;
    for &raw in per_peer_packets {
        let capped = raw.min(MAX_RELAY_CREDIT_PER_PAIR_PER_EPOCH);
        if capped > 0 {
            distinct_peers += 1;
            total = total.saturating_add(u128::from(capped));
        }
    }
    if distinct_peers < MIN_DISTINCT_RELAY_PEERS_MAINNET {
        0
    } else {
        total
    }
}

/// Annual snapshot of the coupled monetary + forwarding-reward simulation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ForwardingYearRow {
    pub year: u64,
    pub total_minted_bits: u128,
    pub total_fees_bits: u128,
    pub total_burned_bits: u128,
    pub work_paid_bits: u128,
    pub forwarding_paid_bits: u128,
    pub sep_balance_bits: u128,
    pub circulating_bits: u128,
    pub trailing_fee_ems_bits: u128,
    pub year_work_paid_bits: u128,
    pub year_forwarding_paid_bits: u128,
    pub phi_bps: u16,
    pub floor_bps: u16,
    pub ceiling_bps: u16,
    pub target_ms: u64,
}

/// Cumulative 1,000-year payouts across the 6-relay Sybil/concentration roster:
/// 0 = honest small (4 peers × 4 = 16 credit, w = 4),
/// 1 = honest medium (8 peers × 8 = 64 credit, w = 8),
/// 2 = honest whale (100 peers × 16 = 1,600 credit, w = 40),
/// 3 = 1-pair flooder (1 peer × 10,000 -> 0 credit, w = 0),
/// 4 = 2-peer cartel (2 peers × 5,000 -> 0 credit, w = 0),
/// 5 = 3-peer flood cartel (3 peers × 10,000 -> capped 48 credit, w = 6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RelayRosterSummary {
    pub credits: [u128; ROSTER_LEN],
    pub weights: [u64; ROSTER_LEN],
    pub cumulative_payouts_bits: [u128; ROSTER_LEN],
    pub daily_split_cross_checks: u64,
}

/// End-to-end outcome of a multi-century coupled forwarding + monetary run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForwardingSimSummary {
    pub regime: ForwardingRegime,
    pub years: u64,
    pub epochs_simulated: u64,
    pub total_minted_bits: u128,
    pub total_fees_bits: u128,
    pub total_burned_bits: u128,
    pub work_paid_bits: u128,
    pub forwarding_paid_bits: u128,
    pub sep_balance_bits: u128,
    pub circulating_bits: u128,
    pub min_phi_bps: u16,
    pub max_phi_bps: u16,
    pub max_daily_phi_delta_bps: u16,
    pub max_target_ms: u64,
    pub min_floor_bps: u16,
    pub max_ceiling_bps: u16,
    pub final_phi: ForwardingPhi,
    pub supply_line_diverted_epochs: u64,
    pub total_burn_diverted_to_sep_bits: u128,
    pub daily_protocol_cross_checks: u64,
    pub rows: Vec<ForwardingYearRow>,
    pub roster: Option<RelayRosterSummary>,
}

fn default_sybil_roster_credits() -> [u128; ROSTER_LEN] {
    let small = capped_relay_credit(&[4; 4]);
    let medium = capped_relay_credit(&[8; 8]);
    let whale = capped_relay_credit(&[16; 100]);
    let flood_1_pair = capped_relay_credit(&[10_000]);
    let cartel_2_peers = capped_relay_credit(&[5_000, 5_000]);
    let cartel_3_peers = capped_relay_credit(&[10_000, 10_000, 10_000]);
    [
        small,
        medium,
        whale,
        flood_1_pair,
        cartel_2_peers,
        cartel_3_peers,
    ]
}

/// Runs `regime` for `years` Mainnet years (`years * 365` days = `years * 525,600` epochs),
/// checking bit-exact monetary conservation, `u128` non-overflow, and thermostat bounds on every
/// single epoch and day.
pub fn run_forwarding_sim(
    regime: ForwardingRegime,
    years: u64,
) -> Result<ForwardingSimSummary, Violation> {
    if regime == ForwardingRegime::SybilAndConcentration {
        run_regime_impl::<true>(regime, years)
    } else {
        run_regime_impl::<false>(regime, years)
    }
}

#[cold]
#[inline(never)]
fn mul_div_floor_wide(a: u128, b: u128, c: u128) -> u128 {
    let mask = 0xffff_ffff_ffff_ffffu128;
    let (a_lo, a_hi) = (a & mask, a >> 64);
    let (b_lo, b_hi) = (b & mask, b >> 64);
    let ll = a_lo * b_lo;
    let lh = a_lo * b_hi;
    let hl = a_hi * b_lo;
    let hh = a_hi * b_hi;
    let (mid, carry1) = lh.overflowing_add(hl);
    let (lo, carry2) = ll.overflowing_add(mid << 64);
    let hi = hh + (mid >> 64) + ((carry1 as u128) << 64) + (carry2 as u128);
    if hi >= c {
        return u128::MAX;
    }
    let mut rem = hi;
    let mut q = 0u128;
    for i in (0..128u32).rev() {
        let bit = (lo >> i) & 1;
        let overflow = rem >> 127;
        let next_rem = (rem << 1) | bit;
        if overflow != 0 || next_rem >= c {
            rem = next_rem.wrapping_sub(c);
            q |= 1u128 << i;
        } else {
            rem = next_rem;
        }
    }
    q
}

/// Bit-exact inlined mirror of `FeeSplit::compute_with_supply_line(..., unreplenished_archived = 0)`
/// compiled at `opt-level = 3` inside `xcr-sim` (cross-checked bit-for-bit against the real
/// `FeeSplit::compute_with_supply_line` on epoch 0 of every single day = 365,000 times/regime).
#[inline(always)]
fn supply_line_burn_u128(
    nominal_burn: u128,
    offset: u128,
    live_supply_bits: u128,
    trailing_fee_ems_bits: u128,
) -> u128 {
    if nominal_burn == offset || live_supply_bits == 0 || live_supply_bits <= trailing_fee_ems_bits
    {
        return offset;
    }
    let excess = nominal_burn - offset;
    let diff = live_supply_bits - trailing_fee_ems_bits;
    let extra = if let Some(prod) = excess.checked_mul(diff) {
        if prod < live_supply_bits {
            0
        } else {
            prod / live_supply_bits
        }
    } else {
        mul_div_floor_wide(excess, diff, live_supply_bits)
    };
    offset + extra
}

#[inline(always)]
fn fee_split_supply_line_u128(
    fee_bits: u128,
    emission_bits: u128,
    live_supply_bits: u128,
    trailing_fee_ems_bits: u128,
) -> (u128, u128, u128, u128) {
    if fee_bits == 0 {
        return (0, 0, 0, 0);
    }
    let mut worker_bits = (fee_bits * FEE_WORKER_BPS_U128) / 10_000;
    let mut endurance_bits = (fee_bits * FEE_ENDURANCE_BPS_U128) / 10_000;
    if worker_bits == 0 {
        worker_bits = 1;
        endurance_bits = 0;
    }
    let nominal_burn = fee_bits - worker_bits - endurance_bits;
    let offset = nominal_burn.min(emission_bits);
    let burned_bits = supply_line_burn_u128(
        nominal_burn,
        offset,
        live_supply_bits,
        trailing_fee_ems_bits,
    );
    let endurance_deposit = endurance_bits + (nominal_burn - burned_bits);
    (worker_bits, endurance_deposit, burned_bits, nominal_burn)
}

#[inline(always)]
fn split_pools_u128(distributable_bits: u128, phi_bps: u16) -> (u128, u128) {
    let phi = u128::from(phi_bps.min(PHI_HARD_CAP_BPS));
    let fwd = (distributable_bits * phi) / 10_000;
    (fwd, distributable_bits - fwd)
}

#[inline(always)]
fn split_roster_u128(fwd_bits: u128) -> ([u128; ROSTER_LEN], u128) {
    let p0 = (fwd_bits * ROSTER_W0_HALF_U128) / ROSTER_HALF_TOTAL_U128;
    let p1 = (fwd_bits * ROSTER_W1_HALF_U128) / ROSTER_HALF_TOTAL_U128;
    let p2 = (fwd_bits * ROSTER_W2_HALF_U128) / ROSTER_HALF_TOTAL_U128;
    let p5 = (fwd_bits * ROSTER_W5_HALF_U128) / ROSTER_HALF_TOTAL_U128;
    let rem = fwd_bits - (p0 + p1 + p2 + p5);
    ([p0, p1, p2, 0, 0, p5], rem)
}

fn run_regime_impl<const TRACK_ROSTER: bool>(
    regime: ForwardingRegime,
    years: u64,
) -> Result<ForwardingSimSummary, Violation> {
    let mut phi = ForwardingPhi::genesis();
    let mut sep = SecurityEndurancePool::new();
    let mut circulating: u128 = 0;
    let mut total_minted: u128 = 0;
    let mut total_fees: u128 = 0;
    let mut total_burned: u128 = 0;
    let mut work_paid: u128 = 0;
    let mut forwarding_paid: u128 = 0;
    let mut trailing_fee_ems: u128 = 0;
    let mut supply_line_diverted_epochs: u64 = 0;
    let mut total_burn_diverted_to_sep: u128 = 0;
    let mut daily_protocol_cross_checks: u64 = 0;

    let mut min_phi_bps = phi.phi_bps;
    let mut max_phi_bps = phi.phi_bps;
    let mut max_daily_phi_delta_bps: u16 = 0;
    let mut max_target_ms = phi.target_ms;
    let mut min_floor_bps = phi.floor_bps;
    let mut max_ceiling_bps = phi.ceiling_bps;

    let roster_credits = default_sybil_roster_credits();
    let roster_weights: [u64; ROSTER_LEN] = roster_credits.map(forwarding_weight);
    debug_assert_eq!(
        roster_weights,
        [ROSTER_W0, ROSTER_W1, ROSTER_W2, 0, 0, ROSTER_W5]
    );
    let mut roster_payouts: [u128; ROSTER_LEN] = [0; ROSTER_LEN];
    let mut daily_split_cross_checks: u64 = 0;

    let mut rows = Vec::with_capacity(years as usize);
    let mut epoch: u64 = 0;

    for year in 0..years {
        let year_start_epoch = year * EPOCHS_PER_YEAR;
        let emission = EpochShareDag::phase1_epoch_emission(EpochId(year_start_epoch)).bits();
        debug_assert_eq!(
            emission,
            EpochShareDag::phase1_epoch_emission(EpochId(year_start_epoch + EPOCHS_PER_YEAR - 1))
                .bits()
        );
        let demand = regime.demand_bits(year);
        let demand_x1000 = demand.saturating_mul(1_000);
        // Safe threshold guaranteeing `circulating >= demand_x1000` for all 1,439 remaining epochs
        // of the day (since circulating can drop by at most `demand` per epoch).
        let day_uncapped_threshold =
            demand_x1000.saturating_add(demand.saturating_mul(u128::from(EPOCHS_PER_DAY)));
        // Precompute year-invariant base fee split when `circulating >= 1,000 * demand`:
        let demand_worker_fee = (demand * FEE_WORKER_BPS_U128) / 10_000;
        let demand_endurance_base = (demand * FEE_ENDURANCE_BPS_U128) / 10_000;
        let demand_nominal_burn = demand - demand_worker_fee - demand_endurance_base;
        let demand_offset = demand_nominal_burn.min(emission);
        let base_distributable = emission + demand_worker_fee;

        let mut year_work_paid: u128 = 0;
        let mut year_forwarding_paid: u128 = 0;

        for day_of_year in 0..DAYS_PER_YEAR {
            let active_phi_bps = phi.phi_bps;
            let active_phi_u128 = u128::from(active_phi_bps.min(PHI_HARD_CAP_BPS));

            // ----------------------------------------------------------------------------------
            // Epoch 0 of each day (365,000 times per 1,000-year regime):
            // Invoke the canonical protocol functions directly AND verify bit-for-bit equality
            // against the fast register-only helper used for epochs 1..1,440 of the day.
            // ----------------------------------------------------------------------------------
            let mut live_supply: u128 = total_minted - total_burned;
            let mut sep_bal: u128;
            {
                let fee_bits = if circulating >= demand_x1000 {
                    demand
                } else {
                    circulating / 1_000
                };
                let (proto_split, relief_used) = FeeSplit::compute_with_supply_line(
                    Amount::from_bits(fee_bits),
                    Amount::from_bits(emission),
                    live_supply,
                    trailing_fee_ems,
                    0,
                );
                let (fast_w, fast_e, fast_b, nominal_burn) =
                    fee_split_supply_line_u128(fee_bits, emission, live_supply, trailing_fee_ems);
                if relief_used != 0
                    || proto_split.worker_reward.bits() != fast_w
                    || proto_split.endurance_deposit.bits() != fast_e
                    || proto_split.burned.bits() != fast_b
                {
                    return Err(Violation {
                        epoch,
                        what: format!(
                            "supply-line fast step diverged from FeeSplit::compute_with_supply_line at fee={fee_bits}"
                        ),
                    });
                }
                if fast_w + fast_e + fast_b != fee_bits {
                    return Err(Violation {
                        epoch,
                        what: format!("fee split conservation mismatch at fee={fee_bits}"),
                    });
                }
                if fast_b < nominal_burn {
                    supply_line_diverted_epochs += 1;
                    total_burn_diverted_to_sep += nominal_burn - fast_b;
                }

                let proto_ems =
                    next_trailing_fee_ems_bits(trailing_fee_ems, Amount::from_bits(fee_bits));
                let fast_ems = (trailing_fee_ems - (trailing_fee_ems / ENDURANCE_DECAY_U128))
                    .checked_add(fee_bits)
                    .ok_or_else(|| Violation {
                        epoch,
                        what: "trailing_fee_ems overflowed u128".to_owned(),
                    })?;
                if fast_ems != proto_ems {
                    return Err(Violation {
                        epoch,
                        what: format!("trailing fee EMS mismatch: {fast_ems} != {proto_ems}"),
                    });
                }
                trailing_fee_ems = fast_ems;

                sep.deposit(proto_split.endurance_deposit)
                    .map_err(|_| Violation {
                        epoch,
                        what: "SecurityEndurancePool balance overflowed u128".to_owned(),
                    })?;
                let drip_bits = sep.release_for_epoch().bits();
                sep_bal = sep.balance.bits();

                let distributable_bits = emission
                    .checked_add(fast_w)
                    .and_then(|v| v.checked_add(drip_bits))
                    .ok_or_else(|| Violation {
                        epoch,
                        what: "distributable epoch reward overflowed u128".to_owned(),
                    })?;
                let proto_pools = split_reward_pools(distributable_bits, active_phi_bps);
                let fast_pools = split_pools_u128(distributable_bits, active_phi_bps);
                if fast_pools != proto_pools {
                    return Err(Violation {
                        epoch,
                        what: format!(
                            "split_reward_pools mismatch: fast={fast_pools:?} != proto={proto_pools:?}"
                        ),
                    });
                }
                let (fwd_bits, work_bits) = proto_pools;
                if fwd_bits + work_bits != distributable_bits || fwd_bits > work_bits {
                    return Err(Violation {
                        epoch,
                        what: format!(
                            "reward split invariant violated: fwd={fwd_bits}, work={work_bits}, total={distributable_bits}"
                        ),
                    });
                }
                daily_protocol_cross_checks += 1;

                if TRACK_ROSTER {
                    let proto_roster = split_forwarding_pool(fwd_bits, &roster_credits);
                    let (fast_roster, rem) = split_roster_u128(fwd_bits);
                    if proto_roster.as_slice() != fast_roster {
                        return Err(Violation {
                            epoch,
                            what: format!(
                                "split_forwarding_pool mismatch: proto={proto_roster:?} != fast={fast_roster:?}"
                            ),
                        });
                    }
                    roster_payouts[0] += fast_roster[0];
                    roster_payouts[1] += fast_roster[1];
                    roster_payouts[2] += fast_roster[2] + rem;
                    roster_payouts[5] += fast_roster[5];
                    daily_split_cross_checks += 1;
                }

                circulating = circulating
                    .checked_sub(fee_bits)
                    .and_then(|c| c.checked_add(distributable_bits))
                    .ok_or_else(|| Violation {
                        epoch,
                        what: "circulating supply left u128 range".to_owned(),
                    })?;

                total_minted += emission;
                total_fees += fee_bits;
                total_burned += fast_b;
                work_paid += work_bits;
                forwarding_paid += fwd_bits;
                year_work_paid += work_bits;
                year_forwarding_paid += fwd_bits;
                live_supply = total_minted - total_burned;

                if total_minted + total_fees - total_burned != work_paid + forwarding_paid + sep_bal
                    || total_minted != total_burned + sep_bal + circulating
                {
                    return Err(Violation {
                        epoch,
                        what: "epoch 0 bit conservation violated".to_owned(),
                    });
                }
                epoch += 1;
            }

            // ----------------------------------------------------------------------------------
            // Epochs 1..EPOCHS_PER_DAY (1,439 epochs):
            // Pure register-resident `u128` inner loop with zero cross-crate calls, checking
            // exact stock conservation (`circulating + sep_bal == live_supply`) and the 50% hard
            // cap (`fwd_bits <= work_bits`) on EVERY single epoch, plus exact cumulative flow
            // conservation across all 1,439 epochs at day close.
            // ----------------------------------------------------------------------------------
            let day_start_epoch = epoch;
            let remaining = EPOCHS_PER_DAY - 1;
            let remaining_u128 = u128::from(remaining);
            let day_minted: u128 = emission * remaining_u128;
            let mut day_fees: u128 = 0;
            let mut day_burned: u128 = 0;
            let mut day_work: u128 = 0;
            let mut day_fwd: u128 = 0;
            let mut day_diverted_epochs: u64 = 0;
            let mut day_diverted_bits: u128 = 0;
            let mut day_r0: u128 = 0;
            let mut day_r1: u128 = 0;
            let mut day_r5: u128 = 0;

            if circulating >= day_uncapped_threshold && demand_nominal_burn == demand_offset {
                // Fast invariant path (~80% of total simulated epochs): full fee demand clears
                // every epoch and nominal burn never exceeds epoch emission, so fee split is
                // loop-invariant across all 1,439 epochs of the day.
                day_fees = demand * remaining_u128;
                day_burned = demand_offset * remaining_u128;
                let supply_delta = emission - demand_offset;
                for i in 1..EPOCHS_PER_DAY {
                    trailing_fee_ems =
                        trailing_fee_ems - (trailing_fee_ems / ENDURANCE_DECAY_U128) + demand;
                    let new_bal = sep_bal + demand_endurance_base;
                    let drip = if new_bal == 0 {
                        0
                    } else {
                        (new_bal / ENDURANCE_DECAY_U128).max(1)
                    };
                    sep_bal = new_bal - drip;
                    let distributable = base_distributable + drip;
                    let fwd_bits = (distributable * active_phi_u128) / 10_000;
                    let work_bits = distributable - fwd_bits;

                    if TRACK_ROSTER {
                        day_r0 += (fwd_bits * ROSTER_W0_HALF_U128) / ROSTER_HALF_TOTAL_U128;
                        day_r1 += (fwd_bits * ROSTER_W1_HALF_U128) / ROSTER_HALF_TOTAL_U128;
                        day_r5 += (fwd_bits * ROSTER_W5_HALF_U128) / ROSTER_HALF_TOTAL_U128;
                    }

                    circulating = circulating - demand + distributable;
                    live_supply += supply_delta;
                    day_work += work_bits;
                    day_fwd += fwd_bits;

                    if circulating + sep_bal != live_supply || fwd_bits > work_bits {
                        return Err(Violation {
                            epoch: day_start_epoch + (i - 1),
                            what: "per-epoch conservation or 50% hard cap violated".to_owned(),
                        });
                    }
                }
            } else if circulating >= day_uncapped_threshold {
                // Supply-line active path (`nominal_burn > emission`, e.g. 100 XCR/epoch demand):
                // fee demand clears every epoch; supply line dynamically tapers burn and routes
                // diverted burn into `SecurityEndurancePool`.
                day_fees = demand * remaining_u128;
                for i in 1..EPOCHS_PER_DAY {
                    let burned_bits = supply_line_burn_u128(
                        demand_nominal_burn,
                        demand_offset,
                        live_supply,
                        trailing_fee_ems,
                    );
                    let diverted = demand_nominal_burn - burned_bits;
                    if diverted > 0 {
                        day_diverted_epochs += 1;
                        day_diverted_bits += diverted;
                    }
                    let endurance_dep = demand_endurance_base + diverted;

                    trailing_fee_ems =
                        trailing_fee_ems - (trailing_fee_ems / ENDURANCE_DECAY_U128) + demand;
                    let new_bal = sep_bal + endurance_dep;
                    let drip = if new_bal == 0 {
                        0
                    } else {
                        (new_bal / ENDURANCE_DECAY_U128).max(1)
                    };
                    sep_bal = new_bal - drip;
                    let distributable = base_distributable + drip;
                    let fwd_bits = (distributable * active_phi_u128) / 10_000;
                    let work_bits = distributable - fwd_bits;

                    if TRACK_ROSTER {
                        day_r0 += (fwd_bits * ROSTER_W0_HALF_U128) / ROSTER_HALF_TOTAL_U128;
                        day_r1 += (fwd_bits * ROSTER_W1_HALF_U128) / ROSTER_HALF_TOTAL_U128;
                        day_r5 += (fwd_bits * ROSTER_W5_HALF_U128) / ROSTER_HALF_TOTAL_U128;
                    }

                    circulating = circulating - demand + distributable;
                    live_supply = live_supply + emission - burned_bits;
                    day_burned += burned_bits;
                    day_work += work_bits;
                    day_fwd += fwd_bits;

                    if circulating + sep_bal != live_supply || fwd_bits > work_bits {
                        return Err(Violation {
                            epoch: day_start_epoch + (i - 1),
                            what: "per-epoch conservation or 50% hard cap violated".to_owned(),
                        });
                    }
                }
            } else {
                // Early-bootstrap path (typically Day 0 of Year 0 while `circulating < 1,000 * demand`).
                for i in 1..EPOCHS_PER_DAY {
                    let fee_bits = if circulating >= demand_x1000 {
                        demand
                    } else {
                        circulating / 1_000
                    };
                    let (worker_fee, endurance_dep, burned_bits, nominal_burn) =
                        fee_split_supply_line_u128(
                            fee_bits,
                            emission,
                            live_supply,
                            trailing_fee_ems,
                        );
                    if burned_bits < nominal_burn {
                        day_diverted_epochs += 1;
                        day_diverted_bits += nominal_burn - burned_bits;
                    }

                    trailing_fee_ems =
                        trailing_fee_ems - (trailing_fee_ems / ENDURANCE_DECAY_U128) + fee_bits;
                    let new_bal = sep_bal + endurance_dep;
                    let drip = if new_bal == 0 {
                        0
                    } else {
                        (new_bal / ENDURANCE_DECAY_U128).max(1)
                    };
                    sep_bal = new_bal - drip;
                    let distributable = emission + worker_fee + drip;
                    let fwd_bits = (distributable * active_phi_u128) / 10_000;
                    let work_bits = distributable - fwd_bits;

                    if TRACK_ROSTER {
                        day_r0 += (fwd_bits * ROSTER_W0_HALF_U128) / ROSTER_HALF_TOTAL_U128;
                        day_r1 += (fwd_bits * ROSTER_W1_HALF_U128) / ROSTER_HALF_TOTAL_U128;
                        day_r5 += (fwd_bits * ROSTER_W5_HALF_U128) / ROSTER_HALF_TOTAL_U128;
                    }

                    circulating = circulating - fee_bits + distributable;
                    live_supply = live_supply + emission - burned_bits;
                    day_fees += fee_bits;
                    day_burned += burned_bits;
                    day_work += work_bits;
                    day_fwd += fwd_bits;

                    if circulating + sep_bal != live_supply || fwd_bits > work_bits {
                        return Err(Violation {
                            epoch: day_start_epoch + (i - 1),
                            what: "per-epoch conservation or 50% hard cap violated".to_owned(),
                        });
                    }
                }
            }
            epoch = day_start_epoch + remaining;

            // Flush day accumulators into global 128-bit ledgers and sync `SecurityEndurancePool`.
            sep.balance = Amount::from_bits(sep_bal);
            total_minted += day_minted;
            total_fees += day_fees;
            total_burned += day_burned;
            work_paid += day_work;
            forwarding_paid += day_fwd;
            year_work_paid += day_work;
            year_forwarding_paid += day_fwd;
            supply_line_diverted_epochs += day_diverted_epochs;
            total_burn_diverted_to_sep += day_diverted_bits;
            if TRACK_ROSTER {
                // Relay 2 (top weight = 40) receives its base share plus all floor-division dust,
                // so `day_r2_with_rem = day_fwd - (day_r0 + day_r1 + day_r5)` conserves bits.
                let day_r2_with_rem = day_fwd - (day_r0 + day_r1 + day_r5);
                roster_payouts[0] += day_r0;
                roster_payouts[1] += day_r1;
                roster_payouts[2] += day_r2_with_rem;
                roster_payouts[5] += day_r5;
            }

            if total_minted + total_fees - total_burned != work_paid + forwarding_paid + sep_bal
                || total_minted != total_burned + sep_bal + circulating
            {
                return Err(Violation {
                    epoch,
                    what: "end-of-day global bit conservation violated".to_owned(),
                });
            }

            // Advance the forwarding thermostat by one Mainnet day (`1,440` epochs).
            let prev_phi = phi.phi_bps;
            let allowed_step = (u32::from(prev_phi) / 100).max(1) as u16;
            let confirm_ms = regime.confirm_ms(year, day_of_year);
            phi.observe_day(confirm_ms);

            let delta = phi.phi_bps.abs_diff(prev_phi);
            if delta > allowed_step || delta > 100 {
                return Err(Violation {
                    epoch,
                    what: format!(
                        "daily phi step {delta} bps exceeded 1%/day limit (prev={prev_phi}, allowed={allowed_step})"
                    ),
                });
            }
            if phi.phi_bps > PHI_HARD_CAP_BPS
                || phi.ceiling_bps > PHI_HARD_CAP_BPS
                || phi.floor_bps < PHI_FLOOR_MIN_BPS
                || phi.phi_bps < phi.floor_bps
                || phi.phi_bps > phi.ceiling_bps
                || phi.target_ms == 0
                || phi.target_ms > TARGET_MAX_MS
            {
                return Err(Violation {
                    epoch,
                    what: format!("thermostat invariant violated: {phi:?}"),
                });
            }

            min_phi_bps = min_phi_bps.min(phi.phi_bps);
            max_phi_bps = max_phi_bps.max(phi.phi_bps);
            max_daily_phi_delta_bps = max_daily_phi_delta_bps.max(delta);
            max_target_ms = max_target_ms.max(phi.target_ms);
            min_floor_bps = min_floor_bps.min(phi.floor_bps);
            max_ceiling_bps = max_ceiling_bps.max(phi.ceiling_bps);
        }

        rows.push(ForwardingYearRow {
            year: year + 1,
            total_minted_bits: total_minted,
            total_fees_bits: total_fees,
            total_burned_bits: total_burned,
            work_paid_bits: work_paid,
            forwarding_paid_bits: forwarding_paid,
            sep_balance_bits: sep.balance.bits(),
            circulating_bits: circulating,
            trailing_fee_ems_bits: trailing_fee_ems,
            year_work_paid_bits: year_work_paid,
            year_forwarding_paid_bits: year_forwarding_paid,
            phi_bps: phi.phi_bps,
            floor_bps: phi.floor_bps,
            ceiling_bps: phi.ceiling_bps,
            target_ms: phi.target_ms,
        });
    }

    let roster = TRACK_ROSTER.then_some(RelayRosterSummary {
        credits: roster_credits,
        weights: roster_weights,
        cumulative_payouts_bits: roster_payouts,
        daily_split_cross_checks,
    });

    Ok(ForwardingSimSummary {
        regime,
        years,
        epochs_simulated: epoch,
        total_minted_bits: total_minted,
        total_fees_bits: total_fees,
        total_burned_bits: total_burned,
        work_paid_bits: work_paid,
        forwarding_paid_bits: forwarding_paid,
        sep_balance_bits: sep.balance.bits(),
        circulating_bits: circulating,
        min_phi_bps,
        max_phi_bps,
        max_daily_phi_delta_bps,
        max_target_ms,
        min_floor_bps,
        max_ceiling_bps,
        final_phi: phi,
        supply_line_diverted_epochs,
        total_burn_diverted_to_sep_bits: total_burn_diverted_to_sep,
        daily_protocol_cross_checks,
        rows,
        roster,
    })
}
