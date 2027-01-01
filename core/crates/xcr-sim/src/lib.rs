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

#![forbid(unsafe_code)]

//! Deterministic long-horizon simulations of the economic rules (`docs/TESTING.md` §5).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[SAFE-LOCAL]`: Offline economic simulation harness only; safe to extend or refactor
//!   locally without affecting Mainnet consensus, wire protocols, or persisted custody formats.
//!
//! The simulator steps the network's money one epoch at a time with the same functions the node
//! settles epochs with: the issuance curve ([`EpochShareDag::phase1_epoch_emission`]), the fee
//! split ([`FeeSplit::compute`]) and the Security Endurance Pool drip
//! ([`SecurityEndurancePool::release_for_epoch`]). Fee demand comes from a [`Scenario`]: silence,
//! steady use, growth, boom and bust, and demand heavy enough that the burn outruns issuance.
//! With a supply floor ([`Economy::with_supply_floor`]) each epoch's fees are split with the
//! legacy supply floor ([`FeeSplit::compute_with_legacy_supply_floor`]): while
//! supply (everything issued less everything burned) is below the floor, a share of everything
//! ever issued, the burn goes to the pool instead.
//!
//! Every epoch it checks that money is conserved to the bit and that nothing overflows; at the
//! end of each year it records a [`YearRow`], so a run can be kept as evidence and charted.
//! [`run_all_features`] keeps that supply floor and records the other Mainnet Credits features
//! once a year: forwarding pay is active at genesis φ (`EDGE_RELAY_ACTIVATED = true`), the 1-bit
//! fee floor is a counterfactual, archival is a label, and the rest do not move coins.
//! The forwarding thermostat is active in `xcr_ponc::forwarding_pay` with a 50% hard cap.

use xcr_ponc::EpochShareDag;
use xcr_primitives::{Amount, BITS_PER_CREDIT, EpochId, FeeSplit, SecurityEndurancePool};

/// Epochs in a year of one-minute epochs.
pub const EPOCHS_PER_YEAR: u64 = 525_600;

/// Fee demand over time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scenario {
    /// No fees at all, for ever.
    Silent,
    /// One XCR of fees every epoch.
    Steady,
    /// Fees start at 0.1 XCR an epoch and double every ten years, up to 1,000 XCR an epoch.
    Growth,
    /// Decades of 50 XCR an epoch alternate with decades of no fees.
    BoomAndBust,
    /// From the first year, demand of 100 XCR an epoch: the 15% burn (15 XCR) outruns the
    /// 5 XCR tail, so supply shrinks. Fees can never exceed a thousandth of what circulates.
    BurnOutrunsIssuance,
}

impl Scenario {
    pub const ALL: [Scenario; 5] = [
        Scenario::Silent,
        Scenario::Steady,
        Scenario::Growth,
        Scenario::BoomAndBust,
        Scenario::BurnOutrunsIssuance,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Scenario::Silent => "silent",
            Scenario::Steady => "steady",
            Scenario::Growth => "growth",
            Scenario::BoomAndBust => "boom-and-bust",
            Scenario::BurnOutrunsIssuance => "burn-outruns-issuance",
        }
    }

    /// Fee demand, in bits per epoch, during `year` (from 0).
    pub fn demand_bits(self, year: u64) -> u128 {
        match self {
            Scenario::Silent => 0,
            Scenario::Steady => BITS_PER_CREDIT,
            Scenario::Growth => {
                let doublings = (year / 10).min(20) as u32;
                (BITS_PER_CREDIT / 10)
                    .saturating_mul(1u128 << doublings)
                    .min(1_000 * BITS_PER_CREDIT)
            }
            Scenario::BoomAndBust => {
                if (year / 10).is_multiple_of(2) {
                    50 * BITS_PER_CREDIT
                } else {
                    0
                }
            }
            Scenario::BurnOutrunsIssuance => 100 * BITS_PER_CREDIT,
        }
    }
}

/// The state of the money at the end of one year.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct YearRow {
    /// Years completed (1 for the end of the first year).
    pub year: u64,
    /// Everything ever issued.
    pub minted_bits: u128,
    /// Everything ever burned.
    pub burned_bits: u128,
    /// Held in the Security Endurance Pool.
    pub pool_bits: u128,
    /// Issued, not burned and not in the pool: what holders and workers have.
    pub circulating_bits: u128,
    /// Fees paid during the year.
    pub fees_bits: u128,
    /// Paid to workers during the year: issuance, their fee share and the pool drip.
    pub paid_to_workers_bits: u128,
    /// Epochs of the year whose fees the supply guard kept from burning.
    pub guarded_epochs: u64,
}

/// A failed check, with the epoch where it failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Violation {
    pub epoch: u64,
    pub what: String,
}

/// The money of a simulated network.
#[derive(Clone, Debug, Default)]
pub struct Economy {
    epoch: u64,
    minted: u128,
    burned: u128,
    pool: SecurityEndurancePool,
    circulating: u128,
    /// The supply floor, in basis points of everything ever issued (`0`: no floor).
    supply_floor_bps: u16,
    /// Whether the last epoch's fees were kept from burning.
    guarded: bool,
}

impl Economy {
    pub fn new() -> Self {
        Self::default()
    }

    /// An economy whose fees burn only while supply stays at or above `supply_floor_bps` of
    /// everything ever issued (`ProtocolRules::supply_floor_bps`).
    pub fn with_supply_floor(supply_floor_bps: u16) -> Self {
        Self {
            supply_floor_bps,
            ..Self::default()
        }
    }

    /// Whether the last epoch's fees were kept from burning by the supply guard.
    pub fn guarded(&self) -> bool {
        self.guarded
    }

    /// Supply as the ledger counts it: everything issued less everything burned (the pool
    /// included).
    pub fn supply_bits(&self) -> u128 {
        self.minted - self.burned
    }

    pub fn circulating_bits(&self) -> u128 {
        self.circulating
    }

    /// Settles one epoch with `demand_bits` of fee demand; returns `(fees, paid_to_workers)`.
    pub fn step(&mut self, demand_bits: u128) -> Result<(u128, u128), Violation> {
        let fail = |what: String| Violation {
            epoch: self.epoch,
            what,
        };
        // Fees are paid out of what circulates; no more than a thousandth of it in one epoch.
        let fee_bits = demand_bits.min(self.circulating / 1_000);
        // The seal compares supply before the epoch with the floor: everything issued less
        // everything burned, against `supply_floor_bps` of everything issued.
        let floor = self.minted * self.supply_floor_bps as u128 / 10_000;
        let split = FeeSplit::compute_with_legacy_supply_floor(
            Amount::from_bits(fee_bits),
            Amount::from_bits(self.supply_bits()),
            Amount::from_bits(floor),
        );
        self.guarded = self.supply_bits() < floor;
        let parts =
            split.worker_reward.bits() + split.endurance_deposit.bits() + split.burned.bits();
        if parts != fee_bits {
            return Err(fail(format!(
                "fee split of {fee_bits} bits sums to {parts}"
            )));
        }
        let emission = EpochShareDag::phase1_epoch_emission(EpochId(self.epoch)).bits();
        self.pool
            .deposit(split.endurance_deposit)
            .map_err(|_| fail("endurance pool overflows u128".to_owned()))?;
        let drip = self.pool.release_for_epoch().bits();
        let paid = emission
            .checked_add(split.worker_reward.bits())
            .and_then(|p| p.checked_add(drip))
            .ok_or_else(|| fail("worker payout overflows".to_owned()))?;
        // Holders pay the fee; workers receive their payout.
        self.circulating = self
            .circulating
            .checked_sub(fee_bits)
            .and_then(|c| c.checked_add(paid))
            .ok_or_else(|| fail("circulating supply leaves the u128 range".to_owned()))?;
        self.minted += emission;
        self.burned += split.burned.bits();
        // Conservation: everything issued is burned, pooled or circulating.
        let accounted = self.burned + self.pool.balance.bits() + self.circulating;
        if accounted != self.minted {
            return Err(fail(format!(
                "minted {} but burned + pooled + circulating = {accounted}",
                self.minted
            )));
        }
        self.epoch += 1;
        Ok((fee_bits, paid))
    }
}

/// Runs `scenario` for `years` years, checking every epoch, and returns one row per year.
pub fn run(scenario: Scenario, years: u64) -> Result<Vec<YearRow>, Violation> {
    run_with_supply_floor(scenario, years, 0)
}

/// Runs `scenario` for `years` years with a supply floor of `supply_floor_bps` of everything
/// ever issued (`0`: no floor), checking every epoch, and returns one row per year.
pub fn run_with_supply_floor(
    scenario: Scenario,
    years: u64,
    supply_floor_bps: u16,
) -> Result<Vec<YearRow>, Violation> {
    let mut economy = Economy::with_supply_floor(supply_floor_bps);
    let mut rows = Vec::with_capacity(years as usize);
    for year in 0..years {
        let demand = scenario.demand_bits(year);
        let (mut fees, mut paid, mut guarded) = (0u128, 0u128, 0u64);
        for _ in 0..EPOCHS_PER_YEAR {
            let (f, p) = economy.step(demand)?;
            fees += f;
            paid += p;
            guarded += u64::from(economy.guarded());
        }
        rows.push(YearRow {
            year: year + 1,
            minted_bits: economy.minted,
            burned_bits: economy.burned,
            pool_bits: economy.pool.balance.bits(),
            circulating_bits: economy.circulating,
            fees_bits: fees,
            paid_to_workers_bits: paid,
            guarded_epochs: guarded,
        });
    }
    Ok(rows)
}

/// The rows as CSV, amounts in whole XCR.
pub fn to_csv(rows: &[YearRow]) -> String {
    let xcr = |bits: u128| bits / BITS_PER_CREDIT;
    let mut out = String::from(
        "year,minted_xcr,burned_xcr,pool_xcr,circulating_xcr,fees_xcr,paid_to_workers_xcr,guarded_epochs\n",
    );
    for r in rows {
        out.push_str(&format!(
            "{},{},{},{},{},{},{},{}\n",
            r.year,
            xcr(r.minted_bits),
            xcr(r.burned_bits),
            xcr(r.pool_bits),
            xcr(r.circulating_bits),
            xcr(r.fees_bits),
            xcr(r.paid_to_workers_bits),
            r.guarded_epochs
        ));
    }
    out
}

/// A plain SVG line chart of circulating supply and the pool over the years, for the evidence
/// kept with a release.
pub fn to_svg(title: &str, rows: &[YearRow]) -> String {
    let (w, h, pad) = (800.0f64, 400.0f64, 50.0f64);
    let max = rows
        .iter()
        .map(|r| r.circulating_bits.max(r.pool_bits))
        .max()
        .unwrap_or(1)
        .max(1) as f64;
    let n = rows.len().max(2) as f64 - 1.0;
    let line = |f: &dyn Fn(&YearRow) -> u128| {
        rows.iter()
            .enumerate()
            .map(|(i, r)| {
                let x = pad + (w - 2.0 * pad) * i as f64 / n;
                let y = h - pad - (h - 2.0 * pad) * f(r) as f64 / max;
                format!("{x:.1},{y:.1}")
            })
            .collect::<Vec<_>>()
            .join(" ")
    };
    format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {w} {h}\" font-family=\"sans-serif\" font-size=\"12\">\n\
<rect width=\"{w}\" height=\"{h}\" fill=\"white\"/>\n\
<text x=\"{pad}\" y=\"24\" font-size=\"14\">{title}: circulating (blue) and Security Endurance Pool (orange), up to {:.0} XCR, over {} years</text>\n\
<line x1=\"{pad}\" y1=\"{}\" x2=\"{}\" y2=\"{}\" stroke=\"#888\"/>\n\
<polyline fill=\"none\" stroke=\"#1f77b4\" stroke-width=\"2\" points=\"{}\"/>\n\
<polyline fill=\"none\" stroke=\"#ff7f0e\" stroke-width=\"2\" points=\"{}\"/>\n</svg>\n",
        max / BITS_PER_CREDIT as f64,
        rows.len(),
        h - pad,
        w - pad,
        h - pad,
        line(&|r| r.circulating_bits),
        line(&|r| r.pool_bits),
    )
}

mod all_features;
pub use all_features::{AllFeaturesYearRow, run_all_features};

mod forwarding_pay_sim;
pub use forwarding_pay_sim::{
    DAYS_PER_YEAR, ForwardingRegime, ForwardingSimSummary, ForwardingYearRow, ROSTER_LEN,
    RelayRosterSummary, capped_relay_credit, run_forwarding_sim,
};

mod release_probe;
pub use release_probe::release_probe;

#[cfg(test)]
mod genesis_behavior;
