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

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Comparative thousand-year sweep of the money rules.
//!
//! Hourly steps of the same relationships the seal uses: the issuance curve, a worker / pool /
//! burn split, the supply line (or a floor, a smooth burn, or no guard), and the pool drip.
//! Amounts are floating point, so this is a comparison across rules, not the bit-exact evidence
//! in the library. The reference rows are checked against `docs/SUPPLY_MANAGEMENT.md` §5 before
//! the sweep is trusted.
//!
//! Run: `cargo run -p xcr-sim --example sweep`

use std::thread;
use std::time::Instant;

const EPOCHS_PER_YEAR: f64 = 525_600.0;
const HOURS_PER_YEAR: usize = 8_760;
const EPOCHS_PER_HOUR: f64 = 60.0;
const YEARS: usize = 1_000;

#[derive(Clone, Copy)]
enum Guard {
    None,
    Floor,
    Line,
    Smooth,
}

impl Guard {
    fn name(self) -> &'static str {
        match self {
            Guard::None => "none",
            Guard::Floor => "floor",
            Guard::Line => "line",
            Guard::Smooth => "smooth",
        }
    }
}

#[derive(Clone, Copy)]
enum Scenario {
    Silent,
    Steady,
    Moderate,
    Busy,
    Boom,
    Growth,
    Extreme,
    Crash,
}

impl Scenario {
    const ALL: [Scenario; 8] = [
        Scenario::Silent,
        Scenario::Steady,
        Scenario::Moderate,
        Scenario::Busy,
        Scenario::Boom,
        Scenario::Growth,
        Scenario::Extreme,
        Scenario::Crash,
    ];

    fn name(self) -> &'static str {
        match self {
            Scenario::Silent => "silent",
            Scenario::Steady => "steady",
            Scenario::Moderate => "moderate",
            Scenario::Busy => "busy",
            Scenario::Boom => "boom",
            Scenario::Growth => "growth",
            Scenario::Extreme => "extreme",
            Scenario::Crash => "crash",
        }
    }

    /// Fee demand in XCR per epoch. Constant scenarios stay constant after `flat_from`.
    fn demand(self, year: usize) -> f64 {
        match self {
            Scenario::Silent => 0.0,
            Scenario::Steady => 1.0,
            Scenario::Moderate => 20.0,
            Scenario::Busy => 40.0,
            Scenario::Boom => {
                if (year / 10).is_multiple_of(2) {
                    50.0
                } else {
                    0.0
                }
            }
            Scenario::Growth => {
                let doublings = (year / 10).min(20);
                (0.1 * f64::from(1u32 << doublings)).min(1_000.0)
            }
            Scenario::Extreme => 100.0,
            Scenario::Crash => {
                if !(100..200).contains(&year) {
                    100.0
                } else {
                    0.0
                }
            }
        }
    }

    fn flat_after(self, year: usize) -> bool {
        match self {
            Scenario::Silent
            | Scenario::Steady
            | Scenario::Moderate
            | Scenario::Busy
            | Scenario::Extreme => true,
            Scenario::Growth => year >= 140,
            Scenario::Boom | Scenario::Crash => false,
        }
    }
}

#[derive(Clone)]
struct Policy {
    worker: f64,
    endurance: f64,
    burn: f64,
    guard: Guard,
    /// Pool pays `1 / (drip_years * 525_600)` of its balance each epoch.
    drip_years: f64,
    /// Fee-year time constant. The line is that many years of fees.
    line_years: f64,
    tail: f64,
    initial: f64,
    /// Bonus above the tail halves every this many years.
    halving_years: usize,
    /// Share of spendable coins moved to the lost pile each year. Lost coins still count as supply.
    loss: f64,
    /// Fees in one epoch cannot exceed spendable / cap_denom.
    cap_denom: f64,
}

impl Policy {
    fn base() -> Self {
        Self {
            worker: 0.70,
            endurance: 0.15,
            burn: 0.15,
            guard: Guard::Line,
            drip_years: 1.0,
            line_years: 1.0,
            tail: 5.0,
            initial: 100.0,
            halving_years: 1,
            loss: 0.0,
            cap_denom: 1_000.0,
        }
    }

    fn label(&self) -> String {
        format!(
            "{:.0}/{:.0}/{:.0} {} line{}y drip{}y tail{} init{} half{}y loss{:.2}% cap{}",
            self.worker * 100.0,
            self.endurance * 100.0,
            self.burn * 100.0,
            self.guard.name(),
            trim(self.line_years),
            trim(self.drip_years),
            trim(self.tail),
            trim(self.initial),
            self.halving_years,
            self.loss * 100.0,
            trim(self.cap_denom),
        )
    }
}

fn trim(x: f64) -> String {
    if (x - x.round()).abs() < 1e-9 {
        format!("{}", x as i64)
    } else {
        let text = format!("{x:.4}");
        text.trim_end_matches('0').trim_end_matches('.').to_owned()
    }
}

struct World {
    circ: f64,
    pool: f64,
    lost: f64,
    minted: f64,
    burned: f64,
    fee_year: f64,
}

impl World {
    fn supply(&self) -> f64 {
        self.minted - self.burned
    }
}

struct Row {
    policy: String,
    worker: f64,
    endurance: f64,
    burn: f64,
    guard: &'static str,
    drip_years: f64,
    line_years: f64,
    tail: f64,
    initial: f64,
    halving_years: usize,
    loss: f64,
    cap_denom: f64,
    scenario: &'static str,
    y30: f64,
    y100: f64,
    y300: f64,
    y1000: f64,
    pool: f64,
    circ: f64,
    lost_bal: f64,
    line: f64,
    /// Worker pay in year 1000, XCR per epoch.
    pay1000: f64,
    /// Lowest yearly pay after year 10, XCR per epoch.
    pay_min: f64,
    /// Pay in year 101 (first quiet year of the crash), XCR per epoch.
    pay101: f64,
    /// Pay in year 110.
    pay110: f64,
    max_yoy: f64,
}

fn emission(year: usize, tail: f64, initial: f64, halving_years: usize) -> f64 {
    let halvings = year / halving_years.max(1);
    if halvings >= 63 {
        return tail;
    }
    let bonus = ((initial - tail).max(0.0) * 1_000_000.0) as u64;
    tail + (bonus >> halvings) as f64 / 1_000_000.0
}

fn geom(n: f64, horizon_epochs: f64) -> f64 {
    if horizon_epochs <= 1.0 {
        return 0.0;
    }
    let alpha = 1.0 - 1.0 / horizon_epochs;
    (n * alpha.ln()).exp()
}

fn pool_after(b0: f64, inflow: f64, horizon_epochs: f64, n: f64) -> f64 {
    if horizon_epochs <= 1.0 || (!b0.is_finite()) {
        return 0.0;
    }
    if b0 <= 0.0 && inflow <= 0.0 {
        return 0.0;
    }
    let alpha = 1.0 - 1.0 / horizon_epochs;
    let an = geom(n, horizon_epochs);
    let bn = (b0 + inflow) * an + inflow * alpha * horizon_epochs * (1.0 - an / alpha);
    if bn.is_finite() { bn.max(0.0) } else { 0.0 }
}

fn fee_year_after(a0: f64, fee: f64, horizon_epochs: f64, n: f64) -> f64 {
    if horizon_epochs <= 1.0 {
        return (a0 + n * fee).max(0.0);
    }
    let an = geom(n, horizon_epochs);
    (a0 * an + fee * horizon_epochs * (1.0 - an)).max(0.0)
}

/// One hour. Returns XCR paid to workers over the hour.
fn step_hour(w: &mut World, p: &Policy, minted_per_epoch: f64, demand: f64) -> f64 {
    let n = EPOCHS_PER_HOUR;
    let s = w.supply();
    let f = if w.circ <= 1.0 {
        0.0
    } else {
        demand.min(w.circ / p.cap_denom)
    };
    let uw = p.worker * f;
    let nominal = p.burn * f;
    let burned_one = match p.guard {
        Guard::None => nominal,
        Guard::Floor => {
            let floor = w.minted * 0.5;
            if s < floor { 0.0 } else { nominal }
        }
        Guard::Line => {
            let offset = nominal.min(minted_per_epoch);
            if s <= 1.0 {
                offset
            } else {
                offset + (nominal - offset).max(0.0) * (s - w.fee_year).max(0.0) / s
            }
        }
        Guard::Smooth => {
            let denom = s + w.fee_year;
            if denom <= 1.0 {
                nominal
            } else {
                nominal * s / denom
            }
        }
    };
    let burned_one = burned_one.clamp(0.0, nominal.max(0.0));
    let pool_in = (f - uw - burned_one).max(0.0);
    let drip_h = p.drip_years * EPOCHS_PER_YEAR;
    let line_h = p.line_years * EPOCHS_PER_YEAR;
    let new_pool = pool_after(w.pool, pool_in, drip_h, n);
    let drip_total = (w.pool + n * pool_in - new_pool).max(0.0);
    w.fee_year = fee_year_after(w.fee_year, f, line_h, n);
    w.pool = new_pool;
    w.circ = (w.circ + n * (-f + minted_per_epoch + uw) + drip_total).max(0.0);
    w.minted += n * minted_per_epoch;
    w.burned += n * burned_one;
    n * minted_per_epoch + n * uw + drip_total
}

/// A whole quiet year, or a year whose burn regime cannot change. Returns XCR paid to workers.
fn step_year_closed(
    w: &mut World,
    p: &Policy,
    minted_per_epoch: f64,
    demand: f64,
    burned_one: f64,
) -> f64 {
    let n = EPOCHS_PER_YEAR;
    let f = demand;
    let uw = p.worker * f;
    let pool_in = (f - uw - burned_one).max(0.0);
    let drip_h = p.drip_years * EPOCHS_PER_YEAR;
    let line_h = p.line_years * EPOCHS_PER_YEAR;
    let new_pool = pool_after(w.pool, pool_in, drip_h, n);
    let drip_total = (w.pool + n * pool_in - new_pool).max(0.0);
    w.fee_year = fee_year_after(w.fee_year, f, line_h, n);
    w.pool = new_pool;
    w.circ = (w.circ + n * (-f + minted_per_epoch + uw) + drip_total).max(0.0);
    w.minted += n * minted_per_epoch;
    w.burned += n * burned_one;
    n * minted_per_epoch + n * uw + drip_total
}

fn regime_burn(w: &World, p: &Policy, minted_per_epoch: f64, demand: f64) -> Option<f64> {
    if demand == 0.0 {
        return Some(0.0);
    }
    let year_fees = EPOCHS_PER_YEAR * demand;
    if w.circ < year_fees + demand * p.cap_denom {
        return None;
    }
    let s = w.supply();
    let nominal = p.burn * demand;
    match p.guard {
        Guard::None => Some(nominal),
        Guard::Floor => {
            let floor = w.minted * 0.5;
            let grow = EPOCHS_PER_YEAR * (minted_per_epoch - nominal).abs()
                + EPOCHS_PER_YEAR * minted_per_epoch;
            if s > floor + grow {
                Some(nominal)
            } else if s + EPOCHS_PER_YEAR * minted_per_epoch < floor * 0.95 {
                Some(0.0)
            } else {
                None
            }
        }
        Guard::Line => {
            let offset = nominal.min(minted_per_epoch);
            if s > w.fee_year * 8.0 && s > w.fee_year + EPOCHS_PER_YEAR * minted_per_epoch {
                Some(nominal)
            } else if nominal + 1e-9 >= minted_per_epoch
                && s + EPOCHS_PER_YEAR * (minted_per_epoch - offset) < w.fee_year * 0.9
                && s < w.fee_year
            {
                Some(offset)
            } else if (s - w.fee_year).abs() < 0.002 * s.max(w.fee_year)
                && nominal > minted_per_epoch
            {
                Some(minted_per_epoch)
            } else {
                None
            }
        }
        Guard::Smooth => None,
    }
}

fn run_case(p: &Policy, scenario: Scenario) -> Row {
    let mut w = World {
        circ: 0.0,
        pool: 0.0,
        lost: 0.0,
        minted: 0.0,
        burned: 0.0,
        fee_year: 0.0,
    };
    let mut y30 = 0.0;
    let mut y100 = 0.0;
    let mut y300 = 0.0;
    let mut pay1000 = 0.0;
    let mut pay_min = f64::MAX;
    let mut pay101 = 0.0;
    let mut pay110 = 0.0;
    let mut max_yoy: f64 = 0.0;
    let mut prev_s = 0.0;
    let mut stable = 0u32;
    let mut done_at = YEARS;
    for year in 0..YEARS {
        let m = emission(year, p.tail, p.initial, p.halving_years);
        let demand = scenario.demand(year);
        let paid = if let Some(burned_one) = regime_burn(&w, p, m, demand) {
            step_year_closed(&mut w, p, m, demand, burned_one)
        } else {
            let mut paid = 0.0;
            for _ in 0..HOURS_PER_YEAR {
                paid += step_hour(&mut w, p, m, demand);
            }
            paid
        };
        if p.loss > 0.0 {
            let mv = p.loss * w.circ;
            w.circ -= mv;
            w.lost += mv;
        }
        let per_epoch = paid / EPOCHS_PER_YEAR;
        let s = w.supply();
        if year + 1 == 30 {
            y30 = s;
        } else if year + 1 == 100 {
            y100 = s;
        } else if year + 1 == 300 {
            y300 = s;
        }
        if year + 1 == 101 {
            pay101 = per_epoch;
        }
        if year + 1 == 110 {
            pay110 = per_epoch;
        }
        if year + 1 == 1000 {
            pay1000 = per_epoch;
        }
        if year >= 10 {
            pay_min = pay_min.min(per_epoch);
            if prev_s > 1.0 {
                max_yoy = max_yoy.max((s - prev_s).abs() / prev_s * 100.0);
            }
        }
        if p.loss == 0.0 && year >= 150 && scenario.flat_after(year) && prev_s > 1.0 {
            let rel = (s - prev_s).abs() / prev_s;
            if rel < 1e-5 {
                stable += 1;
            } else {
                stable = 0;
            }
            if stable >= 3 {
                done_at = year + 1;
                pay1000 = per_epoch;
                break;
            }
        } else {
            stable = 0;
        }
        prev_s = s;
    }
    if done_at < YEARS {
        if y300 == 0.0 {
            y300 = w.supply();
        }
        if y100 == 0.0 {
            y100 = w.supply();
        }
    }
    if pay_min == f64::MAX {
        pay_min = pay1000;
    }
    Row {
        policy: p.label(),
        worker: p.worker,
        endurance: p.endurance,
        burn: p.burn,
        guard: p.guard.name(),
        drip_years: p.drip_years,
        line_years: p.line_years,
        tail: p.tail,
        initial: p.initial,
        halving_years: p.halving_years,
        loss: p.loss,
        cap_denom: p.cap_denom,
        scenario: scenario.name(),
        y30,
        y100,
        y300,
        y1000: w.supply(),
        pool: w.pool,
        circ: w.circ,
        lost_bal: w.lost,
        line: w.fee_year,
        pay1000,
        pay_min,
        pay101,
        pay110,
        max_yoy,
    }
}

fn millions(x: f64) -> String {
    if !x.is_finite() {
        return "nan".to_owned();
    }
    let m = x / 1_000_000.0;
    if m.abs() >= 100.0 {
        format!("{m:.0}")
    } else if m.abs() >= 10.0 {
        format!("{m:.1}")
    } else {
        format!("{m:.2}")
    }
}

fn check_pool_recurrence() {
    let mut b = 10.0;
    let p = 3.0;
    let y = 100.0;
    for _ in 0..20 {
        b = (b + p) * (1.0 - 1.0 / y);
    }
    let closed = pool_after(10.0, 3.0, y, 20.0);
    let err = (b - closed).abs() / b;
    assert!(
        err < 1e-9,
        "pool recurrence error {err}: loop {b} closed {closed}"
    );
}

fn reference(rows: &[Row]) {
    let get = |scenario: &str| {
        rows.iter()
            .find(|r| {
                r.scenario == scenario
                    && r.guard == "line"
                    && (r.worker - 0.7).abs() < 1e-9
                    && (r.burn - 0.15).abs() < 1e-9
                    && (r.tail - 5.0).abs() < 1e-9
                    && (r.drip_years - 1.0).abs() < 1e-9
                    && (r.line_years - 1.0).abs() < 1e-9
                    && r.loss == 0.0
                    && (r.initial - 100.0).abs() < 1e-9
                    && r.halving_years == 1
                    && (r.cap_denom - 1000.0).abs() < 1e-9
            })
            .unwrap_or_else(|| panic!("missing reference line row {scenario}"))
    };
    let none = |scenario: &str| {
        rows.iter()
            .find(|r| {
                r.scenario == scenario
                    && r.guard == "none"
                    && (r.worker - 0.7).abs() < 1e-9
                    && (r.burn - 0.15).abs() < 1e-9
                    && (r.tail - 5.0).abs() < 1e-9
                    && r.loss == 0.0
                    && (r.initial - 100.0).abs() < 1e-9
                    && (r.cap_denom - 1000.0).abs() < 1e-9
                    && (r.drip_years - 1.0).abs() < 1e-9
                    && r.halving_years == 1
            })
            .unwrap_or_else(|| panic!("missing reference none row {scenario}"))
    };
    let band = |name, got: f64, lo: f64, hi: f64| {
        if got < lo || got > hi {
            panic!("{name} = {:.3} M, expected {lo:.1} to {hi:.1} M", got / 1e6);
        }
        println!(
            "  {name}: {:.1} M (published band {lo:.0}–{hi:.0})",
            got / 1e6
        );
    };
    println!("Reference against the published thousand-year table:");
    band("silent", get("silent").y1000, 2_700e6, 2_760e6);
    band("steady", get("steady").y1000, 2_600e6, 2_700e6);
    band("extreme line", get("extreme").y1000, 48e6, 58e6);
    band("extreme none", none("extreme").y1000, 1.5e6, 4.5e6);
    band("growth line", get("growth").y1000, 130e6, 220e6);
    band("boom line", get("boom").y1000, 600e6, 1_000e6);
    band("crash line", get("crash").y1000, 45e6, 75e6);
    let pay = get("extreme").pay1000;
    if !(90.0..=110.0).contains(&pay) {
        panic!("extreme line worker pay {pay:.2}, expected about 100 XCR an epoch");
    }
    println!("  extreme line worker pay: {pay:.1} XCR an epoch");
    let parts = get("extreme");
    let accounted = parts.circ + parts.pool + parts.lost_bal;
    let drift = (accounted - parts.y1000).abs() / parts.y1000;
    if drift > 1e-4 {
        panic!("conservation drift {drift} on extreme line");
    }
    println!("  conservation drift on extreme line: {drift:.2e}");
}

fn policies() -> Vec<Policy> {
    let mut out = Vec::new();
    let push = |out: &mut Vec<Policy>, p: Policy| {
        if p.endurance < -1e-9 || p.worker < 0.0 || p.burn < 0.0 {
            return;
        }
        if (p.worker + p.endurance + p.burn - 1.0).abs() > 1e-6 {
            return;
        }
        if out.iter().any(|e| e.label() == p.label()) {
            return;
        }
        out.push(p);
    };

    for worker in [0.50, 0.60, 0.70, 0.80, 0.90] {
        for burn in [0.0, 0.05, 0.10, 0.15, 0.20, 0.30, 0.45] {
            let endurance = 1.0 - worker - burn;
            for guard in [Guard::None, Guard::Line] {
                let mut p = Policy::base();
                p.worker = worker;
                p.endurance = endurance;
                p.burn = burn;
                p.guard = guard;
                push(&mut out, p);
            }
        }
    }

    for line_years in [0.25, 0.5, 1.0, 2.0, 5.0, 10.0] {
        for drip_years in [0.25, 1.0, 2.0, 5.0, 10.0] {
            let mut p = Policy::base();
            p.line_years = line_years;
            p.drip_years = drip_years;
            push(&mut out, p);
        }
    }

    for tail in [1.0, 2.0, 10.0, 20.0] {
        for guard in [Guard::None, Guard::Line] {
            let mut p = Policy::base();
            p.tail = tail;
            p.guard = guard;
            push(&mut out, p);
        }
    }

    for initial in [50.0, 200.0] {
        let mut p = Policy::base();
        p.initial = initial;
        push(&mut out, p);
    }

    let mut slow = Policy::base();
    slow.halving_years = 4;
    push(&mut out, slow);

    let mut floor = Policy::base();
    floor.guard = Guard::Floor;
    push(&mut out, floor);

    let mut smooth = Policy::base();
    smooth.guard = Guard::Smooth;
    push(&mut out, smooth);

    let mut loss = Policy::base();
    loss.loss = 0.002;
    push(&mut out, loss);

    for cap in [100.0, 10_000.0] {
        let mut p = Policy::base();
        p.guard = Guard::None;
        p.cap_denom = cap;
        push(&mut out, p);
    }

    out
}

fn is_ref_shape(r: &Row) -> bool {
    (r.worker - 0.7).abs() < 1e-9
        && (r.burn - 0.15).abs() < 1e-9
        && (r.endurance - 0.15).abs() < 1e-9
        && (r.drip_years - 1.0).abs() < 1e-9
        && (r.line_years - 1.0).abs() < 1e-9
        && (r.tail - 5.0).abs() < 1e-9
        && (r.initial - 100.0).abs() < 1e-9
        && r.halving_years == 1
        && r.loss == 0.0
        && (r.cap_denom - 1_000.0).abs() < 1e-9
}

fn print_burn_table(rows: &[Row]) {
    println!(
        "\nBurn share at a 70% worker share. Endurance is whatever is left. Supply at year 1000, millions of XCR."
    );
    println!(
        "{:>6} {:>6} {:>10} {:>10} {:>10} {:>10} {:>10} {:>10} {:>10}",
        "burn", "guard", "moderate", "busy40", "extreme", "boom", "growth", "crash", "pay_ext"
    );
    let burns = [0.0, 0.05, 0.10, 0.15, 0.20, 0.30];
    for burn in burns {
        for guard in ["none", "line"] {
            let pick = |sc| {
                rows.iter().find(|r| {
                    (r.worker - 0.7).abs() < 1e-9
                        && (r.burn - burn).abs() < 1e-9
                        && r.guard == guard
                        && (r.drip_years - 1.0).abs() < 1e-9
                        && (r.line_years - 1.0).abs() < 1e-9
                        && (r.tail - 5.0).abs() < 1e-9
                        && r.loss == 0.0
                        && (r.initial - 100.0).abs() < 1e-9
                        && r.scenario == sc
                        && (r.cap_denom - 1000.0).abs() < 1e-9
                        && r.halving_years == 1
                })
            };
            let Some(ext) = pick("extreme") else { continue };
            println!(
                "{:>5.0}% {:>6} {:>10} {:>10} {:>10} {:>10} {:>10} {:>10} {:>10.1}",
                burn * 100.0,
                guard,
                millions(pick("moderate").map(|r| r.y1000).unwrap_or(0.0)),
                millions(pick("busy").map(|r| r.y1000).unwrap_or(0.0)),
                millions(ext.y1000),
                millions(pick("boom").map(|r| r.y1000).unwrap_or(0.0)),
                millions(pick("growth").map(|r| r.y1000).unwrap_or(0.0)),
                millions(pick("crash").map(|r| r.y1000).unwrap_or(0.0)),
                ext.pay1000,
            );
        }
    }
}

fn print_worker_table(rows: &[Row]) {
    println!("\nWorker share with a 15% burn and the one-year line. The pool gets the rest.");
    println!(
        "{:>8} {:>10} {:>10} {:>10} {:>12} {:>10} {:>10}",
        "split", "ext M", "pool M", "spend M", "pay now", "quiet y1", "quiet y10"
    );
    for worker in [0.50, 0.60, 0.70, 0.80, 0.90] {
        let burn = 0.15;
        let ext = rows.iter().find(|r| {
            (r.worker - worker).abs() < 1e-9
                && (r.burn - burn).abs() < 1e-9
                && r.guard == "line"
                && (r.drip_years - 1.0).abs() < 1e-9
                && (r.line_years - 1.0).abs() < 1e-9
                && (r.tail - 5.0).abs() < 1e-9
                && r.scenario == "extreme"
                && r.loss == 0.0
                && (r.initial - 100.0).abs() < 1e-9
                && r.halving_years == 1
        });
        let crash = rows.iter().find(|r| {
            (r.worker - worker).abs() < 1e-9
                && (r.burn - burn).abs() < 1e-9
                && r.guard == "line"
                && (r.drip_years - 1.0).abs() < 1e-9
                && r.scenario == "crash"
                && r.loss == 0.0
                && (r.tail - 5.0).abs() < 1e-9
                && (r.initial - 100.0).abs() < 1e-9
        });
        let Some(ext) = ext else { continue };
        let Some(crash) = crash else { continue };
        println!(
            "{:>3.0}/{:>2.0}/15 {:>10} {:>10} {:>10} {:>12.1} {:>10.1} {:>10.1}",
            worker * 100.0,
            ext.endurance * 100.0,
            millions(ext.y1000),
            millions(ext.pool),
            millions(ext.circ),
            ext.pay1000,
            crash.pay101,
            crash.pay110,
        );
    }
}

fn print_horizon_table(rows: &[Row]) {
    println!(
        "\nLine length and pool length, at 70/15/15. Supply and the pool under permanent 100 XCR fees."
    );
    println!(
        "{:>8} {:>8} {:>10} {:>10} {:>10} {:>10} {:>10}",
        "line y", "drip y", "ext M", "pool M", "spend M", "quiet y1", "quiet y10"
    );
    for line_years in [0.25, 0.5, 1.0, 2.0, 5.0, 10.0] {
        for drip_years in [0.25, 1.0, 5.0, 10.0] {
            let ext = rows.iter().find(|r| {
                is_worker70_burn15(r)
                    && r.guard == "line"
                    && (r.line_years - line_years).abs() < 1e-9
                    && (r.drip_years - drip_years).abs() < 1e-9
                    && (r.tail - 5.0).abs() < 1e-9
                    && r.scenario == "extreme"
                    && r.loss == 0.0
            });
            let crash = rows.iter().find(|r| {
                is_worker70_burn15(r)
                    && r.guard == "line"
                    && (r.line_years - line_years).abs() < 1e-9
                    && (r.drip_years - drip_years).abs() < 1e-9
                    && r.scenario == "crash"
                    && r.loss == 0.0
                    && (r.tail - 5.0).abs() < 1e-9
            });
            let Some(ext) = ext else { continue };
            let Some(crash) = crash else { continue };
            println!(
                "{:>8} {:>8} {:>10} {:>10} {:>10} {:>10.1} {:>10.1}",
                trim(line_years),
                trim(drip_years),
                millions(ext.y1000),
                millions(ext.pool),
                millions(ext.circ),
                crash.pay101,
                crash.pay110,
            );
        }
    }
}

fn is_worker70_burn15(r: &Row) -> bool {
    (r.worker - 0.7).abs() < 1e-9
        && (r.burn - 0.15).abs() < 1e-9
        && (r.endurance - 0.15).abs() < 1e-9
}

fn print_tail_table(rows: &[Row]) {
    println!(
        "\nTail issuance, XCR per epoch, at 70/15/15. Silent supply and whether 40 and 100 XCR fees still settle."
    );
    println!(
        "{:>6} {:>6} {:>10} {:>10} {:>10} {:>10}",
        "tail", "guard", "silent", "busy40", "extreme", "pay_ext"
    );
    for tail in [1.0, 2.0, 5.0, 10.0, 20.0] {
        for guard in ["none", "line"] {
            let pick = |sc| {
                rows.iter().find(|r| {
                    is_worker70_burn15(r)
                        && r.guard == guard
                        && (r.tail - tail).abs() < 1e-9
                        && (r.drip_years - 1.0).abs() < 1e-9
                        && (r.line_years - 1.0).abs() < 1e-9
                        && r.scenario == sc
                        && r.loss == 0.0
                        && (r.initial - 100.0).abs() < 1e-9
                        && r.halving_years == 1
                })
            };
            let Some(silent) = pick("silent") else {
                continue;
            };
            println!(
                "{:>6} {:>6} {:>10} {:>10} {:>10} {:>10.1}",
                trim(tail),
                guard,
                millions(silent.y1000),
                millions(pick("busy").map(|r| r.y1000).unwrap_or(0.0)),
                millions(pick("extreme").map(|r| r.y1000).unwrap_or(0.0)),
                pick("extreme").map(|r| r.pay1000).unwrap_or(0.0),
            );
        }
    }
}

fn print_controls(rows: &[Row]) {
    println!("\nOther single changes, next to the current rule (70/15/15, one-year line, tail 5).");
    println!(
        "{:>28} {:>10} {:>10} {:>10} {:>8} {:>8}",
        "rule", "silent", "extreme", "spendable", "pay", "yoy%"
    );
    let interesting = rows.iter().filter(|r| {
        r.scenario == "extreme"
            && ((is_ref_shape(r) && r.guard == "line")
                || r.guard == "floor"
                || r.guard == "smooth"
                || (r.loss - 0.002).abs() < 1e-9
                || (r.initial - 50.0).abs() < 1e-9
                || (r.initial - 200.0).abs() < 1e-9
                || r.halving_years == 4
                || (r.cap_denom - 100.0).abs() < 1e-9
                || (r.cap_denom - 10_000.0).abs() < 1e-9)
    });
    for ext in interesting {
        let silent = rows
            .iter()
            .find(|r| r.policy == ext.policy && r.scenario == "silent");
        println!(
            "{:>28} {:>10} {:>10} {:>10} {:>8.1} {:>8.1}",
            ext.policy,
            millions(silent.map(|r| r.y1000).unwrap_or(0.0)),
            millions(ext.y1000),
            millions(ext.circ),
            ext.pay1000,
            ext.max_yoy,
        );
    }
    if let Some(lost) = rows
        .iter()
        .find(|r| (r.loss - 0.002).abs() < 1e-9 && r.scenario == "extreme")
    {
        println!(
            "  lost-key row, extreme: supply {} M, spendable {} M, lost pile {} M, pool {} M",
            millions(lost.y1000),
            millions(lost.circ),
            millions(lost.lost_bal),
            millions(lost.pool),
        );
    }
}

fn main() {
    check_pool_recurrence();
    let policies = policies();
    println!(
        "{} rules, {} scenarios, {} years. Hourly steps where the burn can change, a closed year where it cannot.",
        policies.len(),
        Scenario::ALL.len(),
        YEARS
    );
    let started = Instant::now();
    let threads = thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .clamp(1, 16);
    let mut groups = vec![Vec::new(); threads];
    for (i, policy) in policies.into_iter().enumerate() {
        groups[i % threads].push(policy);
    }
    let mut rows = Vec::new();
    thread::scope(|scope| {
        let mut joins = Vec::new();
        for group in groups {
            joins.push(scope.spawn(move || {
                let mut local = Vec::new();
                for policy in &group {
                    for scenario in Scenario::ALL {
                        local.push(run_case(policy, scenario));
                    }
                }
                local
            }));
        }
        for join in joins {
            rows.extend(join.join().expect("sweep thread"));
        }
    });
    println!("finished in {:.1}s", started.elapsed().as_secs_f64());
    reference(&rows);
    print_burn_table(&rows);
    print_worker_table(&rows);
    print_horizon_table(&rows);
    print_tail_table(&rows);
    print_controls(&rows);

    let path = std::path::Path::new("target/sim-sweep");
    std::fs::create_dir_all(path).ok();
    let mut csv = String::from(
        "policy,scenario,guard,worker,endurance,burn,drip_years,line_years,tail,y30_m,y100_m,y300_m,y1000_m,pool_m,circ_m,lost_m,line_m,pay1000,pay_min,pay101,pay110,max_yoy\n",
    );
    for r in &rows {
        csv.push_str(&format!(
            "{},{},{},{:.4},{:.4},{:.4},{:.4},{:.4},{:.4},{:.4},{:.4},{:.4},{:.4},{:.4},{:.4},{:.4},{:.4},{:.4},{:.4},{:.4},{:.4},{:.4}\n",
            r.policy,
            r.scenario,
            r.guard,
            r.worker,
            r.endurance,
            r.burn,
            r.drip_years,
            r.line_years,
            r.tail,
            r.y30 / 1e6,
            r.y100 / 1e6,
            r.y300 / 1e6,
            r.y1000 / 1e6,
            r.pool / 1e6,
            r.circ / 1e6,
            r.lost_bal / 1e6,
            r.line / 1e6,
            r.pay1000,
            r.pay_min,
            r.pay101,
            r.pay110,
            r.max_yoy,
        ));
    }
    let file = path.join("sweep.csv");
    std::fs::write(&file, csv).expect("write sweep csv");
    println!("\nFull grid: {}", file.display());
}
