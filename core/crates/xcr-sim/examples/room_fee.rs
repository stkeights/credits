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

//! The thousand-year money runs again, with seal-room pricing deciding how much of
//! each run's fee demand clears.
//!
//! People try to spend the same XCR the earlier scenarios assumed. A room clears at
//! most `room × fee` per epoch. A full room steps the fee up by an eighth (at least
//! one bit). Room left steps it down by an eighth, and it stops at 1 bit. A ceiling
//! of 10 bits is the old fixed price: the room then cannot clear more than
//! `room × 10` bits, however much people are trying to spend.
//!
//! Run: `cargo run -p xcr-sim --example room_fee`

const EPOCHS_PER_YEAR: f64 = 525_600.0;
const YEARS: usize = 1_000;
const BITS_PER_XCR: f64 = 1_000_000.0;

#[derive(Clone, Copy)]
enum Guard {
    None,
    Line,
}

#[derive(Clone, Copy)]
enum Scene {
    Silent,
    Steady,
    Moderate,
    Busy,
    Boom,
    Growth,
    Extreme,
    Crash,
}

impl Scene {
    const ALL: [Scene; 8] = [
        Scene::Silent,
        Scene::Steady,
        Scene::Moderate,
        Scene::Busy,
        Scene::Boom,
        Scene::Growth,
        Scene::Extreme,
        Scene::Crash,
    ];

    fn name(self) -> &'static str {
        match self {
            Scene::Silent => "silent",
            Scene::Steady => "steady",
            Scene::Moderate => "moderate",
            Scene::Busy => "busy",
            Scene::Boom => "boom",
            Scene::Growth => "growth",
            Scene::Extreme => "extreme",
            Scene::Crash => "crash",
        }
    }

    fn demand(self, year: usize) -> f64 {
        match self {
            Scene::Silent => 0.0,
            Scene::Steady => 1.0,
            Scene::Moderate => 20.0,
            Scene::Busy => 40.0,
            Scene::Boom => {
                if (year / 10).is_multiple_of(2) {
                    50.0
                } else {
                    0.0
                }
            }
            Scene::Growth => {
                let doublings = (year / 10).min(20);
                (0.1 * f64::from(1u32 << doublings)).min(1_000.0)
            }
            Scene::Extreme => 100.0,
            Scene::Crash => {
                if !(100..200).contains(&year) {
                    100.0
                } else {
                    0.0
                }
            }
        }
    }
}

#[derive(Clone, Copy)]
struct Policy {
    worker: f64,
    burn: f64,
    guard: Guard,
}

impl Policy {
    fn endurance(self) -> f64 {
        (1.0 - self.worker - self.burn).max(0.0)
    }
}

fn emission(year: usize) -> f64 {
    if year >= 63 {
        return 5.0;
    }
    5.0 + (95_000_000u64 >> year) as f64 / BITS_PER_XCR
}

fn geom(n: f64, horizon: f64) -> f64 {
    let alpha = 1.0 - 1.0 / horizon;
    (n * alpha.ln()).exp()
}

fn pool_after(b0: f64, inflow: f64, y: f64, n: f64) -> f64 {
    if b0 <= 0.0 && inflow <= 0.0 {
        return 0.0;
    }
    let alpha = 1.0 - 1.0 / y;
    let an = geom(n, y);
    ((b0 + inflow) * an + inflow * alpha * y * (1.0 - an / alpha)).max(0.0)
}

fn fee_year_after(a0: f64, fee: f64, y: f64, n: f64) -> f64 {
    let an = geom(n, y);
    (a0 * an + fee * y * (1.0 - an)).max(0.0)
}

struct World {
    circ: f64,
    pool: f64,
    minted: f64,
    burned: f64,
    fee_year: f64,
    fee_bits: f64,
}

struct Out {
    supply: f64,
    /// Worker pay in year 1000, XCR per epoch.
    pay: f64,
    fee_bits: f64,
    /// XCR of fees cleared per epoch in year 1000.
    cleared: f64,
}

fn raise(bits: f64) -> f64 {
    (bits * 1.125).max(bits + 1.0).min(1e15)
}

fn lower(bits: f64) -> f64 {
    if bits <= 1.0 {
        return 1.0;
    }
    let down = bits * 0.875;
    if bits - down < 1.0 {
        (bits - 1.0).max(1.0)
    } else {
        down.max(1.0)
    }
}

/// Average XCR cleared per epoch over a year of constant `demand`.
fn clear_year(fee_bits: &mut f64, demand: f64, room: f64, ceiling_bits: f64) -> f64 {
    if demand <= 0.0 {
        *fee_bits = 1.0;
        return 0.0;
    }
    if ceiling_bits > 0.0 {
        *fee_bits = ceiling_bits;
        return demand.min(room * ceiling_bits / BITS_PER_XCR);
    }
    let mut bits = *fee_bits;
    let epochs = 525_600u64;
    let mut total = 0.0;
    let mut i = 0u64;
    while i < epochs {
        let cap = room * bits / BITS_PER_XCR;
        let collected = demand.min(cap);
        let next = if demand > cap * (1.0 + 1e-9) {
            raise(bits)
        } else if demand < cap * (1.0 - 1e-6) {
            lower(bits)
        } else {
            bits
        };
        if (next - bits).abs() <= (bits * 1e-12).max(1e-6) {
            total += collected * (epochs - i) as f64;
            bits = next;
            break;
        }
        let cap2_probe = room * next / BITS_PER_XCR;
        // A steady pattern is an up step and a down step on either side of the clearing price.
        if i > 4 && (cap - demand) * (cap2_probe - demand) < 0.0 {
            let pair = collected + demand.min(cap2_probe);
            let rest = epochs - i;
            total += pair * (rest / 2) as f64;
            if rest % 2 == 1 {
                total += collected;
                bits = next;
            }
            break;
        }
        total += collected;
        bits = next;
        i += 1;
        if i > 10_000 {
            let rest = (epochs - i) as f64;
            total += collected * rest;
            break;
        }
    }
    *fee_bits = bits;
    total / EPOCHS_PER_YEAR
}

fn step_block(w: &mut World, p: Policy, m: f64, f: f64, n: f64) -> f64 {
    let f = if n > 0.0 && f > 0.0 && w.circ < n * f {
        (w.circ / n).max(0.0)
    } else {
        f
    };
    let s = w.minted - w.burned;
    let uw = p.worker * f;
    let nominal = p.burn * f;
    let burned_one = match p.guard {
        Guard::None => nominal,
        Guard::Line => {
            let offset = nominal.min(m);
            if s <= 1.0 {
                offset
            } else {
                offset + (nominal - offset).max(0.0) * (s - w.fee_year).max(0.0) / s
            }
        }
    };
    let burned_one = burned_one.clamp(0.0, nominal.max(0.0));
    let pool_in = (f - uw - burned_one).max(0.0);
    let y = EPOCHS_PER_YEAR;
    let new_pool = pool_after(w.pool, pool_in, y, n);
    let drip = (w.pool + n * pool_in - new_pool).max(0.0);
    w.fee_year = fee_year_after(w.fee_year, f, y, n);
    w.pool = new_pool;
    w.circ = (w.circ + n * (-f + m + uw) + drip).max(0.0);
    w.minted += n * m;
    w.burned += n * burned_one;
    n * (m + uw) + drip
}

fn run(p: Policy, scene: Scene, room: f64, ceiling_bits: f64) -> Out {
    let mut w = World {
        circ: 0.0,
        pool: 0.0,
        minted: 0.0,
        burned: 0.0,
        fee_year: 0.0,
        fee_bits: 10.0,
    };
    let mut pay1000 = 0.0;
    let mut cleared1000 = 0.0;
    for year in 0..YEARS {
        let m = emission(year);
        let demand = scene.demand(year);
        let mut cleared = if room == 0.0 {
            demand
        } else {
            clear_year(&mut w.fee_bits, demand, room, ceiling_bits)
        };
        if w.circ > 1.0 {
            cleared = cleared.min(w.circ / 1_000.0);
        } else if w.minted == 0.0 {
            cleared = 0.0;
        }
        let n = EPOCHS_PER_YEAR / 24.0;
        let mut paid = 0.0;
        for _ in 0..24 {
            paid += step_block(&mut w, p, m, cleared, n);
        }
        if year + 1 == YEARS {
            pay1000 = paid / EPOCHS_PER_YEAR;
            cleared1000 = cleared;
        }
    }
    Out {
        supply: w.minted - w.burned,
        pay: pay1000,
        fee_bits: w.fee_bits,
        cleared: cleared1000,
    }
}

fn millions(x: f64) -> String {
    let m = x / 1e6;
    if m.abs() >= 100.0 {
        format!("{m:.0}")
    } else if m.abs() >= 10.0 {
        format!("{m:.1}")
    } else {
        format!("{m:.2}")
    }
}

fn bits(x: f64) -> String {
    if x >= 1e6 {
        format!("{:.2} XCR", x / BITS_PER_XCR)
    } else if x >= 100.0 {
        format!("{x:.0} bits")
    } else {
        format!("{x:.1} bits")
    }
}

fn main() {
    let line = Policy {
        worker: 0.70,
        burn: 0.15,
        guard: Guard::Line,
    };
    let open = Policy {
        worker: 0.70,
        burn: 0.15,
        guard: Guard::None,
    };

    let base_ext = run(line, Scene::Extreme, 0.0, 0.0);
    let base_silent = run(line, Scene::Silent, 0.0, 0.0);
    println!(
        "Check against the earlier anchors: silent {} M, extreme line {} M, pay {:.1}",
        millions(base_silent.supply),
        millions(base_ext.supply),
        base_ext.pay
    );

    println!("\n70/15/15 and the one-year line. Supply at year 1000, millions of XCR.");
    println!(
        "{:>10} {:>12} {:>12} {:>12} {:>14} {:>12}",
        "scenario", "as before", "room 256", "rooms 3328", "fee / op", "cleared"
    );
    for scene in Scene::ALL {
        let before = run(line, scene, 0.0, 0.0);
        let contract = run(line, scene, 256.0, 0.0);
        let both = run(line, scene, 256.0 + 3_072.0, 0.0);
        println!(
            "{:>10} {:>12} {:>12} {:>12} {:>14} {:>12.2}",
            scene.name(),
            millions(before.supply),
            millions(contract.supply),
            millions(both.supply),
            bits(contract.fee_bits),
            contract.cleared
        );
    }

    println!(
        "\nSame line, if the fee cannot rise above the old 10 bits. The room then clears at most room × 10 bits."
    );
    println!(
        "{:>10} {:>12} {:>12} {:>12} {:>12}",
        "scenario", "as before", "256 stuck", "3328 stuck", "cleared 256"
    );
    for scene in Scene::ALL {
        let before = run(line, scene, 0.0, 0.0);
        let stuck = run(line, scene, 256.0, 10.0);
        let stuck_both = run(line, scene, 256.0 + 3_072.0, 10.0);
        println!(
            "{:>10} {:>12} {:>12} {:>12} {:>12.4}",
            scene.name(),
            millions(before.supply),
            millions(stuck.supply),
            millions(stuck_both.supply),
            stuck.cleared
        );
    }

    println!(
        "\nNo supply line, 70/15/15. Year-1000 supply with a room that reprices, and with the fee stuck at 10 bits."
    );
    println!(
        "{:>10} {:>12} {:>12} {:>12} {:>10}",
        "scenario", "as before", "room 256", "256 stuck", "pay 256"
    );
    for scene in Scene::ALL {
        let before = run(open, scene, 0.0, 0.0);
        let room = run(open, scene, 256.0, 0.0);
        let stuck = run(open, scene, 256.0, 10.0);
        println!(
            "{:>10} {:>12} {:>12} {:>12} {:>10.1}",
            scene.name(),
            millions(before.supply),
            millions(room.supply),
            millions(stuck.supply),
            room.pay
        );
    }

    println!(
        "\nBurn share at 70% workers, one-year line, contract room of 256 repricing to clear the same spend."
    );
    println!(
        "{:>6} {:>10} {:>10} {:>10} {:>10} {:>10}",
        "burn", "moderate", "busy", "extreme", "boom", "growth"
    );
    for burn in [0.0, 0.05, 0.10, 0.15, 0.20, 0.30] {
        let p = Policy {
            worker: 0.70,
            burn,
            guard: Guard::Line,
        };
        let cell = |scene| millions(run(p, scene, 256.0, 0.0).supply);
        println!(
            "{:>5.0}% {:>10} {:>10} {:>10} {:>10} {:>10}",
            burn * 100.0,
            cell(Scene::Moderate),
            cell(Scene::Busy),
            cell(Scene::Extreme),
            cell(Scene::Boom),
            cell(Scene::Growth)
        );
    }

    println!("\nWorker share, 15% burn, the line, extreme demand, contract room repricing.");
    println!(
        "{:>8} {:>10} {:>10} {:>10}",
        "split", "supply", "pay", "quiet y1"
    );
    for worker in [0.50, 0.60, 0.70, 0.80] {
        let p = Policy {
            worker,
            burn: 0.15,
            guard: Guard::Line,
        };
        let ext = run(p, Scene::Extreme, 256.0, 0.0);
        println!(
            "{:>3.0}/{:>2.0}/15 {:>10} {:>10.1} {:>10.1}",
            worker * 100.0,
            p.endurance() * 100.0,
            millions(ext.supply),
            ext.pay,
            crash_quiet(&p)
        );
    }
}

fn crash_quiet(p: &Policy) -> f64 {
    let mut w = World {
        circ: 0.0,
        pool: 0.0,
        minted: 0.0,
        burned: 0.0,
        fee_year: 0.0,
        fee_bits: 10.0,
    };
    let mut pay101 = 0.0;
    for year in 0..YEARS {
        let m = emission(year);
        let demand = Scene::Crash.demand(year);
        let mut cleared = clear_year(&mut w.fee_bits, demand, 256.0, 0.0);
        if w.circ > 1.0 {
            cleared = cleared.min(w.circ / 1_000.0);
        } else if w.minted == 0.0 {
            cleared = 0.0;
        }
        let n = EPOCHS_PER_YEAR / 24.0;
        let mut paid = 0.0;
        for _ in 0..24 {
            paid += step_block(&mut w, *p, m, cleared, n);
        }
        if year + 1 == 101 {
            pay101 = paid / EPOCHS_PER_YEAR;
            break;
        }
    }
    pay101
}
