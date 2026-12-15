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

//! Pins the forwarding-pay formula gate on the Mainnet path (`docs/CONSENSUS_PONC.md` §2.3).

use xcr_consensus::LEGACY_SUPPLY_FLOOR_BPS;
use xcr_ponc::{
    BOUND_ADJUST_WINDOW_EPOCHS, EDGE_RELAY_ACTIVATED, EPOCHS_PER_DAY, FORWARDING_PAY_SIMS_GREEN,
    ForwardingPhi, MAX_RELAY_CREDIT_PER_PAIR_PER_EPOCH, MIN_DISTINCT_RELAY_PEERS_MAINNET,
    PHI_CEILING_GENESIS_BPS, PHI_FLOOR_GENESIS_BPS, PHI_FLOOR_MIN_BPS, PHI_GENESIS_BPS,
    PHI_HARD_CAP_BPS, TARGET_GENESIS_MS, TARGET_MAX_MS, edge_relay_accepted, forwarding_weight,
    isqrt_u128, pin_state, split_forwarding_pool, split_reward_pools,
};
use xcr_primitives::BITS_PER_CREDIT;
use xcr_sim::{
    DAYS_PER_YEAR, EPOCHS_PER_YEAR, Economy, ForwardingRegime, capped_relay_credit,
    run_forwarding_sim,
};

const XCR: u128 = BITS_PER_CREDIT as u128;

#[test]
fn edge_relay_stays_gated_off_with_green_sims_and_half_cap() {
    const {
        assert!(FORWARDING_PAY_SIMS_GREEN);
        assert!(!EDGE_RELAY_ACTIVATED);
    }
    assert!(!edge_relay_accepted());
    let (fwd, work) = split_reward_pools(10_000, PHI_HARD_CAP_BPS.saturating_add(50));
    assert_eq!((fwd, work), (5_000, 5_000));
    assert_eq!(pin_state(&ForwardingPhi::genesis()).0, 500);
}

/// Proves CLAIM-MINE-02: across 1,000 years (365,000 days / 525,600,000 epochs) spanning steady
/// operation, sudden traffic/fee collapse, supply-line-guarded heavy burn, sustained deliberate
/// confirmation throttling, and Sybil/concentration attacks, the forwarding-reward thermostat
/// (`ForwardingPhi`), reward split (`split_reward_pools`, `split_forwarding_pool`), square-root
/// diminishing returns (`forwarding_weight` / `isqrt_u128`), and full Credits monetary economy
/// conserve every single bit with zero `u64` overflow, resist throttling (<= 1%/day step,
/// self-adjusting target, never breaching the 50% hard cap), and bound collusion via per-pair caps
/// and minimum distinct eligible peers.
#[test]
fn a_thousand_years_of_forwarding_rewards_conserves_supply_and_resists_throttling() {
    const YEARS: u64 = 1_000;
    const TOTAL_EPOCHS: u64 = YEARS * EPOCHS_PER_YEAR;
    const TOTAL_DAYS: u64 = YEARS * DAYS_PER_YEAR;

    // Launch posture remains locked and gated off at genesis while sims stay green.
    const {
        assert!(FORWARDING_PAY_SIMS_GREEN);
        assert!(!EDGE_RELAY_ACTIVATED);
    }
    assert!(!edge_relay_accepted());
    assert_eq!(
        pin_state(&ForwardingPhi::genesis()),
        (
            PHI_GENESIS_BPS,
            PHI_FLOOR_GENESIS_BPS,
            PHI_CEILING_GENESIS_BPS,
            TARGET_GENESIS_MS,
        )
    );

    // Hard 50% cap clamp holds for any out-of-range phi_bps passed into split_reward_pools.
    for bad_phi in [
        PHI_HARD_CAP_BPS,
        PHI_HARD_CAP_BPS + 1,
        10_000,
        u16::MAX,
    ] {
        let (fwd, work) = split_reward_pools(1_000_001, bad_phi);
        assert_eq!(fwd + work, 1_000_001);
        assert!(u128::from(fwd) * 2 <= 1_000_001);
        assert!(fwd <= work);
    }

    // Epoch-by-epoch `ForwardingPhi::observe_epoch` coupled directly with `xcr_sim::Economy` over
    // 200 days (288,000 epochs) of throttling (100 days at 60,000 ms + 100 days at TARGET_MAX_MS)
    // followed by 30 days of 50 ms recovery: proves the exact per-epoch accumulator enforces
    // <= 1%/day steps, moves target upward over TARGET_WINDOW_EPOCHS, adjusts the ceiling after
    // `BOUND_ADJUST_WINDOW_EPOCHS`, and conserves every bit with `Economy`.
    {
        let mut economy = Economy::with_supply_floor(LEGACY_SUPPLY_FLOOR_BPS);
        let mut phi = ForwardingPhi::genesis();
        let mut prev_day_phi = phi.phi_bps;
        let mut ceiling_rose = false;
        for day in 0..230u64 {
            let sample_ms = if day < 100 {
                60_000
            } else if day < 200 {
                TARGET_MAX_MS
            } else {
                50
            };
            for _ in 0..EPOCHS_PER_DAY {
                let (_fee_bits, paid) = economy.step(5 * BITS_PER_CREDIT).unwrap();
                let (fwd, work) = split_reward_pools(paid, phi.phi_bps);
                assert_eq!(fwd + work, paid);
                assert!(u128::from(fwd) * 2 <= u128::from(paid));
                phi.observe_epoch(sample_ms);
            }
            let allowed = (u32::from(prev_day_phi) / 100).max(1) as u16;
            let step = phi.phi_bps.abs_diff(prev_day_phi);
            assert!(step <= allowed && step <= 100);
            assert!(phi.phi_bps <= PHI_HARD_CAP_BPS);
            if phi.ceiling_bps > PHI_CEILING_GENESIS_BPS {
                ceiling_rose = true;
            }
            prev_day_phi = phi.phi_bps;
        }
        assert!(
            ceiling_rose,
            "200 days (> BOUND_ADJUST_WINDOW_EPOCHS={BOUND_ADJUST_WINDOW_EPOCHS}) of throttling must adjust ceiling"
        );
        assert!(
            phi.target_ms > 10_000_000,
            "epoch-level EMS must adjust target upward under TARGET_MAX_MS, got {}",
            phi.target_ms
        );
        assert!(phi.phi_bps < phi.ceiling_bps);
    }

    // Sybil identity-splitting and per-pair cap checks:
    // - Splitting 2 colluding eligible peers across 10 Sybil relay identities earns 0 everywhere
    //   (< MIN_DISTINCT_RELAY_PEERS_MAINNET = 3).
    // - Concentrating 48 packets on 1 pair earns 0 while spreading 48 packets across 8 honest peers
    //   earns full credit.
    // - Even with 3 eligible peers, concentrating 90 of 100 packets onto one colluding pair clips
    //   that pair at MAX_RELAY_CREDIT_PER_PAIR_PER_EPOCH (16), yielding credit 26 (weight 5) vs
    //   100 credit (weight 10) when spread evenly across 10 honest peers.
    assert_eq!(MAX_RELAY_CREDIT_PER_PAIR_PER_EPOCH, 16);
    assert_eq!(MIN_DISTINCT_RELAY_PEERS_MAINNET, 3);
    let sybil_split_total: u128 = (0..10).map(|_| capped_relay_credit(&[16, 16])).sum();
    assert_eq!(sybil_split_total, 0);
    let concentrated_single_pair = capped_relay_credit(&[48]);
    let spread_honest_peers = capped_relay_credit(&[6; 8]);
    assert_eq!(concentrated_single_pair, 0);
    assert_eq!(spread_honest_peers, 48);
    assert!(forwarding_weight(spread_honest_peers) > forwarding_weight(concentrated_single_pair));
    let concentrated_three_peers = capped_relay_credit(&[90, 5, 5]);
    let spread_ten_peers = capped_relay_credit(&[10; 10]);
    assert_eq!(concentrated_three_peers, 26);
    assert_eq!(spread_ten_peers, 100);
    assert_eq!(forwarding_weight(concentrated_three_peers), 5);
    assert_eq!(forwarding_weight(spread_ten_peers), 10);
    assert_eq!(
        split_forwarding_pool(1_500, &[concentrated_three_peers, spread_ten_peers]),
        vec![500, 1_000]
    );
    // Verify exact `isqrt_u128` / `forwarding_weight` sublinear scaling and `split_forwarding_pool`.
    assert_eq!(forwarding_weight(16), isqrt_u128(16));
    assert_eq!(forwarding_weight(64), forwarding_weight(16) * 2);
    assert_eq!(forwarding_weight(1_600), forwarding_weight(16) * 10);
    assert_eq!(split_forwarding_pool(1_100, &[16, 1_600]), vec![100, 1_000]);

    // Run all 5 economic & adversarial regimes for 1,000 years (525.6M epochs each) in parallel.
    let runs: Vec<_> = std::thread::scope(|s| {
        let handles: Vec<_> = ForwardingRegime::ALL
            .map(|regime| s.spawn(move || (regime, run_forwarding_sim(regime, YEARS))))
            .into_iter()
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });

    let tail = YEARS as u128 * EPOCHS_PER_YEAR as u128 * 5 * XCR;
    let bonus = 2 * EPOCHS_PER_YEAR as u128 * 95 * XCR;

    for (regime, result) in runs {
        let summary =
            result.unwrap_or_else(|v| panic!("{}: epoch {}: {}", regime.name(), v.epoch, v.what));
        let name = regime.name();

        assert_eq!(summary.years, YEARS, "{name}");
        assert_eq!(summary.epochs_simulated, TOTAL_EPOCHS, "{name}");
        assert_eq!(summary.rows.len(), YEARS as usize, "{name}");

        // Exact bit conservation across the entire 1,000-year run (both flow and stock forms).
        assert_eq!(
            summary.total_minted_bits + summary.total_fees_bits - summary.total_burned_bits,
            summary.work_paid_bits
                + summary.forwarding_paid_bits
                + u128::from(summary.sep_balance_bits),
            "{name}: flow conservation failed"
        );
        assert_eq!(
            summary.total_minted_bits,
            summary.total_burned_bits
                + u128::from(summary.sep_balance_bits)
                + u128::from(summary.circulating_bits),
            "{name}: stock conservation failed"
        );

        // Issuance bounds and u64 non-overflow (~2.73B XCR << u64::MAX bits).
        assert!(summary.total_minted_bits >= tail, "{name}");
        assert!(summary.total_minted_bits <= tail + bonus, "{name}");
        assert!(
            summary.total_minted_bits / XCR > 2_700_000_000
                && summary.total_minted_bits / XCR < 2_730_000_000,
            "{name}"
        );
        assert!(
            summary.total_minted_bits * 10_000 / u128::from(u64::MAX) <= 2,
            "{name}: minted left safe u64 headroom"
        );

        // Global thermostat and 50% hard cap invariants.
        assert!(summary.max_phi_bps <= PHI_HARD_CAP_BPS, "{name}");
        assert!(summary.max_ceiling_bps <= PHI_HARD_CAP_BPS, "{name}");
        assert!(summary.min_floor_bps >= PHI_FLOOR_MIN_BPS, "{name}");
        assert!(summary.min_phi_bps >= PHI_FLOOR_MIN_BPS, "{name}");
        assert!(summary.max_daily_phi_delta_bps <= 100, "{name}");
        assert!(summary.max_target_ms <= TARGET_MAX_MS, "{name}");
        assert!(
            summary.forwarding_paid_bits <= summary.work_paid_bits,
            "{name}: forwarding exceeded 50% of rewards"
        );
        for row in &summary.rows {
            assert!(row.year_work_paid_bits > 0, "{name} year {}", row.year);
            assert!(
                row.year_forwarding_paid_bits > 0,
                "{name} year {}",
                row.year
            );
            assert!(
                row.year_forwarding_paid_bits <= row.year_work_paid_bits,
                "{name} year {}",
                row.year
            );
            assert!(row.phi_bps <= PHI_HARD_CAP_BPS, "{name} year {}", row.year);
            assert!(
                row.phi_bps >= row.floor_bps && row.phi_bps <= row.ceiling_bps,
                "{name} year {}",
                row.year
            );
        }

        // Regime-specific economic and adversarial properties.
        assert_eq!(summary.daily_protocol_cross_checks, TOTAL_DAYS, "{name}");
        match regime {
            ForwardingRegime::SteadyHealthy => {
                assert!(
                    summary.min_phi_bps >= 480 && summary.max_phi_bps <= 600,
                    "steady phi left smooth band: min={}, max={}",
                    summary.min_phi_bps,
                    summary.max_phi_bps
                );
                assert!(
                    summary.max_phi_bps > PHI_GENESIS_BPS,
                    "initial mild traffic wave must nudge phi smoothly upward"
                );
                assert_eq!(summary.min_floor_bps, PHI_FLOOR_GENESIS_BPS);
                assert_eq!(summary.max_ceiling_bps, PHI_CEILING_GENESIS_BPS);
                assert!(
                    (950..=1_050).contains(&summary.final_phi.target_ms),
                    "steady target drifted to {} ms",
                    summary.final_phi.target_ms
                );
            }
            ForwardingRegime::SuddenCollapse => {
                let year_19 = &summary.rows[18];
                let year_100 = &summary.rows[99];
                let year_499 = &summary.rows[498];
                assert!(
                    year_19.phi_bps > PHI_GENESIS_BPS,
                    "boom phase must raise phi above genesis"
                );
                assert!(
                    year_100.year_forwarding_paid_bits < year_19.year_forwarding_paid_bits,
                    "forwarding pool must shrink gracefully on fee collapse"
                );
                assert_eq!(
                    year_499.sep_balance_bits, 0,
                    "endurance pool must drain cleanly to zero during 480-year fee collapse without underflow"
                );
                assert!(
                    summary.sep_balance_bits > 0,
                    "endurance pool must refill cleanly once fees resume"
                );
                assert_eq!(
                    summary.min_floor_bps, PHI_FLOOR_MIN_BPS,
                    "floor must self-adjust down to 1 bps minimum without hitting zero"
                );
                assert_eq!(summary.min_phi_bps, PHI_FLOOR_MIN_BPS);
                assert!(
                    summary.final_phi.phi_bps > PHI_FLOOR_GENESIS_BPS,
                    "phi must recover smoothly after collapse instead of getting stuck at floor"
                );
            }
            ForwardingRegime::BurnOutrunsIssuanceSupplyLine => {
                assert!(
                    summary.supply_line_diverted_epochs > 100_000_000,
                    "supply line must actively engage under 100 XCR/epoch burn"
                );
                assert!(summary.total_burn_diverted_to_sep_bits > 0);
                assert!(summary.total_burned_bits > 0);
                assert!(summary.sep_balance_bits > 0);
                let final_supply_xcr =
                    (summary.total_minted_bits - summary.total_burned_bits) / XCR;
                assert!(
                    final_supply_xcr > 40_000_000,
                    "supply line must hold supply near trailing 1-year fee line, got {final_supply_xcr} XCR"
                );
            }
            ForwardingRegime::SustainedThrottlingAttack => {
                let year_1 = &summary.rows[0];
                let year_4 = &summary.rows[3];
                let year_10 = &summary.rows[9];
                let year_500 = &summary.rows[499];
                // Constant 60,000 ms throttling: target self-adjusts upward over TARGET_WINDOW_EPOCHS
                // and stalls the attack inside the 5% deadband before reaching half!
                assert!(
                    year_1.target_ms > 30_000,
                    "target_ms must adjust upward during year 1 of 60s throttling, got {}",
                    year_1.target_ms
                );
                assert!(
                    year_10.target_ms >= 57_143,
                    "target_ms must converge into 5% deadband of 60,000 ms, got {}",
                    year_10.target_ms
                );
                assert_eq!(
                    year_10.phi_bps, year_4.phi_bps,
                    "constant 60,000 ms throttling must stall once target catches up"
                );
                assert!(year_10.phi_bps < PHI_HARD_CAP_BPS);

                // Relentless escalation past TARGET_MAX_MS for 480 years hits ceiling and 50% hard
                // cap without ever breaching PHI_HARD_CAP_BPS or exceeding 1%/day step!
                assert_eq!(year_500.target_ms, TARGET_MAX_MS);
                assert_eq!(summary.max_target_ms, TARGET_MAX_MS);
                assert_eq!(year_500.ceiling_bps, PHI_HARD_CAP_BPS);
                assert_eq!(year_500.phi_bps, PHI_HARD_CAP_BPS);
                assert_eq!(summary.max_phi_bps, PHI_HARD_CAP_BPS);
                assert!(
                    summary.max_daily_phi_delta_bps <= 50,
                    "1% of max phi (5,000 bps) is at most 50 bps/day, got {}",
                    summary.max_daily_phi_delta_bps
                );

                // Recovery after attack ends: phi and target both descend cleanly.
                assert!(summary.final_phi.phi_bps < PHI_HARD_CAP_BPS);
                assert!(summary.final_phi.target_ms < 2_000);
            }
            ForwardingRegime::SybilAndConcentration => {
                let roster = summary.roster.expect("roster summary must be populated");
                assert_eq!(roster.daily_split_cross_checks, TOTAL_DAYS);
                assert_eq!(roster.credits, [16, 64, 1_600, 0, 0, 48]);
                assert_eq!(roster.weights, [4, 8, 40, 0, 0, 6]);
                assert_eq!(
                    roster.cumulative_payouts_bits.iter().sum::<u128>(),
                    summary.forwarding_paid_bits,
                    "per-relay cumulative payouts must conserve forwarding pool to the exact bit"
                );

                let [p_small, p_medium, p_whale, p_flood1, p_cartel2, p_cartel3] =
                    roster.cumulative_payouts_bits;
                // Colluding 1-pair and 2-pair flooders earn zero across 1,000 years.
                assert_eq!(p_flood1, 0);
                assert_eq!(p_cartel2, 0);
                // 3-peer flood cartel (30,000 raw packets, capped to 48 -> weight 6) earns strictly
                // less than Honest Medium Relay (64 honest packets across 8 peers -> weight 8).
                assert!(
                    p_cartel3 < p_medium,
                    "capped 3-peer cartel ({p_cartel3}) must earn less than honest 8-peer relay ({p_medium})"
                );
                // Sublinear sqrt diminishing returns: 4x credit -> 2x payout, 100x credit -> 10x payout.
                let medium_vs_small_x1000 = p_medium * 1_000 / p_small;
                let whale_vs_small_x1000 = p_whale * 1_000 / p_small;
                assert!(
                    (1_999..=2_001).contains(&medium_vs_small_x1000),
                    "4x credit must yield ~2x payout, got {medium_vs_small_x1000}/1000"
                );
                assert!(
                    (9_999..=10_001).contains(&whale_vs_small_x1000),
                    "100x credit must yield ~10x payout, got {whale_vs_small_x1000}/1000"
                );
                // Per-credit marginal return strictly decreases as traffic concentrates.
                assert!(p_small / 16 > p_medium / 64);
                assert!(p_medium / 64 > p_whale / 1_600);
            }
        }
    }
}
