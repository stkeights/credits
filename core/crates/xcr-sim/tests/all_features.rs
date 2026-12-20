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

//! Sixty years of every planned Credits feature beside the supply-floor economy.

use xcr_consensus::work_credit::MICRO_SCALE;
use xcr_consensus::{
    HOLDER_REFUSAL_BPS, KeyRotationRules, MAINNET_GENESIS_ISO8601, MAINNET_GENESIS_UNIX,
    MAX_CLOCK_STEP_PER_EPOCH_SECS, NetworkProfile, RuleSchedule, StateHygieneRules,
    WorkPerCreditEma, holder_snapshot_epoch, holders_refuse,
};
use xcr_ponc::{
    EDGE_RELAY_ACTIVATED, PHI_GENESIS_BPS, PHI_HARD_CAP_BPS, edge_relay_accepted,
    split_reward_pools,
};
use xcr_primitives::{
    Amount, BITS_PER_CREDIT, DynamicFeeController, EpochId, FeeSplit, Hash32, MIN_BASE_FEE_BITS,
    StateCommitment,
};
use xcr_sim::{EPOCHS_PER_YEAR, Scenario, run_all_features, run_with_supply_floor};

const YEARS: u64 = 60;
const TEST_SUPPLY_FLOOR_BPS: u16 = 5_000;

/// One run, sixty years, burn outrunning issuance. Each planned feature keeps the invariant
/// named on its row. The money columns match the supply-floor simulator, whose assertions are
/// unchanged.
#[test]
fn sixty_years_of_every_planned_feature_holds_its_invariant() {
    let schedule = RuleSchedule::for_network(NetworkProfile::Mainnet);
    let rows = run_all_features(YEARS).unwrap_or_else(|v| panic!("epoch {}: {}", v.epoch, v.what));
    let money =
        run_with_supply_floor(Scenario::BurnOutrunsIssuance, YEARS, TEST_SUPPLY_FLOOR_BPS).unwrap();
    assert_eq!(rows.len(), YEARS as usize);
    assert_eq!(money.len(), rows.len());

    let uncapped = Scenario::BurnOutrunsIssuance.demand_bits(0);
    let one_epoch_burn = FeeSplit::compute(Amount::from_bits(uncapped)).burned.bits();
    assert_eq!(one_epoch_burn, 15 * BITS_PER_CREDIT);
    let slack = one_epoch_burn;
    let floor_bps = u128::from(TEST_SUPPLY_FLOOR_BPS);

    let initial_low = DynamicFeeController::new_elastic_1bit_floor()
        .base_fee()
        .bits();
    let documented_step = initial_low - DynamicFeeController::step_down(initial_low, 1);

    let dormancy = schedule
        .rules_at(EpochId(0))
        .state_hygiene
        .account_archive_dormancy_epochs;
    assert_eq!(
        dormancy,
        StateHygieneRules::MAINNET.account_archive_dormancy_epochs
    );
    let first_archival_year = dormancy.div_ceil(EPOCHS_PER_YEAR);

    const {
        assert!(EDGE_RELAY_ACTIVATED);
        assert!(PHI_GENESIS_BPS <= PHI_HARD_CAP_BPS);
        assert!(BITS_PER_CREDIT == 1_000_000_000_000);
        assert!(MIN_BASE_FEE_BITS == 10_000_000);
        assert!(MAINNET_GENESIS_UNIX == 1_798_761_600);
    }
    assert_eq!(MAINNET_GENESIS_ISO8601, "2027-01-01T00:00:00Z");
    assert_eq!(NetworkProfile::Mainnet.chain_id(), "xcr-mainnet-2027");
    assert!(edge_relay_accepted());
    assert_eq!(PHI_HARD_CAP_BPS, 5_000);
    let (capped, rest) = split_reward_pools(10_000, PHI_HARD_CAP_BPS.saturating_add(1));
    assert_eq!(capped + rest, 10_000);
    assert!(capped * 2 <= 10_000);

    let genesis = *schedule.rules_at(EpochId(0));
    assert_eq!(genesis.min_base_fee_bits, MIN_BASE_FEE_BITS);
    assert!(genesis.hybrid_accounts_only);
    assert!(!genesis.polls_enabled);
    assert!(!genesis.demo_fiat_mediator_enabled);
    // [E-01]: RecursiveZkState ships enabled at Mainnet genesis under `CanonicalZkFoldVerifier`,
    // and remains strictly capped at `max_zk_work_share_bps: 3_000` (30%).
    assert!(genesis.recursive_zk_fold_enabled);
    assert_eq!(genesis.max_zk_work_share_bps, 3_000);
    assert!(genesis.dynamic_ponc_difficulty);
    assert!(genesis.stateless_guardian_keys);
    assert!(genesis.pool_note_eras);
    assert!(genesis.seal_time_cap);
    assert!(genesis.shielded_pool_deposits);
    assert!(genesis.records_release_handover);
    assert!(genesis.fast_pool_spends);
    assert!(genesis.supply_line);
    assert!(genesis.elastic_fee_rooms);
    assert!(genesis.cohort_committee_rotation);
    assert!(genesis.edge_relay_rewards);
    assert!(genesis.certified_bft_dag_ordering);
    assert!(genesis.records_work_rate);
    assert!(genesis.median_seal_clock);
    assert!(schedule.shielded_pool_deposits_scheduled());
    assert!(schedule.rules_at(EpochId(u64::MAX)).shielded_pool_deposits);
    assert_eq!(genesis.key_rotation, KeyRotationRules::DEPLOYMENT);
    assert_eq!(MICRO_SCALE, 1_000_000);
    let mut spike = WorkPerCreditEma::new(MICRO_SCALE);
    let before_spike = spike.rate_micros();
    let after_spike = spike.observe_epoch(u128::MAX / 4, Amount::from_bits(1));
    let max_step = (u128::from(before_spike) / 100).max(1);
    assert!(u128::from(after_spike) - u128::from(before_spike) <= max_step);
    assert_eq!(StateCommitment::v1(Hash32::ZERO).bit_width(), 256);
    assert_eq!(StateCommitment::V2_384([0; 48]).bit_width(), 384);
    assert_eq!(StateCommitment::V3_512([0; 64]).bit_width(), 512);

    let per_year = u128::from(EPOCHS_PER_YEAR) * u128::from(MAX_CLOCK_STEP_PER_EPOCH_SECS);
    let mut previous_high = MIN_BASE_FEE_BITS;
    let mut cumulative_fees = 0u128;

    for (row, money_row) in rows.iter().zip(money.iter()) {
        cumulative_fees = cumulative_fees.saturating_add(row.fees_bits);
        assert_eq!(row.minted_bits, money_row.minted_bits);
        assert_eq!(row.burned_bits, money_row.burned_bits);
        assert_eq!(row.pool_bits, money_row.pool_bits);
        assert_eq!(row.circulating_bits, money_row.circulating_bits);
        assert_eq!(row.fees_bits, money_row.fees_bits);
        assert_eq!(row.guarded_epochs, money_row.guarded_epochs);
        assert_eq!(
            row.minted_bits,
            row.burned_bits + row.pool_bits + row.circulating_bits
        );
        assert_eq!(row.state_total_bits, row.minted_bits - row.burned_bits);
        assert_eq!(row.state_total_bits, row.pool_bits + row.circulating_bits);

        let supply = row.minted_bits - row.burned_bits;
        assert!(
            supply * 10_000 + slack * 10_000 >= row.minted_bits * floor_bps,
            "year {}: supply fell through the floor",
            row.year
        );

        assert!(row.edge_relay_activated);
        assert_eq!(row.relay_rewards_bits, row.relay_at_genesis_phi_bits);
        assert!(row.relay_at_genesis_phi_bits.saturating_mul(2) <= row.fees_bits);
        assert!(row.relay_at_hard_cap_bits.saturating_mul(2) <= row.fees_bits);
        assert!(row.relay_at_genesis_phi_bits <= row.relay_at_hard_cap_bits);
        assert_eq!(row.forwarding_epochs_checked, EPOCHS_PER_YEAR);

        assert_eq!(row.genesis_min_base_fee_bits, MIN_BASE_FEE_BITS);
        assert!(row.low_util_base_fee_bits >= 1);
        assert!(row.low_util_base_fee_bits < MIN_BASE_FEE_BITS);
        assert!(row.low_util_max_step_down_bits <= documented_step);
        assert!(row.high_util_base_fee_bits >= row.genesis_min_base_fee_bits);
        assert!(row.high_util_base_fee_bits >= previous_high);
        previous_high = row.high_util_base_fee_bits;
        assert_eq!(row.fee_floor_epochs_checked, EPOCHS_PER_YEAR);

        let expected_archival = if row.year >= first_archival_year {
            u128::from(row.year - first_archival_year + 1) * BITS_PER_CREDIT
        } else {
            0
        };
        assert_eq!(row.archival_labeled_bits, expected_archival);
        assert!(row.archival_labeled_bits <= row.circulating_bits);
        assert_eq!(row.archival_coin_delta_bits, 0);
        assert_eq!(
            u128::from(row.key_bundles_evicted) * BITS_PER_CREDIT,
            row.archival_labeled_bits
        );

        assert!(row.holder_refused);
        assert_eq!(
            row.holder_no_weight,
            row.holder_pool_at_snapshot * HOLDER_REFUSAL_BPS / 10_000
        );
        assert!(holders_refuse(
            0,
            row.holder_no_weight,
            row.holder_pool_at_snapshot
        ));
        assert_eq!(row.holder_coin_delta_bits, 0);
        assert_eq!(
            row.holder_snapshot_epoch,
            holder_snapshot_epoch(EpochId(row.year * EPOCHS_PER_YEAR)).0
        );

        assert_eq!(row.shielded_pool_balance_bits, cumulative_fees);
        assert!(row.shielded_deposits_open);

        assert_eq!(
            u128::from(row.clock_unix),
            u128::from(MAINNET_GENESIS_UNIX) + u128::from(row.year) * per_year
        );
        assert_eq!(row.median_clock_step_secs, MAX_CLOCK_STEP_PER_EPOCH_SECS);
        assert_eq!(row.clock_supply_delta_bits, 0);

        assert!(row.work_rate_within_one_percent);
        assert_eq!(row.work_rate_epochs_checked, EPOCHS_PER_YEAR);
        assert_eq!(row.work_rate_minted_bits, 0);
        assert_eq!(row.purchasing_power_index, row.work_per_credit_micros);
        assert!(!row.purchasing_power_from_fiat);
        assert_eq!(row.purchasing_power_coin_delta_bits, 0);

        assert_eq!(row.commitment_width_bits, 256);
        assert_eq!(row.view_tag_coin_delta_bits, 0);
        assert_eq!(row.transport_coin_delta_bits, 0);
        assert_eq!(row.reserves_coin_delta_bits, 0);
        assert!(row.key_rotation_enabled);
        assert_eq!(row.key_rotation_balance_delta_bits, 0);
    }

    let first_guarded = rows.iter().find(|r| r.guarded_epochs > 0).unwrap().year;
    assert_eq!(first_guarded, 8);
    assert!(rows[29].circulating_bits / BITS_PER_CREDIT > 70_000_000);
    assert!(rows.last().unwrap().archival_labeled_bits > 0);
}
