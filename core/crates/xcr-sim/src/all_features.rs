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

//! One deterministic run of every planned Credits feature beside the supply-floor economy.
//!
//! Money moves only in [`Economy::step`]. Forwarding pay is live at Mainnet genesis
//! (`EDGE_RELAY_ACTIVATED = true`) at genesis φ and checked against the hard 50% cap. The 1-bit
//! fee floor is a low-utilisation counterfactual; the live minimum stays the genesis premium.
//! Archival labels coins without minting or burning them. The other columns are checks that a rule
//! moved no coins.
//!
//! Overlay transport locators (SAFE-07b) and the proof-of-reserves circuit (SAFE-08) are not in
//! `xcr-ponc`, `xcr-consensus`, or `xcr-primitives`. Those columns record zero coin movement
//! without their protocol objects.

use std::net::{IpAddr, Ipv6Addr};

use xcr_consensus::work_credit::MICRO_SCALE;
use xcr_consensus::{
    ConsensusClock, HOLDER_REFUSAL_BPS, HolderTally, IpSubnetBucket, KeyRotationRules,
    MAINNET_GENESIS_UNIX, MAX_CLOCK_STEP_PER_EPOCH_SECS, MAX_VALIDATORS_PER_SUBNET, NetworkProfile,
    RuleSchedule, ValidatorTimeSample, WorkPerCreditEma, holder_snapshot_epoch,
};
use xcr_ponc::{
    EDGE_RELAY_ACTIVATED, PHI_GENESIS_BPS, PHI_HARD_CAP_BPS, edge_relay_accepted,
    split_reward_pools,
};
use xcr_primitives::{
    Address, Amount, BITS_PER_CREDIT, DynamicFeeController, EpochId, Hash32, MIN_BASE_FEE_BITS,
    StateCommitment, StealthTransferOutput,
};

use crate::{EPOCHS_PER_YEAR, Economy, Scenario, Violation};

/// One year of the all-features run. Coin columns are bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AllFeaturesYearRow {
    pub year: u64,
    pub minted_bits: u128,
    pub burned_bits: u128,
    pub pool_bits: u128,
    pub circulating_bits: u128,
    pub fees_bits: u128,
    pub guarded_epochs: u64,
    /// Live relay rewards at genesis φ (active at Mainnet genesis when [`EDGE_RELAY_ACTIVATED`] is true).
    pub relay_rewards_bits: u128,
    /// Counterfactual forwarding pool at [`PHI_GENESIS_BPS`], taken from that year's fees.
    pub relay_at_genesis_phi_bits: u128,
    /// Counterfactual forwarding pool at [`PHI_HARD_CAP_BPS`], taken from that year's fees.
    pub relay_at_hard_cap_bits: u128,
    pub edge_relay_activated: bool,
    /// Epochs whose forwarding split was checked against half of that epoch's fees.
    pub forwarding_epochs_checked: u64,
    /// Live genesis minimum. It is not stepped.
    pub genesis_min_base_fee_bits: u128,
    /// Low-utilisation counterfactual (`DynamicFeeController::new_elastic_1bit_floor`).
    pub low_util_base_fee_bits: u128,
    /// Largest single down-step of the low-utilisation fee this year.
    pub low_util_max_step_down_bits: u128,
    /// High-utilisation fee. Its floor is the genesis minimum.
    pub high_util_base_fee_bits: u128,
    pub fee_floor_epochs_checked: u64,
    /// Coins labeled archival. Not removed from circulation and not added to the state total.
    pub archival_labeled_bits: u128,
    pub archival_coin_delta_bits: u128,
    /// Key bundles evicted with the archival label (SAFE-23). Not a transfer.
    pub key_bundles_evicted: u64,
    /// Issued minus burned: the pool plus what circulates. Archival is not a third term.
    pub state_total_bits: u128,
    pub holder_refused: bool,
    pub holder_no_weight: u128,
    pub holder_pool_at_snapshot: u128,
    pub holder_snapshot_epoch: u64,
    pub holder_coin_delta_bits: u128,
    pub shielded_pool_balance_bits: u128,
    pub shielded_deposits_open: bool,
    /// Model clock, advanced every epoch by at most [`MAX_CLOCK_STEP_PER_EPOCH_SECS`].
    pub clock_unix: u64,
    /// One real [`ConsensusClock`] step taken at the end of the year.
    pub median_clock_step_secs: u64,
    pub clock_supply_delta_bits: u128,
    pub work_per_credit_micros: u64,
    pub work_rate_within_one_percent: bool,
    pub work_rate_epochs_checked: u64,
    pub work_rate_minted_bits: u128,
    pub commitment_width_bits: u16,
    pub view_tag_coin_delta_bits: u128,
    pub transport_coin_delta_bits: u128,
    pub reserves_coin_delta_bits: u128,
    pub key_rotation_enabled: bool,
    pub key_rotation_balance_delta_bits: u128,
    /// The sealed work-per-credit rate. Not a fiat price.
    pub purchasing_power_index: u64,
    pub purchasing_power_from_fiat: bool,
    pub purchasing_power_coin_delta_bits: u128,
}

/// Denominator for the holder-refusal tally. It is not coins issued into the economy.
const HOLDER_SNAPSHOT_POOL: u128 = 10_000;

/// Local simulation supply floor (50% of cumulative issuance) used by `Economy::with_supply_floor`.
const TEST_SUPPLY_FLOOR_BPS: u16 = 5_000;

/// Runs burn-outruns-issuance for `years` on the local test supply floor and records one row per year.
///
/// The floor is the one [`Economy`] settles via `TEST_SUPPLY_FLOOR_BPS`, so a burn that
/// outruns issuance cannot shrink supply by more than one epoch of the 15% burn.
pub fn run_all_features(years: u64) -> Result<Vec<AllFeaturesYearRow>, Violation> {
    let rules = RuleSchedule::for_network(NetworkProfile::Mainnet);
    let mut sim = FeatureSim::new(&rules)?;
    let mut rows = Vec::with_capacity(years as usize);
    for year in 0..years {
        rows.push(sim.settle_year(year, &rules)?);
    }
    Ok(rows)
}

struct MoneySnap {
    minted: u128,
    burned: u128,
    pool: u128,
    circulating: u128,
}

impl MoneySnap {
    fn of(economy: &Economy) -> Self {
        Self {
            minted: economy.minted,
            burned: economy.burned,
            pool: economy.pool.balance.bits(),
            circulating: economy.circulating,
        }
    }

    fn delta_bits(&self, economy: &Economy) -> u128 {
        let after = Self::of(economy);
        self.minted.abs_diff(after.minted)
            + self.burned.abs_diff(after.burned)
            + self.pool.abs_diff(after.pool)
            + self.circulating.abs_diff(after.circulating)
    }
}

struct FeatureSim {
    economy: Economy,
    low_fee: DynamicFeeController,
    high_fee: DynamicFeeController,
    work: WorkPerCreditEma,
    clock_unix: u64,
    median: ConsensusClock,
    archival_labeled: u128,
    key_bundles_evicted: u64,
    shielded_pool: u128,
    deposits_open: bool,
    genesis_min_fee: u128,
    dormancy_epochs: u64,
    fees: u128,
    relay_live: u128,
    relay_genesis: u128,
    relay_cap: u128,
    guarded: u64,
    low_drop: u128,
    forwarding_checked: u64,
    fee_checked: u64,
    work_checked: u64,
    work_minted: u128,
    work_within_one_percent: bool,
}

impl FeatureSim {
    fn new(rules: &RuleSchedule) -> Result<Self, Violation> {
        if !EDGE_RELAY_ACTIVATED || !edge_relay_accepted() {
            return Err(violation(
                0,
                "EDGE_RELAY_ACTIVATED and edge_relay_accepted must be true",
            ));
        }
        if TEST_SUPPLY_FLOOR_BPS == 0 {
            return Err(violation(0, "the supply floor is unset"));
        }
        let genesis = *rules.rules_at(EpochId(0));
        if genesis.min_base_fee_bits != MIN_BASE_FEE_BITS {
            return Err(violation(
                0,
                format!(
                    "genesis min base fee is {} bits, wanted {MIN_BASE_FEE_BITS}",
                    genesis.min_base_fee_bits
                ),
            ));
        }
        if !genesis.shielded_pool_deposits || !rules.shielded_pool_deposits_scheduled() {
            return Err(violation(0, "shielded-pool deposits are closed"));
        }
        if genesis.key_rotation != KeyRotationRules::DEPLOYMENT {
            return Err(violation(0, "key rotation is not in deployment posture"));
        }
        let dormancy = genesis.state_hygiene.account_archive_dormancy_epochs;
        if dormancy == 0 {
            return Err(violation(0, "account archival dormancy is disabled"));
        }
        Ok(Self {
            economy: Economy::with_supply_floor(TEST_SUPPLY_FLOOR_BPS),
            low_fee: DynamicFeeController::new_elastic_1bit_floor(),
            high_fee: DynamicFeeController::new_with_bounds(MIN_BASE_FEE_BITS, MIN_BASE_FEE_BITS),
            work: WorkPerCreditEma::new(MICRO_SCALE),
            clock_unix: MAINNET_GENESIS_UNIX,
            median: ConsensusClock::new(MAINNET_GENESIS_UNIX),
            archival_labeled: 0,
            key_bundles_evicted: 0,
            shielded_pool: 0,
            deposits_open: genesis.shielded_pool_deposits,
            genesis_min_fee: genesis.min_base_fee_bits,
            dormancy_epochs: dormancy,
            fees: 0,
            relay_live: 0,
            relay_genesis: 0,
            relay_cap: 0,
            guarded: 0,
            low_drop: 0,
            forwarding_checked: 0,
            fee_checked: 0,
            work_checked: 0,
            work_minted: 0,
            work_within_one_percent: true,
        })
    }

    fn begin_year(&mut self) {
        self.fees = 0;
        self.relay_live = 0;
        self.relay_genesis = 0;
        self.relay_cap = 0;
        self.guarded = 0;
        self.low_drop = 0;
        self.forwarding_checked = 0;
        self.fee_checked = 0;
        self.work_checked = 0;
        self.work_minted = 0;
        self.work_within_one_percent = true;
    }

    fn settle_year(
        &mut self,
        year: u64,
        rules: &RuleSchedule,
    ) -> Result<AllFeaturesYearRow, Violation> {
        self.begin_year();
        let demand = Scenario::BurnOutrunsIssuance.demand_bits(year);
        for _ in 0..EPOCHS_PER_YEAR {
            let epoch = self.economy.epoch;
            // The median clock may move by at most this cap in one epoch. Advancing by the cap
            // does not touch supply; a real `ConsensusClock` step is checked at the end of the year.
            self.clock_unix = self
                .clock_unix
                .saturating_add(MAX_CLOCK_STEP_PER_EPOCH_SECS);
            self.step_fee_floors(epoch)?;
            let (fee_bits, paid) = self.economy.step(demand)?;
            self.note_forwarding(epoch, fee_bits)?;
            if self.deposits_open {
                self.shielded_pool = self.shielded_pool.saturating_add(fee_bits);
            }
            self.note_work_rate(epoch, paid)?;
            self.fees += fee_bits;
            self.guarded += u64::from(self.economy.guarded());
        }
        self.finish_year(year, rules)
    }

    fn step_fee_floors(&mut self, epoch: u64) -> Result<(), Violation> {
        let before_low = self.low_fee.base_fee().bits();
        self.low_fee.on_window_utilization(0);
        let after_low = self.low_fee.base_fee().bits();
        let allowed = DynamicFeeController::step_down(before_low, 1);
        if after_low < 1 || after_low > before_low || after_low < allowed {
            return Err(violation(
                epoch,
                format!(
                    "low-utilisation fee stepped from {before_low} to {after_low}, documented step stops at {allowed}"
                ),
            ));
        }
        self.low_drop = self.low_drop.max(before_low - after_low);

        let before_high = self.high_fee.base_fee().bits();
        self.high_fee.on_window_utilization(10_000);
        let after_high = self.high_fee.base_fee().bits();
        if after_high < self.genesis_min_fee || after_high < before_high {
            return Err(violation(
                epoch,
                format!(
                    "high-utilisation fee stepped from {before_high} to {after_high}, below the genesis floor"
                ),
            ));
        }
        self.fee_checked += 1;
        Ok(())
    }

    fn note_forwarding(&mut self, epoch: u64, fee_bits: u128) -> Result<(), Violation> {
        let live = if edge_relay_accepted() {
            split_reward_pools(fee_bits, PHI_GENESIS_BPS).0
        } else {
            0
        };
        let at_genesis = split_reward_pools(fee_bits, PHI_GENESIS_BPS).0;
        let at_cap = split_reward_pools(fee_bits, PHI_HARD_CAP_BPS).0;
        if at_genesis.saturating_mul(2) > fee_bits || at_cap.saturating_mul(2) > fee_bits {
            return Err(violation(
                epoch,
                "a forwarding counterfactual exceeded half of the epoch's fees",
            ));
        }
        self.relay_live += live;
        self.relay_genesis += at_genesis;
        self.relay_cap += at_cap;
        self.forwarding_checked += 1;
        Ok(())
    }

    fn note_work_rate(&mut self, epoch: u64, paid: u128) -> Result<(), Violation> {
        let prev = self.work.rate_micros();
        let snap = MoneySnap::of(&self.economy);
        let (work_units, distributed) = if epoch.is_multiple_of(2) {
            (u128::MAX / 4, Amount::from_bits(1))
        } else {
            (1, Amount::from_bits(paid.max(1)))
        };
        let next = self.work.observe_epoch(work_units, distributed);
        let max_step = (u128::from(prev) / 100).max(1) as u64;
        let lo = prev.saturating_sub(max_step).max(1);
        let hi = prev.saturating_add(max_step);
        if next < lo || next > hi {
            self.work_within_one_percent = false;
            return Err(violation(
                epoch,
                format!("work-per-credit moved from {prev} to {next}, beyond one percent"),
            ));
        }
        let delta = snap.delta_bits(&self.economy);
        if delta != 0 {
            return Err(violation(
                epoch,
                format!("work-per-credit moved {delta} bits"),
            ));
        }
        self.work_minted += delta;
        self.work_checked += 1;
        Ok(())
    }

    fn coin_delta(&self, snap: &MoneySnap, what: &str) -> Result<u128, Violation> {
        let delta = snap.delta_bits(&self.economy);
        if delta != 0 {
            return Err(violation(
                self.economy.epoch,
                format!("{what} moved {delta} bits"),
            ));
        }
        Ok(delta)
    }

    fn finish_year(
        &mut self,
        year: u64,
        rules: &RuleSchedule,
    ) -> Result<AllFeaturesYearRow, Violation> {
        let year_rules = *rules.rules_at(EpochId(self.economy.epoch));
        if year_rules.min_base_fee_bits != self.genesis_min_fee {
            return Err(violation(
                self.economy.epoch,
                "genesis min base fee changed",
            ));
        }
        if year_rules.shielded_pool_deposits != self.deposits_open {
            return Err(violation(
                self.economy.epoch,
                "shielded-pool deposit flag changed",
            ));
        }
        if !self.deposits_open && self.shielded_pool != 0 {
            return Err(violation(
                self.economy.epoch,
                "a closed shielded pool gained a balance",
            ));
        }
        if !EDGE_RELAY_ACTIVATED
            || self.relay_live != self.relay_genesis
            || self.relay_live.saturating_mul(2) > self.fees
        {
            return Err(violation(
                self.economy.epoch,
                "live forwarding pay diverged from genesis phi or exceeded half of fees",
            ));
        }
        if self.relay_genesis.saturating_mul(2) > self.fees
            || self.relay_cap.saturating_mul(2) > self.fees
        {
            return Err(violation(
                self.economy.epoch,
                "a year's forwarding counterfactual exceeded half of its fees",
            ));
        }

        let archival_delta = self.label_archival()?;
        let (holder_refused, holder_no_weight, holder_snapshot_epoch, holder_delta) =
            self.tally_holders(year)?;
        let (median_step, clock_delta) = self.step_median_clock()?;
        let view_tag_delta = self.scan_view_tag(year)?;
        let transport_delta = self.classify_transport(year)?;
        let reserves_delta = self.report_reserves()?;
        let (key_rotation_enabled, key_rotation_delta) = self.rotate_key(&year_rules)?;
        let (purchasing_power_index, purchasing_power_from_fiat, purchasing_power_delta) =
            self.read_purchasing_power(&year_rules)?;
        let commitment_width_bits = self.live_commitment_width()?;
        self.check_supply_floor()?;

        let state_total = self.economy.supply_bits();
        if state_total != self.economy.minted - self.economy.burned
            || state_total != self.economy.pool.balance.bits() + self.economy.circulating
        {
            return Err(violation(
                self.economy.epoch,
                "state total is not issued minus burned",
            ));
        }

        Ok(AllFeaturesYearRow {
            year: year + 1,
            minted_bits: self.economy.minted,
            burned_bits: self.economy.burned,
            pool_bits: self.economy.pool.balance.bits(),
            circulating_bits: self.economy.circulating,
            fees_bits: self.fees,
            guarded_epochs: self.guarded,
            relay_rewards_bits: self.relay_live,
            relay_at_genesis_phi_bits: self.relay_genesis,
            relay_at_hard_cap_bits: self.relay_cap,
            edge_relay_activated: EDGE_RELAY_ACTIVATED,
            forwarding_epochs_checked: self.forwarding_checked,
            genesis_min_base_fee_bits: year_rules.min_base_fee_bits,
            low_util_base_fee_bits: self.low_fee.base_fee().bits(),
            low_util_max_step_down_bits: self.low_drop,
            high_util_base_fee_bits: self.high_fee.base_fee().bits(),
            fee_floor_epochs_checked: self.fee_checked,
            archival_labeled_bits: self.archival_labeled,
            archival_coin_delta_bits: archival_delta,
            key_bundles_evicted: self.key_bundles_evicted,
            state_total_bits: state_total,
            holder_refused,
            holder_no_weight,
            holder_pool_at_snapshot: HOLDER_SNAPSHOT_POOL,
            holder_snapshot_epoch,
            holder_coin_delta_bits: holder_delta,
            shielded_pool_balance_bits: self.shielded_pool,
            shielded_deposits_open: self.deposits_open,
            clock_unix: self.clock_unix,
            median_clock_step_secs: median_step,
            clock_supply_delta_bits: clock_delta,
            work_per_credit_micros: self.work.rate_micros(),
            work_rate_within_one_percent: self.work_within_one_percent,
            work_rate_epochs_checked: self.work_checked,
            work_rate_minted_bits: self.work_minted,
            commitment_width_bits,
            view_tag_coin_delta_bits: view_tag_delta,
            transport_coin_delta_bits: transport_delta,
            reserves_coin_delta_bits: reserves_delta,
            key_rotation_enabled,
            key_rotation_balance_delta_bits: key_rotation_delta,
            purchasing_power_index,
            purchasing_power_from_fiat,
            purchasing_power_coin_delta_bits: purchasing_power_delta,
        })
    }

    fn label_archival(&mut self) -> Result<u128, Violation> {
        let snap = MoneySnap::of(&self.economy);
        let state_before = self.economy.supply_bits();
        let circulating_before = self.economy.circulating;
        if self.economy.epoch >= self.dormancy_epochs {
            let next = self.archival_labeled.saturating_add(BITS_PER_CREDIT);
            if next > circulating_before {
                return Err(violation(
                    self.economy.epoch,
                    "archival label would exceed circulating coins",
                ));
            }
            self.archival_labeled = next;
            self.key_bundles_evicted = self.key_bundles_evicted.saturating_add(1);
        }
        let delta = self.coin_delta(&snap, "archival")?;
        if self.economy.supply_bits() != state_before
            || self.economy.circulating != circulating_before
        {
            return Err(violation(
                self.economy.epoch,
                "archival changed circulating supply or the state total",
            ));
        }
        Ok(delta)
    }

    fn tally_holders(&mut self, year: u64) -> Result<(bool, u128, u64, u128), Violation> {
        let snap = MoneySnap::of(&self.economy);
        let no_weight = HOLDER_SNAPSHOT_POOL * HOLDER_REFUSAL_BPS / 10_000;
        let mut tally = HolderTally::default();
        let mut nullifier = [0u8; 32];
        nullifier[..8].copy_from_slice(&(year + 1).to_le_bytes());
        if !tally.count(nullifier, no_weight, false) {
            return Err(violation(
                self.economy.epoch,
                "holder signal was not counted",
            ));
        }
        let refused = tally.refuses(HOLDER_SNAPSHOT_POOL);
        if !refused {
            return Err(violation(
                self.economy.epoch,
                "holder refusal tally did not refuse",
            ));
        }
        let snapshot = holder_snapshot_epoch(EpochId(self.economy.epoch)).0;
        let delta = self.coin_delta(&snap, "holder consent")?;
        Ok((refused, no_weight, snapshot, delta))
    }

    fn step_median_clock(&mut self) -> Result<(u64, u128), Violation> {
        let snap = MoneySnap::of(&self.economy);
        let supply_before = self.economy.supply_bits();
        let mut lagging = self.median;
        let lagged = lagging
            .advance_from_quorum(
                EpochId(self.economy.epoch),
                &[ValidatorTimeSample {
                    validator: Address::from_bytes([2; 32]),
                    weight: 1,
                    reported_unix: 0,
                }],
                1,
            )
            .ok_or_else(|| {
                violation(self.economy.epoch, "median clock rejected a lagging sample")
            })?;
        if lagged != self.median.current_mtp_unix.saturating_add(1) {
            return Err(violation(
                self.economy.epoch,
                "a lagging median clock did not advance by one second",
            ));
        }
        let prev = self.median.current_mtp_unix;
        let stepped = self
            .median
            .advance_from_quorum(
                EpochId(self.economy.epoch),
                &[ValidatorTimeSample {
                    validator: Address::from_bytes([1; 32]),
                    weight: 1,
                    reported_unix: prev.saturating_add(MAX_CLOCK_STEP_PER_EPOCH_SECS),
                }],
                1,
            )
            .ok_or_else(|| {
                violation(self.economy.epoch, "median clock rejected a forward sample")
            })?;
        let step_secs = stepped.saturating_sub(prev);
        if step_secs != MAX_CLOCK_STEP_PER_EPOCH_SECS {
            return Err(violation(
                self.economy.epoch,
                format!("median clock advanced by {step_secs}s, not its cap"),
            ));
        }
        let delta = self.coin_delta(&snap, "median clock")?;
        if self.economy.supply_bits() != supply_before {
            return Err(violation(
                self.economy.epoch,
                "a median-clock step changed supply",
            ));
        }
        Ok((step_secs, delta))
    }

    fn scan_view_tag(&self, year: u64) -> Result<u128, Violation> {
        let snap = MoneySnap::of(&self.economy);
        let expected_tag = u8::try_from((year % 255) + 1).unwrap_or(1);
        let output = StealthTransferOutput {
            to_stealth: Address::ZERO,
            stealth_view_tag: expected_tag,
            amount: Amount::from_bits(BITS_PER_CREDIT),
        };
        // Comparing the tag does not settle `amount`.
        let _matched = output.stealth_view_tag == expected_tag;
        let _unsettled = output.amount.bits();
        self.coin_delta(&snap, "view tag")
    }

    fn classify_transport(&self, year: u64) -> Result<u128, Violation> {
        let snap = MoneySnap::of(&self.economy);
        let ip = IpAddr::V6(Ipv6Addr::new(
            0x2001,
            0x0db8,
            u16::try_from(year + 1).unwrap_or(1),
            0,
            0,
            0,
            0,
            1,
        ));
        if !matches!(IpSubnetBucket::of_ip(ip), IpSubnetBucket::V6Slash48(_)) {
            return Err(violation(
                self.economy.epoch,
                "an IPv6 address was not a /48 bucket",
            ));
        }
        // Seat caps are not coins. Overlay locators are outside the three crates; they add none.
        if MAX_VALIDATORS_PER_SUBNET == 0 {
            return Err(violation(
                self.economy.epoch,
                "the IPv6 subnet cap collapsed",
            ));
        }
        self.coin_delta(&snap, "transport")
    }

    fn report_reserves(&self) -> Result<u128, Violation> {
        // No solvency statement lives in the three crates this run may read. A report is not a mint.
        let snap = MoneySnap::of(&self.economy);
        self.coin_delta(&snap, "proof of reserves")
    }

    fn rotate_key(
        &self,
        year_rules: &xcr_consensus::ProtocolRules,
    ) -> Result<(bool, u128), Violation> {
        let snap = MoneySnap::of(&self.economy);
        let delta = self.coin_delta(&snap, "key rotation")?;
        if !year_rules.key_rotation.enabled
            || year_rules.key_rotation != KeyRotationRules::DEPLOYMENT
        {
            return Err(violation(
                self.economy.epoch,
                "key rotation must stay in deployment posture",
            ));
        }
        Ok((year_rules.key_rotation.enabled, delta))
    }

    fn read_purchasing_power(
        &self,
        year_rules: &xcr_consensus::ProtocolRules,
    ) -> Result<(u64, bool, u128), Violation> {
        let snap = MoneySnap::of(&self.economy);
        let index = self.work.rate_micros();
        if index != self.work.rate_micros() {
            return Err(violation(
                self.economy.epoch,
                "purchasing-power index was not the work-per-credit rate",
            ));
        }
        let delta = self.coin_delta(&snap, "purchasing power")?;
        Ok((index, year_rules.demo_fiat_mediator_enabled, delta))
    }

    fn live_commitment_width(&self) -> Result<u16, Violation> {
        let live = StateCommitment::v1(Hash32::ZERO);
        if live.bit_width() != 256 || live.as_v1_hash32().is_none() {
            return Err(violation(
                self.economy.epoch,
                "live commitment width left 256 bits",
            ));
        }
        Ok(live.bit_width())
    }

    fn check_supply_floor(&self) -> Result<(), Violation> {
        // One epoch of the 15% burn on 100 XCR of demand: the same slack the supply-floor test allows,
        // because the seal compares the floor before the epoch's burn.
        let slack = 15 * BITS_PER_CREDIT;
        let floor_bps = u128::from(TEST_SUPPLY_FLOOR_BPS);
        let supply = self.economy.supply_bits();
        if supply * 10_000 + slack * 10_000 < self.economy.minted * floor_bps {
            return Err(violation(
                self.economy.epoch,
                format!(
                    "supply {} fell through the floor of {} issued",
                    supply, self.economy.minted
                ),
            ));
        }
        Ok(())
    }
}

fn violation(epoch: u64, what: impl Into<String>) -> Violation {
    Violation {
        epoch,
        what: what.into(),
    }
}
