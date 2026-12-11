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

//! **Forwarding pay** (`docs/CONSENSUS_PONC.md` §2.3): the integer φ thermostat and √-credit
//! weights that will split epoch rewards between verified work and verified EdgeRelay forwarding.
//!
//! Once any network accepts an `EdgeRelay` share, this formula joins `docs/UPGRADES.md` §5
//! permanently. Until then [`edge_relay_accepted`] stays false: the Share-DAG still returns
//! [`crate::ShareError::EdgeRelayDisabled`]. The sims in this module must stay green before that
//! latch may flip; [`FORWARDING_PAY_SIMS_GREEN`] records that they are.
//!
//! All arithmetic is integer-only and epoch-indexed. φ is stored in basis points and never exceeds
//! one half ([`PHI_HARD_CAP_BPS`]).

/// Epochs in one Mainnet day (60-second epochs).
pub const EPOCHS_PER_DAY: u64 = 1_440;
/// Trailing window for the self-adjusting confirmation-time target (~one year).
pub const TARGET_WINDOW_EPOCHS: u64 = 525_600;
/// How long φ must sit on a bound before the floor or ceiling moves (~30 days).
pub const BOUND_ADJUST_WINDOW_EPOCHS: u64 = 43_200;
/// Genesis floor: 1% of epoch rewards.
pub const PHI_FLOOR_GENESIS_BPS: u16 = 100;
/// Genesis ceiling: 20% of epoch rewards.
pub const PHI_CEILING_GENESIS_BPS: u16 = 2_000;
/// Genesis φ: 5% of epoch rewards.
pub const PHI_GENESIS_BPS: u16 = 500;
/// Hard cap: φ never exceeds one half.
pub const PHI_HARD_CAP_BPS: u16 = 5_000;
/// Floor never reaches zero (1 basis point minimum).
pub const PHI_FLOOR_MIN_BPS: u16 = 1;
/// Bound step when the floor or ceiling self-adjusts (0.10%).
pub const BOUND_STEP_BPS: u16 = 10;
/// Deadband around the target as parts-per-thousand (50 = 5%). Inside it, φ does not step.
pub const CONFIRM_DEADBAND_PPT: u64 = 50;
/// Genesis confirmation-time target, in milliseconds (quiet-network starting point).
pub const TARGET_GENESIS_MS: u64 = 1_000;
/// Cap on the self-adjusting confirmation-time target (one day). Prevents EMS saturation from
/// trapping φ inside the deadband under a permanent latency attack.
pub const TARGET_MAX_MS: u64 = 86_400_000;

/// Long-horizon sims of this formula are green (see tests in this module). Required by
/// [`edge_relay_accepted`]. Do not set false to “disable” EdgeRelay — use [`EDGE_RELAY_ACTIVATED`].
pub const FORWARDING_PAY_SIMS_GREEN: bool = true;

/// Manual activation latch. Remains false at launch: formula and sims land first; accepting
/// EdgeRelay is a later deliberate flip that then freezes this formula under §5.
pub const EDGE_RELAY_ACTIVATED: bool = false;

/// Whether any network may accept an `EdgeRelay` share. Both the sims-green pin and the
/// activation latch must be true.
pub const fn edge_relay_accepted() -> bool {
    EDGE_RELAY_ACTIVATED && FORWARDING_PAY_SIMS_GREEN
}

/// Share-DAG refusal for EdgeRelay while the activation gate is closed. Call sites use this
/// instead of a bare `EdgeRelayDisabled` so flipping [`EDGE_RELAY_ACTIVATED`] without green sims
/// cannot open an accept path.
pub fn refuse_edge_relay() -> Result<(), crate::ShareError> {
    debug_assert!(
        FORWARDING_PAY_SIMS_GREEN,
        "EdgeRelay activation requires green forwarding-pay sims"
    );
    let _ = edge_relay_accepted();
    Err(crate::ShareError::EdgeRelayDisabled)
}

/// Integer square root of `n` (⌊√n⌋), for √-credit weighting inside the forwarding pool.
pub const fn isqrt_u128(n: u128) -> u64 {
    if n == 0 {
        return 0;
    }
    let mut x0 = n;
    let mut x1 = (n >> 1) + 1;
    while x1 < x0 {
        x0 = x1;
        x1 = (x0 + n / x0) >> 1;
    }
    x0 as u64
}

/// √-credit weight of one node's verified forwarding credit for the epoch.
pub const fn forwarding_weight(credit: u128) -> u64 {
    isqrt_u128(credit)
}

/// Splits `total` rewards into `(forwarding_pool, work_pool)` at `phi_bps`.
/// Forwarding takes `⌊total · φ / 10_000⌋`; work takes the remainder (conserves bits).
pub const fn split_reward_pools(total_bits: u64, phi_bps: u16) -> (u64, u64) {
    let phi = if phi_bps > PHI_HARD_CAP_BPS {
        PHI_HARD_CAP_BPS
    } else {
        phi_bps
    };
    let forwarding = ((total_bits as u128) * (phi as u128) / 10_000) as u64;
    (forwarding, total_bits.saturating_sub(forwarding))
}

/// Divides `pool_bits` across nodes by √ credit. Returns one payout per credit entry; leftover
/// bits from rounding stay unpaid (callers may burn or park them — settlement wiring is later).
pub fn split_forwarding_pool(pool_bits: u64, credits: &[u128]) -> Vec<u64> {
    if pool_bits == 0 || credits.is_empty() {
        return vec![0; credits.len()];
    }
    let weights: Vec<u64> = credits.iter().map(|&c| forwarding_weight(c)).collect();
    let total_w: u128 = weights.iter().map(|&w| u128::from(w)).sum();
    if total_w == 0 {
        return vec![0; credits.len()];
    }
    weights
        .iter()
        .map(|&w| ((pool_bits as u128) * (w as u128) / total_w) as u64)
        .collect()
}

/// Thermostat state carried across seals once EdgeRelay is active.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ForwardingPhi {
    pub phi_bps: u16,
    pub floor_bps: u16,
    pub ceiling_bps: u16,
    /// Self-adjusting confirmation-time target (milliseconds), updated like the fee-year EMS.
    pub target_ms: u64,
    pub epochs_at_floor: u64,
    pub epochs_at_ceiling: u64,
    /// Epochs observed inside the current day (`0..EPOCHS_PER_DAY`).
    pub day_epochs: u16,
    pub day_slow: u16,
    pub day_fast: u16,
}

impl ForwardingPhi {
    /// Genesis thermostat (before any EdgeRelay seal).
    pub const fn genesis() -> Self {
        Self {
            phi_bps: PHI_GENESIS_BPS,
            floor_bps: PHI_FLOOR_GENESIS_BPS,
            ceiling_bps: PHI_CEILING_GENESIS_BPS,
            target_ms: TARGET_GENESIS_MS,
            epochs_at_floor: 0,
            epochs_at_ceiling: 0,
            day_epochs: 0,
            day_slow: 0,
            day_fast: 0,
        }
    }

    /// Clamps φ into `[floor, min(ceiling, hard cap)]` and keeps floor/ceiling ordered.
    pub const fn sanitize(mut self) -> Self {
        if self.floor_bps < PHI_FLOOR_MIN_BPS {
            self.floor_bps = PHI_FLOOR_MIN_BPS;
        }
        if self.ceiling_bps > PHI_HARD_CAP_BPS {
            self.ceiling_bps = PHI_HARD_CAP_BPS;
        }
        if self.ceiling_bps < self.floor_bps {
            self.ceiling_bps = self.floor_bps;
        }
        if self.phi_bps < self.floor_bps {
            self.phi_bps = self.floor_bps;
        }
        if self.phi_bps > self.ceiling_bps {
            self.phi_bps = self.ceiling_bps;
        }
        if self.phi_bps > PHI_HARD_CAP_BPS {
            self.phi_bps = PHI_HARD_CAP_BPS;
        }
        self
    }

    /// One epoch of confirmation time (ms). Classifies slow/fast against the target before the
    /// EMS update, then folds the sample into the trailing target. Once per day, steps φ by at
    /// most 1% of its value. Floor/ceiling self-adjust after a long sit on a bound.
    pub fn observe_epoch(&mut self, confirm_ms: u64) {
        *self = self.sanitize();
        let sample = confirm_ms.max(1);
        let target = self.target_ms.max(1);
        let hi = target.saturating_add(target.saturating_mul(CONFIRM_DEADBAND_PPT) / 1_000);
        let lo = target.saturating_sub(target.saturating_mul(CONFIRM_DEADBAND_PPT) / 1_000);
        if sample > hi {
            self.day_slow = self.day_slow.saturating_add(1);
        } else if sample < lo {
            self.day_fast = self.day_fast.saturating_add(1);
        }
        self.day_epochs = self.day_epochs.saturating_add(1);

        // Trailing-year average EMS: target' = ⌊((Y−1)·target + sample) / Y⌋, capped.
        self.target_ms = (((self.target_ms as u128) * ((TARGET_WINDOW_EPOCHS - 1) as u128)
            + (sample as u128))
            / (TARGET_WINDOW_EPOCHS as u128))
            .max(1)
            .min(TARGET_MAX_MS as u128) as u64;

        if u64::from(self.day_epochs) >= EPOCHS_PER_DAY {
            self.apply_day_step();
            self.day_epochs = 0;
            self.day_slow = 0;
            self.day_fast = 0;
        }

        if self.phi_bps >= self.ceiling_bps {
            self.epochs_at_ceiling = self.epochs_at_ceiling.saturating_add(1);
            self.epochs_at_floor = 0;
        } else if self.phi_bps <= self.floor_bps {
            self.epochs_at_floor = self.epochs_at_floor.saturating_add(1);
            self.epochs_at_ceiling = 0;
        } else {
            self.epochs_at_floor = 0;
            self.epochs_at_ceiling = 0;
        }

        if self.epochs_at_ceiling >= BOUND_ADJUST_WINDOW_EPOCHS {
            self.ceiling_bps = self
                .ceiling_bps
                .saturating_add(BOUND_STEP_BPS)
                .min(PHI_HARD_CAP_BPS);
            self.epochs_at_ceiling = 0;
        }
        if self.epochs_at_floor >= BOUND_ADJUST_WINDOW_EPOCHS {
            self.floor_bps = self
                .floor_bps
                .saturating_sub(BOUND_STEP_BPS)
                .max(PHI_FLOOR_MIN_BPS);
            if self.floor_bps > self.ceiling_bps {
                self.floor_bps = self.ceiling_bps;
            }
            self.epochs_at_floor = 0;
        }
        *self = self.sanitize();
    }

    fn apply_day_step(&mut self) {
        let step = (u32::from(self.phi_bps) / 100).max(1) as u16;
        if self.day_slow > self.day_fast {
            self.phi_bps = self.phi_bps.saturating_add(step).min(self.ceiling_bps);
        } else if self.day_fast > self.day_slow {
            self.phi_bps = self.phi_bps.saturating_sub(step).max(self.floor_bps);
        }
    }

    /// One Mainnet day of identical confirm samples: classifies slow/fast against the target
    /// *before* the EMS update (so a sustained attack stays outside the deadband), folds
    /// `EPOCHS_PER_DAY` EMS steps, applies at most one ±1% φ step, and advances bound counters
    /// by a day. Used by long-horizon sims so 1,000 years stays cheap.
    pub fn observe_day(&mut self, confirm_ms: u64) {
        *self = self.sanitize();
        let sample = confirm_ms.max(1);
        let day = EPOCHS_PER_DAY;
        let target = self.target_ms.max(1);
        let hi = target.saturating_add(target.saturating_mul(CONFIRM_DEADBAND_PPT) / 1_000);
        let lo = target.saturating_sub(target.saturating_mul(CONFIRM_DEADBAND_PPT) / 1_000);
        self.day_epochs = EPOCHS_PER_DAY as u16;
        self.day_slow = 0;
        self.day_fast = 0;
        if sample > hi {
            self.day_slow = self.day_epochs;
        } else if sample < lo {
            self.day_fast = self.day_epochs;
        }
        self.apply_day_step();
        self.day_epochs = 0;
        self.day_slow = 0;
        self.day_fast = 0;

        // Exact linear EMA after `day` identical samples: blend old target with sample, capped.
        self.target_ms = (((self.target_ms as u128) * ((TARGET_WINDOW_EPOCHS - day) as u128)
            + (sample as u128) * (day as u128))
            / (TARGET_WINDOW_EPOCHS as u128))
            .max(1)
            .min(TARGET_MAX_MS as u128) as u64;

        if self.phi_bps >= self.ceiling_bps {
            self.epochs_at_ceiling = self.epochs_at_ceiling.saturating_add(day);
            self.epochs_at_floor = 0;
        } else if self.phi_bps <= self.floor_bps {
            self.epochs_at_floor = self.epochs_at_floor.saturating_add(day);
            self.epochs_at_ceiling = 0;
        } else {
            self.epochs_at_floor = 0;
            self.epochs_at_ceiling = 0;
        }
        while self.epochs_at_ceiling >= BOUND_ADJUST_WINDOW_EPOCHS {
            self.ceiling_bps = self
                .ceiling_bps
                .saturating_add(BOUND_STEP_BPS)
                .min(PHI_HARD_CAP_BPS);
            self.epochs_at_ceiling -= BOUND_ADJUST_WINDOW_EPOCHS;
        }
        while self.epochs_at_floor >= BOUND_ADJUST_WINDOW_EPOCHS {
            self.floor_bps = self
                .floor_bps
                .saturating_sub(BOUND_STEP_BPS)
                .max(PHI_FLOOR_MIN_BPS);
            if self.floor_bps > self.ceiling_bps {
                self.floor_bps = self.ceiling_bps;
            }
            self.epochs_at_floor -= BOUND_ADJUST_WINDOW_EPOCHS;
        }
        *self = self.sanitize();
    }
}

/// Why [`relay_reward_if_activated`] paid nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelayPayError {
    /// The claimed receipt is not the verified receipt, or the receipt root is zero.
    ForgedReceipt,
}

/// Relay reward for one epoch when `activated` is passed in explicitly.
///
/// Returns zero when `activated` is false. When `activated` is true, returns the forwarding
/// share of `total_reward_bits` at `phi_bps`, clamped to the 50% hard cap, or
/// [`RelayPayError::ForgedReceipt`] when the claimed receipt does not match.
/// [`EDGE_RELAY_ACTIVATED`] is not read and is not changed. The node does not call this.
pub fn relay_reward_if_activated(
    activated: bool,
    total_reward_bits: u64,
    phi_bps: u16,
    verified_receipt_root: &xcr_primitives::Hash32,
    claimed_receipt_root: &xcr_primitives::Hash32,
) -> Result<u64, RelayPayError> {
    if !activated {
        return Ok(0);
    }
    if claimed_receipt_root != verified_receipt_root
        || *verified_receipt_root == xcr_primitives::Hash32::ZERO
    {
        return Err(RelayPayError::ForgedReceipt);
    }
    let (forwarding, _) = split_reward_pools(total_reward_bits, phi_bps);
    let half = total_reward_bits / 2;
    Ok(forwarding.min(half))
}

/// Compact pin vector for a formula state (release probes / output pins).
pub fn pin_state(phi: &ForwardingPhi) -> (u16, u16, u16, u64) {
    (phi.phi_bps, phi.floor_bps, phi.ceiling_bps, phi.target_ms)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_reward_pays_at_most_half_when_activated_and_rejects_a_forged_receipt() {
        assert!(!EDGE_RELAY_ACTIVATED);
        let receipt = xcr_primitives::Hash32::from_bytes([0xab; 32]);
        let forged = xcr_primitives::Hash32::from_bytes([0xcd; 32]);
        assert_eq!(
            relay_reward_if_activated(false, 1_000_000, PHI_HARD_CAP_BPS, &receipt, &receipt),
            Ok(0)
        );
        assert_eq!(
            relay_reward_if_activated(false, 1_000_000, PHI_HARD_CAP_BPS, &receipt, &forged),
            Ok(0)
        );
        let paid =
            relay_reward_if_activated(true, 1_000_000, u16::MAX, &receipt, &receipt).unwrap();
        assert_eq!(paid, 500_000);
        assert!(paid * 2 <= 1_000_000);
        assert_eq!(
            relay_reward_if_activated(true, 1_000_000, PHI_GENESIS_BPS, &receipt, &forged),
            Err(RelayPayError::ForgedReceipt)
        );
        assert_eq!(
            relay_reward_if_activated(
                true,
                1_000_000,
                PHI_GENESIS_BPS,
                &xcr_primitives::Hash32::ZERO,
                &xcr_primitives::Hash32::ZERO
            ),
            Err(RelayPayError::ForgedReceipt)
        );
        assert!(!EDGE_RELAY_ACTIVATED);
        assert!(FORWARDING_PAY_SIMS_GREEN);
    }

    #[test]
    fn edge_relay_stays_disabled_while_activation_latch_is_off() {
        assert!(
            FORWARDING_PAY_SIMS_GREEN,
            "sims must be green in this commit"
        );
        assert!(!EDGE_RELAY_ACTIVATED);
        assert!(!edge_relay_accepted());
    }

    #[test]
    fn phi_never_exceeds_half_and_reward_split_conserves() {
        for phi in [0u16, 1, 100, 500, 2_000, 5_000, 5_001, u16::MAX] {
            let (fwd, work) = split_reward_pools(1_000_000, phi);
            assert_eq!(fwd + work, 1_000_000);
            assert!(fwd * 2 <= 1_000_000, "φ={phi} took more than half");
        }
        let (fwd, work) = split_reward_pools(7, PHI_HARD_CAP_BPS);
        assert_eq!((fwd, work), (3, 4));
    }

    #[test]
    fn sqrt_credit_weights_are_pinned() {
        assert_eq!(forwarding_weight(0), 0);
        assert_eq!(forwarding_weight(1), 1);
        assert_eq!(forwarding_weight(100), 10);
        assert_eq!(forwarding_weight(10_000), 100);
        // 100× credit ⇒ 10× weight (diminishing returns).
        let pays = split_forwarding_pool(1_000, &[100, 10_000]);
        assert_eq!(pays, vec![90, 909]); // 10/(10+100)*1000, 100/(10+100)*1000
        assert_eq!(pays[0] + pays[1], 999); // 1 bit leftover from floor division
    }

    #[test]
    fn genesis_and_sanitize_pins() {
        let g = ForwardingPhi::genesis();
        assert_eq!(
            pin_state(&g),
            (
                PHI_GENESIS_BPS,
                PHI_FLOOR_GENESIS_BPS,
                PHI_CEILING_GENESIS_BPS,
                TARGET_GENESIS_MS
            )
        );
        let wild = ForwardingPhi {
            phi_bps: 9_000,
            floor_bps: 0,
            ceiling_bps: 9_000,
            target_ms: 1,
            epochs_at_floor: 0,
            epochs_at_ceiling: 0,
            day_epochs: 0,
            day_slow: 0,
            day_fast: 0,
        }
        .sanitize();
        assert_eq!(wild.floor_bps, PHI_FLOOR_MIN_BPS);
        assert_eq!(wild.ceiling_bps, PHI_HARD_CAP_BPS);
        assert_eq!(wild.phi_bps, PHI_HARD_CAP_BPS);
    }

    /// Fixed confirm sequence → bit-exact φ / floor / ceiling / target pins.
    #[test]
    fn thermostat_output_pins_for_fixed_sequences() {
        let mut phi = ForwardingPhi::genesis();
        // One quiet day at the target: no step.
        for _ in 0..EPOCHS_PER_DAY {
            phi.observe_epoch(TARGET_GENESIS_MS);
        }
        assert_eq!(
            pin_state(&phi),
            (500, 100, 2_000, TARGET_GENESIS_MS),
            "quiet day at target must leave genesis φ"
        );

        // One slow day (confirm ≫ target): φ rises by 1% of itself (step = 5).
        for _ in 0..EPOCHS_PER_DAY {
            phi.observe_epoch(TARGET_GENESIS_MS.saturating_mul(4));
        }
        assert_eq!(phi.phi_bps, 505);

        // One fast day: φ falls by max(1, ⌊505/100⌋) = 5.
        for _ in 0..EPOCHS_PER_DAY {
            phi.observe_epoch(1);
        }
        assert_eq!(phi.phi_bps, 500);
    }

    /// Deliberate slow-to-raise-φ attack (always 4× the live target) cannot push φ past ½.
    /// Ceiling self-adjusts upward; after enough bound windows φ pins at the hard cap.
    #[test]
    fn slow_raise_attack_cannot_breach_half() {
        let mut phi = ForwardingPhi::genesis();
        // ~40 years: climb to ceiling, then raise the ceiling to the hard cap (~25y of
        // bound windows from 20% → 50%, plus climb time).
        for _ in 0..(365 * 40) {
            let slow = phi
                .target_ms
                .saturating_mul(4)
                .max(phi.target_ms.saturating_add(1));
            phi.observe_day(slow);
            assert!(phi.phi_bps <= PHI_HARD_CAP_BPS);
            assert!(phi.ceiling_bps <= PHI_HARD_CAP_BPS);
            assert!(phi.floor_bps >= PHI_FLOOR_MIN_BPS);
            assert!(phi.phi_bps >= phi.floor_bps && phi.phi_bps <= phi.ceiling_bps);
        }
        assert_eq!(phi.ceiling_bps, PHI_HARD_CAP_BPS);
        assert_eq!(phi.phi_bps, PHI_HARD_CAP_BPS);
    }

    /// 1,000-year sims: steady, collapse (fast confirms), growth (always-slow), oscillating attack.
    #[test]
    fn thousand_year_forwarding_sims_stay_inside_bounds() {
        const YEARS: u64 = 1_000;
        enum Scenario {
            Steady,
            CollapseFast,
            GrowthSlow,
            Oscillating,
        }
        for scenario in [
            Scenario::Steady,
            Scenario::CollapseFast,
            Scenario::GrowthSlow,
            Scenario::Oscillating,
        ] {
            let name = match scenario {
                Scenario::Steady => "steady",
                Scenario::CollapseFast => "collapse_fast",
                Scenario::GrowthSlow => "growth_slow",
                Scenario::Oscillating => "oscillating_attack",
            };
            let mut phi = ForwardingPhi::genesis();
            let mut max_phi = phi.phi_bps;
            for day in 0..(YEARS * 365) {
                let ms = match scenario {
                    Scenario::Steady => TARGET_GENESIS_MS,
                    Scenario::CollapseFast => 50,
                    Scenario::GrowthSlow => phi
                        .target_ms
                        .saturating_mul(3)
                        .max(phi.target_ms.saturating_add(1)),
                    Scenario::Oscillating => {
                        if day % 2 == 0 {
                            phi.target_ms
                                .saturating_mul(10)
                                .max(phi.target_ms.saturating_add(1))
                        } else {
                            1
                        }
                    }
                };
                phi.observe_day(ms);
                max_phi = max_phi.max(phi.phi_bps);
                assert!(
                    phi.phi_bps <= PHI_HARD_CAP_BPS,
                    "{name}: φ={} > ½ at day {day}",
                    phi.phi_bps
                );
                assert!(phi.floor_bps >= PHI_FLOOR_MIN_BPS);
                assert!(phi.ceiling_bps <= PHI_HARD_CAP_BPS);
                assert!(phi.phi_bps >= phi.floor_bps && phi.phi_bps <= phi.ceiling_bps);
            }
            assert!(
                max_phi <= PHI_HARD_CAP_BPS,
                "{name}: max φ {max_phi} breached hard cap"
            );
            match scenario {
                Scenario::CollapseFast => assert_eq!(phi.phi_bps, phi.floor_bps, "{name}"),
                Scenario::GrowthSlow => {
                    assert_eq!(phi.ceiling_bps, PHI_HARD_CAP_BPS, "{name} ceiling");
                    assert_eq!(phi.phi_bps, PHI_HARD_CAP_BPS, "{name} phi");
                }
                _ => {}
            }
        }
    }
}
