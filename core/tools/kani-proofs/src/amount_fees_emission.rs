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

//! Target 2: `Amount` / `FeeSplit::compute` (`worker + endurance + burned == total`) /
//! `required_min_fee_bits` / `epoch_emission` & `issuance_cap`.

use xcr_epoch_kernel::money::{epoch_emission, issuance_cap};
use xcr_ponc::{INITIAL_EPOCH_EMISSION_BITS, TAIL_EPOCH_EMISSION_BITS};
use xcr_primitives::{Amount, EpochId, FeeSplit};
use xcr_state_transition::required_min_fee_bits;

/// Verifies exact bit conservation across `FeeSplit::compute`, `settle_unburned`,
/// `charged_for_seal`, and `compute_with_legacy_supply_floor`.
pub fn check_fee_split_conservation(bits: u128, supply: u128, floor: u128) {
    let fee = Amount::from_bits(bits);
    let split = FeeSplit::compute(fee);
    assert_eq!(split.total, fee);
    let sum = split
        .worker_reward
        .bits()
        .checked_add(split.endurance_deposit.bits())
        .and_then(|s| s.checked_add(split.burned.bits()))
        .expect("FeeSplit::compute parts must never overflow u128");
    assert_eq!(sum, bits);
    if bits > 0 {
        assert!(split.worker_reward.bits() >= 1);
    } else {
        assert_eq!(split.worker_reward.bits(), 0);
        assert_eq!(split.endurance_deposit.bits(), 0);
        assert_eq!(split.burned.bits(), 0);
    }

    // settle_unburned exact conservation
    let unburned = split.unburned();
    assert_eq!(
        unburned.bits(),
        split.worker_reward.bits() + split.endurance_deposit.bits()
    );
    let settled = FeeSplit::settle_unburned(unburned);
    assert_eq!(settled.burned, Amount::ZERO);
    assert_eq!(
        settled.worker_reward.bits() + settled.endurance_deposit.bits(),
        unburned.bits()
    );

    // charged_for_seal exact conservation
    let charged = FeeSplit::charged_for_seal(fee);
    assert_eq!(charged.burned, Amount::ZERO);
    assert_eq!(
        charged.worker_reward.bits() + charged.endurance_deposit.bits(),
        bits
    );

    // supply-floor aware fee split conservation
    let sf = FeeSplit::compute_with_legacy_supply_floor(
        fee,
        Amount::from_bits(supply),
        Amount::from_bits(floor),
    );
    let sf_sum = sf
        .worker_reward
        .bits()
        .checked_add(sf.endurance_deposit.bits())
        .and_then(|s| s.checked_add(sf.burned.bits()))
        .expect("supply-floor FeeSplit must never overflow");
    assert_eq!(sf_sum, bits);
    if supply < floor {
        assert_eq!(sf.burned, Amount::ZERO);
    }
}

/// Verifies `Amount` checked/saturating algebra and `required_min_fee_bits` monotonicity.
pub fn check_amount_and_min_fee(a: u128, b: u128, outputs: usize, base_fee: u128) {
    let aa = Amount::from_bits(a);
    let ab = Amount::from_bits(b);
    match aa.checked_add(ab) {
        Some(sum) => {
            assert_eq!(sum.bits(), a + b);
            assert_eq!(aa.saturating_add(ab), sum);
            assert_eq!(sum.checked_sub(ab), Some(aa));
        }
        None => {
            assert_eq!(aa.saturating_add(ab), Amount::from_bits(u128::MAX));
        }
    }

    let f0 = required_min_fee_bits(outputs, base_fee);
    assert!(f0 >= base_fee);
    if outputs == 0 {
        assert_eq!(f0, base_fee.saturating_mul(2));
    } else {
        let f1 = required_min_fee_bits(outputs.saturating_add(1), base_fee);
        assert!(f1 >= f0);
    }
}

/// Verifies `epoch_emission` bounds, monotonicity, and closed-form `issuance_cap` telescoping.
pub fn check_epoch_emission_and_cap(epoch: u64) {
    let e = EpochId(epoch);
    let em = epoch_emission(e);
    assert!(em.bits() >= TAIL_EPOCH_EMISSION_BITS);
    assert!(em.bits() <= INITIAL_EPOCH_EMISSION_BITS);

    if epoch < u64::MAX - 1 {
        let next_e = EpochId(epoch + 1);
        let next_em = epoch_emission(next_e);
        assert!(next_em.bits() <= em.bits());
        let cap0 = issuance_cap(e);
        let cap1 = issuance_cap(next_e);
        assert_eq!(cap1, cap0.saturating_add(next_em.bits()));
    }
}

#[cfg(kani)]
mod kani_harnesses {
    use super::*;

    #[kani::proof]
    fn prove_fee_split_exact_conservation_all_u128() {
        let bits: u128 = kani::any();
        let supply: u128 = kani::any();
        let floor: u128 = kani::any();
        check_fee_split_conservation(bits, supply, floor);
    }

    #[kani::proof]
    fn prove_amount_and_required_min_fee_bits() {
        let a: u128 = kani::any();
        let b: u128 = kani::any();
        let outputs: usize = kani::any();
        let base_fee: u128 = kani::any();
        check_amount_and_min_fee(a, b, outputs, base_fee);
    }

    #[kani::proof]
    #[kani::unwind(130)]
    fn prove_epoch_emission_monotonic_and_cap_telescopes() {
        let epoch: u64 = kani::any();
        kani::assume(epoch < 1_000_000_000);
        check_epoch_emission_and_cap(epoch);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exhaustive_fee_split_and_min_fee_boundaries() {
        let boundary_bits: &[u128] = &[
            0,
            1,
            2,
            3,
            9,
            10,
            99,
            100,
            9_999,
            10_000,
            10_001,
            xcr_primitives::ELASTIC_FEE_FLOOR_BITS,
            xcr_primitives::MIN_BASE_FEE_BITS,
            xcr_primitives::BITS_PER_CREDIT,
            u64::MAX as u128,
            u128::MAX / 2,
            u128::MAX - 1,
            u128::MAX,
        ];
        for &bits in boundary_bits {
            check_fee_split_conservation(bits, 0, 1);
            check_fee_split_conservation(bits, 100, 100);
            check_fee_split_conservation(bits, u128::MAX, 0);
        }
        for bits in 0u128..=20_000 {
            check_fee_split_conservation(bits, bits, bits.saturating_add(1));
        }

        for &outputs in &[0usize, 1, 2, 16, 255, 10_000, usize::MAX - 1, usize::MAX] {
            for &base in &[0u128, 1, 10_000_000, u128::MAX / 2, u128::MAX] {
                check_amount_and_min_fee(base, base / 2, outputs, base);
            }
        }
    }

    #[test]
    fn emission_schedule_telescopes_across_halvings() {
        let period = xcr_epoch_kernel::money::HALVING_EPOCHS;
        let mut probe_epochs = vec![0u64, 1, 2, 100, 10_000];
        for k in 1u64..=10 {
            let boundary = k * period;
            probe_epochs.push(boundary - 1);
            probe_epochs.push(boundary);
            probe_epochs.push(boundary + 1);
        }
        probe_epochs.push(525_600 * 1_000); // 1,000 years
        for epoch in probe_epochs {
            check_epoch_emission_and_cap(epoch);
        }
        assert_eq!(issuance_cap(EpochId(0)), epoch_emission(EpochId(0)).bits());
    }
}
