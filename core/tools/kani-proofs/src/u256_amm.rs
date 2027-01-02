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

//! Target 1: `U256` / `U384` (via StableSwap) / AMM `swap_out` (`k_after >= k_before`,
//! `out < reserve_out`, zero panic).

use xcr_contracts::amm_pools::{
    PoolCurve, U256 as AmmU256, pool_swap_out_with_fee_bps_u128, stableswap_invariant_d,
    stableswap_swap_out,
};
use xcr_primitives::U256 as PrimU256;

/// Verifies `AmmU256::div_rem_u128` euclidean identity `q * d + r == a * b` with `r < d`.
pub fn check_u256_mul_div_identity(a: u128, b: u128, denom: u128) {
    let prod = AmmU256::mul_u128(a, b);
    let prim_prod = PrimU256::mul_u128_wide(a, b);
    assert_eq!(prod.hi, prim_prod.hi);
    assert_eq!(prod.lo, prim_prod.lo);

    if denom == 0 {
        assert_eq!(prod.div_rem_u128(0), None);
        assert_eq!(PrimU256::mul_div_floor_saturating(a, b, 0), 0);
        return;
    }

    let sat = PrimU256::mul_div_floor_saturating(a, b, denom);
    if let Some((q, r)) = prod.div_rem_u128(denom) {
        assert!(r < denom);
        assert_eq!(sat, q);
        let qd = AmmU256::mul_u128(q, denom);
        let reconstructed = qd.wrapping_add(AmmU256::from_u128(r));
        assert_eq!(reconstructed, prod);
    } else {
        assert_eq!(sat, u128::MAX);
    }
}

/// Verifies constant-product AMM swap invariants:
/// - `out < reserve_out`
/// - `k_after = (reserve_in + amount_in) * (reserve_out - out) >= reserve_in * reserve_out = k_before`
/// - zero panic for any input combination.
pub fn check_constant_product_swap_invariants(
    reserve_in: u128,
    reserve_out: u128,
    amount_in: u128,
    fee_bps: u16,
) {
    let out = PoolCurve::ConstantProduct.swap_out(reserve_in, reserve_out, amount_in, fee_bps);
    assert_eq!(
        out,
        pool_swap_out_with_fee_bps_u128(reserve_in, reserve_out, amount_in, fee_bps)
    );
    if let Some(amount_out) = out {
        assert!(reserve_in > 0 && reserve_out > 0 && amount_in > 0);
        assert!(fee_bps < 10_000);
        assert!(amount_out < reserve_out);
        let new_in = reserve_in
            .checked_add(amount_in)
            .expect("accepted swap must not overflow reserve_in");
        let new_out = reserve_out - amount_out;
        let k_before = AmmU256::mul_u128(reserve_in, reserve_out);
        let k_after = AmmU256::mul_u128(new_in, new_out);
        assert!(k_after >= k_before);
    }
}

/// Verifies StableSwap (`U384`-backed) invariants: `out < reserve_out`, `D_after >= D_before`,
/// and zero panic.
pub fn check_stableswap_invariants(
    reserve_in: u128,
    reserve_out: u128,
    amount_in: u128,
    amp: u64,
    fee_bps: u16,
) {
    let curve = PoolCurve::StableSwap { amp };
    let out = curve.swap_out(reserve_in, reserve_out, amount_in, fee_bps);
    assert_eq!(
        out,
        stableswap_swap_out(reserve_in, reserve_out, amount_in, amp, fee_bps)
    );
    if let Some(amount_out) = out {
        assert!(amount_out < reserve_out);
        let new_in = reserve_in
            .checked_add(amount_in)
            .expect("accepted stableswap must not overflow reserve_in");
        let new_out = reserve_out - amount_out;
        let d_before = stableswap_invariant_d(reserve_in, reserve_out, amp)
            .expect("D_before must exist when swap succeeded");
        if let Some(d_after) = stableswap_invariant_d(new_in, new_out, amp) {
            assert!(d_after >= d_before);
        }
    }
}

#[cfg(kani)]
mod kani_harnesses {
    use super::*;

    #[kani::proof]
    #[kani::unwind(130)]
    fn prove_u256_mul_div_no_panic_and_exact() {
        let a: u64 = kani::any();
        let b: u64 = kani::any();
        let d: u64 = kani::any();
        check_u256_mul_div_identity(u128::from(a), u128::from(b), u128::from(d));
    }

    #[kani::proof]
    #[kani::unwind(130)]
    fn prove_constant_product_k_monotonic_and_bounded() {
        let reserve_in: u64 = kani::any();
        let reserve_out: u64 = kani::any();
        let amount_in: u64 = kani::any();
        let fee_bps: u16 = kani::any();
        kani::assume(fee_bps <= 10_005);
        check_constant_product_swap_invariants(
            u128::from(reserve_in),
            u128::from(reserve_out),
            u128::from(amount_in),
            fee_bps,
        );
    }

    #[kani::proof]
    #[kani::unwind(70)]
    fn prove_stableswap_u384_bounded_and_invariant_safe() {
        let reserve_in: u32 = kani::any();
        let reserve_out: u32 = kani::any();
        let amount_in: u32 = kani::any();
        let amp: u64 = kani::any();
        let fee_bps: u16 = kani::any();
        kani::assume(reserve_in > 0 && reserve_out > 0 && amount_in > 0);
        kani::assume((1..=1_000).contains(&amp));
        kani::assume(fee_bps < 10_000);
        check_stableswap_invariants(
            u128::from(reserve_in),
            u128::from(reserve_out),
            u128::from(amount_in),
            amp,
            fee_bps,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exhaustive_boundary_u256_mul_div_and_isqrt() {
        let vals: &[u128] = &[
            0,
            1,
            2,
            3,
            7,
            65_535,
            u64::MAX as u128,
            (u64::MAX as u128) + 1,
            1u128 << 96,
            (1u128 << 127) - 1,
            u128::MAX - 1,
            u128::MAX,
        ];
        for &a in vals {
            for &b in vals {
                for &d in vals {
                    check_u256_mul_div_identity(a, b, d);
                }
                let p = AmmU256::mul_u128(a, b);
                let root = p.isqrt_u128();
                assert!(AmmU256::mul_u128(root, root) <= p);
                if root < u128::MAX {
                    assert!(AmmU256::mul_u128(root + 1, root + 1) > p);
                }
            }
        }
    }

    #[test]
    fn exhaustive_boundary_amm_constant_product_and_stableswap() {
        let reserves: &[u128] = &[
            0,
            1,
            2,
            10,
            1_000,
            1_000_000_000_000,
            1u128 << 64,
            1u128 << 90,
            u128::MAX / 2,
            u128::MAX,
        ];
        let fees: &[u16] = &[0, 1, 5, 30, 100, 9_999, 10_000, u16::MAX];
        for &rin in reserves {
            for &rout in reserves {
                for &ain in &[0u128, 1, 5, 1_000, 1_000_000_000_000, u128::MAX] {
                    for &fee in fees {
                        check_constant_product_swap_invariants(rin, rout, ain, fee);
                    }
                }
            }
        }

        let ss_reserves: &[u128] = &[100, 1_000, 100_000, 1_000_000_000_000, 1u128 << 64];
        for &rin in ss_reserves {
            for &rout in ss_reserves {
                for &ain in &[1u128, 10, 500, 50_000] {
                    for &amp in &[0u64, 1, 10, 100, 1_000, 10_000, 10_001] {
                        for &fee in &[0u16, 5, 30, 10_000] {
                            check_stableswap_invariants(rin, rout, ain, amp, fee);
                        }
                    }
                }
            }
        }
    }

    /// Regression proof for the bounded-verification reproducer:
    /// `stableswap_swap_out(100, 100, 50_000, 1, 5)` returns `Some(98)`, leaving reserves
    /// `(50_100, 2)`. With `amm_pools.rs` sorting reserves and computing exact integer roots,
    /// `stableswap_invariant_d(50_100, 2, 1)` converges cleanly to `Some(4_221)`.
    #[test]
    fn stableswap_post_swap_d_convergence_reproducer() {
        let out = stableswap_swap_out(100, 100, 50_000, 1, 5).expect("swap succeeds");
        assert_eq!(out, 98);
        let d_after = stableswap_invariant_d(100 + 50_000, 100 - out, 1);
        assert_eq!(
            d_after,
            Some(4_221),
            "post-swap reserves (50_100, 2) must converge to exact integer root 4_221"
        );
    }
}
