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

//! Target 5: Goldilocks `Fp` (`p = 2^64 - 2^32 + 1`) & Mersenne-31 `M31` (`p = 2^31 - 1`)
//! prime-field arithmetic (`< p`, exactness vs `u128` modular arithmetic, additive &
//! multiplicative inverses).

use xcr_stark::field::{Fp, P as P_GOLDILOCKS};
use xcr_stark::m31_suite::{M31, P_M31};

/// Verifies Goldilocks `Fp` canonical reduction and exactness vs `u128` arithmetic mod `P`.
pub fn check_fp_exact(raw_a: u64, raw_b: u64) {
    let p = u128::from(P_GOLDILOCKS);
    let a = Fp::new(raw_a);
    let b = Fp::new(raw_b);
    assert!(a.value() < P_GOLDILOCKS);
    assert!(b.value() < P_GOLDILOCKS);
    assert_eq!(u128::from(a.value()), u128::from(raw_a) % p);
    assert_eq!(u128::from(b.value()), u128::from(raw_b) % p);

    assert_eq!(Fp::from_canonical(raw_a).is_some(), raw_a < P_GOLDILOCKS);

    let av = u128::from(a.value());
    let bv = u128::from(b.value());

    let sum = a + b;
    assert!(sum.value() < P_GOLDILOCKS);
    assert_eq!(u128::from(sum.value()), (av + bv) % p);

    let diff = a - b;
    assert!(diff.value() < P_GOLDILOCKS);
    assert_eq!(u128::from(diff.value()), (av + p - bv) % p);

    let prod = a * b;
    assert!(prod.value() < P_GOLDILOCKS);
    assert_eq!(u128::from(prod.value()), (av * bv) % p);

    let neg = -a;
    assert!(neg.value() < P_GOLDILOCKS);
    assert_eq!(a + neg, Fp::ZERO);
}

/// Verifies Mersenne-31 `M31` canonical reduction and exactness vs `u128` arithmetic mod `P_M31`.
pub fn check_m31_exact(raw_a: u32, raw_b: u32, wide_c: u64) {
    let p = u128::from(P_M31);
    let a = M31::new(raw_a);
    let b = M31::new(raw_b);
    let c = M31::from_u64(wide_c);
    assert!(a.value() < P_M31);
    assert!(b.value() < P_M31);
    assert!(c.value() < P_M31);
    assert_eq!(u128::from(a.value()), u128::from(raw_a) % p);
    assert_eq!(u128::from(b.value()), u128::from(raw_b) % p);
    assert_eq!(u128::from(c.value()), u128::from(wide_c) % p);
    assert_eq!(M31::from_canonical(raw_a).is_some(), raw_a < P_M31);

    let av = u128::from(a.value());
    let bv = u128::from(b.value());

    let sum = a + b;
    assert!(sum.value() < P_M31);
    assert_eq!(u128::from(sum.value()), (av + bv) % p);

    let diff = a - b;
    assert!(diff.value() < P_M31);
    assert_eq!(u128::from(diff.value()), (av + p - bv) % p);

    let prod = a * b;
    assert!(prod.value() < P_M31);
    assert_eq!(u128::from(prod.value()), (av * bv) % p);

    let neg = -a;
    assert!(neg.value() < P_M31);
    assert_eq!(a + neg, M31::ZERO);
}

#[cfg(kani)]
mod kani_harnesses {
    use super::*;

    #[kani::proof]
    fn prove_goldilocks_fp_exact_mod_p() {
        let a: u64 = kani::any();
        let b: u64 = kani::any();
        check_fp_exact(a, b);
    }

    #[kani::proof]
    fn prove_m31_exact_mod_p() {
        let a: u32 = kani::any();
        let b: u32 = kani::any();
        let c: u64 = kani::any();
        check_m31_exact(a, b, c);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exhaustive_boundary_fp_and_m31() {
        let fp_vals: &[u64] = &[
            0,
            1,
            2,
            7,
            0xFFFF_FFFF,
            0x1_0000_0000,
            P_GOLDILOCKS / 2,
            P_GOLDILOCKS - 2,
            P_GOLDILOCKS - 1,
            P_GOLDILOCKS,
            P_GOLDILOCKS + 1,
            u64::MAX - 1,
            u64::MAX,
        ];
        for &a in fp_vals {
            for &b in fp_vals {
                check_fp_exact(a, b);
            }
            let fa = Fp::new(a);
            if fa != Fp::ZERO {
                assert_eq!(fa * fa.inverse(), Fp::ONE);
            }
        }

        let m31_vals: &[u32] = &[
            0,
            1,
            2,
            3,
            1 << 15,
            (1 << 30) - 1,
            1 << 30,
            P_M31 - 2,
            P_M31 - 1,
            P_M31,
            P_M31 + 1,
            u32::MAX - 1,
            u32::MAX,
        ];
        let wide_vals: &[u64] = &[
            0,
            1,
            P_M31 as u64,
            (P_M31 as u64) * (P_M31 as u64),
            u64::MAX - 1,
            u64::MAX,
        ];
        for &a in m31_vals {
            for &b in m31_vals {
                for &w in wide_vals {
                    check_m31_exact(a, b, w);
                }
            }
            let ma = M31::new(a);
            if ma != M31::ZERO {
                assert_eq!(ma * ma.inverse_const(), M31::ONE);
            }
        }
    }
}
