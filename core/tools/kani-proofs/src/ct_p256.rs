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

//! Target 7: `ct_eq_slice` equivalence & `p256::normalize_low_s` / `p256::der_to_raw_rs` bounds.

use xcr_crypto::ct_eq_slice;
use xcr_crypto::p256::{P256_SIGNATURE_BYTES, der_to_raw_rs, normalize_low_s};

/// P-256 curve order `n` (big-endian bytes).
const P256_N_BE: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51,
];

/// `(n - 1) / 2` (maximum canonical low-S scalar, big-endian bytes).
const P256_HALF_N_BE: [u8; 32] = [
    0x7F, 0xFF, 0xFF, 0xFF, 0x80, 0x00, 0x00, 0x00, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xDE, 0x73, 0x7D, 0x56, 0xD3, 0x8B, 0xCF, 0x42, 0x79, 0xDC, 0xE5, 0x61, 0x7E, 0x31, 0x92, 0xA8,
];

/// Verifies `ct_eq_slice(a, b)` matches standard slice equality `a == b`.
pub fn check_ct_eq_equivalence(a: &[u8], b: &[u8]) {
    assert_eq!(ct_eq_slice(a, b), a == b);
    assert_eq!(ct_eq_slice(b, a), a == b);
    assert!(ct_eq_slice(a, a));
}

/// Verifies `normalize_low_s` bounds, range enforcement, and idempotency.
pub fn check_normalize_low_s_bounds(sig: &[u8; P256_SIGNATURE_BYTES]) {
    let r = &sig[..32];
    let s = &sig[32..64];
    let r_valid = r != [0u8; 32] && r < &P256_N_BE[..];
    let s_valid = s != [0u8; 32] && s < &P256_N_BE[..];

    match normalize_low_s(sig) {
        Some(out) => {
            assert!(r_valid && s_valid);
            assert_eq!(&out[..32], r);
            assert_ne!(&out[32..64], &[0u8; 32]);
            assert!(out[32..64] <= P256_HALF_N_BE[..]);
            // Low-S normalization must be strictly idempotent.
            assert_eq!(normalize_low_s(&out), Some(out));
            if s <= &P256_HALF_N_BE[..] {
                assert_eq!(&out[32..64], s);
            }
        }
        None => {
            assert!(!r_valid || !s_valid);
        }
    }
}

/// Verifies `der_to_raw_rs` never panics and outputs non-zero 32-byte `r` and `s` scalars.
pub fn check_der_to_raw_rs_bounds(der: &[u8]) {
    if let Some(raw) = der_to_raw_rs(der) {
        assert!(der.len() >= 8 && der[0] == 0x30);
        assert_eq!(usize::from(der[1]) + 2, der.len());
        assert_ne!(&raw[..32], &[0u8; 32]);
        assert_ne!(&raw[32..64], &[0u8; 32]);
    }
}

#[cfg(kani)]
mod kani_harnesses {
    use super::*;

    #[kani::proof]
    #[kani::unwind(18)]
    fn prove_ct_eq_slice_exact_equivalence() {
        let a: [u8; 16] = kani::any();
        let b: [u8; 16] = kani::any();
        let la: usize = kani::any();
        let lb: usize = kani::any();
        kani::assume(la <= 16 && lb <= 16);
        check_ct_eq_equivalence(&a[..la], &b[..lb]);
    }

    #[kani::proof]
    fn prove_p256_normalize_low_s_bounds_and_idempotent() {
        let sig: [u8; P256_SIGNATURE_BYTES] = kani::any();
        check_normalize_low_s_bounds(&sig);
    }

    #[kani::proof]
    #[kani::unwind(14)]
    fn prove_p256_der_to_raw_rs_no_panic_and_bounds() {
        let raw: [u8; 12] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= raw.len());
        check_der_to_raw_rs_bounds(&raw[..len]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exhaustive_ct_eq_and_p256_boundaries() {
        // ct_eq_slice across equal/differing lengths and single-bit differences at every index.
        let base = [0x5Au8; 64];
        for len in 0..=64 {
            check_ct_eq_equivalence(&base[..len], &base[..len]);
            if len > 0 {
                check_ct_eq_equivalence(&base[..len], &base[..len - 1]);
                for bit_idx in 0..len {
                    let mut mutated = base;
                    mutated[bit_idx] ^= 0x01;
                    check_ct_eq_equivalence(&base[..len], &mutated[..len]);
                }
            }
        }

        // normalize_low_s around 0, 1, HALF_N, HALF_N + 1, N - 1, N, N + 1, MAX.
        let mut half_n_plus_1 = P256_HALF_N_BE;
        half_n_plus_1[31] = half_n_plus_1[31].wrapping_add(1);
        let mut n_minus_1 = P256_N_BE;
        n_minus_1[31] -= 1;
        let mut n_plus_1 = P256_N_BE;
        n_plus_1[31] += 1;

        let scalars: &[[u8; 32]] = &[
            [0u8; 32],
            {
                let mut x = [0u8; 32];
                x[31] = 1;
                x
            },
            P256_HALF_N_BE,
            half_n_plus_1,
            n_minus_1,
            P256_N_BE,
            n_plus_1,
            [0xFFu8; 32],
        ];
        for r in scalars {
            for s in scalars {
                let mut sig = [0u8; 64];
                sig[..32].copy_from_slice(r);
                sig[32..64].copy_from_slice(s);
                check_normalize_low_s_bounds(&sig);
            }
        }

        // Strict DER valid & malformed edge vectors.
        for der in [
            &[][..],
            &[0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01],
            &[0x30, 0x07, 0x02, 0x02, 0x00, 0x80, 0x02, 0x01, 0x01],
            &[0x30, 0x07, 0x02, 0x02, 0x00, 0x7F, 0x02, 0x01, 0x01],
            &[0x30, 0x06, 0x02, 0x01, 0x80, 0x02, 0x01, 0x01],
            &[0x30, 0x81, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01],
            &[0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x01],
            &[0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x00],
        ] {
            check_der_to_raw_rs_bounds(der);
        }
    }
}
