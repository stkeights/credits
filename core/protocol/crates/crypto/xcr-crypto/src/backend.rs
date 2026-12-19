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

//! Pluggable cryptographic backend abstraction (`Q-05`).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[SAFE-LOCAL]`: Local backend trait and dispatch only; safe to add hardware or SIMD backends
//!   provided outputs remain bit-identical to the canonical pure-Rust reference implementations.
//!
//! [`CryptoBackend`] isolates low-level symmetric and sponge primitives behind a narrow,
//! `Send + Sync` trait so optional hardware-accelerated or vectorized backends can be swapped in
//! outside consensus while [`ScalarBackend`] remains the canonical, `#![forbid(unsafe_code)]`,
//! constant-time pure-Rust reference implementation.

#![forbid(unsafe_code)]

use crate::chacha20poly1305;
use crate::keccak;
use crate::sha256;

/// Trait abstracting core symmetric hash, permutation, and stream-cipher primitives (`Q-05`).
pub trait CryptoBackend: Send + Sync {
    /// Computes RFC 6234 SHA-256 over `data`.
    fn sha256(&self, data: &[u8]) -> [u8; 32];

    /// Computes FIPS 202 SHA3-256 over `data`.
    fn sha3_256(&self, data: &[u8]) -> [u8; 32];

    /// Computes FIPS 202 SHA3-384 over `data`.
    fn sha3_384(&self, data: &[u8]) -> [u8; 48];

    /// Applies the 24-round Keccak-f\[1600\] permutation to `state` in place.
    fn keccak_f1600(&self, state: &mut [u64; 25]);

    /// XORs `data` in place with the RFC 8439 ChaCha20 keystream starting at `counter`.
    fn chacha20_xor(&self, key: &[u8; 32], counter: u32, nonce: &[u8; 12], data: &mut [u8]);
}

/// Canonical pure-scalar, `#![forbid(unsafe_code)]` [`CryptoBackend`] backed by `xcr-crypto`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ScalarBackend;

impl CryptoBackend for ScalarBackend {
    #[inline]
    fn sha256(&self, data: &[u8]) -> [u8; 32] {
        sha256::sha256(data)
    }

    #[inline]
    fn sha3_256(&self, data: &[u8]) -> [u8; 32] {
        keccak::sha3_256(data)
    }

    #[inline]
    fn sha3_384(&self, data: &[u8]) -> [u8; 48] {
        keccak::sha3_384(data)
    }

    #[inline]
    fn keccak_f1600(&self, state: &mut [u64; 25]) {
        keccak::keccak_f1600(state);
    }

    #[inline]
    fn chacha20_xor(&self, key: &[u8; 32], counter: u32, nonce: &[u8; 12], data: &mut [u8]) {
        chacha20poly1305::chacha20_xor(key, counter, nonce, data);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scalar_backend_matches_free_functions() {
        let b: &dyn CryptoBackend = &ScalarBackend;
        let msg = b"xcr-crypto-backend-test";
        assert_eq!(b.sha256(msg), sha256::sha256(msg));
        assert_eq!(b.sha3_256(msg), keccak::sha3_256(msg));
        assert_eq!(b.sha3_384(msg), keccak::sha3_384(msg));

        let mut s1 = [0u64; 25];
        s1[0] = 0x0123_4567_89ab_cdef;
        let mut s2 = s1;
        b.keccak_f1600(&mut s1);
        keccak::keccak_f1600(&mut s2);
        assert_eq!(s1, s2);

        let key = [0x11u8; 32];
        let nonce = [0x22u8; 12];
        let mut d1 = *msg;
        let mut d2 = *msg;
        b.chacha20_xor(&key, 1, &nonce, &mut d1);
        chacha20poly1305::chacha20_xor(&key, 1, &nonce, &mut d2);
        assert_eq!(d1, d2);
        assert_ne!(&d1, msg);
        b.chacha20_xor(&key, 1, &nonce, &mut d1);
        assert_eq!(&d1, msg);
    }
}
