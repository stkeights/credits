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

//! `aarch64` `core::arch` SIMD backend (NEON `uint32x4_t` ChaCha20).
//!
//! SHA-256 and Keccak-f\[1600\] delegate to [`ScalarBackend`] in `lib.rs` so this module stays
//! minimal and relies strictly on stable baseline NEON intrinsics.

use core::arch::aarch64::{
    uint32x4_t, vaddq_u32, vdupq_n_u32, veorq_u8, veorq_u32, vextq_u32, vld1q_u8, vld1q_u32,
    vorrq_u32, vreinterpretq_u8_u32, vshlq_n_u32, vshrq_n_u32, vst1q_u8,
};
use core::sync::atomic::{Ordering, compiler_fence};

use xcr_crypto::backend::{CryptoBackend, ScalarBackend};
use xcr_crypto::zeroize::zeroize_slice;

use crate::{CHACHA20_SIGMA, check_chacha20_counter, read_le_u32};

/// XORs `data` with the RFC 8439 ChaCha20 keystream using NEON 4-lane column/diagonal rounds,
/// falling back to scalar for the final `< 64` bytes. Returns `false` if NEON is unavailable.
pub(crate) fn chacha20_xor_neon(
    key: &[u8; 32],
    counter: u32,
    nonce: &[u8; 12],
    data: &mut [u8],
) -> bool {
    if !std::arch::is_aarch64_feature_detected!("neon") {
        return false;
    }
    check_chacha20_counter(counter, data.len());
    // SAFETY: `is_aarch64_feature_detected!("neon")` succeeded above.
    unsafe { chacha20_xor_neon_inner(key, counter, nonce, data) };
    true
}

#[inline]
#[target_feature(enable = "neon")]
fn qr_neon(a: &mut uint32x4_t, b: &mut uint32x4_t, c: &mut uint32x4_t, d: &mut uint32x4_t) {
    *a = vaddq_u32(*a, *b);
    let t = veorq_u32(*d, *a);
    *d = vorrq_u32(vshlq_n_u32::<16>(t), vshrq_n_u32::<16>(t));

    *c = vaddq_u32(*c, *d);
    let t = veorq_u32(*b, *c);
    *b = vorrq_u32(vshlq_n_u32::<12>(t), vshrq_n_u32::<20>(t));

    *a = vaddq_u32(*a, *b);
    let t = veorq_u32(*d, *a);
    *d = vorrq_u32(vshlq_n_u32::<8>(t), vshrq_n_u32::<24>(t));

    *c = vaddq_u32(*c, *d);
    let t = veorq_u32(*b, *c);
    *b = vorrq_u32(vshlq_n_u32::<7>(t), vshrq_n_u32::<25>(t));
}

#[inline]
#[target_feature(enable = "neon")]
unsafe fn zeroize_uint32x4_slice(slice: &mut [uint32x4_t]) {
    let zero = vdupq_n_u32(0);
    for slot in slice.iter_mut() {
        // SAFETY: `slot` is a valid, aligned, mutable reference to `uint32x4_t`.
        unsafe { core::ptr::write_volatile(slot, zero) };
    }
    compiler_fence(Ordering::SeqCst);
}

#[inline]
#[target_feature(enable = "neon")]
fn xor_store_16(dst: &mut [u8; 16], row: uint32x4_t) {
    let ptr = dst.as_mut_ptr();
    // SAFETY: `dst` is exactly 16 valid bytes.
    let plain = unsafe { vld1q_u8(ptr) };
    let out = veorq_u8(plain, vreinterpretq_u8_u32(row));
    // SAFETY: `ptr` points to 16 writable bytes within `dst`.
    unsafe { vst1q_u8(ptr, out) };
}

#[target_feature(enable = "neon")]
unsafe fn chacha20_xor_neon_inner(
    key: &[u8; 32],
    mut counter: u32,
    nonce: &[u8; 12],
    data: &mut [u8],
) {
    // Short-circuit before expanding key material onto the stack for sub-block buffers.
    if data.len() < 64 {
        ScalarBackend.chacha20_xor(key, counter, nonce, data);
        return;
    }

    let mut init_words = [0u32; 16];
    init_words[..4].copy_from_slice(&CHACHA20_SIGMA);
    for i in 0..8 {
        init_words[4 + i] = read_le_u32(&key[i * 4..]);
    }
    init_words[12] = counter;
    for i in 0..3 {
        init_words[13 + i] = read_le_u32(&nonce[i * 4..]);
    }

    // SAFETY: `init_words` has 16 `u32` elements (four 4-lane rows).
    let mut init_rows = unsafe {
        [
            vld1q_u32(init_words.as_ptr()),
            vld1q_u32(init_words.as_ptr().add(4)),
            vld1q_u32(init_words.as_ptr().add(8)),
            vdupq_n_u32(0),
        ]
    };
    let mut row3_words = [
        init_words[12],
        init_words[13],
        init_words[14],
        init_words[15],
    ];
    zeroize_slice(&mut init_words);

    let mut r = [vdupq_n_u32(0); 4];
    let (chunks, rest) = data.as_chunks_mut::<64>();
    for chunk in chunks {
        row3_words[0] = counter;
        // SAFETY: `row3_words` has 4 `u32` elements.
        init_rows[3] = unsafe { vld1q_u32(row3_words.as_ptr()) };

        r = init_rows;

        for _ in 0..10 {
            let [mut r0, mut r1, mut r2, mut r3] = r;
            qr_neon(&mut r0, &mut r1, &mut r2, &mut r3);
            r1 = vextq_u32::<1>(r1, r1);
            r2 = vextq_u32::<2>(r2, r2);
            r3 = vextq_u32::<3>(r3, r3);

            qr_neon(&mut r0, &mut r1, &mut r2, &mut r3);
            r1 = vextq_u32::<3>(r1, r1);
            r2 = vextq_u32::<2>(r2, r2);
            r3 = vextq_u32::<1>(r3, r3);
            r = [r0, r1, r2, r3];
        }

        let lanes = chunk.as_chunks_mut::<16>().0;
        xor_store_16(&mut lanes[0], vaddq_u32(r[0], init_rows[0]));
        xor_store_16(&mut lanes[1], vaddq_u32(r[1], init_rows[1]));
        xor_store_16(&mut lanes[2], vaddq_u32(r[2], init_rows[2]));
        xor_store_16(&mut lanes[3], vaddq_u32(r[3], init_rows[3]));

        counter = counter.wrapping_add(1);
    }

    // Wipe key/keystream NEON arrays before delegating to scalar tail or returning (`14 M-02`).
    // SAFETY: NEON is enabled on the enclosing function.
    unsafe {
        zeroize_uint32x4_slice(&mut r);
        zeroize_uint32x4_slice(&mut init_rows);
    }
    zeroize_slice(&mut row3_words);

    if !rest.is_empty() {
        ScalarBackend.chacha20_xor(key, counter, nonce, rest);
    }
}
