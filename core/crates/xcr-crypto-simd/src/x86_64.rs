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

//! `x86_64` `core::arch` SIMD backends (AVX2/SSE2 ChaCha20, SHA-NI SHA-256, AVX2 Keccak-f\[1600\]).
//!
//! Every exported function in this module is safe to call: non-baseline SIMD paths verify the
//! required CPU features via `std::arch::is_x86_feature_detected!` immediately before invoking
//! any `#[target_feature]` function. SSE2 is guaranteed by the `x86_64` ABI baseline.

use core::arch::x86_64::{
    __m128i, __m256i, _mm_add_epi32, _mm_alignr_epi8, _mm_blend_epi16, _mm_loadu_si128,
    _mm_or_si128, _mm_set_epi64x, _mm_set1_epi32, _mm_setr_epi32, _mm_setzero_si128,
    _mm_sha256msg1_epu32, _mm_sha256msg2_epu32, _mm_sha256rnds2_epu32, _mm_shuffle_epi8,
    _mm_shuffle_epi32, _mm_slli_epi32, _mm_srli_epi32, _mm_storeu_si128, _mm_unpackhi_epi32,
    _mm_unpackhi_epi64, _mm_unpacklo_epi32, _mm_unpacklo_epi64, _mm_xor_si128, _mm256_add_epi32,
    _mm256_andnot_si256, _mm256_castsi256_si128, _mm256_extracti128_si256, _mm256_loadu_si256,
    _mm256_or_si256, _mm256_set1_epi32, _mm256_setr_epi8, _mm256_setr_epi32, _mm256_setr_epi64x,
    _mm256_setzero_si256, _mm256_shuffle_epi8, _mm256_slli_epi32, _mm256_srli_epi32,
    _mm256_storeu_si256, _mm256_unpackhi_epi32, _mm256_unpackhi_epi64, _mm256_unpacklo_epi32,
    _mm256_unpacklo_epi64, _mm256_xor_si256,
};
use core::sync::atomic::{Ordering, compiler_fence};

use xcr_crypto::backend::{CryptoBackend, ScalarBackend};
use xcr_crypto::zeroize::{zeroize_bytes, zeroize_slice};

use crate::{CHACHA20_SIGMA, check_chacha20_counter, read_le_u32};

// ---------------------------------------------------------------------------------------------- //
// ChaCha20-XOR: AVX2 (8-block / 512-byte) and SSE2 (4-block / 256-byte)                          //
// ---------------------------------------------------------------------------------------------- //

/// XORs `data` with the RFC 8439 ChaCha20 keystream using AVX2 8-block parallelism, falling back
/// to SSE2 (4-block) and scalar for the tail. Returns `false` if AVX2 is unsupported.
pub(crate) fn chacha20_xor_avx2(
    key: &[u8; 32],
    counter: u32,
    nonce: &[u8; 12],
    data: &mut [u8],
) -> bool {
    if !std::arch::is_x86_feature_detected!("avx2") {
        return false;
    }
    check_chacha20_counter(counter, data.len());
    // SAFETY: `is_x86_feature_detected!("avx2")` succeeded above.
    unsafe { chacha20_xor_avx2_inner(key, counter, nonce, data) };
    true
}

/// XORs `data` with the RFC 8439 ChaCha20 keystream using baseline SSE2 4-block parallelism,
/// falling back to scalar for the final `< 256` bytes.
pub(crate) fn chacha20_xor_sse2(key: &[u8; 32], counter: u32, nonce: &[u8; 12], data: &mut [u8]) {
    check_chacha20_counter(counter, data.len());
    // SAFETY: SSE2 is part of the baseline `x86_64` target ABI.
    unsafe { chacha20_xor_sse2_inner(key, counter, nonce, data) };
}

#[inline(always)]
fn parse_key_nonce(key: &[u8; 32], nonce: &[u8; 12]) -> ([u32; 8], [u32; 3]) {
    let mut k = [0u32; 8];
    for i in 0..8 {
        k[i] = read_le_u32(&key[i * 4..]);
    }
    let n = [
        read_le_u32(&nonce[0..]),
        read_le_u32(&nonce[4..]),
        read_le_u32(&nonce[8..]),
    ];
    (k, n)
}

#[inline]
#[target_feature(enable = "avx2")]
unsafe fn zeroize_m256i_slice(slice: &mut [__m256i]) {
    let zero = _mm256_setzero_si256();
    for slot in slice.iter_mut() {
        // SAFETY: `slot` is a valid, aligned, mutable reference to `__m256i`.
        unsafe { core::ptr::write_volatile(slot, zero) };
    }
    compiler_fence(Ordering::SeqCst);
}

#[inline]
#[target_feature(enable = "sse2")]
unsafe fn zeroize_m128i_slice(slice: &mut [__m128i]) {
    let zero = _mm_setzero_si128();
    for slot in slice.iter_mut() {
        // SAFETY: `slot` is a valid, aligned, mutable reference to `__m128i`.
        unsafe { core::ptr::write_volatile(slot, zero) };
    }
    compiler_fence(Ordering::SeqCst);
}

#[inline]
#[target_feature(enable = "sse2")]
fn xor_store_16(dst: &mut [u8; 16], keystream: __m128i) {
    let ptr = dst.as_mut_ptr().cast::<__m128i>();
    // SAFETY: `dst` is exactly 16 valid bytes; unaligned load/store require no alignment.
    let plain = unsafe { _mm_loadu_si128(ptr) };
    let out = _mm_xor_si128(plain, keystream);
    // SAFETY: `ptr` points to 16 writable bytes within `dst`.
    unsafe { _mm_storeu_si128(ptr, out) };
}

#[target_feature(enable = "avx2")]
unsafe fn chacha20_xor_avx2_inner(
    key: &[u8; 32],
    mut counter: u32,
    nonce: &[u8; 12],
    data: &mut [u8],
) {
    // Short-circuit before expanding 512 bytes of key material onto the stack for small buffers.
    if data.len() < 512 {
        // SAFETY: SSE2 is a prerequisite of AVX2 and baseline on `x86_64`.
        unsafe { chacha20_xor_sse2_inner(key, counter, nonce, data) };
        return;
    }

    let (mut k, mut n) = parse_key_nonce(key, nonce);

    let rot16 = _mm256_setr_epi8(
        2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13, 2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9,
        14, 15, 12, 13,
    );
    let rot8 = _mm256_setr_epi8(
        3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14, 3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10,
        15, 12, 13, 14,
    );
    let lane_offsets = _mm256_setr_epi32(0, 1, 2, 3, 4, 5, 6, 7);

    let mut init = [
        _mm256_set1_epi32(CHACHA20_SIGMA[0] as i32),
        _mm256_set1_epi32(CHACHA20_SIGMA[1] as i32),
        _mm256_set1_epi32(CHACHA20_SIGMA[2] as i32),
        _mm256_set1_epi32(CHACHA20_SIGMA[3] as i32),
        _mm256_set1_epi32(k[0] as i32),
        _mm256_set1_epi32(k[1] as i32),
        _mm256_set1_epi32(k[2] as i32),
        _mm256_set1_epi32(k[3] as i32),
        _mm256_set1_epi32(k[4] as i32),
        _mm256_set1_epi32(k[5] as i32),
        _mm256_set1_epi32(k[6] as i32),
        _mm256_set1_epi32(k[7] as i32),
        _mm256_set1_epi32(0),
        _mm256_set1_epi32(n[0] as i32),
        _mm256_set1_epi32(n[1] as i32),
        _mm256_set1_epi32(n[2] as i32),
    ];
    zeroize_slice(&mut k);
    zeroize_slice(&mut n);

    macro_rules! qr {
        ($x:expr, $a:expr, $b:expr, $c:expr, $d:expr) => {{
            $x[$a] = _mm256_add_epi32($x[$a], $x[$b]);
            $x[$d] = _mm256_shuffle_epi8(_mm256_xor_si256($x[$d], $x[$a]), rot16);
            $x[$c] = _mm256_add_epi32($x[$c], $x[$d]);
            let t = _mm256_xor_si256($x[$b], $x[$c]);
            $x[$b] = _mm256_or_si256(_mm256_slli_epi32::<12>(t), _mm256_srli_epi32::<20>(t));
            $x[$a] = _mm256_add_epi32($x[$a], $x[$b]);
            $x[$d] = _mm256_shuffle_epi8(_mm256_xor_si256($x[$d], $x[$a]), rot8);
            $x[$c] = _mm256_add_epi32($x[$c], $x[$d]);
            let t = _mm256_xor_si256($x[$b], $x[$c]);
            $x[$b] = _mm256_or_si256(_mm256_slli_epi32::<7>(t), _mm256_srli_epi32::<25>(t));
        }};
    }

    let mut x = [_mm256_setzero_si256(); 16];
    let mut s = [_mm256_setzero_si256(); 4];
    let (chunks, rest) = data.as_chunks_mut::<512>();
    for chunk in chunks {
        init[12] = _mm256_add_epi32(_mm256_set1_epi32(counter as i32), lane_offsets);
        x = init;

        for _ in 0..10 {
            qr!(x, 0, 4, 8, 12);
            qr!(x, 1, 5, 9, 13);
            qr!(x, 2, 6, 10, 14);
            qr!(x, 3, 7, 11, 15);
            qr!(x, 0, 5, 10, 15);
            qr!(x, 1, 6, 11, 12);
            qr!(x, 2, 7, 8, 13);
            qr!(x, 3, 4, 9, 14);
        }

        for i in 0..16 {
            x[i] = _mm256_add_epi32(x[i], init[i]);
        }

        // Transpose each group of 4 words across the 8 blocks and XOR directly into `chunk`.
        let lanes = chunk.as_chunks_mut::<16>().0;
        for g in 0..4 {
            let r0 = x[4 * g];
            let r1 = x[4 * g + 1];
            let r2 = x[4 * g + 2];
            let r3 = x[4 * g + 3];

            let t0 = _mm256_unpacklo_epi32(r0, r1);
            let t1 = _mm256_unpackhi_epi32(r0, r1);
            let t2 = _mm256_unpacklo_epi32(r2, r3);
            let t3 = _mm256_unpackhi_epi32(r2, r3);

            s = [
                _mm256_unpacklo_epi64(t0, t2),
                _mm256_unpackhi_epi64(t0, t2),
                _mm256_unpacklo_epi64(t1, t3),
                _mm256_unpackhi_epi64(t1, t3),
            ];

            for (b, &vec) in s.iter().enumerate() {
                xor_store_16(&mut lanes[b * 4 + g], _mm256_castsi256_si128(vec));
                xor_store_16(
                    &mut lanes[(b + 4) * 4 + g],
                    _mm256_extracti128_si256::<1>(vec),
                );
            }
        }

        // Safe against overflow: `check_chacha20_counter` verified total blocks fit in `u32`,
        // so wrapping can only happen when `rest` is empty after this chunk.
        counter = counter.wrapping_add(8);
    }

    // Wipe stack-spilled key (`init`) and keystream (`x`, `s`) arrays before returning (`14 M-02`).
    // SAFETY: AVX2 is enabled on the enclosing function.
    unsafe {
        zeroize_m256i_slice(&mut s);
        zeroize_m256i_slice(&mut x);
        zeroize_m256i_slice(&mut init);
    }

    if !rest.is_empty() {
        // SAFETY: SSE2 is a prerequisite of AVX2 and baseline on `x86_64`.
        unsafe { chacha20_xor_sse2_inner(key, counter, nonce, rest) };
    }
}

#[target_feature(enable = "sse2")]
unsafe fn chacha20_xor_sse2_inner(
    key: &[u8; 32],
    mut counter: u32,
    nonce: &[u8; 12],
    data: &mut [u8],
) {
    // Short-circuit before expanding 256 bytes of key material onto the stack for small buffers.
    if data.len() < 256 {
        ScalarBackend.chacha20_xor(key, counter, nonce, data);
        return;
    }

    let (mut k, mut n) = parse_key_nonce(key, nonce);
    let lane_offsets = _mm_setr_epi32(0, 1, 2, 3);

    let mut init = [
        _mm_set1_epi32(CHACHA20_SIGMA[0] as i32),
        _mm_set1_epi32(CHACHA20_SIGMA[1] as i32),
        _mm_set1_epi32(CHACHA20_SIGMA[2] as i32),
        _mm_set1_epi32(CHACHA20_SIGMA[3] as i32),
        _mm_set1_epi32(k[0] as i32),
        _mm_set1_epi32(k[1] as i32),
        _mm_set1_epi32(k[2] as i32),
        _mm_set1_epi32(k[3] as i32),
        _mm_set1_epi32(k[4] as i32),
        _mm_set1_epi32(k[5] as i32),
        _mm_set1_epi32(k[6] as i32),
        _mm_set1_epi32(k[7] as i32),
        _mm_set1_epi32(0),
        _mm_set1_epi32(n[0] as i32),
        _mm_set1_epi32(n[1] as i32),
        _mm_set1_epi32(n[2] as i32),
    ];
    zeroize_slice(&mut k);
    zeroize_slice(&mut n);

    macro_rules! qr {
        ($x:expr, $a:expr, $b:expr, $c:expr, $d:expr) => {{
            $x[$a] = _mm_add_epi32($x[$a], $x[$b]);
            let t = _mm_xor_si128($x[$d], $x[$a]);
            $x[$d] = _mm_or_si128(_mm_slli_epi32::<16>(t), _mm_srli_epi32::<16>(t));
            $x[$c] = _mm_add_epi32($x[$c], $x[$d]);
            let t = _mm_xor_si128($x[$b], $x[$c]);
            $x[$b] = _mm_or_si128(_mm_slli_epi32::<12>(t), _mm_srli_epi32::<20>(t));
            $x[$a] = _mm_add_epi32($x[$a], $x[$b]);
            let t = _mm_xor_si128($x[$d], $x[$a]);
            $x[$d] = _mm_or_si128(_mm_slli_epi32::<8>(t), _mm_srli_epi32::<24>(t));
            $x[$c] = _mm_add_epi32($x[$c], $x[$d]);
            let t = _mm_xor_si128($x[$b], $x[$c]);
            $x[$b] = _mm_or_si128(_mm_slli_epi32::<7>(t), _mm_srli_epi32::<25>(t));
        }};
    }

    let mut x = [_mm_setzero_si128(); 16];
    let mut s = [_mm_setzero_si128(); 4];
    let (chunks, rest) = data.as_chunks_mut::<256>();
    for chunk in chunks {
        init[12] = _mm_add_epi32(_mm_set1_epi32(counter as i32), lane_offsets);
        x = init;

        for _ in 0..10 {
            qr!(x, 0, 4, 8, 12);
            qr!(x, 1, 5, 9, 13);
            qr!(x, 2, 6, 10, 14);
            qr!(x, 3, 7, 11, 15);
            qr!(x, 0, 5, 10, 15);
            qr!(x, 1, 6, 11, 12);
            qr!(x, 2, 7, 8, 13);
            qr!(x, 3, 4, 9, 14);
        }

        for i in 0..16 {
            x[i] = _mm_add_epi32(x[i], init[i]);
        }

        let lanes = chunk.as_chunks_mut::<16>().0;
        for g in 0..4 {
            let r0 = x[4 * g];
            let r1 = x[4 * g + 1];
            let r2 = x[4 * g + 2];
            let r3 = x[4 * g + 3];

            let t0 = _mm_unpacklo_epi32(r0, r1);
            let t1 = _mm_unpackhi_epi32(r0, r1);
            let t2 = _mm_unpacklo_epi32(r2, r3);
            let t3 = _mm_unpackhi_epi32(r2, r3);

            s = [
                _mm_unpacklo_epi64(t0, t2),
                _mm_unpackhi_epi64(t0, t2),
                _mm_unpacklo_epi64(t1, t3),
                _mm_unpackhi_epi64(t1, t3),
            ];

            for (b, &vec) in s.iter().enumerate() {
                xor_store_16(&mut lanes[b * 4 + g], vec);
            }
        }

        counter = counter.wrapping_add(4);
    }

    // Wipe stack-spilled key (`init`) and keystream (`x`, `s`) arrays before returning (`14 M-02`).
    // SAFETY: SSE2 is enabled on the enclosing function.
    unsafe {
        zeroize_m128i_slice(&mut s);
        zeroize_m128i_slice(&mut x);
        zeroize_m128i_slice(&mut init);
    }

    if !rest.is_empty() {
        ScalarBackend.chacha20_xor(key, counter, nonce, rest);
    }
}

// ---------------------------------------------------------------------------------------------- //
// SHA-256: Intel SHA-NI (`sha`, `sse4.1`, `ssse3`)                                               //
// ---------------------------------------------------------------------------------------------- //

const SHA256_IV: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

const SHA256_K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

/// Computes RFC 6234 SHA-256 using Intel SHA-NI instructions, or returns `None` if unsupported.
pub(crate) fn sha256_shani(data: &[u8]) -> Option<[u8; 32]> {
    if !(std::arch::is_x86_feature_detected!("sha")
        && std::arch::is_x86_feature_detected!("sse4.1")
        && std::arch::is_x86_feature_detected!("ssse3"))
    {
        return None;
    }
    // SAFETY: `sha`, `sse4.1`, and `ssse3` were all detected above.
    Some(unsafe { sha256_shani_inner(data) })
}

#[target_feature(enable = "sha,sse4.1,ssse3")]
unsafe fn sha256_shani_inner(data: &[u8]) -> [u8; 32] {
    let mut state = SHA256_IV;
    let (blocks, rem) = data.as_chunks::<64>();
    for block in blocks {
        // SAFETY: Target features are enabled on the enclosing function.
        unsafe { sha256_compress_shani(&mut state, block) };
    }

    let mut pad = [0u8; 64];
    pad[..rem.len()].copy_from_slice(rem);
    pad[rem.len()] = 0x80;
    if rem.len() >= 56 {
        // SAFETY: Target features are enabled on the enclosing function.
        unsafe { sha256_compress_shani(&mut state, &pad) };
        pad.fill(0);
    }
    let bit_len = (data.len() as u64).wrapping_mul(8);
    pad[56..64].copy_from_slice(&bit_len.to_be_bytes());
    // SAFETY: Target features are enabled on the enclosing function.
    unsafe { sha256_compress_shani(&mut state, &pad) };

    let mut out = [0u8; 32];
    for (dst, &word) in out.as_chunks_mut::<4>().0.iter_mut().zip(state.iter()) {
        *dst = word.to_be_bytes();
    }
    zeroize_bytes(&mut pad);
    zeroize_slice(&mut state);
    out
}

#[inline]
#[target_feature(enable = "sha,sse4.1,ssse3")]
fn load_k4<const OFFSET: usize>() -> __m128i {
    const {
        assert!(OFFSET + 4 <= SHA256_K.len());
    }
    // SAFETY: `SHA256_K` has 64 `u32` elements and `OFFSET + 4 <= 64` is verified at compile time.
    unsafe { _mm_loadu_si128(SHA256_K.as_ptr().add(OFFSET).cast()) }
}

#[target_feature(enable = "sha,sse4.1,ssse3")]
unsafe fn sha256_compress_shani(state: &mut [u32; 8], block: &[u8; 64]) {
    // SAFETY: `state` has 8 `u32` words (two 16-byte lanes).
    let tmp = unsafe { _mm_loadu_si128(state.as_ptr().cast()) };
    // SAFETY: `state` has 8 `u32` words.
    let state1 = unsafe { _mm_loadu_si128(state.as_ptr().add(4).cast()) };

    // Pack `[A, B, C, D]` and `[E, F, G, H]` into `state0 = [F, E, B, A]`, `state1 = [H, G, D, C]`.
    let tmp = _mm_shuffle_epi32::<0xB1>(tmp);
    let state1 = _mm_shuffle_epi32::<0x1B>(state1);
    let mut state0 = _mm_alignr_epi8::<8>(tmp, state1);
    let mut state1 = _mm_blend_epi16::<0xF0>(state1, tmp);

    let abef_save = state0;
    let cdgh_save = state1;

    let shuf_mask = _mm_set_epi64x(0x0c0d_0e0f_0809_0a0b, 0x0405_0607_0001_0203);

    macro_rules! load_msg {
        ($byte_off:expr) => {{
            // SAFETY: `block` is 64 bytes and `$byte_off` is one of 0, 16, 32, 48.
            let raw = unsafe { _mm_loadu_si128(block.as_ptr().add($byte_off).cast()) };
            _mm_shuffle_epi8(raw, shuf_mask)
        }};
    }

    macro_rules! rounds4 {
        ($msg_vec:expr, $k_off:expr) => {{
            let mut msg = _mm_add_epi32($msg_vec, load_k4::<$k_off>());
            state1 = _mm_sha256rnds2_epu32(state1, state0, msg);
            msg = _mm_shuffle_epi32::<0x0E>(msg);
            state0 = _mm_sha256rnds2_epu32(state0, state1, msg);
        }};
    }

    macro_rules! sched_step {
        ($m_cur:expr, $m_next:expr, $m_prev:expr, $m_tail:expr, $k_off:expr) => {{
            let tmp = _mm_alignr_epi8::<4>($m_cur, $m_prev);
            $m_next = _mm_add_epi32($m_next, tmp);
            $m_next = _mm_sha256msg2_epu32($m_next, $m_cur);
            rounds4!($m_cur, $k_off);
            $m_tail = _mm_sha256msg1_epu32($m_tail, $m_cur);
        }};
    }

    let mut msg0 = load_msg!(0);
    rounds4!(msg0, 0);

    let mut msg1 = load_msg!(16);
    rounds4!(msg1, 4);
    msg0 = _mm_sha256msg1_epu32(msg0, msg1);

    let mut msg2 = load_msg!(32);
    rounds4!(msg2, 8);
    msg1 = _mm_sha256msg1_epu32(msg1, msg2);

    let mut msg3 = load_msg!(48);
    sched_step!(msg3, msg0, msg2, msg2, 12);
    sched_step!(msg0, msg1, msg3, msg3, 16);
    sched_step!(msg1, msg2, msg0, msg0, 20);
    sched_step!(msg2, msg3, msg1, msg1, 24);
    sched_step!(msg3, msg0, msg2, msg2, 28);
    sched_step!(msg0, msg1, msg3, msg3, 32);
    sched_step!(msg1, msg2, msg0, msg0, 36);
    sched_step!(msg2, msg3, msg1, msg1, 40);
    sched_step!(msg3, msg0, msg2, msg2, 44);
    sched_step!(msg0, msg1, msg3, msg3, 48);

    // Rounds 52..55 (compute `msg2` for 56..59).
    let tmp = _mm_alignr_epi8::<4>(msg1, msg0);
    msg2 = _mm_add_epi32(msg2, tmp);
    msg2 = _mm_sha256msg2_epu32(msg2, msg1);
    rounds4!(msg1, 52);

    // Rounds 56..59 (compute `msg3` for 60..63).
    let tmp = _mm_alignr_epi8::<4>(msg2, msg1);
    msg3 = _mm_add_epi32(msg3, tmp);
    msg3 = _mm_sha256msg2_epu32(msg3, msg2);
    rounds4!(msg2, 56);

    // Rounds 60..63.
    rounds4!(msg3, 60);

    state0 = _mm_add_epi32(state0, abef_save);
    state1 = _mm_add_epi32(state1, cdgh_save);

    // Unpack back to `[A, B, C, D]` and `[E, F, G, H]`.
    let tmp = _mm_shuffle_epi32::<0x1B>(state0);
    let state1 = _mm_shuffle_epi32::<0xB1>(state1);
    let out0 = _mm_blend_epi16::<0xF0>(tmp, state1);
    let out1 = _mm_alignr_epi8::<8>(state1, tmp);

    // SAFETY: `state` has 8 writable `u32` words.
    unsafe {
        _mm_storeu_si128(state.as_mut_ptr().cast(), out0);
        _mm_storeu_si128(state.as_mut_ptr().add(4).cast(), out1);
    }
}

// ---------------------------------------------------------------------------------------------- //
// Keccak-f[1600]: AVX2-assisted theta & chi                                                      //
// ---------------------------------------------------------------------------------------------- //

const KECCAK_RC: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

const KECCAK_RHO: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];

const KECCAK_PI: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

/// Applies the 24-round Keccak-f\[1600\] permutation using AVX2 for `theta` and `chi`.
/// Returns `false` if AVX2 is unsupported.
pub(crate) fn keccak_f1600_avx2(state: &mut [u64; 25]) -> bool {
    if !std::arch::is_x86_feature_detected!("avx2") {
        return false;
    }
    // SAFETY: `is_x86_feature_detected!("avx2")` succeeded above.
    unsafe { keccak_f1600_avx2_inner(state) };
    true
}

#[inline]
#[target_feature(enable = "avx2")]
unsafe fn load4_u64(ptr: *const u64) -> __m256i {
    // SAFETY: caller guarantees `ptr` points to at least 4 valid `u64` values.
    unsafe { _mm256_loadu_si256(ptr.cast()) }
}

#[target_feature(enable = "avx2")]
unsafe fn keccak_f1600_avx2_inner(a: &mut [u64; 25]) {
    let mut c = [0u64; 4];
    let mut rows = [_mm256_setzero_si256(); 5];
    for rc in KECCAK_RC {
        // θ: vectorize columns 0..4 across the 5 rows; keep column 4 scalar.
        let base_ptr = a.as_ptr();
        // SAFETY: offsets 0, 5, 10, 15, 20 each have >= 4 `u64` lanes remaining within `a[..25]`.
        let (r0, r1, r2, r3, r4) = unsafe {
            (
                load4_u64(base_ptr),
                load4_u64(base_ptr.add(5)),
                load4_u64(base_ptr.add(10)),
                load4_u64(base_ptr.add(15)),
                load4_u64(base_ptr.add(20)),
            )
        };

        let c_vec = _mm256_xor_si256(
            _mm256_xor_si256(_mm256_xor_si256(r0, r1), _mm256_xor_si256(r2, r3)),
            r4,
        );
        // SAFETY: `c` is a 32-byte stack array.
        unsafe { _mm256_storeu_si256(c.as_mut_ptr().cast(), c_vec) };
        let c4 = a[4] ^ a[9] ^ a[14] ^ a[19] ^ a[24];

        let d_vec = _mm256_setr_epi64x(
            (c4 ^ c[1].rotate_left(1)) as i64,
            (c[0] ^ c[2].rotate_left(1)) as i64,
            (c[1] ^ c[3].rotate_left(1)) as i64,
            (c[2] ^ c4.rotate_left(1)) as i64,
        );
        let d4 = c[3] ^ c[0].rotate_left(1);

        rows = [r0, r1, r2, r3, r4];
        for (y, &row) in rows.iter().enumerate() {
            let off = y * 5;
            // SAFETY: `off + 4 <= 24 < 25`.
            unsafe {
                _mm256_storeu_si256(a.as_mut_ptr().add(off).cast(), _mm256_xor_si256(row, d_vec));
            }
            a[off + 4] ^= d4;
        }

        // ρ and π
        let mut moving = a[1];
        for i in 0..24 {
            let j = KECCAK_PI[i];
            let displaced = a[j];
            a[j] = moving.rotate_left(KECCAK_RHO[i]);
            moving = displaced;
        }

        // χ: `w_x ^ (!w_{(x+1)%5} & w_{(x+2)%5})` vectorized for columns 0..4.
        for y in 0..5 {
            let off = y * 5;
            let w0 = a[off];
            let w1 = a[off + 1];
            let w2 = a[off + 2];
            let w3 = a[off + 3];
            let w4 = a[off + 4];

            // SAFETY: for `y <= 4`, `off + 1 + 4 <= 25`, so both 4-lane loads stay inside `a`.
            let (v0, v1) = unsafe {
                (
                    load4_u64(a.as_ptr().add(off)),
                    load4_u64(a.as_ptr().add(off + 1)),
                )
            };
            let v2 = _mm256_setr_epi64x(w2 as i64, w3 as i64, w4 as i64, w0 as i64);

            let res = _mm256_xor_si256(v0, _mm256_andnot_si256(v1, v2));
            // SAFETY: `off + 4 <= 24 < 25`.
            unsafe { _mm256_storeu_si256(a.as_mut_ptr().add(off).cast(), res) };
            a[off + 4] = w4 ^ (!w0 & w1);
        }

        // ι
        a[0] ^= rc;
    }
    zeroize_slice(&mut c);
    // SAFETY: AVX2 is enabled on the enclosing function.
    unsafe { zeroize_m256i_slice(&mut rows) };
}
