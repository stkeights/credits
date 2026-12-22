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

#![warn(clippy::undocumented_unsafe_blocks)]

//! Zero-dependency, `core::arch` SIMD-accelerated [`CryptoBackend`] implementation (`Q-05`).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: Output bytes must stay bit-for-bit identical to `ScalarBackend`;
//!   any hash or keystream divergence forks Mainnet consensus and breaks signatures.
//! - `[SAFE-LOCAL]`: Internal SIMD instruction selection and runtime CPU dispatch may be
//!   optimized locally while preserving exact bit-for-bit parity with `ScalarBackend`;
//!   process-wide backend registration via [`install_simd_backend`] / [`SimdBackend::install`]
//!   is gated by [`xcr_crypto::verify_backend_bit_exact`] (through
//!   [`xcr_crypto::register_verified_crypto_backend`]), refusing installation on any divergence.
//!
//! [`SimdBackend`] detects available hardware acceleration at runtime via `std::arch` and
//! dispatches to specialized vector routines while staying bit-for-bit identical to
//! [`ScalarBackend`]:
//!
//! - **`x86_64`:** AVX2 8-block (512-byte) ChaCha20 with SSE2 4-block (256-byte) and scalar tails,
//!   Intel SHA-NI SHA-256 compression, and AVX2-assisted Keccak-f\[1600\] (`theta` / `chi`).
//! - **`aarch64`:** NEON `uint32x4_t` ChaCha20 with scalar tail; SHA-256 and Keccak-f\[1600\]
//!   delegate to [`ScalarBackend`].
//! - **Other targets / [`SimdBackend::scalar`]:** pure-scalar [`ScalarBackend`].
//!
//! `unsafe` code is denied crate-wide in `Cargo.toml` and scoped exclusively to the two
//! architecture-gated intrinsic modules (`x86_64` and `aarch64`).

use std::sync::OnceLock;

use xcr_crypto::backend::{
    BackendParityError, CryptoBackend, ScalarBackend, register_verified_crypto_backend,
    verify_backend_bit_exact,
};
use xcr_crypto::zeroize::zeroize_slice;

#[cfg(target_arch = "x86_64")]
#[allow(unsafe_code)]
mod x86_64;

#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
#[allow(unsafe_code)]
mod aarch64;

/// ChaCha20 constant words `"expand 32-byte k"` (RFC 8439 §2.3).
#[cfg(any(
    target_arch = "x86_64",
    all(target_arch = "aarch64", target_endian = "little")
))]
pub(crate) const CHACHA20_SIGMA: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

/// Returns `true` iff `len` bytes starting at RFC 8439 32-bit block `counter` fit without
/// overflowing `u32::MAX`, computed in `u64` so 32-bit targets (`wasm32`, `armv7`, `i686`) never
/// overflow `usize` when `counter == 0` (`14 H-04`).
#[inline]
pub(crate) const fn chacha20_counter_fits(counter: u32, len: u64) -> bool {
    let blocks = len.div_ceil(64);
    blocks <= (u32::MAX - counter) as u64 + 1
}

/// Matches [`ScalarBackend::chacha20_xor`]'s overflow check (RFC 8439 32-bit block counter).
#[inline]
pub(crate) fn check_chacha20_counter(counter: u32, len: usize) {
    let len_u64 = u64::try_from(len).unwrap_or(u64::MAX);
    assert!(
        chacha20_counter_fits(counter, len_u64),
        "ChaCha20 block counter overflow"
    );
}

/// Reads a little-endian `u32` starting at `bytes[0..4]`.
#[cfg(any(
    target_arch = "x86_64",
    all(target_arch = "aarch64", target_endian = "little")
))]
#[inline(always)]
pub(crate) fn read_le_u32(bytes: &[u8]) -> u32 {
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

/// One-shot FIPS 202 SHA-3 sponge using `permute` as Keccak-f\[1600\].
#[inline]
fn sha3_sponge<const RATE: usize, const OUT: usize>(
    data: &[u8],
    permute: impl Fn(&mut [u64; 25]),
) -> [u8; OUT] {
    let mut state = [0u64; 25];
    let (blocks, rem) = data.as_chunks::<RATE>();
    for block in blocks {
        for (lane, chunk) in state.iter_mut().zip(block.as_chunks::<8>().0) {
            *lane ^= u64::from_le_bytes(*chunk);
        }
        permute(&mut state);
    }
    for (i, &b) in rem.iter().enumerate() {
        state[i / 8] ^= u64::from(b) << (8 * (i % 8));
    }
    // SHA-3 domain suffix `01` + pad10*1 first bit (`0x06`) and final bit (`0x80`).
    state[rem.len() / 8] ^= 0x06u64 << (8 * (rem.len() % 8));
    state[(RATE - 1) / 8] ^= 0x80u64 << (8 * ((RATE - 1) % 8));
    permute(&mut state);

    let mut out = [0u8; OUT];
    for (i, b) in out.iter_mut().enumerate() {
        *b = (state[i / 8] >> (8 * (i % 8))) as u8;
    }
    zeroize_slice(&mut state);
    out
}

/// Runtime-detected CPU SIMD feature flags.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SimdCapabilities {
    /// x86/x86_64 SHA Extensions (`SHA-NI`).
    pub sha_ni: bool,
    /// x86/x86_64 SSE4.1.
    pub sse41: bool,
    /// x86/x86_64 SSSE3.
    pub ssse3: bool,
    /// x86/x86_64 AVX2.
    pub avx2: bool,
    /// AArch64 Advanced SIMD (`NEON`).
    pub neon: bool,
    /// AArch64 SHA-256 cryptographic extensions.
    pub sha2_neon: bool,
}

impl SimdCapabilities {
    /// Probes the current CPU for supported SIMD instruction sets.
    pub fn detect() -> Self {
        #[cfg(target_arch = "x86_64")]
        {
            Self {
                sha_ni: std::arch::is_x86_feature_detected!("sha"),
                sse41: std::arch::is_x86_feature_detected!("sse4.1"),
                ssse3: std::arch::is_x86_feature_detected!("ssse3"),
                avx2: std::arch::is_x86_feature_detected!("avx2"),
                neon: false,
                sha2_neon: false,
            }
        }
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        {
            Self {
                sha_ni: false,
                sse41: false,
                ssse3: false,
                avx2: false,
                neon: std::arch::is_aarch64_feature_detected!("neon"),
                sha2_neon: std::arch::is_aarch64_feature_detected!("sha2"),
            }
        }
        #[cfg(not(any(
            target_arch = "x86_64",
            all(target_arch = "aarch64", target_endian = "little")
        )))]
        {
            Self::default()
        }
    }
}

/// Process-static detected [`SimdBackend`] registered via [`SimdBackend::install`].
static DETECTED_SIMD_BACKEND: OnceLock<SimdBackend> = OnceLock::new();

/// SIMD-accelerated [`CryptoBackend`] with runtime feature detection and scalar fallback.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SimdBackend {
    caps: SimdCapabilities,
    force_scalar: bool,
}

impl Default for SimdBackend {
    fn default() -> Self {
        Self::detect()
    }
}

impl SimdBackend {
    /// Creates a backend configured with the host CPU's detected SIMD features.
    pub fn detect() -> Self {
        Self {
            caps: SimdCapabilities::detect(),
            force_scalar: false,
        }
    }

    /// Creates a backend that bypasses all SIMD paths and delegates to [`ScalarBackend`].
    pub const fn scalar() -> Self {
        Self {
            caps: SimdCapabilities {
                sha_ni: false,
                sse41: false,
                ssse3: false,
                avx2: false,
                neon: false,
                sha2_neon: false,
            },
            force_scalar: true,
        }
    }

    /// Verifies that this backend produces bit-for-bit identical outputs to [`ScalarBackend`]
    /// across every [`CryptoBackend`] primitive via [`xcr_crypto::verify_backend_bit_exact`].
    pub fn verify_bit_exact(&self) -> Result<(), BackendParityError> {
        verify_backend_bit_exact(self)
    }

    /// Detects host CPU SIMD capabilities, verifies bit-exact parity against [`ScalarBackend`],
    /// and registers the backend process-wide via [`xcr_crypto::register_verified_crypto_backend`].
    pub fn install() -> Result<&'static Self, BackendParityError> {
        let backend = DETECTED_SIMD_BACKEND.get_or_init(Self::detect);
        register_verified_crypto_backend(backend)?;
        Ok(backend)
    }

    /// Returns the CPU capabilities recorded when this backend was constructed.
    pub const fn capabilities(&self) -> SimdCapabilities {
        self.caps
    }

    /// Returns a short, static label identifying the active dispatch tier.
    pub const fn active_backend_name(&self) -> &'static str {
        if self.force_scalar {
            return "scalar";
        }
        #[cfg(target_arch = "x86_64")]
        {
            let has_shani = self.caps.sha_ni && self.caps.sse41 && self.caps.ssse3;
            match (self.caps.avx2, has_shani) {
                (true, true) => "x86_64-avx2-shani",
                (true, false) => "x86_64-avx2",
                (false, true) => "x86_64-sse2-shani",
                (false, false) => "x86_64-sse2",
            }
        }
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        {
            if self.caps.neon {
                "aarch64-neon"
            } else {
                "scalar"
            }
        }
        #[cfg(not(any(
            target_arch = "x86_64",
            all(target_arch = "aarch64", target_endian = "little")
        )))]
        {
            "scalar"
        }
    }
}

impl CryptoBackend for SimdBackend {
    fn sha256(&self, data: &[u8]) -> [u8; 32] {
        #[cfg(target_arch = "x86_64")]
        if !self.force_scalar
            && self.caps.sha_ni
            && self.caps.sse41
            && self.caps.ssse3
            && let Some(digest) = x86_64::sha256_shani(data)
        {
            return digest;
        }
        ScalarBackend.sha256(data)
    }

    fn sha3_256(&self, data: &[u8]) -> [u8; 32] {
        sha3_sponge::<136, 32>(data, |s| self.keccak_f1600(s))
    }

    fn sha3_384(&self, data: &[u8]) -> [u8; 48] {
        sha3_sponge::<104, 48>(data, |s| self.keccak_f1600(s))
    }

    fn keccak_f1600(&self, state: &mut [u64; 25]) {
        #[cfg(target_arch = "x86_64")]
        if !self.force_scalar && self.caps.avx2 && x86_64::keccak_f1600_avx2(state) {
            return;
        }
        ScalarBackend.keccak_f1600(state);
    }

    fn chacha20_xor(&self, key: &[u8; 32], counter: u32, nonce: &[u8; 12], data: &mut [u8]) {
        check_chacha20_counter(counter, data.len());
        if data.is_empty() {
            return;
        }
        if !self.force_scalar {
            #[cfg(target_arch = "x86_64")]
            {
                if self.caps.avx2 && x86_64::chacha20_xor_avx2(key, counter, nonce, data) {
                    return;
                }
                x86_64::chacha20_xor_sse2(key, counter, nonce, data);
                return;
            }
            #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
            if self.caps.neon && aarch64::chacha20_xor_neon(key, counter, nonce, data) {
                return;
            }
        }
        ScalarBackend.chacha20_xor(key, counter, nonce, data);
    }
}

/// Detects, bit-exact-verifies, and registers the process-wide [`SimdBackend`] via
/// [`xcr_crypto::register_verified_crypto_backend`].
pub fn install_simd_backend() -> Result<&'static SimdBackend, BackendParityError> {
    SimdBackend::install()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::Path;

    const BOUNDARY_LENS: &[usize] = &[
        0, 1, 55, 56, 63, 64, 65, 103, 104, 105, 127, 128, 135, 136, 137, 255, 256, 257, 511, 512,
        513, 1024, 4097,
    ];

    struct XorShift64(u64);

    impl XorShift64 {
        fn new(seed: u64) -> Self {
            Self(seed)
        }

        fn next_u64(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }

        fn fill_bytes(&mut self, buf: &mut [u8]) {
            for b in buf {
                *b = self.next_u64() as u8;
            }
        }
    }

    fn assert_backend_matches_scalar(backend: &SimdBackend, label: &str) {
        let scalar = ScalarBackend;
        let mut rng = XorShift64::new(0x5843_525f_5349_4d44);

        for &len in BOUNDARY_LENS {
            let mut data = vec![0u8; len];
            rng.fill_bytes(&mut data);

            assert_eq!(
                backend.sha256(&data),
                scalar.sha256(&data),
                "{label}: sha256 mismatch at len {len}"
            );
            assert_eq!(
                backend.sha3_256(&data),
                scalar.sha3_256(&data),
                "{label}: sha3_256 mismatch at len {len}"
            );
            assert_eq!(
                backend.sha3_384(&data),
                scalar.sha3_384(&data),
                "{label}: sha3_384 mismatch at len {len}"
            );

            let mut key = [0u8; 32];
            let mut nonce = [0u8; 12];
            rng.fill_bytes(&mut key);
            rng.fill_bytes(&mut nonce);
            let counter = (rng.next_u64() as u32) & 0x7fff_ffff;

            let mut actual = data.clone();
            let mut expected = data.clone();
            backend.chacha20_xor(&key, counter, &nonce, &mut actual);
            scalar.chacha20_xor(&key, counter, &nonce, &mut expected);
            assert_eq!(
                actual, expected,
                "{label}: chacha20_xor mismatch at len {len} counter {counter}"
            );

            // Round-trip decryption.
            backend.chacha20_xor(&key, counter, &nonce, &mut actual);
            assert_eq!(actual, data, "{label}: chacha20 round-trip at len {len}");

            // All-zero and all-0xFF payloads.
            for fill in [0x00u8, 0xffu8] {
                let mut a = vec![fill; len];
                let mut e = vec![fill; len];
                assert_eq!(backend.sha256(&a), scalar.sha256(&a));
                assert_eq!(backend.sha3_256(&a), scalar.sha3_256(&a));
                assert_eq!(backend.sha3_384(&a), scalar.sha3_384(&a));
                backend.chacha20_xor(&[fill; 32], 0, &[fill; 12], &mut a);
                scalar.chacha20_xor(&[fill; 32], 0, &[fill; 12], &mut e);
                assert_eq!(a, e, "{label}: chacha20 fill {fill:#x} len {len}");
            }
        }

        // Keccak-f[1600] edge states.
        for mut state in [[0u64; 25], [u64::MAX; 25], [0x5555_aaaa_3333_cccc; 25]] {
            let mut expected = state;
            backend.keccak_f1600(&mut state);
            scalar.keccak_f1600(&mut expected);
            assert_eq!(state, expected, "{label}: keccak_f1600 edge state");
        }

        // 128 deterministic PRNG cases across varied lengths and counters.
        for case in 0..128usize {
            let len = (rng.next_u64() as usize) % 2048;
            let mut data = vec![0u8; len];
            rng.fill_bytes(&mut data);

            assert_eq!(
                backend.sha256(&data),
                scalar.sha256(&data),
                "{label}: prng sha256 case {case} len {len}"
            );
            assert_eq!(
                backend.sha3_256(&data),
                scalar.sha3_256(&data),
                "{label}: prng sha3_256 case {case} len {len}"
            );
            assert_eq!(
                backend.sha3_384(&data),
                scalar.sha3_384(&data),
                "{label}: prng sha3_384 case {case} len {len}"
            );

            let mut key = [0u8; 32];
            let mut nonce = [0u8; 12];
            rng.fill_bytes(&mut key);
            rng.fill_bytes(&mut nonce);
            let blocks = len.div_ceil(64) as u32;
            let max_ctr = u32::MAX - blocks.saturating_sub(1);
            let counter = if max_ctr == u32::MAX {
                rng.next_u64() as u32
            } else {
                (rng.next_u64() as u32) % (max_ctr + 1)
            };

            let mut actual = data.clone();
            let mut expected = data;
            backend.chacha20_xor(&key, counter, &nonce, &mut actual);
            scalar.chacha20_xor(&key, counter, &nonce, &mut expected);
            assert_eq!(
                actual, expected,
                "{label}: prng chacha20 case {case} len {len} counter {counter}"
            );

            let mut state = [0u64; 25];
            for lane in &mut state {
                *lane = rng.next_u64();
            }
            let mut expected_state = state;
            backend.keccak_f1600(&mut state);
            scalar.keccak_f1600(&mut expected_state);
            assert_eq!(
                state, expected_state,
                "{label}: prng keccak_f1600 case {case}"
            );
        }

        // Counters near u32::MAX (exact maximum permitted blocks without overflow).
        let key = [0x3cu8; 32];
        let nonce = [0xa5u8; 12];
        for (counter, len) in [
            (u32::MAX, 0usize),
            (u32::MAX, 1),
            (u32::MAX, 64),
            (u32::MAX - 3, 256),
            (u32::MAX - 7, 512),
            (u32::MAX - 8, 576),
            (u32::MAX - 11, 768),
            (u32::MAX - 12, 800),
        ] {
            let mut actual = vec![0x77u8; len];
            let mut expected = actual.clone();
            backend.chacha20_xor(&key, counter, &nonce, &mut actual);
            scalar.chacha20_xor(&key, counter, &nonce, &mut expected);
            assert_eq!(
                actual, expected,
                "{label}: near-max counter {counter:#x} len {len}"
            );
        }
    }

    #[test]
    fn detected_and_scalar_backends_match_reference() {
        let detected = SimdBackend::detect();
        assert_eq!(detected, SimdBackend::default());
        assert!(!detected.active_backend_name().is_empty());
        assert_backend_matches_scalar(&detected, detected.active_backend_name());

        let scalar = SimdBackend::scalar();
        assert_eq!(scalar.active_backend_name(), "scalar");
        assert_eq!(scalar.capabilities(), SimdCapabilities::default());
        assert_backend_matches_scalar(&scalar, "scalar");

        // Verify trait object compatibility and Send + Sync + Clone + Copy + Debug + Default.
        fn assert_bounds<T: CryptoBackend + Clone + Copy + std::fmt::Debug + Default>() {}
        assert_bounds::<SimdBackend>();
        let dyn_backend: &dyn CryptoBackend = &detected;
        assert_eq!(dyn_backend.sha256(b"xcr"), ScalarBackend.sha256(b"xcr"));
    }

    #[test]
    fn verified_simd_backend_passes_parity_gate_and_registers_cleanly() {
        let detected = SimdBackend::detect();
        assert_eq!(xcr_crypto::verify_backend_bit_exact(&detected), Ok(()));
        assert_eq!(detected.verify_bit_exact(), Ok(()));
        assert_eq!(
            xcr_crypto::verify_backend_bit_exact(&SimdBackend::scalar()),
            Ok(())
        );

        let installed = install_simd_backend().expect("verified SIMD backend must install cleanly");
        assert_eq!(*installed, detected);
        assert_eq!(
            SimdBackend::install(),
            Err(BackendParityError::AlreadyRegistered)
        );

        let active = xcr_crypto::active_crypto_backend();
        assert_eq!(xcr_crypto::verify_backend_bit_exact(active), Ok(()));
        assert_eq!(
            active.sha256(b"xcr-verified-simd"),
            ScalarBackend.sha256(b"xcr-verified-simd")
        );
    }

    #[test]
    #[should_panic(expected = "ChaCha20 block counter overflow")]
    fn chacha20_counter_overflow_panics_like_scalar() {
        let backend = SimdBackend::detect();
        let mut buf = [0u8; 65];
        backend.chacha20_xor(&[0u8; 32], u32::MAX, &[0u8; 12], &mut buf);
    }

    #[test]
    #[should_panic(expected = "ChaCha20 block counter overflow")]
    fn chacha20_multi_block_counter_overflow_panics_like_scalar() {
        let backend = SimdBackend::detect();
        let mut buf = [0u8; 513];
        backend.chacha20_xor(&[0u8; 32], u32::MAX - 7, &[0u8; 12], &mut buf);
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn individual_x86_64_simd_paths_match_scalar() {
        let caps = SimdCapabilities::detect();
        let mut rng = XorShift64::new(0xdead_beef_cafe_babe);
        let key = [0x19u8; 32];
        let nonce = [0x82u8; 12];

        for &len in BOUNDARY_LENS {
            let mut input = vec![0u8; len];
            rng.fill_bytes(&mut input);

            // SSE2 ChaCha20 is baseline on x86_64.
            let mut sse2_out = input.clone();
            let mut scalar_out = input.clone();
            x86_64::chacha20_xor_sse2(&key, 42, &nonce, &mut sse2_out);
            ScalarBackend.chacha20_xor(&key, 42, &nonce, &mut scalar_out);
            assert_eq!(sse2_out, scalar_out, "sse2 chacha20 len {len}");

            if caps.avx2 {
                let mut avx2_out = input.clone();
                assert!(x86_64::chacha20_xor_avx2(&key, 42, &nonce, &mut avx2_out));
                assert_eq!(avx2_out, scalar_out, "avx2 chacha20 len {len}");
            }

            if caps.sha_ni && caps.sse41 && caps.ssse3 {
                let digest = x86_64::sha256_shani(&input).expect("SHA-NI detected");
                assert_eq!(digest, ScalarBackend.sha256(&input), "sha-ni len {len}");
            }
        }

        // Near u32::MAX directly on SSE2 and AVX2.
        for (counter, len) in [(u32::MAX - 3, 256usize), (u32::MAX - 7, 512)] {
            let mut expected = vec![0x5au8; len];
            ScalarBackend.chacha20_xor(&key, counter, &nonce, &mut expected);

            let mut sse2_out = vec![0x5au8; len];
            x86_64::chacha20_xor_sse2(&key, counter, &nonce, &mut sse2_out);
            assert_eq!(sse2_out, expected, "sse2 near-max {counter:#x} len {len}");

            if caps.avx2 {
                let mut avx2_out = vec![0x5au8; len];
                assert!(x86_64::chacha20_xor_avx2(
                    &key,
                    counter,
                    &nonce,
                    &mut avx2_out
                ));
                assert_eq!(avx2_out, expected, "avx2 near-max {counter:#x} len {len}");
            }
        }

        if caps.avx2 {
            for case in 0..64 {
                let mut state = [0u64; 25];
                for lane in &mut state {
                    *lane = rng.next_u64();
                }
                let mut expected = state;
                assert!(x86_64::keccak_f1600_avx2(&mut state));
                ScalarBackend.keccak_f1600(&mut expected);
                assert_eq!(state, expected, "avx2 keccak case {case}");
            }
        }

        // Report detected paths when run with --nocapture.
        eprintln!(
            "xcr-crypto-simd x86_64 caps: avx2={} sha_ni={} sse41={} ssse3={} active={}",
            caps.avx2,
            caps.sha_ni,
            caps.sse41,
            caps.ssse3,
            SimdBackend::detect().active_backend_name()
        );
    }

    #[test]
    fn chacha20_counter_bounds_never_overflow_on_32bit_targets_h04() {
        // On 32-bit targets `usize::MAX == u32::MAX`; `counter == 0` must NEVER overflow.
        assert!(chacha20_counter_fits(0, 0));
        assert!(chacha20_counter_fits(0, 1));
        assert!(chacha20_counter_fits(0, 64));
        assert!(chacha20_counter_fits(0, u64::from(u32::MAX)));
        let max_bytes_from_zero = (u64::from(u32::MAX) + 1) * 64;
        assert!(chacha20_counter_fits(0, max_bytes_from_zero));
        assert!(!chacha20_counter_fits(0, max_bytes_from_zero + 1));
        assert!(chacha20_counter_fits(u32::MAX, 0));
        assert!(chacha20_counter_fits(u32::MAX, 64));
        assert!(!chacha20_counter_fits(u32::MAX, 65));
        assert!(chacha20_counter_fits(u32::MAX - 7, 512));
        assert!(!chacha20_counter_fits(u32::MAX - 7, 513));

        // Direct call at counter 0 must succeed cleanly.
        check_chacha20_counter(0, 0);
        check_chacha20_counter(0, 1345);
    }

    #[test]
    fn multi_chunk_avx2_sse2_scalar_handoff_and_high_counters_match_scalar() {
        let backend = SimdBackend::detect();
        let key = [0x4du8; 32];
        let nonce = [0x91u8; 12];
        // 1345 = 2*512 (multi-chunk AVX2) + 256 (SSE2) + 65 (scalar tail).
        let mut base = vec![0u8; 1345 + 16];
        for (i, b) in base.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(31).wrapping_add(7);
        }
        for counter in [0u32, 1, 0x7fff_fffc, u32::MAX - 21] {
            for offset in [0usize, 1, 3, 7, 15] {
                let mut actual = base[offset..offset + 1345].to_vec();
                let mut expected = actual.clone();
                backend.chacha20_xor(&key, counter, &nonce, &mut actual);
                ScalarBackend.chacha20_xor(&key, counter, &nonce, &mut expected);
                assert_eq!(
                    actual, expected,
                    "multi-chunk handoff mismatch counter={counter:#x} offset={offset}"
                );
            }
        }
    }

    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    #[test]
    fn individual_aarch64_neon_path_matches_scalar() {
        let caps = SimdCapabilities::detect();
        if !caps.neon {
            return;
        }
        let key = [0x19u8; 32];
        let nonce = [0x82u8; 12];
        for &len in BOUNDARY_LENS {
            let mut neon_out = vec![0x33u8; len];
            let mut scalar_out = neon_out.clone();
            assert!(aarch64::chacha20_xor_neon(&key, 7, &nonce, &mut neon_out));
            ScalarBackend.chacha20_xor(&key, 7, &nonce, &mut scalar_out);
            assert_eq!(neon_out, scalar_out, "neon chacha20 len {len}");
        }
    }

    /// `unsafe` is denied in this crate and allowed only on the two architecture-gated SIMD
    /// module declarations (`x86_64` and `aarch64`); nothing else may use or allow it.
    #[test]
    fn unsafe_code_stays_in_arch_simd_modules() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let manifest = fs::read_to_string(manifest_dir.join("Cargo.toml")).unwrap();
        assert!(manifest.contains("unsafe_code = \"deny\""));

        let allow_attr = concat!("#[allow(", "unsafe_code)]");
        let inner_allow_attr = concat!("#![allow(", "unsafe_code)]");
        let allow_token = concat!("allow(", "unsafe_code)");
        let unsafe_block = concat!("unsafe", " {");
        let unsafe_fn = concat!("unsafe", " fn");

        let src = manifest_dir.join("src");
        let mut files = vec![src];
        let mut seen = 0usize;
        while let Some(path) = files.pop() {
            if path.is_dir() {
                files.extend(fs::read_dir(&path).unwrap().map(|e| e.unwrap().path()));
                continue;
            }
            let text = fs::read_to_string(&path).unwrap().replace("\r\n", "\n");
            let name = path.file_name().unwrap().to_str().unwrap();
            seen += 1;

            assert!(!text.contains(inner_allow_attr), "{name} has inner allow");
            match name {
                "lib.rs" => {
                    assert_eq!(
                        text.matches(allow_attr).count(),
                        2,
                        "lib.rs must allow unsafe_code only on `mod x86_64;` and `mod aarch64;`"
                    );
                    assert_eq!(text.matches(allow_token).count(), 2);
                    assert!(text.contains(&format!(
                        "#[cfg(target_arch = \"x86_64\")]\n{allow_attr}\nmod x86_64;"
                    )));
                    assert!(text.contains(&format!(
                        "#[cfg(all(target_arch = \"aarch64\", target_endian = \"little\"))]\n{allow_attr}\nmod aarch64;"
                    )));
                    assert!(
                        !text.contains(unsafe_block),
                        "lib.rs contains an unsafe-block"
                    );
                    assert!(!text.contains(unsafe_fn), "lib.rs declares an unsafe-fn");
                }
                "x86_64.rs" | "aarch64.rs" => {
                    assert_eq!(
                        text.matches(allow_token).count(),
                        0,
                        "{name} must not carry its own unsafe_code allow"
                    );
                }
                _ => {
                    assert_eq!(text.matches(allow_token).count(), 0, "{name}");
                    assert!(
                        !text.contains(unsafe_block),
                        "{name} contains an unsafe-block"
                    );
                    assert!(!text.contains(unsafe_fn), "{name} declares an unsafe-fn");
                }
            }
        }
        assert_eq!(seen, 3);
    }
}
