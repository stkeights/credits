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

//! Zero-dependency, pure safe Rust two-layer **PVW + RNS-BFV Oblivious Message Retrieval (OMR)**.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[INTEROP-FROZEN]`: Off-chain OMR clues, parameters (`OmrParams::PRODUCTION`), and bucket
//!   recovery (no L1 consensus fork), but changing layouts breaks wallet-to-OMR-server interop.
//!
//! # Architecture
//!
//! 1. **Negacyclic NTT & RNS Arithmetic**: Operates in `R_q = Z_q[X] / (X^N + 1)` over 50-bit
//!    NTT-friendly primes `q_k ≡ 1 (mod 2^15)` using exact `u128` modular products, Cooley–Tukey /
//!    Gentleman–Sande negacyclic NTTs, and a fixed-width 384-bit unsigned integer (`BigU`) for
//!    exact Garner CRT reconstruction and `round(t * x / Q)` scaling (zero floating point, zero
//!    heap bigints).
//! 2. **RNS-BFV Homomorphic Encryption**: Scale-invariant BFV with ternary secrets, centered
//!    binomial noise, exact HPS/BEHZ base-extended multiplication (`round(t/Q * (c * d))` via
//!    auxiliary 50-bit NTT primes with `P > N * Q / 2`), and RNS-CRT gadget relinearization.
//!    Uses **constant-term scalar encoding** (`m` placed in coefficient 0, all other plaintext
//!    coefficients 0), so any prime plaintext modulus `t >= 17` works without requiring
//!    `t ≡ 1 (mod 2N)` and scalar homomorphic products are preserved under `mul_ct`.
//! 3. **Key-Private PVW Clue & Paterson–Stockmeyer Range Indicator**: Senders attach a compact
//!    PVW ciphertext `(a, b) mod t`. An untrusted server evaluates the exact even Lagrange
//!    range-indicator polynomial `P(x) ∈ F_t[x]` (`P(x) = 1` iff `|x| <= r_max`, `0` otherwise)
//!    via depth-optimal recursive Paterson–Stockmeyer in `y = x^2`, then combines all `ell` lanes
//!    in a balanced product tree.
//! 4. **Oblivious Digest Compression & Recipient Recovery**: The server accumulates encrypted
//!    indicators, two-digit base-`t` indices `(i % t, i / t)`, quadratic check `((i + 1) mod t)^2`,
//!    and integrity-tagged payloads into `C = max(4, 3 * k_max)` sparse buckets seeded by SHAKE128.
//!    The recipient decrypts only the `C` buckets, peels singletons, resolves small 2-core cycles
//!    with bounded backtracking plus **Gaussian elimination over `F_t`**, verifies 64-bit domain-
//!    separated payload tags in constant time, and returns sorted `(index, payload)` pairs.
//!
//! # Security Parameters
//!
//! - [`OmrParams::PRODUCTION`]: `t = 257`, `N = 16384`, 5-limb 50-bit RNS (`log2 Q ≈ 250`),
//!   ternary BFV secret, `eta = 2` (~128-bit post-quantum security against lattice attacks for
//!   `N = 16384, log2 Q ≈ 250`). PVW `n = 512, m = 512, ell = 4, r_max = 36` (multiplicative
//!   depth `8 + 2 = 10`, false-positive rate `((73/257)^4) ≈ 6.5e-3`).
//! - [`OmrParams::PRODUCTION_LOW_FP`]: Same with `ell = 8` (depth `11`, FP rate `≈ 4.2e-5`).
//! - [`OmrParams::TEST_FAST`]: **Toy parameters for unit testing only — NOT secure.**

#![forbid(unsafe_code)]

use alloc::vec;
use alloc::vec::Vec;
use core::cmp::Ordering;
use core::fmt;

use crate::constant_time::ct_eq_slice;
use crate::domain_hash::domain_hash;
use crate::keccak::{Shake128, Shake256, ShakeReader};
use crate::os_random::os_random_32;
use crate::x25519::{is_low_order_point, x25519, x25519_basepoint};
use crate::zeroize::{zeroize_bytes, zeroize_slice};

/// Domain separator for expanding the PVW public matrix `A` from a 32-byte seed.
pub const DOMAIN_OMR_PK: &str = "XCR.OMR.PK.V1";
/// Domain separator for fingerprinting a serialized [`PvwClueKey`].
pub const DOMAIN_OMR_PK_ID: &str = "XCR.OMR.PK_ID.V1";
/// Domain separator for secret-keyed payload integrity tags (ephemeral-static X25519 MAC).
pub const DOMAIN_OMR_TAG: &str = "XCR.OMR.TAG.V2";
/// Domain separator for expanding the sparse recovery matrix `H`.
pub const DOMAIN_OMR_MATRIX: &str = "XCR.OMR.MATRIX.V1";
/// Domain separator for deterministic SHAKE256 PRG expansion during keygen/encryption.
pub const DOMAIN_OMR_PRG: &str = "XCR.OMR.PRG.V1";

/// Length in bytes of the ephemeral X25519 public key accompanying each secret-keyed OMR tag.
pub const OMR_TAG_EPHEMERAL_PK_BYTES: usize = 32;
/// Length in bytes of the truncated domain-separated payload integrity MAC (64 bits).
pub const OMR_TAG_BYTES: usize = 8;
/// Total per-item authentication trailer length carried inside compressed digest payloads
/// (`ephemeral_pk (32) || mac (8)`).
pub const OMR_AUTH_BYTES: usize = OMR_TAG_EPHEMERAL_PK_BYTES + OMR_TAG_BYTES;

/// Maximum supported BFV ring degree (`2^14 = 16384`).
pub const MAX_BFV_N: usize = 16_384;
/// Maximum number of primary 50-bit RNS limbs in `Q`.
pub const MAX_RNS_LIMBS: usize = 5;
/// Maximum payload byte length accepted during serialization/deserialization.
pub const MAX_PAYLOAD_BYTES: usize = 4096;
/// Maximum `k_max` accepted during serialization/deserialization.
pub const MAX_K_MAX: usize = 1024;
/// Maximum batch size accepted by `detect_and_compress`.
pub const MAX_BATCH_LEN: usize = 65_536;

/// Verified 50-bit NTT-friendly primes `q_k ≡ 1 (mod 2^15)` supporting all `N <= 16384`.
pub const CANONICAL_MODULI_50: [u64; 5] = [
    1_125_899_908_022_273,
    1_125_899_908_612_097,
    1_125_899_909_038_081,
    1_125_899_909_398_529,
    1_125_899_910_316_033,
];

const WIRE_MAGIC: [u8; 4] = *b"XOMR";
const WIRE_VERSION: u8 = 2;
const TAG_CLUE_KEY: u8 = 1;
const TAG_DETECTION_KEY: u8 = 2;
const TAG_CLUE: u8 = 3;
const TAG_DIGEST: u8 = 4;

/// Maximum backtracking guesses when resolving a stalled 2-core during recovery.
const MAX_BACKTRACK_GUESSES: usize = 2048;

/// Errors returned by OMR key generation, clue creation, detection, recovery, or decoding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OmrError {
    /// Invalid or unsupported parameter set.
    InvalidParams(&'static str),
    /// Input dimensions do not match the configured parameters or each other.
    DimensionMismatch(&'static str),
    /// Batch size is invalid (empty, exceeds `t^2 - 1`, or exceeds `MAX_BATCH_LEN`).
    InvalidBatchLen,
    /// `k_max` must be in `1..=MAX_K_MAX`.
    InvalidKMax,
    /// Malformed, truncated, oversized, or non-canonical serialized encoding.
    InvalidEncoding(&'static str),
    /// Digest could not be decoded into a consistent set of matching indices (e.g., corrupted
    /// buckets or `k > k_max`).
    RecoveryFailed(&'static str),
    /// Internal arithmetic invariant failed.
    Arithmetic(&'static str),
}

impl fmt::Display for OmrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidParams(msg) => write!(f, "invalid OMR parameters: {msg}"),
            Self::DimensionMismatch(msg) => write!(f, "OMR dimension mismatch: {msg}"),
            Self::InvalidBatchLen => write!(f, "invalid OMR batch length"),
            Self::InvalidKMax => write!(f, "invalid OMR k_max"),
            Self::InvalidEncoding(msg) => write!(f, "invalid OMR encoding: {msg}"),
            Self::RecoveryFailed(msg) => write!(f, "OMR recovery failed: {msg}"),
            Self::Arithmetic(msg) => write!(f, "OMR arithmetic error: {msg}"),
        }
    }
}

impl core::error::Error for OmrError {}

// ============================================================================================== //
// 1. Modular Arithmetic, Fixed-Width 384-Bit Integer, Garner CRT, and Negacyclic NTT             //
// ============================================================================================== //

#[inline]
fn add_mod(a: u64, b: u64, q: u64) -> u64 {
    let s = a + b;
    if s >= q { s - q } else { s }
}

#[inline]
fn sub_mod(a: u64, b: u64, q: u64) -> u64 {
    if a >= b { a - b } else { a + q - b }
}

#[inline]
fn neg_mod(a: u64, q: u64) -> u64 {
    if a == 0 { 0 } else { q - a }
}

#[inline]
fn mul_mod(a: u64, b: u64, q: u64) -> u64 {
    ((a as u128 * b as u128) % q as u128) as u64
}

fn pow_mod(mut base: u64, mut exp: u64, q: u64) -> u64 {
    if q == 1 {
        return 0;
    }
    let mut acc = 1u64;
    base %= q;
    while exp > 0 {
        if exp & 1 == 1 {
            acc = mul_mod(acc, base, q);
        }
        base = mul_mod(base, base, q);
        exp >>= 1;
    }
    acc
}

/// Modular inverse for prime modulus `q` via Fermat's little theorem.
fn mod_inv_prime(a: u64, q: u64) -> u64 {
    debug_assert!(!a.is_multiple_of(q));
    pow_mod(a, q - 2, q)
}

/// Deterministic Miller–Rabin primality test valid for all `u64` (Sinclair 2011 bases).
fn is_prime_u64(n: u64) -> bool {
    if n < 2 {
        return false;
    }
    const SMALL: [u64; 12] = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37];
    for &p in &SMALL {
        if n == p {
            return true;
        }
        if n.is_multiple_of(p) {
            return false;
        }
    }
    let d_full = n - 1;
    let s = d_full.trailing_zeros();
    let d = d_full >> s;
    const BASES: [u64; 7] = [2, 325, 9375, 28_178, 450_775, 9_780_504, 1_795_265_022];
    'witness: for &a_raw in &BASES {
        let a = a_raw % n;
        if a == 0 {
            continue;
        }
        let mut x = pow_mod(a, d, n);
        if x == 1 || x == n - 1 {
            continue;
        }
        for _ in 1..s {
            x = mul_mod(x, x, n);
            if x == n - 1 {
                continue 'witness;
            }
        }
        return false;
    }
    true
}

/// Finds a primitive `2n`-th root of unity modulo prime `q` (where `2n | q - 1` and `n` is a
/// power of two).
fn find_primitive_2n_root(n: usize, q: u64) -> Result<u64, OmrError> {
    let two_n = (n as u64)
        .checked_mul(2)
        .ok_or(OmrError::InvalidParams("ring degree overflow"))?;
    if !(q - 1).is_multiple_of(two_n) {
        return Err(OmrError::InvalidParams("modulus is not 1 mod 2N"));
    }
    let exp = (q - 1) / two_n;
    for g in 2..q {
        let psi = pow_mod(g, exp, q);
        if pow_mod(psi, n as u64, q) == q - 1 {
            return Ok(psi);
        }
    }
    Err(OmrError::Arithmetic("failed to find primitive 2N-th root"))
}

/// Fixed-width 384-bit unsigned integer (6 little-endian `u64` limbs).
///
/// Sufficient for up to 7 50-bit primes (350 bits) plus `2 * t` rounding headroom without overflow.
const BIG_LIMBS: usize = 6;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct BigU([u64; BIG_LIMBS]);

impl Ord for BigU {
    fn cmp(&self, other: &Self) -> Ordering {
        for i in (0..BIG_LIMBS).rev() {
            match self.0[i].cmp(&other.0[i]) {
                Ordering::Equal => continue,
                ord => return ord,
            }
        }
        Ordering::Equal
    }
}

impl PartialOrd for BigU {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl BigU {
    const fn from_u64(v: u64) -> Self {
        Self([v, 0, 0, 0, 0, 0])
    }

    fn add(&self, rhs: &Self) -> Self {
        let mut out = [0u64; BIG_LIMBS];
        let mut carry = 0u128;
        for (o, (&a, &b)) in out.iter_mut().zip(self.0.iter().zip(rhs.0.iter())) {
            let s = a as u128 + b as u128 + carry;
            *o = s as u64;
            carry = s >> 64;
        }
        debug_assert_eq!(carry, 0, "BigU::add overflow");
        Self(out)
    }

    fn sub(&self, rhs: &Self) -> Self {
        let mut out = [0u64; BIG_LIMBS];
        let mut borrow = 0u128;
        for (o, (&a, &b)) in out.iter_mut().zip(self.0.iter().zip(rhs.0.iter())) {
            let sub = b as u128 + borrow;
            if (a as u128) >= sub {
                *o = (a as u128 - sub) as u64;
                borrow = 0;
            } else {
                *o = ((1u128 << 64) + a as u128 - sub) as u64;
                borrow = 1;
            }
        }
        debug_assert_eq!(borrow, 0, "BigU::sub underflow");
        Self(out)
    }

    fn mul_u64(&self, rhs: u64) -> Self {
        let mut out = [0u64; BIG_LIMBS];
        let mut carry = 0u128;
        let r = rhs as u128;
        for (o, &a) in out.iter_mut().zip(self.0.iter()) {
            let p = a as u128 * r + carry;
            *o = p as u64;
            carry = p >> 64;
        }
        debug_assert_eq!(carry, 0, "BigU::mul_u64 overflow");
        Self(out)
    }

    fn add_mul_u64(&mut self, rhs: &Self, k: u64) {
        let mut carry = 0u128;
        let ku = k as u128;
        for (a, &b) in self.0.iter_mut().zip(rhs.0.iter()) {
            let s = *a as u128 + b as u128 * ku + carry;
            *a = s as u64;
            carry = s >> 64;
        }
        debug_assert_eq!(carry, 0, "BigU::add_mul_u64 overflow");
    }

    fn div_rem_u64(&self, d: u64) -> (Self, u64) {
        let mut q = [0u64; BIG_LIMBS];
        let mut rem = 0u128;
        let du = d as u128;
        for i in (0..BIG_LIMBS).rev() {
            let cur = (rem << 64) | self.0[i] as u128;
            q[i] = (cur / du) as u64;
            rem = cur % du;
        }
        (Self(q), rem as u64)
    }

    #[inline]
    fn rem_u64(&self, d: u64) -> u64 {
        let mut rem = 0u128;
        let du = d as u128;
        for i in (0..BIG_LIMBS).rev() {
            rem = ((rem << 64) | self.0[i] as u128) % du;
        }
        rem as u64
    }

    fn bit_len(&self) -> u32 {
        for i in (0..BIG_LIMBS).rev() {
            if self.0[i] != 0 {
                return (i as u32) * 64 + (64 - self.0[i].leading_zeros());
            }
        }
        0
    }

    fn shl(&self, bits: u32) -> Self {
        let mut out = [0u64; BIG_LIMBS];
        let word_shift = (bits / 64) as usize;
        let bit_shift = bits % 64;
        for (i, &limb) in self.0.iter().enumerate() {
            let dst = i + word_shift;
            if dst < BIG_LIMBS {
                out[dst] |= limb << bit_shift;
                if bit_shift != 0 && dst + 1 < BIG_LIMBS {
                    out[dst + 1] |= limb >> (64 - bit_shift);
                }
            }
        }
        Self(out)
    }

    fn shr1(&mut self) {
        let mut carry = 0u64;
        for i in (0..BIG_LIMBS).rev() {
            let next_carry = self.0[i] << 63;
            self.0[i] = (self.0[i] >> 1) | carry;
            carry = next_carry;
        }
    }

    /// Computes `floor(self / divisor)` assuming the quotient fits in `u64`.
    fn div_small(&self, divisor: &Self) -> u64 {
        if self < divisor {
            return 0;
        }
        let mut shift = self.bit_len() - divisor.bit_len();
        debug_assert!(shift < 64);
        let mut rem = *self;
        let mut d = divisor.shl(shift);
        let mut q = 0u64;
        loop {
            if rem >= d {
                rem = rem.sub(&d);
                q |= 1u64 << shift;
            }
            if shift == 0 {
                break;
            }
            d.shr1();
            shift -= 1;
        }
        q
    }
}

/// Computes `round(t * u / modulus) = floor((2 * t * u + modulus) / (2 * modulus))`.
#[inline]
fn round_mul_div(u: &BigU, t: u64, modulus: &BigU) -> u64 {
    let num = u.mul_u64(t).shl(1).add(modulus);
    let den = modulus.shl(1);
    num.div_small(&den)
}

/// Precomputed Garner CRT context for up to 6 pairwise-coprime 50-bit primes.
#[derive(Clone, Debug)]
struct CrtBasis {
    moduli: Vec<u64>,
    inv_prod: Vec<u64>,
    prefix: Vec<BigU>,
    product: BigU,
    half_product: BigU,
}

impl CrtBasis {
    fn new(moduli: &[u64]) -> Self {
        let mut inv_prod = Vec::with_capacity(moduli.len());
        let mut prefix = Vec::with_capacity(moduli.len());
        let mut prod = BigU::from_u64(1);
        for &m in moduli {
            let p_mod = prod.rem_u64(m);
            inv_prod.push(mod_inv_prime(p_mod, m));
            prefix.push(prod);
            prod = prod.mul_u64(m);
        }
        let mut half = prod;
        half.shr1();
        Self {
            moduli: moduli.to_vec(),
            inv_prod,
            prefix,
            product: prod,
            half_product: half,
        }
    }

    /// Reconstructs the unique integer `u ∈ [0, product)` from its residues (one per modulus).
    fn reconstruct(&self, residues: &[u64]) -> BigU {
        let mut acc = BigU::from_u64(residues[0]);
        for i in 1..self.moduli.len() {
            let m = self.moduli[i];
            let acc_mod = acc.rem_u64(m);
            let diff = sub_mod(residues[i], acc_mod, m);
            let coeff = mul_mod(diff, self.inv_prod[i], m);
            acc.add_mul_u64(&self.prefix[i], coeff);
        }
        acc
    }

    /// Reconstructs the signed centered representative `(magnitude, is_negative)` in
    /// `[-(product - 1)/2, (product - 1)/2]`.
    fn reconstruct_centered(&self, residues: &[u64]) -> (BigU, bool) {
        let u = self.reconstruct(residues);
        if u > self.half_product {
            (self.product.sub(&u), true)
        } else {
            (u, false)
        }
    }
}

/// Reduces a signed `(magnitude, is_negative)` integer modulo `q`.
#[inline]
fn signed_big_rem(mag: &BigU, neg: bool, q: u64) -> u64 {
    let r = mag.rem_u64(q);
    if neg && r != 0 { q - r } else { r }
}

/// Precomputed negacyclic NTT tables for `Z_q[X] / (X^N + 1)`.
#[derive(Clone, Debug)]
struct NttTable {
    q: u64,
    n: usize,
    n_inv: u64,
    psi_rev: Vec<u64>,
    psi_inv_rev: Vec<u64>,
}

fn bit_reverse(mut x: usize, bits: u32) -> usize {
    let mut r = 0usize;
    for _ in 0..bits {
        r = (r << 1) | (x & 1);
        x >>= 1;
    }
    r
}

impl NttTable {
    fn new(n: usize, q: u64) -> Result<Self, OmrError> {
        let psi = find_primitive_2n_root(n, q)?;
        let psi_inv = mod_inv_prime(psi, q);
        let n_inv = mod_inv_prime(n as u64, q);
        let log_n = n.trailing_zeros();

        let mut psi_pows = vec![1u64; n];
        let mut psi_inv_pows = vec![1u64; n];
        for i in 1..n {
            psi_pows[i] = mul_mod(psi_pows[i - 1], psi, q);
            psi_inv_pows[i] = mul_mod(psi_inv_pows[i - 1], psi_inv, q);
        }

        let mut psi_rev = vec![0u64; n];
        let mut psi_inv_rev = vec![0u64; n];
        for i in 0..n {
            let br = bit_reverse(i, log_n);
            psi_rev[i] = psi_pows[br];
            psi_inv_rev[i] = psi_inv_pows[br];
        }

        Ok(Self {
            q,
            n,
            n_inv,
            psi_rev,
            psi_inv_rev,
        })
    }

    /// In-place forward negacyclic NTT (Cooley–Tukey, standard -> bit-reversed order).
    fn forward(&self, a: &mut [u64]) {
        let n = self.n;
        let q = self.q;
        debug_assert_eq!(a.len(), n);
        let mut len = n >> 1;
        while len >= 1 {
            let step = len << 1;
            let mut k = n / step;
            let mut start = 0;
            while start < n {
                let zeta = self.psi_rev[k];
                k += 1;
                for j in start..start + len {
                    let t = mul_mod(zeta, a[j + len], q);
                    let u = a[j];
                    a[j + len] = sub_mod(u, t, q);
                    a[j] = add_mod(u, t, q);
                }
                start += step;
            }
            len >>= 1;
        }
    }

    /// In-place inverse negacyclic NTT (Gentleman–Sande, bit-reversed -> standard order).
    fn inverse(&self, a: &mut [u64]) {
        let n = self.n;
        let q = self.q;
        debug_assert_eq!(a.len(), n);
        let mut len = 1usize;
        while len < n {
            let step = len << 1;
            let mut k = n / step;
            let mut start = 0;
            while start < n {
                let zeta = self.psi_inv_rev[k];
                k += 1;
                for j in start..start + len {
                    let u = a[j];
                    let v = a[j + len];
                    a[j] = add_mod(u, v, q);
                    a[j + len] = mul_mod(sub_mod(u, v, q), zeta, q);
                }
                start += step;
            }
            len <<= 1;
        }
        for x in a.iter_mut() {
            *x = mul_mod(*x, self.n_inv, q);
        }
    }
}

/// Finds `count` distinct 50-bit primes `p ≡ 1 (mod step)` not in `exclude`.
fn find_auxiliary_primes(exclude: &[u64], count: usize, step: u64) -> Result<Vec<u64>, OmrError> {
    let mut out = Vec::with_capacity(count);
    let max_excl = exclude.iter().copied().max().unwrap_or(1u64 << 50);
    let base = max_excl.max(1u64 << 50);
    // Align to first candidate strictly above `base` with `cand ≡ 1 (mod step)`.
    let rem = (base - 1) % step;
    let mut cand = base - rem + step;
    while out.len() < count {
        if cand >= (1u64 << 52) {
            return Err(OmrError::Arithmetic("exhausted auxiliary prime search"));
        }
        if !exclude.contains(&cand) && is_prime_u64(cand) {
            out.push(cand);
        }
        cand += step;
    }
    Ok(out)
}

/// Flat RNS polynomial stored in coefficient domain (`num_limbs * n` entries).
#[derive(Clone, Debug, PartialEq, Eq)]
struct RnsPoly {
    n: usize,
    num_limbs: usize,
    /// Limb `k` occupies `data[k * n .. (k + 1) * n]`.
    data: Vec<u64>,
}

impl RnsPoly {
    fn zero(n: usize, num_limbs: usize) -> Self {
        Self {
            n,
            num_limbs,
            data: vec![0u64; n * num_limbs],
        }
    }

    #[inline]
    fn limb(&self, k: usize) -> &[u64] {
        &self.data[k * self.n..(k + 1) * self.n]
    }

    #[inline]
    fn limb_mut(&mut self, k: usize) -> &mut [u64] {
        &mut self.data[k * self.n..(k + 1) * self.n]
    }

    fn from_small_signed(coeffs: &[i8], moduli: &[u64]) -> Self {
        let n = coeffs.len();
        let mut p = Self::zero(n, moduli.len());
        for (k, &q) in moduli.iter().enumerate() {
            let dst = p.limb_mut(k);
            for (d, &c) in dst.iter_mut().zip(coeffs.iter()) {
                *d = if c >= 0 {
                    c as u64
                } else {
                    q - (-(c as i64)) as u64
                };
            }
        }
        p
    }

    fn add(&self, rhs: &Self, moduli: &[u64]) -> Self {
        let mut out = Self::zero(self.n, self.num_limbs);
        for (k, &q) in moduli.iter().enumerate() {
            for ((o, &a), &b) in out
                .limb_mut(k)
                .iter_mut()
                .zip(self.limb(k))
                .zip(rhs.limb(k))
            {
                *o = add_mod(a, b, q);
            }
        }
        out
    }

    fn sub(&self, rhs: &Self, moduli: &[u64]) -> Self {
        let mut out = Self::zero(self.n, self.num_limbs);
        for (k, &q) in moduli.iter().enumerate() {
            for ((o, &a), &b) in out
                .limb_mut(k)
                .iter_mut()
                .zip(self.limb(k))
                .zip(rhs.limb(k))
            {
                *o = sub_mod(a, b, q);
            }
        }
        out
    }

    fn neg(&self, moduli: &[u64]) -> Self {
        let mut out = Self::zero(self.n, self.num_limbs);
        for (k, &q) in moduli.iter().enumerate() {
            for (o, &a) in out.limb_mut(k).iter_mut().zip(self.limb(k)) {
                *o = neg_mod(a, q);
            }
        }
        out
    }

    fn scale_signed(&self, s: i64, moduli: &[u64]) -> Self {
        let mut out = Self::zero(self.n, self.num_limbs);
        for (k, &q) in moduli.iter().enumerate() {
            let factor = if s >= 0 {
                (s as u64) % q
            } else {
                neg_mod(((-s) as u64) % q, q)
            };
            for (o, &a) in out.limb_mut(k).iter_mut().zip(self.limb(k)) {
                *o = mul_mod(a, factor, q);
            }
        }
        out
    }

    fn add_assign(&mut self, rhs: &Self, moduli: &[u64]) {
        for (k, &q) in moduli.iter().enumerate() {
            for (o, &b) in self.limb_mut(k).iter_mut().zip(rhs.limb(k)) {
                *o = add_mod(*o, b, q);
            }
        }
    }

    fn forward_ntt(&mut self, tables: &[NttTable]) {
        for (k, tbl) in tables.iter().enumerate() {
            tbl.forward(self.limb_mut(k));
        }
    }

    fn inverse_ntt(&mut self, tables: &[NttTable]) {
        for (k, tbl) in tables.iter().enumerate() {
            tbl.inverse(self.limb_mut(k));
        }
    }

    /// Multiplies two polynomials in coefficient domain modulo `Q`.
    fn mul_coeff(&self, rhs: &Self, tables: &[NttTable]) -> Self {
        let mut a = self.clone();
        let mut b = rhs.clone();
        a.forward_ntt(tables);
        b.forward_ntt(tables);
        for (k, tbl) in tables.iter().enumerate() {
            let q = tbl.q;
            for (x, &y) in a.limb_mut(k).iter_mut().zip(b.limb(k)) {
                *x = mul_mod(*x, y, q);
            }
            tbl.inverse(a.limb_mut(k));
        }
        a
    }
}

// ============================================================================================== //
// 2. Deterministic PRG & Noise Samplers                                                          //
// ============================================================================================== //

fn prg_reader(tag: &[u8], seed: &[u8; 32]) -> ShakeReader {
    let mut xof = Shake256::new();
    xof.update(DOMAIN_OMR_PRG.as_bytes());
    xof.update(&[0u8]);
    xof.update(tag);
    xof.update(&[0u8]);
    xof.update(seed);
    xof.finalize_xof()
}

fn sample_uniform_u64(reader: &mut ShakeReader, modulus: u64) -> u64 {
    let bits = 64 - (modulus - 1).leading_zeros();
    let mask = if bits == 64 {
        u64::MAX
    } else {
        (1u64 << bits) - 1
    };
    let nbytes = bits.div_ceil(8) as usize;
    loop {
        let mut buf = [0u8; 8];
        reader.squeeze(&mut buf[..nbytes]);
        let v = u64::from_le_bytes(buf) & mask;
        if v < modulus {
            return v;
        }
    }
}

fn sample_uniform_rns(reader: &mut ShakeReader, n: usize, moduli: &[u64]) -> RnsPoly {
    let mut p = RnsPoly::zero(n, moduli.len());
    for (k, &q) in moduli.iter().enumerate() {
        for x in p.limb_mut(k).iter_mut() {
            *x = sample_uniform_u64(reader, q);
        }
    }
    p
}

/// Samples a centered binomial value in `[-eta, eta]` (`eta <= 8`).
fn sample_cbd(reader: &mut ShakeReader, eta: u8) -> i8 {
    if eta == 0 {
        return 0;
    }
    let mask = (1u16 << eta) - 1;
    let mut buf = [0u8; 2];
    if eta <= 4 {
        reader.squeeze(&mut buf[..1]);
        let b = buf[0] as u16;
        let a = (b & mask).count_ones() as i8;
        let c = ((b >> eta) & mask).count_ones() as i8;
        a - c
    } else {
        reader.squeeze(&mut buf);
        let a = (buf[0] as u16 & mask).count_ones() as i8;
        let c = (buf[1] as u16 & mask).count_ones() as i8;
        a - c
    }
}

/// Samples a uniform ternary value in `{-1, 0, 1}`.
fn sample_ternary(reader: &mut ShakeReader) -> i8 {
    let mut b = [0u8; 1];
    loop {
        reader.squeeze(&mut b);
        for shift in (0..8).step_by(2) {
            match (b[0] >> shift) & 0b11 {
                0 => return -1,
                1 => return 0,
                2 => return 1,
                _ => continue,
            }
        }
    }
}

fn sample_ternary_vec(reader: &mut ShakeReader, len: usize) -> Vec<i8> {
    (0..len).map(|_| sample_ternary(reader)).collect()
}

fn sample_cbd_vec(reader: &mut ShakeReader, len: usize, eta: u8) -> Vec<i8> {
    (0..len).map(|_| sample_cbd(reader, eta)).collect()
}

// ============================================================================================== //
// 3. RNS-BFV Homomorphic Encryption                                                              //
// ============================================================================================== //

/// Parameters for the RNS-BFV homomorphic encryption layer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BfvParams {
    /// Power-of-two ring degree `N` (`2 <= N <= MAX_BFV_N`).
    pub n: usize,
    /// Prime plaintext modulus `t >= 17`.
    pub t: u64,
    /// Distinct 50-bit NTT-friendly ciphertext moduli `q_k ≡ 1 (mod 2N)`.
    pub moduli: &'static [u64],
    /// Centered binomial noise parameter `eta` (`1 <= eta <= 8`).
    pub eta: u8,
}

impl BfvParams {
    /// Validates all BFV parameter invariants.
    pub fn validate(&self) -> Result<(), OmrError> {
        if self.n < 2 || self.n > MAX_BFV_N || !self.n.is_power_of_two() {
            return Err(OmrError::InvalidParams(
                "BFV N must be a power of two in 2..=16384",
            ));
        }
        if self.t < 17 || self.t > u16::MAX as u64 || !is_prime_u64(self.t) {
            return Err(OmrError::InvalidParams(
                "BFV plaintext modulus t must be a prime in 17..=65535",
            ));
        }
        if self.moduli.is_empty() || self.moduli.len() > MAX_RNS_LIMBS {
            return Err(OmrError::InvalidParams("BFV moduli count must be in 1..=5"));
        }
        if self.eta == 0 || self.eta > 8 {
            return Err(OmrError::InvalidParams("BFV eta must be in 1..=8"));
        }
        let two_n = (self.n as u64) * 2;
        for (i, &q) in self.moduli.iter().enumerate() {
            if q <= self.t || q >= (1u64 << 52) {
                return Err(OmrError::InvalidParams("BFV modulus out of 50-bit range"));
            }
            if !(q - 1).is_multiple_of(two_n) || !is_prime_u64(q) {
                return Err(OmrError::InvalidParams(
                    "BFV modulus must be prime and 1 mod 2N",
                ));
            }
            if self.moduli[..i].contains(&q) {
                return Err(OmrError::InvalidParams("BFV moduli must be distinct"));
            }
        }
        Ok(())
    }
}

/// Precomputed NTT tables, Garner CRT bases, and scaling constants for a [`BfvParams`].
#[derive(Clone, Debug)]
pub struct BfvContext {
    params: BfvParams,
    q_tables: Vec<NttTable>,
    p_tables: Vec<NttTable>,
    q_crt: CrtBasis,
    p_crt: CrtBasis,
    /// `floor(Q / t) mod q_k`.
    delta_mod_q: Vec<u64>,
    /// `Q^{-1} mod p_j`.
    q_inv_mod_p: Vec<u64>,
    /// `t mod q_k`.
    t_mod_q: Vec<u64>,
}

impl BfvContext {
    /// Builds and validates a BFV arithmetic context.
    pub fn new(params: BfvParams) -> Result<Self, OmrError> {
        params.validate()?;
        let n = params.n;
        let q_tables = params
            .moduli
            .iter()
            .map(|&q| NttTable::new(n, q))
            .collect::<Result<Vec<_>, _>>()?;
        let q_crt = CrtBasis::new(params.moduli);

        // Auxiliary basis `P` with `L + 1` 50-bit primes so `P > N * Q / 2` (for `N <= 2^14`,
        // each extra prime is `> 2^50 >> 2^13`).
        let p_moduli = find_auxiliary_primes(params.moduli, params.moduli.len() + 1, 1u64 << 15)?;
        let p_tables = p_moduli
            .iter()
            .map(|&p| NttTable::new(n, p))
            .collect::<Result<Vec<_>, _>>()?;
        let p_crt = CrtBasis::new(&p_moduli);

        let (delta, _) = q_crt.product.div_rem_u64(params.t);
        let delta_mod_q = params.moduli.iter().map(|&q| delta.rem_u64(q)).collect();
        let q_inv_mod_p = p_moduli
            .iter()
            .map(|&p| mod_inv_prime(q_crt.product.rem_u64(p), p))
            .collect();
        let t_mod_q = params.moduli.iter().map(|&q| params.t % q).collect();

        Ok(Self {
            params,
            q_tables,
            p_tables,
            q_crt,
            p_crt,
            delta_mod_q,
            q_inv_mod_p,
            t_mod_q,
        })
    }

    /// Returns the underlying BFV parameters.
    #[must_use]
    pub const fn params(&self) -> BfvParams {
        self.params
    }

    /// Generates a fresh `(secret_key, public_key, relinearization_key)` triple from OS entropy.
    #[must_use]
    pub fn keygen(&self) -> (BfvSecretKey, BfvPublicKey, RelinearizationKey) {
        let mut seed = os_random_32();
        let out = self.keygen_from_seed(seed);
        zeroize_bytes(&mut seed);
        out
    }

    /// Deterministically generates `(secret_key, public_key, relinearization_key)` from `seed`.
    #[must_use]
    pub fn keygen_from_seed(
        &self,
        seed: [u8; 32],
    ) -> (BfvSecretKey, BfvPublicKey, RelinearizationKey) {
        let n = self.params.n;
        let moduli = self.params.moduli;
        let mut rng = prg_reader(b"BFV.KEYGEN", &seed);

        let s_vec = sample_ternary_vec(&mut rng, n);
        let s_rns = RnsPoly::from_small_signed(&s_vec, moduli);

        let a = sample_uniform_rns(&mut rng, n, moduli);
        let mut e_pk = sample_cbd_vec(&mut rng, n, self.params.eta);
        let e_pk_rns = RnsPoly::from_small_signed(&e_pk, moduli);
        zeroize_slice(&mut e_pk);

        let a_s = a.mul_coeff(&s_rns, &self.q_tables);
        let b = a_s.add(&e_pk_rns, moduli).neg(moduli);

        // Relinearization keys for RNS-CRT gadget decomposition:
        // `rlk[k]` encrypts `G_k * s^2`, where `G_k ≡ 1 (mod q_k)` and `G_k ≡ 0 (mod q_j), j != k`.
        let s2 = s_rns.mul_coeff(&s_rns, &self.q_tables);
        let mut rlk_keys = Vec::with_capacity(moduli.len());
        for (k, &q) in moduli.iter().enumerate() {
            let ak = sample_uniform_rns(&mut rng, n, moduli);
            let mut ek = sample_cbd_vec(&mut rng, n, self.params.eta);
            let ek_rns = RnsPoly::from_small_signed(&ek, moduli);
            zeroize_slice(&mut ek);

            let ak_s = ak.mul_coeff(&s_rns, &self.q_tables);
            let mut bk = ak_s.add(&ek_rns, moduli).neg(moduli);
            for (dst, &sv) in bk.limb_mut(k).iter_mut().zip(s2.limb(k)) {
                *dst = add_mod(*dst, sv, q);
            }
            rlk_keys.push((bk, ak));
        }

        (
            BfvSecretKey {
                n,
                coeffs: s_vec,
                s_rns,
            },
            BfvPublicKey { b, a },
            RelinearizationKey { keys: rlk_keys },
        )
    }

    /// Encrypts a plaintext polynomial `pt` under `pk` using OS entropy.
    #[must_use]
    pub fn encrypt_pt(&self, pk: &BfvPublicKey, pt: &BfvPlaintext) -> BfvCiphertext {
        let mut seed = os_random_32();
        let ct = self.encrypt_pt_from_seed(pk, pt, seed);
        zeroize_bytes(&mut seed);
        ct
    }

    /// Deterministically encrypts `pt` under `pk` using `seed`.
    #[must_use]
    pub fn encrypt_pt_from_seed(
        &self,
        pk: &BfvPublicKey,
        pt: &BfvPlaintext,
        seed: [u8; 32],
    ) -> BfvCiphertext {
        let n = self.params.n;
        let moduli = self.params.moduli;
        let mut rng = prg_reader(b"BFV.ENC", &seed);

        let mut u = sample_ternary_vec(&mut rng, n);
        let mut e0 = sample_cbd_vec(&mut rng, n, self.params.eta);
        let mut e1 = sample_cbd_vec(&mut rng, n, self.params.eta);
        let u_rns = RnsPoly::from_small_signed(&u, moduli);
        let e0_rns = RnsPoly::from_small_signed(&e0, moduli);
        let e1_rns = RnsPoly::from_small_signed(&e1, moduli);
        zeroize_slice(&mut u);
        zeroize_slice(&mut e0);
        zeroize_slice(&mut e1);

        let mut c0 = pk.b.mul_coeff(&u_rns, &self.q_tables).add(&e0_rns, moduli);
        let c1 = pk.a.mul_coeff(&u_rns, &self.q_tables).add(&e1_rns, moduli);

        for (k, &q) in moduli.iter().enumerate() {
            let delta = self.delta_mod_q[k];
            let limb = c0.limb_mut(k);
            for (dst, &m) in limb.iter_mut().zip(pt.coeffs.iter()) {
                let mv = m % self.params.t;
                *dst = add_mod(*dst, mul_mod(delta, mv, q), q);
            }
        }
        BfvCiphertext { c0, c1 }
    }

    /// Encrypts a scalar `m ∈ F_t` in the constant term using OS entropy.
    #[must_use]
    pub fn encrypt_scalar(&self, pk: &BfvPublicKey, m: u64) -> BfvCiphertext {
        let mut seed = os_random_32();
        let ct = self.encrypt_scalar_from_seed(pk, m, seed);
        zeroize_bytes(&mut seed);
        ct
    }

    /// Deterministically encrypts a scalar `m ∈ F_t` in the constant term.
    #[must_use]
    pub fn encrypt_scalar_from_seed(
        &self,
        pk: &BfvPublicKey,
        m: u64,
        seed: [u8; 32],
    ) -> BfvCiphertext {
        let mut coeffs = vec![0u64; self.params.n];
        coeffs[0] = m % self.params.t;
        self.encrypt_pt_from_seed(pk, &BfvPlaintext { coeffs }, seed)
    }

    /// Returns a noiseless trivial encryption of scalar `m ∈ F_t` (`(Delta * m, 0)`).
    #[must_use]
    pub fn trivial_scalar(&self, m: u64) -> BfvCiphertext {
        let mv = m % self.params.t;
        let mut c0 = RnsPoly::zero(self.params.n, self.params.moduli.len());
        let c1 = RnsPoly::zero(self.params.n, self.params.moduli.len());
        for (k, &q) in self.params.moduli.iter().enumerate() {
            c0.limb_mut(k)[0] = mul_mod(self.delta_mod_q[k], mv, q);
        }
        BfvCiphertext { c0, c1 }
    }

    /// Decrypts a ciphertext to a plaintext polynomial mod `t`.
    #[must_use]
    pub fn decrypt_pt(&self, sk: &BfvSecretKey, ct: &BfvCiphertext) -> BfvPlaintext {
        let n = self.params.n;
        let l = self.params.moduli.len();
        let phase = ct
            .c1
            .mul_coeff(&sk.s_rns, &self.q_tables)
            .add(&ct.c0, self.params.moduli);
        let mut coeffs = vec![0u64; n];
        let mut res = [0u64; MAX_RNS_LIMBS];
        for (i, dst) in coeffs.iter_mut().enumerate() {
            for (k, slot) in res[..l].iter_mut().enumerate() {
                *slot = phase.limb(k)[i];
            }
            let u = self.q_crt.reconstruct(&res[..l]);
            *dst = round_mul_div(&u, self.params.t, &self.q_crt.product) % self.params.t;
        }
        BfvPlaintext { coeffs }
    }

    /// Decrypts the constant-term scalar `m ∈ F_t` of a ciphertext.
    #[must_use]
    pub fn decrypt_scalar(&self, sk: &BfvSecretKey, ct: &BfvCiphertext) -> u64 {
        let l = self.params.moduli.len();
        let phase = ct
            .c1
            .mul_coeff(&sk.s_rns, &self.q_tables)
            .add(&ct.c0, self.params.moduli);
        let mut res = [0u64; MAX_RNS_LIMBS];
        for (k, slot) in res[..l].iter_mut().enumerate() {
            *slot = phase.limb(k)[0];
        }
        let u = self.q_crt.reconstruct(&res[..l]);
        round_mul_div(&u, self.params.t, &self.q_crt.product) % self.params.t
    }

    /// Homomorphic addition `ct1 + ct2`.
    #[must_use]
    pub fn add(&self, a: &BfvCiphertext, b: &BfvCiphertext) -> BfvCiphertext {
        BfvCiphertext {
            c0: a.c0.add(&b.c0, self.params.moduli),
            c1: a.c1.add(&b.c1, self.params.moduli),
        }
    }

    /// In-place homomorphic addition `a += b`.
    pub fn add_assign(&self, a: &mut BfvCiphertext, b: &BfvCiphertext) {
        a.c0.add_assign(&b.c0, self.params.moduli);
        a.c1.add_assign(&b.c1, self.params.moduli);
    }

    /// Homomorphic subtraction `a - b`.
    #[must_use]
    pub fn sub(&self, a: &BfvCiphertext, b: &BfvCiphertext) -> BfvCiphertext {
        BfvCiphertext {
            c0: a.c0.sub(&b.c0, self.params.moduli),
            c1: a.c1.sub(&b.c1, self.params.moduli),
        }
    }

    /// Homomorphic addition with a plaintext polynomial `ct + pt`.
    #[must_use]
    pub fn add_plain(&self, ct: &BfvCiphertext, pt: &BfvPlaintext) -> BfvCiphertext {
        let mut out = ct.clone();
        for (k, &q) in self.params.moduli.iter().enumerate() {
            let delta = self.delta_mod_q[k];
            for (dst, &m) in out.c0.limb_mut(k).iter_mut().zip(pt.coeffs.iter()) {
                *dst = add_mod(*dst, mul_mod(delta, m % self.params.t, q), q);
            }
        }
        out
    }

    /// Homomorphic addition with a constant scalar `ct + s`.
    #[must_use]
    pub fn add_plain_scalar(&self, ct: &BfvCiphertext, s: u64) -> BfvCiphertext {
        let sv = s % self.params.t;
        if sv == 0 {
            return ct.clone();
        }
        let mut out = ct.clone();
        for (k, &q) in self.params.moduli.iter().enumerate() {
            let c00 = &mut out.c0.limb_mut(k)[0];
            *c00 = add_mod(*c00, mul_mod(self.delta_mod_q[k], sv, q), q);
        }
        out
    }

    /// Homomorphic `s - ct` for a constant scalar `s ∈ F_t`.
    #[must_use]
    pub fn sub_from_plain_scalar(&self, s: u64, ct: &BfvCiphertext) -> BfvCiphertext {
        let sv = s % self.params.t;
        let mut c0 = ct.c0.neg(self.params.moduli);
        let c1 = ct.c1.neg(self.params.moduli);
        if sv != 0 {
            for (k, &q) in self.params.moduli.iter().enumerate() {
                c0.limb_mut(k)[0] = add_mod(c0.limb(k)[0], mul_mod(self.delta_mod_q[k], sv, q), q);
            }
        }
        BfvCiphertext { c0, c1 }
    }

    /// Homomorphic multiplication with a plaintext polynomial `ct * pt` (centered for minimal noise).
    #[must_use]
    pub fn mul_plain(&self, ct: &BfvCiphertext, pt: &BfvPlaintext) -> BfvCiphertext {
        let n = self.params.n;
        let t = self.params.t;
        let half_t = t / 2;
        let mut pt_rns = RnsPoly::zero(n, self.params.moduli.len());
        for (k, &q) in self.params.moduli.iter().enumerate() {
            for (dst, &m_raw) in pt_rns.limb_mut(k).iter_mut().zip(pt.coeffs.iter()) {
                let m = m_raw % t;
                *dst = if m <= half_t { m } else { q - (t - m) };
            }
        }
        BfvCiphertext {
            c0: ct.c0.mul_coeff(&pt_rns, &self.q_tables),
            c1: ct.c1.mul_coeff(&pt_rns, &self.q_tables),
        }
    }

    /// Homomorphic multiplication by a scalar `s ∈ F_t` (centered in `[-(t-1)/2, (t-1)/2]`).
    #[must_use]
    pub fn mul_plain_scalar(&self, ct: &BfvCiphertext, s: u64) -> BfvCiphertext {
        let sv = s % self.params.t;
        if sv == 0 {
            return BfvCiphertext::zero(self.params.n, self.params.moduli.len());
        }
        if sv == 1 {
            return ct.clone();
        }
        let centered = if sv <= self.params.t / 2 {
            sv as i64
        } else {
            -((self.params.t - sv) as i64)
        };
        BfvCiphertext {
            c0: ct.c0.scale_signed(centered, self.params.moduli),
            c1: ct.c1.scale_signed(centered, self.params.moduli),
        }
    }

    /// Extends a polynomial in `R_Q` (coefficient domain) by lifting each centered coefficient in
    /// `(-(Q-1)/2, (Q-1)/2]` to the auxiliary RNS basis `P`.
    fn extend_q_to_p(&self, poly: &RnsPoly) -> RnsPoly {
        let n = self.params.n;
        let lq = self.q_tables.len();
        let lp = self.p_tables.len();
        let mut ext = RnsPoly::zero(n, lp);
        let mut res = [0u64; MAX_RNS_LIMBS];
        for i in 0..n {
            for (k, slot) in res[..lq].iter_mut().enumerate() {
                *slot = poly.limb(k)[i];
            }
            let (mag, neg) = self.q_crt.reconstruct_centered(&res[..lq]);
            for (j, tbl) in self.p_tables.iter().enumerate() {
                ext.limb_mut(j)[i] = signed_big_rem(&mag, neg, tbl.q);
            }
        }
        ext
    }

    /// Computes exact `round(t * z / Q) mod Q` for a polynomial `z` whose exact integer
    /// coefficients lie in `(-Q*P/2, Q*P/2)` given by residues `(z_q, z_p)` in coefficient domain.
    ///
    /// Uses the exact decomposition `z = u + v * Q` with `u = z mod Q ∈ [0, Q)` and
    /// `v = (z - u) / Q ∈ (-P/2, P/2)`, so `round(t * z / Q) = t * v + round(t * u / Q)`.
    fn exact_scale_round_t_over_q(&self, z_q: &RnsPoly, z_p: &RnsPoly) -> RnsPoly {
        let n = self.params.n;
        let lq = self.q_tables.len();
        let lp = self.p_tables.len();
        let mut out = RnsPoly::zero(n, lq);
        let mut res_q = [0u64; MAX_RNS_LIMBS];
        let mut res_p = [0u64; BIG_LIMBS];

        for i in 0..n {
            for (k, slot) in res_q[..lq].iter_mut().enumerate() {
                *slot = z_q.limb(k)[i];
            }
            let u = self.q_crt.reconstruct(&res_q[..lq]);
            let w = round_mul_div(&u, self.params.t, &self.q_crt.product);

            for (j, slot) in res_p[..lp].iter_mut().enumerate() {
                let pj = self.p_tables[j].q;
                let u_mod_p = u.rem_u64(pj);
                let diff = sub_mod(z_p.limb(j)[i], u_mod_p, pj);
                *slot = mul_mod(diff, self.q_inv_mod_p[j], pj);
            }
            let (v_mag, v_neg) = self.p_crt.reconstruct_centered(&res_p[..lp]);

            for (k, &qk) in self.params.moduli.iter().enumerate() {
                let v_mod_q = signed_big_rem(&v_mag, v_neg, qk);
                let tv = mul_mod(self.t_mod_q[k], v_mod_q, qk);
                out.limb_mut(k)[i] = add_mod(tv, w % qk, qk);
            }
        }
        out
    }

    /// Homomorphic ciphertext multiplication `a * b` with exact `round(t/Q * ...)` scaling and
    /// RNS-CRT gadget relinearization back to `(c0, c1)`.
    #[must_use]
    pub fn mul_ct(
        &self,
        a: &BfvCiphertext,
        b: &BfvCiphertext,
        rlk: &RelinearizationKey,
    ) -> BfvCiphertext {
        // 1. Lift centered coefficients of `a` and `b` into auxiliary basis `P`.
        let mut a0_q = a.c0.clone();
        let mut a1_q = a.c1.clone();
        let mut b0_q = b.c0.clone();
        let mut b1_q = b.c1.clone();
        let mut a0_p = self.extend_q_to_p(&a0_q);
        let mut a1_p = self.extend_q_to_p(&a1_q);
        let mut b0_p = self.extend_q_to_p(&b0_q);
        let mut b1_p = self.extend_q_to_p(&b1_q);

        // 2. Forward NTT and exact tensor product in `Q ∪ P`.
        let (z0_q, z1_q, z2_q) =
            tensor_mul_rns(&mut a0_q, &mut a1_q, &mut b0_q, &mut b1_q, &self.q_tables);
        let (z0_p, z1_p, z2_p) =
            tensor_mul_rns(&mut a0_p, &mut a1_p, &mut b0_p, &mut b1_p, &self.p_tables);

        // 3. Exact `round(t * z_i / Q) mod Q`.
        let mut r0 = self.exact_scale_round_t_over_q(&z0_q, &z0_p);
        let mut r1 = self.exact_scale_round_t_over_q(&z1_q, &z1_p);
        let r2 = self.exact_scale_round_t_over_q(&z2_q, &z2_p);

        // 4. Relinearize `r2` via RNS-CRT gadget decomposition (centered residues `r2 mod q_k`).
        let n = self.params.n;
        let moduli = self.params.moduli;
        let l = moduli.len();
        let mut digit = RnsPoly::zero(n, l);
        for (k, (&qk, (rk0, rk1))) in moduli.iter().zip(rlk.keys.iter()).enumerate() {
            let half_qk = qk >> 1;
            let src = r2.limb(k);
            for (j, &qj) in moduli.iter().enumerate() {
                let dst = digit.limb_mut(j);
                for (d, &v) in dst.iter_mut().zip(src.iter()) {
                    *d = if v <= half_qk {
                        v % qj
                    } else {
                        let mag = (qk - v) % qj;
                        if mag == 0 { 0 } else { qj - mag }
                    };
                }
            }
            digit.forward_ntt(&self.q_tables);

            let mut rk0_ntt = rk0.clone();
            let mut rk1_ntt = rk1.clone();
            rk0_ntt.forward_ntt(&self.q_tables);
            rk1_ntt.forward_ntt(&self.q_tables);
            for (j, tbl) in self.q_tables.iter().enumerate() {
                let qj = tbl.q;
                let dj = digit.limb(j);
                for (x, &d) in rk0_ntt.limb_mut(j).iter_mut().zip(dj) {
                    *x = mul_mod(*x, d, qj);
                }
                for (x, &d) in rk1_ntt.limb_mut(j).iter_mut().zip(dj) {
                    *x = mul_mod(*x, d, qj);
                }
            }
            rk0_ntt.inverse_ntt(&self.q_tables);
            rk1_ntt.inverse_ntt(&self.q_tables);
            r0.add_assign(&rk0_ntt, moduli);
            r1.add_assign(&rk1_ntt, moduli);
        }

        BfvCiphertext { c0: r0, c1: r1 }
    }
}

fn tensor_mul_rns(
    a0: &mut RnsPoly,
    a1: &mut RnsPoly,
    b0: &mut RnsPoly,
    b1: &mut RnsPoly,
    tables: &[NttTable],
) -> (RnsPoly, RnsPoly, RnsPoly) {
    a0.forward_ntt(tables);
    a1.forward_ntt(tables);
    b0.forward_ntt(tables);
    b1.forward_ntt(tables);
    let n = a0.n;
    let l = tables.len();
    let mut z0 = RnsPoly::zero(n, l);
    let mut z1 = RnsPoly::zero(n, l);
    let mut z2 = RnsPoly::zero(n, l);
    for (k, tbl) in tables.iter().enumerate() {
        let q = tbl.q;
        let la0 = a0.limb(k);
        let la1 = a1.limb(k);
        let lb0 = b0.limb(k);
        let lb1 = b1.limb(k);
        let lz0 = z0.limb_mut(k);
        let lz1 = z1.limb_mut(k);
        let lz2 = z2.limb_mut(k);
        for i in 0..n {
            lz0[i] = mul_mod(la0[i], lb0[i], q);
            lz1[i] = add_mod(mul_mod(la0[i], lb1[i], q), mul_mod(la1[i], lb0[i], q), q);
            lz2[i] = mul_mod(la1[i], lb1[i], q);
        }
        tbl.inverse(lz0);
        tbl.inverse(lz1);
        tbl.inverse(lz2);
    }
    (z0, z1, z2)
}

/// Ternary BFV secret key. Zeroized on drop, non-`Clone`, redacted `Debug`.
pub struct BfvSecretKey {
    n: usize,
    coeffs: Vec<i8>,
    s_rns: RnsPoly,
}

impl BfvSecretKey {
    /// Returns the ring degree `N`.
    #[must_use]
    pub const fn n(&self) -> usize {
        self.n
    }
}

impl fmt::Debug for BfvSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BfvSecretKey")
            .field("n", &self.n)
            .field("coeffs", &"[REDACTED]")
            .finish()
    }
}

impl Drop for BfvSecretKey {
    fn drop(&mut self) {
        zeroize_slice(&mut self.coeffs);
        zeroize_slice(&mut self.s_rns.data);
    }
}

/// BFV public key `(b = -(a * s + e), a)` in RNS coefficient form.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BfvPublicKey {
    b: RnsPoly,
    a: RnsPoly,
}

/// BFV relinearization key using RNS-CRT gadget decomposition (one key pair per modulus `q_k`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelinearizationKey {
    keys: Vec<(RnsPoly, RnsPoly)>,
}

/// BFV plaintext polynomial of degree `< N` with coefficients reduced mod `t`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BfvPlaintext {
    /// Coefficients `m_0, ..., m_{N-1} ∈ [0, t)`.
    pub coeffs: Vec<u64>,
}

/// BFV ciphertext `(c0, c1)` in RNS coefficient form.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BfvCiphertext {
    c0: RnsPoly,
    c1: RnsPoly,
}

impl BfvCiphertext {
    fn zero(n: usize, num_limbs: usize) -> Self {
        Self {
            c0: RnsPoly::zero(n, num_limbs),
            c1: RnsPoly::zero(n, num_limbs),
        }
    }
}

// ============================================================================================== //
// 4. OMR Parameter Profiles, PVW Clues, and Paterson–Stockmeyer Range Indicator                  //
// ============================================================================================== //

/// Combined parameters for the 2-layer PVW + RNS-BFV OMR engine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OmrParams {
    /// Underlying RNS-BFV parameters.
    pub bfv: BfvParams,
    /// PVW secret dimension `n`.
    pub pvw_n: usize,
    /// PVW public-key sample count `m` (rows of `A` and `B`).
    pub pvw_m: usize,
    /// PVW lane count `ell` (product of `ell` range-indicator checks).
    pub pvw_ell: usize,
    /// Range-indicator threshold `r_max`: `P(x) = 1` iff `|x| <= r_max` (centered in `F_t`).
    pub r_max: u16,
    /// Centered binomial parameter for PVW key-generation noise `E`.
    pub pvw_eta: u8,
    /// Centered binomial parameter for PVW clue noise `e2` (`0` omits `e2`).
    pub pvw_e2_eta: u8,
}

impl OmrParams {
    /// Production parameters (~128-bit post-quantum security).
    ///
    /// - BFV: `N = 16384`, `t = 257`, 5-limb 50-bit RNS (`log2 Q ≈ 250`), ternary `s`, `eta = 2`.
    /// - PVW: `n = 512`, `m = 512`, `ell = 4`, `r_max = 36`, `eta = 1`, `e2_eta = 1`.
    /// - Multiplicative depth: `ceil(log2 128) + 1 + ceil(log2 4) = 10`.
    /// - False-positive rate per non-matching clue: `(73 / 257)^4 ≈ 6.5e-3` (filtered by 64-bit
    ///   integrity tags during recovery).
    pub const PRODUCTION: Self = Self {
        bfv: BfvParams {
            n: 16_384,
            t: 257,
            moduli: &CANONICAL_MODULI_50,
            eta: 2,
        },
        pvw_n: 512,
        pvw_m: 512,
        pvw_ell: 4,
        r_max: 36,
        pvw_eta: 1,
        pvw_e2_eta: 1,
    };

    /// Production parameters with `ell = 8` for lower false-positive rate (`≈ 4.2e-5`, depth 11).
    pub const PRODUCTION_LOW_FP: Self = Self {
        pvw_ell: 8,
        ..Self::PRODUCTION
    };

    /// Toy parameters for unit testing ONLY — NOT cryptographically secure.
    ///
    /// `pvw_m = 8, pvw_eta = 1, pvw_e2_eta = 1, r_max = 9` guarantees `|r^T E + e2| <= 9`
    /// deterministically (zero false negatives), while `(19 / 101)^4 ≈ 1.25e-3` keeps false
    /// positives negligible and depth `7 + 2 = 9` fits 4-limb 200-bit RNS with >55 bits of margin.
    pub const TEST_FAST: Self = Self {
        bfv: BfvParams {
            n: 64,
            t: 101,
            moduli: &[
                CANONICAL_MODULI_50[0],
                CANONICAL_MODULI_50[1],
                CANONICAL_MODULI_50[2],
                CANONICAL_MODULI_50[3],
            ],
            eta: 2,
        },
        pvw_n: 8,
        pvw_m: 8,
        pvw_ell: 4,
        r_max: 9,
        pvw_eta: 1,
        pvw_e2_eta: 1,
    };

    /// Validates all OMR and BFV parameters.
    pub fn validate(&self) -> Result<(), OmrError> {
        self.bfv.validate()?;
        if self.pvw_n == 0 || self.pvw_n > 2048 {
            return Err(OmrError::InvalidParams("pvw_n must be in 1..=2048"));
        }
        if self.pvw_m == 0 || self.pvw_m > 4096 {
            return Err(OmrError::InvalidParams("pvw_m must be in 1..=4096"));
        }
        if self.pvw_ell == 0 || self.pvw_ell > 16 {
            return Err(OmrError::InvalidParams("pvw_ell must be in 1..=16"));
        }
        if (self.r_max as u64) >= self.bfv.t / 2 {
            return Err(OmrError::InvalidParams("r_max must be < (t - 1) / 2"));
        }
        if self.pvw_eta > 8 || self.pvw_e2_eta > 8 {
            return Err(OmrError::InvalidParams("PVW eta must be in 0..=8"));
        }
        Ok(())
    }

    /// Number of `F_t` symbols required to encode one payload byte.
    #[inline]
    const fn symbols_per_byte(&self) -> usize {
        if self.bfv.t >= 256 { 1 } else { 2 }
    }
}

/// PVW secret key matrix `S ∈ {-1, 0, 1}^{n x ell}`. Zeroized on drop, non-`Clone`, redacted `Debug`.
pub struct PvwSecretKey {
    n: usize,
    ell: usize,
    /// Row-major `S[r * ell + j]`.
    s: Vec<i8>,
}

impl fmt::Debug for PvwSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PvwSecretKey")
            .field("n", &self.n)
            .field("ell", &self.ell)
            .field("s", &"[REDACTED]")
            .finish()
    }
}

impl Drop for PvwSecretKey {
    fn drop(&mut self) {
        zeroize_slice(&mut self.s);
    }
}

/// Public PVW clue key `(seed, B = A * S + E mod t, tag_pk)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PvwClueKey {
    /// OMR parameter profile.
    pub params: OmrParams,
    /// 32-byte seed expanding public matrix `A ∈ Z_t^{m x n}` via SHAKE128 + [`DOMAIN_OMR_PK`].
    pub seed: [u8; 32],
    /// Row-major matrix `B ∈ Z_t^{m x ell}` (`b[row * ell + j]`).
    pub b: Vec<u16>,
    /// Recipient static X25519 public key used with sender ephemeral keys to key [`OmrPayloadTag`]
    /// without revealing the recipient to passive observers or the untrusted OMR server.
    pub tag_pk: [u8; OMR_TAG_EPHEMERAL_PK_BYTES],
}

impl PvwClueKey {
    /// Returns the 32-byte domain-separated fingerprint of this clue key.
    #[must_use]
    pub fn fingerprint(&self) -> [u8; 32] {
        let bytes = self.to_bytes();
        domain_hash(DOMAIN_OMR_PK_ID, &[&bytes]).0
    }

    /// Canonical binary encoding.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(96 + self.b.len() * 2);
        write_header(&mut out, TAG_CLUE_KEY, &self.params);
        out.extend_from_slice(&self.seed);
        out.extend_from_slice(&self.tag_pk);
        out.extend_from_slice(&(self.b.len() as u32).to_le_bytes());
        for &v in &self.b {
            out.extend_from_slice(&v.to_le_bytes());
        }
        out
    }

    /// Strict canonical decoding (rejects malformed, truncated, oversized, or non-canonical bytes).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, OmrError> {
        let mut r = Reader::new(bytes);
        let params = r.read_header(TAG_CLUE_KEY)?;
        let seed = r.read_array::<32>()?;
        let tag_pk = r.read_array::<OMR_TAG_EPHEMERAL_PK_BYTES>()?;
        if is_low_order_point(&tag_pk) {
            return Err(OmrError::InvalidEncoding("low-order clue key tag_pk"));
        }
        let count = r.read_u32()? as usize;
        let expected = params
            .pvw_m
            .checked_mul(params.pvw_ell)
            .ok_or(OmrError::InvalidEncoding("clue key size overflow"))?;
        if count != expected {
            return Err(OmrError::InvalidEncoding("clue key B length mismatch"));
        }
        let b = r.read_u16_vec_bounded(count, params.bfv.t as u16)?;
        r.finish()?;
        Ok(Self {
            params,
            seed,
            b,
            tag_pk,
        })
    }
}

/// Public detection key supplied to an untrusted server for oblivious scanning.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DetectionKey {
    /// OMR parameter profile.
    pub params: OmrParams,
    /// BFV encryptions of `S_{r, j} mod t` (row-major `dk[r * ell + j]`).
    pub dk: Vec<BfvCiphertext>,
    /// BFV relinearization key.
    pub rlk: RelinearizationKey,
    /// BFV public key.
    pub pk_bfv: BfvPublicKey,
}

impl DetectionKey {
    /// Canonical binary encoding.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        write_header(&mut out, TAG_DETECTION_KEY, &self.params);
        write_rns(&mut out, &self.pk_bfv.b);
        write_rns(&mut out, &self.pk_bfv.a);
        out.extend_from_slice(&(self.rlk.keys.len() as u32).to_le_bytes());
        for (rk0, rk1) in &self.rlk.keys {
            write_rns(&mut out, rk0);
            write_rns(&mut out, rk1);
        }
        out.extend_from_slice(&(self.dk.len() as u32).to_le_bytes());
        for ct in &self.dk {
            write_ct(&mut out, ct);
        }
        out
    }

    /// Strict canonical decoding.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, OmrError> {
        let mut r = Reader::new(bytes);
        let params = r.read_header(TAG_DETECTION_KEY)?;
        let n = params.bfv.n;
        let moduli = params.bfv.moduli;
        let pk_b = r.read_rns(n, moduli)?;
        let pk_a = r.read_rns(n, moduli)?;
        let rlk_len = r.read_u32()? as usize;
        if rlk_len != moduli.len() {
            return Err(OmrError::InvalidEncoding("rlk length mismatch"));
        }
        let mut keys = Vec::with_capacity(rlk_len);
        for _ in 0..rlk_len {
            let rk0 = r.read_rns(n, moduli)?;
            let rk1 = r.read_rns(n, moduli)?;
            keys.push((rk0, rk1));
        }
        let dk_len = r.read_u32()? as usize;
        let expected_dk = params
            .pvw_n
            .checked_mul(params.pvw_ell)
            .ok_or(OmrError::InvalidEncoding("dk size overflow"))?;
        if dk_len != expected_dk {
            return Err(OmrError::InvalidEncoding("dk length mismatch"));
        }
        let ct_bytes = 2 * n * moduli.len() * 8;
        if r.remaining() < dk_len.saturating_mul(ct_bytes) {
            return Err(OmrError::InvalidEncoding("truncated detection key"));
        }
        let mut dk = Vec::with_capacity(dk_len);
        for _ in 0..dk_len {
            dk.push(r.read_ct(n, moduli)?);
        }
        r.finish()?;
        Ok(Self {
            params,
            dk,
            rlk: RelinearizationKey { keys },
            pk_bfv: BfvPublicKey { b: pk_b, a: pk_a },
        })
    }
}

/// Recipient secret key for decrypting compressed OMR digests.
///
/// Zeroized on drop, non-`Clone`, redacted `Debug`.
pub struct OmrSecretKey {
    /// OMR parameter profile.
    pub params: OmrParams,
    /// Underlying BFV secret key.
    pub bfv_sk: BfvSecretKey,
    /// Underlying PVW secret key.
    pub pvw_sk: PvwSecretKey,
    /// Static X25519 secret key used to authenticate recovered [`OmrPayloadTag`]s.
    tag_sk: [u8; 32],
    /// Matching static X25519 public key (bound into the MAC transcript).
    tag_pk: [u8; OMR_TAG_EPHEMERAL_PK_BYTES],
    clue_key_hash: [u8; 32],
}

impl OmrSecretKey {
    /// Returns the recipient's clue-key fingerprint (public identifier; never used as a MAC key).
    #[must_use]
    pub const fn clue_key_fingerprint(&self) -> &[u8; 32] {
        &self.clue_key_hash
    }

    /// Decrypts a PVW clue's centered residual `b - a * S ∈ [-(t-1)/2, (t-1)/2]` per lane.
    pub fn decrypt_clue_residuals(&self, clue: &OmrClue) -> Result<Vec<i32>, OmrError> {
        let n = self.params.pvw_n;
        let ell = self.params.pvw_ell;
        let t = self.params.bfv.t;
        if clue.a.len() != n || clue.b.len() != ell {
            return Err(OmrError::DimensionMismatch("clue dimensions"));
        }
        let half = (t / 2) as i64;
        let mut out = Vec::with_capacity(ell);
        for j in 0..ell {
            let mut dot = 0i64;
            for r in 0..n {
                dot += (clue.a[r] as i64) * (self.pvw_sk.s[r * ell + j] as i64);
            }
            let diff = (clue.b[j] as i64 - dot).rem_euclid(t as i64);
            let centered = if diff <= half { diff } else { diff - t as i64 };
            out.push(centered as i32);
        }
        Ok(out)
    }
}

impl fmt::Debug for OmrSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OmrSecretKey")
            .field("params", &self.params)
            .field("bfv_sk", &self.bfv_sk)
            .field("pvw_sk", &self.pvw_sk)
            .field("tag_sk", &"[REDACTED]")
            .finish()
    }
}

impl Drop for OmrSecretKey {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.tag_sk);
        zeroize_bytes(&mut self.clue_key_hash);
    }
}

/// Key-private PVW clue attached to a published message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OmrClue {
    /// Vector `a = r^T A mod t` (length `pvw_n`).
    pub a: Vec<u16>,
    /// Vector `b = r^T B + e2 mod t` (length `pvw_ell`).
    pub b: Vec<u16>,
}

impl OmrClue {
    /// Canonical binary encoding.
    #[must_use]
    pub fn to_bytes(&self, params: &OmrParams) -> Vec<u8> {
        let mut out = Vec::with_capacity(48 + (self.a.len() + self.b.len()) * 2);
        write_header(&mut out, TAG_CLUE, params);
        out.extend_from_slice(&(self.a.len() as u32).to_le_bytes());
        for &v in &self.a {
            out.extend_from_slice(&v.to_le_bytes());
        }
        out.extend_from_slice(&(self.b.len() as u32).to_le_bytes());
        for &v in &self.b {
            out.extend_from_slice(&v.to_le_bytes());
        }
        out
    }

    /// Strict canonical decoding.
    pub fn from_bytes(bytes: &[u8]) -> Result<(OmrParams, Self), OmrError> {
        let mut r = Reader::new(bytes);
        let params = r.read_header(TAG_CLUE)?;
        let alen = r.read_u32()? as usize;
        if alen != params.pvw_n {
            return Err(OmrError::InvalidEncoding("clue a length mismatch"));
        }
        let a = r.read_u16_vec_bounded(alen, params.bfv.t as u16)?;
        let blen = r.read_u32()? as usize;
        if blen != params.pvw_ell {
            return Err(OmrError::InvalidEncoding("clue b length mismatch"));
        }
        let b = r.read_u16_vec_bounded(blen, params.bfv.t as u16)?;
        r.finish()?;
        Ok((params, Self { a, b }))
    }
}

/// Secret-keyed payload integrity tag bound to an ephemeral-static X25519 shared secret.
///
/// Because the MAC is keyed by `x25519(ephemeral_sk, recipient_tag_pk)`, an untrusted OMR server
/// or passive observer holding only public [`PvwClueKey`]s and [`OmrItem`]s cannot compute or
/// verify the tag and gains zero recipient-identifying information. Only the holder of
/// [`OmrSecretKey`] can verify it during [`recover`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OmrPayloadTag {
    /// Fresh sender ephemeral X25519 public key (`32` bytes).
    pub ephemeral_pk: [u8; OMR_TAG_EPHEMERAL_PK_BYTES],
    /// 64-bit domain-separated MAC keyed by the shared secret.
    pub mac: [u8; OMR_TAG_BYTES],
}

/// A published message item scanned by the OMR server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OmrItem {
    /// Key-private PVW clue.
    pub clue: OmrClue,
    /// Fixed-length payload bytes (all items in a batch must share the same length).
    pub payload: Vec<u8>,
    /// Secret-keyed integrity tag computed via [`compute_payload_tag`].
    pub tag: OmrPayloadTag,
}

/// A message recovered by the recipient after decrypting and authenticating an [`OmrDigest`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveredMessage {
    /// Zero-based index of the item in the scanned batch.
    pub index: usize,
    /// Authenticated payload bytes.
    pub payload: Vec<u8>,
}

/// Expands the public PVW matrix `A ∈ Z_t^{m x n}` deterministically from `seed`.
fn expand_pvw_a(params: &OmrParams, seed: &[u8; 32]) -> Vec<u16> {
    let mut xof = Shake128::new();
    xof.update(DOMAIN_OMR_PK.as_bytes());
    xof.update(&[0u8]);
    xof.update(seed);
    xof.update(&(params.pvw_m as u32).to_le_bytes());
    xof.update(&(params.pvw_n as u32).to_le_bytes());
    xof.update(&params.bfv.t.to_le_bytes());
    let mut reader = xof.finalize_xof();
    let total = params.pvw_m * params.pvw_n;
    let mut a = Vec::with_capacity(total);
    for _ in 0..total {
        a.push(sample_uniform_u64(&mut reader, params.bfv.t) as u16);
    }
    a
}

/// Generates a fresh `(OmrSecretKey, PvwClueKey, DetectionKey)` triple using OS entropy.
pub fn keygen(params: OmrParams) -> Result<(OmrSecretKey, PvwClueKey, DetectionKey), OmrError> {
    let mut seed = os_random_32();
    let out = keygen_from_seed(params, seed);
    zeroize_bytes(&mut seed);
    out
}

/// Deterministically generates `(OmrSecretKey, PvwClueKey, DetectionKey)` from `seed`.
pub fn keygen_from_seed(
    params: OmrParams,
    seed: [u8; 32],
) -> Result<(OmrSecretKey, PvwClueKey, DetectionKey), OmrError> {
    params.validate()?;
    let ctx = BfvContext::new(params.bfv)?;
    let mut rng = prg_reader(b"OMR.KEYGEN", &seed);

    let mut bfv_seed = [0u8; 32];
    rng.squeeze(&mut bfv_seed);
    let (bfv_sk, pk_bfv, rlk) = ctx.keygen_from_seed(bfv_seed);
    zeroize_bytes(&mut bfv_seed);

    let mut a_seed = [0u8; 32];
    rng.squeeze(&mut a_seed);
    let a = expand_pvw_a(&params, &a_seed);

    let n = params.pvw_n;
    let m = params.pvw_m;
    let ell = params.pvw_ell;
    let t = params.bfv.t;
    let s = sample_ternary_vec(&mut rng, n * ell);

    let mut b = vec![0u16; m * ell];
    for row in 0..m {
        for j in 0..ell {
            let mut acc = 0i64;
            for r in 0..n {
                acc += (a[row * n + r] as i64) * (s[r * ell + j] as i64);
            }
            let e = sample_cbd(&mut rng, params.pvw_eta) as i64;
            b[row * ell + j] = (acc + e).rem_euclid(t as i64) as u16;
        }
    }

    let (tag_sk, tag_pk) = loop {
        let mut cand_sk = [0u8; 32];
        rng.squeeze(&mut cand_sk);
        let cand_pk = x25519_basepoint(&cand_sk);
        if !is_low_order_point(&cand_pk) {
            break (cand_sk, cand_pk);
        }
        zeroize_bytes(&mut cand_sk);
    };

    let clue_key = PvwClueKey {
        params,
        seed: a_seed,
        b,
        tag_pk,
    };
    let clue_key_hash = clue_key.fingerprint();

    let mut dk = Vec::with_capacity(n * ell);
    let mut enc_seed = [0u8; 32];
    for &sv in &s {
        rng.squeeze(&mut enc_seed);
        let mv = (sv as i64).rem_euclid(t as i64) as u64;
        dk.push(ctx.encrypt_scalar_from_seed(&pk_bfv, mv, enc_seed));
    }
    zeroize_bytes(&mut enc_seed);

    let sk = OmrSecretKey {
        params,
        bfv_sk,
        pvw_sk: PvwSecretKey { n, ell, s },
        tag_sk,
        tag_pk,
        clue_key_hash,
    };
    let detection_key = DetectionKey {
        params,
        dk,
        rlk,
        pk_bfv,
    };
    Ok((sk, clue_key, detection_key))
}

/// Generates a fresh PVW clue for `clue_key` using OS entropy.
pub fn generate_clue(clue_key: &PvwClueKey) -> Result<OmrClue, OmrError> {
    let mut seed = os_random_32();
    let clue = generate_clue_from_seed(clue_key, seed);
    zeroize_bytes(&mut seed);
    clue
}

/// Deterministically generates a PVW clue for `clue_key` from `seed`.
pub fn generate_clue_from_seed(clue_key: &PvwClueKey, seed: [u8; 32]) -> Result<OmrClue, OmrError> {
    let params = clue_key.params;
    params.validate()?;
    let n = params.pvw_n;
    let m = params.pvw_m;
    let ell = params.pvw_ell;
    let t = params.bfv.t as i64;
    if clue_key.b.len() != m * ell {
        return Err(OmrError::DimensionMismatch("clue_key.b"));
    }

    let mat_a = expand_pvw_a(&params, &clue_key.seed);
    let mut rng = prg_reader(b"OMR.CLUE", &seed);
    let mut r_vec = loop {
        let v = sample_ternary_vec(&mut rng, m);
        if v.iter().any(|&x| x != 0) {
            break v;
        }
    };

    let mut a = vec![0i64; n];
    let mut b = vec![0i64; ell];
    for (row, &rv) in r_vec.iter().enumerate() {
        if rv == 0 {
            continue;
        }
        let sign = rv as i64;
        let a_row = &mat_a[row * n..(row + 1) * n];
        for (dst, &av) in a.iter_mut().zip(a_row.iter()) {
            *dst += sign * av as i64;
        }
        let b_row = &clue_key.b[row * ell..(row + 1) * ell];
        for (dst, &bv) in b.iter_mut().zip(b_row.iter()) {
            *dst += sign * bv as i64;
        }
    }
    zeroize_slice(&mut r_vec);

    if params.pvw_e2_eta > 0 {
        for dst in &mut b {
            *dst += sample_cbd(&mut rng, params.pvw_e2_eta) as i64;
        }
    }
    let a = a.into_iter().map(|v| v.rem_euclid(t) as u16).collect();
    let b = b.into_iter().map(|v| v.rem_euclid(t) as u16).collect();
    Ok(OmrClue { a, b })
}

fn compute_mac_from_shared(
    shared: &[u8; 32],
    ephemeral_pk: &[u8; OMR_TAG_EPHEMERAL_PK_BYTES],
    recipient_tag_pk: &[u8; OMR_TAG_EPHEMERAL_PK_BYTES],
    payload: &[u8],
) -> [u8; OMR_TAG_BYTES] {
    let h = domain_hash(
        DOMAIN_OMR_TAG,
        &[shared, ephemeral_pk, recipient_tag_pk, payload],
    );
    let mut mac = [0u8; OMR_TAG_BYTES];
    mac.copy_from_slice(&h.0[..OMR_TAG_BYTES]);
    mac
}

/// Computes a key-private, secret-keyed 64-bit payload integrity tag for `clue_key` using fresh OS
/// entropy so passive observers holding only public clue keys cannot link items to recipients.
pub fn compute_payload_tag(
    clue_key: &PvwClueKey,
    payload: &[u8],
) -> Result<OmrPayloadTag, OmrError> {
    let mut seed = os_random_32();
    let tag = compute_payload_tag_from_seed(clue_key, payload, seed);
    zeroize_bytes(&mut seed);
    tag
}

/// Deterministic variant of [`compute_payload_tag`] deriving the ephemeral X25519 secret from
/// `seed`.
pub fn compute_payload_tag_from_seed(
    clue_key: &PvwClueKey,
    payload: &[u8],
    seed: [u8; 32],
) -> Result<OmrPayloadTag, OmrError> {
    if is_low_order_point(&clue_key.tag_pk) {
        return Err(OmrError::InvalidParams("low-order clue_key.tag_pk"));
    }
    let mut rng = prg_reader(b"OMR.TAG_EPH", &seed);
    let mut eph_sk = [0u8; 32];
    rng.squeeze(&mut eph_sk);
    let ephemeral_pk = x25519_basepoint(&eph_sk);
    let mut shared = x25519(&eph_sk, &clue_key.tag_pk);
    zeroize_bytes(&mut eph_sk);
    if is_low_order_point(&ephemeral_pk) || ct_eq_slice(&shared, &[0u8; 32]) {
        zeroize_bytes(&mut shared);
        return Err(OmrError::Arithmetic(
            "degenerate X25519 shared secret for OMR tag",
        ));
    }
    let mac = compute_mac_from_shared(&shared, &ephemeral_pk, &clue_key.tag_pk, payload);
    zeroize_bytes(&mut shared);
    Ok(OmrPayloadTag { ephemeral_pk, mac })
}

/// Constant-time verification of a payload integrity tag using the recipient's [`OmrSecretKey`].
///
/// Requires the recipient's secret key (`sk.tag_sk`); public [`PvwClueKey`] holders cannot verify
/// tags.
#[must_use]
pub fn verify_payload_tag(sk: &OmrSecretKey, payload: &[u8], tag: &OmrPayloadTag) -> bool {
    if is_low_order_point(&tag.ephemeral_pk) {
        return false;
    }
    let mut shared = x25519(&sk.tag_sk, &tag.ephemeral_pk);
    if ct_eq_slice(&shared, &[0u8; 32]) {
        zeroize_bytes(&mut shared);
        return false;
    }
    let expected = compute_mac_from_shared(&shared, &tag.ephemeral_pk, &sk.tag_pk, payload);
    zeroize_bytes(&mut shared);
    ct_eq_slice(&expected, &tag.mac)
}

/// Convenience helper constructing an [`OmrItem`] with a fresh clue and secret-keyed integrity tag.
pub fn build_item(clue_key: &PvwClueKey, payload: Vec<u8>) -> Result<OmrItem, OmrError> {
    let clue = generate_clue(clue_key)?;
    let tag = compute_payload_tag(clue_key, &payload)?;
    Ok(OmrItem { clue, payload, tag })
}

/// Deterministic variant of [`build_item`].
pub fn build_item_from_seed(
    clue_key: &PvwClueKey,
    payload: Vec<u8>,
    seed: [u8; 32],
) -> Result<OmrItem, OmrError> {
    let clue = generate_clue_from_seed(clue_key, seed)?;
    let tag = compute_payload_tag_from_seed(clue_key, &payload, seed)?;
    Ok(OmrItem { clue, payload, tag })
}

/// Computes the even range-indicator polynomial `Q(y) ∈ F_t[y]` of degree `<= (t - 1) / 2` such
/// that `Q(x^2) = 1` iff `min(x, t - x) <= r_max`, else `0`, via exact Lagrange interpolation.
fn range_indicator_even_poly(t: u64, r_max: u16) -> Vec<u64> {
    let d = ((t - 1) / 2) as usize;
    let ys: Vec<u64> = (0..=d).map(|k| mul_mod(k as u64, k as u64, t)).collect();
    let mut poly = vec![0u64; d + 1];

    let max_k = (r_max as usize).min(d);
    for k in 0..=max_k {
        let mut basis = vec![0u64; d + 1];
        basis[0] = 1;
        let mut cur_deg = 0usize;
        let mut denom = 1u64;
        for (m, &ym) in ys.iter().enumerate() {
            if m == k {
                continue;
            }
            let neg_ym = neg_mod(ym, t);
            for j in (1..=cur_deg + 1).rev() {
                basis[j] = add_mod(basis[j - 1], mul_mod(basis[j], neg_ym, t), t);
            }
            basis[0] = mul_mod(basis[0], neg_ym, t);
            cur_deg += 1;
            denom = mul_mod(denom, sub_mod(ys[k], ym, t), t);
        }
        let inv_denom = mod_inv_prime(denom, t);
        for (dst, &bv) in poly.iter_mut().zip(basis.iter()) {
            *dst = add_mod(*dst, mul_mod(bv, inv_denom, t), t);
        }
    }

    while poly.len() > 1 && *poly.last().unwrap_or(&0) == 0 {
        poly.pop();
    }
    poly
}

/// Evaluates `Q(y)` homomorphically via depth-optimal recursive Paterson–Stockmeyer (BSGS).
fn eval_poly_paterson_stockmeyer(
    ctx: &BfvContext,
    rlk: &RelinearizationKey,
    ct_y: &BfvCiphertext,
    coeffs: &[u64],
) -> BfvCiphertext {
    let mut len = coeffs.len();
    while len > 1 && coeffs[len - 1] == 0 {
        len -= 1;
    }
    let coeffs = &coeffs[..len];
    if coeffs.is_empty() || (len == 1 && coeffs[0] == 0) {
        return BfvCiphertext::zero(ctx.params.n, ctx.params.moduli.len());
    }
    if len == 1 {
        return ctx.trivial_scalar(coeffs[0]);
    }
    if len == 2 {
        let mut out = ctx.mul_plain_scalar(ct_y, coeffs[1]);
        out = ctx.add_plain_scalar(&out, coeffs[0]);
        return out;
    }

    // Choose power-of-two baby-step size `b ≈ sqrt(len)`.
    let mut b = 2usize;
    while (b * 2) * (b * 2) <= len {
        b *= 2;
    }

    // Baby steps `baby[j] = y^j` for `j = 1..=b` in a balanced depth tree.
    let mut baby: Vec<Option<BfvCiphertext>> = vec![None; b + 1];
    baby[1] = Some(ct_y.clone());
    for j in 2..=b {
        let left = j / 2;
        let right = j - left;
        let prod = ctx.mul_ct(
            baby[left].as_ref().expect("baby step populated"),
            baby[right].as_ref().expect("baby step populated"),
            rlk,
        );
        baby[j] = Some(prod);
    }

    // Giant powers `giant[r] = y^{2^r * b}` while `2^r * b < len`.
    let mut giant = Vec::new();
    let mut cur = baby[b].clone().expect("baby[b] populated");
    let mut stride = b;
    while stride < len {
        giant.push((stride, cur.clone()));
        stride <<= 1;
        if stride < len {
            cur = ctx.mul_ct(&cur, &cur, rlk);
        }
    }

    ps_recurse(ctx, rlk, &baby, &giant, coeffs, b)
}

fn ps_recurse(
    ctx: &BfvContext,
    rlk: &RelinearizationKey,
    baby: &[Option<BfvCiphertext>],
    giant: &[(usize, BfvCiphertext)],
    coeffs: &[u64],
    b: usize,
) -> BfvCiphertext {
    let mut len = coeffs.len();
    while len > 0 && coeffs[len - 1] == 0 {
        len -= 1;
    }
    if len == 0 {
        return BfvCiphertext::zero(ctx.params.n, ctx.params.moduli.len());
    }
    let coeffs = &coeffs[..len];
    if len <= b {
        let mut acc = ctx.trivial_scalar(coeffs[0]);
        for (j, &c) in coeffs.iter().enumerate().skip(1) {
            if c == 0 {
                continue;
            }
            let term = ctx.mul_plain_scalar(baby[j].as_ref().expect("baby step populated"), c);
            ctx.add_assign(&mut acc, &term);
        }
        return acc;
    }

    // Largest `s = 2^r * b < len`.
    let (s, ys) = giant
        .iter()
        .rev()
        .find(|&&(stride, _)| stride < len)
        .expect("giant power covers len");
    let s = *s;
    let lo = &coeffs[..s];
    let hi = &coeffs[s..];

    let hi_term = if hi.len() == 1 {
        ctx.mul_plain_scalar(ys, hi[0])
    } else {
        let hi_val = ps_recurse(ctx, rlk, baby, giant, hi, b);
        ctx.mul_ct(ys, &hi_val, rlk)
    };
    let lo_val = ps_recurse(ctx, rlk, baby, giant, lo, b);
    ctx.add(&lo_val, &hi_term)
}

/// Evaluates the encrypted indicator bit `w ∈ {0, 1}` for a single PVW clue.
fn eval_clue_indicator(
    ctx: &BfvContext,
    dk: &DetectionKey,
    clue: &OmrClue,
    even_poly: &[u64],
) -> Result<BfvCiphertext, OmrError> {
    let n = dk.params.pvw_n;
    let ell = dk.params.pvw_ell;
    let t = dk.params.bfv.t;
    if clue.a.len() != n || clue.b.len() != ell {
        return Err(OmrError::DimensionMismatch("clue dimensions"));
    }

    let mut lane_bits = Vec::with_capacity(ell);
    for j in 0..ell {
        let mut dot = BfvCiphertext::zero(ctx.params.n, ctx.params.moduli.len());
        for (r, &ar) in clue.a.iter().enumerate() {
            let av = (ar as u64) % t;
            if av == 0 {
                continue;
            }
            let term = ctx.mul_plain_scalar(&dk.dk[r * ell + j], av);
            ctx.add_assign(&mut dot, &term);
        }
        let diff = ctx.sub_from_plain_scalar(clue.b[j] as u64, &dot);
        let y = ctx.mul_ct(&diff, &diff, &dk.rlk);
        let p_val = eval_poly_paterson_stockmeyer(ctx, &dk.rlk, &y, even_poly);
        lane_bits.push(p_val);
    }

    // Balanced product tree across the `ell` lanes.
    while lane_bits.len() > 1 {
        let mut next = Vec::with_capacity(lane_bits.len().div_ceil(2));
        let mut it = lane_bits.into_iter();
        while let Some(a) = it.next() {
            if let Some(b) = it.next() {
                next.push(ctx.mul_ct(&a, &b, &dk.rlk));
            } else {
                next.push(a);
            }
        }
        lane_bits = next;
    }
    Ok(lane_bits.pop().expect("ell >= 1"))
}

// ============================================================================================== //
// 5. Oblivious Server Digest & Recipient Recovery                                                //
// ============================================================================================== //

/// Compressed encrypted digest produced by an untrusted OMR server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OmrDigest {
    /// OMR parameter profile.
    pub params: OmrParams,
    /// Number of scanned items `M`.
    pub batch_len: u32,
    /// Payload byte length (excluding the 8-byte integrity tag).
    pub payload_len: u32,
    /// Configured capacity bound `k_max`.
    pub k_max: u32,
    /// Public 32-byte seed defining the sparse matrix `H`.
    pub digest_seed: [u8; 32],
    /// Bucket counts `D_cnt[u] = sum_i H[u, i] * w_i`.
    pub d_cnt: Vec<BfvCiphertext>,
    /// Bucket low index digit `D_idx_lo[u] = sum_i H[u, i] * (i % t) * w_i`.
    pub d_idx_lo: Vec<BfvCiphertext>,
    /// Bucket high index digit `D_idx_hi[u] = sum_i H[u, i] * (i / t) * w_i`.
    pub d_idx_hi: Vec<BfvCiphertext>,
    /// Bucket quadratic index check `D_idx_sq[u] = sum_i H[u, i] * ((i + 1) mod t)^2 * w_i`.
    pub d_idx_sq: Vec<BfvCiphertext>,
    /// Bucket payload symbols `D_pay[u][s]` (`C` buckets, `S` symbols each).
    pub d_pay: Vec<Vec<BfvCiphertext>>,
}

impl OmrDigest {
    /// Canonical binary encoding.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        write_header(&mut out, TAG_DIGEST, &self.params);
        out.extend_from_slice(&self.batch_len.to_le_bytes());
        out.extend_from_slice(&self.payload_len.to_le_bytes());
        out.extend_from_slice(&self.k_max.to_le_bytes());
        out.extend_from_slice(&self.digest_seed);
        for ct in &self.d_cnt {
            write_ct(&mut out, ct);
        }
        for ct in &self.d_idx_lo {
            write_ct(&mut out, ct);
        }
        for ct in &self.d_idx_hi {
            write_ct(&mut out, ct);
        }
        for ct in &self.d_idx_sq {
            write_ct(&mut out, ct);
        }
        for row in &self.d_pay {
            for ct in row {
                write_ct(&mut out, ct);
            }
        }
        out
    }

    /// Strict canonical decoding.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, OmrError> {
        let mut r = Reader::new(bytes);
        let params = r.read_header(TAG_DIGEST)?;
        let batch_len = r.read_u32()?;
        let payload_len = r.read_u32()?;
        let k_max = r.read_u32()?;
        let digest_seed = r.read_array::<32>()?;

        if k_max == 0 || k_max as usize > MAX_K_MAX {
            return Err(OmrError::InvalidEncoding("invalid k_max"));
        }
        if payload_len as usize > MAX_PAYLOAD_BYTES {
            return Err(OmrError::InvalidEncoding("payload_len exceeds limit"));
        }
        if batch_len as usize > MAX_BATCH_LEN || (batch_len as u64) >= params.bfv.t * params.bfv.t {
            return Err(OmrError::InvalidEncoding("invalid batch_len"));
        }
        let buckets = bucket_count(k_max as usize);
        let sym_count = (payload_len as usize + OMR_AUTH_BYTES) * params.symbols_per_byte();
        let total_cts = buckets
            .checked_mul(4 + sym_count)
            .ok_or(OmrError::InvalidEncoding("digest size overflow"))?;
        let ct_bytes = 2 * params.bfv.n * params.bfv.moduli.len() * 8;
        if r.remaining() < total_cts.saturating_mul(ct_bytes) {
            return Err(OmrError::InvalidEncoding("truncated digest"));
        }

        let n = params.bfv.n;
        let moduli = params.bfv.moduli;
        let d_cnt = r.read_ct_vec(buckets, n, moduli)?;
        let d_idx_lo = r.read_ct_vec(buckets, n, moduli)?;
        let d_idx_hi = r.read_ct_vec(buckets, n, moduli)?;
        let d_idx_sq = r.read_ct_vec(buckets, n, moduli)?;
        let mut d_pay = Vec::with_capacity(buckets);
        for _ in 0..buckets {
            d_pay.push(r.read_ct_vec(sym_count, n, moduli)?);
        }
        r.finish()?;

        Ok(Self {
            params,
            batch_len,
            payload_len,
            k_max,
            digest_seed,
            d_cnt,
            d_idx_lo,
            d_idx_hi,
            d_idx_sq,
            d_pay,
        })
    }
}

#[inline]
fn bucket_count(k_max: usize) -> usize {
    4.max(k_max.saturating_mul(3))
}

/// Sparse column-weight-3 matrix `H ∈ F_t^{C x M}`.
struct SparseMatrix {
    rows: usize,
    cols: usize,
    /// `col_entries[i]` holds `(row, weight)` with `weight ∈ 1..t`.
    col_entries: Vec<Vec<(usize, u64)>>,
}

impl SparseMatrix {
    fn expand(rows: usize, cols: usize, t: u64, seed: &[u8; 32]) -> Self {
        let mut xof = Shake128::new();
        xof.update(DOMAIN_OMR_MATRIX.as_bytes());
        xof.update(&[0u8]);
        xof.update(seed);
        xof.update(&(rows as u32).to_le_bytes());
        xof.update(&(cols as u32).to_le_bytes());
        xof.update(&t.to_le_bytes());
        let mut reader = xof.finalize_xof();

        let col_weight = 3.min(rows);
        let mut col_entries = Vec::with_capacity(cols);
        for _ in 0..cols {
            let mut entries: Vec<(usize, u64)> = Vec::with_capacity(col_weight);
            while entries.len() < col_weight {
                let row = sample_uniform_u64(&mut reader, rows as u64) as usize;
                if entries.iter().any(|&(r, _)| r == row) {
                    continue;
                }
                let weight = 1 + sample_uniform_u64(&mut reader, t - 1);
                entries.push((row, weight));
            }
            col_entries.push(entries);
        }
        Self {
            rows,
            cols,
            col_entries,
        }
    }

    fn weight(&self, row: usize, col: usize) -> u64 {
        self.col_entries[col]
            .iter()
            .find_map(|&(r, w)| if r == row { Some(w) } else { None })
            .unwrap_or(0)
    }

    fn row_cols(&self) -> Vec<Vec<(usize, u64)>> {
        let mut rc = vec![Vec::new(); self.rows];
        for (col, entries) in self.col_entries.iter().enumerate() {
            for &(row, w) in entries {
                rc[row].push((col, w));
            }
        }
        rc
    }
}

fn encode_bytes_to_symbols(payload: &[u8], tag: &OmrPayloadTag, t: u64) -> Vec<u64> {
    let spb = if t >= 256 { 1 } else { 2 };
    let mut out = Vec::with_capacity((payload.len() + OMR_AUTH_BYTES) * spb);
    for &b in payload
        .iter()
        .chain(tag.ephemeral_pk.iter())
        .chain(tag.mac.iter())
    {
        if spb == 1 {
            out.push(b as u64);
        } else {
            out.push((b & 0x0f) as u64);
            out.push((b >> 4) as u64);
        }
    }
    out
}

fn decode_symbols_to_bytes(symbols: &[u64], t: u64) -> Option<Vec<u8>> {
    if t >= 256 {
        let mut out = Vec::with_capacity(symbols.len());
        for &s in symbols {
            if s > 255 {
                return None;
            }
            out.push(s as u8);
        }
        Some(out)
    } else {
        if !symbols.len().is_multiple_of(2) {
            return None;
        }
        let mut out = Vec::with_capacity(symbols.len() / 2);
        for pair in symbols.as_chunks::<2>().0 {
            if pair[0] >= 16 || pair[1] >= 16 {
                return None;
            }
            out.push(((pair[1] << 4) | pair[0]) as u8);
        }
        Some(out)
    }
}

#[inline]
fn index_coords(i: usize, t: u64) -> (u64, u64, u64) {
    let iu = i as u64;
    let lo = iu % t;
    let hi = iu / t;
    let ip1 = (iu + 1) % t;
    let sq = mul_mod(ip1, ip1, t);
    (lo, hi, sq)
}

/// Runs oblivious detection and sparse digest compression over `items`.
pub fn detect_and_compress(
    detection_key: &DetectionKey,
    items: &[OmrItem],
    k_max: usize,
    digest_seed: [u8; 32],
) -> Result<OmrDigest, OmrError> {
    let params = detection_key.params;
    params.validate()?;
    if items.is_empty()
        || items.len() > MAX_BATCH_LEN
        || (items.len() as u64) >= params.bfv.t * params.bfv.t
    {
        return Err(OmrError::InvalidBatchLen);
    }
    if detection_key.dk.len() != params.pvw_n * params.pvw_ell {
        return Err(OmrError::DimensionMismatch("detection_key.dk"));
    }

    let ctx = BfvContext::new(params.bfv)?;
    let even_poly = range_indicator_even_poly(params.bfv.t, params.r_max);

    let mut indicators = Vec::with_capacity(items.len());
    for item in items {
        indicators.push(eval_clue_indicator(
            &ctx,
            detection_key,
            &item.clue,
            &even_poly,
        )?);
    }

    let payloads: Vec<&[u8]> = items.iter().map(|it| it.payload.as_slice()).collect();
    let tags: Vec<OmrPayloadTag> = items.iter().map(|it| it.tag).collect();
    compress_encrypted_indicators(
        detection_key,
        &indicators,
        &payloads,
        &tags,
        k_max,
        digest_seed,
    )
}

/// Depth-0 sparse compression given precomputed encrypted indicator ciphertexts `w_i ∈ {0, 1}`.
pub fn compress_encrypted_indicators(
    detection_key: &DetectionKey,
    indicators: &[BfvCiphertext],
    payloads: &[&[u8]],
    tags: &[OmrPayloadTag],
    k_max: usize,
    digest_seed: [u8; 32],
) -> Result<OmrDigest, OmrError> {
    let params = detection_key.params;
    params.validate()?;
    let m = indicators.len();
    if m == 0 || m > MAX_BATCH_LEN || (m as u64) >= params.bfv.t * params.bfv.t {
        return Err(OmrError::InvalidBatchLen);
    }
    if payloads.len() != m || tags.len() != m {
        return Err(OmrError::DimensionMismatch(
            "indicators/payloads/tags length mismatch",
        ));
    }
    if k_max == 0 || k_max > MAX_K_MAX {
        return Err(OmrError::InvalidKMax);
    }
    let payload_len = payloads[0].len();
    if payload_len > MAX_PAYLOAD_BYTES {
        return Err(OmrError::DimensionMismatch("payload_len exceeds limit"));
    }
    if payloads.iter().any(|p| p.len() != payload_len) {
        return Err(OmrError::DimensionMismatch(
            "all items in batch must have equal payload length",
        ));
    }

    let ctx = BfvContext::new(params.bfv)?;
    let t = params.bfv.t;
    let c = bucket_count(k_max);
    let sym_count = (payload_len + OMR_AUTH_BYTES) * params.symbols_per_byte();
    let h = SparseMatrix::expand(c, m, t, &digest_seed);

    let zero = || BfvCiphertext::zero(params.bfv.n, params.bfv.moduli.len());
    let mut d_cnt = vec![zero(); c];
    let mut d_idx_lo = vec![zero(); c];
    let mut d_idx_hi = vec![zero(); c];
    let mut d_idx_sq = vec![zero(); c];
    let mut d_pay = vec![vec![zero(); sym_count]; c];

    for i in 0..m {
        let wi = &indicators[i];
        let (lo, hi, sq) = index_coords(i, t);
        let syms = encode_bytes_to_symbols(payloads[i], &tags[i], t);
        for &(u, hw) in &h.col_entries[i] {
            let scaled_w = ctx.mul_plain_scalar(wi, hw);
            ctx.add_assign(&mut d_cnt[u], &scaled_w);
            if lo != 0 {
                let term = ctx.mul_plain_scalar(&scaled_w, lo);
                ctx.add_assign(&mut d_idx_lo[u], &term);
            }
            if hi != 0 {
                let term = ctx.mul_plain_scalar(&scaled_w, hi);
                ctx.add_assign(&mut d_idx_hi[u], &term);
            }
            if sq != 0 {
                let term = ctx.mul_plain_scalar(&scaled_w, sq);
                ctx.add_assign(&mut d_idx_sq[u], &term);
            }
            for (s, &sym) in syms.iter().enumerate() {
                if sym != 0 {
                    let term = ctx.mul_plain_scalar(&scaled_w, sym);
                    ctx.add_assign(&mut d_pay[u][s], &term);
                }
            }
        }
    }

    Ok(OmrDigest {
        params,
        batch_len: m as u32,
        payload_len: payload_len as u32,
        k_max: k_max as u32,
        digest_seed,
        d_cnt,
        d_idx_lo,
        d_idx_hi,
        d_idx_sq,
        d_pay,
    })
}

#[derive(Clone)]
struct IndexBuckets {
    cnt: Vec<u64>,
    lo: Vec<u64>,
    hi: Vec<u64>,
    sq: Vec<u64>,
}

impl IndexBuckets {
    fn is_all_zero(&self) -> bool {
        self.cnt.iter().all(|&x| x == 0)
            && self.lo.iter().all(|&x| x == 0)
            && self.hi.iter().all(|&x| x == 0)
            && self.sq.iter().all(|&x| x == 0)
    }

    fn subtract_col(&mut self, h: &SparseMatrix, col: usize, t: u64) {
        let (lo, hi, sq) = index_coords(col, t);
        for &(u, hw) in &h.col_entries[col] {
            self.cnt[u] = sub_mod(self.cnt[u], hw, t);
            self.lo[u] = sub_mod(self.lo[u], mul_mod(hw, lo, t), t);
            self.hi[u] = sub_mod(self.hi[u], mul_mod(hw, hi, t), t);
            self.sq[u] = sub_mod(self.sq[u], mul_mod(hw, sq, t), t);
        }
    }
}

/// Greedily peels all verifiable singleton buckets.
fn greedy_peel(buckets: &mut IndexBuckets, h: &SparseMatrix, t: u64, found: &mut Vec<usize>) {
    loop {
        let mut progress = false;
        for u in 0..h.rows {
            let cnt = buckets.cnt[u];
            if cnt == 0 {
                continue;
            }
            let inv = mod_inv_prime(cnt, t);
            let lo = mul_mod(buckets.lo[u], inv, t);
            let hi = mul_mod(buckets.hi[u], inv, t);
            let cand_u64 = hi * t + lo;
            if cand_u64 >= h.cols as u64 {
                continue;
            }
            let cand = cand_u64 as usize;
            if found.contains(&cand) || h.weight(u, cand) != cnt {
                continue;
            }
            let (_, _, expected_sq) = index_coords(cand, t);
            if mul_mod(buckets.sq[u], inv, t) != expected_sq {
                continue;
            }
            found.push(cand);
            buckets.subtract_col(h, cand, t);
            progress = true;
        }
        if !progress {
            break;
        }
    }
}

/// Resolves the support `S` of matching indices using greedy peeling + bounded backtracking.
fn recover_support(
    initial: &IndexBuckets,
    h: &SparseMatrix,
    t: u64,
    max_support: usize,
) -> Option<Vec<usize>> {
    let mut b = initial.clone();
    let mut found = Vec::new();
    greedy_peel(&mut b, h, t, &mut found);
    if b.is_all_zero() {
        return Some(found);
    }

    let row_cols = h.row_cols();
    let mut budget = MAX_BACKTRACK_GUESSES;

    #[allow(clippy::too_many_arguments)]
    fn backtrack(
        b: &IndexBuckets,
        found: &[usize],
        h: &SparseMatrix,
        row_cols: &[Vec<(usize, u64)>],
        t: u64,
        max_support: usize,
        depth: usize,
        budget: &mut usize,
    ) -> Option<Vec<usize>> {
        if *budget == 0 || found.len() >= max_support {
            return None;
        }
        // Pick the non-zero bucket with the fewest candidate columns.
        let target_u = (0..h.rows)
            .filter(|&u| b.cnt[u] != 0 || b.lo[u] != 0 || b.hi[u] != 0 || b.sq[u] != 0)
            .min_by_key(|&u| row_cols[u].len())?;

        for &(cand, _) in &row_cols[target_u] {
            if found.contains(&cand) {
                continue;
            }
            if *budget == 0 {
                return None;
            }
            *budget -= 1;

            let mut next_b = b.clone();
            next_b.subtract_col(h, cand, t);
            let mut next_found = found.to_vec();
            next_found.push(cand);
            greedy_peel(&mut next_b, h, t, &mut next_found);
            if next_b.is_all_zero() && next_found.len() <= max_support {
                return Some(next_found);
            }
            if depth > 1
                && let Some(sol) = backtrack(
                    &next_b,
                    &next_found,
                    h,
                    row_cols,
                    t,
                    max_support,
                    depth - 1,
                    budget,
                )
            {
                return Some(sol);
            }
        }
        None
    }

    for depth in 1..=2 {
        if let Some(sol) = backtrack(&b, &found, h, &row_cols, t, max_support, depth, &mut budget) {
            return Some(sol);
        }
    }
    None
}

/// Solves `A * X = B` over `F_t` via Gauss–Jordan elimination.
///
/// `a` must be rectangular (`rows x cols`) and `b` must be rectangular (`rows x rhs_cols`).
/// Returns `Ok(X)` (`cols x rhs_cols`) if the system has a unique solution (full column rank and
/// consistent), or `Err(...)` for ragged/invalid dimensions, non-prime `t`, or singular/inconsistent
/// systems without ever panicking.
pub fn solve_linear_system_mod_t(
    a: &[Vec<u64>],
    b: &[Vec<u64>],
    t: u64,
) -> Result<Vec<Vec<u64>>, OmrError> {
    if t < 2 || !is_prime_u64(t) {
        return Err(OmrError::InvalidParams(
            "linear system modulus must be prime",
        ));
    }
    let rows = a.len();
    if rows == 0 || b.len() != rows {
        return Err(OmrError::DimensionMismatch(
            "empty system or row-count mismatch between A and B",
        ));
    }
    let cols = a[0].len();
    if cols == 0 || rows < cols {
        return Err(OmrError::DimensionMismatch(
            "zero columns or underdetermined linear system",
        ));
    }
    if a.iter().any(|row| row.len() != cols) {
        return Err(OmrError::DimensionMismatch("ragged row in matrix A"));
    }
    let rhs_cols = b[0].len();
    if b.iter().any(|row| row.len() != rhs_cols) {
        return Err(OmrError::DimensionMismatch("ragged row in matrix B"));
    }
    let mut mat = a.to_vec();
    let mut rhs = b.to_vec();
    let mut pivot_row = 0usize;

    for col in 0..cols {
        let mut found = None;
        for (r, row) in mat.iter().enumerate().skip(pivot_row) {
            if row[col] % t != 0 {
                found = Some(r);
                break;
            }
        }
        let pr = found.ok_or(OmrError::RecoveryFailed("singular linear system"))?;
        mat.swap(pivot_row, pr);
        rhs.swap(pivot_row, pr);

        let inv = mod_inv_prime(mat[pivot_row][col] % t, t);
        for x in &mut mat[pivot_row][col..] {
            *x = mul_mod(*x % t, inv, t);
        }
        for y in &mut rhs[pivot_row] {
            *y = mul_mod(*y % t, inv, t);
        }

        let piv_a = mat[pivot_row][col..].to_vec();
        let piv_b = rhs[pivot_row].clone();
        for r in 0..rows {
            if r == pivot_row {
                continue;
            }
            let factor = mat[r][col] % t;
            if factor == 0 {
                continue;
            }
            for (j, &pa) in piv_a.iter().enumerate() {
                mat[r][col + j] = sub_mod(mat[r][col + j] % t, mul_mod(factor, pa, t), t);
            }
            for (j, &pb) in piv_b.iter().enumerate() {
                rhs[r][j] = sub_mod(rhs[r][j] % t, mul_mod(factor, pb, t), t);
            }
        }
        pivot_row += 1;
    }

    // Verify any remaining overdetermined rows are consistent (`0 == 0`).
    for row in rhs.iter().skip(cols) {
        if row.iter().any(|&v| v % t != 0) {
            return Err(OmrError::RecoveryFailed("inconsistent linear system"));
        }
    }
    Ok(rhs.into_iter().take(cols).collect())
}

/// Decrypts an [`OmrDigest`], recovers matching indices and payloads via peeling + Gaussian
/// elimination over `F_t`, verifies secret-keyed 64-bit integrity tags in constant time, and
/// returns sorted `(index, payload)` pairs.
pub fn recover(sk: &OmrSecretKey, digest: &OmrDigest) -> Result<Vec<RecoveredMessage>, OmrError> {
    if sk.params != digest.params {
        return Err(OmrError::DimensionMismatch("secret key / digest params"));
    }
    let params = digest.params;
    params.validate()?;
    let m = digest.batch_len as usize;
    let payload_len = digest.payload_len as usize;
    let k_max = digest.k_max as usize;
    if k_max == 0 || k_max > MAX_K_MAX {
        return Err(OmrError::InvalidKMax);
    }
    if m == 0 || m > MAX_BATCH_LEN || (m as u64) >= params.bfv.t * params.bfv.t {
        return Err(OmrError::InvalidBatchLen);
    }
    let c = bucket_count(k_max);
    let sym_count = (payload_len + OMR_AUTH_BYTES) * params.symbols_per_byte();
    if digest.d_cnt.len() != c
        || digest.d_idx_lo.len() != c
        || digest.d_idx_hi.len() != c
        || digest.d_idx_sq.len() != c
        || digest.d_pay.len() != c
        || digest.d_pay.iter().any(|row| row.len() != sym_count)
    {
        return Err(OmrError::DimensionMismatch("digest bucket dimensions"));
    }

    let ctx = BfvContext::new(params.bfv)?;
    let t = params.bfv.t;
    let dec = |v: &[BfvCiphertext]| -> Vec<u64> {
        v.iter()
            .map(|ct| ctx.decrypt_scalar(&sk.bfv_sk, ct))
            .collect()
    };

    let buckets = IndexBuckets {
        cnt: dec(&digest.d_cnt),
        lo: dec(&digest.d_idx_lo),
        hi: dec(&digest.d_idx_hi),
        sq: dec(&digest.d_idx_sq),
    };
    let h = SparseMatrix::expand(c, m, t, &digest.digest_seed);

    let mut support = recover_support(&buckets, &h, t, k_max + 2)
        .ok_or(OmrError::RecoveryFailed("unable to resolve bucket support"))?;
    if support.is_empty() {
        return Ok(Vec::new());
    }
    support.sort_unstable();

    let pay_rhs: Vec<Vec<u64>> = digest.d_pay.iter().map(|row| dec(row)).collect();
    let mut sub_h = vec![vec![0u64; support.len()]; c];
    for (col_pos, &orig_col) in support.iter().enumerate() {
        for &(row, w) in &h.col_entries[orig_col] {
            sub_h[row][col_pos] = w;
        }
    }

    let solved = solve_linear_system_mod_t(&sub_h, &pay_rhs, t)?;

    let mut recovered = Vec::new();
    for (&index, syms) in support.iter().zip(solved.iter()) {
        let Some(raw) = decode_symbols_to_bytes(syms, t) else {
            continue;
        };
        if raw.len() != payload_len + OMR_AUTH_BYTES {
            continue;
        }
        let (payload, auth_slice) = raw.split_at(payload_len);
        let Ok(ephemeral_pk) = auth_slice[..OMR_TAG_EPHEMERAL_PK_BYTES].try_into() else {
            continue;
        };
        let Ok(mac) = auth_slice[OMR_TAG_EPHEMERAL_PK_BYTES..].try_into() else {
            continue;
        };
        let tag = OmrPayloadTag { ephemeral_pk, mac };
        if verify_payload_tag(sk, payload, &tag) {
            recovered.push(RecoveredMessage {
                index,
                payload: payload.to_vec(),
            });
        }
    }
    Ok(recovered)
}

// ============================================================================================== //
// 6. Canonical Binary Serialization Helpers                                                      //
// ============================================================================================== //

fn write_header(out: &mut Vec<u8>, tag: u8, p: &OmrParams) {
    out.extend_from_slice(&WIRE_MAGIC);
    out.push(WIRE_VERSION);
    out.push(tag);
    out.extend_from_slice(&(p.bfv.n as u32).to_le_bytes());
    out.extend_from_slice(&p.bfv.t.to_le_bytes());
    out.push(p.bfv.eta);
    out.push(p.bfv.moduli.len() as u8);
    for &q in p.bfv.moduli {
        out.extend_from_slice(&q.to_le_bytes());
    }
    out.extend_from_slice(&(p.pvw_n as u16).to_le_bytes());
    out.extend_from_slice(&(p.pvw_m as u16).to_le_bytes());
    out.push(p.pvw_ell as u8);
    out.extend_from_slice(&p.r_max.to_le_bytes());
    out.push(p.pvw_eta);
    out.push(p.pvw_e2_eta);
}

fn write_rns(out: &mut Vec<u8>, p: &RnsPoly) {
    for &v in &p.data {
        out.extend_from_slice(&v.to_le_bytes());
    }
}

fn write_ct(out: &mut Vec<u8>, ct: &BfvCiphertext) {
    write_rns(out, &ct.c0);
    write_rns(out, &ct.c1);
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], OmrError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or(OmrError::InvalidEncoding("offset overflow"))?;
        if end > self.buf.len() {
            return Err(OmrError::InvalidEncoding("unexpected EOF"));
        }
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    fn read_u8(&mut self) -> Result<u8, OmrError> {
        Ok(self.take(1)?[0])
    }

    fn read_u16(&mut self) -> Result<u16, OmrError> {
        let b: [u8; 2] = self
            .take(2)?
            .try_into()
            .map_err(|_| OmrError::InvalidEncoding("u16"))?;
        Ok(u16::from_le_bytes(b))
    }

    fn read_u32(&mut self) -> Result<u32, OmrError> {
        let b: [u8; 4] = self
            .take(4)?
            .try_into()
            .map_err(|_| OmrError::InvalidEncoding("u32"))?;
        Ok(u32::from_le_bytes(b))
    }

    fn read_u64(&mut self) -> Result<u64, OmrError> {
        let b: [u8; 8] = self
            .take(8)?
            .try_into()
            .map_err(|_| OmrError::InvalidEncoding("u64"))?;
        Ok(u64::from_le_bytes(b))
    }

    fn read_array<const K: usize>(&mut self) -> Result<[u8; K], OmrError> {
        self.take(K)?
            .try_into()
            .map_err(|_| OmrError::InvalidEncoding("fixed array"))
    }

    fn read_header(&mut self, expected_tag: u8) -> Result<OmrParams, OmrError> {
        if self.read_array::<4>()? != WIRE_MAGIC {
            return Err(OmrError::InvalidEncoding("bad magic"));
        }
        if self.read_u8()? != WIRE_VERSION {
            return Err(OmrError::InvalidEncoding("unsupported version"));
        }
        if self.read_u8()? != expected_tag {
            return Err(OmrError::InvalidEncoding("unexpected object tag"));
        }
        let bfv_n = self.read_u32()? as usize;
        let bfv_t = self.read_u64()?;
        let bfv_eta = self.read_u8()?;
        let num_limbs = self.read_u8()? as usize;
        if num_limbs == 0 || num_limbs > MAX_RNS_LIMBS {
            return Err(OmrError::InvalidEncoding("invalid moduli count"));
        }
        for &canonical in &CANONICAL_MODULI_50[..num_limbs] {
            if self.read_u64()? != canonical {
                return Err(OmrError::InvalidEncoding("non-canonical BFV modulus"));
            }
        }
        let pvw_n = self.read_u16()? as usize;
        let pvw_m = self.read_u16()? as usize;
        let pvw_ell = self.read_u8()? as usize;
        let r_max = self.read_u16()?;
        let pvw_eta = self.read_u8()?;
        let pvw_e2_eta = self.read_u8()?;

        let params = OmrParams {
            bfv: BfvParams {
                n: bfv_n,
                t: bfv_t,
                moduli: &CANONICAL_MODULI_50[..num_limbs],
                eta: bfv_eta,
            },
            pvw_n,
            pvw_m,
            pvw_ell,
            r_max,
            pvw_eta,
            pvw_e2_eta,
        };
        params.validate()?;
        Ok(params)
    }

    fn read_u16_vec_bounded(&mut self, count: usize, bound: u16) -> Result<Vec<u16>, OmrError> {
        if self.remaining() < count.saturating_mul(2) {
            return Err(OmrError::InvalidEncoding("truncated u16 vector"));
        }
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            let v = self.read_u16()?;
            if v >= bound {
                return Err(OmrError::InvalidEncoding("coefficient out of range"));
            }
            out.push(v);
        }
        Ok(out)
    }

    fn read_rns(&mut self, n: usize, moduli: &[u64]) -> Result<RnsPoly, OmrError> {
        let total = n
            .checked_mul(moduli.len())
            .ok_or(OmrError::InvalidEncoding("rns size overflow"))?;
        if self.remaining() < total.saturating_mul(8) {
            return Err(OmrError::InvalidEncoding("truncated RNS polynomial"));
        }
        let mut p = RnsPoly::zero(n, moduli.len());
        for (k, &q) in moduli.iter().enumerate() {
            for dst in p.limb_mut(k).iter_mut() {
                let v = self.read_u64()?;
                if v >= q {
                    return Err(OmrError::InvalidEncoding("RNS coefficient >= modulus"));
                }
                *dst = v;
            }
        }
        Ok(p)
    }

    fn read_ct(&mut self, n: usize, moduli: &[u64]) -> Result<BfvCiphertext, OmrError> {
        let c0 = self.read_rns(n, moduli)?;
        let c1 = self.read_rns(n, moduli)?;
        Ok(BfvCiphertext { c0, c1 })
    }

    fn read_ct_vec(
        &mut self,
        count: usize,
        n: usize,
        moduli: &[u64],
    ) -> Result<Vec<BfvCiphertext>, OmrError> {
        let ct_bytes = 2 * n * moduli.len() * 8;
        if self.remaining() < count.saturating_mul(ct_bytes) {
            return Err(OmrError::InvalidEncoding("truncated ciphertext vector"));
        }
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            out.push(self.read_ct(n, moduli)?);
        }
        Ok(out)
    }

    fn finish(self) -> Result<(), OmrError> {
        if self.remaining() != 0 {
            return Err(OmrError::InvalidEncoding("trailing bytes"));
        }
        Ok(())
    }
}

// ============================================================================================== //
// 7. Tests                                                                                       //
// ============================================================================================== //

#[cfg(test)]
mod tests {
    use super::*;

    fn schoolbook_negacyclic_mul(a: &[u64], b: &[u64], q: u64) -> Vec<u64> {
        let n = a.len();
        let mut out = vec![0u64; n];
        for i in 0..n {
            for j in 0..n {
                let p = mul_mod(a[i], b[j], q);
                if i + j < n {
                    out[i + j] = add_mod(out[i + j], p, q);
                } else {
                    out[i + j - n] = sub_mod(out[i + j - n], p, q);
                }
            }
        }
        out
    }

    #[test]
    fn canonical_primes_are_prime_and_ntt_friendly() {
        OmrParams::PRODUCTION.validate().unwrap();
        OmrParams::PRODUCTION_LOW_FP.validate().unwrap();
        OmrParams::TEST_FAST.validate().unwrap();
        for &q in &CANONICAL_MODULI_50 {
            assert!(is_prime_u64(q), "{q} is not prime");
            assert_eq!((q - 1) % (1u64 << 15), 0, "{q} not 1 mod 2^15");
            assert!(find_primitive_2n_root(16_384, q).is_ok());
        }
    }

    #[test]
    fn ntt_matches_schoolbook_negacyclic_mul() {
        let mut rng = prg_reader(b"TEST.NTT", &[0x11; 32]);
        for &n in &[2usize, 4, 8, 64, 256] {
            for &q in &CANONICAL_MODULI_50[..2] {
                let tbl = NttTable::new(n, q).unwrap();
                let a: Vec<u64> = (0..n).map(|_| sample_uniform_u64(&mut rng, q)).collect();
                let b: Vec<u64> = (0..n).map(|_| sample_uniform_u64(&mut rng, q)).collect();

                let mut rt = a.clone();
                tbl.forward(&mut rt);
                tbl.inverse(&mut rt);
                assert_eq!(rt, a, "round-trip failed for n={n}");

                let mut fa = a.clone();
                let mut fb = b.clone();
                tbl.forward(&mut fa);
                tbl.forward(&mut fb);
                for (x, &y) in fa.iter_mut().zip(fb.iter()) {
                    *x = mul_mod(*x, y, q);
                }
                tbl.inverse(&mut fa);
                let expected = schoolbook_negacyclic_mul(&a, &b, q);
                assert_eq!(fa, expected, "negacyclic mul failed for n={n}");
            }
        }
    }

    #[test]
    fn bfv_ops_and_depth_5_mul_exact() {
        // Test both t = 17 (3 limbs) and t = 101 (4 limbs) across depth >= 5.
        for &(t, limbs) in &[(17u64, 3usize), (101u64, 4usize)] {
            let params = BfvParams {
                n: 64,
                t,
                moduli: &CANONICAL_MODULI_50[..limbs],
                eta: 2,
            };
            let ctx = BfvContext::new(params).unwrap();
            let (sk, pk, rlk) = ctx.keygen_from_seed([0x22; 32]);

            // Full polynomial round-trip & add/sub/add_plain/mul_plain.
            let pt_a = BfvPlaintext {
                coeffs: (0..64).map(|i| (i as u64 * 3 + 1) % t).collect(),
            };
            let pt_b = BfvPlaintext {
                coeffs: (0..64).map(|i| (i as u64 * 5 + 2) % t).collect(),
            };
            let ct_a = ctx.encrypt_pt_from_seed(&pk, &pt_a, [0x01; 32]);
            let ct_b = ctx.encrypt_pt_from_seed(&pk, &pt_b, [0x02; 32]);
            assert_eq!(ctx.decrypt_pt(&sk, &ct_a), pt_a);

            let sum = ctx.decrypt_pt(&sk, &ctx.add(&ct_a, &ct_b));
            let diff = ctx.decrypt_pt(&sk, &ctx.sub(&ct_a, &ct_b));
            let addp = ctx.decrypt_pt(&sk, &ctx.add_plain(&ct_a, &pt_b));
            let mulp = ctx.decrypt_pt(&sk, &ctx.mul_plain(&ct_a, &pt_b));
            let exp_mul = schoolbook_negacyclic_mul(&pt_a.coeffs, &pt_b.coeffs, t);
            for i in 0..64 {
                assert_eq!(sum.coeffs[i], (pt_a.coeffs[i] + pt_b.coeffs[i]) % t);
                assert_eq!(diff.coeffs[i], (pt_a.coeffs[i] + t - pt_b.coeffs[i]) % t);
                assert_eq!(addp.coeffs[i], (pt_a.coeffs[i] + pt_b.coeffs[i]) % t);
            }
            assert_eq!(mulp.coeffs, exp_mul);

            // Depth-5 scalar multiplication: repeated squaring x -> x^32 (depth 5).
            for x in [0u64, 1, 2, 3, t - 1] {
                let mut ct = ctx.encrypt_scalar_from_seed(&pk, x, [x as u8; 32]);
                let mut expected = x;
                for _ in 0..5 {
                    ct = ctx.mul_ct(&ct, &ct, &rlk);
                    expected = mul_mod(expected, expected, t);
                    assert_eq!(
                        ctx.decrypt_scalar(&sk, &ct),
                        expected,
                        "depth squaring failed for t={t}, x={x}"
                    );
                }
            }
        }
    }

    #[test]
    fn range_indicator_poly_exact_plaintext_and_homomorphic() {
        let t = 17u64;
        let r_max = 1u16;
        let poly = range_indicator_even_poly(t, r_max);
        let params = BfvParams {
            n: 64,
            t,
            moduli: &CANONICAL_MODULI_50[..3],
            eta: 2,
        };
        let ctx = BfvContext::new(params).unwrap();
        let (sk, pk, rlk) = ctx.keygen_from_seed([0x33; 32]);

        for x in 0..t {
            let y = mul_mod(x, x, t);
            let mut plain_val = 0u64;
            for &c in poly.iter().rev() {
                plain_val = add_mod(mul_mod(plain_val, y, t), c, t);
            }
            let dist = x.min(t - x);
            let expected = u64::from(dist <= r_max as u64);
            assert_eq!(plain_val, expected, "plain poly mismatch at x={x}");

            let ct_x = ctx.encrypt_scalar_from_seed(&pk, x, [x as u8; 32]);
            let ct_y = ctx.mul_ct(&ct_x, &ct_x, &rlk);
            let ct_p = eval_poly_paterson_stockmeyer(&ctx, &rlk, &ct_y, &poly);
            assert_eq!(
                ctx.decrypt_scalar(&sk, &ct_p),
                expected,
                "FHE poly mismatch at x={x}"
            );
        }
    }

    #[test]
    fn pvw_clue_noise_bound_and_other_key_rejection() {
        let params = OmrParams::TEST_FAST;
        let (sk_a, ck_a, _) = keygen_from_seed(params, [0x41; 32]).unwrap();
        let (sk_b, _, _) = keygen_from_seed(params, [0x42; 32]).unwrap();

        let mut other_matched = 0usize;
        for i in 0u8..32 {
            let clue = generate_clue_from_seed(&ck_a, [i; 32]).unwrap();
            let res_a = sk_a.decrypt_clue_residuals(&clue).unwrap();
            for &v in &res_a {
                assert!(
                    v.unsigned_abs() <= params.r_max as u32,
                    "matching clue residual {v} exceeded r_max={}",
                    params.r_max
                );
            }
            let res_b = sk_b.decrypt_clue_residuals(&clue).unwrap();
            if res_b
                .iter()
                .all(|&v| v.unsigned_abs() <= params.r_max as u32)
            {
                other_matched += 1;
            }
        }
        assert_eq!(other_matched, 0, "unexpected false positive on other key");
    }

    #[test]
    fn end_to_end_multi_recipient_and_tamper_rejection() {
        let params = OmrParams::TEST_FAST;
        let (sk_alice, ck_alice, dk_alice) = keygen_from_seed(params, [0x51; 32]).unwrap();
        let (sk_bob, ck_bob, dk_bob) = keygen_from_seed(params, [0x52; 32]).unwrap();
        let (_, ck_charlie, _) = keygen_from_seed(params, [0x53; 32]).unwrap();

        // 16 items: 2 for Alice (indices 2, 11), 2 for Bob (indices 5, 14), 12 for Charlie.
        let mut items = Vec::with_capacity(16);
        let alice_p0 = b"alice-msg-zero!!".to_vec();
        let alice_p1 = b"alice-msg-one!!!".to_vec();
        let bob_p0 = b"bob-secret-00001".to_vec();
        let bob_p1 = b"bob-secret-00002".to_vec();

        for i in 0usize..16 {
            let seed = [0x80u8.wrapping_add(i as u8); 32];
            let item = match i {
                2 => build_item_from_seed(&ck_alice, alice_p0.clone(), seed).unwrap(),
                11 => build_item_from_seed(&ck_alice, alice_p1.clone(), seed).unwrap(),
                5 => build_item_from_seed(&ck_bob, bob_p0.clone(), seed).unwrap(),
                14 => build_item_from_seed(&ck_bob, bob_p1.clone(), seed).unwrap(),
                _ => build_item_from_seed(
                    &ck_charlie,
                    format!("noise-item-{i:05}").into_bytes(),
                    seed,
                )
                .unwrap(),
            };
            items.push(item);
        }

        let digest_seed = [0x99; 32];
        let digest_alice = detect_and_compress(&dk_alice, &items, 4, digest_seed).unwrap();
        let digest_bob = detect_and_compress(&dk_bob, &items, 4, digest_seed).unwrap();

        let rec_alice = recover(&sk_alice, &digest_alice).unwrap();
        assert_eq!(
            rec_alice,
            vec![
                RecoveredMessage {
                    index: 2,
                    payload: alice_p0.clone(),
                },
                RecoveredMessage {
                    index: 11,
                    payload: alice_p1.clone(),
                },
            ]
        );

        let rec_bob = recover(&sk_bob, &digest_bob).unwrap();
        assert_eq!(
            rec_bob,
            vec![
                RecoveredMessage {
                    index: 5,
                    payload: bob_p0,
                },
                RecoveredMessage {
                    index: 14,
                    payload: bob_p1,
                },
            ]
        );

        // Tamper with a digest payload ciphertext -> recovery rejects (either inconsistent system
        // or failed integrity tag), never returning a corrupted payload for index 2 or 11.
        let mut tampered_digest = digest_alice.clone();
        let ctx = BfvContext::new(params.bfv).unwrap();
        tampered_digest.d_pay[0][0] = ctx.add_plain_scalar(&tampered_digest.d_pay[0][0], 1);
        match recover(&sk_alice, &tampered_digest) {
            Err(_) => {}
            Ok(msgs) => {
                assert!(msgs.len() < 2);
                for msg in &msgs {
                    assert!(msg.payload == alice_p0 || msg.payload == alice_p1);
                }
            }
        }

        // Tamper with Alice's clue at index 2 -> Alice must no longer receive it.
        let mut tampered_items = items.clone();
        tampered_items[2].clue.b[0] = (tampered_items[2].clue.b[0] + 40) % params.bfv.t as u16;
        let digest_tampered_clue =
            detect_and_compress(&dk_alice, &tampered_items, 4, digest_seed).unwrap();
        let rec_after_clue_tamper = recover(&sk_alice, &digest_tampered_clue).unwrap();
        assert_eq!(
            rec_after_clue_tamper,
            vec![RecoveredMessage {
                index: 11,
                payload: alice_p1,
            }]
        );
    }

    #[test]
    fn collision_peeling_and_gaussian_elimination_and_large_index() {
        // Use t = 17 with batch_len = 25 > t to exercise two-digit base-t indices `(i % t, i / t)`.
        const TINY: OmrParams = OmrParams {
            bfv: BfvParams {
                n: 64,
                t: 17,
                moduli: &[
                    CANONICAL_MODULI_50[0],
                    CANONICAL_MODULI_50[1],
                    CANONICAL_MODULI_50[2],
                ],
                eta: 2,
            },
            pvw_n: 4,
            pvw_m: 4,
            pvw_ell: 2,
            r_max: 1,
            pvw_eta: 0,
            pvw_e2_eta: 0,
        };
        let (sk, ck, dk) = keygen_from_seed(TINY, [0x61; 32]).unwrap();
        let ctx = BfvContext::new(TINY.bfv).unwrap();

        let m = 25usize;
        let k_max = 1usize; // C = 4 buckets -> 3 matches of weight 3 force a heavy collision!
        let active = [0usize, 17, 24];
        let mut indicators = Vec::with_capacity(m);
        let mut payload_vecs = Vec::with_capacity(m);
        let mut tags = Vec::with_capacity(m);
        for i in 0..m {
            let bit = u64::from(active.contains(&i));
            indicators.push(ctx.encrypt_scalar_from_seed(&dk.pk_bfv, bit, [i as u8; 32]));
            let p = format!("p{i:03}").into_bytes();
            let tag =
                compute_payload_tag_from_seed(&ck, &p, [0xA0u8.wrapping_add(i as u8); 32]).unwrap();
            payload_vecs.push(p);
            tags.push(tag);
        }
        let payload_refs: Vec<&[u8]> = payload_vecs.iter().map(|v| v.as_slice()).collect();

        // Pick a seed where `H` restricted to `active` has full rank 3 across the 4 buckets
        // and no singleton (pure 2-core) so backtracking + Gaussian elimination are exercised.
        let mut chosen_seed = None;
        for s in 0u8..=255 {
            let seed = [s; 32];
            let h = SparseMatrix::expand(4, m, 17, &seed);
            let mut row_deg = [0usize; 4];
            let mut sub = vec![vec![0u64; 3]; 4];
            for (c_idx, &col) in active.iter().enumerate() {
                for &(r, w) in &h.col_entries[col] {
                    row_deg[r] += 1;
                    sub[r][c_idx] = w;
                }
            }
            let has_singleton = row_deg.contains(&1);
            let mut rhs = vec![vec![0u64]; 4];
            for r in 0..4 {
                rhs[r][0] = (sub[r][0] + sub[r][1] + sub[r][2]) % 17;
            }
            if !has_singleton && solve_linear_system_mod_t(&sub, &rhs, 17).is_ok() {
                chosen_seed = Some(seed);
                break;
            }
        }
        let seed = chosen_seed.expect("found 2-core full-rank seed");

        let digest =
            compress_encrypted_indicators(&dk, &indicators, &payload_refs, &tags, k_max, seed)
                .unwrap();
        let rec = recover(&sk, &digest).unwrap();
        assert_eq!(rec.len(), 3);
        for (msg, &idx) in rec.iter().zip(active.iter()) {
            assert_eq!(msg.index, idx);
            assert_eq!(msg.payload, payload_vecs[idx]);
        }
    }

    #[test]
    fn serialization_roundtrip_and_malformed_rejection() {
        let params = OmrParams::TEST_FAST;
        let (_sk, ck, dk) = keygen_from_seed(params, [0x71; 32]).unwrap();
        let clue = generate_clue_from_seed(&ck, [0x72; 32]).unwrap();
        let item = build_item_from_seed(&ck, b"hello!".to_vec(), [0x73; 32]).unwrap();
        let ctx = BfvContext::new(params.bfv).unwrap();
        let ind = ctx.encrypt_scalar_from_seed(&dk.pk_bfv, 1, [0x74; 32]);
        let digest = compress_encrypted_indicators(
            &dk,
            &[ind],
            &[item.payload.as_slice()],
            &[item.tag],
            2,
            [0x75; 32],
        )
        .unwrap();

        let ck_bytes = ck.to_bytes();
        assert_eq!(PvwClueKey::from_bytes(&ck_bytes).unwrap(), ck);
        assert!(PvwClueKey::from_bytes(&ck_bytes[..ck_bytes.len() - 1]).is_err());
        let mut ck_extra = ck_bytes.clone();
        ck_extra.push(0);
        assert!(PvwClueKey::from_bytes(&ck_extra).is_err());

        let dk_bytes = dk.to_bytes();
        assert_eq!(DetectionKey::from_bytes(&dk_bytes).unwrap(), dk);
        assert!(DetectionKey::from_bytes(&dk_bytes[..dk_bytes.len() - 1]).is_err());

        let clue_bytes = clue.to_bytes(&params);
        let (dec_p, dec_clue) = OmrClue::from_bytes(&clue_bytes).unwrap();
        assert_eq!(dec_p, params);
        assert_eq!(dec_clue, clue);
        // Non-canonical coefficient >= t.
        let mut bad_clue = clue_bytes.clone();
        let last = bad_clue.len() - 2;
        bad_clue[last..].copy_from_slice(&(params.bfv.t as u16).to_le_bytes());
        assert!(OmrClue::from_bytes(&bad_clue).is_err());

        let dig_bytes = digest.to_bytes();
        assert_eq!(OmrDigest::from_bytes(&dig_bytes).unwrap(), digest);
        assert!(OmrDigest::from_bytes(&dig_bytes[..10]).is_err());
        assert!(OmrDigest::from_bytes(&[]).is_err());
    }

    #[test]
    fn secret_keys_redact_debug() {
        let (sk, _, _) = keygen_from_seed(OmrParams::TEST_FAST, [0x77; 32]).unwrap();
        let dbg = format!("{sk:?}");
        assert!(dbg.contains("REDACTED"));
    }

    #[test]
    fn omr_item_leaks_zero_recipient_info_to_public_observer() {
        let params = OmrParams::TEST_FAST;
        let (sk_a, ck_a, dk_a) = keygen_from_seed(params, [0xA1; 32]).unwrap();
        let (sk_b, ck_b, _) = keygen_from_seed(params, [0xB2; 32]).unwrap();

        let payload = b"identical-payload".to_vec();
        let item_a1 = build_item_from_seed(&ck_a, payload.clone(), [0x01; 32]).unwrap();
        let item_a2 = build_item_from_seed(&ck_a, payload.clone(), [0x02; 32]).unwrap();
        let item_b = build_item_from_seed(&ck_b, payload.clone(), [0x01; 32]).unwrap();

        // 1. Secret-keyed verification accepts only the intended recipient's OmrSecretKey.
        assert!(verify_payload_tag(&sk_a, &item_a1.payload, &item_a1.tag));
        assert!(!verify_payload_tag(&sk_b, &item_a1.payload, &item_a1.tag));
        assert!(verify_payload_tag(&sk_b, &item_b.payload, &item_b.tag));
        assert!(!verify_payload_tag(&sk_a, &item_b.payload, &item_b.tag));

        // 2. Same recipient + identical payload with fresh randomness yields distinct ephemeral_pk
        //    and distinct MAC (unlinkable across items).
        assert_ne!(item_a1.tag.ephemeral_pk, item_a2.tag.ephemeral_pk);
        assert_ne!(item_a1.tag.mac, item_a2.tag.mac);
        assert!(verify_payload_tag(&sk_a, &item_a2.payload, &item_a2.tag));

        // 3. Even with the same seed, ephemeral_pk depends only on the sender's ephemeral key
        //    (identical distribution independent of ck_a vs ck_b), while MACs differ because they
        //    depend on the uncomputable X25519 shared secret.
        assert_eq!(item_a1.tag.ephemeral_pk, item_b.tag.ephemeral_pk);
        assert_ne!(item_a1.tag.mac, item_b.tag.mac);

        // 4. An observer holding ONLY (ck_a, ck_b, item_a1, item_b) cannot recompute or match the
        //    tag from any public key material (fingerprint, tag_pk, ephemeral_pk, payload).
        for (ck, item) in [(&ck_a, &item_a1), (&ck_b, &item_b)] {
            let fp = ck.fingerprint();
            let pub_hashes = [
                domain_hash("XCR.OMR.TAG.V1", &[&fp, &item.payload]).0,
                domain_hash(DOMAIN_OMR_TAG, &[&fp, &item.payload]).0,
                domain_hash(
                    DOMAIN_OMR_TAG,
                    &[&ck.tag_pk, &item.tag.ephemeral_pk, &item.payload],
                )
                .0,
                domain_hash(
                    DOMAIN_OMR_TAG,
                    &[&item.tag.ephemeral_pk, &ck.tag_pk, &item.payload],
                )
                .0,
            ];
            for h in &pub_hashes {
                assert_ne!(
                    &h[..OMR_TAG_BYTES],
                    &item.tag.mac,
                    "tag must never be derivable from public clue_key material"
                );
            }
        }

        // 5. False-positive item belonging to B injected with indicator=1 into A's digest is
        //    rejected during A's recovery because B's secret-keyed tag fails under sk_a.
        let ctx = BfvContext::new(params.bfv).unwrap();
        let ind = ctx.encrypt_scalar_from_seed(&dk_a.pk_bfv, 1, [0x44; 32]);
        let fp_digest = compress_encrypted_indicators(
            &dk_a,
            &[ind],
            &[item_b.payload.as_slice()],
            &[item_b.tag],
            2,
            [0x55; 32],
        )
        .unwrap();
        assert!(recover(&sk_a, &fp_digest).unwrap().is_empty());
    }

    #[test]
    fn solve_linear_system_rejects_ragged_matrices_without_panicking() {
        // Ragged A (row 1 shorter than row 0).
        let ragged_a_short = vec![vec![1, 2], vec![3]];
        let ok_b = vec![vec![1], vec![2]];
        assert!(matches!(
            solve_linear_system_mod_t(&ragged_a_short, &ok_b, 17),
            Err(OmrError::DimensionMismatch(_))
        ));

        // Ragged A (row 1 longer than row 0).
        let ragged_a_long = vec![vec![1, 2], vec![3, 4, 5]];
        assert!(matches!(
            solve_linear_system_mod_t(&ragged_a_long, &ok_b, 17),
            Err(OmrError::DimensionMismatch(_))
        ));

        // Ragged B (row 1 shorter than row 0).
        let ok_a = vec![vec![1, 0], vec![0, 1]];
        let ragged_b_short = vec![vec![1, 2], vec![3]];
        assert!(matches!(
            solve_linear_system_mod_t(&ok_a, &ragged_b_short, 17),
            Err(OmrError::DimensionMismatch(_))
        ));

        // Ragged B (row 1 longer than row 0).
        let ragged_b_long = vec![vec![1], vec![2, 3]];
        assert!(matches!(
            solve_linear_system_mod_t(&ok_a, &ragged_b_long, 17),
            Err(OmrError::DimensionMismatch(_))
        ));

        // Empty / mismatched / non-prime modulus.
        assert!(solve_linear_system_mod_t(&[], &[], 17).is_err());
        assert!(solve_linear_system_mod_t(&ok_a, &[vec![1]], 17).is_err());
        assert!(matches!(
            solve_linear_system_mod_t(&ok_a, &ok_b, 15),
            Err(OmrError::InvalidParams(_))
        ));
    }
}
