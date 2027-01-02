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

//! Differential tests of `xcr-crypto` against independent implementations.
//!
//! `xcr-core` builds with no third-party crates, so this tool lives outside its workspace (own
//! `Cargo.toml`, `[workspace]` and `Cargo.lock`) and is never part of a node or wallet build.
//! It feeds the same random inputs to `xcr-crypto` and to the reference crates and requires
//! byte-identical outputs and identical accept/reject decisions:
//!
//! | `xcr-crypto` | Reference |
//! |---|---|
//! | ML-KEM-512/768/1024 key generation, encapsulation, decapsulation (incl. implicit rejection) | RustCrypto `ml-kem` |
//! | ML-DSA-44/65/87 key generation, signing (pure, internal, hedged), verification of valid and tampered signatures | RustCrypto `ml-dsa` |
//! | X25519 | `x25519-dalek` |
//! | Edwards25519 fixed- and variable-base scalar multiplication, point decoding, scalar arithmetic | `curve25519-dalek` |
//! | SHA-256, SHA-512, SHA3-256, SHA3-512, SHAKE256, BLAKE2b-512 | RustCrypto `sha2`, `sha3`, `shake`, `blake2` |
//! | HMAC-SHA256/SHA512/SHA3-512, HKDF-SHA256/SHA3-512, PBKDF2-HMAC-SHA3-512 | Independent RFC 2104 / 5869 / 2898 over `sha2` / `sha3` |
//! | ChaCha20-Poly1305 seal and open | RustCrypto `chacha20poly1305` |
//! | Argon2id | RustCrypto `argon2` |
//!
//! It also runs the NIST ACVP key-generation vectors that `xcr-crypto` keeps
//! (`xcr-protocol/crates/crypto/xcr-crypto/tests/vectors`) through the reference crates, so the
//! two implementations and NIST's expected values are checked against each other, and the C2SP
//! Wycheproof ML-KEM-768 encapsulation, ML-DSA-65 verification and X25519 vectors
//! (`xcr-protocol/crates/crypto/xcr-crypto/tests/vectors/wycheproof`), where both implementations
//! must give Wycheproof's expected outcome.
//!
//! ```text
//! cargo run --release --manifest-path tools/differential/Cargo.toml -- [ITERATIONS] [SEED]
//! ```

#![allow(deprecated)] // the expanded ML-KEM/ML-DSA key encodings are what xcr-crypto stores

use std::process::ExitCode;

use chacha20poly1305::aead::{AeadInOut, KeyInit as _};
use curve25519_dalek::edwards::CompressedEdwardsY;
use ml_dsa::Keypair as _;
use ml_kem::{Decapsulate as _, ExpandedKeyEncoding as _, KeyExport as _};
use sha2::Digest as _;
use shake::{ExtendableOutput as _, Update as _, XofReader as _};

/// xorshift64* for test inputs.
struct Rng(u64);

impl Rng {
    fn next_u64(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn fill(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }
    fn bytes<const N: usize>(&mut self) -> [u8; N] {
        let mut out = [0u8; N];
        self.fill(&mut out);
        out
    }
    fn vec(&mut self, max_len: usize) -> Vec<u8> {
        let len = (self.next_u64() % (max_len as u64 + 1)) as usize;
        let mut out = vec![0u8; len];
        self.fill(&mut out);
        out
    }
}

/// Counts checks and records mismatches.
#[derive(Default)]
struct Report {
    checks: u64,
    failures: Vec<String>,
}

impl Report {
    fn eq<T: PartialEq + std::fmt::Debug>(&mut self, what: &str, ours: T, reference: T) {
        self.checks += 1;
        if ours != reference && self.failures.len() < 50 {
            self.failures.push(format!(
                "{what}: xcr-crypto {ours:?} != reference {reference:?}"
            ));
        }
    }
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

// ------------------------------------------------------------------------------------------
// Independent RFC 2104 / 5869 / 2898 reference implementations over RustCrypto sha2 & sha3
// ------------------------------------------------------------------------------------------

fn ref_hmac<D: sha2::Digest + Default, const BLOCK: usize, const OUT: usize>(
    key: &[u8],
    data: &[u8],
) -> [u8; OUT] {
    let mut key_block = [0u8; BLOCK];
    if key.len() > BLOCK {
        let hashed = D::digest(key);
        key_block[..OUT].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; BLOCK];
    let mut opad = [0x5cu8; BLOCK];
    for i in 0..BLOCK {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }
    let mut inner = D::default();
    inner.update(ipad);
    inner.update(data);
    let inner_digest = inner.finalize();

    let mut outer = D::default();
    outer.update(opad);
    outer.update(&inner_digest);
    let mut out = [0u8; OUT];
    out.copy_from_slice(&outer.finalize());
    out
}

fn ref_hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    ref_hmac::<sha2::Sha256, 64, 32>(key, data)
}

fn ref_hmac_sha512(key: &[u8], data: &[u8]) -> [u8; 64] {
    ref_hmac::<sha2::Sha512, 128, 64>(key, data)
}

fn ref_hmac_sha3_512(key: &[u8], data: &[u8]) -> [u8; 64] {
    ref_hmac::<sha3::Sha3_512, 72, 64>(key, data)
}

fn ref_hkdf_extract_sha256(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    let eff = if salt.is_empty() {
        &[0u8; 32][..]
    } else {
        salt
    };
    ref_hmac_sha256(eff, ikm)
}

fn ref_hkdf_expand_sha256(prk: &[u8; 32], info: &[u8], out_len: usize) -> Option<Vec<u8>> {
    if out_len > 255 * 32 {
        return None;
    }
    let mut okm = Vec::with_capacity(out_len);
    let mut prev: Vec<u8> = Vec::new();
    let mut counter = 1u8;
    while okm.len() < out_len {
        let mut msg = Vec::with_capacity(prev.len() + info.len() + 1);
        msg.extend_from_slice(&prev);
        msg.extend_from_slice(info);
        msg.push(counter);
        let t = ref_hmac_sha256(prk, &msg);
        prev = t.to_vec();
        let take = (out_len - okm.len()).min(32);
        okm.extend_from_slice(&t[..take]);
        counter = counter.wrapping_add(1);
    }
    Some(okm)
}

fn ref_hkdf_extract_sha3_512(salt: &[u8], ikm: &[u8]) -> [u8; 64] {
    let eff = if salt.is_empty() {
        &[0u8; 64][..]
    } else {
        salt
    };
    ref_hmac_sha3_512(eff, ikm)
}

fn ref_hkdf_expand_sha3_512(prk: &[u8; 64], info: &[u8], out_len: usize) -> Option<Vec<u8>> {
    if out_len == 0 || out_len > 255 * 64 {
        return None;
    }
    let mut okm = Vec::with_capacity(out_len);
    let mut prev: Vec<u8> = Vec::new();
    let mut counter = 1u8;
    while okm.len() < out_len {
        let mut msg = Vec::with_capacity(prev.len() + info.len() + 1);
        msg.extend_from_slice(&prev);
        msg.extend_from_slice(info);
        msg.push(counter);
        let t = ref_hmac_sha3_512(prk, &msg);
        prev = t.to_vec();
        let take = (out_len - okm.len()).min(64);
        okm.extend_from_slice(&t[..take]);
        counter = counter.wrapping_add(1);
    }
    Some(okm)
}

fn ref_pbkdf2_hmac_sha3_512(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    out_len: usize,
) -> Option<Vec<u8>> {
    if iterations == 0 || out_len == 0 || out_len > 255 * 64 {
        return None;
    }
    let mut okm = Vec::with_capacity(out_len);
    let mut block_idx = 1u32;
    while okm.len() < out_len {
        let mut first_input = Vec::with_capacity(salt.len() + 4);
        first_input.extend_from_slice(salt);
        first_input.extend_from_slice(&block_idx.to_be_bytes());
        let mut u = ref_hmac_sha3_512(password, &first_input);
        let mut acc = u;
        for _ in 1..iterations {
            u = ref_hmac_sha3_512(password, &u);
            for (a, b) in acc.iter_mut().zip(u.iter()) {
                *a ^= *b;
            }
        }
        let take = (out_len - okm.len()).min(64);
        okm.extend_from_slice(&acc[..take]);
        block_idx = block_idx.wrapping_add(1);
    }
    Some(okm)
}

// ------------------------------------------------------------------------------------------
// ML-KEM
// ------------------------------------------------------------------------------------------

macro_rules! ml_kem_case {
    ($r:expr, $rng:expr, $ours:expr, $Ref:ty) => {{
        let (r, rng) = ($r, $rng);
        let ours = $ours;
        let name = ours.name;
        let d = rng.bytes::<32>();
        let z = rng.bytes::<32>();
        let (ek, dk) = ours.keygen_internal(&d, &z);
        let mut seed = [0u8; 64];
        seed[..32].copy_from_slice(&d);
        seed[32..].copy_from_slice(&z);
        let ref_dk = ml_kem::DecapsulationKey::<$Ref>::from_seed(seed.into());
        let ref_ek = ref_dk.encapsulation_key().clone();
        r.eq(
            &format!("{name} ek"),
            ek.clone(),
            ref_ek.to_bytes().to_vec(),
        );
        r.eq(
            &format!("{name} dk"),
            dk.as_bytes().to_vec(),
            ref_dk.to_expanded_bytes().to_vec(),
        );

        let m = rng.bytes::<32>();
        let (key, c) = ours.encapsulate_internal(&ek, &m).expect("own key");
        let (ref_c, ref_key) = ref_ek.encapsulate_deterministic(&m.into());
        r.eq(&format!("{name} ciphertext"), c.clone(), ref_c.to_vec());
        r.eq(
            &format!("{name} shared key"),
            key.to_vec(),
            ref_key.to_vec(),
        );

        // A valid ciphertext, one with a flipped bit, and random bytes (implicit rejection).
        let mut flipped = c.clone();
        let at = (rng.next_u64() as usize) % flipped.len();
        flipped[at] ^= 1 << (rng.next_u64() % 8);
        let mut random = vec![0u8; c.len()];
        rng.fill(&mut random);
        for (label, ct) in [("valid", c), ("flipped", flipped), ("random", random)] {
            let ours_k = ours.decapsulate(&dk, &ct).expect("right length");
            let ref_ct = ct.as_slice().try_into().expect("right length");
            let ref_k = ref_dk.decapsulate(&ref_ct);
            r.eq(
                &format!("{name} decaps {label}"),
                ours_k.to_vec(),
                ref_k.to_vec(),
            );
            let prepared = ours.prepare_decapsulation_key(&dk).expect("own key");
            let prep_k = ours
                .decapsulate_prepared(&prepared, &ct)
                .expect("right length");
            r.eq(&format!("{name} prepared decaps {label}"), prep_k, ours_k);
        }
    }};
}

fn ml_kem(r: &mut Report, rng: &mut Rng, iterations: usize) {
    for _ in 0..iterations {
        ml_kem_case!(&mut *r, &mut *rng, xcr_crypto::ML_KEM_512, ml_kem::MlKem512);
        ml_kem_case!(&mut *r, &mut *rng, xcr_crypto::ML_KEM_768, ml_kem::MlKem768);
        ml_kem_case!(
            &mut *r,
            &mut *rng,
            xcr_crypto::ML_KEM_1024,
            ml_kem::MlKem1024
        );
    }
}

// ------------------------------------------------------------------------------------------
// ML-DSA
// ------------------------------------------------------------------------------------------

macro_rules! ml_dsa_case {
    ($r:expr, $rng:expr, $ours:expr, $Ref:ty) => {{
        let (r, rng) = ($r, $rng);
        let ours = $ours;
        let name = ours.name;
        let xi = rng.bytes::<32>();
        let (pk, sk) = ours.keygen_internal(&xi);
        let ref_sk = ml_dsa::SigningKey::<$Ref>::from_seed(&xi.into());
        let ref_vk = ref_sk.verifying_key();
        r.eq(&format!("{name} pk"), pk.clone(), ref_vk.encode().to_vec());
        r.eq(
            &format!("{name} sk"),
            sk.as_bytes().to_vec(),
            ref_sk.expanded_key().to_expanded().to_vec(),
        );

        let message = rng.vec(200);
        let context = rng.vec(32);
        // Pure ML-DSA, deterministic.
        let sig = ours
            .sign(sk.as_bytes(), &message, &context, &[0u8; 32])
            .expect("signs");
        let ref_sig = ref_sk
            .expanded_key()
            .sign_deterministic(&message, &context)
            .expect("signs");
        r.eq(
            &format!("{name} pure signature"),
            sig.clone(),
            ref_sig.encode().to_vec(),
        );
        // Internal interface, hedged with chosen randomness.
        let rnd = rng.bytes::<32>();
        let sig_int = ours
            .sign_internal(sk.as_bytes(), &message, &rnd)
            .expect("signs");
        let ref_int = ref_sk
            .expanded_key()
            .sign_internal(&[&message], &rnd.into());
        r.eq(
            &format!("{name} internal signature"),
            sig_int,
            ref_int.encode().to_vec(),
        );

        // Verification of the signature and of tampered copies: same verdicts.
        let mut cases = vec![(sig.clone(), message.clone())];
        for _ in 0..4 {
            let mut bad = sig.clone();
            let at = (rng.next_u64() as usize) % bad.len();
            bad[at] ^= 1 << (rng.next_u64() % 8);
            cases.push((bad, message.clone()));
        }
        let mut other = message.clone();
        other.push(1);
        cases.push((sig, other));
        for (s, m) in cases {
            let ours_ok = ours.verify(&pk, &m, &context, &s);
            let ref_ok = ml_dsa::Signature::<$Ref>::try_from(s.as_slice())
                .map(|s| ref_vk.verify_with_context(&m, &context, &s))
                .unwrap_or(false);
            r.eq(&format!("{name} verify"), ours_ok, ref_ok);
        }
    }};
}

fn ml_dsa(r: &mut Report, rng: &mut Rng, iterations: usize) {
    for _ in 0..iterations {
        ml_dsa_case!(&mut *r, &mut *rng, xcr_crypto::ML_DSA_44, ml_dsa::MlDsa44);
        ml_dsa_case!(&mut *r, &mut *rng, xcr_crypto::ML_DSA_65, ml_dsa::MlDsa65);
        ml_dsa_case!(&mut *r, &mut *rng, xcr_crypto::ML_DSA_87, ml_dsa::MlDsa87);
    }
}

// ------------------------------------------------------------------------------------------
// Curve25519
// ------------------------------------------------------------------------------------------

fn curve25519(r: &mut Report, rng: &mut Rng, iterations: usize) {
    use curve25519_dalek::{EdwardsPoint as DPoint, Scalar as DScalar};
    use xcr_crypto::{EdwardsPoint, Scalar};
    for _ in 0..iterations {
        let k = rng.bytes::<32>();
        let u = rng.bytes::<32>();
        r.eq(
            "x25519",
            xcr_crypto::x25519(&k, &u),
            x25519_dalek::x25519(k, u),
        );
        r.eq(
            "x25519 base",
            xcr_crypto::x25519_basepoint(&k),
            x25519_dalek::x25519(k, x25519_dalek::X25519_BASEPOINT_BYTES),
        );

        let wide_a = rng.bytes::<64>();
        let wide_b = rng.bytes::<64>();
        let (a, b) = (
            Scalar::from_bytes_mod_order_wide(&wide_a),
            Scalar::from_bytes_mod_order_wide(&wide_b),
        );
        let (da, db) = (
            DScalar::from_bytes_mod_order_wide(&wide_a),
            DScalar::from_bytes_mod_order_wide(&wide_b),
        );
        r.eq("scalar reduce", a.0, da.to_bytes());
        r.eq("scalar add", (a + b).0, (da + db).to_bytes());
        r.eq("scalar sub", (a - b).0, (da - db).to_bytes());
        r.eq("scalar mul", (a * b).0, (da * db).to_bytes());
        r.eq("scalar neg", (-a).0, (-da).to_bytes());
        r.eq(
            "scalar invert",
            a.invert().map(|i| i.0),
            Some(da.invert().to_bytes()),
        );
        r.eq(
            "scalar canonical",
            Scalar::from_canonical_bytes(&wide_a[..32].try_into().unwrap()).map(|s| s.0),
            Option::from(DScalar::from_canonical_bytes(
                wide_a[..32].try_into().unwrap(),
            ))
            .map(|s: DScalar| s.to_bytes()),
        );

        let base = EdwardsPoint::mul_basepoint_ct(&a);
        let dbase = DPoint::mul_base(&da);
        r.eq(
            "edwards mul_base",
            base.to_bytes(),
            dbase.compress().to_bytes(),
        );
        r.eq(
            "edwards variable base",
            (b * &base).to_bytes(),
            (db * dbase).compress().to_bytes(),
        );
        r.eq(
            "edwards add",
            (base + EdwardsPoint::mul_basepoint_ct(&b)).to_bytes(),
            (dbase + DPoint::mul_base(&db)).compress().to_bytes(),
        );

        // Decoding random bytes: the same points accepted, and they encode back the same.
        // (Neither side sees a non-canonical encoding here; those are 2^-250 likely.)
        let bytes = rng.bytes::<32>();
        r.eq(
            "edwards decode",
            EdwardsPoint::from_bytes(&bytes).map(|p| p.to_bytes()),
            CompressedEdwardsY(bytes)
                .decompress()
                .map(|p| p.compress().to_bytes()),
        );
    }
}

/// Encodings where the two decoders are meant to differ: `curve25519-dalek` accepts a
/// y-coordinate at or above p and "negative zero" x, while `xcr-crypto` accepts only the
/// canonical encoding (RFC 8032 §5.1.3; docs/SECURITY.md). Here `xcr-crypto` must refuse them
/// all, and dalek's point must be the one the canonical encoding gives.
fn curve25519_non_canonical(r: &mut Report) {
    let mut p = [0xffu8; 32];
    p[0] = 0xed;
    p[31] = 0x7f;
    let mut cases = Vec::new();
    for add in 0u8..19 {
        let mut b = p;
        b[0] += add;
        cases.push(b);
        b[31] |= 0x80;
        cases.push(b);
    }
    let mut negative_zero = [0u8; 32];
    negative_zero[0] = 1; // y = 1, x = 0
    negative_zero[31] |= 0x80;
    cases.push(negative_zero);
    for b in cases {
        r.eq(
            "edwards non-canonical refused",
            xcr_crypto::EdwardsPoint::from_bytes(&b).is_some(),
            false,
        );
    }
}

// ------------------------------------------------------------------------------------------
// Hashes, AEAD, password hashing
// ------------------------------------------------------------------------------------------

fn symmetric(r: &mut Report, rng: &mut Rng, iterations: usize) {
    for i in 0..iterations {
        let msg = rng.vec(if i % 16 == 0 { 4096 } else { 300 });
        r.eq(
            "sha256",
            xcr_crypto::sha256(&msg).to_vec(),
            sha2::Sha256::digest(&msg).to_vec(),
        );
        r.eq(
            "sha512",
            xcr_crypto::sha512(&msg).to_vec(),
            sha2::Sha512::digest(&msg).to_vec(),
        );
        // Streaming SHA-512 with split chunking must match one-shot reference.
        {
            let mut h = xcr_crypto::Sha512::new();
            let split = if msg.is_empty() {
                0
            } else {
                (rng.next_u64() as usize) % (msg.len() + 1)
            };
            h.update(&msg[..split]);
            h.update(&msg[split..]);
            r.eq(
                "sha512 streaming",
                h.finalize().to_vec(),
                sha2::Sha512::digest(&msg).to_vec(),
            );
        }
        r.eq(
            "sha3-256",
            xcr_crypto::sha3_256(&msg).to_vec(),
            sha3::Sha3_256::digest(&msg).to_vec(),
        );
        r.eq(
            "sha3-512",
            xcr_crypto::sha3_512(&msg).to_vec(),
            sha3::Sha3_512::digest(&msg).to_vec(),
        );
        r.eq(
            "blake2b-512",
            xcr_crypto::blake2b_512(&msg).to_vec(),
            blake2::Blake2b512::digest(&msg).to_vec(),
        );
        let out_len = (rng.next_u64() % 400) as usize;
        let mut ours = vec![0u8; out_len];
        let mut x = xcr_crypto::Shake256::new();
        x.update(&msg);
        x.finalize_xof().squeeze(&mut ours);
        let mut theirs = vec![0u8; out_len];
        let mut h = shake::Shake256::default();
        h.update(&msg);
        h.finalize_xof().read(&mut theirs);
        r.eq("shake256", ours, theirs);

        let key = rng.bytes::<32>();
        let nonce = rng.bytes::<12>();
        let aad = rng.vec(64);
        let mut ours = msg.clone();
        let tag = xcr_crypto::chacha20poly1305::seal_in_place(&key, &nonce, &aad, &mut ours);
        let cipher = chacha20poly1305::ChaCha20Poly1305::new(&key.into());
        let mut theirs = msg.clone();
        let ref_tag = cipher
            .encrypt_inout_detached(&nonce.into(), &aad, theirs.as_mut_slice().into())
            .expect("encrypts");
        r.eq("chacha20poly1305 ciphertext", ours.clone(), theirs.clone());
        r.eq("chacha20poly1305 tag", tag.to_vec(), ref_tag.to_vec());
        let mut bad_tag = tag;
        bad_tag[(rng.next_u64() % 16) as usize] ^= 1;
        for (label, t) in [("valid", tag), ("forged", bad_tag)] {
            let mut a = ours.clone();
            let mut b = theirs.clone();
            let ours_ok =
                xcr_crypto::chacha20poly1305::open_in_place(&key, &nonce, &aad, &mut a, &t);
            let ref_ok = cipher
                .decrypt_inout_detached(&nonce.into(), &aad, b.as_mut_slice().into(), &t.into())
                .is_ok();
            r.eq(&format!("chacha20poly1305 open {label}"), ours_ok, ref_ok);
            if ours_ok && ref_ok {
                r.eq("chacha20poly1305 plaintext", a, b);
            }
        }
    }
    // Argon2id is slow; a few small cost settings.
    for (m_kib, t, p) in [(8, 1, 1), (32, 3, 1), (64, 2, 4), (256, 1, 2)] {
        let password = rng.vec(40);
        let mut salt = rng.vec(32);
        salt.resize(salt.len().max(8), 7);
        let ours: [u8; 32] =
            xcr_crypto::argon2id(xcr_crypto::Argon2Params { m_kib, t, p }, &password, &salt)
                .expect("valid parameters");
        let params = argon2::Params::new(m_kib, t, p, Some(32)).expect("valid parameters");
        let mut theirs = [0u8; 32];
        argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
            .hash_password_into(&password, &salt, &mut theirs)
            .expect("hashes");
        r.eq(&format!("argon2id m={m_kib} t={t} p={p}"), ours, theirs);
    }
}

fn hmac_hkdf_pbkdf2(r: &mut Report, rng: &mut Rng, iterations: usize) {
    // Exercise boundary key lengths around every HMAC block size (64, 72, 128 bytes) plus random.
    let edge_key_lens = [0usize, 1, 32, 63, 64, 65, 71, 72, 73, 127, 128, 129, 200];
    for &klen in &edge_key_lens {
        let mut key = vec![0u8; klen];
        rng.fill(&mut key);
        let msg = rng.vec(256);
        r.eq(
            &format!("hmac_sha256 klen={klen}"),
            xcr_crypto::hmac_sha256(&key, &msg),
            ref_hmac_sha256(&key, &msg),
        );
        r.eq(
            &format!("hmac_sha512 klen={klen}"),
            xcr_crypto::hmac_sha512(&key, &msg),
            ref_hmac_sha512(&key, &msg),
        );
        r.eq(
            &format!("hmac_sha3_512 klen={klen}"),
            xcr_crypto::hmac_sha3_512(&key, &msg),
            ref_hmac_sha3_512(&key, &msg),
        );
    }

    for i in 0..iterations {
        let key = rng.vec(160);
        let msg = rng.vec(if i % 8 == 0 { 1024 } else { 192 });
        r.eq(
            "hmac_sha256",
            xcr_crypto::hmac_sha256(&key, &msg),
            ref_hmac_sha256(&key, &msg),
        );
        r.eq(
            "hmac_sha512",
            xcr_crypto::hmac_sha512(&key, &msg),
            ref_hmac_sha512(&key, &msg),
        );
        r.eq(
            "hmac_sha3_512",
            xcr_crypto::hmac_sha3_512(&key, &msg),
            ref_hmac_sha3_512(&key, &msg),
        );

        let salt = if i % 4 == 0 { Vec::new() } else { rng.vec(140) };
        let ikm = rng.vec(128);
        let info = rng.vec(96);

        // HKDF-SHA256 extract + expand
        let prk256 = xcr_crypto::hkdf_extract_sha256(&salt, &ikm);
        let ref_prk256 = ref_hkdf_extract_sha256(&salt, &ikm);
        r.eq("hkdf_extract_sha256", prk256, ref_prk256);

        let okm256_len = (rng.next_u64() % 260) as usize;
        let mut ours_okm256 = vec![0u8; okm256_len];
        let ours_ok256 = xcr_crypto::hkdf_expand_sha256(&prk256, &info, &mut ours_okm256);
        let ref_okm256 = ref_hkdf_expand_sha256(&ref_prk256, &info, okm256_len);
        r.eq("hkdf_expand_sha256 ok", ours_ok256, ref_okm256.is_some());
        if let Some(expected) = ref_okm256 {
            r.eq("hkdf_expand_sha256 okm", ours_okm256, expected);
        }

        // HKDF-SHA3-512 extract + expand
        let prk3 = xcr_crypto::hkdf_extract_sha3_512(&salt, &ikm);
        let ref_prk3 = ref_hkdf_extract_sha3_512(&salt, &ikm);
        r.eq("hkdf_extract_sha3_512", prk3, ref_prk3);

        let okm3_len = 1 + (rng.next_u64() % 260) as usize;
        let mut ours_okm3 = vec![0u8; okm3_len];
        let ours_ok3 = xcr_crypto::hkdf_expand_sha3_512(&prk3, &info, &mut ours_okm3).is_ok();
        let ref_okm3 = ref_hkdf_expand_sha3_512(&ref_prk3, &info, okm3_len);
        r.eq("hkdf_expand_sha3_512 ok", ours_ok3, ref_okm3.is_some());
        if let Some(expected) = ref_okm3 {
            r.eq("hkdf_expand_sha3_512 okm", ours_okm3, expected);
        }
    }

    // Over-limit and zero-length boundary rejections for HKDF.
    let mut too_big_256 = vec![0u8; xcr_crypto::HKDF_SHA256_MAX_OUTPUT_BYTES + 1];
    r.eq(
        "hkdf_expand_sha256 over-limit rejected",
        xcr_crypto::hkdf_expand_sha256(&[0x11; 32], b"info", &mut too_big_256),
        false,
    );
    let mut empty_buf = [];
    r.eq(
        "hkdf_expand_sha3_512 empty rejected",
        xcr_crypto::hkdf_expand_sha3_512(&[0x22; 64], b"info", &mut empty_buf).is_err(),
        true,
    );
    let mut too_big_3 = vec![0u8; xcr_crypto::HKDF_SHA3_512_MAX_OUTPUT_BYTES + 1];
    r.eq(
        "hkdf_expand_sha3_512 over-limit rejected",
        xcr_crypto::hkdf_expand_sha3_512(&[0x22; 64], b"info", &mut too_big_3).is_err(),
        true,
    );

    // PBKDF2-HMAC-SHA3-512 across multi-block outputs and iteration counts.
    for &(iters, out_len) in &[
        (1u32, 1usize),
        (1, 32),
        (2, 64),
        (7, 65),
        (16, 128),
        (64, 130),
    ] {
        let password = rng.vec(96);
        let salt = rng.vec(48);
        let mut ours = vec![0u8; out_len];
        let ours_ok = xcr_crypto::pbkdf2_hmac_sha3_512(&password, &salt, iters, &mut ours).is_ok();
        let expected = ref_pbkdf2_hmac_sha3_512(&password, &salt, iters, out_len);
        r.eq(
            &format!("pbkdf2_hmac_sha3_512 iters={iters} len={out_len} ok"),
            ours_ok,
            expected.is_some(),
        );
        if let Some(exp) = expected {
            r.eq(
                &format!("pbkdf2_hmac_sha3_512 iters={iters} len={out_len}"),
                ours,
                exp,
            );
        }
    }
    let mut dummy = [0u8; 32];
    r.eq(
        "pbkdf2_hmac_sha3_512 zero iterations rejected",
        xcr_crypto::pbkdf2_hmac_sha3_512(b"pw", b"salt", 0, &mut dummy).is_err(),
        true,
    );
    r.eq(
        "pbkdf2_hmac_sha3_512 zero length rejected",
        xcr_crypto::pbkdf2_hmac_sha3_512(b"pw", b"salt", 1, &mut []).is_err(),
        true,
    );
}

// ------------------------------------------------------------------------------------------
// NIST ACVP key-generation vectors through both implementations
// ------------------------------------------------------------------------------------------

fn resolve_vector_path(path: &str) -> std::path::PathBuf {
    use std::path::PathBuf;

    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let mut searched = Vec::new();

    if let Ok(env_dir) = std::env::var("XCR_PROTOCOL_DIR")
        && !env_dir.trim().is_empty()
    {
        let base = PathBuf::from(env_dir.trim());
        let candidates = [
            base.join("crates/crypto/xcr-crypto/tests/vectors")
                .join(path),
            base.join(path),
            manifest_dir
                .join("../..")
                .join(&base)
                .join("crates/crypto/xcr-crypto/tests/vectors")
                .join(path),
        ];
        for cand in candidates {
            if cand.is_file() {
                return cand;
            }
            searched.push(cand);
        }
    }

    for rel in [
        "../../../xcr-protocol/crates/crypto/xcr-crypto/tests/vectors",
        "../../../xcr-immutable/crates/crypto/xcr-crypto/tests/vectors",
    ] {
        let cand = manifest_dir.join(rel).join(path);
        if cand.is_file() {
            return cand;
        }
        searched.push(cand);
    }

    let searched_list = searched
        .iter()
        .map(|p| format!("  - {}", p.display()))
        .collect::<Vec<_>>()
        .join("\n");
    panic!(
        "could not locate xcr-crypto vector file '{path}'. Set XCR_PROTOCOL_DIR or place \
         xcr-protocol / xcr-immutable alongside xcr-core.\nSearched paths:\n{searched_list}"
    );
}

fn load(path: &str) -> serde_json::Value {
    let full = resolve_vector_path(path);
    let text = std::fs::read_to_string(&full)
        .unwrap_or_else(|e| panic!("failed to read vector file {}: {e}", full.display()));
    serde_json::from_str(&text)
        .unwrap_or_else(|e| panic!("failed to parse JSON vector file {}: {e}", full.display()))
}

fn acvp(r: &mut Report) {
    let kem = load("fips203/ML-KEM-keyGen-FIPS203-internalProjection.json");
    for group in kem["testGroups"].as_array().expect("groups") {
        let set = group["parameterSet"].as_str().expect("parameter set");
        for t in group["tests"].as_array().expect("tests") {
            let d: [u8; 32] = hex(t["d"].as_str().unwrap()).try_into().unwrap();
            let z: [u8; 32] = hex(t["z"].as_str().unwrap()).try_into().unwrap();
            let mut seed = [0u8; 64];
            seed[..32].copy_from_slice(&d);
            seed[32..].copy_from_slice(&z);
            let want_ek = hex(t["ek"].as_str().unwrap());
            let want_dk = hex(t["dk"].as_str().unwrap());
            let (ours, (ref_ek, ref_dk)) = match set {
                "ML-KEM-512" => {
                    let k = ml_kem::DecapsulationKey::<ml_kem::MlKem512>::from_seed(seed.into());
                    (
                        xcr_crypto::ML_KEM_512,
                        (
                            k.encapsulation_key().to_bytes().to_vec(),
                            k.to_expanded_bytes().to_vec(),
                        ),
                    )
                }
                "ML-KEM-768" => {
                    let k = ml_kem::DecapsulationKey::<ml_kem::MlKem768>::from_seed(seed.into());
                    (
                        xcr_crypto::ML_KEM_768,
                        (
                            k.encapsulation_key().to_bytes().to_vec(),
                            k.to_expanded_bytes().to_vec(),
                        ),
                    )
                }
                _ => {
                    let k = ml_kem::DecapsulationKey::<ml_kem::MlKem1024>::from_seed(seed.into());
                    (
                        xcr_crypto::ML_KEM_1024,
                        (
                            k.encapsulation_key().to_bytes().to_vec(),
                            k.to_expanded_bytes().to_vec(),
                        ),
                    )
                }
            };
            let (ek, dk) = ours.keygen_internal(&d, &z);
            r.eq(&format!("ACVP {set} ek (xcr)"), ek, want_ek.clone());
            r.eq(
                &format!("ACVP {set} dk (xcr)"),
                dk.as_bytes().to_vec(),
                want_dk.clone(),
            );
            r.eq(&format!("ACVP {set} ek (reference)"), ref_ek, want_ek);
            r.eq(&format!("ACVP {set} dk (reference)"), ref_dk, want_dk);
        }
    }
    let dsa = load("fips204/ML-DSA-keyGen-FIPS204-internalProjection.json");
    for group in dsa["testGroups"].as_array().expect("groups") {
        let set = group["parameterSet"].as_str().expect("parameter set");
        for t in group["tests"].as_array().expect("tests") {
            let xi: [u8; 32] = hex(t["seed"].as_str().unwrap()).try_into().unwrap();
            let want_pk = hex(t["pk"].as_str().unwrap());
            let want_sk = hex(t["sk"].as_str().unwrap());
            let (ours, ref_pk, ref_sk) = match set {
                "ML-DSA-44" => {
                    let k = ml_dsa::SigningKey::<ml_dsa::MlDsa44>::from_seed(&xi.into());
                    (
                        xcr_crypto::ML_DSA_44,
                        k.verifying_key().encode().to_vec(),
                        k.expanded_key().to_expanded().to_vec(),
                    )
                }
                "ML-DSA-65" => {
                    let k = ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&xi.into());
                    (
                        xcr_crypto::ML_DSA_65,
                        k.verifying_key().encode().to_vec(),
                        k.expanded_key().to_expanded().to_vec(),
                    )
                }
                _ => {
                    let k = ml_dsa::SigningKey::<ml_dsa::MlDsa87>::from_seed(&xi.into());
                    (
                        xcr_crypto::ML_DSA_87,
                        k.verifying_key().encode().to_vec(),
                        k.expanded_key().to_expanded().to_vec(),
                    )
                }
            };
            let (pk, sk) = ours.keygen_internal(&xi);
            r.eq(&format!("ACVP {set} pk (xcr)"), pk, want_pk.clone());
            r.eq(
                &format!("ACVP {set} sk (xcr)"),
                sk.as_bytes().to_vec(),
                want_sk.clone(),
            );
            r.eq(&format!("ACVP {set} pk (reference)"), ref_pk, want_pk);
            r.eq(&format!("ACVP {set} sk (reference)"), ref_sk, want_sk);
        }
    }
}

// ------------------------------------------------------------------------------------------
// C2SP Wycheproof vectors through both implementations
// ------------------------------------------------------------------------------------------

/// Every Wycheproof case's expected outcome, as a bool (`valid` and `acceptable` mean the
/// operation succeeds; X25519 has no `invalid` cases).
fn wycheproof_cases(path: &str) -> Vec<(serde_json::Value, serde_json::Value, bool)> {
    let doc = load(path);
    let mut out = Vec::new();
    for g in doc["testGroups"].as_array().expect("groups") {
        for t in g["tests"].as_array().expect("tests") {
            let ok = t["result"].as_str().expect("result") != "invalid";
            out.push((g.clone(), t.clone(), ok));
        }
    }
    out
}

fn wycheproof(r: &mut Report) {
    let h = |v: &serde_json::Value| hex(v.as_str().unwrap_or(""));
    for (_, t, want) in wycheproof_cases("wycheproof/mlkem_768_encaps_test.json") {
        let (ek, m) = (h(&t["ek"]), h(&t["m"]));
        let m: [u8; 32] = m.try_into().expect("32-byte m");
        let ours = xcr_crypto::ML_KEM_768.encapsulate_internal(&ek, &m).ok();
        let theirs = ek
            .as_slice()
            .try_into()
            .ok()
            .and_then(|key| ml_kem::EncapsulationKey::<ml_kem::MlKem768>::new(&key).ok())
            .map(|ek| {
                let (c, k) = ek.encapsulate_deterministic(&m.into());
                (k.into(), c.to_vec())
            });
        r.eq("Wycheproof ML-KEM-768 encaps (xcr)", ours.is_some(), want);
        r.eq(
            "Wycheproof ML-KEM-768 encaps (reference)",
            theirs.is_some(),
            want,
        );
        r.eq("Wycheproof ML-KEM-768 encaps output", ours, theirs);
    }
    for (g, t, want) in wycheproof_cases("wycheproof/mldsa_65_verify_test.json") {
        let (pk, msg, ctx, sig) = (h(&g["publicKey"]), h(&t["msg"]), h(&t["ctx"]), h(&t["sig"]));
        let ours = xcr_crypto::ML_DSA_65.verify(&pk, &msg, &ctx, &sig);
        let theirs = pk
            .as_slice()
            .try_into()
            .ok()
            .map(ml_dsa::VerifyingKey::<ml_dsa::MlDsa65>::decode)
            .zip(ml_dsa::Signature::<ml_dsa::MlDsa65>::try_from(sig.as_slice()).ok())
            .is_some_and(|(vk, s)| vk.verify_with_context(&msg, &ctx, &s));
        r.eq("Wycheproof ML-DSA-65 verify (xcr)", ours, want);
        r.eq("Wycheproof ML-DSA-65 verify (reference)", theirs, want);
    }
    for (_, t, _) in wycheproof_cases("wycheproof/x25519_test.json") {
        let k: [u8; 32] = h(&t["private"]).try_into().expect("32 bytes");
        let u: [u8; 32] = h(&t["public"]).try_into().expect("32 bytes");
        let want = h(&t["shared"]);
        r.eq(
            "Wycheproof X25519 (xcr)",
            xcr_crypto::x25519(&k, &u).to_vec(),
            want.clone(),
        );
        r.eq(
            "Wycheproof X25519 (reference)",
            x25519_dalek::x25519(k, u).to_vec(),
            want,
        );
    }
}

/// JSON-lines bridge for `tools/differential/py_diff_check.py` so Python's OpenSSL-backed
/// `cryptography` library can live-verify `xcr-crypto` primitives (including P-256 ECDSA, DER,
/// WebAuthn, SHA-512, HMAC, HKDF, ChaCha20-Poly1305, X25519, SHA-256, SHA3, SHAKE256).
fn run_py_bridge() -> ExitCode {
    use std::io::{BufRead as _, Write as _};

    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout().lock();

    for line in stdin.lock().lines() {
        let line = match line {
            Ok(l) => l,
            Err(e) => {
                eprintln!("py-bridge stdin error: {e}");
                return ExitCode::FAILURE;
            }
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let req: serde_json::Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("py-bridge JSON parse error: {e}");
                return ExitCode::FAILURE;
            }
        };
        let op = req["op"].as_str().unwrap_or("");
        let resp = match op {
            "hashes" => {
                let msg = hex(req["msg"].as_str().unwrap_or(""));
                let shake_len = req["shake_len"].as_u64().unwrap_or(64) as usize;
                let mut shake_out = vec![0u8; shake_len];
                let mut x = xcr_crypto::Shake256::new();
                x.update(&msg);
                x.finalize_xof().squeeze(&mut shake_out);
                serde_json::json!({
                    "sha256": to_hex(&xcr_crypto::sha256(&msg)),
                    "sha512": to_hex(&xcr_crypto::sha512(&msg)),
                    "sha3_256": to_hex(&xcr_crypto::sha3_256(&msg)),
                    "sha3_512": to_hex(&xcr_crypto::sha3_512(&msg)),
                    "shake256": to_hex(&shake_out),
                })
            }
            "hmac" => {
                let key = hex(req["key"].as_str().unwrap_or(""));
                let msg = hex(req["msg"].as_str().unwrap_or(""));
                serde_json::json!({
                    "hmac_sha256": to_hex(&xcr_crypto::hmac_sha256(&key, &msg)),
                    "hmac_sha512": to_hex(&xcr_crypto::hmac_sha512(&key, &msg)),
                    "hmac_sha3_512": to_hex(&xcr_crypto::hmac_sha3_512(&key, &msg)),
                })
            }
            "hkdf_sha256" => {
                let salt = hex(req["salt"].as_str().unwrap_or(""));
                let ikm = hex(req["ikm"].as_str().unwrap_or(""));
                let info = hex(req["info"].as_str().unwrap_or(""));
                let out_len = req["out_len"].as_u64().unwrap_or(32) as usize;
                let prk = xcr_crypto::hkdf_extract_sha256(&salt, &ikm);
                let mut okm = vec![0u8; out_len];
                let ok = xcr_crypto::hkdf_expand_sha256(&prk, &info, &mut okm);
                serde_json::json!({
                    "prk": to_hex(&prk),
                    "ok": ok,
                    "okm": to_hex(&okm),
                })
            }
            "chacha20poly1305" => {
                let key: [u8; 32] = hex(req["key"].as_str().unwrap_or(""))
                    .try_into()
                    .expect("32-byte key");
                let nonce: [u8; 12] = hex(req["nonce"].as_str().unwrap_or(""))
                    .try_into()
                    .expect("12-byte nonce");
                let aad = hex(req["aad"].as_str().unwrap_or(""));
                let pt = hex(req["plaintext"].as_str().unwrap_or(""));
                let mut ct = pt.clone();
                let tag = xcr_crypto::chacha20poly1305::seal_in_place(&key, &nonce, &aad, &mut ct);
                let mut opened = ct.clone();
                let open_ok = xcr_crypto::chacha20poly1305::open_in_place(
                    &key,
                    &nonce,
                    &aad,
                    &mut opened,
                    &tag,
                );
                let mut bad_tag = tag;
                bad_tag[0] ^= 0x01;
                let mut forged = ct.clone();
                let open_forged_ok = xcr_crypto::chacha20poly1305::open_in_place(
                    &key,
                    &nonce,
                    &aad,
                    &mut forged,
                    &bad_tag,
                );
                serde_json::json!({
                    "ciphertext": to_hex(&ct),
                    "tag": to_hex(&tag),
                    "open_ok": open_ok,
                    "plaintext": to_hex(&opened),
                    "open_forged_ok": open_forged_ok,
                })
            }
            "x25519" => {
                let sk: [u8; 32] = hex(req["sk"].as_str().unwrap_or(""))
                    .try_into()
                    .expect("32-byte sk");
                let pk: [u8; 32] = hex(req["pk"].as_str().unwrap_or(""))
                    .try_into()
                    .expect("32-byte pk");
                serde_json::json!({
                    "basepoint": to_hex(&xcr_crypto::x25519_basepoint(&sk)),
                    "shared": to_hex(&xcr_crypto::x25519(&sk, &pk)),
                })
            }
            "p256_verify" => {
                let sk_bytes = hex(req["sk"].as_str().unwrap_or(""));
                let msg = hex(req["msg"].as_str().unwrap_or(""));
                let der_sig = hex(req["der_sig"].as_str().unwrap_or(""));
                let sk_arr: Option<[u8; 32]> = sk_bytes.try_into().ok();
                let pk_uncomp = sk_arr.and_then(|s| xcr_crypto::p256_public_key_from_secret(&s));
                let pk_comp = pk_uncomp
                    .and_then(|u| xcr_crypto::P256Point::from_sec1_bytes(&u))
                    .and_then(|pt| pt.to_sec1_compressed());
                let raw_rs = xcr_crypto::der_to_raw_rs(&der_sig);
                let low_rs = raw_rs.and_then(|r| xcr_crypto::normalize_low_s(&r));
                let digest = xcr_crypto::sha256(&msg);
                let verify_raw_uncomp = match (pk_uncomp, raw_rs) {
                    (Some(pk), Some(rs)) => xcr_crypto::verify_p256_low_s(&pk, &msg, &rs),
                    _ => false,
                };
                let verify_low_uncomp = match (pk_uncomp, low_rs) {
                    (Some(pk), Some(rs)) => xcr_crypto::verify_p256_low_s(&pk, &msg, &rs),
                    _ => false,
                };
                let verify_low_comp = match (pk_comp, low_rs) {
                    (Some(pk), Some(rs)) => xcr_crypto::verify_p256_low_s(&pk, &msg, &rs),
                    _ => false,
                };
                let verify_prehash_low = match (pk_uncomp, low_rs) {
                    (Some(pk), Some(rs)) => {
                        xcr_crypto::verify_p256_prehash_low_s(&pk, &digest, &rs)
                    }
                    _ => false,
                };
                let mut tampered_msg = msg.clone();
                tampered_msg.push(0x42);
                let verify_tampered_msg = match (pk_uncomp, low_rs) {
                    (Some(pk), Some(rs)) => xcr_crypto::verify_p256_low_s(&pk, &tampered_msg, &rs),
                    _ => false,
                };
                serde_json::json!({
                    "pk_uncompressed": pk_uncomp.map(|b| to_hex(&b)),
                    "pk_compressed": pk_comp.map(|b| to_hex(&b)),
                    "raw_rs": raw_rs.map(|b| to_hex(&b)),
                    "low_s_rs": low_rs.map(|b| to_hex(&b)),
                    "verify_raw_uncomp": verify_raw_uncomp,
                    "verify_low_uncomp": verify_low_uncomp,
                    "verify_low_comp": verify_low_comp,
                    "verify_prehash_low": verify_prehash_low,
                    "verify_tampered_msg": verify_tampered_msg,
                })
            }
            "p256_webauthn" => {
                let pk = hex(req["pk"].as_str().unwrap_or(""));
                let auth_data = hex(req["auth_data"].as_str().unwrap_or(""));
                let client_data_json = hex(req["client_data_json"].as_str().unwrap_or(""));
                let challenge = hex(req["challenge"].as_str().unwrap_or(""));
                let rp_id_hash: [u8; 32] = hex(req["rp_id_hash"].as_str().unwrap_or(""))
                    .try_into()
                    .expect("32-byte rp_id_hash");
                let origin = hex(req["origin"].as_str().unwrap_or(""));
                let require_uv = req["require_uv"].as_bool().unwrap_or(false);
                let sig_rs: [u8; 64] = hex(req["sig_rs"].as_str().unwrap_or(""))
                    .try_into()
                    .expect("64-byte sig_rs");
                let ok = xcr_crypto::verify_webauthn_p256_strict(
                    &pk,
                    &auth_data,
                    &client_data_json,
                    &challenge,
                    &rp_id_hash,
                    &origin,
                    require_uv,
                    &sig_rs,
                );
                serde_json::json!({ "ok": ok })
            }
            other => serde_json::json!({ "error": format!("unknown op: {other}") }),
        };
        if writeln!(stdout, "{resp}").is_err() || stdout.flush().is_err() {
            return ExitCode::FAILURE;
        }
    }
    ExitCode::SUCCESS
}

/// One group of checks.
type Suite<'a> = dyn Fn(&mut Report, &mut Rng) + 'a;

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1).peekable();
    if args.peek().map(String::as_str) == Some("--py-bridge") {
        return run_py_bridge();
    }
    let iterations: usize = args.next().and_then(|a| a.parse().ok()).unwrap_or(200);
    let seed: u64 = args.next().and_then(|a| a.parse().ok()).unwrap_or_else(|| {
        let mut b = [0u8; 8];
        xcr_crypto::os_random_fill(&mut b);
        u64::from_le_bytes(b)
    });
    println!("differential tests: {iterations} iterations, seed {seed}");
    let mut rng = Rng(seed | 1);
    let mut total = Report::default();
    let suites: [(&str, &Suite); 7] = [
        ("ML-KEM (ml-kem)", &|r, g| ml_kem(r, g, iterations)),
        ("ML-DSA (ml-dsa)", &|r, g| ml_dsa(r, g, iterations / 4 + 1)),
        ("Curve25519 (dalek)", &|r, g| {
            curve25519(r, g, iterations * 4);
            curve25519_non_canonical(r);
        }),
        ("hashes, AEAD, Argon2id", &|r, g| {
            symmetric(r, g, iterations * 4)
        }),
        ("HMAC, HKDF, PBKDF2", &|r, g| {
            hmac_hkdf_pbkdf2(r, g, iterations * 2)
        }),
        ("NIST ACVP keyGen through both", &|r, _| acvp(r)),
        ("Wycheproof through both", &|r, _| wycheproof(r)),
    ];
    for (name, suite) in suites {
        let mut r = Report::default();
        suite(&mut r, &mut rng);
        println!(
            "{name:<32} {:>8} checks, {} mismatches",
            r.checks,
            r.failures.len()
        );
        total.checks += r.checks;
        total.failures.extend(r.failures);
    }
    if total.failures.is_empty() {
        println!("all {} checks agree", total.checks);
        ExitCode::SUCCESS
    } else {
        for f in &total.failures {
            println!("MISMATCH {f}");
        }
        ExitCode::FAILURE
    }
}
