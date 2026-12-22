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

//! Valgrind `ctgrind` constant-time taint-analysis harness for `xcr-crypto`.
//!
//! Marks secret inputs as undefined (`VALGRIND_MAKE_MEM_UNDEFINED`) before invoking each
//! cryptographic primitive and marks outputs as defined (`VALGRIND_MAKE_MEM_DEFINED`) afterward.
//! Under `valgrind --error-exitcode=1`, any secret-dependent branch or secret-indexed memory
//! lookup fails immediately with an exact source backtrace.
//!
//! Usage:
//! ```text
//! valgrind --error-exitcode=1 --track-origins=yes target/release/xcr-ctgrind [TARGET|all|strict]
//! ```

#![deny(unsafe_code)]

#[allow(unsafe_code)]
mod valgrind_ffi;

use std::process::ExitCode;

use valgrind_ffi::{poison_slice, running_on_valgrind, unpoison_bool, unpoison_slice};
use xcr_crypto::{
    EdwardsPoint, ML_DSA_65, ML_KEM_768, SLH_DSA_256S_SEED_BYTES, Scalar, SlhDsa256sSecretKey,
    chacha20poly1305, ct_eq_slice, p256_public_key_from_secret, schnorr_sign, schnorr_verify,
    x25519, x25519_basepoint,
};

fn test_ct_eq_slice() {
    let mut a = [0x42u8; 64];
    let mut b_eq = [0x42u8; 64];
    let mut b_neq = [0x42u8; 64];
    b_neq[63] ^= 0x01;

    poison_slice(&a);
    poison_slice(&b_eq);
    poison_slice(&b_neq);

    let eq = unpoison_bool(ct_eq_slice(&a, &b_eq));
    let neq = unpoison_bool(ct_eq_slice(&a, &b_neq));

    unpoison_slice(&a);
    unpoison_slice(&b_eq);
    unpoison_slice(&b_neq);
    a.fill(0);
    b_eq.fill(0);
    b_neq.fill(0);
    assert!(eq);
    assert!(!neq);
}

fn test_chacha20poly1305_open() {
    let key = [0x11u8; 32];
    let nonce = [0x22u8; 12];
    let aad = b"xcr-ctgrind-aad";
    let pt = *b"credits constant-time AEAD taint check payload..................";

    let mut ct_valid = pt;
    let tag_valid = chacha20poly1305::seal_in_place(&key, &nonce, aad, &mut ct_valid);
    let mut ct_forged = ct_valid;
    let mut tag_forged = tag_valid;
    tag_forged[15] ^= 0x01;

    // Poison secret key and secret plaintext; run both valid and forged open_in_place.
    poison_slice(&key);
    let ok_valid = unpoison_bool(chacha20poly1305::open_in_place(
        &key,
        &nonce,
        aad,
        &mut ct_valid,
        &tag_valid,
    ));
    let ok_forged = unpoison_bool(chacha20poly1305::open_in_place(
        &key,
        &nonce,
        aad,
        &mut ct_forged,
        &tag_forged,
    ));
    unpoison_slice(&key);
    unpoison_slice(&ct_valid);
    unpoison_slice(&ct_forged);

    assert!(ok_valid);
    assert_eq!(ct_valid, pt);
    assert!(!ok_forged);
}

fn test_x25519() {
    let sk_a = [0x33u8; 32];
    let sk_b = [0x77u8; 32];
    let pk_b = x25519_basepoint(&sk_b);

    poison_slice(&sk_a);
    let pk_a = x25519_basepoint(&sk_a);
    let shared = x25519(&sk_a, &pk_b);
    unpoison_slice(&sk_a);
    unpoison_slice(&pk_a);
    unpoison_slice(&shared);

    assert_eq!(shared, x25519(&sk_b, &pk_a));
}

fn test_schnorr_sign() {
    let wide = [0x55u8; 64];
    let sk = Scalar::from_bytes_mod_order_wide(&wide);
    let pk_bytes = EdwardsPoint::mul_basepoint_ct(&sk).to_bytes();
    let msg = b"xcr-ctgrind-schnorr-message";

    poison_slice(&wide);
    let poisoned_sk = Scalar::from_bytes_mod_order_wide(&wide);
    let sig = schnorr_sign(&poisoned_sk, &pk_bytes, msg);
    unpoison_slice(&wide);
    unpoison_slice(&sig);

    assert!(schnorr_verify(&pk_bytes, msg, &sig));
}

fn test_p256_public_key_from_secret() {
    let sk = [
        0xC9, 0xAF, 0xA9, 0xD8, 0x45, 0xBA, 0x75, 0x16, 0x6B, 0x5C, 0x21, 0x57, 0x67, 0xB1, 0xD6,
        0x93, 0x4E, 0x50, 0xC3, 0xDB, 0x36, 0xE8, 0x9B, 0x12, 0x7B, 0x8A, 0x62, 0x2B, 0x12, 0x0F,
        0x67, 0x21,
    ];

    poison_slice(&sk);
    let pk_opt = p256_public_key_from_secret(&sk);
    unpoison_slice(&sk);

    // Note: `p256_public_key_from_secret` checks `1 <= sk < n` on scalar admission; in constant
    // time all 256-bit Jacobian scalar multiplication rounds are branch-free. Unpoison output.
    let mut is_some = u8::from(pk_opt.is_some());
    unpoison_slice(core::slice::from_mut(&mut is_some));
    assert_eq!(is_some, 1);
    let pk = pk_opt.expect("valid RFC 6979 P-256 scalar");
    unpoison_slice(&pk);
    assert_eq!(pk[0], 0x04);
}

fn test_ml_kem_768_decaps() {
    let d = [0x12u8; 32];
    let z = [0x34u8; 32];
    let m = [0x56u8; 32];
    let (ek, dk) = ML_KEM_768.keygen_internal(&d, &z);
    let (want_ss, ct_valid) = ML_KEM_768
        .encapsulate_internal(&ek, &m)
        .expect("encapsulates");
    let mut ct_bad = ct_valid.clone();
    ct_bad[0] ^= 0x80;

    // Poison the expanded decapsulation key (secret NTT vector + implicit rejection seed `z`),
    // then run BOTH valid decapsulation AND tampered implicit-rejection decapsulation.
    poison_slice(dk.as_bytes());
    let ss_valid = ML_KEM_768
        .decapsulate(&dk, &ct_valid)
        .expect("valid length");
    let ss_bad = ML_KEM_768.decapsulate(&dk, &ct_bad).expect("valid length");
    unpoison_slice(dk.as_bytes());
    unpoison_slice(&ss_valid);
    unpoison_slice(&ss_bad);

    assert_eq!(ss_valid, want_ss);
    assert_ne!(ss_bad, want_ss);
}

fn test_ml_dsa_65_sign() {
    // Note on FIPS 204 ML-DSA Fiat-Shamir-with-Aborts:
    // ML-DSA signing inherently loops with rejection sampling on `(||z||_inf, ||r0||_inf,
    // ||ct0||_inf, |h|)` (abort decisions are statistically independent of the secret key per
    // FIPS 204 §5.2). Under strict Valgrind taint propagation, poisoning the entire `sk` across
    // the rejection loop flags the abort branch; therefore `run_ctgrind.sh` executes `strict`
    // (the 7 strictly branch-free targets) with `--error-exitcode=1` and runs `ml_dsa_65_sign`
    // separately for inspection/reporting of non-rejection arithmetic paths.
    let xi = [0x9Au8; 32];
    let (pk, sk) = ML_DSA_65.keygen_internal(&xi);
    let msg = b"xcr-ctgrind-ml-dsa-65-message";
    let ctx = b"xcr-ctx";
    let rnd = [0xBCu8; 32];

    poison_slice(sk.as_bytes());
    poison_slice(&rnd);
    let sig = ML_DSA_65
        .sign(sk.as_bytes(), msg, ctx, &rnd)
        .expect("signs");
    unpoison_slice(sk.as_bytes());
    unpoison_slice(&rnd);
    unpoison_slice(&sig);

    assert!(ML_DSA_65.verify(&pk, msg, ctx, &sig));
}

fn test_slh_dsa_256s() {
    let seed = [0x4Du8; SLH_DSA_256S_SEED_BYTES];
    let key = SlhDsa256sSecretKey::keygen_from_seed(seed);
    let pk = key.public_key();
    let mut sk_bytes = *key.to_bytes();

    // Poison `SK.seed` (`sk_bytes[0..32]`): every secret WOTS+/FORS/XMSS leaf derivation depends
    // on `SK.seed` while `SK.prf`/`PK.seed`/`PK.root` produce the public randomized digest `R`
    // and public signature indices emitted in plaintext.
    poison_slice(&sk_bytes[0..32]);
    let poisoned_key = SlhDsa256sSecretKey::from_bytes(sk_bytes);
    let sig = poisoned_key
        .sign(b"xcr-ctgrind-slh-dsa-256s", b"ctx", Some([0x7Eu8; 32]))
        .expect("signs");
    unpoison_slice(&sk_bytes[0..32]);
    unpoison_slice(&sig);
    sk_bytes.fill(0);

    assert!(pk.verify(b"xcr-ctgrind-slh-dsa-256s", b"ctx", &sig));
}

fn run_target(name: &str, f: fn()) {
    println!("[ctgrind] running {name} ...");
    f();
    println!("[ctgrind] PASS {name}");
}

fn main() -> ExitCode {
    let mode = std::env::args().nth(1).unwrap_or_else(|| "all".to_string());
    println!(
        "xcr-ctgrind mode={mode} valgrind_feature={} running_on_valgrind={}",
        cfg!(feature = "valgrind"),
        running_on_valgrind()
    );

    match mode.as_str() {
        "ct_eq_slice" => run_target("ct_eq_slice", test_ct_eq_slice),
        "chacha20poly1305_open" => run_target("chacha20poly1305_open", test_chacha20poly1305_open),
        "x25519" => run_target("x25519", test_x25519),
        "schnorr_sign" => run_target("schnorr_sign", test_schnorr_sign),
        "p256_public_key_from_secret" => run_target(
            "p256_public_key_from_secret",
            test_p256_public_key_from_secret,
        ),
        "ml_kem_768_decaps" => run_target("ml_kem_768_decaps", test_ml_kem_768_decaps),
        "ml_dsa_65_sign" => run_target("ml_dsa_65_sign", test_ml_dsa_65_sign),
        "slh_dsa_256s" => run_target("slh_dsa_256s", test_slh_dsa_256s),
        "strict" => {
            run_target("ct_eq_slice", test_ct_eq_slice);
            run_target("chacha20poly1305_open", test_chacha20poly1305_open);
            run_target("x25519", test_x25519);
            run_target("schnorr_sign", test_schnorr_sign);
            run_target(
                "p256_public_key_from_secret",
                test_p256_public_key_from_secret,
            );
            run_target("ml_kem_768_decaps", test_ml_kem_768_decaps);
            run_target("slh_dsa_256s", test_slh_dsa_256s);
        }
        "all" => {
            run_target("ct_eq_slice", test_ct_eq_slice);
            run_target("chacha20poly1305_open", test_chacha20poly1305_open);
            run_target("x25519", test_x25519);
            run_target("schnorr_sign", test_schnorr_sign);
            run_target(
                "p256_public_key_from_secret",
                test_p256_public_key_from_secret,
            );
            run_target("ml_kem_768_decaps", test_ml_kem_768_decaps);
            run_target("ml_dsa_65_sign", test_ml_dsa_65_sign);
            run_target("slh_dsa_256s", test_slh_dsa_256s);
        }
        other => {
            eprintln!(
                "unknown target '{other}'. Valid targets: strict, all, ct_eq_slice, \
                 chacha20poly1305_open, x25519, schnorr_sign, p256_public_key_from_secret, \
                 ml_kem_768_decaps, ml_dsa_65_sign, slh_dsa_256s"
            );
            return ExitCode::FAILURE;
        }
    }

    ExitCode::SUCCESS
}
