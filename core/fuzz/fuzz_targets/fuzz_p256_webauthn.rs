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

#![no_main]
#![forbid(unsafe_code)]

//! Coverage-guided `libFuzzer` harness for NIST P-256 (`secp256r1`) SEC1 decoding, strict ASN.1
//! DER parsing, low-S normalization, ECDSA verification, and WebAuthn strict JSON/authenticatorData
//! verification.

use libfuzzer_sys::fuzz_target;
use xcr_crypto::p256::{
    P256_SIGNATURE_BYTES, P256Point, der_to_raw_rs, normalize_low_s, p256_public_key_from_secret,
    validate_public_key, verify_low_s, verify_prehash_low_s, verify_webauthn_p256_strict,
};

fuzz_target!(|data: &[u8]| {
    // 1. SEC1 compressed / uncompressed point decoding and round-trip canonicalization.
    let valid_pk = validate_public_key(data);
    if let Some(pt) = P256Point::from_sec1_bytes(data) {
        assert!(valid_pk);
        if let Some(uncomp) = pt.to_sec1_uncompressed() {
            assert_eq!(
                P256Point::from_sec1_bytes(&uncomp).and_then(|p| p.to_sec1_uncompressed()),
                Some(uncomp)
            );
        }
        if let Some(comp) = pt.to_sec1_compressed() {
            assert_eq!(
                P256Point::from_sec1_bytes(&comp).and_then(|p| p.to_sec1_compressed()),
                Some(comp)
            );
        }
    } else {
        assert!(!valid_pk);
    }

    // 2. Strict ASN.1 DER ECDSA signature decoding + low-S normalization idempotency.
    if let Some(raw_rs) = der_to_raw_rs(data)
        && let Some(low_s) = normalize_low_s(&raw_rs)
    {
        assert_eq!(normalize_low_s(&low_s), Some(low_s));
    }

    // 3. Raw 64-byte low-S normalization + secret scalar key derivation.
    if data.len() >= P256_SIGNATURE_BYTES {
        let mut sig = [0u8; P256_SIGNATURE_BYTES];
        sig.copy_from_slice(&data[..P256_SIGNATURE_BYTES]);
        if let Some(low) = normalize_low_s(&sig) {
            assert_eq!(normalize_low_s(&low), Some(low));
        }
    }
    if data.len() >= 32 {
        let mut sk = [0u8; 32];
        sk.copy_from_slice(&data[..32]);
        if let Some(pk) = p256_public_key_from_secret(&sk) {
            assert!(validate_public_key(&pk));
        }
    }

    // 4. Split-buffer ECDSA + strict WebAuthn JSON + DER + authenticatorData fuzzing.
    let gen_pk = P256Point::generator()
        .to_sec1_compressed()
        .unwrap_or([0u8; 33]);
    let (pk_slice, rest) = if data.len() >= 33 && matches!(data[0], 0x02 | 0x03) {
        (&data[..33], &data[33..])
    } else if data.len() >= 65 && data[0] == 0x04 {
        (&data[..65], &data[65..])
    } else {
        (&gen_pk[..], data)
    };

    let mut sig = [0u8; P256_SIGNATURE_BYTES];
    let body = if rest.len() >= P256_SIGNATURE_BYTES {
        sig.copy_from_slice(&rest[..P256_SIGNATURE_BYTES]);
        &rest[P256_SIGNATURE_BYTES..]
    } else {
        sig[..rest.len()].copy_from_slice(rest);
        &[]
    };

    let _ = verify_low_s(pk_slice, body, &sig);
    let mut digest = [0u8; 32];
    let dlen = body.len().min(32);
    digest[..dlen].copy_from_slice(&body[..dlen]);
    let _ = verify_prehash_low_s(pk_slice, &digest, &sig);

    // Exercise WebAuthn strict JSON parser + RP/origin/challenge/flag checks with both arbitrary
    // `body` as `clientDataJSON` and structured splits into `auth_data || clientDataJSON`.
    let rp_hash = xcr_crypto::sha256(b"credits.example");
    let origin = b"https://credits.example";
    let challenge = b"fuzz-challenge";
    let mut default_auth = [0u8; 37];
    default_auth[..32].copy_from_slice(&rp_hash);
    default_auth[32] = xcr_crypto::WEBAUTHN_FLAG_UP | xcr_crypto::WEBAUTHN_FLAG_UV;

    let _ = verify_webauthn_p256_strict(
        pk_slice,
        &default_auth,
        data,
        challenge,
        &rp_hash,
        origin,
        false,
        &sig,
    );
    let _ = verify_webauthn_p256_strict(
        pk_slice,
        &default_auth,
        body,
        challenge,
        &rp_hash,
        origin,
        true,
        &sig,
    );
    if body.len() >= 37 {
        let (auth_part, json_part) = body.split_at(37);
        let _ = verify_webauthn_p256_strict(
            pk_slice, auth_part, json_part, challenge, &rp_hash, origin, false, &sig,
        );
    }
});
