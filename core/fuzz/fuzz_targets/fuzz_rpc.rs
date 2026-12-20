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

//! Coverage-guided `libFuzzer` harness for `NodeRpcRequest` and `NodeRpcResponse` wire codecs
//! (`decode` + fallible `try_encode` round-trip, `InspectResult` `C-17` bounds, and UTF-8 safe
//! `error_clamped`).

use libfuzzer_sys::fuzz_target;
use xcr_crypto::{PublicKey, SignatureScheme};
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::{Address, Amount, EpochId, Hash32};

fuzz_target!(|data: &[u8]| {
    // 1. Direct request decode + fallible re-encode round-trip invariance.
    if let Some(req) = NodeRpcRequest::decode(data) {
        if let Ok(reencoded) = req.try_encode() {
            assert_eq!(NodeRpcRequest::decode(&reencoded), Some(req));
        }
    }

    // 2. Direct response decode + fallible re-encode round-trip invariance.
    if let Some(resp) = NodeRpcResponse::decode(data) {
        if let Ok(reencoded) = resp.try_encode() {
            assert_eq!(NodeRpcResponse::decode(&reencoded), Some(resp));
        }
    }

    // 3. C-17: InspectResult with arbitrary inclusion_proof_bytes length up to >9,216 B
    //    must NEVER panic in try_encode() and must enforce the 9,216 B wire ceiling.
    let inspect = NodeRpcResponse::InspectResult {
        kind: data.first().copied().unwrap_or(1),
        target_hex: "aa".repeat(32),
        address: Address::from_bytes([0x11; 32]),
        balance: Amount::from_bits(50_000),
        nonce: 7,
        daily_limit: Amount::from_bits(10_000),
        daily_spent: Amount::from_bits(500),
        current_day: 20_819,
        key_record_commitment: Hash32::ZERO,
        public_key: PublicKey {
            scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
            merkle_root: Hash32::from_bytes([0x22; 32]),
        },
        last_touched_epoch: EpochId(99),
        epoch: EpochId(100),
        authenticated_root: Hash32::from_bytes([0x33; 32]),
        inclusion_proof_bytes: data.to_vec(),
    };
    match inspect.try_encode() {
        Ok(raw) => {
            assert!(data.len() <= 9_216);
            assert_eq!(NodeRpcResponse::decode(&raw), Some(inspect));
        }
        Err(_) => {
            assert!(data.len() > 9_216);
        }
    }

    // 4. UTF-8 safe error clamping must never split codepoints or fail encoding.
    let lossy = String::from_utf8_lossy(data);
    let clamped = NodeRpcResponse::error_clamped(&lossy);
    let encoded_err = clamped
        .try_encode()
        .expect("error_clamped response must always fit wire budget");
    assert_eq!(NodeRpcResponse::decode(&encoded_err), Some(clamped));
});
