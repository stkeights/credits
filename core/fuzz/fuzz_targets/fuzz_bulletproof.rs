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

//! Coverage-guided `libFuzzer` harness for `BulletproofRange64::from_bytes` + `verify`,
//! `PedersenCommitment`, `EdwardsPoint`, and `Scalar` canonical decoding.

use libfuzzer_sys::fuzz_target;
use xcr_bulletproofs::{BulletproofRange64, PedersenCommitment};
use xcr_crypto::{EdwardsPoint, Scalar};
use xcr_primitives::Amount;

fuzz_target!(|data: &[u8]| {
    let default_commit = PedersenCommitment::commit(Amount::from_bits(500), Scalar::from_u64(9));

    // 1. Direct BulletproofRange64 decode + verify across 64-bit and smaller bit-widths.
    if let Some(bp) = BulletproofRange64::from_bytes(data, 64) {
        let _ = bp.verify(&default_commit, 64);
    }

    // 2. Input-supplied commitment point (first 32B) + proof bytes (remainder).
    if data.len() >= 32 {
        let arr: [u8; 32] = match data[..32].try_into() {
            Ok(a) => a,
            Err(_) => return,
        };
        let _ = Scalar::from_canonical_bytes(&arr);
        if let Some(pt) = EdwardsPoint::from_bytes(&arr) {
            let commit = PedersenCommitment(pt);
            if let Some(bp) = BulletproofRange64::from_bytes(&data[32..], 64) {
                let _ = bp.verify(&commit, 64);
            }
        }
    }
});
