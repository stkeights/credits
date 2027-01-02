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

#![no_main]
#![forbid(unsafe_code)]

//! Coverage-guided `libFuzzer` harness for `BitcoinGenesisChainProof::from_bytes`,
//! `genesis_chain_candidate_from_headers_reply`, and Bitcoin PoW/retarget/checkpoint verification.

use libfuzzer_sys::fuzz_target;
use xcr_consensus::btc_genesis::{
    BitcoinGenesisChainProof, expand_bitcoin_compact_target, verify_mainnet_genesis_chain,
};
use xcr_consensus::genesis_beacon::DEVNET_REHEARSAL_GENESIS_UNIX;
use xcr_consensus::{MAINNET_GENESIS_UNIX, VerifiableGenesisBeacon};
use xcr_p2p::btc_genesis_fetch::genesis_chain_candidate_from_headers_reply;

fuzz_target!(|data: &[u8]| {
    // 1. Direct BitcoinGenesisChainProof decode + round-trip + Mainnet & Devnet verification.
    if let Some(proof) = BitcoinGenesisChainProof::from_bytes(data) {
        let reencoded = proof.to_bytes();
        assert_eq!(
            BitcoinGenesisChainProof::from_bytes(&reencoded),
            Some(proof.clone())
        );

        let _ = verify_mainnet_genesis_chain(&proof, MAINNET_GENESIS_UNIX + 86_400);
        let _ = VerifiableGenesisBeacon::verify_devnet_rehearsal_genesis_chain(
            DEVNET_REHEARSAL_GENESIS_UNIX + 86_400,
            &proof,
        );
    }

    // 2. Bitcoin P2P `headers` wire message candidate extractor + verifier.
    if let Some(candidate) =
        genesis_chain_candidate_from_headers_reply(data, DEVNET_REHEARSAL_GENESIS_UNIX)
    {
        let _ = VerifiableGenesisBeacon::verify_devnet_rehearsal_genesis_chain(
            DEVNET_REHEARSAL_GENESIS_UNIX + 86_400,
            &candidate,
        );
    }
    let _ = genesis_chain_candidate_from_headers_reply(data, MAINNET_GENESIS_UNIX);

    // 3. Compact nBits target expansion edge cases.
    if data.len() >= 4 {
        let bits = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
        let _ = expand_bitcoin_compact_target(bits);
    }
});
