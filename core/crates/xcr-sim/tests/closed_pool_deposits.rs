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

//! Pins Mainnet shielded-pool deposits open at genesis (per `xcr-consensus` `MAINNET_TABLE`)
//! alongside the frozen `PQ-128` shielded-pool STARK suite (`PROOF_SUITE_GOLDILOCKS_SHA3_384_V1`).

use xcr_consensus::{NetworkProfile, RuleSchedule};
use xcr_primitives::EpochId;
use xcr_stark::{DigestMode, PROOF_SUITE_GOLDILOCKS_SHA3_384_V1, StarkParams};
use xcr_stark_circuits::closed_pool_freeze::{self, POOL_SPEND_AIR_ID};
use xcr_stark_circuits::pool_tx::{MAX_POOL_TX_BYTES, MAX_POOL_TX_BYTES_PQ128};
use xcr_stark_circuits::pq_reserves_digests_match_pins;

#[test]
fn mainnet_shielded_pool_deposits_open_at_genesis_with_pq128_posture() {
    let main = RuleSchedule::for_network(NetworkProfile::Mainnet);
    let genesis = main.rules_at(EpochId(0));
    assert!(genesis.shielded_pool_deposits);
    assert!(main.rules_at(EpochId(u64::MAX)).shielded_pool_deposits);
    assert!(main.shielded_pool_deposits_scheduled());
    assert!(genesis.pool_note_eras);
    assert!(genesis.fast_pool_spends);

    // Pin PQ-128 shielded-pool STARK suite (SHA3-384 Merkle/transcript, 128-bit quantum BHT bound).
    assert_eq!(PROOF_SUITE_GOLDILOCKS_SHA3_384_V1, 0x02);
    assert_eq!(
        DigestMode::Sha3_384.suite_id(),
        PROOF_SUITE_GOLDILOCKS_SHA3_384_V1
    );
    assert_eq!(DigestMode::Sha3_384.digest_bytes(), 48);
    assert_eq!(DigestMode::Sha3_384.bht_collision_bits(), 128.0);
    assert_eq!(StarkParams::PQ_128.blowup, 32);
    assert_eq!(StarkParams::PQ_128.queries, 48);
    assert_eq!(StarkParams::PQ_128.grinding_bits, 20);
    assert!(StarkParams::PQ_128.conjectured_security_bits() >= 256);
    assert_eq!(MAX_POOL_TX_BYTES, 100 * 1024);
    assert_eq!(MAX_POOL_TX_BYTES_PQ128, 256 * 1024);
    assert_eq!(POOL_SPEND_AIR_ID, "xcr-pool-spend-v1");
    assert!(!closed_pool_freeze::pin_vector().is_empty());
    assert!(pq_reserves_digests_match_pins());
}
