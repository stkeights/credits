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

//! Launch posture of the rules that stay fixed at genesis.

use xcr_consensus::{FEE_FLOOR_MIN_BITS, KeyRotationRules, NetworkProfile, RuleSchedule};
use xcr_ponc::{ComputeShare, EpochShareDag, PoncVmConfig, ShareError};
use xcr_primitives::{Address, DigestWidth, EpochId, Hash32, MIN_BASE_FEE_BITS, StateCommitment};

/// CLAIM-GEN-01
#[test]
fn relay_rewards_are_active_at_genesis() {
    let schedule = RuleSchedule::for_network(NetworkProfile::Mainnet);
    let genesis = schedule.rules_at(EpochId(0));
    assert!(genesis.edge_relay_rewards);
}

/// CLAIM-GEN-02
#[test]
fn the_live_state_commitment_at_genesis_is_256_bits() {
    let schedule = RuleSchedule::for_network(NetworkProfile::Mainnet);
    let genesis = schedule.rules_at(EpochId(0));
    assert_eq!(genesis.state_commitment_width, DigestWidth::Bits256);
    assert_eq!(StateCommitment::v1(Hash32::ZERO).bit_width(), 256);

    // Every launch feature ships enabled at Mainnet Epoch 0 under the frozen constitution:
    assert!(genesis.recursive_zk_fold_enabled);
    assert_eq!(genesis.max_zk_work_share_bps, 3_000);
    assert!(genesis.shielded_pool_deposits);
    assert!(genesis.fast_pool_spends);
    assert_eq!(genesis.key_rotation, KeyRotationRules::DEPLOYMENT);
    assert!(genesis.key_rotation.enabled);
    assert!(genesis.edge_relay_rewards);
    assert!(genesis.elastic_fee_rooms);
    assert!(genesis.certified_bft_dag_ordering);
    assert!(genesis.supply_line);
    assert!(genesis.hybrid_accounts_only);
    assert!(!genesis.demo_fiat_mediator_enabled);

    // CanonicalZkFoldVerifier is installed by default and rejects forged/unverified ZK fold shares.
    let epoch_seed = Hash32([0x11; 32]);
    let mut dag = EpochShareDag::new(EpochId(0), epoch_seed, 4, PoncVmConfig::devnet_profile())
        .with_recursive_zk(true);
    assert!(dag.has_zk_verifier());
    let forged_zk = ComputeShare::new_zk_prover_share(
        EpochId(0),
        &epoch_seed,
        Address([0x22; 32]),
        None,
        Vec::new(),
        1_000,
        Hash32([0x33; 32]),
    );
    assert_eq!(dag.submit_share(forged_zk), Err(ShareError::InvalidZkProof));
}

/// CLAIM-GEN-03
#[test]
fn the_genesis_minimum_base_fee_stays_above_one_bit() {
    let schedule = RuleSchedule::for_network(NetworkProfile::Mainnet);
    let genesis = schedule.rules_at(EpochId(0));
    assert_eq!(genesis.min_base_fee_bits, MIN_BASE_FEE_BITS);
    const {
        assert!(MIN_BASE_FEE_BITS > FEE_FLOOR_MIN_BITS as u128);
    }
}
