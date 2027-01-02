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

//! Pins Mainnet upgrade weight: 85%/30d legitimacy and RecursiveZk class enabled at genesis
//! (`[E-01]`) with `CanonicalZkFoldVerifier` and capped at `MAINNET_MAX_ZK_WORK_SHARE_BPS`.

use xcr_consensus::{
    AUTHORS_TO_HALF, DEFAULT_ACTIVATION_GRACE_EPOCHS, DEFAULT_SIGNALING_WINDOW_EPOCHS,
    MAINNET_MAX_ZK_WORK_SHARE_BPS, MAX_AUTHOR_SHARE_BPS, NetworkProfile, RuleSchedule,
    SUPERMAJORITY_COMPUTE_BPS, mainnet_recursive_zk_class_is_capped, upgrade_weight_pin_vector,
};
use xcr_primitives::EpochId;

#[test]
fn mainnet_upgrade_weight_and_recursive_zk_class_are_pinned() {
    assert!(mainnet_recursive_zk_class_is_capped());
    let main = RuleSchedule::for_network(NetworkProfile::Mainnet);
    let rules = main.rules_at(EpochId(0));
    assert!(rules.recursive_zk_fold_enabled);
    assert_eq!(rules.max_zk_work_share_bps, MAINNET_MAX_ZK_WORK_SHARE_BPS);
    assert_eq!(SUPERMAJORITY_COMPUTE_BPS, 8_500);
    assert_eq!(DEFAULT_SIGNALING_WINDOW_EPOCHS, 43_200);
    assert_eq!(DEFAULT_ACTIVATION_GRACE_EPOCHS, 43_200);
    assert_eq!(AUTHORS_TO_HALF, 10_000);
    assert_eq!(MAX_AUTHOR_SHARE_BPS, 1_500);
    assert_eq!(
        upgrade_weight_pin_vector()
            .into_iter()
            .find(|(k, _)| *k == "mainnet_max_zk_work_share_bps")
            .map(|(_, v)| v),
        Some(3_000)
    );
}
