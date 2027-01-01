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

//! Pins key-rotation activation posture: Mainnet launches with [`KeyRotationRules::DEPLOYMENT`],
//! while `TestnetBeta` and `LocalDevnet` keep key rotation OFF until signalled.

use xcr_consensus::{KeyRotationRules, NetworkProfile, RuleSchedule};

#[test]
fn mainnet_launches_with_key_rotation_deployment_while_non_mainnet_stays_off() {
    let mainnet = RuleSchedule::for_network(NetworkProfile::Mainnet);
    for entry in mainnet.entries() {
        assert_eq!(
            entry.rules.key_rotation,
            KeyRotationRules::DEPLOYMENT,
            "Mainnet must launch with KeyRotationRules::DEPLOYMENT"
        );
        assert!(entry.rules.key_rotation.enabled);
    }
    for net in [NetworkProfile::TestnetBeta, NetworkProfile::LocalDevnet] {
        let schedule = RuleSchedule::for_network(net);
        for entry in schedule.entries() {
            assert_eq!(
                entry.rules.key_rotation,
                KeyRotationRules::OFF,
                "{net:?} must keep key rotation OFF until signalled"
            );
            assert!(!entry.rules.key_rotation.enabled);
        }
    }
    // Formats exist in the freeze (immutable): DEPLOYMENT / ESCAPE_SIGNED_ONLY remain available
    // for a later signalled upgrade without changing these OFF genesis pins.
    const {
        assert!(KeyRotationRules::DEPLOYMENT.enabled);
        assert!(KeyRotationRules::ESCAPE_SIGNED_ONLY.enabled);
        assert!(KeyRotationRules::ESCAPE_SIGNED_ONLY.escape_signed_only);
    }
}
