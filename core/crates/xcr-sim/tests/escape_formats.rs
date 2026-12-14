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

//! Pins Wave C escape-format activation surface: key rotation stays OFF on every network while
//! replace formats land in immutable (`ReplaceEscapeKey` / light-client key-record leaf).

use xcr_consensus::{KeyRotationRules, NetworkProfile, RuleSchedule};

#[test]
fn escape_formats_land_while_key_rotation_stays_off() {
    for net in [
        NetworkProfile::Mainnet,
        NetworkProfile::TestnetBeta,
        NetworkProfile::LocalDevnet,
    ] {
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
