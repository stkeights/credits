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

//! Pins holder-consent seal encoding and refusal boundaries on the Mainnet path.

use xcr_consensus::{
    HOLDER_REFUSAL_BPS, HOLDER_SNAPSHOT_EPOCHS, HolderChoiceWire, SealedHolderSignal,
    decode_holder_signal_op, encode_holder_signal_op, holder_signal_op_id, holders_refuse,
};

#[test]
fn holder_consent_seal_encoding_and_refusal_boundaries_are_pinned() {
    assert_eq!(HOLDER_REFUSAL_BPS, 1_000);
    assert_eq!(HOLDER_SNAPSHOT_EPOCHS, 43_200);
    let pool = 1_000_000u128;
    let tenth = pool * HOLDER_REFUSAL_BPS / 10_000;
    assert!(!holders_refuse(0, 0, pool), "silence is consent");
    assert!(holders_refuse(0, tenth, pool));
    assert!(!holders_refuse(0, tenth - 1, pool));

    let signal = SealedHolderSignal {
        snapshot_root: [1; 32],
        unspent_root: [2; 32],
        proposal: [3; 32],
        choice: HolderChoiceWire::No,
        value: tenth as u64,
        signal_nullifier: [4; 32],
        version: 2,
        pool_value_at_snapshot: pool,
        proof: vec![9; 16],
    };
    let enc = encode_holder_signal_op(&signal);
    assert_eq!(decode_holder_signal_op(&enc).as_ref(), Some(&signal));
    assert_ne!(holder_signal_op_id(&enc), xcr_primitives::Hash32::ZERO);
}
