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

//! One module per group of `xcr-cli` commands. `main` parses the arguments into `CliOpts` and
//! calls one `cmd_*` function here.

pub mod bolt11_swaps;
pub mod bundles;
pub mod burn_receipts;
pub mod cheques;
pub mod cold_signing;
pub mod credscript;
pub mod deeds;
pub mod deposit_filter;
pub mod drops;
pub mod free_transfers;
pub mod group_pledges;
pub mod handles;
pub mod held_payments;
pub mod htlc;
pub mod inheritance;
pub mod key_change;
pub mod lanes;
pub mod metered_cheques;
pub mod milestone_pledges;
pub mod multisig;
pub mod node;
pub mod oracle_feeds;
pub mod pay;
pub mod paychan;
pub mod payouts;
pub mod polls;
pub mod pools;
pub mod presigned;
pub mod raw_lane_export;
pub mod records;
pub mod release;
pub mod restricted;
pub mod session_keys;
pub mod shielded_pool;
pub mod stealth;
pub mod subscriptions;
pub mod tokens;
pub mod trading;
pub mod vault;
pub mod wallet;
