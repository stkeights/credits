// Frozen. A change here breaks the network.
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

//! The network operator (`xcr-epoch-kernel`): the rate regulator for the life of the network.
//!
//! From a seal it sets the next epoch's difficulty, judges that seal, and computes what it pays,
//! including the emission schedule, the halvings and the issuance cap. It checks a chain of seals
//! for a node catching up, and it checks that a new binary still follows the same money rules.
//! This crate is part of the rules layer (`docs/UPGRADES.md` §10): every node must get the same
//! answer, or the committee cannot agree. A change to what it returns is a network upgrade. It is
//! sealed like `xcr-contracts`: it reads no file, socket, clock or random generator. The node
//! engine (`xcr-node`) passes in the clock and what the node has seen, and applies the answer.

#![forbid(unsafe_code)]

pub mod consensus_edges_freeze;
pub mod constitution;
pub mod epoch;
pub mod money;
pub mod seal;
pub mod seal_apply_order;
pub mod seal_chain;
pub mod seal_shares;

mod release_probe;
mod seal_chain_tests;

pub use consensus_edges_freeze::{
    fee_seen_exceeds, fee_seen_required_floor, pin_vector as consensus_edges_pin_vector,
    quorum_threshold as consensus_edge_quorum_threshold,
};
pub use epoch::{
    MAX_UPWARD_EPOCH_STEP_Q8, derive_epoch_difficulty_bounded_q8,
    prolonged_silence_elapsed_intervals,
};
pub use release_probe::release_probe;
pub use seal_apply_order::{
    SEAL_APPLY_ORDER, SealApplyContext, SealApplyStep, run_seal_apply_order,
};
