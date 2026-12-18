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

//! **Application STARK circuits** built on [`xcr_stark`]:
//! - Shielded notes, viewing keys, multi-era note trees and transactions ([`pool`], [`pool_air`], [`pool_tx`]).
//! - Privacy Pool association-set Proofs of Innocence ([`association_set_air`], [`association_set_proof`]).
//! - Private unspent-note holder consent signals ([`holder_signal`]).
//! - Quantum-safe Merkle-sum Proof of Reserves ([`pq_reserves`]).

#![forbid(unsafe_code)]

pub mod association_set_air;
pub mod association_set_proof;
pub mod closed_pool_freeze;
pub mod holder_signal;
pub mod pool;
pub mod pool_air;
pub mod pool_tx;
pub mod pq_reserves;
pub mod pq_reserves_freeze;

mod release_probe;
pub use pq_reserves_freeze::{
    PIN_LIABILITY_COMMITMENT, PQ_SOLVENCY_AIR_ID_NEXT, pin_liability_commitment,
    pin_vector as pq_reserves_pin_vector, pq_reserves_digests_match_pins,
};
pub use release_probe::release_probe;

pub use association_set_air::{
    CleanOriginProof, CleanOriginStatement, CleanOriginWitness, compute_exclusion_nullifier,
    prove_clean_origin, verify_clean_origin,
};
pub use pq_reserves::{
    PQ_SOLVENCY_STATEMENT_BYTES, PqCustomerReserveEntry, PqCustomerSumSibling, PqCustomerTree,
    PqSolvencyProof, PqSolvencyStatement, build_pq_customer_tree, customer_leaf_commitment,
    merge_customer_nodes, merge_customer_sum_nodes, prove_pq_solvency,
    prove_pq_solvency_with_os_rng, rpo_merge_sum, solvency_liability_commitment,
    verify_pq_solvency,
};

#[allow(dead_code, deprecated, unused_imports)]
#[deprecated(since = "0.5.8", note = "renamed to `association_set_air`")]
pub mod clean_origin {
    pub use super::association_set_air::*;
}

#[allow(dead_code, deprecated, unused_imports)]
#[deprecated(since = "0.5.8", note = "renamed to `association_set_proof`")]
pub mod pool_innocence {
    pub use super::association_set_proof::*;
}
