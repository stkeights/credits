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

//! Family Accounts (RPC tags 122-123).
//!
//! The requests are sealed operations (`xcr_state_transition::family`), run through the
//! node's contract dispatch. The read-only answer and the limit a spend is checked against
//! are re-exported here for the rest of the node.

pub use xcr_state_transition::family::{MAX_LIMITED_KEY_LIFETIME_SECS, family_account_record};
pub use xcr_state_transition::session_keys::effective_limits;

#[cfg(test)]
use xcr_contracts::session_keys::LimitedKeyGrant;
#[cfg(test)]
use xcr_p2p::{FamilyAccountWire, LimitedKeyAdjustWire, NodeRpcRequest, NodeRpcResponse};
#[cfg(test)]
use xcr_primitives::{Address, Amount, Hash32};
#[cfg(test)]
use xcr_wal_store::{PersistentLedger, WalRecord};

#[cfg(test)]
fn now_unix() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
#[path = "family_tests.rs"]
mod tests;

// xcr-rename: keep-begin (deprecated aliases for renamed items; docs/NAMING_MIGRATION.md)
#[allow(deprecated)]
pub use xcr_state_transition::family::family_pocket_record;
// xcr-rename: keep-end
