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

//! Cohesive custody-protection re-exports (`cosigner_cancel`, `family`, `guardian`), delegating
//! all state-transition rules to `xcr_state_transition`.

/// Registered co-pilot for cancellable sends (`RegisterCopilot`, `CopilotCancelSend`, `GetCopilot`).
pub mod cosigner_cancel {
    pub use xcr_state_transition::cosigner_cancel::copilot_status_reply;
}

/// Family Accounts (RPC tags 122-123).
pub mod family {
    pub use xcr_state_transition::family::{MAX_LIMITED_KEY_LIFETIME_SECS, family_account_record};
    pub use xcr_state_transition::session_keys::effective_limits;
}

/// Guardian key registrations (RPC tags 120-121).
pub mod guardian {
    pub use xcr_state_transition::guardian::{guardian_key_record, to_record};
}

#[cfg(test)]
use self::cosigner_cancel::copilot_status_reply;
#[cfg(test)]
use self::family::family_account_record;
#[cfg(test)]
use self::guardian::guardian_key_record;
#[cfg(test)]
use xcr_consensus::ProtocolRules;
#[cfg(test)]
use xcr_contracts::cosigner_cancel::{
    CopilotChange, copilot_cancel_digest, copilot_register_digest, effective_copilot,
};
#[cfg(test)]
use xcr_contracts::guardian_keys::{GuardianRecord, guardian_register_digest};
#[cfg(test)]
use xcr_contracts::session_keys::LimitedKeyGrant;
#[cfg(test)]
use xcr_p2p::{
    FamilyAccountWire, GuardianKeyWire, GuardianRegistrationWire, LimitedKeyAdjustWire,
    NodeRpcRequest, NodeRpcResponse,
};
#[cfg(test)]
use xcr_primitives::{Address, Amount, Hash32};
#[cfg(test)]
use xcr_wal_store::{CANCELLABLE_CANCELLED, PersistentLedger, WalRecord};

#[cfg(test)]
fn now_unix() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod cosigner_cancel_tests;
#[cfg(test)]
mod family_tests;
#[cfg(test)]
mod guardian_tests;
