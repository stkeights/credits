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

//! Freeing the handles of abandoned wallets at a seal (`docs/LONG_TERM_SUSTAINABILITY.md` #9).
//! The handle requests themselves (register, transfer, release, resolve) are sealed operations
//! in `xcr-state-transition/src/handles.rs`.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: Abandoned-handle sweep cadence (`HANDLE_SWEEP_EVERY_EPOCHS`), batch
//!   cap, and deterministic release ordering run at epoch seals; unilateral edits fork Mainnet.
//!   Pure frozen sweep rules delegate to `xcr_state_transition::handle_sweep` and indivisible WAL
//!   batch commits delegate to `xcr_state::wal_engine::WalEngine` (`PersistentLedger::append_batch`).

use super::*;

pub use xcr_state_transition::handle_sweep::HANDLE_SWEEP_EVERY_EPOCHS;

/// Frees the handles of abandoned wallets ([`PersistentLedger::abandoned_handles`]) at the seal
/// that moves the network to `next_epoch`, at the seal's own time. Called by every node applying
/// the seal, so all free the same handles; it does nothing before the rule table turns handle
/// expiry on. Returns the names freed.
pub fn release_abandoned_handles_at_epoch(
    rules: &ProtocolRules,
    ledger: &mut PersistentLedger,
    next_epoch: u64,
    seal_time_unix: u64,
) -> io::Result<Vec<String>> {
    let sweep = xcr_state_transition::handle_sweep::build_abandoned_handle_release_records(
        rules,
        ledger,
        next_epoch,
        seal_time_unix,
    );
    ledger.append_batch(sweep.records)?;
    Ok(sweep.freed_names)
}
