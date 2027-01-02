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

//! The swarm, the executable swap, and the rollback are `xcr-self-update`. What stays
//! here is the check that this binary still matches its pins, because that check names every
//! handler compiled into it, together with `xcr-protocol`'s canonical constitution + backend
//! parity self-audit (`xcr_epoch_kernel::consensus_driver::verify_protocol_constitution_and_pins`).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: `execute_local_self_check` gates every node self-check and release
//!   suite run through `xcr_epoch_kernel::consensus_driver::verify_protocol_constitution_and_pins`
//!   so cryptographic backend parity, Mainnet schedule pins, and turnstile guards are always
//!   verified from `xcr-protocol`'s single canonical source.

pub use xcr_self_update::*;

mod component_probes;
mod release_suite;

pub use release_suite::run_release_suite;

/// Runs `xcr-protocol`'s canonical constitution & cryptographic backend parity gate
/// (`xcr_epoch_kernel::consensus_driver::verify_protocol_constitution_and_pins`) together with
/// `xcr_self_update::execute_local_self_check`.
pub fn execute_local_self_check() -> Result<String, String> {
    let audit = xcr_epoch_kernel::consensus_driver::verify_protocol_constitution_and_pins(
        &release_suite::RELEASE_SUITE_CHALLENGE,
    )
    .map_err(|e| format!("protocol constitution self-audit failed: {e}"))?;
    if !audit.backend_parity_verified
        || !audit.mainnet_schedule_verified
        || !audit.pool_turnstile_verified
        || audit.report_line_count == 0
    {
        return Err("protocol constitution self-audit reported incomplete verification".to_owned());
    }
    xcr_self_update::execute_local_self_check()
}
