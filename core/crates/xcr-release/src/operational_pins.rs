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

//! `xcr-core`-owned mutable operational launch & practice-network pins (`HI-29`).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[OPERATIONAL-MUTABLE]`: Post-launch Mainnet genesis pins and `practice_network_run`
//!   overrides live strictly in `xcr-core` (`xcr-release`), keeping `xcr-protocol` 100% read-only
//!   after Mainnet launch.

use xcr_primitives::Hash32;

/// Mutable `xcr-core`-owned active practice-network (`TestnetBeta`) run identifier (`HI-29`).
///
/// Post-launch practice-network resets increment this operational pin in `xcr-core` without ever
/// editing read-only `xcr-protocol`.
pub const OPERATIONAL_PRACTICE_NETWORK_RUN: u32 = 5;

/// Compiled `xcr-core` operational pins shared across `xcr-self-update` and `xcr-node` (`HI-29`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MainnetOperationalPins {
    /// Post-launch pinned Mainnet `Epoch 0` genesis seal ID (`None` prior to launch).
    pub mainnet_genesis_seal_id: Option<Hash32>,
    /// Post-launch pinned Mainnet Bitcoin crossing block hash (`None` prior to launch).
    pub mainnet_btc_genesis_crossing: Option<Hash32>,
    /// Active operational practice-network (`TestnetBeta`) run number.
    pub practice_network_run: u32,
}

impl Default for MainnetOperationalPins {
    fn default() -> Self {
        Self::compiled()
    }
}

impl MainnetOperationalPins {
    /// Returns the compiled `xcr-core` operational pin defaults.
    #[inline]
    #[must_use]
    pub const fn compiled() -> Self {
        Self {
            mainnet_genesis_seal_id: None,
            mainnet_btc_genesis_crossing: None,
            practice_network_run: OPERATIONAL_PRACTICE_NETWORK_RUN,
        }
    }

    /// Returns the operational practice-network run identifier for `TestnetBeta`.
    #[inline]
    #[must_use]
    pub const fn practice_network_run(&self) -> u32 {
        self.practice_network_run
    }
}
