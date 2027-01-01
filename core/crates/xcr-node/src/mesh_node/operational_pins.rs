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

//! `xcr-core`-owned operational Mainnet & Practice-Network launch pins (`C-C05`).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[OPERATIONAL-MUTABLE]`: Post-launch Mainnet genesis pins (`mainnet_genesis_seal_id`,
//!   `mainnet_btc_genesis_crossing`) and `practice_network_run` overrides live strictly here in
//!   `xcr-core` and are passed into `xcr-protocol`'s parameterized verification hooks, keeping
//!   `xcr-protocol` 100% read-only after Mainnet launch.

use xcr_consensus::{
    BitcoinGenesisChainProof, GenesisCrossing, NetworkProfile, VerifiableGenesisBeacon,
};
use xcr_primitives::Hash32;

/// Operational post-launch pins owned by `xcr-node` (`C-C05`), passed explicitly into
/// `xcr-protocol`'s parameterized genesis and seal-chain verification entrypoints.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MainnetOperationalPins {
    /// Post-launch pinned Mainnet `Epoch 0` genesis seal ID (`None` prior to launch; set in
    /// post-launch `xcr-core` releases so `xcr-protocol` never needs edits).
    pub mainnet_genesis_seal_id: Option<Hash32>,
    /// Post-launch pinned Mainnet Bitcoin crossing block hash (`None` prior to launch; passed into
    /// [`VerifiableGenesisBeacon::from_mainnet_bitcoin_chain_with_crossing`]).
    pub mainnet_btc_genesis_crossing: Option<Hash32>,
    /// Operational practice-network run identifier (defaults to `NetworkProfile::TestnetBeta.run()`).
    pub practice_network_run: u32,
}

impl Default for MainnetOperationalPins {
    fn default() -> Self {
        Self::compiled_default()
    }
}

impl MainnetOperationalPins {
    /// Compiled `xcr-core` operational defaults (`None` pre-launch; falls back to any compiled
    /// protocol constant if present).
    #[must_use]
    pub fn compiled_default() -> Self {
        Self {
            mainnet_genesis_seal_id: xcr_epoch_kernel::seal_chain::MAINNET_GENESIS_SEAL_ID,
            mainnet_btc_genesis_crossing: xcr_consensus::MAINNET_BTC_GENESIS_CROSSING,
            practice_network_run: NetworkProfile::TestnetBeta.run(),
        }
    }

    /// Returns the active Mainnet `Epoch 0` genesis seal pin for `network` (`None` on non-Mainnet
    /// networks).
    #[inline]
    #[must_use]
    pub const fn expected_genesis_seal_id(&self, network: NetworkProfile) -> Option<Hash32> {
        match network {
            NetworkProfile::Mainnet => self.mainnet_genesis_seal_id,
            NetworkProfile::TestnetBeta | NetworkProfile::LocalDevnet => None,
        }
    }

    /// Returns the active Mainnet Bitcoin crossing pin for `network` (`None` on non-Mainnet
    /// networks).
    #[inline]
    #[must_use]
    pub const fn expected_btc_crossing(&self, network: NetworkProfile) -> Option<&Hash32> {
        match network {
            NetworkProfile::Mainnet => self.mainnet_btc_genesis_crossing.as_ref(),
            NetworkProfile::TestnetBeta | NetworkProfile::LocalDevnet => None,
        }
    }

    /// Verifies a Mainnet Bitcoin genesis header chain against the compiled checkpoint AND any
    /// `xcr-core`-pinned `mainnet_btc_genesis_crossing`.
    pub fn verify_mainnet_bitcoin_chain(
        &self,
        now_unix: u64,
        proof: &BitcoinGenesisChainProof,
    ) -> Result<(VerifiableGenesisBeacon, GenesisCrossing), &'static str> {
        VerifiableGenesisBeacon::from_mainnet_bitcoin_chain_with_crossing(
            now_unix,
            proof,
            self.expected_btc_crossing(NetworkProfile::Mainnet),
        )
    }

    /// Returns the operational handshake run number for `network`.
    #[inline]
    #[must_use]
    pub const fn network_run(&self, network: NetworkProfile) -> u32 {
        match network {
            NetworkProfile::TestnetBeta => self.practice_network_run,
            NetworkProfile::Mainnet | NetworkProfile::LocalDevnet => network.run(),
        }
    }
}
