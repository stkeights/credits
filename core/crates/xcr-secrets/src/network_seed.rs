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

//! The seed a wallet or node uses on one network.
//!
//! Frozen pure derivation lives in `xcr_crypto::wallet_derivation`; this module binds it to
//! `xcr_consensus::NetworkProfile`.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CUSTODY-STORAGE-FROZEN]`: `XCR.WALLET.NETWORK_SEED.V1` per-network seed derivation is
//!   permanent custody math; altering it silently changes derived keys and locks users out of existing funds.

use xcr_consensus::NetworkProfile;
pub use xcr_crypto::wallet_derivation::NETWORK_SEED_TAG;

use crate::ZeroizingSeed;

/// The seed a wallet uses on `network`: every key it signs or receives with there comes from
/// this, never from the master seed directly.
///
/// # Examples
///
/// ```
/// use xcr_consensus::NetworkProfile;
/// use xcr_secrets::{network_seed, network_seed::network_seed_zeroizing};
///
/// let master = [0x42u8; 32];
/// let mainnet = network_seed(&master, NetworkProfile::Mainnet);
/// let testnet = network_seed_zeroizing(&master, NetworkProfile::TestnetBeta);
/// assert_ne!(&mainnet, testnet.as_bytes());
/// ```
pub fn network_seed(master_seed: &[u8; 32], network: NetworkProfile) -> [u8; 32] {
    xcr_crypto::wallet_derivation::network_seed(master_seed, network.chain_id())
}

/// [`network_seed`] kept in a [`ZeroizingSeed`], so the derived seed is wiped on drop.
#[must_use]
pub fn network_seed_zeroizing(master_seed: &[u8; 32], network: NetworkProfile) -> ZeroizingSeed {
    xcr_crypto::wallet_derivation::network_seed_zeroizing(master_seed, network.chain_id())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_seed_zeroizing_matches_the_plain_derivation() {
        let master = [0x33u8; 32];
        for network in [
            NetworkProfile::Mainnet,
            NetworkProfile::TestnetBeta,
            NetworkProfile::LocalDevnet,
        ] {
            let plain = network_seed(&master, network);
            let wiping = network_seed_zeroizing(&master, network);
            assert_eq!(plain, *wiping.as_bytes());
        }
        assert_ne!(
            network_seed(&master, NetworkProfile::Mainnet),
            network_seed(&master, NetworkProfile::TestnetBeta)
        );
    }
}
