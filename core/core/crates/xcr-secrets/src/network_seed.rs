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

//! The seed a wallet or node uses on one network.

use xcr_consensus::NetworkProfile;
use xcr_crypto::domain_hash;

use crate::ZeroizingSeed;
use crate::wipe::wipe_bytes;

/// Domain tag for a wallet's seed on one network.
pub const NETWORK_SEED_TAG: &str = "XCR.WALLET.NETWORK_SEED.V1";

/// The seed a wallet uses on `network`: every key it signs or receives with there comes from
/// this, never from the master seed directly. So one recovery phrase gives different keys and
/// addresses on mainnet, the practice network and a local devnet, and a payment signed on one
/// network can never be replayed on another (signed messages don't name the network; the keys
/// that sign them do).
///
/// Apps pass this seed to every key derivation and SDK call that takes a "master seed". Only
/// the recovery phrase, backups, wallet-file encryption and the release key use the master seed
/// itself, so the one phrase still restores the wallet on every network. The apps' optional
/// wallet for other chains (`xcr-ui`'s `xcr-multichain`) also starts from the master seed, but
/// through BIP-32 / SLIP-0010 (HMAC-SHA512 under "Bitcoin seed" / "ed25519 seed"), a different
/// function from the tagged SHA-256 here, so neither set of keys can be derived from the other.
///
/// The derived bytes are wiped on drop when held as [`network_seed_zeroizing`]. This function
/// copies them out for callers that still take a plain array; that copy is theirs to wipe.
pub fn network_seed(master_seed: &[u8; 32], network: NetworkProfile) -> [u8; 32] {
    let seed = network_seed_zeroizing(master_seed, network);
    *seed.as_bytes()
}

/// [`network_seed`] kept in a [`ZeroizingSeed`], so the derived seed is wiped on drop.
///
/// The hash is written into the wrapper and the temporary array is wiped before this returns.
#[must_use]
pub fn network_seed_zeroizing(master_seed: &[u8; 32], network: NetworkProfile) -> ZeroizingSeed {
    let mut derived = domain_hash(
        NETWORK_SEED_TAG,
        &[network.chain_id().as_bytes(), master_seed],
    )
    .0;
    let seed = ZeroizingSeed::new(derived);
    wipe_bytes(&mut derived);
    seed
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
