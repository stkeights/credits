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

//! What differs between Bitcoin and Litecoin, on mainnet and on their test networks.

use crate::asset::{ChainId, Network};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UtxoParams {
    pub chain: ChainId,
    pub network: Network,
    /// Human-readable part of SegWit addresses.
    pub bech32_hrp: &'static str,
    /// Version byte of legacy pay-to-public-key-hash addresses.
    pub p2pkh_prefix: u8,
    /// Version byte of pay-to-script-hash addresses.
    pub p2sh_prefix: u8,
    /// Version byte of a private key in wallet import format.
    pub wif_prefix: u8,
    /// BIP-44 coin type.
    pub coin_type: u32,
    /// Version bytes of the BIP-84 account private key, as wallets import it.
    pub account_key_version: [u8; 4],
    /// Outputs below this many smallest units are not relayed.
    pub dust_limit: u64,
    /// URI scheme of payment links (BIP-21).
    pub uri_scheme: &'static str,
}

impl UtxoParams {
    /// Address and fee parameters for Bitcoin or Litecoin.
    pub fn for_chain(chain: ChainId, network: Network) -> Option<Self> {
        Some(match (chain, network) {
            (ChainId::Bitcoin, Network::Mainnet) => Self {
                chain,
                network,
                bech32_hrp: "bc",
                p2pkh_prefix: 0x00,
                p2sh_prefix: 0x05,
                wif_prefix: 0x80,
                coin_type: 0,
                account_key_version: [0x04, 0xb2, 0x43, 0x0c], // zprv
                dust_limit: 546,
                uri_scheme: "bitcoin",
            },
            // Signet shares testnet's address and key formats.
            (ChainId::Bitcoin, Network::Practice) => Self {
                chain,
                network,
                bech32_hrp: "tb",
                p2pkh_prefix: 0x6f,
                p2sh_prefix: 0xc4,
                wif_prefix: 0xef,
                coin_type: 1,
                account_key_version: [0x04, 0x5f, 0x18, 0xbc], // vprv
                dust_limit: 546,
                uri_scheme: "bitcoin",
            },
            (ChainId::Litecoin, Network::Mainnet) => Self {
                chain,
                network,
                bech32_hrp: "ltc",
                p2pkh_prefix: 0x30,
                p2sh_prefix: 0x32,
                wif_prefix: 0xb0,
                coin_type: 2,
                account_key_version: [0x04, 0xb2, 0x43, 0x0c], // zprv
                dust_limit: 5460,
                uri_scheme: "litecoin",
            },
            (ChainId::Litecoin, Network::Practice) => Self {
                chain,
                network,
                bech32_hrp: "tltc",
                p2pkh_prefix: 0x6f,
                p2sh_prefix: 0x3a,
                wif_prefix: 0xef,
                coin_type: 1,
                account_key_version: [0x04, 0x36, 0xef, 0x7d], // ttpv
                dust_limit: 5460,
                uri_scheme: "litecoin",
            },
            #[cfg(any(feature = "evm", feature = "solana", feature = "xrpl"))]
            _ => return None,
        })
    }
}
