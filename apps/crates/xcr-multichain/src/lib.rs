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

//! Self-custody keys, addresses and transaction signing, derived on the device from a Credits
//! wallet's master seed. Launch offers Bitcoin. Litecoin, Ethereum and its rollups, Solana and
//! the XRP Ledger stay in this crate and are not offered until they have been reviewed.

pub mod asset;
pub mod base58;
pub mod bech32;
pub mod hash;
pub mod hd;
pub mod hex;

pub use asset::{ChainId, ExternalAsset, Network, display_units, format_units, parse_units};
pub mod evm;
pub mod keys;
pub mod solana;
pub mod utxo;
pub mod xrpl;

pub use keys::{Branch, ExternalKeys, GAP_LIMIT, KeyExport};
pub mod app;
pub mod fee_check;
pub mod ledger;
pub mod net;
pub mod rates;
pub mod scan;
mod sealed;
pub mod tax;
pub mod wallet;

/// Every source file whose text can reach the screen, as `(name, source)`. The apps check that
/// each character in them exists in the fonts they bundle.
pub const UI_MESSAGE_SOURCES: &[(&str, &str)] = &[
    ("app/core.rs", include_str!("app/core.rs")),
    ("app/view.rs", include_str!("app/view.rs")),
    ("asset.rs", include_str!("asset.rs")),
    ("fee_check.rs", include_str!("fee_check.rs")),
    ("keys.rs", include_str!("keys.rs")),
    ("net/transport.rs", include_str!("net/transport.rs")),
    ("scan.rs", include_str!("scan.rs")),
    ("tax.rs", include_str!("tax.rs")),
    ("wallet/mod.rs", include_str!("wallet/mod.rs")),
];
