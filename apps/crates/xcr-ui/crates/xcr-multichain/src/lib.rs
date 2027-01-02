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

//! Self-custody keys, addresses and transaction signing for Bitcoin and Litecoin, derived on
//! the device from a Credits wallet's master seed. Staging chain engines (`evm`, `solana`,
//! `xrpl`) live behind Cargo feature gates and are not compiled into shipping builds.
//!
//! # Examples
//!
//! Format and parse external-asset units, and validate endpoint URLs before any HTTP call:
//!
//! ```
//! use xcr_multichain::{format_units, parse_units};
//! use xcr_multichain::net::transport::url_is_allowed;
//! use xcr_multichain::scan::{Scanned, classify};
//! use xcr_multichain::Network;
//!
//! assert_eq!(parse_units("0.015", 8), Some(1_500_000));
//! assert_eq!(format_units(1_500_000, 8), "0.015");
//! assert!(url_is_allowed("https://mempool.space/api"));
//! assert!(!url_is_allowed("http://169.254.169.254/latest/meta-data/"));
//!
//! match classify("bitcoin:bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4?amount=0.1", Network::Mainnet) {
//!     Scanned::Payment(req) => assert_eq!(req.amount, Some(10_000_000)),
//!     other => panic!("expected Bitcoin payment request, got {other:?}"),
//! }
//! ```

#![forbid(unsafe_code)]

pub mod asset;
pub mod base58;
pub mod bech32;
pub mod hash;
pub mod hd;
pub mod hex;

pub use asset::{ChainId, ExternalAsset, Network, display_units, format_units, parse_units};
#[cfg(feature = "evm")]
pub mod evm;
pub mod keys;
#[cfg(feature = "solana")]
pub mod solana;
pub mod utxo;
#[cfg(feature = "xrpl")]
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
    ("wallet.rs", include_str!("wallet.rs")),
];
