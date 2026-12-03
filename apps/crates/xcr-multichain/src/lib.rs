// SPDX-License-Identifier: Apache-2.0

//! Self-custody keys, addresses and transaction signing for Bitcoin, Litecoin, Ethereum and its
//! rollups, Solana and the XRP Ledger, all derived on the device from a Credits wallet's master
//! seed.

pub mod asset;
pub mod base58;
pub mod bech32;
pub mod hash;
pub mod hd;
pub mod hex;

pub use asset::{ChainId, ExternalAsset, Network, format_units, parse_units};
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
