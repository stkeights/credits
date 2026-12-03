// SPDX-License-Identifier: Apache-2.0

//! Bitcoin and Litecoin, which share one native-SegWit engine.
//!
//! - [`address`]: the wallet's addresses and the scripts of the addresses it can pay.
//! - [`tx`]: the transaction format, ids and sizes.
//! - [`sign`]: BIP-143 signing of the wallet's own inputs.
//! - [`select`]: choosing inputs, fee and change.
//! - [`build`]: making the signed transaction, and raising the fee of a stuck one.
//! - [`uri`]: `bitcoin:` and `litecoin:` payment links.

pub mod address;
pub mod build;
pub mod params;
pub mod select;
pub mod sign;
pub mod tx;
pub mod uri;

pub use build::{
    BuildError, BumpError, ChangeTarget, SignedPayment, build_and_sign, plan_fee_bump,
};
pub use params::UtxoParams;
pub use select::{Request, SelectError, Selection, SendAmount, Utxo, select_coins};
pub use uri::{PaymentUri, UriError, parse_bip21};
