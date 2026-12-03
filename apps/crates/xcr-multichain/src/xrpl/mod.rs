// SPDX-License-Identifier: Apache-2.0

//! The XRP Ledger.

pub mod address;
pub mod guard;
pub mod payment;
pub mod serialize;

pub use guard::{
    Destination, DestinationError, SendBlock, check_destination, parse_destination, ripple_time,
    spendable_drops,
};
pub use payment::{Memo, Payment, PaymentError, SignedPayment};
