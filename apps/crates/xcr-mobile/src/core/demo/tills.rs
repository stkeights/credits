// SPDX-License-Identifier: Apache-2.0

//! The demo wallet as a shop's till: this phone is "Front counter", till 2 of several, and
//! three payments came in, one already partly refunded.

use xcr_types::{Address, Amount};

use crate::core::net::Network;
use crate::core::tills::{PaidIn, TillSetup, TillsView};

/// A time on Thu 3 Dec 2026, UTC.
const DAY: u64 = 1_796_256_000;

pub(super) fn demo_tills(me: Address) -> TillsView {
    TillsView {
        loaded_for: Some((me, Network::Testnet)),
        setup: TillSetup {
            name: String::from("Front counter"),
            number: Some(2),
        },
        paid_in: vec![
            PaidIn {
                at_unix: DAY + 14 * 3_600 + 12 * 60,
                amount: Amount::from_bits(4_950_000),
                label: String::from("Front counter"),
                refunded: Amount::ZERO,
            },
            PaidIn {
                at_unix: DAY + 13 * 3_600 + 40 * 60,
                amount: Amount::from_bits(18_000_000),
                label: String::from("Order 17"),
                refunded: Amount::from_bits(6_000_000),
            },
            PaidIn {
                at_unix: DAY + 11 * 3_600 + 5 * 60,
                amount: Amount::from_bits(2_500_000),
                label: String::new(),
                refunded: Amount::ZERO,
            },
        ],
    }
}
