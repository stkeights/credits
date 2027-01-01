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

//! Platform-independent wallet core: no UI, no windowing, no GPU.

pub mod controller;
// The demo wallet's made-up balances and payments are never compiled into a phone build.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub mod demo;
/// Your own computer as this phone's node, and the key a computer can earn into.
pub mod home_node;
/// Paying a Lightning invoice with XCR through someone who has Lightning.
pub mod lightning;
pub mod market;
pub mod net;
/// Payments waiting for a connection, sent by the phone itself when it reaches the network.
pub mod outbox;
/// Payment links that open the app: `xcr:` requests and the website's `/pay#` links.
pub mod pay_link;
pub mod recovery;
pub mod scan;
pub mod secure;
pub mod state;
pub mod storage;
/// Tills: labelled payment requests, and refunds on a device's own payment lane.
pub mod tills;
pub mod untrusted;
/// Warranty cards: a shop's warranty for a sale, carried by a deed the customer holds.
pub mod warranty;

pub use controller::{Command, Controller};
pub use market::{MarketAsset, MarketSnapshot, OrderRow, PoolView};
pub use net::Network;
pub use scan::{Camera, CameraEvents, FrameSink, GrayFrame, Scanner, StillCamera};
pub use secure::{Biometric, MemoryStore, Protection, SecureError, SecureStore};
pub use state::{
    Activity, Appearance, LegacyView, ShamirCombineOutcome, ShamirView, Snapshot, Undo, WalletMove,
};
pub use xcr_sdk::{BestPriceQuote, SwapVenue};
pub use xcr_sdk::{ParsedRecipient, Recipient, RecipientError, parse_recipient};

/// Minimum passcode length for a new wallet. Phones get lost, so mobile always encrypts.
pub const MIN_PASSCODE_LEN: usize = 6;

/// How long the app may sit in the background before an encrypted wallet locks itself.
pub const AUTO_LOCK_AFTER_SECS: u64 = 120;

pub use xcr_primitives::group_thousands;

/// Seconds since the Unix epoch, by this device's clock.
pub(crate) fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The network's minimum fee, which every transaction the app signs pays.
pub(crate) fn fee() -> xcr_primitives::Amount {
    xcr_primitives::Amount::from_bits(xcr_primitives::MIN_BASE_FEE_BITS)
}

/// An XCR amount split for display; the format lives in `xcr_primitives::Amount::display_parts`.
pub fn xcr_parts(bits: u128) -> (String, String) {
    xcr_primitives::Amount::from_bits(bits).display_parts()
}

/// Formats bits (`1 XCR = BITS_PER_CREDIT bits`) as `1,284.52 XCR`, honouring hide-figures.
pub fn format_xcr_bits(bits: u128, hide: bool) -> String {
    if hide {
        return String::from("•••• XCR");
    }
    let (w, f) = xcr_parts(bits);
    format!("{w}{f} XCR")
}

/// The same without the unit, for input boxes and inline maths.
pub fn plain_xcr(bits: u128) -> String {
    let (w, f) = xcr_parts(bits);
    let f = f.trim_end_matches('0').trim_end_matches('.');
    format!("{}{f}", w.replace(',', ""))
}

/// Formats whole asset units with a ticker, honouring hide-figures.
pub fn format_units(units: u64, ticker: &str, hide: bool) -> String {
    if hide {
        format!("•••• {ticker}")
    } else {
        format!("{} {ticker}", group_thousands(u128::from(units)))
    }
}

#[cfg(test)]
mod format_tests {
    use super::*;

    #[test]
    fn amounts_read_like_money() {
        let m = xcr_primitives::BITS_PER_CREDIT / 1_000_000;
        assert_eq!(format_xcr_bits(1_284_520_000 * m, false), "1,284.52 XCR");
        assert_eq!(format_xcr_bits(5_000_000 * m, false), "5.00 XCR");
        assert_eq!(format_xcr_bits(1_234_567 * m, false), "1.234567 XCR");
        assert_eq!(format_xcr_bits(0, false), "0.00 XCR");
        assert_eq!(
            format_xcr_bits(1_000_000 * xcr_primitives::BITS_PER_CREDIT, false),
            "1,000,000.00 XCR"
        );
        assert_eq!(format_units(250_000, "SUN", false), "250,000 SUN");
        assert_eq!(plain_xcr(1_284_520_000 * m), "1284.52");
        assert_eq!(plain_xcr(5_000_000 * m), "5");
    }
}
