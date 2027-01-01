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

//! Checks made before an XRP payment is offered for signing. Each is a plain function over
//! values the network layer has already fetched, so the rules can be tested without a server.

use super::address::{AccountId, parse_classic, parse_x_address};
use crate::asset::Network;

/// Account flag: payments to this account must carry a destination tag.
pub const LSF_REQUIRE_DEST_TAG: u32 = 0x0002_0000;

/// Seconds between the Unix epoch and the ledger's own epoch, 2000-01-01T00:00:00Z.
pub const RIPPLE_EPOCH_OFFSET: u64 = 946_684_800;

/// The XRP an account can actually send: its balance less the reserve the ledger locks, which
/// is a base amount plus an increment for each object the account owns. All in drops.
pub fn spendable_drops(balance: u64, owner_count: u32, reserve_base: u64, reserve_inc: u64) -> u64 {
    let reserve = reserve_base.saturating_add(reserve_inc.saturating_mul(owner_count as u64));
    balance.saturating_sub(reserve)
}

/// Why a payment must not be sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SendBlock {
    /// The destination (usually an exchange) refuses payments without a destination tag.
    /// Sending without one can leave the money uncredited.
    DestinationRequiresTag,
    /// The destination does not exist yet and the amount is below the base reserve, so the
    /// ledger would reject the payment after charging the fee.
    BelowReserveForNewAccount { reserve_base: u64 },
}

/// Checks a payment against what the ledger says about its destination.
///
/// `dest_exists` and `dest_flags` come from `account_info` (flags are ignored for an account
/// that does not exist); `reserve_base` comes from `server_info`.
pub fn check_destination(
    dest_exists: bool,
    dest_flags: u32,
    amount_drops: u64,
    reserve_base: u64,
    tag: Option<u32>,
) -> Result<(), SendBlock> {
    if !dest_exists {
        return if amount_drops < reserve_base {
            Err(SendBlock::BelowReserveForNewAccount { reserve_base })
        } else {
            Ok(())
        };
    }
    if dest_flags & LSF_REQUIRE_DEST_TAG != 0 && tag.is_none() {
        return Err(SendBlock::DestinationRequiresTag);
    }
    Ok(())
}

/// A Unix time as the ledger counts it: seconds since 2000-01-01T00:00:00Z. `None` for a time
/// before that, or too far ahead for the ledger's 32 bits.
pub fn ripple_time(unix_seconds: u64) -> Option<u32> {
    u32::try_from(unix_seconds.checked_sub(RIPPLE_EPOCH_OFFSET)?).ok()
}

/// Where a payment goes: the account, and the tag if there is one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Destination {
    pub account: AccountId,
    pub tag: Option<u32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DestinationError {
    /// Neither a classic address nor an X-address.
    Malformed,
    /// An X-address made for the other network (a test address on mainnet, or the reverse).
    WrongNetwork,
    /// The X-address carries one tag and a different one was entered. One of them is wrong,
    /// and guessing which would risk the money.
    TagConflict,
}

/// Reads what someone typed or scanned as a destination, with the tag they entered separately
/// if any. Accepts a classic `r…` address or an X-address, whose tag is used when none was
/// entered.
pub fn parse_destination(
    text: &str,
    entered_tag: Option<u32>,
    network: Network,
) -> Result<Destination, DestinationError> {
    let text = text.trim();
    if let Some(account) = parse_classic(text) {
        return Ok(Destination {
            account,
            tag: entered_tag,
        });
    }
    let (account, x_tag, made_for) = parse_x_address(text).ok_or(DestinationError::Malformed)?;
    if made_for != network {
        return Err(DestinationError::WrongNetwork);
    }
    let tag = match (x_tag, entered_tag) {
        (Some(a), Some(b)) if a != b => return Err(DestinationError::TagConflict),
        (a, b) => a.or(b),
    };
    Ok(Destination { account, tag })
}

#[cfg(test)]
mod tests {
    use super::*;

    const CLASSIC: &str = "rGWrZyQqhTp9Xu7G5Pkayo7bXjH4k4QYpf";
    const X_NO_TAG: &str = "XVLhHMPHU98es4dbozjVtdWzVrDjtV5fdx1mHp98tDMoQXb";
    const X_TAG_1: &str = "XVLhHMPHU98es4dbozjVtdWzVrDjtV8xvjGQTYPiAx6gwDC";
    const T_TAG_12345: &str = "TVE26TYGhfLC7tQDno7G8dGtxSkYQn7h4mkJyVSGxTcrDFJ";

    #[test]
    fn reserve_is_held_back() {
        // 25 XRP, two owned objects, 1 XRP base and 0.2 XRP per object.
        assert_eq!(
            spendable_drops(25_000_000, 2, 1_000_000, 200_000),
            23_600_000
        );
        assert_eq!(spendable_drops(1_000_000, 0, 1_000_000, 200_000), 0);
        assert_eq!(spendable_drops(500_000, 3, 1_000_000, 200_000), 0);
        assert_eq!(spendable_drops(u64::MAX, u32::MAX, u64::MAX, u64::MAX), 0);
    }

    #[test]
    fn destination_rules() {
        let base = 1_000_000;
        assert_eq!(check_destination(true, 0, 1, base, None), Ok(()));
        assert_eq!(
            check_destination(true, LSF_REQUIRE_DEST_TAG, 5_000_000, base, None),
            Err(SendBlock::DestinationRequiresTag)
        );
        assert_eq!(
            check_destination(true, LSF_REQUIRE_DEST_TAG | 0x0010_0000, 5, base, Some(0)),
            Ok(())
        );
        assert_eq!(
            check_destination(false, 0, base - 1, base, None),
            Err(SendBlock::BelowReserveForNewAccount { reserve_base: base })
        );
        assert_eq!(check_destination(false, 0, base, base, None), Ok(()));
        // Flags reported for a missing account mean nothing.
        assert_eq!(
            check_destination(false, LSF_REQUIRE_DEST_TAG, base, base, None),
            Ok(())
        );
    }

    #[test]
    fn ledger_time() {
        assert_eq!(ripple_time(946_684_800), Some(0));
        assert_eq!(ripple_time(1_800_000_000), Some(853_315_200));
        assert_eq!(ripple_time(946_684_799), None);
        assert_eq!(ripple_time(946_684_800 + u32::MAX as u64), Some(u32::MAX));
        assert_eq!(ripple_time(946_684_800 + u32::MAX as u64 + 1), None);
    }

    #[test]
    fn destinations() {
        let account = parse_classic(CLASSIC).unwrap();
        let ok = |tag| Ok(Destination { account, tag });
        let main = Network::Mainnet;
        assert_eq!(parse_destination(CLASSIC, None, main), ok(None));
        assert_eq!(
            parse_destination(&format!(" {CLASSIC}\n"), Some(7), main),
            ok(Some(7))
        );
        assert_eq!(parse_destination(X_NO_TAG, None, main), ok(None));
        assert_eq!(parse_destination(X_NO_TAG, Some(7), main), ok(Some(7)));
        assert_eq!(parse_destination(X_TAG_1, None, main), ok(Some(1)));
        assert_eq!(parse_destination(X_TAG_1, Some(1), main), ok(Some(1)));
        assert_eq!(
            parse_destination(X_TAG_1, Some(2), main),
            Err(DestinationError::TagConflict)
        );
        assert_eq!(
            parse_destination(T_TAG_12345, None, main),
            Err(DestinationError::WrongNetwork)
        );
        assert_eq!(
            parse_destination(X_TAG_1, None, Network::Practice),
            Err(DestinationError::WrongNetwork)
        );
        assert_eq!(
            parse_destination(T_TAG_12345, None, Network::Practice),
            ok(Some(12_345))
        );
        assert_eq!(
            parse_destination("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed", None, main),
            Err(DestinationError::Malformed)
        );
        assert_eq!(
            parse_destination("", None, main),
            Err(DestinationError::Malformed)
        );
    }
}
