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

//! **Planning converting payments in the wallet, before anything is signed.**
//!
//! You pay with token A; the recipient gets exact XCR, or at least an amount of token B.
//! Both apps show the same figures on their review screens, so the maths lives here, once:
//! [`quote_converting_payment`] reads the order book the way the node settles it
//! (`xcr-ledger-executor/src/exchange_and_polls.rs`) and says how much A to sign for, what the recipient
//! is guaranteed, and what comes back to you.
//!
//! The book walks ([`bid_proceeds`], [`ask_cost`] and the rest) are also used to plan bundles.
//! Nothing here touches the network or changes a consensus format.

use xcr_primitives::{Amount, BITS_PER_CREDIT, group_thousands};

use crate::{BookLevel, LimitOrder};

/// Slippage above this is treated as this (50%), as the swap quote does.
const MAX_SLIPPAGE_BPS: u64 = 5_000;

pub(crate) fn slip(bps: u64) -> u128 {
    u128::from(bps.min(MAX_SLIPPAGE_BPS))
}

// ============================================================================
// Reading the book the way the node fills it
// ============================================================================

/// Sells up to `units` into `bids` (highest first), as the node does: each bid fills as far
/// as it can at its own price. Returns `(units_sold, xcr_bits_raised)`.
pub fn bid_proceeds(bids: &[BookLevel], units: u64) -> (u64, u128) {
    let (mut left, mut bits) = (units, 0u128);
    for b in bids {
        if left == 0 {
            break;
        }
        let take = left.min(b.remaining_units);
        bits = bits.saturating_add(u128::from(take).saturating_mul(b.price_bits_per_unit));
        left -= take;
    }
    (units - left, bits)
}

/// Fewest units that raise at least `target_bits` from `bids`; `None` if the book is too thin.
pub fn units_to_raise(bids: &[BookLevel], target_bits: u128) -> Option<u64> {
    if target_bits == 0 {
        return None;
    }
    let (mut units, mut bits) = (0u64, 0u128);
    for b in bids {
        if bits >= target_bits {
            break;
        }
        if b.price_bits_per_unit == 0 {
            continue;
        }
        let want = (target_bits - bits).div_ceil(b.price_bits_per_unit);
        let take = u64::try_from(want)
            .unwrap_or(u64::MAX)
            .min(b.remaining_units);
        units = units.checked_add(take)?;
        bits = bits.saturating_add(u128::from(take).saturating_mul(b.price_bits_per_unit));
    }
    (bits >= target_bits).then_some(units)
}

/// Buys from `asks` (cheapest first) with `budget_bits` and no cap on units, as the node does
/// for the second leg of a converting payment. Returns `(units_bought, xcr_bits_spent)`.
pub fn ask_fill_for_budget(asks: &[BookLevel], budget_bits: u128) -> (u64, u128) {
    let (mut units, mut spent) = (0u64, 0u128);
    for a in asks {
        if a.price_bits_per_unit == 0 {
            continue;
        }
        let affordable = (budget_bits.saturating_sub(spent)) / a.price_bits_per_unit;
        if affordable == 0 {
            break;
        }
        let take = u64::try_from(affordable)
            .unwrap_or(u64::MAX)
            .min(a.remaining_units);
        units = units.saturating_add(take);
        spent = spent.saturating_add(u128::from(take).saturating_mul(a.price_bits_per_unit));
    }
    (units, spent)
}

/// XCR needed to buy exactly `units` from `asks`, and the highest price it touches.
/// `None` if the book is too thin or the total quote overflows `u128`.
pub fn ask_cost(asks: &[BookLevel], units: u64) -> Option<(u128, u128)> {
    let (mut left, mut bits, mut worst) = (units, 0u128, 0u128);
    for a in asks {
        if left == 0 {
            break;
        }
        let take = left.min(a.remaining_units);
        if take == 0 {
            continue;
        }
        let quote = LimitOrder::checked_quote_bits(take, a.price_bits_per_unit)?;
        bits = bits.checked_add(quote)?;
        worst = worst.max(a.price_bits_per_unit);
        left -= take;
    }
    (left == 0 && units > 0).then_some((bits, worst))
}

/// XCR raised by selling exactly `units` into `bids`, and the lowest price it touches.
/// `None` if the book is too thin or the total quote overflows `u128`.
pub fn bid_fill(bids: &[BookLevel], units: u64) -> Option<(u128, u128)> {
    let (mut left, mut bits, mut worst) = (units, 0u128, u128::MAX);
    for b in bids {
        if left == 0 {
            break;
        }
        let take = left.min(b.remaining_units);
        if take == 0 {
            continue;
        }
        let quote = LimitOrder::checked_quote_bits(take, b.price_bits_per_unit)?;
        bits = bits.checked_add(quote)?;
        worst = worst.min(b.price_bits_per_unit);
        left -= take;
    }
    (left == 0 && units > 0).then_some((bits, worst))
}

// ============================================================================
// Converting payments
// ============================================================================

/// What a converting payment will do, quoted from the book before signing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConvertingQuote {
    /// Units of the token you pay with that today's book needs.
    pub needed_in_units: u64,
    /// Units you sign for (`max_in_units`): what's needed plus the slippage room. The node
    /// sells all of these the book takes; anything it can't sell stays with you.
    pub max_in_units: u64,
    /// What the recipient is guaranteed (`min_out_amount_or_units`): XCR bits (`u128`), delivered
    /// exactly, or token units, delivered at least.
    pub min_out: u128,
    /// What the recipient gets if prices hold. Equal to `min_out` for XCR; for a token the
    /// slippage room buys them a little more.
    pub expected_out: u128,
    /// XCR that comes back to you if prices hold (what the sale raised beyond the payment).
    pub expected_change_bits: u128,
    /// XCR the payment passes through at today's prices, for showing the rate.
    pub via_xcr_bits: u128,
}

/// Quotes paying with a token so the recipient gets `out_amount`.
///
/// - `in_bids`: bids for the token you pay with, highest first.
/// - `out_asks`: `None` when the recipient gets XCR (`out_amount` in `u128` bits, delivered
///   exactly); otherwise the asks for the token they get, cheapest first (`out_amount` in
///   units, delivered at least).
/// - `slippage_bps`: room for prices to move between now and settlement.
///
/// `None` when the book can't cover the payment.
pub fn quote_converting_payment(
    in_bids: &[BookLevel],
    out_asks: Option<&[BookLevel]>,
    out_amount: u128,
    slippage_bps: u64,
) -> Option<ConvertingQuote> {
    if out_amount == 0 {
        return None;
    }
    let via_xcr_bits = match out_asks {
        None => out_amount,
        Some(asks) => {
            let out_units = u64::try_from(out_amount).ok()?;
            ask_cost(asks, out_units)?.0
        }
    };
    let needed = units_to_raise(in_bids, via_xcr_bits)?;
    let room = u64::try_from((u128::from(needed) * slip(slippage_bps)).div_ceil(10_000)).ok()?;
    let max_in = needed.checked_add(room)?;
    let (_, raised) = bid_proceeds(in_bids, max_in);
    let (expected_out, change) = match out_asks {
        None => (out_amount, raised.saturating_sub(out_amount)),
        Some(asks) => {
            let (bought, spent) = ask_fill_for_budget(asks, raised);
            (u128::from(bought), raised.saturating_sub(spent))
        }
    };
    Some(ConvertingQuote {
        needed_in_units: needed,
        max_in_units: max_in,
        min_out: out_amount,
        expected_out,
        expected_change_bits: change,
        via_xcr_bits,
    })
}

impl ConvertingQuote {
    /// What the recipient gets, for the review's headline. `out_ticker` is `None` for XCR.
    pub fn headline(&self, out_ticker: Option<&str>) -> String {
        match out_ticker {
            None => Amount::from_bits(self.min_out).format_display(),
            Some(t) => format!("{} {t}", group_thousands(self.min_out)),
        }
    }

    /// The review screen's lines, the same in both apps (the app adds the recipient, the
    /// network fee and the network). `out_ticker` is `None` for XCR.
    pub fn review_lines(&self, in_ticker: &str, out_ticker: Option<&str>) -> Vec<(String, String)> {
        let units = |u: u128, t: &str| format!("{} {t}", group_thousands(u));
        let mut lines = Vec::with_capacity(4);
        let (receive, rate) = match out_ticker {
            None => (
                format!("Exactly {}", self.headline(None)),
                format!(
                    "1 {in_ticker} ≈ {} XCR",
                    ratio_text(
                        self.via_xcr_bits,
                        u128::from(self.needed_in_units).saturating_mul(BITS_PER_CREDIT)
                    )
                ),
            ),
            Some(t) => (
                if self.expected_out > self.min_out {
                    format!(
                        "At least {} (about {})",
                        units(self.min_out, t),
                        group_thousands(self.expected_out)
                    )
                } else {
                    format!("At least {}", units(self.min_out, t))
                },
                format!(
                    "1 {t} ≈ {} {in_ticker}",
                    ratio_text(u128::from(self.needed_in_units), self.min_out)
                ),
            ),
        };
        lines.push((String::from("They receive"), receive));
        lines.push((
            String::from("You pay (at most)"),
            units(u128::from(self.max_in_units), in_ticker),
        ));
        lines.push((String::from("Rate (about)"), rate));
        if self.expected_change_bits > 0 {
            lines.push((
                String::from("Back to you in XCR (about)"),
                Amount::from_bits(self.expected_change_bits).format_display(),
            ));
        }
        lines
    }
}

/// The review's warning about limits, the same in both apps.
pub const CONVERTING_LIMITS_NOTE: &str = "The conversion happens in the same step as the payment. If prices move past these limits, the payment is refused and nothing is spent.";

/// `num / den` as a short decimal (`0.4990`), for "1 USDX ≈ 0.4990 XCR" style rates.
/// Four places below 1, two above.
pub fn ratio_text(num: u128, den: u128) -> String {
    if den == 0 {
        return String::from("—");
    }
    let scaled = num * 10_000 / den;
    let whole = scaled / 10_000;
    let frac = scaled % 10_000;
    if whole == 0 {
        format!("0.{frac:04}")
    } else {
        format!("{}.{:02}", group_thousands(whole), frac / 100)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lvl(price: u64, units: u64) -> BookLevel {
        BookLevel {
            price_bits_per_unit: u128::from(price),
            remaining_units: units,
            escrowed_xcr_bits: u128::from(price) * u128::from(units),
        }
    }

    #[test]
    fn book_walks_match_the_node_fill_rules() {
        let bids = [lvl(500_000, 10), lvl(400_000, 10)];
        assert_eq!(bid_proceeds(&bids, 15), (15, 7_000_000));
        assert_eq!(
            bid_proceeds(&bids, 30),
            (20, 9_000_000),
            "stops at book depth"
        );
        assert_eq!(units_to_raise(&bids, 5_000_000), Some(10));
        assert_eq!(units_to_raise(&bids, 5_000_001), Some(11));
        assert_eq!(units_to_raise(&bids, 9_000_001), None, "book too thin");
        assert_eq!(bid_fill(&bids, 12), Some((5_800_000, 400_000)));

        let asks = [lvl(100, 5), lvl(200, 5)];
        assert_eq!(ask_cost(&asks, 7), Some((900, 200)));
        assert_eq!(ask_cost(&asks, 11), None);
        assert_eq!(ask_fill_for_budget(&asks, 950), (7, 900));
        assert_eq!(ask_fill_for_budget(&asks, 10_000), (10, 1_500));
    }

    #[test]
    fn converting_to_exact_xcr_signs_room_and_returns_change() {
        // Bids for USDX: 10 @ 0.50 XCR, 100 @ 0.40 XCR.
        let bids = [lvl(500_000, 10), lvl(400_000, 100)];
        // Recipient gets exactly 7.00 XCR: 10 @ 0.50 + 5 @ 0.40 = 15 USDX.
        let q = quote_converting_payment(&bids, None, 7_000_000, 0).unwrap();
        assert_eq!(q.needed_in_units, 15);
        assert_eq!(q.max_in_units, 15);
        assert_eq!(
            (q.min_out, q.expected_out, q.expected_change_bits),
            (7_000_000, 7_000_000, 0)
        );
        // With 10% room: 15 + 2 (rounded up) = 17 USDX; the 2 spare raise 0.80 XCR of change.
        let q = quote_converting_payment(&bids, None, 7_000_000, 1_000).unwrap();
        assert_eq!(q.max_in_units, 17);
        assert_eq!(q.expected_change_bits, 800_000);
        assert_eq!(
            q.min_out, 7_000_000,
            "the recipient still gets exactly 7 XCR"
        );
        // More than the book can raise.
        assert!(quote_converting_payment(&bids, None, 50_000_001, 0).is_none());
        assert!(quote_converting_payment(&bids, None, 0, 100).is_none());
    }

    #[test]
    fn converting_to_another_token_guarantees_at_least_the_amount() {
        let a_bids = [lvl(1_000_000, 100)]; // 1 A raises 1.00 XCR
        let b_asks = [lvl(500_000, 4), lvl(600_000, 100)]; // B costs 0.50 then 0.60
        // 6 B cost 4 * 0.5 + 2 * 0.6 = 3.2 XCR -> 4 A.
        let q = quote_converting_payment(&a_bids, Some(&b_asks), 6, 0).unwrap();
        assert_eq!(q.via_xcr_bits, 3_200_000);
        assert_eq!(q.needed_in_units, 4);
        // 4 A raise 4.0 XCR, which buys 4 + 3 = 7 B (3.8 XCR), 0.2 back.
        assert_eq!(q.expected_out, 7);
        assert_eq!(q.expected_change_bits, 200_000);
        assert_eq!(q.min_out, 6);
        assert!(quote_converting_payment(&a_bids, Some(&b_asks), 1_000, 0).is_none());
    }

    #[test]
    fn review_lines_say_what_each_side_gets() {
        let bids = [lvl(500_000_000_000, 10), lvl(400_000_000_000, 100)];
        let q = quote_converting_payment(&bids, None, 7_000_000_000_000, 1_000).unwrap();
        assert_eq!(q.headline(None), "7.00 XCR");
        let lines = q.review_lines("USDX", None);
        let get = |k: &str| lines.iter().find(|(l, _)| l == k).map(|(_, v)| v.as_str());
        assert_eq!(get("They receive"), Some("Exactly 7.00 XCR"));
        assert_eq!(get("You pay (at most)"), Some("17 USDX"));
        assert_eq!(get("Rate (about)"), Some("1 USDX ≈ 0.4666 XCR"));
        assert_eq!(get("Back to you in XCR (about)"), Some("0.80 XCR"));

        let a_bids = [lvl(1_000_000, 100)];
        let b_asks = [lvl(500_000, 4), lvl(600_000, 100)];
        let q = quote_converting_payment(&a_bids, Some(&b_asks), 6, 0).unwrap();
        assert_eq!(q.headline(Some("USDY")), "6 USDY");
        let lines = q.review_lines("USDX", Some("USDY"));
        assert_eq!(lines[0].1, "At least 6 USDY (about 7)");
        assert_eq!(lines[2].1, "1 USDY ≈ 0.6666 USDX");
    }

    #[test]
    fn rates_read_well() {
        assert_eq!(ratio_text(499, 1_000), "0.4990");
        assert_eq!(ratio_text(25_000, 10), "2,500.00");
        assert_eq!(ratio_text(1, 0), "—");
    }

    #[test]
    fn converting_quote_preserves_u128_amounts_above_u64_max() {
        // 25,000,000 XCR in bits (> u64::MAX = 18.44M XCR): zero truncation!
        let target_bits = 25_000_000u128 * BITS_PER_CREDIT;
        assert!(target_bits > u128::from(u64::MAX));
        let price_per_unit = 5_000_000u128 * BITS_PER_CREDIT;
        let bids = [BookLevel {
            price_bits_per_unit: price_per_unit,
            remaining_units: 10,
            escrowed_xcr_bits: price_per_unit * 10,
        }];
        let q = quote_converting_payment(&bids, None, target_bits, 2_000).unwrap();
        assert_eq!(q.needed_in_units, 5);
        assert_eq!(q.max_in_units, 6);
        assert_eq!(q.min_out, target_bits);
        assert_eq!(q.via_xcr_bits, target_bits);
        assert_eq!(q.expected_change_bits, price_per_unit);
        assert_eq!(ask_fill_for_budget(&bids, target_bits), (5, target_bits));
    }
}
