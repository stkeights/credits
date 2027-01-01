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

//! What the network says about a trade, in the app's words. The node writes its receipts for
//! developers ("best-price swap via pool: … (order book offered …)", "resting order cancelled
//! and escrow refunded in 1-RTT"); a toast says what happened and what happens next in plain
//! words instead (`docs/DESIGN.md` §6, snackbar), and names no route, protocol or field. The
//! texts read here are the ones `xcr-node` and `xcr-state-transition` write
//! (`xcr-state-transition/src/smart_order_router.rs`, `exchange_and_polls/orders.rs` and its
//! staged ledger, `pools_and_onboarding/restricted_keys.rs` for the spread bot's key); one this
//! app doesn't know still gets a plain sentence, never the node's own words.

use xcr_primitives::Amount;
use xcr_sdk::parse_decimal_xcr;

/// A filled swap from the node's receipt: "Swapped 100.00 XCR for 196 USDX" or "Swapped 196
/// USDX for 100.00 XCR", amounts as the rest of the app shows them. A receipt this app can't
/// read still says the swap happened, without figures it would have to guess.
pub(crate) fn swap_done_words(receipt: &str, bought_token: bool, ticker: &str) -> String {
    let read = || -> Option<(Amount, u64)> {
        let (_, trade) = receipt.split_once(": ")?;
        let (paid, got) = trade.split_once(" -> ")?;
        let got = got.split(" (").next()?;
        let (xcr, token) = if bought_token {
            (paid, got)
        } else {
            (got, paid.strip_prefix("sold ")?)
        };
        let xcr = xcr.trim().strip_prefix('\u{2200}')?.trim();
        let xcr = parse_decimal_xcr(xcr.strip_suffix(" XCR")?)?;
        let units = token.trim().split(' ').next()?.parse::<u64>().ok()?;
        Some((xcr, units))
    };
    match read() {
        Some((xcr, units)) => {
            let token = format!(
                "{} {ticker}",
                xcr_primitives::group_thousands(u128::from(units))
            );
            if bought_token {
                format!("Swapped {} for {token}", xcr.format_display())
            } else {
                format!("Swapped {token} for {}", xcr.format_display())
            }
        }
        None if bought_token => format!("Swap done: XCR for {ticker}."),
        None => format!("Swap done: {ticker} for XCR."),
    }
}

/// Why the network turned a swap down, from the reasons
/// `xcr-state-transition/src/smart_order_router.rs` gives. Each says
/// that nothing moved and what to do about it (Nielsen 9: recognise, diagnose, recover).
pub(crate) fn swap_refused(reason: &str, ticker: &str) -> String {
    let r = reason.to_ascii_lowercase();
    if r.contains("below min_out") {
        String::from(
            "The price moved further than your price room allows, so nothing was swapped. \
             Check the new price and try again.",
        )
    } else if r.contains("insufficient asset units") {
        format!("Not enough {ticker}, or not enough XCR for the fee. Nothing was swapped.")
    } else if r.contains("insufficient") {
        String::from("Not enough XCR for this swap and its fee. Nothing was swapped.")
    } else if r.contains("pocket not found") {
        String::from("This wallet isn't on the network yet. Receive some XCR first, then swap.")
    } else if r.contains("k-invariant") || r.contains("reserve too low") {
        String::from("The pool can't cover a swap that size right now. Try a smaller amount.")
    } else if r.contains("no pocket to be paid into") {
        String::from(
            "An order on the book can't be paid right now, so nothing was swapped. Try again in \
             a minute.",
        )
    } else if r.contains("overflow") {
        String::from("That amount is too large to swap. Try a smaller amount.")
    } else if r.contains("signature") {
        String::from("The network couldn't check this swap's signature, so nothing was swapped.")
    } else {
        String::from("The network turned this swap down, so nothing was swapped.")
    }
}

/// Why the network turned an order down, from the reasons `orders.rs` and its staged ledger
/// give. A refused order changes nothing, so each says nothing was placed, and what to do.
pub(crate) fn order_refused(reason: &str, ticker: &str) -> String {
    let r = reason.to_ascii_lowercase();
    if r.contains("insufficient token units") {
        format!("Not enough {ticker} to sell. Nothing was placed.")
    } else if r.contains("insufficient") {
        String::from("Not enough XCR for this order and its fee. Nothing was placed.")
    } else if r.contains("pocket not found") {
        String::from(
            "This wallet isn't on the network yet. Receive some XCR first, then place the order.",
        )
    } else if r.contains("overflow") {
        String::from("That order is too large. Try fewer units or a lower price.")
    } else if r.contains("unknown asset") {
        format!(
            "The network couldn't check this order, or doesn't list {ticker}. Nothing was placed."
        )
    } else {
        String::from("The network turned this order down, so nothing was placed.")
    }
}

/// A placed order in words: what it buys or sells, at what price, and what happens to the part
/// that didn't fill at once.
pub(crate) fn order_placed(
    sell: bool,
    units: u64,
    price_bits: u128,
    ticker: &str,
    immediate_or_cancel: bool,
) -> String {
    let order = format!(
        "{} {} {ticker} at {} each.",
        if sell { "sell" } else { "buy" },
        xcr_primitives::group_thousands(u128::from(units)),
        Amount::from_bits(price_bits).format_display(),
    );
    if immediate_or_cancel {
        format!("Order sent: {order} Whatever didn't fill at once was cancelled.")
    } else {
        format!("Order placed: {order} It waits on the book until it fills or you cancel it.")
    }
}

/// A cancel the network accepted. "Order already closed" is accepted too, and changes nothing:
/// the order had filled or been cancelled before.
pub(crate) fn order_cancelled(receipt: &str) -> String {
    if receipt.to_ascii_lowercase().contains("already closed") {
        String::from("That order had already filled or been cancelled. Nothing changed.")
    } else {
        String::from("Order cancelled. What it was holding is back in your wallet.")
    }
}

/// A cancel the network turned down, from the reasons `orders.rs` gives.
pub(crate) fn cancel_refused(reason: &str) -> String {
    let r = reason.to_ascii_lowercase();
    if r.contains("not found") {
        String::from("That order isn't on the book any more. It may have filled already.")
    } else if r.contains("signature") {
        String::from("Only the wallet that placed this order can cancel it. Nothing changed.")
    } else {
        String::from("The network didn't cancel this order. Nothing changed.")
    }
}

/// What the spread bot asked the network to do with its trading key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BotKeyStep {
    /// Bind it with limits to start the bot.
    Start,
    /// Bind it again with new limits while the bot is on.
    NewLimits,
    /// Revoke it to stop the bot.
    Stop,
}

/// Why the network turned down the spread bot's trading key, from the reasons
/// `restricted_keys.rs` gives for a bind with limits or a revoke. Either way nothing was spent
/// and the bot stays as it was.
pub(crate) fn bot_key_refused(reason: &str, step: BotKeyStep) -> String {
    let r = reason.to_ascii_lowercase();
    let stays = match step {
        BotKeyStep::Start => "The bot is still off",
        BotKeyStep::NewLimits => "The bot keeps its old limits",
        BotKeyStep::Stop => "The bot is still on",
    };
    if r.contains("key limits") {
        format!("The network didn't accept these limits. {stays} and nothing was spent.")
    } else if r.contains("may trade does not exist") {
        format!("The network doesn't list this token. {stays} and nothing was spent.")
    } else if r.contains("pocket not found") {
        String::from(
            "This wallet isn't on the network yet. Receive some XCR first, then start the bot.",
        )
    } else if r.contains("insufficient") {
        format!("Not enough XCR for the network fee. {stays} and nothing was spent.")
    } else if r.contains("signature") {
        format!(
            "The network couldn't check this wallet's signature. {stays} and nothing was spent."
        )
    } else {
        format!("The network turned this down. {stays} and nothing was spent.")
    }
}

/// Why the network turned down one of the spread bot's orders, from the reasons
/// `restricted_keys.rs` gives for an order from a trading key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BotOrderRefused {
    /// The key is gone: revoked (from Limited keys, or another device) or never bound here.
    KeyGone,
    /// The order is outside the key's prices or token.
    OutsideLimits,
    /// Today's units or fees are used up.
    DayUsed,
    /// Anything else, such as not enough to sell or to pay for a buy.
    Other,
}

pub(crate) fn bot_order_refused(reason: &str) -> BotOrderRefused {
    let r = reason.to_ascii_lowercase();
    if r.contains("no active restrictedkey")
        || r.contains("role mismatch")
        || r.contains("no limits on record")
    {
        BotOrderRefused::KeyGone
    } else if r.contains("may not sell below")
        || r.contains("may not buy above")
        || r.contains("may not trade that token")
        || r.contains("in one order")
    {
        BotOrderRefused::OutsideLimits
    } else if r.contains(" a day:") {
        BotOrderRefused::DayUsed
    } else {
        BotOrderRefused::Other
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The four receipts `xcr-node`'s best-price swap writes, read into plain words.
    #[test]
    fn a_swap_receipt_reads_as_plain_words() {
        assert_eq!(
            swap_done_words(
                "best-price swap via pool: \u{2200} 10400.000000 XCR -> 20800 `USDX` (order book offered 20000)",
                true,
                "USDX"
            ),
            "Swapped 10,400.00 XCR for 20,800 USDX"
        );
        assert_eq!(
            swap_done_words(
                "best-price swap via order book: \u{2200} 100.500000 XCR -> 196 `USDX` (pool offered 190)",
                true,
                "USDX"
            ),
            "Swapped 100.50 XCR for 196 USDX"
        );
        assert_eq!(
            swap_done_words(
                "best-price swap via pool: sold 10400 `USDX` -> \u{2200} 5200.000000 XCR",
                false,
                "USDX"
            ),
            "Swapped 10,400 USDX for 5,200.00 XCR"
        );
        assert_eq!(
            swap_done_words(
                "best-price swap via order book: sold 4 `USDX` -> \u{2200} 2.000000 XCR",
                false,
                "USDX"
            ),
            "Swapped 4 USDX for 2.00 XCR"
        );
        assert_eq!(
            swap_done_words("best-price swap recorded", true, "USDX"),
            "Swap done: XCR for USDX."
        );
    }

    #[test]
    fn a_swap_receipt_signs_its_xcr_side_in_the_feed() {
        let e = crate::screens::event_line(
            &swap_done_words(
                "best-price swap via pool: sold 10400 `USDX` -> \u{2200} 5200.000000 XCR",
                false,
                "USDX",
            ),
            false,
        );
        assert_eq!(e.amount, "+5,200.00 XCR");
        assert_eq!(e.words, "Swapped 10,400 USDX for XCR");
    }

    /// Every reason `xcr-state-transition/src/smart_order_router.rs` and `orders.rs` give, and
    /// one they might add, reads as a plain sentence with none of the node's words in it.
    #[test]
    fn refusals_and_cancels_name_no_route_or_field() {
        let swap_reasons = [
            "invalid BestPriceSwap signature",
            "trader Pocket not found",
            "XCR input + fee overflow",
            "insufficient trader XCR",
            "pool k-invariant violated",
            "insufficient XCR",
            "a maker has no Pocket to be paid into",
            "best-price swap: output below min_out on both the pool and the order book",
            "insufficient asset units or XCR fee",
            "pool XCR reserve too low",
            "insufficient XCR for fee",
            "best-price swap: sell output below min_out",
            "something new",
        ];
        let mut said: Vec<String> = swap_reasons
            .iter()
            .map(|r| swap_refused(r, "USDX"))
            .collect();
        said.extend(
            [
                "order not found",
                "invalid cancel signature",
                "something new",
            ]
            .iter()
            .map(|r| cancel_refused(r)),
        );
        said.extend(
            [
                "rejected: invalid LimitOrder or unknown asset",
                "rejected: Pocket not found",
                "rejected: recipient Pocket not found",
                "rejected: insufficient XCR balance",
                "rejected: insufficient token units",
                "rejected: order quote overflow",
                "rejected: XCR proceeds overflow",
                "rejected: XCR balance overflow",
                "rejected: corrupt bid escrow",
                "something new",
            ]
            .iter()
            .map(|r| order_refused(r, "USDX")),
        );
        said.extend(
            [
                "rejected: invalid trade-only key limits: the highest buy price can't be above \
                 the lowest sell price",
                "rejected: the token this key may trade does not exist",
                "rejected: invalid RestrictedKey bind signature",
                "rejected: owner Pocket not found",
                "rejected: insufficient owner XCR for fee",
                "something new",
            ]
            .iter()
            .flat_map(|r| {
                [BotKeyStep::Start, BotKeyStep::NewLimits, BotKeyStep::Stop]
                    .map(|step| bot_key_refused(r, step))
            }),
        );
        said.push(order_cancelled(
            "resting order cancelled and escrow refunded in 1-RTT",
        ));
        said.push(order_cancelled("order already closed"));
        said.push(order_placed(true, 1_000, 500_000, "USDX", false));
        said.push(order_placed(false, 4, 1_000_000, "USDX", true));
        for s in &said {
            for word in [
                "min_out",
                "Pocket",
                "k-invariant",
                "escrow",
                "1-RTT",
                "resting",
                "best-price",
                "BestPriceSwap",
                "maker",
                "overflow",
                "signature verification",
                "rejected",
                "LimitOrder",
                "RestrictedKey",
                "trade-only",
                "--",
            ] {
                assert!(!s.contains(word), "{s:?} says {word:?}");
            }
            assert!(s.ends_with('.'), "{s:?} is a sentence");
            assert!(!s.contains('\u{2014}'), "no em-dash in {s:?}");
        }
        assert_eq!(
            swap_refused("best-price swap: sell output below min_out", "USDX"),
            "The price moved further than your price room allows, so nothing was swapped. \
             Check the new price and try again."
        );
        assert_eq!(
            order_refused("rejected: insufficient token units", "USDX"),
            "Not enough USDX to sell. Nothing was placed."
        );
        assert!(
            bot_key_refused("rejected: owner Pocket not found", BotKeyStep::Stop)
                .starts_with("This wallet isn't on the network yet.")
        );
        assert_eq!(
            bot_key_refused(
                "rejected: invalid trade-only key limits: the lowest sell price must be above 0",
                BotKeyStep::NewLimits
            ),
            "The network didn't accept these limits. The bot keeps its old limits and nothing \
             was spent."
        );
        assert_eq!(
            order_cancelled("resting order cancelled and escrow refunded in 1-RTT"),
            "Order cancelled. What it was holding is back in your wallet."
        );
        assert_eq!(
            order_placed(
                true,
                1_000,
                xcr_primitives::BITS_PER_CREDIT / 2,
                "USDX",
                false
            ),
            "Order placed: sell 1,000 USDX at 0.50 XCR each. It waits on the book until it fills \
             or you cancel it."
        );
    }

    /// The reasons `restricted_keys.rs` gives for an order from a trading key, at core-0.5.5.
    #[test]
    fn the_bots_refused_orders_are_told_apart() {
        use BotOrderRefused::*;
        for (reason, kind) in [
            (
                "rejected: no active RestrictedKey bound for delegate",
                KeyGone,
            ),
            (
                "rejected: RestrictedKey role mismatch or invalid signature",
                KeyGone,
            ),
            (
                "rejected: this trade-only key has no limits on record: its owner must bind it \
                 again with limits",
                KeyGone,
            ),
            (
                "rejected: this trade-only key may not sell below 750000 bits a unit (order: 1)",
                OutsideLimits,
            ),
            (
                "rejected: this trade-only key may not buy above 750000 bits a unit (order: 9)",
                OutsideLimits,
            ),
            (
                "rejected: this trade-only key may not trade that token",
                OutsideLimits,
            ),
            (
                "rejected: this trade-only key may place at most 5 units in one order (order: 6)",
                OutsideLimits,
            ),
            (
                "rejected: this trade-only key may trade 100 units a day: 100 used, 5 asked",
                DayUsed,
            ),
            (
                "rejected: this trade-only key may pay 200 bits in fees a day: 200 used, 10 asked",
                DayUsed,
            ),
            ("rejected: insufficient owner asset", Other),
        ] {
            assert_eq!(bot_order_refused(reason), kind, "{reason}");
        }
    }
}
