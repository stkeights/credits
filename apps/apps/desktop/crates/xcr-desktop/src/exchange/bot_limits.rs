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

//! The limits the spread bot's trading key is bound with, and the check every one of its orders
//! passes before it is sent.
//!
//! The network binds a trade-only key only with limits its owner sets
//! (`xcr_contracts::restricted_keys`; GETTING_STARTED, "Trade-only keys have limits you set"):
//! one token, a lowest price it may sell at, a highest price it may buy at that is never above
//! the sell price, and caps on units and fees in one order and in one day. No price feed moves
//! them. The bot offers to buy a gap below the market price and to sell the same gap above it,
//! so it can work only while the price stays where both of its orders fit those limits. When
//! the price leaves, the bot stops and says so; it never chases the market with a key whose
//! limits the person hasn't seen.

use xcr_primitives::{Amount, Hash32, MIN_BASE_FEE_BITS};
use xcr_sdk::{
    TradeKeyBand, TradeKeyOrderError, TradeKeyUsage, check_trade_key_order_with_caps,
    parse_decimal_xcr,
};

/// How many orders a day the suggested limits allow, buys and sells together. The bot replaces
/// an order only once it has filled, so this is ten fills on each side before the day's cap
/// stops it; the person can raise the units a day before starting.
pub const ORDERS_A_DAY: u64 = 20;

/// The network fee the bot attaches to every order: the smallest one, so its key may pay no
/// more than that for an order.
pub const BOT_FEE_BITS: u128 = MIN_BASE_FEE_BITS;

/// The buy and sell prices the bot quotes around the market price `mid_bits`, `half_bps`
/// hundredths of a percent below and above it.
pub fn quotes(mid_bits: u128, half_bps: u64) -> (u128, u128) {
    let bid =
        (mid_bits.saturating_mul(10_000u128.saturating_sub(u128::from(half_bps))) / 10_000).max(1);
    let ask = mid_bits.saturating_mul(10_000 + u128::from(half_bps)) / 10_000;
    (bid, ask.max(bid.saturating_add(1)))
}

/// The limits suggested for the bot: it sells no lower and buys no higher than today's market
/// price, so neither of its first two orders loses against it, and each order is the bot's own
/// size, for [`ORDERS_A_DAY`] orders a day at the smallest fee. A buy limit equal to the sell
/// limit is the widest core allows (`B <= S`), which leaves the bot the most room before the
/// price moves outside them.
pub fn suggested_band(asset_id: Hash32, mid_bits: u128, units_per_side: u64) -> TradeKeyBand {
    let per_order = units_per_side.max(1);
    TradeKeyBand {
        asset_id,
        min_sell_price_bits: mid_bits.max(1),
        max_buy_price_bits: mid_bits.max(1),
        max_units_per_order: Some(per_order),
        max_units_per_day: per_order.saturating_mul(ORDERS_A_DAY),
        max_fee_bits_per_order: BOT_FEE_BITS,
        max_fee_bits_per_day: BOT_FEE_BITS.saturating_mul(u128::from(ORDERS_A_DAY)),
    }
}

/// The lowest and highest market price at which both of the bot's orders fit `band`: its sell
/// order is no lower than the band's sell limit and its buy order no higher than its buy limit.
/// `None` when no price fits both.
pub fn working_range(band: &TradeKeyBand, half_bps: u64) -> Option<(u128, u128)> {
    let h = u128::from(half_bps.min(9_999));
    // The ask is mid * (1 + h) rounded down: at least the sell limit once mid reaches this.
    let low = band
        .min_sell_price_bits
        .saturating_mul(10_000)
        .div_ceil(10_000 + h);
    // The bid is mid * (1 - h) rounded down: at most the buy limit up to this mid.
    let high = band
        .max_buy_price_bits
        .saturating_add(1)
        .saturating_mul(10_000)
        .saturating_sub(1)
        / (10_000 - h);
    let (low, high) = (low.max(1), high);
    let fits = |mid| fits_band(band, mid, half_bps).is_some();
    // Rounding at a tiny price can move an edge by a bit; the range shown is one the bot works in.
    let low = (low..=high.min(low.saturating_add(2))).find(|m| fits(*m))?;
    let high = (high.saturating_sub(2).max(low)..=high)
        .rev()
        .find(|m| fits(*m))?;
    Some((low, high))
}

/// The bot's two prices at market price `mid_bits`, when both fit `band`.
pub fn fits_band(band: &TradeKeyBand, mid_bits: u128, half_bps: u64) -> Option<(u128, u128)> {
    let (bid, ask) = quotes(mid_bits, half_bps);
    (bid <= band.max_buy_price_bits && ask >= band.min_sell_price_bits).then_some((bid, ask))
}

/// Whether one of the bot's orders fits its key's limits and what is left of today's caps:
/// the network's own rule (`check_trade_key_order_with_caps`), run here first so the bot never
/// sends an order the network would turn down. Returns the usage after the order.
pub fn check_order(
    band: &TradeKeyBand,
    usage: &TradeKeyUsage,
    is_sell: bool,
    units: u64,
    price_bits: u128,
    now_unix: u64,
) -> Result<TradeKeyUsage, TradeKeyOrderError> {
    check_trade_key_order_with_caps(
        band,
        usage,
        &band.asset_id,
        is_sell,
        units,
        price_bits,
        Amount::from_bits(BOT_FEE_BITS),
        now_unix,
    )
}

/// The limits part of the bot's form, as typed. Until the person types in it, it follows the
/// suggestion for the current price and the bot's settings, so the numbers they confirm are
/// the ones they saw (recognition over recall).
#[derive(Clone, Debug, Default)]
pub struct BotLimitsForm {
    /// Sell no lower than, XCR per unit.
    pub sell: String,
    /// Buy no higher than, XCR per unit.
    pub buy: String,
    /// Most units a day, bought and sold.
    pub units_day: String,
    /// The person has typed in a field: the suggestion no longer replaces it.
    pub edited: bool,
}

impl BotLimitsForm {
    /// Fills the fields with [`suggested_band`] while the person hasn't changed them. With no
    /// market price there is nothing to suggest, and the price fields are left for the person.
    pub fn follow_suggestion(&mut self, asset_id: Hash32, mid: Option<u128>, units_per_side: u64) {
        if self.edited {
            return;
        }
        match mid {
            Some(mid) => {
                let band = suggested_band(asset_id, mid, units_per_side);
                self.sell = crate::payments_tab::plain_price(band.min_sell_price_bits);
                self.buy = crate::payments_tab::plain_price(band.max_buy_price_bits);
                self.units_day = band.max_units_per_day.to_string();
            }
            None => {
                self.sell.clear();
                self.buy.clear();
                self.units_day = units_per_side
                    .max(1)
                    .saturating_mul(ORDERS_A_DAY)
                    .to_string();
            }
        }
    }

    /// The band these fields describe for a bot trading `asset_id` in orders of
    /// `units_per_side`, or what is missing, as the button's label. Each order is the bot's own
    /// size and pays the smallest fee, so those caps follow from the units a day.
    pub fn band(&self, asset_id: Hash32, units_per_side: u64) -> Result<TradeKeyBand, String> {
        let price = |s: &str| parse_decimal_xcr(s.trim()).map(Amount::bits);
        let min_sell_price_bits = price(&self.sell)
            .filter(|p| *p > 0)
            .ok_or("Enter the lowest sell price")?;
        let max_buy_price_bits = price(&self.buy).ok_or("Enter the highest buy price")?;
        let max_units_per_day = self
            .units_day
            .trim()
            .parse::<u64>()
            .ok()
            .filter(|u| *u > 0)
            .ok_or("Enter the most a day")?;
        let per_order = units_per_side.max(1);
        // Whole orders only: the day's units fit this many of the bot's orders.
        let orders_a_day = (max_units_per_day / per_order).max(1);
        let band = TradeKeyBand {
            asset_id,
            min_sell_price_bits,
            max_buy_price_bits,
            max_units_per_order: Some(per_order),
            max_units_per_day,
            max_fee_bits_per_order: BOT_FEE_BITS,
            max_fee_bits_per_day: BOT_FEE_BITS.saturating_mul(u128::from(orders_a_day)),
        };
        band.validate()
            .map_err(|e| String::from(crate::payments_tab::band_problem(e)))?;
        Ok(band)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SUN: Hash32 = Hash32([0x31; 32]);

    #[test]
    fn the_suggested_limits_hold_the_bots_first_orders_and_core_accepts_them() {
        // 0.75 XCR a unit, 0.75% each side, 5 units an order.
        let band = suggested_band(SUN, 750_000, 5);
        assert_eq!(band.validate(), Ok(()));
        assert_eq!(band.min_sell_price_bits, 750_000);
        assert_eq!(band.max_buy_price_bits, 750_000);
        assert_eq!(band.max_units_per_order, Some(5));
        assert_eq!(band.max_units_per_day, 100);
        assert_eq!(band.max_fee_bits_per_order, MIN_BASE_FEE_BITS);
        assert_eq!(band.max_fee_bits_per_day, 20 * MIN_BASE_FEE_BITS);
        let (bid, ask) = fits_band(&band, 750_000, 75).expect("today's price fits");
        assert_eq!((bid, ask), (744_375, 755_625));
        let usage = TradeKeyUsage::NONE;
        let now = 1_800_000_000;
        let after = check_order(&band, &usage, false, 5, bid, now).expect("its buy fits");
        assert!(check_order(&band, &after, true, 5, ask, now).is_ok());
    }

    #[test]
    fn the_working_range_is_where_both_orders_fit_and_no_further() {
        let band = suggested_band(SUN, 750_000, 5);
        let (low, high) = working_range(&band, 75).unwrap();
        assert!(low < 750_000 && 750_000 < high);
        // About 0.75% either way: the gap is all the room a buy limit at or below the sell
        // limit leaves.
        assert_eq!((low, high), (744_417, 755_668));
        assert!(fits_band(&band, low, 75).is_some());
        assert!(fits_band(&band, high, 75).is_some());
        assert!(fits_band(&band, low - 1, 75).is_none());
        assert!(fits_band(&band, high + 1, 75).is_none());
        // A wider gap leaves more room.
        let (wide_low, wide_high) = working_range(&band, 300).unwrap();
        assert!(wide_low < low && wide_high > high);
    }

    #[test]
    fn an_order_outside_the_limits_or_past_the_days_caps_is_refused_here_first() {
        let band = suggested_band(SUN, 1_000_000, 10);
        let now = 1_800_000_000;
        let none = TradeKeyUsage::NONE;
        assert!(matches!(
            check_order(&band, &none, true, 10, 999_999, now),
            Err(TradeKeyOrderError::SellBelowBand { .. })
        ));
        assert!(matches!(
            check_order(&band, &none, false, 10, 1_000_001, now),
            Err(TradeKeyOrderError::BuyAboveBand { .. })
        ));
        assert!(matches!(
            check_order(&band, &none, false, 11, 900_000, now),
            Err(TradeKeyOrderError::OrderTooLarge { .. })
        ));
        // Twenty orders use the day; the twenty-first waits for tomorrow.
        let mut usage = none;
        for _ in 0..20 {
            usage = check_order(&band, &usage, false, 10, 900_000, now).unwrap();
        }
        assert!(matches!(
            check_order(&band, &usage, false, 10, 900_000, now),
            Err(TradeKeyOrderError::DailyUnitsExceeded { .. })
        ));
        assert!(check_order(&band, &usage, false, 10, 900_000, now + 86_400).is_ok());
    }

    #[test]
    fn the_form_follows_the_market_until_the_person_types_and_says_what_is_missing() {
        let m = xcr_primitives::BITS_PER_CREDIT / 1_000_000;
        let mut f = BotLimitsForm::default();
        f.follow_suggestion(SUN, Some(750_000 * m), 5);
        assert_eq!((f.sell.as_str(), f.buy.as_str()), ("0.75", "0.75"));
        assert_eq!(f.units_day, "100");
        assert_eq!(f.band(SUN, 5).unwrap(), suggested_band(SUN, 750_000 * m, 5));
        f.follow_suggestion(SUN, Some(800_000 * m), 5);
        assert_eq!(f.sell, "0.8");

        f.edited = true;
        f.buy = String::from("0.9");
        f.follow_suggestion(SUN, Some(700_000 * m), 5);
        assert_eq!(f.sell, "0.8", "a typed value stays");
        assert_eq!(
            f.band(SUN, 5).unwrap_err(),
            "Buy price can't be above sell price"
        );

        f.buy = String::from("0.7");
        f.units_day = String::from("12");
        let band = f.band(SUN, 5).unwrap();
        assert_eq!(band.max_units_per_day, 12);
        // Two orders of 5 fit in 12 units a day, so the key may pay two orders' fees.
        assert_eq!(band.max_fee_bits_per_day, 2 * MIN_BASE_FEE_BITS);
        f.units_day = String::from("3");
        assert_eq!(
            f.band(SUN, 5).unwrap_err(),
            "One order can't be above the day's most"
        );
        f.units_day.clear();
        assert_eq!(f.band(SUN, 5).unwrap_err(), "Enter the most a day");
        f.sell = String::from("0");
        assert_eq!(f.band(SUN, 5).unwrap_err(), "Enter the lowest sell price");

        let mut empty = BotLimitsForm::default();
        empty.follow_suggestion(SUN, None, 5);
        assert_eq!(
            empty.band(SUN, 5).unwrap_err(),
            "Enter the lowest sell price"
        );
    }
}
