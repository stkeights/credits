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

//! The spread bot: its settings, its trading key's limits and its periodic orders.
//!
//! Its key is a trading key like any other (`trade_keys`): bound with the limits the person
//! confirms in the review, listed under Limited keys as "Spread bot", and revoked when the bot
//! stops. Every order is checked against those limits and the day's caps here, by the network's
//! own rule, before it is sent. When the market price leaves the range where both of the bot's
//! orders fit, the bot stops placing orders and says so: no price feed moves the limits, so
//! the person changes them or stops the bot (GETTING_STARTED, "Trade-only keys have limits you
//! set").

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use xcr_p2p::NodeRpcResponse;
use xcr_primitives::{Amount, MIN_BASE_FEE_BITS};
use xcr_sdk::{
    TRADE_KEY_DAY_SECS, TradeKeyBand, TradeKeyOrderError, TradeKeyUsage, ZeroizingSeed,
    format_utc_minute, parse_decimal_xcr,
};

use crate::exchange::{
    check_order, derive_trade_key_seed, fits_band, submit_proxy_dex_quote, trade_key_pubkey,
    working_range,
};

use super::command::UserCommand;
use super::dispatch::CommandCtx;
use super::snapshot::{SharedUiState, mutate_state, read_state, set_toast};
use super::trade_words::{
    BotKeyStep, BotOrderRefused, bot_key_refused, bot_order_refused, order_refused,
};
use super::worker::{Worker, now_secs};

/// The name the bot's key has in the list of trading keys under Limited keys.
const BOT_KEY_NAME: &str = "Spread bot";

const UNLOCK_FIRST: &str = "Unlock your wallet to set up or remove the bot's trading key.";

/// The bot's own key, from the wallet's seed: the same key every time this wallet starts it.
fn bot_key(seed: &[u8; 32]) -> ZeroizingSeed {
    ZeroizingSeed::new(derive_trade_key_seed(seed))
}

pub(super) fn handle_start_spread_bot(cmd: UserCommand, ctx: &CommandCtx<'_>) {
    let UserCommand::StartSpreadBot {
        half_spread_bps,
        units_per_side,
        max_xcr_str,
        band,
    } = cmd
    else {
        unreachable!("dispatched by command")
    };
    let state = ctx.state;
    let w = Worker::new(ctx);
    let Some(seed) = w.seed_quiet().map(ZeroizingSeed::new) else {
        return mutate_state(state, |st| set_toast(st, UNLOCK_FIRST, false));
    };
    let Some(max_budget) = parse_decimal_xcr(max_xcr_str.trim()).filter(|a| !a.is_zero()) else {
        return mutate_state(state, |st| {
            set_toast(
                st,
                "Enter a valid XCR budget above zero before starting the spread bot.",
                false,
            );
        });
    };
    let proxy = bot_key(seed.as_bytes());
    let pk = trade_key_pubkey(proxy.as_bytes());
    let step = if read_state(state).exchange.spread_bot.enabled {
        BotKeyStep::NewLimits
    } else {
        BotKeyStep::Start
    };
    if let Err(e) = w.bind_trade_key(seed.as_bytes(), BOT_KEY_NAME, &pk, &band) {
        if let Some(said) = e.said(|r| bot_key_refused(r, step)) {
            mutate_state(state, |st| set_toast(st, said, false));
        }
        return;
    }
    *ctx.bot_proxy_seed.lock().unwrap() = Some(proxy);
    mutate_state(state, |st| {
        let bot = &mut st.exchange.spread_bot;
        bot.enabled = true;
        bot.asset_id = Some(band.asset_id);
        bot.half_spread_bps = half_spread_bps.clamp(10, 2_000);
        bot.units_per_side = units_per_side.max(1);
        bot.max_xcr_budget = max_budget;
        bot.proxy_address_short = pk.to_address().short_hex();
        bot.band = Some(band);
        // Binding stores the key's limits with a fresh day on the network
        // (`handle_bind_trade_key`), so the count here starts again too.
        bot.usage = TradeKeyUsage::NONE;
        bot.stopped_at_price = None;
        // The node's receipt names the key's role for developers; the status says what the
        // bot does (DESIGN.md §6).
        bot.last_status = String::from(
            "On. It updates its buy and sell orders around the price about every 12 seconds, \
             inside the limits you set.",
        );
        let said = match step {
            BotKeyStep::NewLimits => "The bot's new limits are set. It places orders inside them.",
            _ => {
                "Spread bot started. Its key trades only inside the limits you set and never withdraws."
            }
        };
        set_toast(st, said, true);
    });
    run_spread_bot_tick(w.endpoint(), state, ctx.bot_proxy_seed);
}

pub(super) fn handle_stop_spread_bot(ctx: &CommandCtx<'_>) {
    let state = ctx.state;
    let w = Worker::new(ctx);
    let Some(seed) = w.seed_quiet().map(ZeroizingSeed::new) else {
        return mutate_state(state, |st| set_toast(st, UNLOCK_FIRST, false));
    };
    let pk = trade_key_pubkey(bot_key(seed.as_bytes()).as_bytes());
    match w.revoke_trade_key(seed.as_bytes(), &pk) {
        Ok(()) => {
            *ctx.bot_proxy_seed.lock().unwrap() = None;
            mutate_state(state, |st| {
                switch_off(
                    st,
                    "Stopped. Its trading key no longer works. Orders it placed stay on the book \
                     until they fill or you cancel them.",
                );
                set_toast(
                    st,
                    "Spread bot stopped. Its trading key no longer works.",
                    true,
                );
            });
        }
        Err(e) => {
            if let Some(said) = e.said(|r| bot_key_refused(r, BotKeyStep::Stop)) {
                mutate_state(state, |st| set_toast(st, said, false));
            }
        }
    }
}

fn switch_off(st: &mut super::snapshot::UiSnapshot, status: &str) {
    let bot = &mut st.exchange.spread_bot;
    bot.enabled = false;
    bot.proxy_address_short.clear();
    bot.band = None;
    bot.stopped_at_price = None;
    bot.last_status = String::from(status);
}

/// Why the bot stopped placing orders when the market price `mid` left its limits, with the
/// numbers, and what the person can do. No price feed moves the limits.
pub(crate) fn outside_limits_words(
    band: &TradeKeyBand,
    mid: u128,
    half_bps: u64,
    ticker: &str,
) -> String {
    let show = |b: u128| Amount::from_bits(b).format_display();
    let range = match working_range(band, half_bps) {
        Some((low, high)) => format!(
            "Its orders fit your limits while the price is between {} and {}. ",
            show(low),
            show(high)
        ),
        None => String::new(),
    };
    format!(
        "Stopped placing orders: {ticker} is now {}. {range}Change the limits or stop the bot; \
         nothing moves them for you. Orders it already placed stay on the book.",
        show(mid)
    )
}

/// What the bot says when today's caps are used up, and when it can place orders again.
pub(crate) fn day_used_words(band: &TradeKeyBand, usage: &TradeKeyUsage, ticker: &str) -> String {
    let next_day = (usage.day + 1).saturating_mul(TRADE_KEY_DAY_SECS);
    format!(
        "Waiting: it has used today's limit of {} {ticker}. It places orders again from {}.",
        xcr_primitives::group_thousands(u128::from(band.max_units_per_day)),
        format_utc_minute(next_day)
    )
}

/// What one order of the bot came to.
enum Placed {
    Yes(TradeKeyUsage),
    No,
    /// Today's caps are used up.
    DayUsed,
    /// The order doesn't fit the key's limits.
    Outside,
    /// The key no longer works.
    KeyGone,
    /// The network turned it down for another reason, in plain words.
    Refused(String),
}

#[allow(clippy::too_many_arguments)]
fn place(
    chain: &xcr_primitives::ChainDomain,
    node_addr: SocketAddr,
    proxy_seed: &ZeroizingSeed,
    owner: xcr_primitives::Address,
    band: &TradeKeyBand,
    usage: &TradeKeyUsage,
    is_sell: bool,
    units: u64,
    price_bits: u128,
    ticker: &str,
) -> Placed {
    let next = match check_order(band, usage, is_sell, units, price_bits, now_secs()) {
        Ok(next) => next,
        Err(
            TradeKeyOrderError::DailyUnitsExceeded { .. }
            | TradeKeyOrderError::DailyFeesExceeded { .. },
        ) => return Placed::DayUsed,
        Err(_) => return Placed::Outside,
    };
    match submit_proxy_dex_quote(
        chain,
        proxy_seed.as_bytes(),
        owner,
        band.asset_id,
        is_sell,
        units,
        price_bits,
        node_addr,
    ) {
        Ok(NodeRpcResponse::ContractReceipt { accepted: true, .. }) => Placed::Yes(next),
        Ok(NodeRpcResponse::ContractReceipt { message, .. }) => match bot_order_refused(&message) {
            BotOrderRefused::KeyGone => Placed::KeyGone,
            BotOrderRefused::OutsideLimits => Placed::Outside,
            BotOrderRefused::DayUsed => Placed::DayUsed,
            BotOrderRefused::Other => Placed::Refused(order_refused(&message, ticker)),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Placed::KeyGone,
        // Unreachable this time: the next round tries again.
        _ => Placed::No,
    }
}

pub(super) fn run_spread_bot_tick(
    node_addr: SocketAddr,
    state: &SharedUiState,
    bot_proxy_seed: &Arc<Mutex<Option<ZeroizingSeed>>>,
) {
    let Some(proxy_seed) = bot_proxy_seed
        .lock()
        .unwrap()
        .as_ref()
        .map(|z| ZeroizingSeed::new(*z.as_bytes()))
    else {
        return;
    };
    let snap = read_state(state);
    let bot = &snap.exchange.spread_bot;
    if !bot.enabled || bot.stopped_at_price.is_some() {
        return;
    }
    let Some(band) = bot.band else {
        return;
    };
    let asset_id = band.asset_id;
    let mid_opt = snap.exchange.mid_price_bits(&asset_id);
    let asset = snap.exchange.assets.iter().find(|a| a.asset_id == asset_id);
    let owned_units = asset.map_or(0, |a| a.owner_balance);
    let ticker = asset.map_or_else(|| String::from("the token"), |a| a.ticker.clone());
    let mine = |sell: bool| {
        snap.exchange.orders.iter().any(|o| {
            o.maker == snap.account_address
                && o.asset_id == asset_id
                && o.is_sell_asset == sell
                && o.remaining_units > 0
        })
    };
    let (has_bid, has_ask) = (mine(false), mine(true));
    let chain = snap.active_mode.chain_domain();
    let owner = snap.account_address;
    let avail_xcr = snap.available_wallet_balance();
    let half_bps = bot.half_spread_bps;
    let units = bot.units_per_side;
    let max_budget = bot.max_xcr_budget;
    let mut usage = bot.usage;
    drop(snap);

    let Some(mid_bits) = mid_opt.filter(|&m| m > 100) else {
        return;
    };
    // The market left the limits: stop rather than quote at prices the person didn't set.
    let Some((bid_price, ask_price)) = fits_band(&band, mid_bits, half_bps) else {
        let said = outside_limits_words(&band, mid_bits, half_bps, &ticker);
        return mutate_state(state, |st| {
            st.exchange.spread_bot.stopped_at_price = Some(mid_bits);
            st.exchange.spread_bot.last_status = said.clone();
            set_toast(st, said, false);
        });
    };

    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let mut outcomes = Vec::new();
    if !has_bid {
        let cost = Amount::from_bits(
            u128::from(units)
                .saturating_mul(bid_price)
                .saturating_add(fee.bits()),
        );
        if cost <= avail_xcr && cost <= max_budget {
            outcomes.push(place(
                &chain,
                node_addr,
                &proxy_seed,
                owner,
                &band,
                &usage,
                false,
                units,
                bid_price,
                &ticker,
            ));
            if let Some(Placed::Yes(next)) = outcomes.last() {
                usage = *next;
            }
        }
    }
    if !has_ask && owned_units >= units && avail_xcr >= fee {
        outcomes.push(place(
            &chain,
            node_addr,
            &proxy_seed,
            owner,
            &band,
            &usage,
            true,
            units,
            ask_price,
            &ticker,
        ));
    }

    let mut placed_now = 0u64;
    let mut status: Option<String> = None;
    let mut stop_at: Option<u128> = None;
    let mut key_gone = false;
    for o in outcomes {
        match o {
            Placed::Yes(next) => {
                usage = next;
                placed_now += 1;
            }
            Placed::No => {}
            Placed::DayUsed => status = Some(day_used_words(&band, &usage, &ticker)),
            Placed::Outside => {
                stop_at = Some(mid_bits);
                status = Some(outside_limits_words(&band, mid_bits, half_bps, &ticker));
            }
            Placed::KeyGone => key_gone = true,
            Placed::Refused(why) => status = Some(why),
        }
    }
    if key_gone {
        *bot_proxy_seed.lock().unwrap() = None;
        let said = "The bot's trading key no longer works, so the bot is off. It may have been \
                    revoked under Limited keys. Start the bot again to give it a new one.";
        return mutate_state(state, |st| {
            switch_off(st, said);
            set_toast(st, said, false);
        });
    }
    mutate_state(state, |st| {
        let bot = &mut st.exchange.spread_bot;
        bot.usage = usage;
        bot.quotes_placed = bot.quotes_placed.saturating_add(placed_now);
        if let Some(mid) = stop_at {
            bot.stopped_at_price = Some(mid);
        }
        if let Some(said) = status {
            if stop_at.is_some() {
                set_toast(st, said.clone(), false);
            }
            st.exchange.spread_bot.last_status = said;
        } else if placed_now > 0 {
            st.exchange.spread_bot.last_status = format!(
                "Quoting around {}: buying at {}, selling at {}.",
                Amount::from_bits(mid_bits).format_display(),
                Amount::from_bits(bid_price).format_display(),
                Amount::from_bits(ask_price).format_display()
            );
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_primitives::Hash32;

    fn band() -> TradeKeyBand {
        let m = xcr_primitives::BITS_PER_CREDIT / 1_000_000;
        TradeKeyBand {
            asset_id: Hash32([0x31; 32]),
            min_sell_price_bits: 750_000 * m,
            max_buy_price_bits: 750_000 * m,
            max_units_per_order: Some(5),
            max_units_per_day: 100,
            max_fee_bits_per_order: MIN_BASE_FEE_BITS,
            max_fee_bits_per_day: 20 * MIN_BASE_FEE_BITS,
        }
    }

    #[test]
    fn leaving_the_limits_is_said_with_the_numbers_and_what_to_do() {
        let m = xcr_primitives::BITS_PER_CREDIT / 1_000_000;
        let said = outside_limits_words(&band(), 800_000 * m, 75, "SUN");
        assert!(
            said.starts_with("Stopped placing orders: SUN is now 0.80 XCR. Its orders fit your limits while the price is between 0.744416")
                && said.ends_with("Change the limits or stop the bot; nothing moves them for you. Orders it already placed stay on the book."),
            "{said}"
        );
        let usage = TradeKeyUsage {
            day: 20_000,
            units: 100,
            fee_bits: 200,
        };
        assert_eq!(
            day_used_words(&band(), &usage, "SUN"),
            "Waiting: it has used today's limit of 100 SUN. It places orders again from \
             2024-10-05 00:00 UTC."
        );
        for s in [said, day_used_words(&band(), &usage, "SUN")] {
            assert!(!s.contains('\u{2014}'), "no em-dash in {s:?}");
            for word in ["band", "bps", "bits", "trade-only", "RestrictedKey"] {
                assert!(!s.contains(word), "{s:?} says {word:?}");
            }
        }
    }
}
