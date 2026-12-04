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

//! The spread bot: its settings and its periodic quotes.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use xcr_net::NodeRpcResponse;
use xcr_sdk::{ZeroizingSeed, parse_decimal_xcr};
use xcr_types::{Amount, MIN_BASE_FEE_BITS};

use crate::exchange::{bind_or_revoke_trade_key, derive_trade_key_seed, submit_proxy_dex_quote};

use super::command::UserCommand;
use super::dispatch::CommandCtx;
use super::snapshot::{SharedUiState, mutate_state, read_state, set_toast};
use super::trade_words::bot_key_refused;
use super::worker::network_error;

pub(super) fn handle_configure_spread_bot(cmd: UserCommand, ctx: &CommandCtx<'_>) {
    let CommandCtx {
        state,
        unlocked_seed,
        bot_proxy_seed,
        ..
    } = *ctx;
    let UserCommand::ConfigureSpreadBot {
        enable,
        asset_id,
        half_spread_bps,
        units_per_side,
        max_xcr_str,
    } = cmd
    else {
        unreachable!("dispatched by command")
    };
    {
        let Some(seed) = unlocked_seed
            .lock()
            .unwrap()
            .as_ref()
            .map(|z| ZeroizingSeed::new(*z.as_bytes()))
        else {
            mutate_state(state, |st| {
                set_toast(
                    st,
                    "Unlock your wallet to set up or remove the bot's trading key.",
                    false,
                );
            });
            return;
        };
        let max_budget =
            parse_decimal_xcr(&max_xcr_str).unwrap_or_else(|| Amount::from_credits(20).unwrap());
        let ep = ctx.wallet_rpc_endpoint(read_state(state).active_mode);

        match bind_or_revoke_trade_key(seed.as_bytes(), enable, ep) {
            Ok((proxy_pk, NodeRpcResponse::ContractReceipt { accepted: true, .. })) => {
                if enable {
                    let p_seed = ZeroizingSeed::new(derive_trade_key_seed(seed.as_bytes()));
                    *bot_proxy_seed.lock().unwrap() = Some(p_seed);
                    let short_proxy = proxy_pk.to_address().short_hex();
                    mutate_state(state, |st| {
                        st.exchange.spread_bot.enabled = true;
                        st.exchange.spread_bot.asset_id = Some(asset_id);
                        st.exchange.spread_bot.half_spread_bps = half_spread_bps.clamp(10, 2_000);
                        st.exchange.spread_bot.units_per_side = units_per_side.max(1);
                        st.exchange.spread_bot.max_xcr_budget = max_budget;
                        st.exchange.spread_bot.proxy_address_short = short_proxy;
                        // The node's receipt names the key's role for developers; the
                        // status says what the bot does (DESIGN.md §6).
                        st.exchange.spread_bot.last_status = String::from(
                            "On. It updates its buy and sell orders around the price about every 12 seconds.",
                        );
                        set_toast(
                            st,
                            "Spread bot started. Its key can trade but never withdraw.",
                            true,
                        );
                    });
                } else {
                    *bot_proxy_seed.lock().unwrap() = None;
                    mutate_state(state, |st| {
                        st.exchange.spread_bot.enabled = false;
                        st.exchange.spread_bot.proxy_address_short.clear();
                        st.exchange.spread_bot.last_status =
                            String::from("Stopped. Its trading key no longer works.");
                        set_toast(
                            st,
                            "Spread bot stopped. Its trading key no longer works.",
                            true,
                        );
                    });
                }
                if enable {
                    run_spread_bot_tick(ep, state, bot_proxy_seed);
                }
            }
            Ok((_, NodeRpcResponse::ContractReceipt { message, .. })) => {
                let said = bot_key_refused(&message, enable);
                mutate_state(state, |st| set_toast(st, said, false));
            }
            Err(e) => mutate_state(state, |st| set_toast(st, network_error(&e), false)),
            _ => {}
        }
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
    if !snap.exchange.spread_bot.enabled {
        return;
    }
    let Some(asset_id) = snap.exchange.spread_bot.asset_id else {
        return;
    };
    let mid_opt = snap.exchange.mid_price_bits(&asset_id);
    let owned_units = snap
        .exchange
        .assets
        .iter()
        .find(|a| a.asset_id == asset_id)
        .map(|a| a.owner_balance)
        .unwrap_or(0);
    let has_bid = snap.exchange.orders.iter().any(|o| {
        o.maker == snap.pocket_address
            && o.asset_id == asset_id
            && !o.is_sell_asset
            && o.remaining_units > 0
    });
    let has_ask = snap.exchange.orders.iter().any(|o| {
        o.maker == snap.pocket_address
            && o.asset_id == asset_id
            && o.is_sell_asset
            && o.remaining_units > 0
    });
    let owner = snap.pocket_address;
    let avail_xcr = snap.available_wallet_balance();
    let half_bps = snap.exchange.spread_bot.half_spread_bps;
    let units = snap.exchange.spread_bot.units_per_side;
    let max_budget = snap.exchange.spread_bot.max_xcr_budget;
    drop(snap);

    let Some(mid_bits) = mid_opt.filter(|&m| m > 100) else {
        return;
    };
    let bid_price =
        ((mid_bits as u128 * (10_000u128.saturating_sub(half_bps as u128))) / 10_000).max(1) as u64;
    let ask_price =
        (((mid_bits as u128 * (10_000u128 + half_bps as u128)) / 10_000) as u64).max(bid_price + 1);

    let mut placed_now = 0u64;
    if !has_bid {
        let cost = Amount::from_bits(
            units
                .saturating_mul(bid_price)
                .saturating_add(MIN_BASE_FEE_BITS),
        );
        if cost <= avail_xcr
            && cost <= max_budget
            && let Ok(NodeRpcResponse::ContractReceipt { accepted: true, .. }) =
                submit_proxy_dex_quote(
                    proxy_seed.as_bytes(),
                    owner,
                    asset_id,
                    false,
                    units,
                    bid_price,
                    node_addr,
                )
        {
            placed_now += 1;
        }
    }

    if !has_ask
        && owned_units >= units
        && avail_xcr >= Amount::from_bits(MIN_BASE_FEE_BITS)
        && let Ok(NodeRpcResponse::ContractReceipt { accepted: true, .. }) = submit_proxy_dex_quote(
            proxy_seed.as_bytes(),
            owner,
            asset_id,
            true,
            units,
            ask_price,
            node_addr,
        )
    {
        placed_now += 1;
    }

    if placed_now > 0 {
        mutate_state(state, |st| {
            st.exchange.spread_bot.quotes_placed = st
                .exchange
                .spread_bot
                .quotes_placed
                .saturating_add(placed_now);
            st.exchange.spread_bot.last_status = format!(
                "Quoting around {}: buying at {}, selling at {}",
                Amount::from_bits(mid_bits).format_display(),
                Amount::from_bits(bid_price).format_display(),
                Amount::from_bits(ask_price).format_display()
            );
        });
    }
}
