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

//! Trading: swaps, limit orders, pool liquidity and launching an asset.

use std::net::SocketAddr;

use xcr_p2p::NodeRpcResponse;
use xcr_primitives::{Address, Amount, Hash32, MIN_BASE_FEE_BITS};
use xcr_sdk::parse_decimal_xcr;
use xcr_wallet::{
    cli_best_price_swap_with_seed, cli_cancel_order_with_seed, cli_issue_token_with_seed,
    cli_place_order_with_seed, cli_pool_liquidity_with_seed,
};

use crate::exchange::{fetch_exchange_network_data_pooled, random_salt16};

use super::command::UserCommand;
use super::dispatch::CommandCtx;
use super::fallback_rpc_endpoint;
use super::rpc_pool::PollerRpcPool;
use super::snapshot::{SharedUiState, mutate_state, read_state, set_toast};
use super::trade_words::{
    cancel_refused, order_cancelled, order_placed, order_refused, swap_done_words, swap_refused,
};
use super::worker::network_error;

pub(super) fn handle_execute_best_price_swap(cmd: UserCommand, ctx: &CommandCtx<'_>) {
    let CommandCtx {
        state,
        unlocked_seed,
        ..
    } = *ctx;
    let UserCommand::ExecuteBestPriceSwap {
        asset_id,
        ticker,
        is_buy_asset,
        amount_in_bits_or_units,
        min_out_units_or_bits,
    } = cmd
    else {
        unreachable!("dispatched by command")
    };
    {
        let Some(seed) = unlocked_seed
            .lock()
            .unwrap()
            .as_ref()
            .map(|z| *z.as_bytes())
        else {
            mutate_state(state, |st| set_toast(st, "Unlock wallet first.", false));
            return;
        };
        let snap = read_state(state);
        if is_buy_asset {
            let need = Amount::from_bits(amount_in_bits_or_units.saturating_add(MIN_BASE_FEE_BITS));
            if need > snap.available_wallet_balance() {
                mutate_state(state, |st| {
                    set_toast(
                        st,
                        "That's more than your available balance. XCR in the Safety Vault can't be used to trade.",
                        false,
                    );
                });
                return;
            }
        }
        let addr = snap.account_address;
        let mode = snap.active_mode;
        let ep = ctx.wallet_rpc_endpoint(mode);
        let salt = random_salt16("XCR.DESKTOP.SWAP.V1");
        let res = cli_best_price_swap_with_seed(
            &seed,
            &asset_id.to_hex(),
            is_buy_asset,
            amount_in_bits_or_units,
            min_out_units_or_bits,
            salt,
            ep,
        );
        match res {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted: true,
                message,
                ..
            }) => {
                let done = swap_done_words(&message, is_buy_asset, &ticker);
                mutate_state(state, |st| set_toast(st, done, true));
                refresh_exchange_snapshot(addr, ep, fallback_rpc_endpoint(mode), state, None);
            }
            Ok(NodeRpcResponse::ContractReceipt { message, .. }) => {
                let said = swap_refused(&message, &ticker);
                mutate_state(state, |st| set_toast(st, said, false));
            }
            Err(e) => mutate_state(state, |st| set_toast(st, network_error(&e), false)),
            _ => {}
        }
    }
}

pub(super) fn handle_place_limit_order(cmd: UserCommand, ctx: &CommandCtx<'_>) {
    let CommandCtx {
        state,
        unlocked_seed,
        ..
    } = *ctx;
    let UserCommand::PlaceLimitOrder {
        asset_id,
        ticker,
        is_sell_asset,
        units,
        price_bits_per_unit,
        immediate_or_cancel,
    } = cmd
    else {
        unreachable!("dispatched by command")
    };
    {
        let Some(seed) = unlocked_seed
            .lock()
            .unwrap()
            .as_ref()
            .map(|z| *z.as_bytes())
        else {
            mutate_state(state, |st| set_toast(st, "Unlock wallet first.", false));
            return;
        };
        if units == 0 || price_bits_per_unit == 0 {
            mutate_state(state, |st| {
                set_toast(st, "Enter positive units and limit price.", false);
            });
            return;
        }
        let snap = read_state(state);
        if !is_sell_asset {
            let need = Amount::from_bits(
                u128::from(units)
                    .saturating_mul(price_bits_per_unit)
                    .saturating_add(MIN_BASE_FEE_BITS),
            );
            if need > snap.available_wallet_balance() {
                mutate_state(state, |st| {
                    set_toast(
                        st,
                        "That buy order is more than your available balance. XCR in the Safety Vault can't be used to trade.",
                        false,
                    );
                });
                return;
            }
        }
        let addr = snap.account_address;
        let mode = snap.active_mode;
        let ep = ctx.wallet_rpc_endpoint(mode);
        let salt = random_salt16("XCR.DESKTOP.ORDER.V1");
        let res = cli_place_order_with_seed(
            &seed,
            &asset_id.to_hex(),
            is_sell_asset,
            units,
            price_bits_per_unit,
            immediate_or_cancel,
            salt,
            ep,
        );
        match res {
            Ok(NodeRpcResponse::ContractReceipt { accepted: true, .. }) => {
                let done = order_placed(
                    is_sell_asset,
                    units,
                    price_bits_per_unit,
                    &ticker,
                    immediate_or_cancel,
                );
                mutate_state(state, |st| set_toast(st, done, true));
                refresh_exchange_snapshot(addr, ep, fallback_rpc_endpoint(mode), state, None);
            }
            Ok(NodeRpcResponse::ContractReceipt { message, .. }) => {
                let said = order_refused(&message, &ticker);
                mutate_state(state, |st| set_toast(st, said, false));
            }
            Err(e) => mutate_state(state, |st| set_toast(st, network_error(&e), false)),
            _ => {}
        }
    }
}

pub(super) fn handle_cancel_limit_order(cmd: UserCommand, ctx: &CommandCtx<'_>) {
    let CommandCtx {
        state,
        unlocked_seed,
        ..
    } = *ctx;
    let UserCommand::CancelLimitOrder { order_id } = cmd else {
        unreachable!("dispatched by command")
    };
    {
        let Some(seed) = unlocked_seed
            .lock()
            .unwrap()
            .as_ref()
            .map(|z| *z.as_bytes())
        else {
            mutate_state(state, |st| set_toast(st, "Unlock wallet first.", false));
            return;
        };
        let snap = read_state(state);
        let addr = snap.account_address;
        let mode = snap.active_mode;
        let ep = ctx.wallet_rpc_endpoint(mode);
        let res = cli_cancel_order_with_seed(&seed, &order_id.to_hex(), ep);
        match res {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted: true,
                message,
                ..
            }) => {
                let done = order_cancelled(&message);
                mutate_state(state, |st| set_toast(st, done, true));
                refresh_exchange_snapshot(addr, ep, fallback_rpc_endpoint(mode), state, None);
            }
            Ok(NodeRpcResponse::ContractReceipt { message, .. }) => {
                let said = cancel_refused(&message);
                mutate_state(state, |st| set_toast(st, said, false));
            }
            Err(e) => mutate_state(state, |st| set_toast(st, network_error(&e), false)),
            _ => {}
        }
    }
}

pub(super) fn handle_modify_pool_liquidity(cmd: UserCommand, ctx: &CommandCtx<'_>) {
    let CommandCtx {
        state,
        unlocked_seed,
        ..
    } = *ctx;
    let UserCommand::ModifyPoolLiquidity {
        asset_id,
        ticker,
        is_remove,
        xcr_amount_str,
        units_or_lp_str,
    } = cmd
    else {
        unreachable!("dispatched by command")
    };
    {
        let Some(seed) = unlocked_seed
            .lock()
            .unwrap()
            .as_ref()
            .map(|z| *z.as_bytes())
        else {
            mutate_state(state, |st| set_toast(st, "Unlock wallet first.", false));
            return;
        };
        let snap = read_state(state);
        let xcr_amt = if is_remove {
            Amount::ZERO
        } else {
            let Some(a) = parse_decimal_xcr(&xcr_amount_str) else {
                mutate_state(state, |st| set_toast(st, "Invalid XCR amount.", false));
                return;
            };
            if a.saturating_add(Amount::from_bits(MIN_BASE_FEE_BITS))
                > snap.available_wallet_balance()
            {
                mutate_state(state, |st| {
                    set_toast(
                        st,
                        "That's more than your available balance. XCR in the Safety Vault can't be used to trade.",
                        false,
                    );
                });
                return;
            }
            a
        };
        let Ok(units_or_lp) = units_or_lp_str.trim().parse::<u64>() else {
            mutate_state(state, |st| {
                set_toast(st, "Enter a whole number of shares.", false);
            });
            return;
        };
        let addr = snap.account_address;
        let mode = snap.active_mode;
        let ep = ctx.wallet_rpc_endpoint(mode);
        let salt = random_salt16("XCR.DESKTOP.POOL_LP.V1");
        let res = cli_pool_liquidity_with_seed(
            &seed,
            is_remove,
            &asset_id.to_hex(),
            xcr_amt,
            units_or_lp,
            salt,
            ep,
        );
        match res {
            Ok(NodeRpcResponse::ContractReceipt { accepted: true, .. }) => {
                let done = if is_remove {
                    format!(
                        "Took {} pool shares out of the {ticker} pool. Your part of both sides is back in your wallet.",
                        xcr_primitives::group_thousands(u128::from(units_or_lp))
                    )
                } else {
                    format!(
                        "Put {} and {} {ticker} into the {ticker} pool.",
                        xcr_amt.format_display(),
                        xcr_primitives::group_thousands(u128::from(units_or_lp))
                    )
                };
                mutate_state(state, |st| set_toast(st, done, true));
                refresh_exchange_snapshot(addr, ep, fallback_rpc_endpoint(mode), state, None);
            }
            Ok(NodeRpcResponse::ContractReceipt { message, .. }) => {
                mutate_state(state, |st| set_toast(st, message, false));
            }
            Err(e) => mutate_state(state, |st| set_toast(st, format!("{e}"), false)),
            _ => {}
        }
    }
}

pub(super) fn handle_launch_asset_and_optional_pool(cmd: UserCommand, ctx: &CommandCtx<'_>) {
    let CommandCtx {
        state,
        unlocked_seed,
        ..
    } = *ctx;
    let UserCommand::LaunchAssetAndOptionalPool {
        ticker,
        total_supply,
        pool_xcr_str,
        pool_units,
    } = cmd
    else {
        unreachable!("dispatched by command")
    };
    {
        let Some(seed) = unlocked_seed
            .lock()
            .unwrap()
            .as_ref()
            .map(|z| *z.as_bytes())
        else {
            mutate_state(state, |st| set_toast(st, "Unlock wallet first.", false));
            return;
        };
        let pool_xcr = parse_decimal_xcr(&pool_xcr_str).unwrap_or(Amount::ZERO);
        let snap = read_state(state);
        let need = pool_xcr.saturating_add(Amount::from_bits(MIN_BASE_FEE_BITS * 2));
        if need > snap.available_wallet_balance() {
            mutate_state(state, |st| {
                set_toast(
                    st,
                    "That's more XCR than your available balance. Enter less, or 0.",
                    false,
                );
            });
            return;
        }
        let addr = snap.account_address;
        let mode = snap.active_mode;
        let ep = ctx.wallet_rpc_endpoint(mode);
        let mint_salt = random_salt16("XCR.DESKTOP.TOKEN_ISSUE.V1");
        let mint_res = cli_issue_token_with_seed(&seed, &ticker, total_supply, mint_salt, ep);
        match mint_res {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id: minted_asset_id,
                ..
            }) => {
                let supply = xcr_primitives::group_thousands(u128::from(total_supply));
                let mut final_msg = format!("Made {supply} {ticker}. They're all in your wallet.");
                let mut toast_ok = true;
                if !pool_xcr.is_zero() && pool_units > 0 && pool_units <= total_supply {
                    let lp_salt = random_salt16("XCR.DESKTOP.INIT_POOL.V1");
                    match cli_pool_liquidity_with_seed(
                        &seed,
                        false,
                        &minted_asset_id.to_hex(),
                        pool_xcr,
                        pool_units,
                        lp_salt,
                        ep,
                    ) {
                        Ok(NodeRpcResponse::ContractReceipt { accepted: true, .. }) => {
                            final_msg = format!(
                                "Made {supply} {ticker} and opened its pool with {} and {} {ticker}.",
                                pool_xcr.format_display(),
                                xcr_primitives::group_thousands(u128::from(pool_units))
                            );
                        }
                        Ok(NodeRpcResponse::ContractReceipt { message, .. })
                        | Ok(NodeRpcResponse::Error(message)) => {
                            toast_ok = false;
                            final_msg = format!(
                                "Made {supply} {ticker}, but opening its pool failed: {message}"
                            );
                        }
                        Ok(other) => {
                            toast_ok = false;
                            final_msg = format!(
                                "Made {supply} {ticker}, but opening its pool returned an unexpected reply: {other:?}"
                            );
                        }
                        Err(e) => {
                            toast_ok = false;
                            final_msg =
                                format!("Made {supply} {ticker}, but opening its pool failed: {e}");
                        }
                    }
                }
                mutate_state(state, |st| {
                    st.exchange.selected_asset = Some(minted_asset_id);
                    set_toast(st, final_msg, toast_ok);
                });
                refresh_exchange_snapshot(addr, ep, fallback_rpc_endpoint(mode), state, None);
            }
            Ok(NodeRpcResponse::ContractReceipt { message, .. }) => {
                mutate_state(state, |st| set_toast(st, message, false));
            }
            Err(e) => {
                mutate_state(state, |st| set_toast(st, format!("{e}"), false));
            }
            _ => {}
        }
    }
}

pub(super) fn refresh_exchange_snapshot(
    owner: Address,
    primary: SocketAddr,
    fallback: SocketAddr,
    state: &SharedUiState,
    pool: Option<&mut PollerRpcPool>,
) {
    if let Some((assets, pools, orders, price_feeds)) =
        fetch_exchange_network_data_pooled(owner, primary, fallback, pool)
    {
        mutate_state(state, |st| {
            if st.exchange.selected_asset.is_none()
                && let Some(first) = assets.first()
            {
                st.exchange.selected_asset = Some(first.asset_id);
            }
            st.exchange.assets = assets;
            st.exchange.pools = pools;
            st.exchange.orders = orders;
            st.exchange.price_feeds = price_feeds;
            st.exchange.rebuild_derived_caches();
        });
    }
}

pub(super) fn handle_select_exchange_asset(asset_id: Hash32, ctx: &CommandCtx<'_>) {
    mutate_state(ctx.state, |st| st.exchange.selected_asset = Some(asset_id));
}

pub(super) fn handle_refresh_exchange_now(ctx: &CommandCtx<'_>) {
    let snap = read_state(ctx.state);
    let primary = ctx.wallet_rpc_endpoint(snap.active_mode);
    let fallback = fallback_rpc_endpoint(snap.active_mode);
    refresh_exchange_snapshot(snap.account_address, primary, fallback, ctx.state, None);
}
