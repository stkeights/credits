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

use xcr_cli::{
    cli_best_price_swap_with_seed, cli_cancel_order_with_seed, cli_issue_token_with_seed,
    cli_place_order_with_seed, cli_pool_liquidity_with_seed,
};
use xcr_net::NodeRpcResponse;
use xcr_sdk::parse_decimal_xcr;
use xcr_types::{Address, Amount, Hash32, MIN_BASE_FEE_BITS};

use crate::exchange::{fetch_exchange_network_data_pooled, random_salt16};

use super::command::UserCommand;
use super::dispatch::CommandCtx;
use super::fallback_rpc_endpoint;
use super::rpc_pool::PollerRpcPool;
use super::snapshot::{SharedUiState, mutate_state, read_state, set_toast};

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
        let addr = snap.pocket_address;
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
                mutate_state(state, |st| {
                    set_toast(st, format!("Swap {ticker}: {message}"), false);
                });
            }
            Err(e) => mutate_state(state, |st| set_toast(st, format!("{e}"), false)),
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
                units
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
        let addr = snap.pocket_address;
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
                let order = format!(
                    "{} {} {ticker} at {} each.",
                    if is_sell_asset { "sell" } else { "buy" },
                    xcr_types::group_thousands(units),
                    Amount::from_bits(price_bits_per_unit).format_display(),
                );
                let done = if immediate_or_cancel {
                    format!("Order sent: {order} Whatever didn't fill at once was cancelled.")
                } else {
                    format!(
                        "Order placed: {order} It waits on the book until it fills or you cancel it."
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
        let addr = snap.pocket_address;
        let mode = snap.active_mode;
        let ep = ctx.wallet_rpc_endpoint(mode);
        let res = cli_cancel_order_with_seed(&seed, &order_id.to_hex(), ep);
        match res {
            Ok(NodeRpcResponse::ContractReceipt { accepted: true, .. }) => {
                mutate_state(state, |st| {
                    set_toast(
                        st,
                        "Order cancelled. What it was holding is back in your wallet.",
                        true,
                    );
                });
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
        let addr = snap.pocket_address;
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
                        "Took {} pool shares out of the XCR / {ticker} pool. Your part of both sides is back in your wallet.",
                        xcr_types::group_thousands(units_or_lp)
                    )
                } else {
                    format!(
                        "Put {} and {} {ticker} into the XCR / {ticker} pool.",
                        xcr_amt.format_display(),
                        xcr_types::group_thousands(units_or_lp)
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
        let addr = snap.pocket_address;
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
                let supply = xcr_types::group_thousands(total_supply);
                let mut final_msg = format!("Made {supply} {ticker}. They're all in your wallet.");
                if !pool_xcr.is_zero() && pool_units > 0 && pool_units <= total_supply {
                    let lp_salt = random_salt16("XCR.DESKTOP.INIT_POOL.V1");
                    if let Ok(NodeRpcResponse::ContractReceipt { accepted: true, .. }) =
                        cli_pool_liquidity_with_seed(
                            &seed,
                            false,
                            &minted_asset_id.to_hex(),
                            pool_xcr,
                            pool_units,
                            lp_salt,
                            ep,
                        )
                    {
                        final_msg = format!(
                            "Made {supply} {ticker} and opened its pool with {} and {} {ticker}.",
                            pool_xcr.format_display(),
                            xcr_types::group_thousands(pool_units)
                        );
                    }
                }
                mutate_state(state, |st| {
                    st.exchange.selected_asset = Some(minted_asset_id);
                    set_toast(st, final_msg, true);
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
    refresh_exchange_snapshot(snap.pocket_address, primary, fallback, ctx.state, None);
}

/// A filled swap in plain words, from the node's receipt: "Swapped 100.00 XCR for 196 USDX" or
/// "Swapped 196 USDX for 100.00 XCR", amounts as the rest of the app shows them. The receipt
/// names the route ("via pool", "order book offered …"), which is the network's business, not
/// the person's (`docs/DESIGN.md` §1.5). A receipt this app can't read still says the swap
/// happened, without figures it would have to guess.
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
            let token = format!("{} {ticker}", xcr_types::group_thousands(units));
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

#[cfg(test)]
mod tests {
    use super::swap_done_words;

    /// The four receipts `xcr-node`'s best-price swap writes (pools_and_onboarding/
    /// best_price_swap.rs), read into the words the activity feed signs.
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
            swap_done_words("something new", true, "USDX"),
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
}
