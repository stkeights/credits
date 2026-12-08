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

//! Cross-chain swaps: offers, HTLC locks, claims and refunds, and the swaps snapshot.

use std::fmt::Display;
use std::net::SocketAddr;
use std::sync::Arc;
use std::thread;

use xcr_p2p::NodeRpcResponse;
use xcr_primitives::{Address, Amount, Hash32, MIN_BASE_FEE_BITS};
use xcr_sdk::parse_decimal_xcr;
use xcr_wallet::atomic_swaps::{
    claim_htlc, claimable_htlcs, lock_htlc, post_cross_chain_offer, refund_htlc,
};
use xcr_wallet::cli_htlc_claim;
use xcr_wallet::fiat_escrow::SwapBoard;

use crate::atomic_swap::probe_bitcoin_p2wsh_utxo;

use super::command::UserCommand;
use super::dispatch::CommandCtx;
use super::fallback_rpc_endpoint;
use super::rpc_pool::{PollerRpcPool, rpc_call_prefer_primary_pooled};
use super::snapshot::{SharedUiState, UiSnapshot, mutate_state, read_state, set_toast};

pub(super) fn handle_post_cross_chain_offer(cmd: UserCommand, ctx: &CommandCtx<'_>) {
    let CommandCtx {
        state,
        unlocked_seed,
        ..
    } = *ctx;
    let app_dir = &ctx.data_dir();
    let UserCommand::PostCrossChainOffer {
        counter_asset,
        counter_amount,
        xcr_amount_str,
        timelock_secs,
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
        let Some(xcr_amt) = parse_decimal_xcr(&xcr_amount_str) else {
            mutate_state(state, |st| set_toast(st, "Invalid XCR amount.", false));
            return;
        };
        let mode = read_state(state).active_mode;
        let ep = ctx.wallet_rpc_endpoint(mode);
        let (secret, res) = post_cross_chain_offer(
            app_dir,
            &seed,
            xcr_amt,
            &counter_asset,
            &counter_amount,
            timelock_secs,
            ep,
        );
        let addr = mutate_state(state, |st| {
            st.atomic_swaps.local_secrets.push(secret);
            st.account_address
        });
        match res {
            Ok(NodeRpcResponse::ContractReceipt { accepted: true, .. }) => {
                mutate_state(state, |st| {
                    set_toast(
                        st,
                        format!(
                            "Swap offered: your {} for {counter_amount} {counter_asset}.",
                            xcr_amt.format_display()
                        ),
                        true,
                    );
                });
                refresh_swaps_and_fiat_snapshot(addr, ep, fallback_rpc_endpoint(mode), state, None);
            }
            Ok(other) => {
                mutate_state(state, |st| {
                    set_toast(st, format!("Offer reply: {other:?}"), false);
                });
            }
            Err(e) => mutate_state(state, |st| set_toast(st, format!("{e}"), false)),
        }
    }
}

pub(super) fn handle_lock_cross_chain_htlc(cmd: UserCommand, ctx: &CommandCtx<'_>) {
    let CommandCtx {
        state,
        unlocked_seed,
        ..
    } = *ctx;
    let UserCommand::LockCrossChainHtlc {
        recipient,
        xcr_amount_str,
        hashlock,
        timelock_secs,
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
        let Some(xcr_amt) = parse_decimal_xcr(&xcr_amount_str) else {
            mutate_state(state, |st| set_toast(st, "Invalid XCR amount.", false));
            return;
        };
        let snap = read_state(state);
        if xcr_amt.saturating_add(Amount::from_bits(MIN_BASE_FEE_BITS))
            > snap.available_wallet_balance()
        {
            mutate_state(state, |st| {
                set_toast(
                    st,
                    "That's more than your available balance. XCR in the Safety Vault can't be locked in a swap.",
                    false,
                );
            });
            return;
        }
        let addr = snap.account_address;
        let mode = snap.active_mode;
        let ep = ctx.wallet_rpc_endpoint(mode);
        let res = lock_htlc(&seed, &recipient, xcr_amt, hashlock, timelock_secs, ep);
        match res {
            Ok(NodeRpcResponse::ContractReceipt { accepted: true, .. }) => {
                let done = format!(
                    "Locked {} for the swap. The other side gets it when they claim it with the secret; if they don't, you can take it back once the time limit passes.",
                    xcr_amt.format_display()
                );
                mutate_state(state, |st| set_toast(st, done, true));
                refresh_swaps_and_fiat_snapshot(addr, ep, fallback_rpc_endpoint(mode), state, None);
            }
            Ok(NodeRpcResponse::ContractReceipt { message, .. }) => {
                mutate_state(state, |st| set_toast(st, message, false));
            }
            Err(e) => mutate_state(state, |st| set_toast(st, format!("{e}"), false)),
            _ => {}
        }
    }
}

pub(super) fn handle_claim_cross_chain_htlc(
    escrow_hex: &str,
    preimage_hex: &str,
    ctx: &CommandCtx<'_>,
) {
    let snap = read_state(ctx.state);
    let ep = ctx.wallet_rpc_endpoint(snap.active_mode);
    let res = cli_htlc_claim(escrow_hex.trim(), preimage_hex.trim(), ep);
    show_htlc_receipt(res, "Claimed the swap's XCR.", &snap, ep, ctx.state);
}

pub(super) fn handle_refund_cross_chain_htlc(escrow_id: Hash32, ctx: &CommandCtx<'_>) {
    let snap = read_state(ctx.state);
    let ep = ctx.wallet_rpc_endpoint(snap.active_mode);
    let res = refund_htlc(escrow_id, ep);
    show_htlc_receipt(
        res,
        "Refunded: the XCR you locked is back in your wallet.",
        &snap,
        ep,
        ctx.state,
    );
}

/// Toasts the node's answer to a claim or refund sent to `ep`, and refreshes the swaps board
/// when it was accepted: `done` in plain words, or the node's reason when it refused. `snap` is
/// the wallet as it was when the request went out.
fn show_htlc_receipt<E: Display>(
    res: Result<NodeRpcResponse, E>,
    done: &str,
    snap: &UiSnapshot,
    ep: SocketAddr,
    state: &SharedUiState,
) {
    match res {
        Ok(NodeRpcResponse::ContractReceipt { accepted: true, .. }) => {
            mutate_state(state, |st| set_toast(st, done, true));
            refresh_swaps_and_fiat_snapshot(
                snap.account_address,
                ep,
                fallback_rpc_endpoint(snap.active_mode),
                state,
                None,
            );
        }
        Ok(NodeRpcResponse::ContractReceipt { message, .. }) => {
            mutate_state(state, |st| set_toast(st, message, false));
        }
        Err(e) => mutate_state(state, |st| set_toast(st, format!("{e}"), false)),
        _ => {}
    }
}

/// Looks up a Bitcoin P2WSH address off the command thread and shows what it found.
pub(super) fn handle_probe_bitcoin_p2wsh_address(address: String, ctx: &CommandCtx<'_>) {
    let state_c = Arc::clone(ctx.state);
    thread::spawn(move || {
        let msg = match probe_bitcoin_p2wsh_utxo(&address) {
            Ok(s) => s,
            Err(e) => e,
        };
        mutate_state(&state_c, |st| {
            st.atomic_swaps.btc_address_probe_status = msg;
        });
    });
}

pub(super) fn refresh_swaps_and_fiat_snapshot(
    owner: Address,
    primary: SocketAddr,
    fallback: SocketAddr,
    state: &SharedUiState,
    mut pool: Option<&mut PollerRpcPool>,
) {
    let board = SwapBoard::fetch(owner, &mut |req| {
        rpc_call_prefer_primary_pooled(pool.as_deref_mut(), primary, fallback, req)
    });

    // Claim any incoming HTLC that one of our saved secrets unlocks.
    if let Some(htlcs) = &board.htlcs {
        let secrets = read_state(state).atomic_swaps.local_secrets.clone();
        for (h, preimage) in claimable_htlcs(htlcs, &owner, &secrets) {
            if let Ok(NodeRpcResponse::ContractReceipt { accepted: true, .. }) =
                claim_htlc(h.escrow_id, preimage, primary)
            {
                let amt = h.amount;
                mutate_state(state, |st| {
                    set_toast(
                        st,
                        format!("Claimed an incoming swap: +{}", amt.format_display()),
                        true,
                    );
                });
            }
        }
    }

    if !board.is_empty() {
        mutate_state(state, |st| {
            let st = &mut *st;
            board.apply(&mut st.atomic_swaps, &mut st.p2p_fiat);
        });
    }
}
