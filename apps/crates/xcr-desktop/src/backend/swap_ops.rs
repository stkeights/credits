// SPDX-License-Identifier: Apache-2.0

//! Cross-chain swaps: offers, HTLC locks and the swaps snapshot.

use std::net::SocketAddr;

use xcr_cli::swaps::{SwapBoard, claim_htlc, claimable_htlcs, lock_htlc, post_cross_chain_offer};
use xcr_net::NodeRpcResponse;
use xcr_sdk::parse_decimal_xcr;
use xcr_types::{Address, Amount, MIN_BASE_FEE_BITS};

use super::command::UserCommand;
use super::dispatch::CommandCtx;
use super::fallback_rpc_endpoint;
use super::rpc_pool::{PollerRpcPool, rpc_call_prefer_primary_pooled};
use super::snapshot::{SharedUiState, mutate_state, read_state, set_toast};

pub(super) fn handle_post_cross_chain_offer(cmd: UserCommand, ctx: &CommandCtx<'_>) -> bool {
    let CommandCtx {
        app_dir,
        state,
        unlocked_seed,
        ..
    } = *ctx;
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
            return true;
        };
        let Some(xcr_amt) = parse_decimal_xcr(&xcr_amount_str) else {
            mutate_state(state, |st| set_toast(st, "Invalid XCR amount.", false));
            return true;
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
            st.pocket_address
        });
        match res {
            Ok(NodeRpcResponse::ContractReceipt { accepted: true, .. }) => {
                mutate_state(state, |st| {
                    set_toast(
                        st,
                        format!(
                            "🔗 Published Cross-Chain Swap Offer: {} <-> {counter_amount} {counter_asset}",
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
    true
}

pub(super) fn handle_lock_cross_chain_htlc(cmd: UserCommand, ctx: &CommandCtx<'_>) -> bool {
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
            return true;
        };
        let Some(xcr_amt) = parse_decimal_xcr(&xcr_amount_str) else {
            mutate_state(state, |st| set_toast(st, "Invalid XCR amount.", false));
            return true;
        };
        let snap = read_state(state);
        if xcr_amt.saturating_add(Amount::from_bits(MIN_BASE_FEE_BITS))
            > snap.available_wallet_balance()
        {
            mutate_state(state, |st| {
                set_toast(
                    st,
                    "HTLC lock exceeds Available Wallet Balance (Safety Vault is protected).",
                    false,
                );
            });
            return true;
        }
        let addr = snap.pocket_address;
        let mode = snap.active_mode;
        let ep = ctx.wallet_rpc_endpoint(mode);
        let res = lock_htlc(&seed, &recipient, xcr_amt, hashlock, timelock_secs, ep);
        match res {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted: true,
                message,
                ..
            }) => {
                mutate_state(state, |st| set_toast(st, format!("🔒 {message}"), true));
                refresh_swaps_and_fiat_snapshot(addr, ep, fallback_rpc_endpoint(mode), state, None);
            }
            Ok(NodeRpcResponse::ContractReceipt { message, .. }) => {
                mutate_state(state, |st| set_toast(st, message, false));
            }
            Err(e) => mutate_state(state, |st| set_toast(st, format!("{e}"), false)),
            _ => {}
        }
    }
    true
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
                        format!("🔓 Claimed an incoming swap: +{}", amt.format_display()),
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
