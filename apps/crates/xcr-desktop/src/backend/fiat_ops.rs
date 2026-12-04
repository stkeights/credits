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

//! Peer-to-peer fiat trades: offers, escrows and tickets.

use xcr_cli::swaps::{
    buyer_sign_fiat_sent, decode_fiat_escrow_ticket, decode_pubkey_hex66, fiat_lock_total,
    lock_fiat_escrow, post_fiat_offer, save_fiat_escrows, seller_bond, seller_release_fiat_escrow,
};
use xcr_net::NodeRpcResponse;
use xcr_sdk::parse_decimal_xcr;
use xcr_types::Amount;

use super::command::UserCommand;
use super::dispatch::CommandCtx;
use super::fallback_rpc_endpoint;
use super::snapshot::{mutate_state, read_state, set_toast};
use super::swap_ops::refresh_swaps_and_fiat_snapshot;

pub(super) fn handle_post_p2p_fiat_offer(cmd: UserCommand, ctx: &CommandCtx<'_>) {
    let CommandCtx {
        state,
        unlocked_seed,
        ..
    } = *ctx;
    let UserCommand::PostP2pFiatOffer {
        fiat_rail_code,
        fiat_amount_str,
        xcr_amount_str,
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
        let cap_xcr =
            Amount::from_credits(snap.p2p_fiat.max_trade_limit_xcr()).unwrap_or(Amount::ZERO);
        if xcr_amt > cap_xcr {
            mutate_state(state, |st| {
                set_toast(
                    st,
                    format!(
                        "Exceeds your current Zero-PII Reputation tier cap ({}). Complete a smaller P2P trade first to age your account!",
                        cap_xcr.format_display()
                    ),
                    false,
                );
            });
            return;
        }
        let addr = snap.pocket_address;
        let mode = snap.active_mode;
        let ep = ctx.wallet_rpc_endpoint(mode);
        let res = post_fiat_offer(&seed, xcr_amt, &fiat_rail_code, &fiat_amount_str, ep);
        match res {
            Ok(NodeRpcResponse::ContractReceipt { accepted: true, .. }) => {
                mutate_state(state, |st| {
                    set_toast(
                        st,
                        format!(
                            "🏦 Published P2P Fiat Offer: {} for {fiat_amount_str} ({fiat_rail_code})",
                            xcr_amt.format_display()
                        ),
                        true,
                    );
                });
                refresh_swaps_and_fiat_snapshot(addr, ep, fallback_rpc_endpoint(mode), state, None);
            }
            Ok(other) => {
                mutate_state(state, |st| {
                    set_toast(st, format!("Fiat offer: {other:?}"), false);
                });
            }
            Err(e) => mutate_state(state, |st| set_toast(st, format!("{e}"), false)),
        }
    }
}

pub(super) fn handle_lock_p2p_fiat_escrow(cmd: UserCommand, ctx: &CommandCtx<'_>) {
    let CommandCtx {
        state,
        unlocked_seed,
        ..
    } = *ctx;
    let app_dir = &ctx.data_dir();
    let UserCommand::LockP2pFiatEscrow {
        buyer_pubkey_hex66,
        trade_xcr_str,
        bond_pct,
        fiat_label,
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
        let Some(buyer_pk) = decode_pubkey_hex66(&buyer_pubkey_hex66) else {
            mutate_state(state, |st| {
                set_toast(st, "Enter a valid 66-hex Buyer PublicKey.", false);
            });
            return;
        };
        let Some(trade_xcr) = parse_decimal_xcr(&trade_xcr_str) else {
            mutate_state(state, |st| {
                set_toast(st, "Invalid Trade XCR amount.", false)
            });
            return;
        };
        let bond_xcr = seller_bond(trade_xcr, bond_pct);
        let total_need = fiat_lock_total(trade_xcr, bond_xcr);

        let snap = read_state(state);
        if total_need > snap.available_wallet_balance() {
            mutate_state(state, |st| {
                set_toast(
                    st,
                    "Trade + Security Bond exceeds Available Wallet Balance (Safety Vault is protected).",
                    false,
                );
            });
            return;
        }
        let ep = ctx.wallet_rpc_endpoint(snap.active_mode);
        match lock_fiat_escrow(&seed, buyer_pk, trade_xcr, bond_xcr, &fiat_label, ep) {
            Ok((
                escrow,
                NodeRpcResponse::ContractReceipt {
                    accepted: true,
                    message,
                    ..
                },
            )) => {
                let escrows_snapshot = mutate_state(state, |st| {
                    st.p2p_fiat.escrows.push(escrow);
                    let copy = st.p2p_fiat.escrows.clone();
                    set_toast(
                        st,
                        format!(
                            "🔒 Locked 2-of-3 Fiat Escrow + Bond! Share `📋 Ticket` with Buyer ({message})"
                        ),
                        true,
                    );
                    copy
                });
                save_fiat_escrows(app_dir, &escrows_snapshot);
            }
            Ok((_, NodeRpcResponse::ContractReceipt { message, .. })) => {
                mutate_state(state, |st| set_toast(st, message, false));
            }
            Err(e) => mutate_state(state, |st| set_toast(st, format!("{e}"), false)),
            _ => {}
        }
    }
}

pub(super) fn handle_import_p2p_fiat_ticket(cmd: UserCommand, ctx: &CommandCtx<'_>) {
    let CommandCtx { state, .. } = *ctx;
    let app_dir = &ctx.data_dir();
    let UserCommand::ImportP2pFiatTicket { ticket } = cmd else {
        unreachable!("dispatched by command")
    };
    {
        let Some(esc) = decode_fiat_escrow_ticket(&ticket) else {
            mutate_state(state, |st| {
                set_toast(
                    st,
                    "Invalid `xcrfiat1_` escrow ticket or tampered 2-of-3 script hash.",
                    false,
                );
            });
            return;
        };
        let maybe_escrows = mutate_state(state, |st| {
            if !st
                .p2p_fiat
                .escrows
                .iter()
                .any(|e| e.vault_id == esc.vault_id)
            {
                st.p2p_fiat.escrows.push(esc);
                let copy = st.p2p_fiat.escrows.clone();
                set_toast(
                    st,
                    "✔ Verified & imported 2-of-3 P2P Fiat Escrow ticket!",
                    true,
                );
                Some(copy)
            } else {
                None
            }
        });
        if let Some(escrows) = maybe_escrows {
            save_fiat_escrows(app_dir, &escrows);
        }
    }
}

pub(super) fn handle_buyer_sign_fiat_sent(cmd: UserCommand, ctx: &CommandCtx<'_>) {
    let CommandCtx {
        state,
        unlocked_seed,
        ..
    } = *ctx;
    let app_dir = &ctx.data_dir();
    let UserCommand::BuyerSignFiatSent { vault_id } = cmd else {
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
        let Some(esc) = read_state(state)
            .p2p_fiat
            .escrows
            .iter()
            .find(|e| e.vault_id == vault_id)
            .cloned()
        else {
            return;
        };
        match buyer_sign_fiat_sent(&seed, &esc) {
            Ok(sig_hex) => {
                let maybe_escrows = mutate_state(state, |st| {
                    let slot = st
                        .p2p_fiat
                        .escrows
                        .iter_mut()
                        .find(|e| e.vault_id == vault_id)?;
                    slot.buyer_cosig_hex = sig_hex;
                    let copy = st.p2p_fiat.escrows.clone();
                    set_toast(
                        st,
                        "💸 Signed Fiat-Sent Co-Signature! Click `📋 Copy Co-Sig` to send to Seller.",
                        true,
                    );
                    Some(copy)
                });
                if let Some(escrows) = maybe_escrows {
                    save_fiat_escrows(app_dir, &escrows);
                }
            }
            Err(e) => mutate_state(state, |st| set_toast(st, e, false)),
        }
    }
}

pub(super) fn handle_seller_release_fiat_escrow(cmd: UserCommand, ctx: &CommandCtx<'_>) {
    let CommandCtx {
        state,
        unlocked_seed,
        ..
    } = *ctx;
    let app_dir = &ctx.data_dir();
    let UserCommand::SellerReleaseFiatEscrow {
        vault_id,
        buyer_cosig_hex,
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
        let Some(esc) = snap
            .p2p_fiat
            .escrows
            .iter()
            .find(|e| e.vault_id == vault_id)
            .cloned()
        else {
            return;
        };
        let addr = snap.pocket_address;
        let mode = snap.active_mode;
        let ep = ctx.wallet_rpc_endpoint(mode);
        match seller_release_fiat_escrow(&seed, &esc, &buyer_cosig_hex, ep) {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted: true,
                message,
                ..
            }) => {
                let escrows_snapshot = mutate_state(state, |st| {
                    if let Some(slot) = st
                        .p2p_fiat
                        .escrows
                        .iter_mut()
                        .find(|e| e.vault_id == vault_id)
                    {
                        slot.settled = true;
                    }
                    let copy = st.p2p_fiat.escrows.clone();
                    set_toast(
                        st,
                        format!(
                            "✅ Released XCR to Buyer, reclaimed your Bond, & minted Zero-PII Reputation! ({message})"
                        ),
                        true,
                    );
                    copy
                });
                save_fiat_escrows(app_dir, &escrows_snapshot);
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
