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

//! Payments: sending, handles, gift links and held payments.

use std::time::{SystemTime, UNIX_EPOCH};

use xcr_crypto::domain_hash;
use xcr_p2p::NodeRpcResponse;
use xcr_primitives::{Amount, MIN_BASE_FEE_BITS};
use xcr_sdk::{parse_decimal_xcr, parse_recipient};
use xcr_wallet::recipient_shield::{GuardedSend, send_with_shield};
use xcr_wallet::{
    SafeSendOutcome, cli_drop_claim_with_seed, cli_drop_create_with_seed,
    cli_held_payment_claim_with_seed, cli_register_handle_with_seed, cli_send_token_with_seed,
    cli_token_fee_transfer_with_seed,
};

use crate::exchange::random_salt16;

use super::command::UserCommand;
use super::dex_ops::refresh_exchange_snapshot;
use super::dispatch::CommandCtx;
use super::history::record_in_book;
use super::persist::{format_settings_body, write_settings_body};
use super::snapshot::{ActiveNetworkMode, mutate_state, read_state, set_toast};
use super::{cancellable, fallback_rpc_endpoint};

pub(super) fn handle_send_simple_payment(cmd: UserCommand, ctx: &CommandCtx<'_>) {
    let CommandCtx {
        state,
        unlocked_seed,
        ..
    } = *ctx;
    let app_dir = &ctx.data_dir();
    let UserCommand::SendSimplePayment {
        to,
        amount_str,
        memo,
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
            mutate_state(state, |st| {
                set_toast(st, "Unlock your wallet first to send.", false);
            });
            return;
        };
        // Parse strictly before anything is signed: unrecognised text used to be hashed
        // into a stealth address nobody holds, silently burning the payment.
        let parsed = match parse_recipient(&to) {
            Ok(p) => p,
            Err(e) => {
                mutate_state(state, |st| set_toast(st, e.to_string(), false));
                return;
            }
        };
        // A payment request is remembered by the recipient it names, as a typed one is.
        let named = crate::links::named_recipient(&to);
        // A payment request's amount and note win, as they always did for private sends.
        let Some(amount) = parsed
            .amount
            .or_else(|| parse_decimal_xcr(&amount_str))
            .filter(|a| !a.is_zero())
        else {
            mutate_state(state, |st| {
                set_toast(st, "Enter a valid amount (e.g. 5.00).", false);
            });
            return;
        };
        let memo = if memo.trim().is_empty() {
            parsed.memo.unwrap_or_default()
        } else {
            memo.trim().to_owned()
        };
        let snap = read_state(state);
        if amount > snap.available_wallet_balance() {
            mutate_state(state, |st| {
                set_toast(
                    st,
                    "That's more than your available balance. XCR in the Safety Vault takes 24 hours to come out.",
                    false,
                );
            });
            return;
        }
        let ep = ctx.wallet_rpc_endpoint(snap.active_mode);
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        // Behind the scam shield: a payment it wants cancellable leaves with a cancel window
        // instead of at once, and the co-pilot is told (`backend/shield.rs`).
        let msg = match send_with_shield(
            &seed,
            &parsed.recipient,
            amount,
            Amount::from_bits(MIN_BASE_FEE_BITS),
            &memo,
            now_unix,
            ep,
        ) {
            Ok(GuardedSend::Shielded(o)) => {
                return super::worker::Worker::new(ctx).shield_sent(&seed, &named, &o);
            }
            // What happened, in plain words: no timing figures, no exclamation marks.
            Ok(GuardedSend::Sent(SafeSendOutcome::FreeTransfer { .. })) => Ok(format!(
                "Sent {} with no fee: one of your 3 free sends today.",
                amount.format_display()
            )),
            Ok(GuardedSend::Sent(SafeSendOutcome::Private { .. })) => {
                Ok(format!("Sent {} privately.", amount.format_display()))
            }
            Err(e) => {
                let e = e.to_string();
                Err(super::shield::plain_refusal(&e).unwrap_or(format!("Send failed: {e}")))
            }
        };
        if msg.is_ok() {
            record_in_book(
                app_dir,
                state,
                &seed,
                xcr_sdk::KIND_SENT,
                amount,
                &named,
                &memo,
            );
            crate::safety_tab::after_send(app_dir, state, &seed, &named, amount);
            cancellable::remember_paid(app_dir, state, &seed, &named);
        }
        mutate_state(state, |st| match msg {
            Ok(m) => set_toast(st, m, true),
            Err(m) => set_toast(st, m, false),
        });
    }
}

pub(super) fn handle_claim_handle(cmd: UserCommand, ctx: &CommandCtx<'_>) {
    let CommandCtx {
        state,
        unlocked_seed,
        ..
    } = *ctx;
    let app_dir = &ctx.data_dir();
    let UserCommand::ClaimHandle { handle } = cmd else {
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
        let ep = ctx.wallet_rpc_endpoint(read_state(state).active_mode);
        let res = cli_register_handle_with_seed(&seed, &handle, ep);
        match res {
            Ok((disp, NodeRpcResponse::ContractReceipt { accepted: true, .. })) => {
                let settings_body = mutate_state(state, |st| {
                    st.claimed_handle = disp.clone();
                    match st.active_mode {
                        ActiveNetworkMode::PracticeTestnet => {
                            st.practice_claimed_handle = disp.clone();
                        }
                        ActiveNetworkMode::MainnetLiveOrStandby => {
                            st.mainnet_claimed_handle = disp.clone();
                        }
                    }
                    let body = format_settings_body(st);
                    set_toast(st, format!("{disp} is now yours."), true);
                    body
                });
                write_settings_body(app_dir, &settings_body);
            }
            Ok((_, NodeRpcResponse::ContractReceipt { message, .. })) => {
                mutate_state(state, |st| set_toast(st, message, false));
            }
            Err(e) => mutate_state(state, |st| set_toast(st, format!("{e}"), false)),
            _ => {}
        }
    }
}

pub(super) fn handle_create_drop(cmd: UserCommand, ctx: &CommandCtx<'_>) {
    let CommandCtx {
        state,
        unlocked_seed,
        ..
    } = *ctx;
    let app_dir = &ctx.data_dir();
    let UserCommand::CreateDrop {
        each_amount_str,
        claims,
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
        let Some(each) = parse_decimal_xcr(&each_amount_str) else {
            mutate_state(state, |st| set_toast(st, "Invalid gift amount.", false));
            return;
        };
        let ep = ctx.wallet_rpc_endpoint(read_state(state).active_mode);
        let os_ent = xcr_crypto::os_random_32();
        let sec = domain_hash("XCR.DESKTOP.GIFT.V1", &[&os_ent]).0;
        let exp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
            .saturating_add(86_400 * 7);
        let res = cli_drop_create_with_seed(&seed, each, claims.max(1), sec, exp, ep);
        match res {
            Ok((
                uri,
                NodeRpcResponse::ContractReceipt {
                    accepted: true,
                    message,
                    ..
                },
            )) => {
                record_in_book(
                    app_dir,
                    state,
                    &seed,
                    "voucher_out",
                    Amount::from_bits(each.bits().saturating_mul(u128::from(claims.max(1)))),
                    "Drop",
                    "",
                );
                mutate_state(state, |st| {
                    st.latest_drop = uri;
                    set_toast(st, format!("Drop ready to share. ({message})"), true);
                });
            }
            Ok((_, NodeRpcResponse::ContractReceipt { message, .. })) => {
                mutate_state(state, |st| set_toast(st, message, false));
            }
            Err(e) => mutate_state(state, |st| set_toast(st, format!("{e}"), false)),
            _ => {}
        }
    }
}

pub(super) fn handle_redeem_gift_or_held_payment(cmd: UserCommand, ctx: &CommandCtx<'_>) {
    let CommandCtx {
        state,
        unlocked_seed,
        ..
    } = *ctx;
    let UserCommand::RedeemGiftOrHeldPayment { code_or_id } = cmd else {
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
        let ep = ctx.wallet_rpc_endpoint(read_state(state).active_mode);
        let clean = code_or_id.trim();
        let res = if clean.starts_with("xcrdrop1_") {
            cli_drop_claim_with_seed(&seed, clean, ep)
        } else {
            cli_held_payment_claim_with_seed(&seed, clean, ep)
        };
        match res {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted: true,
                amount,
                message,
                ..
            }) => {
                mutate_state(state, |st| {
                    set_toast(
                        st,
                        format!("Claimed +{}. ({message})", amount.format_display()),
                        true,
                    );
                });
            }
            Ok(NodeRpcResponse::ContractReceipt { message, .. }) => {
                mutate_state(state, |st| set_toast(st, message, false));
            }
            Err(e) => mutate_state(state, |st| set_toast(st, format!("{e}"), false)),
            _ => {}
        }
    }
}

pub(super) fn handle_send_native_currency(cmd: UserCommand, ctx: &CommandCtx<'_>) {
    let CommandCtx {
        state,
        unlocked_seed,
        ..
    } = *ctx;
    let UserCommand::SendNativeCurrency {
        asset_id,
        ticker,
        recipient,
        units,
        fee_in_token,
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
        if units == 0 || recipient.trim().is_empty() {
            mutate_state(state, |st| {
                set_toast(
                    st,
                    "Please enter a recipient and positive unit amount.",
                    false,
                );
            });
            return;
        }
        let snap = read_state(state);
        if !fee_in_token && Amount::from_bits(MIN_BASE_FEE_BITS) > snap.available_wallet_balance() {
            mutate_state(state, |st| {
                set_toast(
                    st,
                    "Not enough XCR for the network fee. Turn on \"Pay the network fee in this token\" to pay it in the token instead.",
                    false,
                );
            });
            return;
        }
        let addr = snap.account_address;
        let mode = snap.active_mode;
        let ep = ctx.wallet_rpc_endpoint(mode);
        let salt = random_salt16("XCR.DESKTOP.TOKEN_SEND.V1");
        let res = if fee_in_token {
            cli_token_fee_transfer_with_seed(
                &seed,
                &asset_id.to_hex(),
                recipient.trim(),
                units,
                1,
                salt,
                ep,
            )
        } else {
            cli_send_token_with_seed(&seed, &asset_id.to_hex(), recipient.trim(), units, salt, ep)
        };
        match res {
            Ok(NodeRpcResponse::ContractReceipt { accepted: true, .. }) => {
                let done = format!(
                    "Sent {} {ticker}.",
                    xcr_primitives::group_thousands(u128::from(units))
                );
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
