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

//! Heartbeat Legacy Split: saving and clearing the plan, checking in, vetoing a claim, the
//! executor card, and collecting gifts from finalized estates.

use std::fmt::Display;

use xcr_p2p::NodeRpcResponse;
use xcr_primitives::{Address, Amount, MIN_BASE_FEE_BITS};
use xcr_wallet::inheritance::{
    build_legacy_policy_from_specs, cancel_legacy_claim_with_seed, export_executor_card,
    heartbeat_ping_with_seed, scan_and_optionally_claim_finalized_legacies_with_seed,
    set_legacy_policy_with_seed,
};

use crate::backend::{
    ActiveNetworkMode, UiSnapshot, mutate_state, probe_device_wots_guardian, read_state,
    record_in_book, set_toast,
};
use crate::state::{compile_legacy_recipient_specs, days_to_epochs};

use super::command::SafetyCommand;
use super::handler::{SafetyCtx, Unlocked};
use super::session::{after_balance_change, decoy_open};

/// How a failed Legacy request is worded. Each is followed by `: ` and the detail.
struct FailureWords {
    /// The node answered and said no.
    refused: &'static str,
    /// The node answered with something that isn't a receipt.
    unexpected: &'static str,
    /// No node could be reached, or the request couldn't be made.
    failed: &'static str,
}

/// Finishes a Legacy request made for `owner` on `mode`. An accepted one reloads the vault and
/// Legacy state from the network and then runs `accepted` with the node's message; anything
/// else is toasted in `words`.
fn finish_request<E: Display>(
    res: Result<NodeRpcResponse, E>,
    (mode, owner): (ActiveNetworkMode, Address),
    wallet: &Unlocked,
    ctx: &SafetyCtx<'_>,
    words: &FailureWords,
    accepted: impl FnOnce(&mut UiSnapshot, String),
) {
    match res {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted: true,
            message,
            ..
        }) => {
            ctx.refresh_vault_and_legacy(wallet, mode, owner);
            mutate_state(ctx.state, |st| accepted(st, message));
        }
        Ok(NodeRpcResponse::ContractReceipt { message, .. })
        | Ok(NodeRpcResponse::Error(message)) => {
            ctx.toast(format!("{}: {message}", words.refused), false);
        }
        Ok(other) => ctx.toast(format!("{}: {other:?}", words.unexpected), false),
        Err(e) => ctx.toast(format!("{}: {e}", words.failed), false),
    }
}

pub(super) fn save_plan(cmd: SafetyCommand, ctx: &SafetyCtx<'_>) {
    let SafetyCommand::SaveLegacyPlan {
        rows,
        raw_batch_spec,
        inactivity_days,
        grace_days,
        deeds_recipient_index,
    } = cmd
    else {
        unreachable!("dispatched by command")
    };
    let Some(wallet) = ctx.unlocked() else {
        return;
    };
    let seed = &wallet.seed;
    let specs = match compile_legacy_recipient_specs(&rows, &raw_batch_spec) {
        Ok(s) => s,
        Err(e) => return ctx.toast(e, false),
    };
    let inactivity_epochs = days_to_epochs(inactivity_days.max(1));
    let grace_epochs = days_to_epochs(grace_days.max(1));
    let snap = read_state(ctx.state);
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    if fee > snap.available_wallet_balance() {
        return ctx.toast(
            "Not enough XCR available to pay the network fee for saving your Legacy plan.",
            false,
        );
    }
    let target = (snap.active_mode, snap.account_address);
    let wallet_opt =
        (!decoy_open(ctx.app_dir) && ctx.wallet_file.exists()).then_some(ctx.wallet_file);
    let policy = match ctx.ask_either_node(|node| {
        build_legacy_policy_from_specs(
            seed,
            wallet_opt,
            &specs,
            inactivity_epochs,
            grace_epochs,
            deeds_recipient_index,
            node,
        )
    }) {
        Ok(p) => p,
        Err(e) => return ctx.toast(format!("Couldn't save the Legacy plan: {e}"), false),
    };
    let count = policy.allocations.len();
    let res = ctx
        .ask_either_node(|node| set_legacy_policy_with_seed(seed, Some(policy.clone()), fee, node));
    let words = FailureWords {
        refused: "The network didn't take the Legacy plan",
        unexpected: "The network gave an unexpected answer about the Legacy plan",
        failed: "Couldn't save the Legacy plan",
    };
    finish_request(res, target, &wallet, ctx, &words, |st, _| {
        let people = if count == 1 {
            String::from("1 person")
        } else {
            format!("{count} people")
        };
        set_toast(
            st,
            format!(
                "Saved your Legacy plan for {people}. Nobody in it is told while you're alive; checking in keeps it waiting."
            ),
            true,
        );
    });
}

pub(super) fn clear_plan(ctx: &SafetyCtx<'_>) {
    let Some(wallet) = ctx.unlocked() else {
        return;
    };
    let snap = read_state(ctx.state);
    let target = (snap.active_mode, snap.account_address);
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let res =
        ctx.ask_either_node(|node| set_legacy_policy_with_seed(&wallet.seed, None, fee, node));
    let words = FailureWords {
        refused: "The network didn't clear the Legacy plan",
        unexpected: "The network gave an unexpected answer about the Legacy plan",
        failed: "Couldn't clear the Legacy plan",
    };
    finish_request(res, target, &wallet, ctx, &words, |st, _| {
        st.legacy.executor_card = None;
        set_toast(
            st,
            "Cleared your Legacy plan. Nothing will pass on unless you save a new one.",
            true,
        );
    });
}

pub(super) fn heartbeat_ping(ctx: &SafetyCtx<'_>) {
    let Some(wallet) = ctx.unlocked() else {
        return;
    };
    let snap = read_state(ctx.state);
    let target = (snap.active_mode, snap.account_address);
    let res = ctx.ask_either_node(|node| heartbeat_ping_with_seed(&wallet.seed, node));
    let words = FailureWords {
        refused: "The network didn't take the check-in",
        unexpected: "The network gave an unexpected answer to the check-in",
        failed: "Couldn't check in",
    };
    finish_request(res, target, &wallet, ctx, &words, |st, _| {
        set_toast(
            st,
            "Checked in. The network knows this wallet is in use, so the quiet time starts again.",
            true,
        );
    });
}

/// The owner's veto of a claim on their estate. The device's WOTS+ guardian key signs it when
/// it is ready; otherwise, or if the node refuses that, the wallet key does.
pub(super) fn cancel_claim(ctx: &SafetyCtx<'_>) {
    let Some(wallet) = ctx.unlocked() else {
        return;
    };
    let seed = wallet.seed;
    let snap = read_state(ctx.state);
    let mode = snap.active_mode;
    let owner = snap.account_address;
    let (g_ctx, wots_ready) =
        probe_device_wots_guardian(&wallet.data_dir, mode, seed, ctx.primary, ctx.state);
    let with_wallet_key =
        || ctx.ask_either_node(|node| cancel_legacy_claim_with_seed(&seed, None, node));
    let mut used_wots = false;
    let res = if wots_ready {
        match cancel_legacy_claim_with_seed(&seed, Some(&g_ctx), ctx.primary) {
            Ok(resp @ NodeRpcResponse::ContractReceipt { accepted: true, .. }) => {
                used_wots = true;
                Ok(resp)
            }
            _ => with_wallet_key(),
        }
    } else {
        with_wallet_key()
    };
    if used_wots {
        let _ = probe_device_wots_guardian(&wallet.data_dir, mode, seed, ctx.primary, ctx.state);
    }
    let words = FailureWords {
        refused: "The network didn't cancel the claim",
        unexpected: "The network gave an unexpected answer about the claim",
        failed: "Couldn't cancel the claim",
    };
    finish_request(res, (mode, owner), &wallet, ctx, &words, |st, _| {
        if let Some(os) = st.legacy.owner_status.as_mut() {
            os.claim_started_epoch = None;
        }
        set_toast(
            st,
            "Claim cancelled. Your plan stays as it is, and nothing was paid out.",
            true,
        );
    });
}

pub(super) fn show_executor_card(ctx: &SafetyCtx<'_>) {
    let Some(wallet) = ctx.unlocked() else {
        return;
    };
    let (owner_addr, card_uri) = export_executor_card(&wallet.seed);
    mutate_state(ctx.state, |st| {
        st.legacy.executor_card = Some((owner_addr, card_uri));
        set_toast(
            st,
            "Here is your executor card. It can't spend anything: it only moves this wallet's private balance into the plan once the plan has been carried out.",
            true,
        );
    });
}

/// Takes the executor card off the screen. Works while locked.
pub(super) fn dismiss_executor_card(ctx: &SafetyCtx<'_>) {
    mutate_state(ctx.state, |st| {
        st.legacy.executor_card = None;
    });
}

/// Looks for gifts left to this wallet by finalized estates and claims them.
///
/// Strict "Never Inform While Alive" invariant: queries ONLY finalized distributions
/// (`finalized_epoch.is_some()`) via `owner: None`.
pub(super) fn scan_finalized(ctx: &SafetyCtx<'_>) {
    let Some(wallet) = ctx.unlocked() else {
        return;
    };
    let seed = &wallet.seed;
    let snap = read_state(ctx.state);
    let mode = snap.active_mode;
    let owner = snap.account_address;
    let res = ctx.ask_either_node(|node| {
        scan_and_optionally_claim_finalized_legacies_with_seed(seed, None, true, node)
    });
    let found = match res {
        Ok(found) => found,
        Err(e) => {
            return ctx.toast(format!("Couldn't check for gifts left to you: {e}"), false);
        }
    };
    let mut total_claimed = Amount::ZERO;
    for item in found
        .iter()
        .filter(|g| g.claimed && !g.claimed_amount.is_zero())
    {
        total_claimed = total_claimed.saturating_add(item.claimed_amount);
        let share = format!("{}.{:02}%", item.share_bps / 100, item.share_bps % 100);
        // The note was written by someone else: shown cleaned (`untrusted`).
        let note = crate::untrusted::shown(&item.personal_note, 140);
        let memo = if note.is_empty() {
            format!("A gift left to you ({share})")
        } else {
            format!("A gift left to you ({share}): {note}")
        };
        record_in_book(
            &wallet.data_dir,
            ctx.state,
            seed,
            "received",
            item.claimed_amount,
            &item.one_time_address.short_hex(),
            &memo,
        );
        after_balance_change(ctx.state, "received", item.claimed_amount);
    }
    let count = found.len();
    mutate_state(ctx.state, |st| {
        if st.active_mode == mode && st.account_address == owner {
            st.legacy.finalized_gifts = found;
            st.legacy.last_gift_scan_count = Some(count);
        }
        if count == 0 {
            set_toast(st, "Checked: no gifts have been left to this wallet.", true);
        } else if !total_claimed.is_zero() {
            set_toast(
                st,
                format!(
                    "Received {} from {count} gifts left to you. It's in your balance now.",
                    total_claimed.format_display()
                ),
                true,
            );
        } else {
            set_toast(
                st,
                format!("Found {count} gifts left to this wallet."),
                true,
            );
        }
    });
}
